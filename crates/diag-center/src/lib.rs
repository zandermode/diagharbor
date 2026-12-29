//! Self-hosted DiagHarbor diagnostic center.
//!
//! `diag-center` provides a small, dependency-light HTTP/1.1 service for teams:
//! bundle upload and management, role-based permissions (admin, member,
//! viewer), offline report rendering, timeline and content search, and
//! cross-host fault analysis (`diag-merge`). It also contains the matching
//! [`CenterClient`] used by `diag-harbor center ...`.
//!
//! The server uses only the standard library networking primitives, stores
//! everything under a data directory, and authenticates requests with bearer
//! tokens whose SHA-256 hashes are kept in a users file. It is intended for
//! trusted internal networks or behind a TLS-terminating reverse proxy.

use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use chrono::{DateTime, Utc};
use diag_adapters::{import_bundle_with_registry, AdapterRegistry, ImportOptions};
use diag_core::{sha256_hex, DiagError, DiagResult, DiagnosticBundle};
use diag_merge::{merge_bundles, MergeOptions};
use diag_redact::RedactionConfig;
use diag_report::{render_html, render_json, render_markdown, ReportOptions};
use diag_search::{search_reader, SearchOptions};
use diag_timeline::{build_timeline, TimelineQuery};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

/// Version of the diagnostic center HTTP API.
pub const CENTER_API_VERSION: &str = "1.0";
/// Default bind address for `diagharbor-center serve`.
pub const DEFAULT_BIND: &str = "127.0.0.1:8787";
/// Default environment variable holding the center bearer token.
pub const DEFAULT_TOKEN_ENV: &str = "DIAGHARBOR_CENTER_TOKEN";
/// Default environment variable holding the center base URL.
pub const DEFAULT_SERVER_ENV: &str = "DIAGHARBOR_CENTER_URL";
/// Default maximum accepted bundle upload size (512 MiB).
pub const DEFAULT_MAX_BUNDLE_BYTES: u64 = 512 * 1024 * 1024;
/// Default maximum number of stored bundles.
pub const DEFAULT_MAX_BUNDLES: usize = 500;

const MAX_HEADER_BYTES: usize = 64 * 1024;
const MAX_JSON_BODY_BYTES: u64 = 1024 * 1024;
const CONNECTION_TIMEOUT_SECS: u64 = 60;

/// Team role of a center user.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    Admin,
    Member,
    Viewer,
}

impl Role {
    /// Stable lowercase name used in JSON and CLI output.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Admin => "admin",
            Self::Member => "member",
            Self::Viewer => "viewer",
        }
    }

    /// Parse a role name (`admin`, `member`, `viewer`).
    pub fn parse(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "admin" => Some(Self::Admin),
            "member" => Some(Self::Member),
            "viewer" => Some(Self::Viewer),
            _ => None,
        }
    }

    /// Whether the role may upload and manage its own bundles.
    pub fn can_write(self) -> bool {
        matches!(self, Self::Admin | Self::Member)
    }

    /// Whether the role may manage users and other users' bundles.
    pub fn can_admin(self) -> bool {
        matches!(self, Self::Admin)
    }
}

/// A user entry stored in the users file. Only the token hash is persisted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct User {
    pub name: String,
    pub role: Role,
    pub token_sha256: String,
}

/// Users file document (`users.json`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct UsersFile {
    #[serde(default)]
    pub users: Vec<User>,
}

impl UsersFile {
    /// Load a users file. A missing file yields an empty list.
    pub fn load(path: &Path) -> DiagResult<Self> {
        match fs::read_to_string(path) {
            Ok(text) => serde_json::from_str(&text).map_err(|e| {
                DiagError::Parse(format!("invalid users file {}: {e}", path.display()))
            }),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(err) => Err(DiagError::Io(format!("{}: {err}", path.display()))),
        }
    }

    /// Save the users file as pretty JSON, creating parent directories.
    pub fn save(&self, path: &Path) -> DiagResult<()> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)
                    .map_err(|e| DiagError::Io(format!("{}: {e}", parent.display())))?;
            }
        }
        let text = serde_json::to_string_pretty(self)
            .map_err(|e| DiagError::Other(format!("unable to serialize users: {e}")))?;
        fs::write(path, text).map_err(|e| DiagError::Io(format!("{}: {e}", path.display())))
    }

    /// Insert or replace a user by name (returns `true` when replaced).
    pub fn upsert(&mut self, user: User) -> bool {
        if let Some(existing) = self.users.iter_mut().find(|u| u.name == user.name) {
            *existing = user;
            true
        } else {
            self.users.push(user);
            false
        }
    }

    /// Remove a user by name, returning the removed entry.
    pub fn remove(&mut self, name: &str) -> Option<User> {
        let index = self.users.iter().position(|u| u.name == name)?;
        Some(self.users.remove(index))
    }

    /// Find the user whose token hash matches.
    pub fn find_by_token_hash(&self, hash: &str) -> Option<&User> {
        self.users.iter().find(|u| u.token_sha256 == hash)
    }

    /// Number of users with the admin role.
    pub fn admin_count(&self) -> usize {
        self.users.iter().filter(|u| u.role == Role::Admin).count()
    }
}

/// SHA-256 hex digest of a bearer token.
pub fn hash_token(token: &str) -> String {
    sha256_hex(token.as_bytes())
}

/// Generate a random bearer token (32 bytes, 64 hex characters).
pub fn generate_token() -> String {
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    hex::encode(bytes)
}

/// Generate a new token together with its stored hash.
pub fn new_token() -> (String, String) {
    let token = generate_token();
    let hash = hash_token(&token);
    (token, hash)
}

/// A stored bundle record (`index.json` and API responses).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BundleRecord {
    pub id: String,
    pub name: String,
    pub sha256: String,
    pub size_bytes: u64,
    pub uploaded_by: String,
    pub uploaded_at: DateTime<Utc>,
    pub adapter_id: String,
    pub adapter_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    pub title: String,
    pub finding_count: usize,
    pub critical_finding_count: usize,
    pub error_count: usize,
    pub warning_count: usize,
    pub event_count: usize,
    pub file_count: usize,
    pub parse_status: String,
    pub schema_version: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct BundleIndex {
    #[serde(default)]
    bundles: Vec<BundleRecord>,
}

/// Configuration for a center instance.
#[derive(Debug, Clone)]
pub struct CenterConfig {
    /// Listen address, for example `127.0.0.1:8787` (port `0` picks a free port).
    pub bind: String,
    /// Directory holding `bundles/` and `index.json`.
    pub data_dir: PathBuf,
    /// Users file holding names, roles and token hashes.
    pub users_file: PathBuf,
    /// Bootstrap admin token used only when the users file has no users.
    pub bootstrap_token: Option<String>,
    /// Maximum accepted upload size in bytes.
    pub max_bundle_bytes: u64,
    /// Maximum number of stored bundles.
    pub max_bundles: usize,
}

impl CenterConfig {
    /// Default configuration rooted at `data_dir`.
    pub fn new(data_dir: impl Into<PathBuf>) -> Self {
        let data_dir = data_dir.into();
        let users_file = data_dir.join("users.json");
        Self {
            bind: DEFAULT_BIND.to_string(),
            data_dir,
            users_file,
            bootstrap_token: None,
            max_bundle_bytes: DEFAULT_MAX_BUNDLE_BYTES,
            max_bundles: DEFAULT_MAX_BUNDLES,
        }
    }

    /// Set the listen address.
    pub fn with_bind(mut self, bind: impl Into<String>) -> Self {
        self.bind = bind.into();
        self
    }

    /// Set the users file path.
    pub fn with_users_file(mut self, path: impl Into<PathBuf>) -> Self {
        self.users_file = path.into();
        self
    }

    /// Set the bootstrap admin token.
    pub fn with_bootstrap_token(mut self, token: Option<String>) -> Self {
        self.bootstrap_token = token;
        self
    }
}

struct CenterState {
    config: CenterConfig,
    users: RwLock<UsersFile>,
    index: Mutex<BundleIndex>,
    bundles_dir: PathBuf,
    tmp_dir: PathBuf,
}

impl CenterState {
    fn load(config: CenterConfig) -> DiagResult<Arc<Self>> {
        if config.max_bundle_bytes == 0 {
            return Err(DiagError::Parse(
                "max_bundle_bytes must be greater than 0".to_string(),
            ));
        }
        if config.max_bundles == 0 {
            return Err(DiagError::Parse(
                "max_bundles must be greater than 0".to_string(),
            ));
        }
        let bundles_dir = config.data_dir.join("bundles");
        let tmp_dir = config.data_dir.join("tmp");
        fs::create_dir_all(&bundles_dir)
            .map_err(|e| DiagError::Io(format!("{}: {e}", bundles_dir.display())))?;
        fs::create_dir_all(&tmp_dir)
            .map_err(|e| DiagError::Io(format!("{}: {e}", tmp_dir.display())))?;
        let mut users = UsersFile::load(&config.users_file)?;
        if users.users.is_empty() {
            if let Some(token) = config
                .bootstrap_token
                .as_deref()
                .map(str::trim)
                .filter(|t| !t.is_empty())
            {
                users.users.push(User {
                    name: "admin".to_string(),
                    role: Role::Admin,
                    token_sha256: hash_token(token),
                });
                users.save(&config.users_file)?;
            }
        }
        let index_path = config.data_dir.join("index.json");
        let index = match fs::read_to_string(&index_path) {
            Ok(text) => serde_json::from_str::<BundleIndex>(&text).map_err(|e| {
                DiagError::Parse(format!("invalid index {}: {e}", index_path.display()))
            })?,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => BundleIndex::default(),
            Err(err) => return Err(DiagError::Io(format!("{}: {err}", index_path.display()))),
        };
        Ok(Arc::new(Self {
            config,
            users: RwLock::new(users),
            index: Mutex::new(index),
            bundles_dir,
            tmp_dir,
        }))
    }

    fn index_path(&self) -> PathBuf {
        self.config.data_dir.join("index.json")
    }

    fn bundle_path(&self, id: &str) -> PathBuf {
        self.bundles_dir.join(id).join("bundle.zip")
    }

    fn persist_index(&self, index: &BundleIndex) -> DiagResult<()> {
        let text = serde_json::to_string_pretty(index)
            .map_err(|e| DiagError::Other(format!("unable to serialize index: {e}")))?;
        fs::write(self.index_path(), text)
            .map_err(|e| DiagError::Io(format!("{}: {e}", self.index_path().display())))
    }

    fn find_bundle(&self, id: &str) -> Option<BundleRecord> {
        let index = self.index.lock().unwrap_or_else(|e| e.into_inner());
        index.bundles.iter().find(|b| b.id == id).cloned()
    }

    fn list_bundles(&self) -> Vec<BundleRecord> {
        let index = self.index.lock().unwrap_or_else(|e| e.into_inner());
        index.bundles.clone()
    }
}

/// A bound center server. Call [`CenterServer::serve`] to run the blocking
/// accept loop, or [`CenterServer::spawn`] to run it on a background thread.
pub struct CenterServer {
    listener: TcpListener,
    state: Arc<CenterState>,
}

impl CenterServer {
    /// Load configuration, prepare storage and bind the listen address.
    pub fn bind(config: CenterConfig) -> DiagResult<Self> {
        let state = CenterState::load(config)?;
        let listener = TcpListener::bind(&state.config.bind)
            .map_err(|e| DiagError::Io(format!("unable to bind {}: {e}", state.config.bind)))?;
        Ok(Self { listener, state })
    }

    /// Actual local address (useful when binding port `0`).
    pub fn local_addr(&self) -> DiagResult<SocketAddr> {
        self.listener
            .local_addr()
            .map_err(|e| DiagError::Io(format!("unable to read local address: {e}")))
    }

    /// Run the blocking accept loop.
    pub fn serve(self) -> DiagResult<()> {
        let state = self.state.clone();
        for incoming in self.listener.incoming() {
            let stream = match incoming {
                Ok(stream) => stream,
                Err(err) => {
                    if err.kind() == std::io::ErrorKind::Interrupted {
                        continue;
                    }
                    return Err(DiagError::Io(format!("accept failed: {err}")));
                }
            };
            let state = state.clone();
            std::thread::spawn(move || handle_connection(state, stream));
        }
        Ok(())
    }

    /// Run the accept loop on a background thread.
    pub fn spawn(self) -> DiagResult<CenterHandle> {
        let addr = self.local_addr()?;
        let join = std::thread::Builder::new()
            .name("diagharbor-center".to_string())
            .spawn(move || {
                let _ = self.serve();
            })
            .map_err(|e| DiagError::Io(format!("unable to start server thread: {e}")))?;
        Ok(CenterHandle { addr, join })
    }
}

/// Handle to a center server running on a background thread.
pub struct CenterHandle {
    addr: SocketAddr,
    join: std::thread::JoinHandle<()>,
}

impl CenterHandle {
    /// Address the server is listening on.
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// Base URL (`http://host:port`) for clients.
    pub fn url(&self) -> String {
        format!("http://{}", self.addr)
    }

    /// Wait for the accept loop thread (it does not exit until the listener fails).
    pub fn join(self) -> std::thread::Result<()> {
        self.join.join()
    }
}

// ---------------------------------------------------------------------------
// HTTP/1.1 server internals
// ---------------------------------------------------------------------------

struct Request {
    method: String,
    path: String,
    query: Vec<(String, String)>,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl Request {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    fn query_get(&self, name: &str) -> Option<&str> {
        self.query
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }
}

#[derive(Debug)]
struct Response {
    status: u16,
    content_type: String,
    body: Vec<u8>,
}

impl Response {
    fn json(status: u16, value: &Value) -> Self {
        Self {
            status,
            content_type: "application/json; charset=utf-8".to_string(),
            body: serde_json::to_vec(value).unwrap_or_else(|_| b"{}".to_vec()),
        }
    }

    fn bytes(status: u16, content_type: &str, body: Vec<u8>) -> Self {
        Self {
            status,
            content_type: content_type.to_string(),
            body,
        }
    }

    fn error(status: u16, code: &str, message: impl Into<String>) -> Self {
        Self::json(
            status,
            &json!({
                "ok": false,
                "error": { "code": code, "message": message.into() },
            }),
        )
    }
}

fn reason_phrase(status: u16) -> &'static str {
    match status {
        200 => "OK",
        201 => "Created",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        413 => "Payload Too Large",
        422 => "Unprocessable Entity",
        500 => "Internal Server Error",
        _ => "Unknown",
    }
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' if i + 2 < bytes.len() => {
                let hi = (bytes[i + 1] as char).to_digit(16);
                let lo = (bytes[i + 2] as char).to_digit(16);
                match (hi, lo) {
                    (Some(h), Some(l)) => {
                        out.push((h * 16 + l) as u8);
                        i += 3;
                    }
                    _ => {
                        out.push(bytes[i]);
                        i += 1;
                    }
                }
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            other => {
                out.push(other);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn parse_query(query: &str) -> Vec<(String, String)> {
    query
        .split('&')
        .filter(|pair| !pair.is_empty())
        .map(|pair| match pair.split_once('=') {
            Some((k, v)) => (percent_decode(k), percent_decode(v)),
            None => (percent_decode(pair), String::new()),
        })
        .collect()
}

fn read_request(stream: &mut TcpStream, max_bundle_bytes: u64) -> Result<Request, Response> {
    let mut buffer = Vec::new();
    let mut chunk = [0u8; 8192];
    let header_end = loop {
        if let Some(pos) = buffer.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        if buffer.len() > MAX_HEADER_BYTES {
            return Err(Response::error(
                400,
                "E_PARSE",
                "request headers are too large",
            ));
        }
        let n = stream
            .read(&mut chunk)
            .map_err(|e| Response::error(400, "E_IO", format!("unable to read request: {e}")))?;
        if n == 0 {
            return Err(Response::error(400, "E_PARSE", "empty request"));
        }
        buffer.extend_from_slice(&chunk[..n]);
    };
    let head = String::from_utf8_lossy(&buffer[..header_end - 4]).into_owned();
    let mut lines = head.split("\r\n");
    let request_line = lines.next().unwrap_or_default();
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or_default().to_string();
    let target = parts.next().unwrap_or_default().to_string();
    if method.is_empty() || target.is_empty() {
        return Err(Response::error(400, "E_PARSE", "malformed request line"));
    }
    let (raw_path, raw_query) = match target.split_once('?') {
        Some((p, q)) => (p, q),
        None => (target.as_str(), ""),
    };
    let path = percent_decode(raw_path);
    let query = parse_query(raw_query);
    let mut headers = Vec::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.push((k.trim().to_string(), v.trim().to_string()));
        }
    }
    let header_value = |name: &str| -> Option<String> {
        headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.clone())
    };
    if let Some(encoding) = header_value("Transfer-Encoding") {
        if !encoding.eq_ignore_ascii_case("identity") {
            return Err(Response::error(
                400,
                "E_PARSE",
                "chunked request bodies are not supported",
            ));
        }
    }
    let content_length = match header_value("Content-Length") {
        Some(value) => value
            .trim()
            .parse::<u64>()
            .map_err(|_| Response::error(400, "E_PARSE", "invalid Content-Length header"))?,
        None => 0,
    };
    let limit = max_bundle_bytes.saturating_add(MAX_JSON_BODY_BYTES);
    if content_length > limit {
        return Err(Response::error(
            413,
            "E_LIMIT",
            format!("request body exceeds the limit of {limit} bytes"),
        ));
    }
    if let Some(expect) = header_value("Expect") {
        if expect.eq_ignore_ascii_case("100-continue") {
            let _ = stream.write_all(b"HTTP/1.1 100 Continue\r\n\r\n");
            let _ = stream.flush();
        }
    }
    let content_length = content_length as usize;
    while buffer.len() < header_end + content_length {
        let n = stream
            .read(&mut chunk)
            .map_err(|e| Response::error(400, "E_IO", format!("unable to read body: {e}")))?;
        if n == 0 {
            return Err(Response::error(
                400,
                "E_PARSE",
                "request body is shorter than Content-Length",
            ));
        }
        buffer.extend_from_slice(&chunk[..n]);
    }
    let body = buffer[header_end..header_end + content_length].to_vec();
    Ok(Request {
        method,
        path,
        query,
        headers,
        body,
    })
}

fn write_response(mut stream: TcpStream, response: Response) -> std::io::Result<()> {
    let head = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
        response.status,
        reason_phrase(response.status),
        response.content_type,
        response.body.len()
    );
    stream.write_all(head.as_bytes())?;
    stream.write_all(&response.body)?;
    stream.flush()
}

fn handle_connection(state: Arc<CenterState>, mut stream: TcpStream) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(CONNECTION_TIMEOUT_SECS)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(CONNECTION_TIMEOUT_SECS)));
    let response = match read_request(&mut stream, state.config.max_bundle_bytes) {
        Ok(request) => route(&state, &request),
        Err(response) => response,
    };
    let _ = write_response(stream, response);
}

// ---------------------------------------------------------------------------
// Routing and handlers
// ---------------------------------------------------------------------------

fn enum_name<T: Serialize>(value: &T) -> String {
    match serde_json::to_value(value) {
        Ok(Value::String(s)) => s,
        _ => "unknown".to_string(),
    }
}

fn authenticate(state: &CenterState, request: &Request) -> Result<User, Response> {
    let header = request
        .header("Authorization")
        .ok_or_else(|| Response::error(401, "E_UNAUTHORIZED", "missing bearer token"))?;
    let token = header
        .strip_prefix("Bearer ")
        .or_else(|| header.strip_prefix("bearer "))
        .map(str::trim)
        .filter(|t| !t.is_empty())
        .ok_or_else(|| {
            Response::error(
                401,
                "E_UNAUTHORIZED",
                "Authorization header must use 'Bearer <token>'",
            )
        })?;
    let hash = hash_token(token);
    let users = state.users.read().unwrap_or_else(|e| e.into_inner());
    users
        .find_by_token_hash(&hash)
        .cloned()
        .ok_or_else(|| Response::error(401, "E_UNAUTHORIZED", "invalid bearer token"))
}

fn route(state: &CenterState, request: &Request) -> Response {
    if request.method == "GET" && request.path == "/api/v1/health" {
        let index = state.index.lock().unwrap_or_else(|e| e.into_inner());
        return Response::json(
            200,
            &json!({
                "ok": true,
                "service": "diagharbor-center",
                "api_version": CENTER_API_VERSION,
                "bundles": index.bundles.len(),
            }),
        );
    }
    let segments: Vec<&str> = request.path.split('/').filter(|s| !s.is_empty()).collect();
    if segments.len() < 3 || segments[0] != "api" || segments[1] != "v1" {
        return Response::error(404, "E_NOT_FOUND", "unknown endpoint");
    }
    let user = match authenticate(state, request) {
        Ok(user) => user,
        Err(response) => return response,
    };
    let rest = &segments[2..];
    match (request.method.as_str(), rest) {
        ("GET", ["me"]) => Response::json(
            200,
            &json!({
                "ok": true,
                "user": { "name": user.name, "role": user.role },
            }),
        ),
        ("GET", ["users"]) => {
            if !user.role.can_admin() {
                return Response::error(403, "E_FORBIDDEN", "admin role required");
            }
            let users = state.users.read().unwrap_or_else(|e| e.into_inner());
            let list: Vec<Value> = users
                .users
                .iter()
                .map(|u| json!({ "name": u.name, "role": u.role }))
                .collect();
            Response::json(200, &json!({ "ok": true, "users": list }))
        }
        ("POST", ["users"]) => {
            if !user.role.can_admin() {
                return Response::error(403, "E_FORBIDDEN", "admin role required");
            }
            create_user(state, &request.body)
        }
        ("DELETE", ["users", name]) => {
            if !user.role.can_admin() {
                return Response::error(403, "E_FORBIDDEN", "admin role required");
            }
            delete_user(state, name)
        }
        ("GET", ["bundles"]) => {
            let bundles = state.list_bundles();
            Response::json(200, &json!({ "ok": true, "bundles": bundles }))
        }
        ("POST", ["bundles"]) => {
            if !user.role.can_write() {
                return Response::error(403, "E_FORBIDDEN", "member or admin role required");
            }
            upload_bundle(state, &user, request)
        }
        ("GET", ["bundles", id]) => match state.find_bundle(id) {
            Some(record) => Response::json(200, &json!({ "ok": true, "bundle": record })),
            None => Response::error(404, "E_NOT_FOUND", format!("bundle '{id}' not found")),
        },
        ("DELETE", ["bundles", id]) => delete_bundle(state, &user, id),
        ("GET", ["bundles", id, "report"]) => report_bundle(state, id, request),
        ("GET", ["bundles", id, "timeline"]) => timeline_bundle(state, id, request),
        ("GET", ["bundles", id, "search"]) => search_bundle(state, id, request),
        ("GET", ["bundles", id, "download"]) => download_bundle(state, id),
        ("POST", ["analyze"]) => analyze_bundles(state, &request.body),
        _ => Response::error(404, "E_NOT_FOUND", "unknown endpoint"),
    }
}

fn parse_json_body(body: &[u8]) -> Result<Value, Response> {
    serde_json::from_slice(body)
        .map_err(|e| Response::error(400, "E_PARSE", format!("invalid JSON body: {e}")))
}

fn valid_user_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

fn create_user(state: &CenterState, body: &[u8]) -> Response {
    let value = match parse_json_body(body) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let name = value
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim();
    if !valid_user_name(name) {
        return Response::error(
            400,
            "E_PARSE",
            "user name must be 1-64 characters of letters, digits, '.', '_' or '-'",
        );
    }
    let role = match value
        .get("role")
        .and_then(Value::as_str)
        .and_then(Role::parse)
    {
        Some(role) => role,
        None => return Response::error(400, "E_PARSE", "role must be admin, member or viewer"),
    };
    let mut users = state.users.write().unwrap_or_else(|e| e.into_inner());
    if users.users.iter().any(|u| u.name == name) {
        return Response::error(409, "E_CONFLICT", format!("user '{name}' already exists"));
    }
    let (token, hash) = new_token();
    users.users.push(User {
        name: name.to_string(),
        role,
        token_sha256: hash,
    });
    if let Err(err) = users.save(&state.config.users_file) {
        users.users.pop();
        return Response::error(500, "E_IO", err.to_string());
    }
    Response::json(
        201,
        &json!({
            "ok": true,
            "user": { "name": name, "role": role },
            "token": token,
        }),
    )
}

fn delete_user(state: &CenterState, name: &str) -> Response {
    let mut users = state.users.write().unwrap_or_else(|e| e.into_inner());
    let Some(existing) = users.users.iter().find(|u| u.name == name).cloned() else {
        return Response::error(404, "E_NOT_FOUND", format!("user '{name}' not found"));
    };
    if existing.role == Role::Admin && users.admin_count() <= 1 {
        return Response::error(409, "E_CONFLICT", "cannot remove the last admin user");
    }
    users.remove(name);
    if let Err(err) = users.save(&state.config.users_file) {
        return Response::error(500, "E_IO", err.to_string());
    }
    Response::json(200, &json!({ "ok": true, "deleted": name }))
}

fn sanitize_bundle_name(raw: Option<&str>) -> String {
    let candidate = raw
        .unwrap_or("bundle.zip")
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or("bundle.zip");
    let cleaned: String = candidate
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '+'))
        .take(128)
        .collect();
    if cleaned.is_empty() || cleaned == "." || cleaned == ".." {
        "bundle.zip".to_string()
    } else {
        cleaned
    }
}

fn record_from_bundle(
    id: &str,
    name: &str,
    sha256: &str,
    size_bytes: u64,
    uploaded_by: &str,
    uploaded_at: DateTime<Utc>,
    bundle: &DiagnosticBundle,
) -> BundleRecord {
    let summary = bundle.summary();
    BundleRecord {
        id: id.to_string(),
        name: name.to_string(),
        sha256: sha256.to_string(),
        size_bytes,
        uploaded_by: uploaded_by.to_string(),
        uploaded_at,
        adapter_id: bundle.metadata.adapter_id.clone(),
        adapter_name: bundle.metadata.adapter_name.clone(),
        host: bundle.host.hostname.value().cloned(),
        title: bundle.metadata.title.clone(),
        finding_count: summary.finding_count,
        critical_finding_count: summary.critical_finding_count,
        error_count: summary.error_count,
        warning_count: summary.warning_count,
        event_count: summary.event_count,
        file_count: summary.file_count,
        parse_status: enum_name(&bundle.metadata.parse_status),
        schema_version: bundle.metadata.schema_version.clone(),
    }
}

fn import_file(path: &Path) -> DiagResult<DiagnosticBundle> {
    import_bundle_with_registry(
        path,
        &ImportOptions::default(),
        &AdapterRegistry::new(),
        |_| {},
    )
}

fn upload_bundle(state: &CenterState, user: &User, request: &Request) -> Response {
    if request.body.is_empty() {
        return Response::error(400, "E_PARSE", "request body is empty");
    }
    if request.body.len() as u64 > state.config.max_bundle_bytes {
        return Response::error(
            413,
            "E_LIMIT",
            format!(
                "bundle exceeds the maximum upload size of {} bytes",
                state.config.max_bundle_bytes
            ),
        );
    }
    let name = sanitize_bundle_name(request.query_get("name"));
    let sha256 = sha256_hex(&request.body);
    let id = format!("bnd-{}", &sha256[..16]);
    if let Some(existing) = state.find_bundle(&id) {
        return Response::json(
            200,
            &json!({ "ok": true, "duplicate": true, "bundle": existing }),
        );
    }
    {
        let index = state.index.lock().unwrap_or_else(|e| e.into_inner());
        if index.bundles.len() >= state.config.max_bundles {
            return Response::error(
                413,
                "E_LIMIT",
                format!(
                    "center holds the maximum of {} bundles",
                    state.config.max_bundles
                ),
            );
        }
    }
    let tmp_path = state.tmp_dir.join(format!("{id}.upload"));
    if let Err(err) = fs::write(&tmp_path, &request.body) {
        return Response::error(500, "E_IO", format!("unable to store upload: {err}"));
    }
    let bundle = match import_file(&tmp_path) {
        Ok(bundle) => bundle,
        Err(err) => {
            let _ = fs::remove_file(&tmp_path);
            return Response::error(422, err.code(), err.to_string());
        }
    };
    let record = record_from_bundle(
        &id,
        &name,
        &sha256,
        request.body.len() as u64,
        &user.name,
        Utc::now(),
        &bundle,
    );
    let bundle_dir = state.bundles_dir.join(&id);
    if let Err(err) = fs::create_dir_all(&bundle_dir) {
        let _ = fs::remove_file(&tmp_path);
        return Response::error(
            500,
            "E_IO",
            format!("unable to create bundle directory: {err}"),
        );
    }
    let final_path = bundle_dir.join("bundle.zip");
    if let Err(err) = fs::rename(&tmp_path, &final_path) {
        let _ = fs::remove_file(&tmp_path);
        return Response::error(500, "E_IO", format!("unable to store bundle: {err}"));
    }
    let mut index = state.index.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(existing) = index.bundles.iter().find(|b| b.id == id).cloned() {
        return Response::json(
            200,
            &json!({ "ok": true, "duplicate": true, "bundle": existing }),
        );
    }
    index.bundles.push(record.clone());
    if let Err(err) = state.persist_index(&index) {
        index.bundles.retain(|b| b.id != id);
        drop(index);
        let _ = fs::remove_dir_all(&bundle_dir);
        return Response::error(500, "E_IO", err.to_string());
    }
    Response::json(
        201,
        &json!({ "ok": true, "duplicate": false, "bundle": record }),
    )
}

fn delete_bundle(state: &CenterState, user: &User, id: &str) -> Response {
    if !user.role.can_write() {
        return Response::error(403, "E_FORBIDDEN", "member or admin role required");
    }
    let mut index = state.index.lock().unwrap_or_else(|e| e.into_inner());
    let Some(position) = index.bundles.iter().position(|b| b.id == id) else {
        return Response::error(404, "E_NOT_FOUND", format!("bundle '{id}' not found"));
    };
    let record = index.bundles[position].clone();
    if !user.role.can_admin() && record.uploaded_by != user.name {
        return Response::error(
            403,
            "E_FORBIDDEN",
            "only the uploader or an admin can delete this bundle",
        );
    }
    index.bundles.remove(position);
    if let Err(err) = state.persist_index(&index) {
        index.bundles.insert(position, record);
        return Response::error(500, "E_IO", err.to_string());
    }
    drop(index);
    let _ = fs::remove_dir_all(state.bundles_dir.join(id));
    Response::json(200, &json!({ "ok": true, "deleted": id }))
}

fn load_bundle_for_request(
    state: &CenterState,
    id: &str,
) -> Result<(BundleRecord, DiagnosticBundle), Response> {
    let record = state
        .find_bundle(id)
        .ok_or_else(|| Response::error(404, "E_NOT_FOUND", format!("bundle '{id}' not found")))?;
    let path = state.bundle_path(id);
    let bundle = import_file(&path).map_err(|err| {
        Response::error(
            500,
            "E_IO",
            format!("stored bundle '{id}' could not be reopened: {err}"),
        )
    })?;
    Ok((record, bundle))
}

fn report_bundle(state: &CenterState, id: &str, request: &Request) -> Response {
    let (_record, bundle) = match load_bundle_for_request(state, id) {
        Ok(value) => value,
        Err(response) => return response,
    };
    let format = request
        .query_get("format")
        .unwrap_or("html")
        .to_ascii_lowercase();
    let redact = !matches!(
        request
            .query_get("redact")
            .map(str::to_ascii_lowercase)
            .as_deref(),
        Some("false") | Some("0") | Some("no")
    );
    let options = ReportOptions {
        redaction: if redact {
            Some(RedactionConfig::default())
        } else {
            None
        },
        ..ReportOptions::default()
    };
    match format.as_str() {
        "html" => match render_html(&bundle, &options) {
            Ok(text) => Response::bytes(200, "text/html; charset=utf-8", text.into_bytes()),
            Err(err) => Response::error(500, err.code(), err.to_string()),
        },
        "markdown" | "md" => match render_markdown(&bundle, &options) {
            Ok(text) => Response::bytes(200, "text/markdown; charset=utf-8", text.into_bytes()),
            Err(err) => Response::error(500, err.code(), err.to_string()),
        },
        "json" => match render_json(&bundle, &options) {
            Ok(text) => Response::bytes(200, "application/json; charset=utf-8", text.into_bytes()),
            Err(err) => Response::error(500, err.code(), err.to_string()),
        },
        other => Response::error(
            400,
            "E_PARSE",
            format!("unknown report format '{other}' (expected html, markdown or json)"),
        ),
    }
}

fn timeline_bundle(state: &CenterState, id: &str, request: &Request) -> Response {
    let (_record, bundle) = match load_bundle_for_request(state, id) {
        Ok(value) => value,
        Err(response) => return response,
    };
    let limit = match parse_limit(request.query_get("limit"), 200, 5000) {
        Ok(limit) => limit,
        Err(response) => return response,
    };
    let query = TimelineQuery {
        max_events: limit,
        ..TimelineQuery::default()
    };
    let timeline = build_timeline(&bundle.events, &query);
    Response::json(
        200,
        &json!({ "ok": true, "bundle_id": id, "timeline": timeline }),
    )
}

fn parse_limit(raw: Option<&str>, default: usize, max: usize) -> Result<usize, Response> {
    match raw {
        None => Ok(default),
        Some(value) => match value.trim().parse::<usize>() {
            Ok(parsed) if parsed > 0 => Ok(parsed.min(max)),
            _ => Err(Response::error(
                400,
                "E_PARSE",
                "limit must be a positive integer",
            )),
        },
    }
}

fn search_bundle(state: &CenterState, id: &str, request: &Request) -> Response {
    if state.find_bundle(id).is_none() {
        return Response::error(404, "E_NOT_FOUND", format!("bundle '{id}' not found"));
    }
    let query = request.query_get("q").unwrap_or("").trim().to_string();
    if query.is_empty() {
        return Response::error(400, "E_PARSE", "search requires a non-empty 'q' parameter");
    }
    let regex = matches!(
        request
            .query_get("regex")
            .map(str::to_ascii_lowercase)
            .as_deref(),
        Some("true") | Some("1") | Some("yes")
    );
    let limit = match parse_limit(request.query_get("limit"), 200, 2000) {
        Ok(limit) => limit,
        Err(response) => return response,
    };
    let path = state.bundle_path(id);
    let reader =
        match diag_archive::open_with_options(&path, &diag_archive::ArchiveOptions::default()) {
            Ok(reader) => reader,
            Err(err) => return Response::error(500, err.code(), err.to_string()),
        };
    let options = SearchOptions {
        regex,
        max_hits: limit,
        ..SearchOptions::default()
    };
    match search_reader(reader.as_ref(), &query, &options) {
        Ok(result) => Response::json(
            200,
            &json!({ "ok": true, "bundle_id": id, "result": result }),
        ),
        Err(err) => Response::error(422, err.code(), err.to_string()),
    }
}

fn download_bundle(state: &CenterState, id: &str) -> Response {
    match state.find_bundle(id) {
        Some(_) => {}
        None => return Response::error(404, "E_NOT_FOUND", format!("bundle '{id}' not found")),
    }
    match fs::read(state.bundle_path(id)) {
        Ok(bytes) => Response::bytes(200, "application/octet-stream", bytes),
        Err(err) => Response::error(500, "E_IO", format!("unable to read bundle: {err}")),
    }
}

fn analyze_bundles(state: &CenterState, body: &[u8]) -> Response {
    let value = match parse_json_body(body) {
        Ok(value) => value,
        Err(response) => return response,
    };
    let ids: Vec<String> = match value.get("bundle_ids").and_then(Value::as_array) {
        Some(items) => items
            .iter()
            .filter_map(Value::as_str)
            .map(str::to_string)
            .collect(),
        None => {
            return Response::error(400, "E_PARSE", "body must contain a 'bundle_ids' array");
        }
    };
    if ids.is_empty() {
        return Response::error(400, "E_PARSE", "'bundle_ids' must not be empty");
    }
    if ids.len() > 32 {
        return Response::error(
            400,
            "E_PARSE",
            "at most 32 bundles can be analyzed together",
        );
    }
    let mut bundles = Vec::with_capacity(ids.len());
    let mut records = Vec::with_capacity(ids.len());
    let mut seen = BTreeMap::new();
    for id in &ids {
        if seen.insert(id.clone(), ()).is_some() {
            return Response::error(400, "E_PARSE", format!("duplicate bundle id '{id}'"));
        }
        match load_bundle_for_request(state, id) {
            Ok((record, bundle)) => {
                records.push(record);
                bundles.push(bundle);
            }
            Err(response) => return response,
        }
    }
    let labels: Vec<Option<String>> = vec![None; bundles.len()];
    let merged = merge_bundles(&bundles, &labels, &MergeOptions::default());
    Response::json(
        200,
        &json!({
            "ok": true,
            "bundles": records,
            "analysis": merged,
        }),
    )
}

// ---------------------------------------------------------------------------
// Client
// ---------------------------------------------------------------------------

/// HTTP client for a diagnostic center. Used by `diag-harbor center ...`.
pub struct CenterClient {
    server: String,
    token: Option<String>,
    agent: ureq::Agent,
}

impl CenterClient {
    /// Create a client for `server` (e.g. `http://127.0.0.1:8787`) with an optional bearer token.
    pub fn new(server: impl Into<String>, token: Option<String>) -> DiagResult<Self> {
        let server = normalize_server_url(&server.into())?;
        let agent = ureq::AgentBuilder::new()
            .timeout_connect(Duration::from_secs(15))
            .timeout(Duration::from_secs(300))
            .build();
        Ok(Self {
            server,
            token,
            agent,
        })
    }

    /// Base URL the client talks to.
    pub fn server(&self) -> &str {
        &self.server
    }

    fn request(
        &self,
        method: &str,
        path: &str,
        body: Option<Vec<u8>>,
        content_type: Option<&str>,
    ) -> DiagResult<ureq::Response> {
        let url = format!("{}{}", self.server, path);
        let mut request = self
            .agent
            .request(method, &url)
            .set(
                "User-Agent",
                &format!("diagharbor/{}", diag_core::APP_VERSION),
            )
            .set("Accept", "application/json");
        if let Some(token) = &self.token {
            request = request.set("Authorization", &format!("Bearer {token}"));
        }
        let result = match body {
            Some(bytes) => {
                if let Some(content_type) = content_type {
                    request = request.set("Content-Type", content_type);
                }
                request.send_bytes(&bytes)
            }
            None => request.call(),
        };
        result.map_err(|err| map_client_error(&url, err))
    }

    fn request_json(&self, method: &str, path: &str, body: Option<&Value>) -> DiagResult<Value> {
        let bytes = body.map(|value| serde_json::to_vec(value).unwrap_or_default());
        let response = self.request(method, path, bytes, Some("application/json"))?;
        let text = response
            .into_string()
            .map_err(|e| DiagError::Other(format!("unable to read center response: {e}")))?;
        serde_json::from_str(&text)
            .map_err(|e| DiagError::Other(format!("center returned invalid JSON: {e}")))
    }

    /// `GET /api/v1/health` (no authentication required).
    pub fn health(&self) -> DiagResult<Value> {
        self.request_json("GET", "/api/v1/health", None)
    }

    /// `GET /api/v1/me`.
    pub fn me(&self) -> DiagResult<Value> {
        self.request_json("GET", "/api/v1/me", None)
    }

    /// `GET /api/v1/bundles`.
    pub fn list(&self) -> DiagResult<Value> {
        self.request_json("GET", "/api/v1/bundles", None)
    }

    /// `GET /api/v1/bundles/{id}`.
    pub fn show(&self, id: &str) -> DiagResult<Value> {
        self.request_json(
            "GET",
            &format!("/api/v1/bundles/{}", encode_segment(id)),
            None,
        )
    }

    /// `POST /api/v1/bundles?name=...` with the raw archive bytes.
    pub fn push(&self, path: &Path, name: Option<&str>) -> DiagResult<Value> {
        let bytes = fs::read(path)
            .map_err(|e| DiagError::Io(format!("unable to read {}: {e}", path.display())))?;
        let name = name
            .map(str::to_string)
            .or_else(|| path.file_name().map(|n| n.to_string_lossy().into_owned()))
            .unwrap_or_else(|| "bundle.zip".to_string());
        let path_and_query = format!("/api/v1/bundles?name={}", encode_segment(&name));
        let response = self.request(
            "POST",
            &path_and_query,
            Some(bytes),
            Some("application/octet-stream"),
        )?;
        let text = response
            .into_string()
            .map_err(|e| DiagError::Other(format!("unable to read center response: {e}")))?;
        serde_json::from_str(&text)
            .map_err(|e| DiagError::Other(format!("center returned invalid JSON: {e}")))
    }

    /// `DELETE /api/v1/bundles/{id}`.
    pub fn delete(&self, id: &str) -> DiagResult<Value> {
        self.request_json(
            "DELETE",
            &format!("/api/v1/bundles/{}", encode_segment(id)),
            None,
        )
    }

    /// `GET /api/v1/bundles/{id}/report?format=...&redact=...`.
    pub fn report(&self, id: &str, format: &str, redact: bool) -> DiagResult<String> {
        let path = format!(
            "/api/v1/bundles/{}/report?format={}&redact={}",
            encode_segment(id),
            encode_segment(format),
            if redact { "true" } else { "false" }
        );
        let response = self.request("GET", &path, None, None)?;
        response
            .into_string()
            .map_err(|e| DiagError::Other(format!("unable to read report: {e}")))
    }

    /// `GET /api/v1/bundles/{id}/timeline?limit=...`.
    pub fn timeline(&self, id: &str, limit: Option<usize>) -> DiagResult<Value> {
        let path = match limit {
            Some(limit) => format!(
                "/api/v1/bundles/{}/timeline?limit={limit}",
                encode_segment(id)
            ),
            None => format!("/api/v1/bundles/{}/timeline", encode_segment(id)),
        };
        self.request_json("GET", &path, None)
    }

    /// `GET /api/v1/bundles/{id}/search?q=...&regex=...&limit=...`.
    pub fn search(
        &self,
        id: &str,
        query: &str,
        regex: bool,
        limit: Option<usize>,
    ) -> DiagResult<Value> {
        let mut path = format!(
            "/api/v1/bundles/{}/search?q={}&regex={}",
            encode_segment(id),
            encode_segment(query),
            if regex { "true" } else { "false" }
        );
        if let Some(limit) = limit {
            path.push_str(&format!("&limit={limit}"));
        }
        self.request_json("GET", &path, None)
    }

    /// `GET /api/v1/bundles/{id}/download`.
    pub fn download(&self, id: &str) -> DiagResult<Vec<u8>> {
        let response = self.request(
            "GET",
            &format!("/api/v1/bundles/{}/download", encode_segment(id)),
            None,
            None,
        )?;
        let mut bytes = Vec::new();
        response
            .into_reader()
            .read_to_end(&mut bytes)
            .map_err(|e| DiagError::Other(format!("unable to read bundle download: {e}")))?;
        Ok(bytes)
    }

    /// `POST /api/v1/analyze` with the given bundle ids.
    pub fn analyze(&self, ids: &[String]) -> DiagResult<Value> {
        self.request_json(
            "POST",
            "/api/v1/analyze",
            Some(&json!({ "bundle_ids": ids })),
        )
    }

    /// `GET /api/v1/users` (admin only).
    pub fn users(&self) -> DiagResult<Value> {
        self.request_json("GET", "/api/v1/users", None)
    }

    /// `POST /api/v1/users` (admin only). Returns the new user and its token (shown once).
    pub fn create_user(&self, name: &str, role: Role) -> DiagResult<Value> {
        self.request_json(
            "POST",
            "/api/v1/users",
            Some(&json!({ "name": name, "role": role })),
        )
    }

    /// `DELETE /api/v1/users/{name}` (admin only).
    pub fn delete_user(&self, name: &str) -> DiagResult<Value> {
        self.request_json(
            "DELETE",
            &format!("/api/v1/users/{}", encode_segment(name)),
            None,
        )
    }
}

fn normalize_server_url(raw: &str) -> DiagResult<String> {
    let trimmed = raw.trim().trim_end_matches('/');
    let rest = trimmed
        .strip_prefix("http://")
        .or_else(|| trimmed.strip_prefix("https://"));
    match rest {
        Some(host)
            if !host.is_empty()
                && !trimmed.chars().any(|c| c.is_whitespace() || c.is_control()) =>
        {
            Ok(trimmed.to_string())
        }
        _ => Err(DiagError::Parse(format!(
            "center server URL must be an http:// or https:// URL, got '{raw}'"
        ))),
    }
}

fn encode_segment(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                out.push(byte as char)
            }
            other => out.push_str(&format!("%{other:02X}")),
        }
    }
    out
}

fn map_client_error(url: &str, err: ureq::Error) -> DiagError {
    match err {
        ureq::Error::Status(code, response) => {
            let text = response.into_string().unwrap_or_default();
            let (server_code, message) = match serde_json::from_str::<Value>(&text) {
                Ok(value) => (
                    value["error"]["code"].as_str().unwrap_or("").to_string(),
                    value["error"]["message"].as_str().unwrap_or("").to_string(),
                ),
                Err(_) => (String::new(), text.trim().chars().take(400).collect()),
            };
            let detail = if message.is_empty() {
                format!("center returned HTTP {code} for {url}")
            } else if server_code.is_empty() {
                format!("center returned HTTP {code}: {message}")
            } else {
                format!("center returned HTTP {code} ({server_code}): {message}")
            };
            match code {
                401 | 403 => DiagError::Other(detail),
                404 => DiagError::NotFound(detail),
                400 | 409 | 422 => DiagError::Parse(detail),
                413 => DiagError::LimitExceeded(detail),
                _ => DiagError::Other(detail),
            }
        }
        ureq::Error::Transport(transport) => {
            DiagError::Other(format!("center request to {url} failed: {transport}"))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roles_and_names() {
        assert_eq!(Role::parse("Admin"), Some(Role::Admin));
        assert_eq!(Role::parse("member"), Some(Role::Member));
        assert_eq!(Role::parse("viewer"), Some(Role::Viewer));
        assert_eq!(Role::parse("root"), None);
        assert!(Role::Admin.can_admin());
        assert!(Role::Member.can_write());
        assert!(!Role::Member.can_admin());
        assert!(!Role::Viewer.can_write());
        assert_eq!(Role::Viewer.as_str(), "viewer");
        assert_eq!(serde_json::to_value(Role::Member).unwrap(), json!("member"));
    }

    #[test]
    fn users_file_round_trip_and_lookup() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nested/users.json");
        let mut users = UsersFile::load(&path).unwrap();
        assert!(users.users.is_empty());
        let (token, hash) = new_token();
        assert_eq!(token.len(), 64);
        assert_eq!(hash, hash_token(&token));
        assert!(!users.upsert(User {
            name: "alice".into(),
            role: Role::Admin,
            token_sha256: hash.clone(),
        }));
        assert!(users.find_by_token_hash(&hash).is_some());
        assert!(users.find_by_token_hash(&hash_token("other")).is_none());
        assert_eq!(users.admin_count(), 1);
        users.save(&path).unwrap();
        let loaded = UsersFile::load(&path).unwrap();
        assert_eq!(loaded.users.len(), 1);
        assert_eq!(loaded.users[0].name, "alice");
        // Upsert replaces an existing user.
        assert!(users.upsert(User {
            name: "alice".into(),
            role: Role::Viewer,
            token_sha256: hash.clone(),
        }));
        assert_eq!(users.users.len(), 1);
        assert_eq!(users.users[0].role, Role::Viewer);
        assert_eq!(users.admin_count(), 0);
        assert_eq!(users.remove("alice").unwrap().name, "alice");
        assert!(users.remove("alice").is_none());
    }

    #[test]
    fn query_and_segment_helpers() {
        assert_eq!(percent_decode("a%2Fb+c"), "a/b c");
        assert_eq!(percent_decode("100%"), "100%");
        let q = parse_query("name=my+bundle.zip&flag&x=%41");
        assert_eq!(q[0], ("name".into(), "my bundle.zip".into()));
        assert_eq!(q[1], ("flag".into(), "".into()));
        assert_eq!(q[2], ("x".into(), "A".into()));
        assert_eq!(encode_segment("a b/c"), "a%20b%2Fc");
        assert_eq!(sanitize_bundle_name(Some("../evil/../x.zip")), "x.zip");
        assert_eq!(sanitize_bundle_name(Some("..")), "bundle.zip");
        assert_eq!(sanitize_bundle_name(None), "bundle.zip");
        assert_eq!(
            normalize_server_url("http://127.0.0.1:8787/").unwrap(),
            "http://127.0.0.1:8787"
        );
        assert!(normalize_server_url("ftp://x").is_err());
    }

    #[test]
    fn parses_limits() {
        assert_eq!(parse_limit(None, 10, 100).unwrap(), 10);
        assert_eq!(parse_limit(Some("500"), 10, 100).unwrap(), 100);
        assert!(parse_limit(Some("0"), 10, 100).is_err());
        assert!(parse_limit(Some("abc"), 10, 100).is_err());
    }
}
