//! DiagHarbor desktop backend.
//!
//! Every command delegates to the shared core crates; this crate only holds
//! Tauri state, request DTOs and presentation glue. Nothing is uploaded and no
//! bundle content is ever executed.

use chrono::{DateTime, Utc};
use diag_adapter_wasm::{WasmAdapter, WasmPlugin, WasmPluginLimits};
use diag_adapters::collect::SUPPORTED_COLLECTION_SCHEMA;
use diag_adapters::devdiag::SUPPORTED_CAPSULE_SCHEMA;
use diag_adapters::repropack::SUPPORTED_REPROPACK_SCHEMA;
use diag_adapters::{
    import_bundle_with_registry, AdapterRegistry, DiagnosticAdapter, ImportOptions, ImportProgress,
};
use diag_archive::{
    open_nested_entry, open_with_options, ArchiveEntry, ArchiveLimits, ArchiveOptions,
    ArchiveReader, EntryKind, MAX_RANGE_LENGTH,
};
use diag_core::{
    i18n::{self, Lang},
    DiagError, DiagResult, DiagnosticBundle, EventKind, FileRecord, Severity, APP_NAME,
    APP_VERSION,
};
use diag_diff::{diff_bundles_with_options, BundleDiff, DiffOptions};
use diag_evidence::{
    generate_keypair, generate_manifest as core_generate_manifest, generate_protected_keypair,
    key_id_for_public_key, read_signing_key_file, read_signing_key_file_with_passphrase,
    sign_manifest_bytes, signing_key_file_is_encrypted, verify_manifest_json,
    verify_manifest_json_signed, write_manifest as core_write_manifest, write_signature,
    write_signing_key_file, EvidenceManifest, ManifestSignature, VerificationReport,
};
use diag_merge::{merge_bundles as core_merge_bundles, MergeOptions, MergedTimeline};
use diag_notebook::{
    run_notebook as core_run_notebook, NotebookQuery, NotebookResult, NotebookRunOptions,
};
use diag_parser::{decode_text, is_probably_binary, parse_json, parse_toml, parse_yaml};
use diag_redact::{redact_text, CustomRule, RedactionCategory, RedactionConfig, RedactionResult};
use diag_report::{
    render_html, render_json, render_markdown, ReportBranding, ReportOptions, ReportTemplate,
};
use diag_search::{
    search_paths as core_search_paths, search_reader, PathMatch, SearchOptions, SearchResult,
};
use diag_store::{NotebookRecord, ReportRecord, SourceCheck, Store, StoredBundle};
use diag_timeline::{build_timeline, context_around, ContextWindow, Timeline, TimelineQuery};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::{Arc, Mutex};
use tauri::{AppHandle, Emitter, Manager, State};

const MAX_MANIFEST_FILE_BYTES: u64 = 16 * 1024 * 1024;
const MAX_CHUNK_BYTES: usize = 256 * 1024;
const MAX_FORMAT_BYTES: u64 = 512 * 1024;
const MAX_SETTING_VALUE_BYTES: usize = 16 * 1024;
const DEFAULT_SEARCH_HITS: usize = 500;
const MAX_SEARCH_HITS: usize = 10_000;
/// Prefix for locally pinned ("trusted") Ed25519 public keys stored in settings.
/// This is a user-managed local pin list, not a PKI.
const TRUSTED_KEY_PREFIX: &str = "trusted_key:";
/// Prefix for persisted WASM plugin records stored in settings. Records hold
/// the module path, SHA-256 and optional detached signature info (never module
/// bytes or passphrases), so explicitly loaded plugins are reloaded at startup.
const WASM_PLUGIN_PREFIX: &str = "wasm_plugin:";

// ---------------------------------------------------------------------------
// State and errors
// ---------------------------------------------------------------------------

/// Presentation language selected by the frontend (`set_language`). Stored in
/// a process-wide atomic because Tauri commands run on several worker threads.
/// The canonical IR and database rows are never rewritten; only DTOs, error
/// messages and derived copy are localized when they cross the IPC boundary.
static BACKEND_LANG: AtomicU8 = AtomicU8::new(0);

fn current_lang() -> Lang {
    match BACKEND_LANG.load(Ordering::Relaxed) {
        1 => Lang::ZhCn,
        _ => Lang::En,
    }
}

fn set_current_lang(lang: Lang) {
    BACKEND_LANG.store(
        match lang {
            Lang::En => 0,
            Lang::ZhCn => 1,
        },
        Ordering::Relaxed,
    );
}

pub struct LoadedPlugin {
    adapter: Arc<WasmAdapter>,
    source_path: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredPluginRecord {
    id: String,
    path: String,
    sha256: String,
    #[serde(default)]
    signature_path: Option<String>,
    #[serde(default)]
    public_key: Option<String>,
}

pub struct AppState {
    store: Mutex<Store>,
    data_dir: PathBuf,
    reports_dir: PathBuf,
    db_path: PathBuf,
    cancels: Mutex<HashMap<String, Arc<AtomicBool>>>,
    plugins: Mutex<Vec<LoadedPlugin>>,
    /// Archive passphrases supplied at import, kept in memory for this app
    /// session only (never written to disk or logs) so encrypted bundle
    /// sources can be reopened for previews, search and nested inspection.
    archive_passphrases: Mutex<HashMap<String, String>>,
}

impl AppState {
    fn with_store<T>(&self, f: impl FnOnce(&Store) -> DiagResult<T>) -> ApiResult<T> {
        let guard = self
            .store
            .lock()
            .map_err(|_| ApiError::new("E_DATABASE", "application store lock was poisoned"))?;
        f(&guard).map_err(ApiError::from)
    }

    /// Built-in adapters plus every loaded WASM plugin. Each import gets a fresh
    /// registry; plugins themselves stay loaded (shared) across imports.
    fn registry(&self) -> ApiResult<AdapterRegistry> {
        let mut registry = AdapterRegistry::new();
        let plugins = self
            .plugins
            .lock()
            .map_err(|_| ApiError::new("E_OTHER", "plugin registry lock was poisoned"))?;
        for entry in plugins.iter() {
            let shared: Arc<dyn DiagnosticAdapter> = entry.adapter.clone();
            registry.register_shared(shared);
        }
        Ok(registry)
    }

    fn plugin_dtos(&self) -> ApiResult<Vec<AdapterDto>> {
        let plugins = self
            .plugins
            .lock()
            .map_err(|_| ApiError::new("E_OTHER", "plugin registry lock was poisoned"))?;
        Ok(plugins
            .iter()
            .map(|entry| {
                let info = entry.adapter.plugin().info();
                AdapterDto {
                    id: info.id.clone(),
                    name: info.name.clone(),
                    version: info.version.clone(),
                    status: info.status.as_str().to_string(),
                    supported_versions: info.supported_versions.clone(),
                    source_reference: if info.source_reference.is_empty() {
                        "WASM plugin (ABI v1, wasmi sandbox)".to_string()
                    } else {
                        info.source_reference.clone()
                    },
                    source: "wasm".to_string(),
                    sha256: Some(entry.adapter.plugin().sha256().to_string()),
                    source_path: Some(entry.source_path.clone()),
                }
            })
            .collect())
    }

    fn source_path(&self, bundle_id: &str) -> ApiResult<String> {
        self.with_store(|s| s.get_bundle_source_path(bundle_id))?
            .ok_or_else(|| {
                ApiError::new("E_NOT_FOUND", format!("bundle '{bundle_id}' was not found"))
            })
    }

    fn load_bundle(&self, bundle_id: &str) -> ApiResult<DiagnosticBundle> {
        self.with_store(|s| s.get_bundle(bundle_id))?
            .ok_or_else(|| {
                ApiError::new("E_NOT_FOUND", format!("bundle '{bundle_id}' was not found"))
            })
    }

    fn archive_options(&self, bundle_id: &str, limits: ArchiveLimits) -> ApiResult<ArchiveOptions> {
        let options = ArchiveOptions::new(limits);
        let passphrases = self.archive_passphrases.lock().map_err(|_| {
            ApiError::new("E_OTHER", "archive passphrase registry lock was poisoned")
        })?;
        Ok(match passphrases.get(bundle_id) {
            Some(passphrase) => options.with_passphrase(passphrase.clone()),
            None => options,
        })
    }

    fn open_bundle_reader(&self, bundle_id: &str) -> ApiResult<Box<dyn ArchiveReader>> {
        let source = self.source_path(bundle_id)?;
        let options = self.archive_options(bundle_id, ArchiveLimits::default())?;
        open_with_options(&source, &options).map_err(ApiError::from)
    }
}

#[derive(Debug, Clone)]
pub struct ApiError {
    pub code: String,
    pub message: String,
}

impl ApiError {
    fn new(code: &str, message: impl Into<String>) -> Self {
        Self {
            code: code.to_string(),
            message: message.into(),
        }
    }
}

impl Serialize for ApiError {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        use serde::ser::SerializeStruct;
        let mut state = serializer.serialize_struct("ApiError", 2)?;
        state.serialize_field("code", &self.code)?;
        // Messages created with `ApiError::new` are authored in English; known
        // ones are translated here using the active UI language. Messages from
        // `DiagError` are already localized at conversion time, and unknown
        // strings pass through unchanged.
        state.serialize_field(
            "message",
            &i18n::localize_text(current_lang(), &self.message),
        )?;
        state.end()
    }
}

impl From<DiagError> for ApiError {
    fn from(err: DiagError) -> Self {
        Self {
            code: err.code().to_string(),
            message: err.localized(current_lang()),
        }
    }
}

impl From<std::io::Error> for ApiError {
    fn from(err: std::io::Error) -> Self {
        Self::new("E_IO", err.to_string())
    }
}

type ApiResult<T> = Result<T, ApiError>;

// ---------------------------------------------------------------------------
// DTOs
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize)]
pub struct AppInfo {
    pub name: String,
    pub version: String,
    pub data_dir: String,
    pub reports_dir: String,
    pub db_path: String,
    pub platform: String,
    pub offline: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct AdapterDto {
    pub id: String,
    pub name: String,
    pub version: String,
    pub status: String,
    pub supported_versions: Vec<String>,
    pub source_reference: String,
    /// `builtin` or `wasm`.
    pub source: String,
    /// SHA-256 of the `.wasm` module (plugins only).
    pub sha256: Option<String>,
    /// File the plugin was loaded from (plugins only).
    pub source_path: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DashboardStats {
    pub bundle_count: usize,
    pub total_events: usize,
    pub total_errors: usize,
    pub total_warnings: usize,
    pub total_findings: usize,
    pub total_critical_findings: usize,
    pub total_files: usize,
    pub total_size_bytes: u64,
    pub report_count: usize,
    pub adapters_used: Vec<String>,
    pub latest_import_at: Option<DateTime<Utc>>,
    pub storage_bytes: u64,
    pub data_dir: String,
    pub reports_dir: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ImportProgressEvent {
    pub job_id: String,
    pub stage: String,
    pub percent: u8,
    pub message: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ExplorerEntry {
    pub path: String,
    pub kind: String,
    pub size: u64,
    pub compressed_size: Option<u64>,
    pub modified: Option<DateTime<Utc>>,
    pub modified_raw: Option<String>,
    pub sha256: Option<String>,
    pub category: Option<String>,
    pub parse_status: Option<String>,
    pub is_nested_archive: bool,
    pub encoding: Option<String>,
    pub had_encoding_errors: Option<bool>,
    pub log_event_count: Option<usize>,
    pub trust_state: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct FileChunk {
    pub path: String,
    pub offset: u64,
    pub total_size: u64,
    pub returned_bytes: usize,
    pub next_offset: u64,
    pub eof: bool,
    pub is_binary: bool,
    pub encoding: String,
    pub had_encoding_errors: bool,
    pub text: String,
    pub hex_preview: String,
    pub sha256: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct FormattedFile {
    pub path: String,
    pub format: String,
    pub content: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SearchRequest {
    pub query: String,
    #[serde(default)]
    pub regex: bool,
    #[serde(default)]
    pub case_sensitive: bool,
    #[serde(default = "default_context")]
    pub context_lines: usize,
    #[serde(default = "default_max_hits")]
    pub max_hits: usize,
    #[serde(default)]
    pub path_filter: Option<String>,
    #[serde(default)]
    pub extensions: Vec<String>,
}

fn default_context() -> usize {
    2
}

fn default_max_hits() -> usize {
    DEFAULT_SEARCH_HITS
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TimelineRequest {
    #[serde(default)]
    pub from: Option<String>,
    #[serde(default)]
    pub to: Option<String>,
    #[serde(default)]
    pub kinds: Vec<String>,
    #[serde(default)]
    pub severities: Vec<String>,
    #[serde(default)]
    pub source_filter: Option<String>,
    #[serde(default)]
    pub text_filter: Option<String>,
    #[serde(default = "default_timeline_max")]
    pub max_events: usize,
}

fn default_timeline_max() -> usize {
    5_000
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RedactionConfigDto {
    #[serde(default)]
    pub enabled_categories: Vec<String>,
    #[serde(default)]
    pub custom_rules: Vec<CustomRule>,
    #[serde(default)]
    pub whitelist: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RedactionPreviewRequest {
    pub text: String,
    pub config: RedactionConfigDto,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExportReportRequest {
    pub bundle_id: String,
    /// `html`, `markdown` or `json`.
    pub format: String,
    #[serde(default)]
    pub title: Option<String>,
    /// Always applied; an empty category list with no custom rules means "no redaction".
    #[serde(default)]
    pub redaction: Option<RedactionConfigDto>,
    #[serde(default)]
    pub diff_with: Option<String>,
    #[serde(default)]
    pub manifest_path: Option<String>,
    #[serde(default)]
    pub output_path: Option<String>,
    #[serde(default)]
    pub force: bool,
    /// `standard`, `executive` or `minimal`.
    #[serde(default)]
    pub template: Option<String>,
    #[serde(default)]
    pub organization: Option<String>,
    #[serde(default)]
    pub footer: Option<String>,
    #[serde(default)]
    pub accent_color: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ExportResult {
    pub record: ReportRecord,
    pub content: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SigningKeySummary {
    pub key_id: String,
    pub public_key: String,
    pub key_file: String,
    pub encrypted: bool,
    pub warning: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct SignManifestRequest {
    pub manifest_path: String,
    pub key_path: String,
    #[serde(default)]
    pub passphrase: Option<String>,
    #[serde(default)]
    pub signature_path: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct TrustedKey {
    pub public_key: String,
    pub key_id: String,
    pub label: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct NestedCandidate {
    pub path: String,
    pub kind: String,
    pub size: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct NestedEntryDto {
    pub path: String,
    pub kind: String,
    pub size: u64,
    pub compressed_size: Option<u64>,
    pub is_nested_archive: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct NestedLimitsDto {
    pub max_nested_depth: u8,
    pub max_total_uncompressed: u64,
    pub max_entry_size: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct NestedFilePreview {
    pub path: String,
    pub size: u64,
    pub returned_bytes: usize,
    pub truncated: bool,
    pub valid_utf8: bool,
    pub text: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct NestedArchiveView {
    pub entry_path: String,
    pub format: String,
    pub depth: u8,
    pub entry_count: usize,
    pub total_uncompressed_bytes: u64,
    pub entries: Vec<NestedEntryDto>,
    pub limits: NestedLimitsDto,
    pub file: Option<NestedFilePreview>,
    pub note: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NestedInspectRequest {
    pub bundle_id: String,
    pub entry_path: String,
    #[serde(default)]
    pub file: Option<String>,
    #[serde(default)]
    pub max_bytes: Option<usize>,
    #[serde(default)]
    pub max_depth: Option<u8>,
    #[serde(default)]
    pub max_total_bytes: Option<u64>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MergeRequest {
    pub bundle_ids: Vec<String>,
    #[serde(default)]
    pub labels: Vec<String>,
    #[serde(default)]
    pub window: Option<String>,
    #[serde(default)]
    pub limit: Option<usize>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SaveNotebookRequest {
    /// Existing notebook id for an update; `None` creates a new notebook.
    #[serde(default)]
    pub id: Option<String>,
    pub name: String,
    #[serde(default)]
    pub description: Option<String>,
    pub query: NotebookQuery,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RunNotebookRequest {
    /// Notebook id or exact name.
    pub notebook: String,
    pub bundle_id: String,
    #[serde(default)]
    pub max_hits: Option<usize>,
    #[serde(default)]
    pub max_events: Option<usize>,
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn parse_utc(s: &str) -> ApiResult<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(s)
        .map(|t| t.with_timezone(&Utc))
        .map_err(|e| ApiError::new("E_PARSE", format!("invalid RFC 3339 timestamp '{s}': {e}")))
}

fn parse_category(name: &str) -> ApiResult<RedactionCategory> {
    RedactionCategory::all_builtin()
        .into_iter()
        .find(|c| c.as_str() == name)
        .ok_or_else(|| ApiError::new("E_PARSE", format!("unknown redaction category '{name}'")))
}

fn to_redaction_config(dto: &RedactionConfigDto) -> ApiResult<RedactionConfig> {
    let mut categories = std::collections::BTreeSet::new();
    for name in &dto.enabled_categories {
        categories.insert(parse_category(name)?);
    }
    Ok(RedactionConfig {
        builtin_categories: categories,
        custom_rules: dto.custom_rules.clone(),
        whitelist: dto.whitelist.clone(),
    })
}

fn read_manifest_file(path: &Path) -> ApiResult<String> {
    let meta = std::fs::metadata(path).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            ApiError::new(
                "E_NOT_FOUND",
                format!("manifest not found: {}", path.display()),
            )
        } else {
            ApiError::new("E_IO", format!("{}: {e}", path.display()))
        }
    })?;
    if meta.len() > MAX_MANIFEST_FILE_BYTES {
        return Err(ApiError::new(
            "E_LIMIT",
            format!(
                "manifest file is {} bytes, limit is {} bytes",
                meta.len(),
                MAX_MANIFEST_FILE_BYTES
            ),
        ));
    }
    Ok(std::fs::read_to_string(path)?)
}

fn same_file(a: &Path, b: &Path) -> bool {
    let canon = |p: &Path| -> Option<PathBuf> {
        if p.exists() {
            return std::fs::canonicalize(p).ok();
        }
        let parent = p
            .parent()
            .filter(|x| !x.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let name = p.file_name()?;
        std::fs::canonicalize(parent).ok().map(|c| c.join(name))
    };
    match (canon(a), canon(b)) {
        (Some(x), Some(y)) => x == y,
        _ => false,
    }
}

fn write_text_file(path: &Path, content: &str, force: bool, protected: &[&Path]) -> ApiResult<()> {
    for p in protected {
        if same_file(path, p) {
            return Err(ApiError::new(
                "E_EXPORT",
                format!("refusing to write output over input file {}", p.display()),
            ));
        }
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true);
    if force {
        opts.create(true).truncate(true);
    } else {
        opts.create_new(true);
    }
    let mut file = opts.open(path).map_err(|e| {
        if e.kind() == std::io::ErrorKind::AlreadyExists {
            ApiError::new(
                "E_EXPORT",
                format!(
                    "refusing to overwrite existing file {} (enable overwrite to replace it)",
                    path.display()
                ),
            )
        } else {
            ApiError::new("E_IO", format!("{}: {e}", path.display()))
        }
    })?;
    file.write_all(content.as_bytes())?;
    Ok(())
}

/// Parse a correlation window such as `30s`, `5m`, `1h` or plain seconds.
fn parse_duration_seconds(raw: &str) -> ApiResult<u64> {
    let text = raw.trim().to_ascii_lowercase();
    if text.is_empty() {
        return Err(ApiError::new("E_PARSE", "empty duration"));
    }
    if text.ends_with("ms") {
        return Err(ApiError::new(
            "E_PARSE",
            "millisecond windows are not supported; use seconds (s), minutes (m) or hours (h)",
        ));
    }
    let (digits, multiplier) = if let Some(v) = text.strip_suffix('s') {
        (v, 1u64)
    } else if let Some(v) = text.strip_suffix('m') {
        (v, 60u64)
    } else if let Some(v) = text.strip_suffix('h') {
        (v, 3600u64)
    } else {
        (text.as_str(), 1u64)
    };
    let value: u64 = digits.trim().parse().map_err(|_| {
        ApiError::new(
            "E_PARSE",
            format!("invalid duration '{raw}' (examples: 30s, 5m, 1h, 0s)"),
        )
    })?;
    value
        .checked_mul(multiplier)
        .ok_or_else(|| ApiError::new("E_PARSE", format!("duration '{raw}' is too large")))
}

/// Accept either a hex public key or a path to a JSON file with a `public_key`
/// field (such as a `keygen` key file or a signature file).
fn resolve_public_key(value: Option<&str>) -> ApiResult<Option<String>> {
    let Some(raw) = value.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    let path = Path::new(raw);
    if path.is_file() {
        let text = read_manifest_file(path)?;
        let parsed: serde_json::Value = serde_json::from_str(&text).map_err(|e| {
            ApiError::new("E_PARSE", format!("public key file is not valid JSON: {e}"))
        })?;
        let key = parsed
            .get("public_key")
            .and_then(|v| v.as_str())
            .ok_or_else(|| {
                ApiError::new(
                    "E_PARSE",
                    format!("{} does not contain a public_key field", path.display()),
                )
            })?;
        return Ok(Some(key.trim().to_string()));
    }
    Ok(Some(raw.to_string()))
}

fn normalize_public_key_hex(value: &str) -> DiagResult<String> {
    let trimmed = value.trim();
    let stripped = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    let normalized = stripped.to_ascii_lowercase();
    if normalized.len() != 64 || !normalized.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(DiagError::Parse(
            "public key must be a 64-character hex Ed25519 public key".into(),
        ));
    }
    Ok(normalized)
}

fn trusted_key_id(public_key_hex: &str) -> String {
    key_id_for_public_key(&hex::decode(public_key_hex).unwrap_or_default())
}

/// Number of leading bytes of a UTF-8 buffer that form complete characters.
fn complete_utf8_len(bytes: &[u8]) -> usize {
    let len = bytes.len();
    if len == 0 {
        return 0;
    }
    let max_back = len.min(4);
    for back in 1..=max_back {
        let b = bytes[len - back];
        if b & 0b1100_0000 == 0b1000_0000 {
            continue; // continuation byte, keep walking back
        }
        let expected = if b & 0x80 == 0 {
            1
        } else if b & 0xE0 == 0xC0 {
            2
        } else if b & 0xF0 == 0xE0 {
            3
        } else if b & 0xF8 == 0xF0 {
            4
        } else {
            1
        };
        if back < expected {
            return len - back;
        }
        break;
    }
    len
}

fn hex_dump(bytes: &[u8]) -> String {
    let mut out = String::new();
    for (i, chunk) in bytes.chunks(16).enumerate() {
        out.push_str(&format!("{:08x}  ", i * 16));
        for (j, b) in chunk.iter().enumerate() {
            out.push_str(&format!("{b:02x} "));
            if j == 7 {
                out.push(' ');
            }
        }
        for _ in chunk.len()..16 {
            out.push_str("   ");
        }
        out.push(' ');
        for b in chunk {
            let c = *b;
            out.push(if (0x20..0x7f).contains(&c) {
                c as char
            } else {
                '.'
            });
        }
        out.push('\n');
    }
    out
}

fn entry_dto(
    entry: &ArchiveEntry,
    files: &HashMap<&str, &FileRecord>,
    bundle: &DiagnosticBundle,
) -> ExplorerEntry {
    let file = files.get(entry.path.as_str()).copied();
    let log = bundle.logs.iter().find(|l| l.path == entry.path);
    ExplorerEntry {
        path: entry.path.clone(),
        kind: entry.kind.as_str().to_string(),
        size: entry.size,
        compressed_size: entry.compressed_size,
        modified: entry.modified,
        modified_raw: entry.modified_raw.clone(),
        sha256: file.and_then(|f| f.sha256.clone()),
        category: file.map(|f| f.category.as_str().to_string()),
        parse_status: file.map(|f| format!("{:?}", f.parse_status).to_lowercase()),
        is_nested_archive: entry.is_nested_archive,
        encoding: log.map(|l| l.encoding.clone()),
        had_encoding_errors: log.map(|l| l.had_encoding_errors),
        log_event_count: log.map(|l| l.event_count),
        trust_state: file.map(|f| format!("{:?}", f.trust_state).to_lowercase()),
    }
}

// ---------------------------------------------------------------------------
// Commands: application, adapters, dashboard
// ---------------------------------------------------------------------------

#[tauri::command]
fn get_app_info(state: State<'_, AppState>) -> AppInfo {
    AppInfo {
        name: APP_NAME.to_string(),
        version: APP_VERSION.to_string(),
        data_dir: state.data_dir.to_string_lossy().into_owned(),
        reports_dir: state.reports_dir.to_string_lossy().into_owned(),
        db_path: state.db_path.to_string_lossy().into_owned(),
        platform: format!("{} {}", std::env::consts::OS, std::env::consts::ARCH),
        offline: true,
    }
}

/// Set the language used for backend-authored DTO copy and error messages.
/// The frontend calls this before its first data command and whenever the
/// user switches languages. Stored data remains canonical English.
#[tauri::command]
fn set_language(language: String) -> ApiResult<()> {
    let lang = Lang::parse(&language)
        .ok_or_else(|| ApiError::new("E_PARSE", format!("unsupported language '{language}'")))?;
    set_current_lang(lang);
    Ok(())
}

#[tauri::command]
fn list_adapters(state: State<'_, AppState>) -> ApiResult<Vec<AdapterDto>> {
    let registry = AdapterRegistry::new();
    let mut out: Vec<AdapterDto> = registry
        .adapters()
        .iter()
        .map(|a| {
            let (supported_versions, source_reference) = match a.id() {
                "sosreport" => (
                    vec!["sos 4.x structure (sos_commands/, sos_logs/ or sos_reports/)".to_string()],
                    "github.com/sosreport/sos — sos/report/__init__.py".to_string(),
                ),
                "replicated" => (
                    vec!["troubleshoot support-bundle layout (version.yaml + collector dirs)".to_string()],
                    "github.com/replicatedhq/troubleshoot — pkg/constants, pkg/collect, pkg/supportbundle".to_string(),
                ),
                "devdiag" => (
                    vec![format!("capsule_schema_version {SUPPORTED_CAPSULE_SCHEMA}")],
                    "github.com/meedoomastafa/devdiag — capsule schema 0.1".to_string(),
                ),
                "repropack" => (
                    vec![format!("repropack.json schema_version {SUPPORTED_REPROPACK_SCHEMA}")],
                    "github.com/snarang181/repropack — repropack.json schema".to_string(),
                ),
                "diagharbor-collect" => (
                    vec![format!("collection.json schema_version {SUPPORTED_COLLECTION_SCHEMA}")],
                    "DiagHarbor `diag-harbor collect` — collection.json schema".to_string(),
                ),
                _ => (
                    vec!["ZIP, 7z, TAR, TAR.GZ, TAR.XZ, directory".to_string()],
                    "DiagHarbor generic archive fallback".to_string(),
                ),
            };
            AdapterDto {
                id: a.id().to_string(),
                name: i18n::localize_adapter_name(current_lang(), a.name()),
                version: a.version().to_string(),
                status: a.status().as_str().to_string(),
                supported_versions,
                source_reference,
                source: "builtin".to_string(),
                sha256: None,
                source_path: None,
            }
        })
        .collect();
    out.extend(state.plugin_dtos()?);
    Ok(out)
}

fn adapter_dto(adapter: &WasmAdapter, path: &str) -> AdapterDto {
    let info = adapter.plugin().info();
    AdapterDto {
        id: info.id.clone(),
        name: info.name.clone(),
        version: info.version.clone(),
        status: info.status.as_str().to_string(),
        supported_versions: info.supported_versions.clone(),
        source_reference: if info.source_reference.is_empty() {
            "WASM plugin (ABI v1, wasmi sandbox)".to_string()
        } else {
            info.source_reference.clone()
        },
        source: "wasm".to_string(),
        sha256: Some(adapter.plugin().sha256().to_string()),
        source_path: Some(path.to_string()),
    }
}

/// The desktop binary re-executes itself in plugin-runner mode so plugin calls
/// get a hard wall-clock deadline (the helper process is killed on timeout).
fn plugin_runner_exe() -> Option<std::path::PathBuf> {
    std::env::current_exe().ok()
}

/// Read a `.wasm` file under the module size limit, optionally verify its
/// SHA-256 against a persisted value, optionally verify a detached signature
/// against an expected public key, then load it into the sandbox. `runner`
/// enables hard wall-clock plugin timeouts via the helper process.
fn load_plugin_adapter(
    path: &str,
    signature_path: Option<&str>,
    public_key: Option<&str>,
    expected_sha256: Option<&str>,
    runner: Option<std::path::PathBuf>,
) -> ApiResult<Arc<WasmAdapter>> {
    let limits = WasmPluginLimits::default();
    let meta = std::fs::metadata(path).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            ApiError::new("E_NOT_FOUND", format!("WASM plugin not found: {path}"))
        } else {
            ApiError::new("E_IO", format!("{path}: {e}"))
        }
    })?;
    if !meta.is_file() {
        return Err(ApiError::new(
            "E_IO",
            format!("{path} is not a regular file"),
        ));
    }
    if meta.len() > limits.max_module_bytes as u64 {
        return Err(ApiError::new(
            "E_LIMIT",
            format!(
                "WASM plugin {path} is {} bytes, limit is {} bytes",
                meta.len(),
                limits.max_module_bytes
            ),
        ));
    }
    let wasm = std::fs::read(path).map_err(|e| ApiError::new("E_IO", format!("{path}: {e}")))?;
    if let Some(expected) = expected_sha256 {
        let actual = hex::encode(Sha256::digest(&wasm));
        if actual != expected {
            return Err(ApiError::new(
                "E_ADAPTER",
                format!(
                    "WASM plugin file {path} changed since it was saved (sha256 {actual} != {expected}); load it explicitly again"
                ),
            ));
        }
    }
    let plugin = match (signature_path, public_key) {
        (Some(sig_path), Some(key)) => {
            let sig_meta = std::fs::metadata(sig_path).map_err(|e| {
                if e.kind() == std::io::ErrorKind::NotFound {
                    ApiError::new(
                        "E_NOT_FOUND",
                        format!("plugin signature not found: {sig_path}"),
                    )
                } else {
                    ApiError::new("E_IO", format!("{sig_path}: {e}"))
                }
            })?;
            if sig_meta.len() > MAX_MANIFEST_FILE_BYTES {
                return Err(ApiError::new(
                    "E_LIMIT",
                    "plugin signature file is too large",
                ));
            }
            let sig_json = std::fs::read_to_string(sig_path)
                .map_err(|e| ApiError::new("E_IO", format!("{sig_path}: {e}")))?;
            WasmPlugin::load_signed_with_runner(&wasm, limits, &sig_json, key, runner)
                .map_err(ApiError::from)?
        }
        _ => WasmPlugin::load_with_runner(&wasm, limits, runner).map_err(ApiError::from)?,
    };
    Ok(Arc::new(WasmAdapter::from_shared(Arc::new(plugin))))
}

#[tauri::command]
fn load_plugin(
    state: State<'_, AppState>,
    path: String,
    signature_path: Option<String>,
    public_key: Option<String>,
) -> ApiResult<AdapterDto> {
    if path.trim().is_empty() {
        return Err(ApiError::new("E_PARSE", "plugin path must not be empty"));
    }
    let signature_path = signature_path
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let public_key_input = public_key
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    if signature_path.is_some() != public_key_input.is_some() {
        return Err(ApiError::new(
            "E_PARSE",
            "signaturePath and publicKey must be supplied together to verify a signed plugin",
        ));
    }
    let public_key = resolve_public_key(public_key_input.as_deref())?;
    let adapter = load_plugin_adapter(
        &path,
        signature_path.as_deref(),
        public_key.as_deref(),
        None,
        plugin_runner_exe(),
    )?;
    let plugin = adapter.plugin();
    let id = plugin.info().id.clone();
    if AdapterRegistry::new().get(&id).is_some() {
        return Err(ApiError::new(
            "E_ADAPTER",
            format!(
                "WASM plugin '{}' ({path}) declares id '{id}', which collides with a built-in adapter; refusing to override it",
                plugin.info().name
            ),
        ));
    }
    {
        let plugins = state
            .plugins
            .lock()
            .map_err(|_| ApiError::new("E_OTHER", "plugin registry lock was poisoned"))?;
        if plugins.iter().any(|p| p.adapter.id() == id) {
            return Err(ApiError::new(
                "E_ADAPTER",
                format!("a WASM plugin with id '{id}' is already loaded; remove it first"),
            ));
        }
    }
    let record = StoredPluginRecord {
        id: id.clone(),
        path: path.clone(),
        sha256: plugin.sha256().to_string(),
        signature_path: signature_path.clone(),
        public_key: public_key.clone(),
    };
    let record_json = serde_json::to_string(&record)
        .map_err(|e| ApiError::new("E_OTHER", format!("failed to serialize plugin record: {e}")))?;
    state.with_store(|s| s.set_setting(&format!("{WASM_PLUGIN_PREFIX}{id}"), &record_json))?;
    let dto = adapter_dto(&adapter, &path);
    state
        .plugins
        .lock()
        .map_err(|_| ApiError::new("E_OTHER", "plugin registry lock was poisoned"))?
        .push(LoadedPlugin {
            adapter,
            source_path: path,
        });
    Ok(dto)
}

#[tauri::command]
fn remove_plugin(state: State<'_, AppState>, plugin_id: String) -> ApiResult<bool> {
    let mut plugins = state
        .plugins
        .lock()
        .map_err(|_| ApiError::new("E_OTHER", "plugin registry lock was poisoned"))?;
    let before = plugins.len();
    plugins.retain(|p| p.adapter.id() != plugin_id);
    let removed_loaded = plugins.len() != before;
    let removed_record =
        state.with_store(|s| s.delete_setting(&format!("{WASM_PLUGIN_PREFIX}{plugin_id}")))?;
    Ok(removed_loaded || removed_record)
}

#[tauri::command]
fn get_dashboard(state: State<'_, AppState>) -> ApiResult<DashboardStats> {
    let bundles = state.with_store(|s| s.list_bundles())?;
    let reports = state.with_store(|s| s.list_reports())?;
    let mut adapters = HashSet::new();
    let mut stats = DashboardStats {
        bundle_count: bundles.len(),
        total_events: 0,
        total_errors: 0,
        total_warnings: 0,
        total_findings: 0,
        total_critical_findings: 0,
        total_files: 0,
        total_size_bytes: 0,
        report_count: reports.len(),
        adapters_used: Vec::new(),
        latest_import_at: None,
        storage_bytes: std::fs::metadata(&state.db_path)
            .map(|m| m.len())
            .unwrap_or(0),
        data_dir: state.data_dir.to_string_lossy().into_owned(),
        reports_dir: state.reports_dir.to_string_lossy().into_owned(),
    };
    for b in &bundles {
        let s = &b.summary;
        stats.total_events += s.event_count;
        stats.total_errors += s.error_count;
        stats.total_warnings += s.warning_count;
        stats.total_findings += s.finding_count;
        stats.total_critical_findings += s.critical_finding_count;
        stats.total_files += s.file_count;
        stats.total_size_bytes += s.total_uncompressed_bytes;
        adapters.insert(s.adapter_id.clone());
        if stats
            .latest_import_at
            .map(|t| s.imported_at > t)
            .unwrap_or(true)
        {
            stats.latest_import_at = Some(s.imported_at);
        }
    }
    let mut adapters_used: Vec<String> = adapters.into_iter().collect();
    adapters_used.sort();
    stats.adapters_used = adapters_used;
    Ok(stats)
}

// ---------------------------------------------------------------------------
// Commands: import and bundle store
// ---------------------------------------------------------------------------

#[tauri::command]
async fn import_bundle(
    app: AppHandle,
    state: State<'_, AppState>,
    path: String,
    job_id: String,
    replace_bundle_id: Option<String>,
    passphrase: Option<String>,
) -> ApiResult<diag_core::BundleSummary> {
    if job_id.is_empty() || job_id.len() > 128 {
        return Err(ApiError::new("E_PARSE", "jobId must be 1..=128 characters"));
    }
    if path.trim().is_empty() {
        return Err(ApiError::new("E_PARSE", "bundle path must not be empty"));
    }
    let passphrase = passphrase.filter(|p| !p.is_empty());
    let cancel = Arc::new(AtomicBool::new(false));
    {
        let mut cancels = state
            .cancels
            .lock()
            .map_err(|_| ApiError::new("E_OTHER", "cancel registry lock poisoned"))?;
        cancels.insert(job_id.clone(), Arc::clone(&cancel));
    }

    let mut options = ImportOptions::default();
    options.archive.cancel = Some(Arc::clone(&cancel));
    if let Some(passphrase) = passphrase.as_deref() {
        options.archive = options.archive.with_passphrase(passphrase);
    }
    let registry = state.registry()?;
    let emit_job = job_id.clone();
    let result = import_bundle_with_registry(
        Path::new(&path),
        &options,
        &registry,
        move |p: ImportProgress| {
            let _ = app.emit(
                "import-progress",
                ImportProgressEvent {
                    job_id: emit_job.clone(),
                    stage: p.stage.as_str().to_string(),
                    percent: p.percent,
                    message: i18n::localize_text(current_lang(), &p.message),
                },
            );
        },
    );

    if let Ok(mut cancels) = state.cancels.lock() {
        cancels.remove(&job_id);
    }

    let bundle = result.map_err(ApiError::from)?;
    state.with_store(|s| s.save_bundle(&bundle, &path))?;
    if let Ok(mut passphrases) = state.archive_passphrases.lock() {
        match passphrase {
            Some(passphrase) => {
                passphrases.insert(bundle.metadata.bundle_id.clone(), passphrase);
            }
            None => {
                passphrases.remove(&bundle.metadata.bundle_id);
            }
        }
    }
    // Re-import of a changed source produces a new bundle id (it hashes the
    // source). Replace the old record for the same source path so re-importing
    // does not duplicate library entries. Only the database row is removed.
    if let Some(old_id) = replace_bundle_id {
        if old_id != bundle.metadata.bundle_id {
            if let Ok(Some(old)) = state.with_store(|s| s.get_stored_bundle(&old_id)) {
                if same_file(Path::new(&old.source_path), Path::new(&path)) {
                    let _ = state.with_store(|s| s.delete_bundle(&old_id));
                    if let Ok(mut passphrases) = state.archive_passphrases.lock() {
                        passphrases.remove(&old_id);
                    }
                }
            }
        }
    }
    let mut summary = bundle.summary();
    i18n::localize_summary_derived(current_lang(), &mut summary);
    Ok(summary)
}

#[tauri::command]
fn check_bundle_updates(state: State<'_, AppState>) -> ApiResult<Vec<SourceCheck>> {
    let mut checks = state.with_store(|s| s.check_bundle_sources())?;
    let lang = current_lang();
    for check in &mut checks {
        if let Some(detail) = &check.detail {
            check.detail = Some(i18n::localize_text(lang, detail));
        }
    }
    Ok(checks)
}

#[tauri::command]
fn cancel_import(state: State<'_, AppState>, job_id: String) -> ApiResult<bool> {
    let cancels = state
        .cancels
        .lock()
        .map_err(|_| ApiError::new("E_OTHER", "cancel registry lock poisoned"))?;
    match cancels.get(&job_id) {
        Some(flag) => {
            flag.store(true, Ordering::Relaxed);
            Ok(true)
        }
        None => Ok(false),
    }
}

#[tauri::command]
fn list_bundles(state: State<'_, AppState>) -> ApiResult<Vec<StoredBundle>> {
    let mut bundles = state.with_store(|s| s.list_bundles())?;
    let lang = current_lang();
    for bundle in &mut bundles {
        i18n::localize_summary_derived(lang, &mut bundle.summary);
    }
    Ok(bundles)
}

#[tauri::command]
async fn get_bundle(state: State<'_, AppState>, bundle_id: String) -> ApiResult<DiagnosticBundle> {
    let mut bundle = state.load_bundle(&bundle_id)?;
    i18n::localize_bundle_derived(current_lang(), &mut bundle);
    Ok(bundle)
}

#[tauri::command]
fn delete_bundle(state: State<'_, AppState>, bundle_id: String) -> ApiResult<bool> {
    // Removes only the database record and cached analysis; the original
    // bundle file on disk is never touched.
    let removed = state.with_store(|s| s.delete_bundle(&bundle_id))?;
    if let Ok(mut passphrases) = state.archive_passphrases.lock() {
        passphrases.remove(&bundle_id);
    }
    Ok(removed)
}

// ---------------------------------------------------------------------------
// Commands: explorer, viewer, search
// ---------------------------------------------------------------------------

#[tauri::command]
async fn list_entries(
    state: State<'_, AppState>,
    bundle_id: String,
) -> ApiResult<Vec<ExplorerEntry>> {
    let bundle = state.load_bundle(&bundle_id)?;
    let reader = state.open_bundle_reader(&bundle_id)?;
    let files: HashMap<&str, &FileRecord> =
        bundle.files.iter().map(|f| (f.path.as_str(), f)).collect();
    let mut out: Vec<ExplorerEntry> = reader
        .entries()
        .iter()
        .map(|e| entry_dto(e, &files, &bundle))
        .collect();
    out.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(out)
}

#[tauri::command]
async fn file_chunk(
    state: State<'_, AppState>,
    bundle_id: String,
    path: String,
    offset: Option<u64>,
    length: Option<usize>,
) -> ApiResult<FileChunk> {
    let reader = state.open_bundle_reader(&bundle_id)?;
    let entry = reader
        .entry(&path)
        .ok_or_else(|| ApiError::new("E_ENTRY_NOT_FOUND", format!("entry not found: {path}")))?
        .clone();
    if entry.kind != EntryKind::File {
        return Err(
            DiagError::Security(diag_core::SecurityViolation::NotRegularFile(format!(
                "{path} is a {} and cannot be read",
                entry.kind.as_str()
            )))
            .into(),
        );
    }
    let offset = offset.unwrap_or(0);
    let length = length.unwrap_or(MAX_CHUNK_BYTES).clamp(1, MAX_CHUNK_BYTES);
    let total_size = entry.size;

    let head_len = total_size.min(8192) as usize;
    let head = reader.read_range(&path, 0, head_len)?;
    let binary = is_probably_binary(&head);
    let raw = reader.read_range(&path, offset, length)?;
    let eof = offset.saturating_add(raw.len() as u64) >= total_size;

    let sha256 = if offset == 0 {
        diag_evidence::hash_entry(reader.as_ref(), &entry).ok()
    } else {
        None
    };

    if binary {
        let preview_len = raw.len().min(256);
        return Ok(FileChunk {
            path,
            offset,
            total_size,
            returned_bytes: raw.len(),
            next_offset: offset + raw.len() as u64,
            eof,
            is_binary: true,
            encoding: "binary".to_string(),
            had_encoding_errors: false,
            text: String::new(),
            hex_preview: hex_dump(&raw[..preview_len]),
            sha256,
        });
    }

    let utf16 = head.starts_with(&[0xFF, 0xFE]) || head.starts_with(&[0xFE, 0xFF]);
    let mut slice: &[u8] = &raw;
    if !eof && !utf16 {
        // Avoid cutting a multi-byte UTF-8 character at the chunk boundary.
        let usable = complete_utf8_len(slice);
        slice = &slice[..usable];
    }
    let decoded = decode_text(slice);
    Ok(FileChunk {
        path,
        offset,
        total_size,
        returned_bytes: slice.len(),
        next_offset: offset + slice.len() as u64,
        eof,
        is_binary: false,
        encoding: decoded.encoding,
        had_encoding_errors: decoded.had_errors,
        text: decoded.text,
        hex_preview: String::new(),
        sha256,
    })
}

#[tauri::command]
async fn format_file(
    state: State<'_, AppState>,
    bundle_id: String,
    path: String,
    format_hint: String,
) -> ApiResult<FormattedFile> {
    let reader = state.open_bundle_reader(&bundle_id)?;
    let entry = reader
        .entry(&path)
        .ok_or_else(|| ApiError::new("E_ENTRY_NOT_FOUND", format!("entry not found: {path}")))?;
    if entry.kind != EntryKind::File {
        return Err(ApiError::new(
            "E_SECURITY",
            format!(
                "{path} is a {} and cannot be formatted",
                entry.kind.as_str()
            ),
        ));
    }
    if entry.size > MAX_FORMAT_BYTES {
        return Err(ApiError::new(
            "E_LIMIT",
            format!(
                "file is {} bytes; formatting is limited to {} bytes. Use the raw chunked view instead.",
                entry.size, MAX_FORMAT_BYTES
            ),
        ));
    }
    let bytes = reader.read_entry(&path)?;
    let decoded = decode_text(&bytes);
    let lower = path.to_ascii_lowercase();
    let format = if !format_hint.is_empty() {
        format_hint.to_ascii_lowercase()
    } else if lower.ends_with(".json") {
        "json".into()
    } else if lower.ends_with(".yaml") || lower.ends_with(".yml") {
        "yaml".into()
    } else if lower.ends_with(".toml") {
        "toml".into()
    } else {
        "json".into()
    };
    let value = match format.as_str() {
        "json" => parse_json(&decoded.text),
        "yaml" => parse_yaml(&decoded.text),
        "toml" => parse_toml(&decoded.text),
        other => Err(format!(
            "unsupported format '{other}' (expected json, yaml or toml)"
        )),
    }
    .map_err(|e| ApiError::new("E_PARSE", e))?;
    let content = serde_json::to_string_pretty(&value)
        .map_err(|e| ApiError::new("E_PARSE", format!("failed to format document: {e}")))?;
    Ok(FormattedFile {
        path,
        format,
        content,
    })
}

#[tauri::command]
async fn search_bundle(
    state: State<'_, AppState>,
    bundle_id: String,
    request: SearchRequest,
) -> ApiResult<SearchResult> {
    if request.query.is_empty() {
        return Err(ApiError::new("E_PARSE", "search query must not be empty"));
    }
    let reader = state.open_bundle_reader(&bundle_id)?;
    let options = SearchOptions {
        case_sensitive: request.case_sensitive,
        regex: request.regex,
        max_hits: request.max_hits.clamp(1, MAX_SEARCH_HITS),
        context_lines: request.context_lines.min(50),
        path_filter: request.path_filter.filter(|s| !s.is_empty()),
        extensions: request
            .extensions
            .iter()
            .filter(|e| !e.is_empty())
            .map(|e| {
                let e = e.to_ascii_lowercase();
                if e.starts_with('.') {
                    e
                } else {
                    format!(".{e}")
                }
            })
            .collect(),
    };
    search_reader(reader.as_ref(), &request.query, &options).map_err(ApiError::from)
}

#[tauri::command]
async fn search_paths(
    state: State<'_, AppState>,
    bundle_id: String,
    query: String,
    case_sensitive: Option<bool>,
    max_results: Option<usize>,
) -> ApiResult<Vec<PathMatch>> {
    let reader = state.open_bundle_reader(&bundle_id)?;
    Ok(core_search_paths(
        reader.entries(),
        &query,
        case_sensitive.unwrap_or(false),
        max_results.unwrap_or(200).clamp(1, 2000),
    ))
}

// ---------------------------------------------------------------------------
// Commands: nested archives
// ---------------------------------------------------------------------------

#[tauri::command]
async fn list_nested_archives(
    state: State<'_, AppState>,
    bundle_id: String,
) -> ApiResult<Vec<NestedCandidate>> {
    let reader = state.open_bundle_reader(&bundle_id)?;
    Ok(reader
        .entries()
        .iter()
        .filter(|e| e.is_nested_archive)
        .map(|e| NestedCandidate {
            path: e.path.clone(),
            kind: e.kind.as_str().to_string(),
            size: e.size,
        })
        .collect())
}

#[tauri::command]
async fn inspect_nested_archive(
    state: State<'_, AppState>,
    request: NestedInspectRequest,
) -> ApiResult<NestedArchiveView> {
    let entry_path = request.entry_path.trim();
    if entry_path.is_empty() {
        return Err(ApiError::new(
            "E_PARSE",
            "nested archive entry path must not be empty",
        ));
    }
    let reader = state.open_bundle_reader(&request.bundle_id)?;
    let mut limits = ArchiveLimits::default();
    limits.max_nested_depth = request.max_depth.unwrap_or(2).clamp(1, 4);
    limits.max_total_uncompressed = request
        .max_total_bytes
        .unwrap_or(256 * 1024 * 1024)
        .clamp(1, 2 * 1024 * 1024 * 1024);
    limits.max_entry_size = limits.max_entry_size.min(limits.max_total_uncompressed);
    let options = state.archive_options(&request.bundle_id, limits.clone())?;
    let nested =
        open_nested_entry(reader.as_ref(), entry_path, &options).map_err(ApiError::from)?;

    let total: u64 = nested
        .entries()
        .iter()
        .filter(|e| e.kind == EntryKind::File)
        .map(|e| e.size)
        .sum();
    let entries: Vec<NestedEntryDto> = nested
        .entries()
        .iter()
        .map(|e| NestedEntryDto {
            path: e.path.clone(),
            kind: e.kind.as_str().to_string(),
            size: e.size,
            compressed_size: e.compressed_size,
            is_nested_archive: e.is_nested_archive,
        })
        .collect();

    let file = match request
        .file
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(file_path) => {
            let entry = nested.entry(file_path).ok_or_else(|| {
                ApiError::new("E_ENTRY_NOT_FOUND", format!("entry not found: {file_path}"))
            })?;
            if entry.kind != EntryKind::File {
                return Err(
                    DiagError::Security(diag_core::SecurityViolation::NotRegularFile(format!(
                        "{file_path} is a {} and cannot be read",
                        entry.kind.as_str()
                    )))
                    .into(),
                );
            }
            let want = request
                .max_bytes
                .unwrap_or(65_536)
                .clamp(1, MAX_RANGE_LENGTH);
            let data = nested.read_range(file_path, 0, want)?;
            let returned = data.len();
            let valid_utf8 = std::str::from_utf8(&data).is_ok();
            Some(NestedFilePreview {
                path: file_path.to_string(),
                size: entry.size,
                returned_bytes: returned,
                truncated: entry.size > returned as u64,
                valid_utf8,
                text: String::from_utf8_lossy(&data).into_owned(),
            })
        }
        None => None,
    };

    Ok(NestedArchiveView {
        entry_path: entry_path.to_string(),
        format: nested.format().as_str().to_string(),
        depth: nested.nested_depth(),
        entry_count: entries.len(),
        total_uncompressed_bytes: total,
        entries,
        limits: NestedLimitsDto {
            max_nested_depth: limits.max_nested_depth,
            max_total_uncompressed: limits.max_total_uncompressed,
            max_entry_size: limits.max_entry_size,
        },
        file,
        note: "Nested archive opened in memory only; nothing was extracted to disk.".to_string(),
    })
}

// ---------------------------------------------------------------------------
// Commands: timeline
// ---------------------------------------------------------------------------

#[tauri::command]
async fn get_timeline(
    state: State<'_, AppState>,
    bundle_id: String,
    request: TimelineRequest,
) -> ApiResult<Timeline> {
    let bundle = state.load_bundle(&bundle_id)?;
    let from = request
        .from
        .as_deref()
        .filter(|s| !s.is_empty())
        .map(parse_utc)
        .transpose()?;
    let to = request
        .to
        .as_deref()
        .filter(|s| !s.is_empty())
        .map(parse_utc)
        .transpose()?;
    if let (Some(f), Some(t)) = (from, to) {
        if f > t {
            return Err(ApiError::new(
                "E_PARSE",
                "'from' must not be later than 'to'",
            ));
        }
    }
    let mut kinds = Vec::new();
    for k in &request.kinds {
        let found = EventKind::ALL
            .into_iter()
            .find(|x| x.as_str().eq_ignore_ascii_case(k.trim()))
            .ok_or_else(|| ApiError::new("E_PARSE", format!("unknown event kind '{k}'")))?;
        kinds.push(found);
    }
    let mut severities = Vec::new();
    for s in &request.severities {
        let found = match s.trim().to_ascii_lowercase().as_str() {
            "critical" => Severity::Critical,
            "error" => Severity::Error,
            "warning" => Severity::Warning,
            "info" => Severity::Info,
            "debug" => Severity::Debug,
            "unknown" => Severity::Unknown,
            other => {
                return Err(ApiError::new(
                    "E_PARSE",
                    format!("unknown severity '{other}'"),
                ))
            }
        };
        severities.push(found);
    }
    let query = TimelineQuery {
        from,
        to,
        kinds,
        severities,
        source_filter: request.source_filter.filter(|s| !s.is_empty()),
        text_filter: request.text_filter.filter(|s| !s.is_empty()),
        max_events: request.max_events.clamp(1, 100_000),
    };
    Ok(build_timeline(&bundle.events, &query))
}

#[tauri::command]
async fn event_context(
    state: State<'_, AppState>,
    bundle_id: String,
    event_id: String,
    before: Option<usize>,
    after: Option<usize>,
) -> ApiResult<Option<ContextWindow>> {
    let bundle = state.load_bundle(&bundle_id)?;
    let query = TimelineQuery {
        max_events: 100_000,
        ..TimelineQuery::default()
    };
    let timeline = build_timeline(&bundle.events, &query);
    Ok(context_around(
        &timeline,
        &event_id,
        before.unwrap_or(3),
        after.unwrap_or(3),
    ))
}

// ---------------------------------------------------------------------------
// Commands: diff
// ---------------------------------------------------------------------------

#[tauri::command]
async fn compare_bundles(
    state: State<'_, AppState>,
    before_id: String,
    after_id: String,
    no_text: Option<bool>,
) -> ApiResult<BundleDiff> {
    if before_id == after_id {
        return Err(ApiError::new(
            "E_PARSE",
            "select two different bundles to compare",
        ));
    }
    let before = state.load_bundle(&before_id)?;
    let after = state.load_bundle(&after_id)?;
    let before_reader = state.open_bundle_reader(&before_id)?;
    let after_reader = state.open_bundle_reader(&after_id)?;
    let mut options = DiffOptions::default();
    if no_text.unwrap_or(false) {
        options.max_text_file_bytes = 0;
    }
    diff_bundles_with_options(
        &before,
        before_reader.as_ref(),
        &after,
        after_reader.as_ref(),
        &options,
    )
    .map_err(ApiError::from)
}

// ---------------------------------------------------------------------------
// Commands: merge / cross-host correlation
// ---------------------------------------------------------------------------

#[tauri::command]
async fn merge_bundles(
    state: State<'_, AppState>,
    request: MergeRequest,
) -> ApiResult<MergedTimeline> {
    if request.bundle_ids.is_empty() {
        return Err(ApiError::new(
            "E_PARSE",
            "select at least one bundle to merge",
        ));
    }
    if !request.labels.is_empty() && request.labels.len() != request.bundle_ids.len() {
        return Err(ApiError::new(
            "E_PARSE",
            format!(
                "{} label(s) supplied for {} bundle(s); labels must match bundles in order",
                request.labels.len(),
                request.bundle_ids.len()
            ),
        ));
    }
    let mut seen = HashSet::new();
    for id in &request.bundle_ids {
        if !seen.insert(id.as_str()) {
            return Err(ApiError::new(
                "E_PARSE",
                format!(
                    "bundle '{id}' was selected more than once; select distinct bundles to merge"
                ),
            ));
        }
    }
    let window_seconds = parse_duration_seconds(request.window.as_deref().unwrap_or("5m"))?;
    let max_events = request.limit.unwrap_or(5_000).clamp(1, 100_000);
    let mut bundles = Vec::with_capacity(request.bundle_ids.len());
    for id in &request.bundle_ids {
        bundles.push(state.load_bundle(id)?);
    }
    let labels: Vec<Option<String>> = if request.labels.is_empty() {
        vec![None; bundles.len()]
    } else {
        request
            .labels
            .iter()
            .map(|l| {
                let trimmed = l.trim();
                if trimmed.is_empty() {
                    None
                } else {
                    Some(trimmed.to_string())
                }
            })
            .collect()
    };
    let options = MergeOptions {
        window_seconds,
        max_events,
    };
    let mut merged = core_merge_bundles(&bundles, &labels, &options);
    let lang = current_lang();
    for item in &mut merged.findings {
        item.finding = i18n::localize_finding(lang, &item.finding);
    }
    i18n::localize_text_list(lang, &mut merged.notes);
    Ok(merged)
}

// ---------------------------------------------------------------------------
// Commands: evidence and verification
// ---------------------------------------------------------------------------

#[tauri::command]
async fn generate_manifest(
    state: State<'_, AppState>,
    bundle_id: String,
) -> ApiResult<EvidenceManifest> {
    let bundle = state.load_bundle(&bundle_id)?;
    let reader = state.open_bundle_reader(&bundle_id)?;
    core_generate_manifest(&bundle, reader.as_ref()).map_err(ApiError::from)
}

#[tauri::command]
async fn write_manifest_file(
    state: State<'_, AppState>,
    bundle_id: String,
    output_path: String,
) -> ApiResult<String> {
    let bundle = state.load_bundle(&bundle_id)?;
    let reader = state.open_bundle_reader(&bundle_id)?;
    let manifest = core_generate_manifest(&bundle, reader.as_ref())?;
    let path = Path::new(&output_path);
    if output_path.trim().is_empty() {
        return Err(ApiError::new("E_PARSE", "output path must not be empty"));
    }
    core_write_manifest(path, &manifest).map_err(ApiError::from)?;
    Ok(output_path)
}

#[tauri::command]
async fn verify_bundle(
    state: State<'_, AppState>,
    bundle_id: String,
    manifest_path: String,
    signature_path: Option<String>,
    public_key: Option<String>,
) -> ApiResult<VerificationReport> {
    let manifest_json = read_manifest_file(Path::new(&manifest_path))?;
    let reader = state.open_bundle_reader(&bundle_id)?;
    let signature = signature_path
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let expected_key = resolve_public_key(public_key.as_deref())?;
    let Some(signature) = signature else {
        if expected_key.is_some() {
            return Err(ApiError::new(
                "E_PARSE",
                "a public key can only be checked together with a signature file",
            ));
        }
        return verify_manifest_json(reader.as_ref(), &manifest_json).map_err(ApiError::from);
    };
    let signature_json = read_manifest_file(Path::new(signature))?;
    // Without an explicit key, fall back to the local pin list: a key the user
    // previously chose to trust in this app counts as the expected key.
    let expected_key = match expected_key {
        Some(key) => Some(key),
        None => {
            let embedded = serde_json::from_str::<serde_json::Value>(&signature_json)
                .ok()
                .and_then(|v| {
                    v.get("public_key")
                        .and_then(|k| k.as_str())
                        .map(|s| s.trim().to_ascii_lowercase())
                });
            match embedded {
                Some(pk) if is_trusted_key(&state, &pk)? => Some(pk),
                _ => None,
            }
        }
    };
    verify_manifest_json_signed(
        reader.as_ref(),
        &manifest_json,
        Some(&signature_json),
        expected_key.as_deref(),
    )
    .map_err(ApiError::from)
}

fn is_trusted_key(state: &AppState, public_key_hex: &str) -> ApiResult<bool> {
    let key = format!(
        "{TRUSTED_KEY_PREFIX}{}",
        public_key_hex.to_ascii_lowercase()
    );
    Ok(state.with_store(|s| s.get_setting(&key))?.is_some())
}

#[tauri::command]
fn generate_signing_key(
    output_path: String,
    passphrase: Option<String>,
) -> ApiResult<SigningKeySummary> {
    if output_path.trim().is_empty() {
        return Err(ApiError::new(
            "E_PARSE",
            "key output path must not be empty",
        ));
    }
    let passphrase = passphrase.filter(|p| !p.is_empty());
    let (_signing_key, key_file) = match passphrase.as_deref() {
        Some(passphrase) => generate_protected_keypair(passphrase)?,
        None => generate_keypair(),
    };
    write_signing_key_file(Path::new(&output_path), &key_file)?;
    let encrypted = signing_key_file_is_encrypted(&key_file);
    Ok(SigningKeySummary {
        key_id: key_file.key_id,
        public_key: key_file.public_key,
        key_file: output_path,
        encrypted,
        warning: key_file.warning,
    })
}

#[tauri::command]
fn sign_manifest_file(request: SignManifestRequest) -> ApiResult<ManifestSignature> {
    if request.manifest_path.trim().is_empty() {
        return Err(ApiError::new("E_PARSE", "manifest path must not be empty"));
    }
    if request.key_path.trim().is_empty() {
        return Err(ApiError::new(
            "E_PARSE",
            "signing key path must not be empty",
        ));
    }
    let manifest_path = Path::new(&request.manifest_path);
    // Sign the exact bytes of the manifest file as stored on disk.
    let manifest_bytes = read_manifest_file(manifest_path)?.into_bytes();
    let passphrase = request.passphrase.as_deref().filter(|p| !p.is_empty());
    let signing_key = match passphrase {
        Some(passphrase) => read_signing_key_file_with_passphrase(&request.key_path, passphrase)?,
        None => read_signing_key_file(&request.key_path)?,
    };
    let signature = sign_manifest_bytes(&manifest_bytes, &signing_key);
    let sig_path = match request
        .signature_path
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(p) => PathBuf::from(p),
        None => {
            let mut os = manifest_path.as_os_str().to_os_string();
            os.push(".sig.json");
            PathBuf::from(os)
        }
    };
    write_signature(&sig_path, &signature)?;
    Ok(signature)
}

#[tauri::command]
fn list_trusted_keys(state: State<'_, AppState>) -> ApiResult<Vec<TrustedKey>> {
    let settings = state.with_store(|s| s.all_settings())?;
    let mut keys: Vec<TrustedKey> = settings
        .into_iter()
        .filter_map(|(k, label)| {
            k.strip_prefix(TRUSTED_KEY_PREFIX).map(|pk| TrustedKey {
                key_id: trusted_key_id(pk),
                public_key: pk.to_string(),
                label,
            })
        })
        .collect();
    keys.sort_by(|a, b| {
        a.label
            .to_ascii_lowercase()
            .cmp(&b.label.to_ascii_lowercase())
            .then_with(|| a.key_id.cmp(&b.key_id))
    });
    Ok(keys)
}

#[tauri::command]
fn save_trusted_key(
    state: State<'_, AppState>,
    public_key: String,
    label: String,
) -> ApiResult<TrustedKey> {
    let public_key = normalize_public_key_hex(&public_key)?;
    let label = label.trim().to_string();
    if label.chars().count() > 120 {
        return Err(ApiError::new(
            "E_PARSE",
            "trusted key label is too long (max 120 characters)",
        ));
    }
    let label = if label.is_empty() {
        format!("Key {}", &public_key[..8])
    } else {
        label
    };
    let setting_key = format!("{TRUSTED_KEY_PREFIX}{public_key}");
    state.with_store(|s| s.set_setting(&setting_key, &label))?;
    Ok(TrustedKey {
        key_id: trusted_key_id(&public_key),
        public_key,
        label,
    })
}

#[tauri::command]
fn delete_trusted_key(state: State<'_, AppState>, public_key: String) -> ApiResult<bool> {
    let public_key = normalize_public_key_hex(&public_key)?;
    let setting_key = format!("{TRUSTED_KEY_PREFIX}{public_key}");
    state.with_store(|s| s.delete_setting(&setting_key))
}

// ---------------------------------------------------------------------------
// Commands: redaction and reports
// ---------------------------------------------------------------------------

#[tauri::command]
fn preview_redaction(request: RedactionPreviewRequest) -> ApiResult<RedactionResult> {
    if request.text.len() > 2 * 1024 * 1024 {
        return Err(ApiError::new("E_LIMIT", "preview text is limited to 2 MiB"));
    }
    let config = to_redaction_config(&request.config)?;
    redact_text(&request.text, &config).map_err(ApiError::from)
}

#[tauri::command]
async fn export_report(
    state: State<'_, AppState>,
    request: ExportReportRequest,
) -> ApiResult<ExportResult> {
    let mut bundle = state.load_bundle(&request.bundle_id)?;
    i18n::localize_bundle_derived(current_lang(), &mut bundle);
    let format = request.format.to_ascii_lowercase();
    if !matches!(format.as_str(), "html" | "markdown" | "json") {
        return Err(ApiError::new(
            "E_PARSE",
            format!(
                "unknown report format '{}' (expected html, markdown or json)",
                request.format
            ),
        ));
    }
    let bundle_source = state.source_path(&request.bundle_id)?;

    let diff = match request.diff_with.as_deref().filter(|s| !s.is_empty()) {
        Some(other_id) => {
            if other_id == request.bundle_id {
                return Err(ApiError::new(
                    "E_PARSE",
                    "comparison bundle must be different from the exported bundle",
                ));
            }
            let other = state.load_bundle(other_id)?;
            let other_reader = state.open_bundle_reader(other_id)?;
            let bundle_reader = state.open_bundle_reader(&request.bundle_id)?;
            Some(
                diff_bundles_with_options(
                    &bundle,
                    bundle_reader.as_ref(),
                    &other,
                    other_reader.as_ref(),
                    &DiffOptions::default(),
                )
                .map_err(ApiError::from)?,
            )
        }
        None => None,
    };

    let verification = match request.manifest_path.as_deref().filter(|s| !s.is_empty()) {
        Some(mpath) => {
            let manifest_json = read_manifest_file(Path::new(mpath))?;
            let reader = state.open_bundle_reader(&request.bundle_id)?;
            Some(verify_manifest_json(reader.as_ref(), &manifest_json).map_err(ApiError::from)?)
        }
        None => None,
    };

    let config = match &request.redaction {
        Some(dto) => to_redaction_config(dto)?,
        None => RedactionConfig::default(),
    };
    let template = match request
        .template
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        None => ReportTemplate::Standard,
        Some(value) => ReportTemplate::parse(value).ok_or_else(|| {
            ApiError::new(
                "E_PARSE",
                format!(
                    "unknown report template '{}' (expected standard, executive or minimal)",
                    value
                ),
            )
        })?,
    };
    let redaction_applied =
        !config.builtin_categories.is_empty() || !config.custom_rules.is_empty();
    let options = ReportOptions {
        title: request.title.clone().filter(|t| !t.trim().is_empty()),
        redaction: Some(config),
        diff,
        verification,
        template,
        branding: ReportBranding {
            organization: request
                .organization
                .clone()
                .filter(|s| !s.trim().is_empty()),
            footer: request.footer.clone().filter(|s| !s.trim().is_empty()),
            accent_color: request
                .accent_color
                .clone()
                .filter(|s| !s.trim().is_empty()),
        },
        ..ReportOptions::default()
    };

    let content = match format.as_str() {
        "html" => render_html(&bundle, &options),
        "markdown" => render_markdown(&bundle, &options),
        _ => render_json(&bundle, &options),
    }
    .map_err(ApiError::from)?;

    let mut file_path: Option<String> = None;
    if let Some(output) = request
        .output_path
        .as_deref()
        .filter(|s| !s.trim().is_empty())
    {
        let out_path = Path::new(output);
        let mut protected_owned: Vec<PathBuf> = vec![PathBuf::from(&bundle_source)];
        if let Some(other_id) = request.diff_with.as_deref().filter(|s| !s.is_empty()) {
            if let Ok(p) = state.source_path(other_id) {
                protected_owned.push(PathBuf::from(p));
            }
        }
        if let Some(mpath) = request.manifest_path.as_deref().filter(|s| !s.is_empty()) {
            protected_owned.push(PathBuf::from(mpath));
        }
        let protected: Vec<&Path> = protected_owned.iter().map(|p| p.as_path()).collect();
        write_text_file(out_path, &content, request.force, &protected)?;
        file_path = Some(output.to_string());
    }

    let title = options
        .title
        .clone()
        .unwrap_or_else(|| format!("Diagnostic Report — {}", bundle.metadata.title));
    let mut record = ReportRecord::new(format.clone(), title, vec![request.bundle_id.clone()]);
    record.redaction_applied = redaction_applied;
    record.file_path = file_path;
    record.content = Some(content.clone());
    state.with_store(|s| s.save_report(&record))?;

    Ok(ExportResult {
        record,
        content: Some(content),
    })
}

#[tauri::command]
fn list_reports(state: State<'_, AppState>) -> ApiResult<Vec<ReportRecord>> {
    state.with_store(|s| s.list_reports())
}

#[tauri::command]
fn get_report(state: State<'_, AppState>, report_id: String) -> ApiResult<ReportRecord> {
    state
        .with_store(|s| s.get_report(&report_id))?
        .ok_or_else(|| ApiError::new("E_NOT_FOUND", format!("report '{report_id}' was not found")))
}

#[tauri::command]
fn delete_report(state: State<'_, AppState>, report_id: String) -> ApiResult<bool> {
    state.with_store(|s| s.delete_report(&report_id))
}

// ---------------------------------------------------------------------------
// Commands: settings
// ---------------------------------------------------------------------------

#[tauri::command]
fn get_settings(state: State<'_, AppState>) -> ApiResult<BTreeMap<String, String>> {
    state.with_store(|s| s.all_settings())
}

#[tauri::command]
fn set_setting(state: State<'_, AppState>, key: String, value: String) -> ApiResult<()> {
    if key.is_empty() || key.len() > 128 || key.chars().any(|c| c.is_control()) {
        return Err(ApiError::new(
            "E_PARSE",
            "setting key must be 1..=128 characters without control characters",
        ));
    }
    if value.len() > MAX_SETTING_VALUE_BYTES {
        return Err(ApiError::new("E_LIMIT", "setting value is too large"));
    }
    state.with_store(|s| s.set_setting(&key, &value))
}

#[tauri::command]
fn delete_setting(state: State<'_, AppState>, key: String) -> ApiResult<bool> {
    state.with_store(|s| s.delete_setting(&key))
}

// ---------------------------------------------------------------------------
// Commands: notebooks
// ---------------------------------------------------------------------------

#[tauri::command]
fn list_notebooks(state: State<'_, AppState>) -> ApiResult<Vec<NotebookRecord>> {
    state.with_store(|s| s.list_notebooks())
}

#[tauri::command]
fn save_notebook(
    state: State<'_, AppState>,
    request: SaveNotebookRequest,
) -> ApiResult<NotebookRecord> {
    let description = request.description.unwrap_or_default();
    let record = match request
        .id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(id) => {
            let mut existing = state.with_store(|s| s.get_notebook(id))?.ok_or_else(|| {
                ApiError::new("E_NOT_FOUND", format!("notebook '{id}' was not found"))
            })?;
            existing.name = request.name;
            existing.description = description;
            existing.query = request.query;
            existing
        }
        None => NotebookRecord::new(request.name, description, request.query),
    };
    let id = record.id.clone();
    state.with_store(|s| s.save_notebook(&record))?;
    Ok(state.with_store(|s| s.get_notebook(&id))?.unwrap_or(record))
}

#[tauri::command]
fn delete_notebook(state: State<'_, AppState>, notebook_id: String) -> ApiResult<bool> {
    state.with_store(|s| s.delete_notebook(&notebook_id))
}

#[tauri::command]
async fn run_notebook(
    state: State<'_, AppState>,
    request: RunNotebookRequest,
) -> ApiResult<NotebookResult> {
    let key = request.notebook.trim();
    if key.is_empty() {
        return Err(ApiError::new(
            "E_PARSE",
            "notebook id or name must not be empty",
        ));
    }
    let notebook = state
        .with_store(|s| s.find_notebook(key))?
        .ok_or_else(|| ApiError::new("E_NOT_FOUND", format!("notebook '{key}' was not found")))?;
    let bundle = state.load_bundle(&request.bundle_id)?;
    let reader = state.open_bundle_reader(&request.bundle_id)?;
    let options = NotebookRunOptions {
        max_hits: request.max_hits.unwrap_or(200).clamp(1, 10_000),
        max_events: request.max_events.unwrap_or(500).clamp(1, 100_000),
    };
    let mut result = core_run_notebook(
        &notebook.id,
        &notebook.name,
        &notebook.query,
        &bundle,
        reader.as_ref(),
        &options,
    )
    .map_err(ApiError::from)?;
    let lang = current_lang();
    if let Some(findings) = &mut result.findings {
        for finding in findings {
            *finding = i18n::localize_finding(lang, finding);
        }
    }
    i18n::localize_text_list(lang, &mut result.notes);
    Ok(result)
}

// ---------------------------------------------------------------------------
// Application entry
// ---------------------------------------------------------------------------

/// Headless self-test of the desktop backend, used by `diagharbor-desktop
/// --smoke-test` on CI runners without a display server. It exercises the same
/// shared crates the GUI uses (adapter registry, bundle import, report
/// rendering, local store and localization) and prints a JSON result. It never
/// opens a window and never touches user data (it uses a throw-away temp dir).
pub fn smoke_test() -> i32 {
    let lang = Lang::from_env().unwrap_or(Lang::En);
    set_current_lang(lang);
    let result = (|| -> DiagResult<serde_json::Value> {
        let registry = AdapterRegistry::new();
        let adapters = registry.adapters().len();
        if adapters == 0 {
            return Err(DiagError::Other("no adapters registered".into()));
        }
        let work = std::env::temp_dir().join(format!(
            "diagharbor-smoke-{}-{}",
            std::process::id(),
            Utc::now().timestamp_nanos_opt().unwrap_or_default()
        ));
        let bundle_dir = work.join("bundle");
        let data_dir = work.join("data");
        std::fs::create_dir_all(bundle_dir.join("etc"))?;
        std::fs::create_dir_all(bundle_dir.join("var").join("log"))?;
        std::fs::create_dir_all(&data_dir)?;
        std::fs::write(
            bundle_dir.join("etc").join("os-release"),
            "NAME=\"Smoke Linux\"\nID=smoke\nVERSION_ID=\"1\"\nPRETTY_NAME=\"Smoke Linux 1\"\n",
        )?;
        std::fs::write(bundle_dir.join("etc").join("hostname"), "smoke-host\n")?;
        std::fs::write(
            bundle_dir.join("var").join("log").join("app.log"),
            "2025-01-01T00:00:01Z INFO starting\n2025-01-01T00:00:02Z ERROR database connection refused\n2025-01-01T00:00:03Z ERROR retry failed\n2025-01-01T00:00:04Z ERROR giving up\n",
        )?;
        let options = ImportOptions::default();
        let bundle = import_bundle_with_registry(&bundle_dir, &options, &registry, |_| {})?;
        if bundle.metadata.bundle_id.is_empty() {
            return Err(DiagError::Other("imported bundle has no id".into()));
        }
        let report_options = ReportOptions::default();
        let markdown = render_markdown(&bundle, &report_options)?;
        let html = render_html(&bundle, &report_options)?;
        if !html.starts_with("<!DOCTYPE html>") {
            return Err(DiagError::Other("HTML report has no doctype".into()));
        }
        let store = Store::open(data_dir.join("diagharbor.db"))?;
        let notebooks = store.list_notebooks()?;
        let localized_error =
            DiagError::NotFound("bundle not found: smoke".into()).localized(Lang::ZhCn);
        if !localized_error.contains("未找到") {
            return Err(DiagError::Other("Chinese error localization failed".into()));
        }
        let summary = bundle.summary();
        let _ = std::fs::remove_dir_all(&work);
        Ok(serde_json::json!({
            "ok": true,
            "app": APP_NAME,
            "version": APP_VERSION,
            "lang": lang.as_str(),
            "adapters": adapters,
            "bundle_id": bundle.metadata.bundle_id,
            "files": summary.file_count,
            "events": summary.event_count,
            "findings": summary.finding_count,
            "report_markdown_bytes": markdown.len(),
            "report_html_bytes": html.len(),
            "notebooks": notebooks.len(),
        }))
    })();
    match result {
        Ok(value) => {
            println!(
                "{}",
                serde_json::to_string_pretty(&value).unwrap_or_else(|_| value.to_string())
            );
            0
        }
        Err(err) => {
            let value = serde_json::json!({
                "ok": false,
                "error": err.localized(lang).to_string(),
                "code": err.code(),
            });
            eprintln!("{value}");
            1
        }
    }
}

pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .setup(|app| {
            // DIAGHARBOR_DATA_DIR lets tests and portable installs isolate the
            // local database/reports directory from the default app data dir.
            let data_dir = match std::env::var_os("DIAGHARBOR_DATA_DIR") {
                Some(dir) if !dir.is_empty() => PathBuf::from(dir),
                _ => app
                    .path()
                    .app_data_dir()
                    .map_err(|e| format!("unable to resolve application data directory: {e}"))?,
            };
            std::fs::create_dir_all(&data_dir)?;
            let reports_dir = data_dir.join("reports");
            std::fs::create_dir_all(&reports_dir)?;
            let db_path = data_dir.join("diagharbor.db");
            let store = Store::open(&db_path)
                .map_err(|e| format!("unable to open application database: {e}"))?;
            // Reload explicitly loaded WASM plugins. Each saved record is
            // re-validated: the module file must still exist and match its
            // recorded SHA-256, and signed plugins are re-verified against the
            // stored expected public key. Anything that fails is skipped with a
            // diagnostic instead of loading unverified code.
            let mut loaded_plugins: Vec<LoadedPlugin> = Vec::new();
            match store.all_settings() {
                Ok(settings) => {
                    for (key, value) in settings {
                        if !key.starts_with(WASM_PLUGIN_PREFIX) {
                            continue;
                        }
                        let record: StoredPluginRecord = match serde_json::from_str(&value) {
                            Ok(record) => record,
                            Err(e) => {
                                eprintln!(
                                    "diagharbor: ignoring malformed persisted WASM plugin record '{key}': {e}"
                                );
                                continue;
                            }
                        };
                        match load_plugin_adapter(
                            &record.path,
                            record.signature_path.as_deref(),
                            record.public_key.as_deref(),
                            Some(&record.sha256),
                            plugin_runner_exe(),
                        ) {
                            Ok(adapter) => {
                                let id = adapter.id().to_string();
                                if AdapterRegistry::new().get(&id).is_some()
                                    || loaded_plugins.iter().any(|p| p.adapter.id() == id)
                                {
                                    eprintln!(
                                        "diagharbor: skipping persisted WASM plugin '{id}': id collides with a built-in adapter or another plugin"
                                    );
                                    continue;
                                }
                                loaded_plugins.push(LoadedPlugin {
                                    adapter,
                                    source_path: record.path,
                                });
                            }
                            Err(err) => eprintln!(
                                "diagharbor: failed to reload persisted WASM plugin '{}' from {}: {} ({})",
                                record.id, record.path, err.message, err.code
                            ),
                        }
                    }
                }
                Err(e) => eprintln!(
                    "diagharbor: unable to read settings for persisted WASM plugins: {e}"
                ),
            }
            app.manage(AppState {
                store: Mutex::new(store),
                data_dir,
                reports_dir,
                db_path,
                cancels: Mutex::new(HashMap::new()),
                plugins: Mutex::new(loaded_plugins),
                archive_passphrases: Mutex::new(HashMap::new()),
            });
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            get_app_info,
            set_language,
            list_adapters,
            load_plugin,
            remove_plugin,
            get_dashboard,
            import_bundle,
            cancel_import,
            check_bundle_updates,
            list_bundles,
            get_bundle,
            delete_bundle,
            list_entries,
            file_chunk,
            format_file,
            search_bundle,
            search_paths,
            list_nested_archives,
            inspect_nested_archive,
            get_timeline,
            event_context,
            compare_bundles,
            merge_bundles,
            generate_manifest,
            write_manifest_file,
            verify_bundle,
            generate_signing_key,
            sign_manifest_file,
            list_trusted_keys,
            save_trusted_key,
            delete_trusted_key,
            preview_redaction,
            export_report,
            list_reports,
            get_report,
            delete_report,
            list_notebooks,
            save_notebook,
            delete_notebook,
            run_notebook,
            get_settings,
            set_setting,
            delete_setting
        ])
        .run(tauri::generate_context!())
        .expect("error while running DiagHarbor desktop application");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn duration_parser_accepts_supported_units_and_rejects_ms() {
        assert_eq!(parse_duration_seconds("30s").unwrap(), 30);
        assert_eq!(parse_duration_seconds("5m").unwrap(), 300);
        assert_eq!(parse_duration_seconds(" 2H ").unwrap(), 7200);
        assert_eq!(parse_duration_seconds("0").unwrap(), 0);
        assert!(parse_duration_seconds("").is_err());
        assert!(parse_duration_seconds("500ms").is_err());
        assert!(parse_duration_seconds("soon").is_err());
    }

    #[test]
    fn public_key_resolver_accepts_hex_and_key_files() {
        let dir =
            std::env::temp_dir().join(format!("diagharbor-desktop-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let key_file = dir.join("key.json");
        std::fs::write(&key_file, r#"{"public_key":"  abcd1234  "}"#).unwrap();
        let bad_file = dir.join("bad.json");
        std::fs::write(&bad_file, r#"{"other":1}"#).unwrap();

        assert_eq!(
            resolve_public_key(Some(key_file.to_str().unwrap()))
                .unwrap()
                .as_deref(),
            Some("abcd1234")
        );
        assert_eq!(
            resolve_public_key(Some(" deadbeef ")).unwrap().as_deref(),
            Some("deadbeef")
        );
        assert!(resolve_public_key(None).unwrap().is_none());
        assert!(resolve_public_key(Some("   ")).unwrap().is_none());
        assert!(resolve_public_key(Some(bad_file.to_str().unwrap())).is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn public_key_normalization_and_trust_store_prefix() {
        let key = "AB".repeat(32);
        assert_eq!(
            normalize_public_key_hex(&format!(" 0x{key} ")).unwrap(),
            "ab".repeat(32)
        );
        assert!(normalize_public_key_hex("abcd").is_err());
        assert!(normalize_public_key_hex(&"zz".repeat(32)).is_err());

        let store = Store::open_in_memory().unwrap();
        let setting_key = format!("{TRUSTED_KEY_PREFIX}{}", "ab".repeat(32));
        store.set_setting(&setting_key, "Release key").unwrap();
        assert_eq!(
            store.get_setting(&setting_key).unwrap().as_deref(),
            Some("Release key")
        );
        let all = store.all_settings().unwrap();
        assert_eq!(
            all.keys()
                .filter(|k| k.starts_with(TRUSTED_KEY_PREFIX))
                .count(),
            1
        );
        assert!(store.delete_setting(&setting_key).unwrap());
        assert!(store.get_setting(&setting_key).unwrap().is_none());
    }

    #[test]
    fn utf8_boundary_helper_never_splits_characters() {
        let bytes = "aé€".as_bytes();
        assert_eq!(complete_utf8_len(&bytes[..2]), 1);
        assert_eq!(complete_utf8_len(&bytes[..4]), 3);
        assert_eq!(complete_utf8_len(bytes), bytes.len());
        assert_eq!(complete_utf8_len(&[]), 0);
    }

    fn minimal_wasm_plugin() -> Vec<u8> {
        let escape = |s: &str| s.replace('\\', "\\\\").replace('"', "\\\"");
        let info = r#"{"abi":1,"id":"desktop-test-wasm","name":"Desktop Test Plugin","version":"0.1.0","status":"beta","supported_versions":["1"],"source_reference":"synthetic desktop test"}"#;
        let detect = r#"{"matched":false,"confidence":0.0,"supported":true,"detected_version":null,"reasons":["synthetic"],"warnings":[],"probe_files":[]}"#;
        let parse = r#"{"schema_version":"1.0.0"}"#;
        let wat = format!(
            r#"(module
  (memory (export "memory") 1 2)
  (data (i32.const 1024) "{info}")
  (data (i32.const 4096) "{detect}")
  (data (i32.const 8192) "{parse}")
  (func (export "diagharbor_abi_version") (result i32) (i32.const 1))
  (func (export "diagharbor_alloc") (param i32) (result i32) (i32.const 16384))
  (func (export "diagharbor_run") (param $op i32) (param i32) (param i32) (result i64)
    (local $rptr i32)
    (local $rlen i32)
    (if (i32.eq (local.get $op) (i32.const 0))
      (then (local.set $rptr (i32.const 1024)) (local.set $rlen (i32.const {info_len}))))
    (if (i32.eq (local.get $op) (i32.const 1))
      (then (local.set $rptr (i32.const 4096)) (local.set $rlen (i32.const {detect_len}))))
    (if (i32.eq (local.get $op) (i32.const 2))
      (then (local.set $rptr (i32.const 8192)) (local.set $rlen (i32.const {parse_len}))))
    (i64.or
      (i64.shl (i64.extend_i32_u (local.get $rptr)) (i64.const 32))
      (i64.extend_i32_u (local.get $rlen))))
)"#,
            info = escape(info),
            detect = escape(detect),
            parse = escape(parse),
            info_len = info.len(),
            detect_len = detect.len(),
            parse_len = parse.len(),
        );
        wat::parse_str(wat).unwrap()
    }

    #[test]
    fn plugin_adapter_load_checks_hash_and_signature() {
        let dir = tempfile::tempdir().unwrap();
        let wasm = minimal_wasm_plugin();
        let wasm_path = dir.path().join("plugin.wasm");
        std::fs::write(&wasm_path, &wasm).unwrap();
        let wasm_str = wasm_path.to_str().unwrap();

        let adapter = load_plugin_adapter(wasm_str, None, None, None, None).unwrap();
        assert_eq!(adapter.id(), "desktop-test-wasm");
        let actual_sha = hex::encode(Sha256::digest(&wasm));
        assert_eq!(adapter.plugin().sha256(), actual_sha);
        // Recorded hash matches -> reload succeeds; stale hash -> rejected.
        assert!(load_plugin_adapter(wasm_str, None, None, Some(&actual_sha), None).is_ok());
        let stale = "0".repeat(64);
        let err = load_plugin_adapter(wasm_str, None, None, Some(&stale), None)
            .err()
            .unwrap();
        assert!(err.message.contains("changed since it was saved"));

        // Signed plugin: good key verifies, wrong key and wrong signature fail.
        let (signing_key, key_file) = diag_evidence::generate_keypair();
        let (_, other_key_file) = diag_evidence::generate_keypair();
        let signature = diag_evidence::sign_plugin_bytes(&wasm, &signing_key);
        let sig_json = diag_evidence::signature_to_json(&signature).unwrap();
        let sig_path = dir.path().join("plugin.wasm.sig.json");
        std::fs::write(&sig_path, &sig_json).unwrap();
        let sig_str = sig_path.to_str().unwrap();

        let signed = load_plugin_adapter(
            wasm_str,
            Some(sig_str),
            Some(&key_file.public_key),
            Some(&actual_sha),
            None,
        )
        .unwrap();
        assert_eq!(signed.id(), "desktop-test-wasm");
        assert!(load_plugin_adapter(
            wasm_str,
            Some(sig_str),
            Some(&other_key_file.public_key),
            None,
            None
        )
        .is_err());
        let tampered_sig = dir.path().join("tampered.sig.json");
        std::fs::write(&tampered_sig, sig_json.replace("ed25519", "rsa")).unwrap();
        assert!(load_plugin_adapter(
            wasm_str,
            Some(tampered_sig.to_str().unwrap()),
            Some(&key_file.public_key),
            None,
            None
        )
        .is_err());
    }
}
