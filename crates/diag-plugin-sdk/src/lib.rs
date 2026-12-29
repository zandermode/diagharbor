//! Guest-side SDK for DiagHarbor WebAssembly adapter plugins (ABI v1).
//!
//! A plugin is a small WebAssembly module compiled from Rust (target
//! `wasm32-unknown-unknown`) that speaks the JSON-over-linear-memory protocol
//! described in [`docs/ADAPTER_SDK.md`](../../../docs/ADAPTER_SDK.md) and
//! [`docs/SPECIFICATION.md`](../../../docs/SPECIFICATION.md). The host runtime
//! ([`diag_adapter_wasm`](../../diag_adapter_wasm/index.html)) loads the module,
//! calls `info`, `detect` and `parse` in fresh sandboxed stores with no host
//! imports, and sanitises the returned Unified Diagnostic IR.
//!
//! Implement [`Plugin`] and invoke [`export_plugin!`] to generate the required
//! ABI exports (`memory`, `diagharbor_abi_version`, `diagharbor_alloc`,
//! `diagharbor_run`):
//!
//! ```ignore
//! use diag_plugin_sdk::*;
//!
//! struct AcmePlugin;
//!
//! impl Plugin for AcmePlugin {
//!     fn info(&self) -> InfoResponse { InfoResponse::new("acme", "Acme Diagnostics", "1.0.0") }
//!     fn detect(&self, req: &DetectRequest) -> DetectResponse {
//!         match req.find("acme-diag.json") {
//!             Some(_) => DetectResponse::matched(0.95, true, Some("1")),
//!             None => DetectResponse::no_match("acme-diag.json not present"),
//!         }
//!     }
//!     fn parse(&self, req: &ParseRequest) -> Result<serde_json::Value, String> {
//!         // Return a JSON object shaped like `diag_core::DiagnosticBundle`.
//!         # Ok(serde_json::json!({}))
//!     }
//! }
//!
//! export_plugin!(AcmePlugin);
//! ```
//!
//! The SDK deliberately depends only on `serde` and `serde_json` (no `std`
//! services, clocks, filesystem or network), so the generated module has zero
//! imports and runs in the host sandbox.
//!
//! [`Plugin::parse`] returns a `serde_json::Value` shaped like
//! `diag_core::DiagnosticBundle`; the host overwrites identity fields, forces
//! findings to `inferred`, validates the result against the bundled JSON
//! Schema and records a plugin limitation note.

use serde::{Deserialize, Serialize};

/// Plugin ABI version implemented by this SDK.
pub const ABI_VERSION: i32 = 1;

/// Operation code: return the plugin identity document.
pub const OP_INFO: i32 = 0;
/// Operation code: cheap, bounded detection against the file index.
pub const OP_DETECT: i32 = 1;
/// Operation code: build the Unified Diagnostic IR from the probe contents.
pub const OP_PARSE: i32 = 2;

/// Kind of an archive entry in the host-supplied file index.
pub const KIND_FILE: &str = "file";
/// Kind of an archive entry: directory.
pub const KIND_DIRECTORY: &str = "directory";
/// Kind of an archive entry: symbolic link (never read by the host).
pub const KIND_SYMLINK: &str = "symlink";
/// Kind of an archive entry: special file (device, FIFO, socket).
pub const KIND_SPECIAL: &str = "special";

/// One entry of the host-supplied archive index.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileEntry {
    /// Normalised archive path.
    pub path: String,
    /// Uncompressed size in bytes.
    #[serde(default)]
    pub size: u64,
    /// One of `file`, `directory`, `symlink`, `special`.
    #[serde(default)]
    pub kind: String,
}

/// Contents of one probe file requested during `detect`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileContent {
    /// Normalised archive path that was requested.
    pub path: String,
    /// Lossily decoded UTF-8 text (bounded by the host).
    #[serde(default)]
    pub text: String,
    /// True when the host truncated the file at its probe limit.
    #[serde(default)]
    pub truncated: bool,
}

/// Request passed to [`Plugin::detect`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DetectRequest {
    /// ABI version the host speaks (always [`ABI_VERSION`]).
    #[serde(default)]
    pub abi: i32,
    /// File index, bounded by the host.
    #[serde(default)]
    pub files: Vec<FileEntry>,
    /// True when the host truncated the index at its entry limit.
    #[serde(default)]
    pub index_truncated: bool,
}

impl DetectRequest {
    /// Find an index entry with exactly this path.
    pub fn find(&self, path: &str) -> Option<&FileEntry> {
        self.files.iter().find(|f| f.path == path)
    }

    /// Find the first regular-file entry whose path ends with `suffix`.
    pub fn find_ending_with(&self, suffix: &str) -> Option<&FileEntry> {
        self.files
            .iter()
            .find(|f| f.kind == KIND_FILE && f.path.ends_with(suffix))
    }

    /// All regular files whose path starts with `prefix`.
    pub fn files_under<'a>(&'a self, prefix: &'a str) -> impl Iterator<Item = &'a FileEntry> + 'a {
        self.files
            .iter()
            .filter(move |f| f.kind == KIND_FILE && f.path.starts_with(prefix))
    }
}

/// Request passed to [`Plugin::parse`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParseRequest {
    /// ABI version the host speaks (always [`ABI_VERSION`]).
    #[serde(default)]
    pub abi: i32,
    /// File index, bounded by the host.
    #[serde(default)]
    pub files: Vec<FileEntry>,
    /// True when the host truncated the index at its entry limit.
    #[serde(default)]
    pub index_truncated: bool,
    /// Contents of the probe files named in the detect response.
    #[serde(default)]
    pub contents: Vec<FileContent>,
}

impl ParseRequest {
    /// Find a probe file by exact archive path.
    pub fn content(&self, path: &str) -> Option<&FileContent> {
        self.contents.iter().find(|c| c.path == path)
    }

    /// Find the first probe file whose path ends with `suffix`.
    pub fn content_ending_with(&self, suffix: &str) -> Option<&FileContent> {
        self.contents.iter().find(|c| c.path.ends_with(suffix))
    }

    /// All probe files whose path starts with `prefix`.
    pub fn contents_under<'a>(
        &'a self,
        prefix: &'a str,
    ) -> impl Iterator<Item = &'a FileContent> + 'a {
        self.contents
            .iter()
            .filter(move |c| c.path.starts_with(prefix))
    }
}

/// Maturity reported by the plugin (mirrors the host adapter status).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PluginStatus {
    Stable,
    Beta,
    Pending,
}

impl PluginStatus {
    /// Lowercase identifier used on the wire.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Stable => "stable",
            Self::Beta => "beta",
            Self::Pending => "pending",
        }
    }
}

/// Response to the `info` operation (plugin identity).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InfoResponse {
    /// ABI version implemented by the plugin (must be [`ABI_VERSION`]).
    pub abi: i32,
    /// Stable lowercase id (`[a-z0-9_-]{1,32}`, not `generic`).
    pub id: String,
    /// Human-readable name (1-100 printable characters).
    pub name: String,
    /// Plugin version (1-32 characters).
    pub version: String,
    /// Maturity: `stable`, `beta` or `pending`.
    pub status: PluginStatus,
    /// Upstream format versions this plugin supports (at most 32).
    #[serde(default)]
    pub supported_versions: Vec<String>,
    /// Upstream documentation or source reference (at most 300 characters).
    #[serde(default)]
    pub source_reference: String,
}

impl InfoResponse {
    /// Build an info document with ABI v1, `beta` status and no supported versions.
    pub fn new(id: &str, name: &str, version: &str) -> Self {
        Self {
            abi: ABI_VERSION,
            id: id.to_string(),
            name: name.to_string(),
            version: version.to_string(),
            status: PluginStatus::Beta,
            supported_versions: Vec::new(),
            source_reference: String::new(),
        }
    }

    /// Set the maturity status.
    pub fn with_status(mut self, status: PluginStatus) -> Self {
        self.status = status;
        self
    }

    /// Declare the supported upstream format versions.
    pub fn with_supported_versions(mut self, versions: &[&str]) -> Self {
        self.supported_versions = versions.iter().map(|v| v.to_string()).collect();
        self
    }

    /// Attach an upstream source or documentation reference.
    pub fn with_source_reference(mut self, reference: &str) -> Self {
        self.source_reference = reference.to_string();
        self
    }
}

/// Response to the `detect` operation.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DetectResponse {
    /// Whether the bundle looks like this plugin's format.
    pub matched: bool,
    /// Confidence in `0.0..=1.0` (required when `matched` is true).
    pub confidence: f32,
    /// Whether the detected version is supported (required when `matched` is true).
    pub supported: bool,
    /// Upstream format version detected, if any.
    #[serde(default)]
    pub detected_version: Option<String>,
    /// Why the bundle matched or did not match (at most 16, 512 chars each).
    #[serde(default)]
    pub reasons: Vec<String>,
    /// Non-fatal observations (at most 16, 512 chars each).
    #[serde(default)]
    pub warnings: Vec<String>,
    /// Regular files the host should read for `parse` (at most 8, 512 KiB each).
    #[serde(default)]
    pub probe_files: Vec<String>,
}

impl DetectResponse {
    /// A clean negative result with a single reason.
    pub fn no_match(reason: &str) -> Self {
        Self {
            matched: false,
            confidence: 0.0,
            supported: true,
            detected_version: None,
            reasons: vec![reason.to_string()],
            warnings: Vec::new(),
            probe_files: Vec::new(),
        }
    }

    /// A positive match with the given confidence and version.
    pub fn matched(confidence: f32, supported: bool, detected_version: Option<&str>) -> Self {
        Self {
            matched: true,
            confidence,
            supported,
            detected_version: detected_version.map(|v| v.to_string()),
            reasons: Vec::new(),
            warnings: Vec::new(),
            probe_files: Vec::new(),
        }
    }

    /// Add a reason line.
    pub fn with_reason(mut self, reason: &str) -> Self {
        self.reasons.push(reason.to_string());
        self
    }

    /// Add a warning line.
    pub fn with_warning(mut self, warning: &str) -> Self {
        self.warnings.push(warning.to_string());
        self
    }

    /// Request a probe file (must be a regular file present in the index).
    pub fn with_probe(mut self, path: &str) -> Self {
        self.probe_files.push(path.to_string());
        self
    }
}

/// A guest adapter plugin.
pub trait Plugin {
    /// Return the plugin identity document.
    fn info(&self) -> InfoResponse;
    /// Cheap, bounded detection against the supplied file index.
    fn detect(&self, request: &DetectRequest) -> DetectResponse;
    /// Build a JSON object shaped like `diag_core::DiagnosticBundle`.
    fn parse(&self, request: &ParseRequest) -> Result<serde_json::Value, String>;
}

fn error_json(message: &str) -> Vec<u8> {
    serde_json::json!({ "error": message })
        .to_string()
        .into_bytes()
}

/// Dispatch one ABI operation and return the JSON response bytes.
///
/// This is the function the generated `diagharbor_run` export delegates to; it
/// is public so plugins and embedders can unit-test their logic on the host
/// target without compiling to WebAssembly.
pub fn handle_request<P: Plugin + ?Sized>(plugin: &P, op: i32, input: &[u8]) -> Vec<u8> {
    match op {
        OP_INFO => match serde_json::to_vec(&plugin.info()) {
            Ok(bytes) => bytes,
            Err(e) => error_json(&format!("failed to serialize info response: {e}")),
        },
        OP_DETECT => {
            let request: DetectRequest = match serde_json::from_slice(input) {
                Ok(r) => r,
                Err(e) => {
                    return serde_json::to_vec(&DetectResponse::no_match(&format!(
                        "invalid detect request: {e}"
                    )))
                    .unwrap_or_else(|_| error_json("invalid detect request"));
                }
            };
            match serde_json::to_vec(&plugin.detect(&request)) {
                Ok(bytes) => bytes,
                Err(e) => error_json(&format!("failed to serialize detect response: {e}")),
            }
        }
        OP_PARSE => {
            let request: ParseRequest = match serde_json::from_slice(input) {
                Ok(r) => r,
                Err(e) => return error_json(&format!("invalid parse request: {e}")),
            };
            match plugin.parse(&request) {
                Ok(value) => match serde_json::to_vec(&value) {
                    Ok(bytes) => bytes,
                    Err(e) => error_json(&format!("failed to serialize parse response: {e}")),
                },
                Err(e) => error_json(&e),
            }
        }
        other => error_json(&format!("unsupported operation {other}")),
    }
}

/// Generate the ABI v1 exports for a plugin type that implements [`Plugin`] and
/// `Default`:
///
/// - `diagharbor_abi_version() -> i32` returns [`ABI_VERSION`].
/// - `diagharbor_alloc(len: i32) -> i32` allocates `len` zeroed bytes in guest
///   memory (the host owns nothing in the guest; memory is released when the
///   per-call store is dropped).
/// - `diagharbor_run(op: i32, in_ptr: i32, in_len: i32) -> i64` dispatches to
///   [`handle_request`] and returns `(out_ptr << 32) | out_len`.
///
/// The exports are only emitted for `wasm32` targets; on other targets the
/// macro expands to nothing so the crate still builds and tests on the host.
#[macro_export]
macro_rules! export_plugin {
    ($plugin:ty) => {
        #[cfg(target_arch = "wasm32")]
        static __DIAGHARBOR_PLUGIN: ::std::sync::OnceLock<$plugin> = ::std::sync::OnceLock::new();

        #[cfg(target_arch = "wasm32")]
        #[no_mangle]
        pub extern "C" fn diagharbor_abi_version() -> i32 {
            $crate::ABI_VERSION
        }

        #[cfg(target_arch = "wasm32")]
        #[no_mangle]
        pub extern "C" fn diagharbor_alloc(len: i32) -> i32 {
            if len <= 0 {
                return 0;
            }
            let mut buf = vec![0u8; len as usize];
            let ptr = buf.as_mut_ptr() as usize as i32;
            ::std::mem::forget(buf);
            ptr
        }

        #[cfg(target_arch = "wasm32")]
        #[no_mangle]
        pub extern "C" fn diagharbor_run(op: i32, in_ptr: i32, in_len: i32) -> i64 {
            let plugin =
                __DIAGHARBOR_PLUGIN.get_or_init(<$plugin as ::std::default::Default>::default);
            let input: &[u8] = if in_len <= 0 {
                &[]
            } else {
                // The host bounds-checks the pointer and length against guest memory
                // before calling; the buffer was allocated by `diagharbor_alloc`.
                unsafe {
                    ::std::slice::from_raw_parts(in_ptr as usize as *const u8, in_len as usize)
                }
            };
            let out = $crate::handle_request(plugin, op, input);
            let out_len = out.len() as i32;
            let out_ptr = out.as_ptr() as usize as i32;
            ::std::mem::forget(out);
            ((out_ptr as i64) << 32) | ((out_len as i64) & 0xffff_ffff)
        }
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct EchoPlugin;

    impl Plugin for EchoPlugin {
        fn info(&self) -> InfoResponse {
            InfoResponse::new("echo", "Echo Plugin", "1.2.3")
                .with_status(PluginStatus::Stable)
                .with_supported_versions(&["1"])
                .with_source_reference("https://example.invalid/echo")
        }

        fn detect(&self, request: &DetectRequest) -> DetectResponse {
            if request.find_ending_with("echo.json").is_some() {
                DetectResponse::matched(0.9, true, Some("1"))
                    .with_reason("echo.json found")
                    .with_probe("echo.json")
            } else {
                DetectResponse::no_match("echo.json not found")
            }
        }

        fn parse(&self, request: &ParseRequest) -> Result<serde_json::Value, String> {
            let content = request
                .content("echo.json")
                .ok_or_else(|| "echo.json was not provided".to_string())?;
            Ok(serde_json::json!({ "echo": content.text }))
        }
    }

    #[test]
    fn info_response_is_json() {
        let out = handle_request(&EchoPlugin, OP_INFO, b"");
        let v: serde_json::Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(v["abi"], 1);
        assert_eq!(v["id"], "echo");
        assert_eq!(v["status"], "stable");
        assert_eq!(v["supported_versions"][0], "1");
    }

    #[test]
    fn detect_matches_and_misses() {
        let req = serde_json::json!({
            "abi": 1, "op": "detect", "index_truncated": false,
            "files": [{"path": "bundle/echo.json", "size": 12, "kind": "file"}]
        });
        let out = handle_request(&EchoPlugin, OP_DETECT, req.to_string().as_bytes());
        let v: serde_json::Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(v["matched"], true);
        assert_eq!(v["confidence"], 0.9);
        assert_eq!(v["probe_files"][0], "echo.json");

        let miss = serde_json::json!({"abi": 1, "op": "detect", "files": []});
        let out = handle_request(&EchoPlugin, OP_DETECT, miss.to_string().as_bytes());
        let v: serde_json::Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(v["matched"], false);
        assert_eq!(v["reasons"][0], "echo.json not found");
    }

    #[test]
    fn parse_returns_bundle_json_and_errors_are_json() {
        let req = serde_json::json!({
            "abi": 1, "op": "parse", "files": [], "index_truncated": false,
            "contents": [{"path": "echo.json", "text": "hello", "truncated": false}]
        });
        let out = handle_request(&EchoPlugin, OP_PARSE, req.to_string().as_bytes());
        let v: serde_json::Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(v["echo"], "hello");

        let bad = handle_request(&EchoPlugin, OP_PARSE, b"not json");
        let v: serde_json::Value = serde_json::from_slice(&bad).unwrap();
        assert!(v["error"]
            .as_str()
            .unwrap()
            .contains("invalid parse request"));

        let missing = serde_json::json!({"abi": 1, "op": "parse", "files": [], "contents": []});
        let out = handle_request(&EchoPlugin, OP_PARSE, missing.to_string().as_bytes());
        let v: serde_json::Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(v["error"], "echo.json was not provided");
    }

    #[test]
    fn invalid_detect_request_becomes_no_match() {
        let out = handle_request(&EchoPlugin, OP_DETECT, b"{");
        let v: serde_json::Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(v["matched"], false);
        assert!(v["reasons"][0]
            .as_str()
            .unwrap()
            .contains("invalid detect request"));
    }

    #[test]
    fn unknown_operation_is_an_error() {
        let out = handle_request(&EchoPlugin, 99, b"");
        let v: serde_json::Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(v["error"], "unsupported operation 99");
    }

    #[test]
    fn file_index_helpers() {
        let req = DetectRequest {
            abi: 1,
            files: vec![
                FileEntry {
                    path: "dir/a.json".into(),
                    size: 1,
                    kind: KIND_FILE.into(),
                },
                FileEntry {
                    path: "dir/sub".into(),
                    size: 0,
                    kind: KIND_DIRECTORY.into(),
                },
                FileEntry {
                    path: "dir/b.log".into(),
                    size: 2,
                    kind: KIND_FILE.into(),
                },
            ],
            index_truncated: false,
        };
        assert!(req.find("dir/a.json").is_some());
        assert_eq!(req.find_ending_with(".log").unwrap().path, "dir/b.log");
        let under: Vec<&str> = req.files_under("dir/").map(|f| f.path.as_str()).collect();
        assert_eq!(under, vec!["dir/a.json", "dir/b.log"]);
    }
}
