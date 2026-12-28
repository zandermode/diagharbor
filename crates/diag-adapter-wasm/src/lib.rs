//! Sandboxed WebAssembly plugin runtime for third-party DiagHarbor adapters.
//!
//! # Security model
//!
//! A plugin is a self-contained WebAssembly module interpreted by [`wasmi`]. The
//! host instantiates a fresh [`Store`] for every operation, allows **zero
//! imports** (so a plugin cannot reach the filesystem, network, environment,
//! clocks or any host function), and enforces:
//!
//! - a module size limit before compilation/validation;
//! - a linear-memory ceiling (`StoreLimits`), with memory growth failures trapping;
//! - a deterministic instruction budget (fuel) reset before every call;
//! - a soft wall-clock deadline per call (see below);
//! - bounded input and output sizes for the host/guest JSON exchange;
//! - a bounded file index passed to `detect`/`parse`, and bounded probe reads.
//!
//! The host also validates every result: detection metadata is range-checked,
//! probe files must be regular files that already exist in the archive index,
//! and the IR returned by `parse` is parsed into the strongly-typed
//! [`DiagnosticBundle`], stripped of host-controlled fields (identity, source
//! hash, timestamps, counts, authenticity) and validated against
//! `diagnostic-bundle.schema.json`. Findings are always forced to
//! [`TrustState::Inferred`]; plugins cannot claim observed findings or
//! authenticated sources.
//!
//! Timeouts: fuel is the deterministic primary bound. wasmi 2.0.6 has no
//! epoch/interrupt hook, so the in-process fallback (`wall_clock_timeout_ms`
//! without a runner) is a soft deadline: the call runs on a worker thread and
//! the caller stops waiting and reports a timeout when the deadline passes,
//! while the detached guest thread keeps running until its fuel budget is
//! exhausted. For a **hard** wall-clock deadline, load the plugin with a
//! runner executable (`WasmPlugin::load_with_runner`,
//! `from_file_with_runner`, `load_signed_with_runner`,
//! `from_file_signed_with_runner`): each call is executed in a separate helper
//! process ([`RUNNER_ARG`], served by [`run_runner_stdio`]) that is killed when
//! the deadline expires. The CLI and desktop app load plugins with themselves
//! as the runner. Set `wall_clock_timeout_ms` to `0` to rely on fuel only.
//!
//! Signed plugins: [`WasmPlugin::load_signed`] / [`WasmPlugin::from_file_signed`]
//! verify a detached Ed25519 signature over the exact `.wasm` bytes against an
//! explicitly expected public key (see `diag-evidence`) before loading.
//!
//! # ABI version 1
//!
//! The guest module must export:
//!
//! | Export | Signature | Purpose |
//! | --- | --- | --- |
//! | `memory` | linear memory | Data exchange buffer |
//! | `diagharbor_abi_version` | `() -> i32` | Must return `1` |
//! | `diagharbor_alloc` | `(i32) -> i32` | Allocate `len` bytes, return a pointer (`0` = failure) |
//! | `diagharbor_run` | `(i32, i32, i32) -> i64` | Run op with `(op, in_ptr, in_len)`; return packed `(out_ptr << 32) \| out_len` (`0` = failure) |
//!
//! Operations (`op`):
//!
//! - `0` **info**: request `{"abi":1,"op":"info"}`. Response: `PluginInfo`.
//! - `1` **detect**: request `{"abi":1,"op":"detect","files":[{"path","size","kind"}],"index_truncated":bool}`.
//!   Response: `{"matched":bool,"confidence":0..1,"supported":bool,"detected_version":string|null,"reasons":[...],"warnings":[...],"probe_files":["path",...]}`.
//!   `probe_files` may only name regular files present in the supplied index
//!   (at most `max_probe_files`).
//! - `2` **parse**: request `{"abi":1,"op":"parse","files":[...],"index_truncated":bool,"contents":[{"path","text","truncated"}]}`.
//!   Response: a JSON object shaped like `DiagnosticBundle` (schema version
//!   [`SCHEMA_VERSION`]). The host sanitises and validates it before use.
//!
//! Requests and responses are UTF-8 JSON encoded in the guest's linear memory.
//! The host writes the request via `diagharbor_alloc`, then calls
//! `diagharbor_run`; the guest returns a pointer/length pair to its response.
//! The host never trusts pointers or lengths without bounds checks.
//!
//! # Example
//!
//! ```no_run
//! use diag_adapter_wasm::{WasmAdapter, WasmPlugin, WasmPluginLimits};
//! use diag_adapters::AdapterRegistry;
//!
//! # fn main() -> Result<(), diag_core::DiagError> {
//! let plugin = WasmPlugin::from_file("acme-adapter.wasm", WasmPluginLimits::default())?;
//! let mut registry = AdapterRegistry::new();
//! registry.register(Box::new(WasmAdapter::new(plugin)));
//! # Ok(()) }
//! ```

use chrono::Utc;
use diag_adapters::common::candidate_roots;
use diag_adapters::{AdapterStatus, DetectionResult, DiagnosticAdapter};
use diag_archive::{ArchiveReader, EntryKind};
use diag_core::{
    short_id, AuthenticityStatus, DiagError, DiagResult, DiagnosticBundle, ParseStatus,
    SecurityViolation, TrustState, SCHEMA_VERSION,
};
use diag_schema::validate_bundle;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use wasmi::{
    Config, Engine, Instance, Linker, Memory, Module, Store, StoreLimits, StoreLimitsBuilder,
    TypedFunc,
};

/// ABI version implemented by this host and required from plugins.
pub const PLUGIN_ABI_VERSION: i32 = 1;

pub const EXPORT_MEMORY: &str = "memory";
pub const EXPORT_ABI_VERSION: &str = "diagharbor_abi_version";
pub const EXPORT_ALLOC: &str = "diagharbor_alloc";
pub const EXPORT_RUN: &str = "diagharbor_run";

/// `op` value for the info request.
pub const OP_INFO: i32 = 0;
/// `op` value for the detect request.
pub const OP_DETECT: i32 = 1;
/// `op` value for the parse request.
pub const OP_PARSE: i32 = 2;

/// Command-line argument that switches a DiagHarbor binary into plugin-runner
/// mode. The runner reads one JSON request from stdin and writes one JSON
/// response to stdout; it is an internal protocol used for hard wall-clock
/// timeouts.
pub const RUNNER_ARG: &str = "__diagharbor-plugin-call";
const RUNNER_ABI: u32 = 1;
const MAX_RUNNER_REQUEST_BYTES: usize = 64 * 1024 * 1024;

/// Resource limits for one plugin. Every field is enforced by the host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WasmPluginLimits {
    /// Maximum size of the `.wasm` module file.
    pub max_module_bytes: usize,
    /// Maximum linear memory per store (each call gets a fresh store).
    pub max_memory_bytes: usize,
    /// Deterministic instruction budget per operation call.
    pub fuel_per_call: u64,
    /// Wall-clock deadline per operation call in milliseconds. `0` disables it
    /// (fuel only). With a runner configured the helper process is killed when
    /// the deadline expires (hard deadline); without a runner the sandboxed
    /// guest thread is detached and left to exhaust its fuel budget (soft
    /// deadline).
    pub wall_clock_timeout_ms: u64,
    /// Maximum request size written into guest memory.
    pub max_input_bytes: usize,
    /// Maximum response size read back from guest memory.
    pub max_output_bytes: usize,
    /// Maximum number of probe files a plugin may request after detection.
    pub max_probe_files: usize,
    /// Maximum bytes read from each probe file.
    pub max_probe_file_bytes: usize,
    /// Maximum archive entries included in the file index sent to the plugin.
    pub max_index_entries: usize,
}

impl Default for WasmPluginLimits {
    fn default() -> Self {
        Self {
            max_module_bytes: 8 * 1024 * 1024,
            max_memory_bytes: 64 * 1024 * 1024,
            fuel_per_call: 200_000_000,
            wall_clock_timeout_ms: 30_000,
            max_input_bytes: 4 * 1024 * 1024,
            max_output_bytes: 8 * 1024 * 1024,
            max_probe_files: 8,
            max_probe_file_bytes: 512 * 1024,
            max_index_entries: 10_000,
        }
    }
}

/// Identity document a plugin returns for the `info` operation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginInfo {
    pub abi: u32,
    pub id: String,
    pub name: String,
    pub version: String,
    pub status: AdapterStatus,
    #[serde(default)]
    pub supported_versions: Vec<String>,
    #[serde(default)]
    pub source_reference: String,
}

impl PluginInfo {
    fn placeholder() -> Self {
        Self {
            abi: PLUGIN_ABI_VERSION as u32,
            id: "<unidentified>".to_string(),
            name: "<unidentified>".to_string(),
            version: "0.0.0".to_string(),
            status: AdapterStatus::Beta,
            supported_versions: Vec::new(),
            source_reference: String::new(),
        }
    }
}

struct HostState {
    limits: StoreLimits,
}

fn read_module_file(path: &Path, limits: &WasmPluginLimits) -> DiagResult<Vec<u8>> {
    let meta = std::fs::metadata(path).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            DiagError::NotFound(format!("WASM plugin not found: {}", path.display()))
        } else {
            DiagError::Io(format!("{}: {e}", path.display()))
        }
    })?;
    if !meta.is_file() {
        return Err(DiagError::Io(format!(
            "{} is not a regular file",
            path.display()
        )));
    }
    if meta.len() > limits.max_module_bytes as u64 {
        return Err(DiagError::LimitExceeded(format!(
            "WASM plugin {} is {} bytes, limit is {} bytes",
            path.display(),
            meta.len(),
            limits.max_module_bytes
        )));
    }
    std::fs::read(path).map_err(|e| DiagError::Io(format!("{}: {e}", path.display())))
}

/// A validated, loaded WebAssembly adapter plugin.
///
/// Loading validates the module, rejects host imports and queries the plugin's
/// identity. Every subsequent call runs in a fresh store with its own fuel and
/// memory budget, so plugins cannot carry state or resources between calls.
#[derive(Clone)]
pub struct WasmPlugin {
    engine: Engine,
    module: Module,
    wasm: Arc<[u8]>,
    info: PluginInfo,
    sha256: String,
    limits: WasmPluginLimits,
    /// Optional helper executable used for hard wall-clock timeouts.
    runner: Option<PathBuf>,
}

impl std::fmt::Debug for WasmPlugin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WasmPlugin")
            .field("id", &self.info.id)
            .field("version", &self.info.version)
            .field("sha256", &self.sha256)
            .finish()
    }
}

impl WasmPlugin {
    /// Load and validate a plugin from WASM bytes.
    pub fn load(wasm: &[u8], limits: WasmPluginLimits) -> DiagResult<Self> {
        Self::load_with_runner(wasm, limits, None)
    }

    /// Load and validate a plugin from WASM bytes, executing guest calls in a
    /// helper process when `runner` is set. Each call runs
    /// `<runner> __diagharbor-plugin-call` and the helper is killed when
    /// `wall_clock_timeout_ms` expires (hard wall-clock deadline).
    pub fn load_with_runner(
        wasm: &[u8],
        limits: WasmPluginLimits,
        runner: Option<PathBuf>,
    ) -> DiagResult<Self> {
        if wasm.is_empty() {
            return Err(DiagError::Adapter("WASM plugin is empty".into()));
        }
        if wasm.len() > limits.max_module_bytes {
            return Err(DiagError::LimitExceeded(format!(
                "WASM plugin is {} bytes, limit is {} bytes",
                wasm.len(),
                limits.max_module_bytes
            )));
        }
        let mut config = Config::default();
        config.consume_fuel(true);
        let engine = Engine::new(&config);
        let module = Module::new(&engine, wasm)
            .map_err(|e| DiagError::Adapter(format!("invalid WASM plugin module: {e}")))?;
        if module.imports().next().is_some() {
            return Err(DiagError::Adapter(
                "WASM plugin declares host imports; plugins must be self-contained and cannot import host functions, memories, tables or globals"
                    .into(),
            ));
        }
        let sha256 = hex::encode(Sha256::digest(wasm));
        let mut plugin = Self {
            engine,
            module,
            wasm: Arc::from(wasm),
            info: PluginInfo::placeholder(),
            sha256,
            limits,
            runner,
        };
        let info_value =
            plugin.call_json(OP_INFO, &json!({"abi": PLUGIN_ABI_VERSION, "op": "info"}))?;
        let info: PluginInfo = serde_json::from_value(info_value).map_err(|e| {
            DiagError::Adapter(format!(
                "WASM plugin returned an invalid info document: {e}"
            ))
        })?;
        validate_info(&info)?;
        plugin.info = info;
        Ok(plugin)
    }

    /// Return a copy of this plugin that runs guest calls in `runner` for hard
    /// wall-clock deadlines.
    pub fn with_runner(mut self, runner: impl Into<PathBuf>) -> Self {
        self.runner = Some(runner.into());
        self
    }

    /// Return a copy of this plugin with a different wall-clock deadline in
    /// milliseconds (`0` disables the deadline and relies on fuel only).
    ///
    /// This is useful when a generous deadline is needed to load the module
    /// (process start-up plus module compilation) but a tighter deadline is
    /// wanted for later `detect`/`parse` calls.
    pub fn with_wall_clock_timeout_ms(mut self, timeout_ms: u64) -> Self {
        self.limits.wall_clock_timeout_ms = timeout_ms;
        self
    }

    /// Load a plugin from a `.wasm` file. Refuses anything but a regular file.
    pub fn from_file(path: impl AsRef<Path>, limits: WasmPluginLimits) -> DiagResult<Self> {
        Self::from_file_with_runner(path, limits, None)
    }

    /// Load a plugin from a `.wasm` file with an optional hard-timeout runner.
    pub fn from_file_with_runner(
        path: impl AsRef<Path>,
        limits: WasmPluginLimits,
        runner: Option<PathBuf>,
    ) -> DiagResult<Self> {
        let bytes = read_module_file(path.as_ref(), &limits)?;
        Self::load_with_runner(&bytes, limits, runner)
    }

    /// Verify a detached Ed25519 signature over the exact `.wasm` bytes against
    /// an explicitly expected public key (hex, or a JSON key file path is not
    /// accepted here — pass the hex public key).
    pub fn verify_plugin_signature(
        wasm: &[u8],
        signature_json: &str,
        expected_public_key: &str,
    ) -> DiagResult<()> {
        if expected_public_key.trim().is_empty() {
            return Err(DiagError::Adapter(
                "an expected public key is required to verify a WASM plugin signature".into(),
            ));
        }
        let check = diag_evidence::check_plugin_signature(
            wasm,
            signature_json,
            Some(expected_public_key.trim()),
        );
        if check.status == diag_evidence::SignatureStatus::Valid
            && check.trusted_key_match == Some(true)
        {
            return Ok(());
        }
        let status = match check.status {
            diag_evidence::SignatureStatus::Valid => "valid",
            diag_evidence::SignatureStatus::Invalid => "invalid",
            diag_evidence::SignatureStatus::KeyMismatch => "key_mismatch",
            diag_evidence::SignatureStatus::Malformed => "malformed",
        };
        Err(DiagError::Adapter(format!(
            "WASM plugin signature verification failed ({status}): {}",
            check.detail.unwrap_or_else(|| {
                "signature does not match the module bytes and expected key".into()
            })
        )))
    }

    /// Verify a detached signature and load the signed WASM module.
    pub fn load_signed(
        wasm: &[u8],
        limits: WasmPluginLimits,
        signature_json: &str,
        expected_public_key: &str,
    ) -> DiagResult<Self> {
        Self::load_signed_with_runner(wasm, limits, signature_json, expected_public_key, None)
    }

    /// Verify a detached signature and load the signed WASM module with an
    /// optional hard-timeout runner.
    pub fn load_signed_with_runner(
        wasm: &[u8],
        limits: WasmPluginLimits,
        signature_json: &str,
        expected_public_key: &str,
        runner: Option<PathBuf>,
    ) -> DiagResult<Self> {
        Self::verify_plugin_signature(wasm, signature_json, expected_public_key)?;
        Self::load_with_runner(wasm, limits, runner)
    }

    /// Load a signed `.wasm` file after verifying its detached signature.
    pub fn from_file_signed(
        path: impl AsRef<Path>,
        limits: WasmPluginLimits,
        signature_json: &str,
        expected_public_key: &str,
    ) -> DiagResult<Self> {
        Self::from_file_signed_with_runner(path, limits, signature_json, expected_public_key, None)
    }

    /// Load a signed `.wasm` file with an optional hard-timeout runner.
    pub fn from_file_signed_with_runner(
        path: impl AsRef<Path>,
        limits: WasmPluginLimits,
        signature_json: &str,
        expected_public_key: &str,
        runner: Option<PathBuf>,
    ) -> DiagResult<Self> {
        let bytes = read_module_file(path.as_ref(), &limits)?;
        Self::load_signed_with_runner(&bytes, limits, signature_json, expected_public_key, runner)
    }

    pub fn info(&self) -> &PluginInfo {
        &self.info
    }

    /// SHA-256 of the `.wasm` module bytes (lower-case hex).
    pub fn sha256(&self) -> &str {
        &self.sha256
    }

    pub fn limits(&self) -> &WasmPluginLimits {
        &self.limits
    }

    /// Run detection. Errors are reported as a non-match with the error text in
    /// `reasons`; the registry therefore never selects a failing plugin.
    pub fn detect(&self, source: &dyn ArchiveReader) -> DetectionResult {
        match self.detect_inner(source) {
            Ok((detection, _probes)) => detection,
            Err(err) => DetectionResult {
                adapter_id: self.info.id.clone(),
                adapter_name: self.info.name.clone(),
                matched: false,
                confidence: 0.0,
                detected_version: None,
                supported: true,
                status: self.info.status,
                reasons: vec![format!("WASM plugin error: {err}")],
                warnings: Vec::new(),
            },
        }
    }

    /// Detect and parse a bundle into the Unified Diagnostic IR.
    pub fn parse(&self, source: &dyn ArchiveReader) -> DiagResult<DiagnosticBundle> {
        let (detection, probes) = self.detect_inner(source)?;
        if !detection.matched {
            return Err(DiagError::Adapter(format!(
                "WASM plugin '{}' did not detect this bundle: {}",
                self.info.id,
                detection.reasons.join("; ")
            )));
        }
        if !detection.supported {
            return Err(DiagError::UnsupportedFormat(format!(
                "{} detected{} but plugin '{}' does not support it: {}",
                self.info.name,
                detection
                    .detected_version
                    .as_ref()
                    .map(|v| format!(" (version {v})"))
                    .unwrap_or_default(),
                self.info.id,
                detection.reasons.join("; ")
            )));
        }

        let (files, index_truncated) = self.build_index(source);
        let mut host_warnings: Vec<String> = Vec::new();
        if index_truncated {
            host_warnings.push(format!(
                "bundle index was truncated to {} entries for the plugin; files beyond the limit were not visible to it",
                self.limits.max_index_entries
            ));
        }
        let mut contents = Vec::with_capacity(probes.len());
        for path in &probes {
            let entry = source.entry(path).ok_or_else(|| {
                DiagError::Adapter(format!(
                    "probe file '{path}' disappeared from the archive index"
                ))
            })?;
            let want = usize::try_from(entry.size.min(self.limits.max_probe_file_bytes as u64))
                .unwrap_or(self.limits.max_probe_file_bytes);
            let bytes = if want == 0 {
                Vec::new()
            } else {
                source.read_range(path, 0, want)?
            };
            let truncated = entry.size > bytes.len() as u64;
            if truncated {
                host_warnings.push(format!(
                    "probe file '{path}' was truncated to {} bytes (plugin limit)",
                    bytes.len()
                ));
            }
            contents.push(json!({
                "path": path,
                "text": String::from_utf8_lossy(&bytes),
                "truncated": truncated,
            }));
        }

        let request = json!({
            "abi": PLUGIN_ABI_VERSION,
            "op": "parse",
            "files": files,
            "index_truncated": index_truncated,
            "contents": contents,
        });
        let value = self.call_json(OP_PARSE, &request)?;
        let bundle: DiagnosticBundle = serde_json::from_value(value).map_err(|e| {
            DiagError::Adapter(format!(
                "WASM plugin '{}' returned IR JSON that is not a valid DiagnosticBundle: {e}",
                self.info.id
            ))
        })?;
        self.sanitize_bundle(bundle, source, &detection, host_warnings)
    }

    // ----- internals -------------------------------------------------------

    fn build_index(&self, source: &dyn ArchiveReader) -> (Vec<Value>, bool) {
        let mut files = Vec::new();
        let mut truncated = false;
        for entry in source.entries() {
            if files.len() >= self.limits.max_index_entries {
                truncated = true;
                break;
            }
            let kind = match entry.kind {
                EntryKind::File => "file",
                EntryKind::Directory => "directory",
                EntryKind::Symlink => "symlink",
                EntryKind::Special => "special",
            };
            files.push(json!({
                "path": entry.path,
                "size": entry.size,
                "kind": kind,
            }));
        }
        (files, truncated)
    }

    fn detect_inner(
        &self,
        source: &dyn ArchiveReader,
    ) -> DiagResult<(DetectionResult, Vec<String>)> {
        let (files, index_truncated) = self.build_index(source);
        let request = json!({
            "abi": PLUGIN_ABI_VERSION,
            "op": "detect",
            "files": files,
            "index_truncated": index_truncated,
        });
        let value = self.call_json(OP_DETECT, &request)?;
        let resp: DetectResponse = serde_json::from_value(value).map_err(|e| {
            DiagError::Adapter(format!(
                "WASM plugin '{}' returned an invalid detect response: {e}",
                self.info.id
            ))
        })?;
        let reasons = bounded_list(resp.reasons, 16, 512);
        let warnings = bounded_list(resp.warnings, 16, 512);
        if !resp.matched {
            return Ok((
                DetectionResult {
                    adapter_id: self.info.id.clone(),
                    adapter_name: self.info.name.clone(),
                    matched: false,
                    confidence: 0.0,
                    detected_version: None,
                    supported: true,
                    status: self.info.status,
                    reasons,
                    warnings,
                },
                Vec::new(),
            ));
        }
        let confidence = resp.confidence.ok_or_else(|| {
            DiagError::Adapter(format!(
                "WASM plugin '{}' matched but omitted 'confidence'",
                self.info.id
            ))
        })?;
        if !confidence.is_finite() || !(0.0..=1.0).contains(&confidence) {
            return Err(DiagError::Adapter(format!(
                "WASM plugin '{}' returned confidence {confidence} outside 0.0..=1.0",
                self.info.id
            )));
        }
        let supported = resp.supported.ok_or_else(|| {
            DiagError::Adapter(format!(
                "WASM plugin '{}' matched but omitted 'supported'",
                self.info.id
            ))
        })?;
        let detected_version = resp
            .detected_version
            .as_deref()
            .map(|v| truncate_chars(v.trim(), 64))
            .filter(|v| !v.is_empty());

        let mut probes: Vec<String> = Vec::new();
        if supported {
            for path in resp.probe_files {
                // Only regular files that exist in the host's own index can be
                // requested. A plugin cannot invent paths or read links/devices.
                let Some(entry) = source.entry(&path) else {
                    return Err(DiagError::Security(SecurityViolation::NotRegularFile(
                        format!(
                            "WASM plugin '{}' requested probe file '{path}' which is not in the bundle index",
                            self.info.id
                        ),
                    )));
                };
                if entry.kind != EntryKind::File {
                    return Err(DiagError::Security(SecurityViolation::NotRegularFile(
                        format!(
                            "WASM plugin '{}' requested probe file '{path}' which is not a regular file",
                            self.info.id
                        ),
                    )));
                }
                if !probes.contains(&path) {
                    if probes.len() >= self.limits.max_probe_files {
                        return Err(DiagError::LimitExceeded(format!(
                            "WASM plugin '{}' requested more than {} probe files",
                            self.info.id, self.limits.max_probe_files
                        )));
                    }
                    probes.push(path);
                }
            }
        }

        let detection = DetectionResult {
            adapter_id: self.info.id.clone(),
            adapter_name: self.info.name.clone(),
            matched: true,
            confidence,
            detected_version,
            supported,
            status: self.info.status,
            reasons,
            warnings,
        };
        Ok((detection, probes))
    }

    fn sanitize_bundle(
        &self,
        mut bundle: DiagnosticBundle,
        source: &dyn ArchiveReader,
        detection: &DetectionResult,
        mut host_warnings: Vec<String>,
    ) -> DiagResult<DiagnosticBundle> {
        if bundle.schema_version != SCHEMA_VERSION {
            return Err(DiagError::Schema(format!(
                "WASM plugin '{}' declared schema_version '{}' but this host requires '{SCHEMA_VERSION}'",
                self.info.id, bundle.schema_version
            )));
        }
        let now = Utc::now();
        let source_hash = source.source_hash().ok();
        let total_uncompressed: u64 = source
            .entries()
            .iter()
            .filter(|e| e.kind == EntryKind::File)
            .map(|e| e.size)
            .fold(0u64, u64::saturating_add);
        let bundle_id = short_id(
            "bnd",
            format!(
                "{}:{}:{}",
                self.info.id,
                source.source_name(),
                source_hash.as_deref().unwrap_or("unhashed")
            )
            .as_bytes(),
        );

        let metadata = &mut bundle.metadata;
        metadata.bundle_id = bundle_id;
        metadata.title = if metadata.title.trim().is_empty() {
            format!("{} · {}", self.info.name, source.source_name())
        } else {
            truncate_chars(metadata.title.trim(), 300)
        };
        metadata.imported_at = now;
        metadata.parsed_at = now;
        metadata.adapter_id = self.info.id.clone();
        metadata.adapter_name = self.info.name.clone();
        metadata.adapter_version = self.info.version.clone();
        metadata.schema_version = SCHEMA_VERSION.to_string();
        metadata.format = source.format().as_str().to_string();
        metadata.source_file_name = source.source_name();
        metadata.source_sha256 = source_hash;
        metadata.entry_count = source.entries().len();
        metadata.total_uncompressed_bytes = total_uncompressed;
        if metadata.parse_status == ParseStatus::Pending {
            metadata.parse_status = if bundle.logs.iter().any(|l| {
                matches!(
                    l.parse_status,
                    ParseStatus::Partial | ParseStatus::Failed | ParseStatus::Unparsed
                )
            }) {
                ParseStatus::Partial
            } else {
                ParseStatus::Parsed
            };
        }
        metadata.warnings.truncate(64);
        metadata.limitations.truncate(64);

        let roots = candidate_roots(source);
        let source_info = &mut bundle.source;
        source_info.kind = self.info.id.clone();
        source_info.archive_format = source.format().as_str().to_string();
        source_info.detected_version = detection.detected_version.clone();
        // Host-enforced: a plugin can never authenticate its own input.
        source_info.authenticity = AuthenticityStatus::NotVerified;
        if let Some(prefix) = source_info.root_prefix.clone() {
            if !prefix.is_empty() && !roots.iter().any(|r| r == &prefix) {
                host_warnings.push(format!(
                    "plugin-declared root_prefix '{prefix}' is not a top-level directory of the bundle; cleared"
                ));
                source_info.root_prefix = None;
            }
        }
        if let Some(manifest_path) = source_info.manifest_path.clone() {
            let exists = matches!(
                source.entry(&manifest_path),
                Some(e) if e.kind == EntryKind::File
            );
            if !exists {
                host_warnings.push(format!(
                    "plugin-declared manifest_path '{manifest_path}' is not a regular file in the bundle; cleared"
                ));
                source_info.manifest_path = None;
            }
        }
        source_info.notes.truncate(32);

        let mut downgraded = 0usize;
        for finding in &mut bundle.findings {
            if finding.trust_state != TrustState::Inferred {
                finding.trust_state = TrustState::Inferred;
                downgraded += 1;
            }
        }
        if downgraded > 0 {
            host_warnings.push(format!(
                "plugin marked {downgraded} finding(s) as observed; the host downgraded them to inferred because findings are derived conclusions"
            ));
        }
        for item in &mut bundle.evidence {
            item.adapter_id = self.info.id.clone();
            item.trust_state = match source.entry(&item.path) {
                Some(e) if e.kind == EntryKind::File => TrustState::Observed,
                _ => TrustState::Unknown,
            };
        }

        let short_hash = &self.sha256[..self.sha256.len().min(16)];
        bundle.metadata.limitations.push(format!(
            "Produced by sandboxed WebAssembly plugin '{}' v{} (sha256 {short_hash}…). The plugin is untrusted code; its output was sanitised and schema-validated by the host and findings were forced to inferred.",
            self.info.id, self.info.version
        ));
        bundle.metadata.warnings.append(&mut host_warnings);
        bundle.metadata.warnings.truncate(96);

        validate_bundle(&bundle).map_err(|e| {
            DiagError::Schema(format!(
                "WASM plugin '{}' produced IR that violates the bundle schema: {e}",
                self.info.id
            ))
        })?;
        Ok(bundle)
    }

    fn call_json(&self, op: i32, request: &Value) -> DiagResult<Value> {
        let input = serde_json::to_vec(request)
            .map_err(|e| DiagError::Other(format!("failed to encode plugin request: {e}")))?;
        let output = self.call_raw(op, &input)?;
        serde_json::from_slice(&output).map_err(|e| {
            DiagError::Adapter(format!(
                "WASM plugin '{}' returned invalid JSON for op {op}: {e}",
                self.info.id
            ))
        })
    }

    fn map_wasmi_error(
        &self,
        _store: &Store<HostState>,
        stage: &str,
        err: wasmi::Error,
    ) -> DiagError {
        let out_of_fuel = err.as_trap_code() == Some(wasmi::TrapCode::OutOfFuel)
            || err.to_string().contains("out of fuel");
        if out_of_fuel {
            DiagError::LimitExceeded(format!(
                "WASM plugin '{}' exhausted its fuel budget ({}) during {stage}",
                self.info.id, self.limits.fuel_per_call
            ))
        } else {
            DiagError::Adapter(format!(
                "WASM plugin '{}' trapped during {stage}: {err}",
                self.info.id
            ))
        }
    }

    /// Run one host/guest exchange. With a runner configured (and a non-zero
    /// deadline) the call runs in a helper process that is killed when the
    /// deadline expires. Otherwise the call runs in-process with a soft
    /// wall-clock deadline when configured.
    fn call_raw(&self, op: i32, input: &[u8]) -> DiagResult<Vec<u8>> {
        if input.len() > self.limits.max_input_bytes {
            return Err(DiagError::LimitExceeded(format!(
                "plugin request is {} bytes, limit is {} bytes",
                input.len(),
                self.limits.max_input_bytes
            )));
        }
        let timeout_ms = self.limits.wall_clock_timeout_ms;
        if timeout_ms == 0 {
            return self.call_raw_inner(op, input);
        }
        if let Some(runner) = &self.runner {
            return self.call_raw_process(runner, op, input);
        }
        let this = self.clone();
        let input = input.to_vec();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::Builder::new()
            .name("diagharbor-wasm-call".into())
            .spawn(move || {
                let _ = tx.send(this.call_raw_inner(op, &input));
            })
            .map_err(|e| {
                DiagError::Adapter(format!("failed to start WASM plugin worker thread: {e}"))
            })?;
        match rx.recv_timeout(std::time::Duration::from_millis(timeout_ms)) {
            Ok(result) => result,
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                Err(DiagError::LimitExceeded(format!(
                    "WASM plugin '{}' exceeded its {timeout_ms} ms wall-clock deadline during op {op}; the sandboxed guest thread is detached and can only continue until its fuel budget ({}) is exhausted",
                    self.info.id, self.limits.fuel_per_call
                )))
            }
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                Err(DiagError::Adapter(format!(
                    "WASM plugin '{}' worker thread ended without returning a result",
                    self.info.id
                )))
            }
        }
    }

    /// Run one call in a helper process (`runner __diagharbor-plugin-call`) and
    /// kill it when the wall-clock deadline expires.
    fn call_raw_process(&self, runner: &Path, op: i32, input: &[u8]) -> DiagResult<Vec<u8>> {
        use std::io::{Read, Write};
        use std::process::Command;
        let timeout_ms = self.limits.wall_clock_timeout_ms;
        let request = RunnerRequest {
            abi: RUNNER_ABI,
            limits: self.limits.clone(),
            op,
            wasm_hex: hex::encode(&self.wasm[..]),
            input_hex: hex::encode(input),
        };
        let payload = serde_json::to_vec(&request).map_err(|e| {
            DiagError::Adapter(format!("failed to encode plugin runner request: {e}"))
        })?;
        let mut child = Command::new(runner)
            .arg(RUNNER_ARG)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null())
            .spawn()
            .map_err(|e| {
                DiagError::Adapter(format!(
                    "failed to start WASM plugin runner {}: {e}",
                    runner.display()
                ))
            })?;
        let mut stdin = child
            .stdin
            .take()
            .ok_or_else(|| DiagError::Adapter("WASM plugin runner stdin unavailable".into()))?;
        let mut stdout = child
            .stdout
            .take()
            .ok_or_else(|| DiagError::Adapter("WASM plugin runner stdout unavailable".into()))?;
        let io_thread = std::thread::Builder::new()
            .name("diagharbor-wasm-runner-io".into())
            .spawn(move || {
                let write_result = stdin.write_all(&payload).and_then(|_| stdin.flush());
                drop(stdin);
                let mut out = Vec::new();
                let read_result = stdout.read_to_end(&mut out);
                (write_result, read_result, out)
            })
            .map_err(|e| {
                let _ = child.kill();
                let _ = child.wait();
                DiagError::Adapter(format!("failed to start plugin runner I/O thread: {e}"))
            })?;

        let deadline = std::time::Instant::now() + std::time::Duration::from_millis(timeout_ms);
        let status = loop {
            match child.try_wait() {
                Ok(Some(status)) => break status,
                Ok(None) => {
                    if std::time::Instant::now() >= deadline {
                        let _ = child.kill();
                        let _ = child.wait();
                        let _ = io_thread.join();
                        return Err(DiagError::LimitExceeded(format!(
                            "WASM plugin '{}' exceeded its {timeout_ms} ms wall-clock deadline during op {op}; the runner process was killed",
                            self.info.id
                        )));
                    }
                    std::thread::sleep(std::time::Duration::from_millis(2));
                }
                Err(e) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = io_thread.join();
                    return Err(DiagError::Io(format!(
                        "failed to wait for WASM plugin runner: {e}"
                    )));
                }
            }
        };
        let (write_result, read_result, out) = io_thread
            .join()
            .map_err(|_| DiagError::Adapter("WASM plugin runner I/O thread panicked".into()))?;
        let response: RunnerResponse = serde_json::from_slice(&out).map_err(|e| {
            let write_err = write_result
                .err()
                .map(|w| format!("; request write failed: {w}"))
                .unwrap_or_default();
            let read_err = read_result
                .err()
                .map(|r| format!("; response read failed: {r}"))
                .unwrap_or_default();
            DiagError::Adapter(format!(
                "WASM plugin runner returned an invalid response (exit status {status}{write_err}{read_err}): {e}"
            ))
        })?;
        if response.ok {
            let output_hex = response.output_hex.unwrap_or_default();
            return hex::decode(output_hex).map_err(|e| {
                DiagError::Adapter(format!(
                    "WASM plugin runner returned invalid output hex: {e}"
                ))
            });
        }
        Err(error_from_runner(
            response.error_code.as_deref().unwrap_or("E_ADAPTER"),
            response
                .error_message
                .unwrap_or_else(|| "plugin runner reported an error".into()),
        ))
    }

    fn call_raw_inner(&self, op: i32, input: &[u8]) -> DiagResult<Vec<u8>> {
        if input.len() > self.limits.max_input_bytes {
            return Err(DiagError::LimitExceeded(format!(
                "plugin request is {} bytes, limit is {} bytes",
                input.len(),
                self.limits.max_input_bytes
            )));
        }
        let store_limits = StoreLimitsBuilder::new()
            .memory_size(self.limits.max_memory_bytes)
            .memories(1)
            .tables(4)
            .table_elements(1024)
            .instances(1)
            .trap_on_grow_failure(true)
            .build();
        let mut store = Store::new(
            &self.engine,
            HostState {
                limits: store_limits,
            },
        );
        store.limiter(|state| &mut state.limits);
        store.set_fuel(self.limits.fuel_per_call).map_err(|e| {
            DiagError::Adapter(format!("failed to configure plugin fuel budget: {e}"))
        })?;

        let linker = Linker::<HostState>::new(&self.engine);
        let instance: Instance = linker
            .instantiate_and_start(&mut store, &self.module)
            .map_err(|e| self.map_wasmi_error(&store, "instantiation", e))?;

        let memory: Memory = instance.get_memory(&store, EXPORT_MEMORY).ok_or_else(|| {
            DiagError::Adapter(format!(
                "WASM plugin '{}' must export a linear memory named '{EXPORT_MEMORY}'",
                self.info.id
            ))
        })?;

        let abi_func: TypedFunc<(), i32> = instance
            .get_typed_func(&store, EXPORT_ABI_VERSION)
            .map_err(|e| {
                DiagError::Adapter(format!(
                    "WASM plugin '{}' must export {EXPORT_ABI_VERSION}() -> i32: {e}",
                    self.info.id
                ))
            })?;
        let abi = abi_func
            .call(&mut store, ())
            .map_err(|e| self.map_wasmi_error(&store, "ABI version check", e))?;
        if abi != PLUGIN_ABI_VERSION {
            return Err(DiagError::Adapter(format!(
                "WASM plugin '{}' declares ABI {abi} but this host supports ABI {PLUGIN_ABI_VERSION}",
                self.info.id
            )));
        }

        let alloc_func: TypedFunc<i32, i32> =
            instance.get_typed_func(&store, EXPORT_ALLOC).map_err(|e| {
                DiagError::Adapter(format!(
                    "WASM plugin '{}' must export {EXPORT_ALLOC}(i32) -> i32: {e}",
                    self.info.id
                ))
            })?;
        let run_func: TypedFunc<(i32, i32, i32), i64> =
            instance.get_typed_func(&store, EXPORT_RUN).map_err(|e| {
                DiagError::Adapter(format!(
                    "WASM plugin '{}' must export {EXPORT_RUN}(i32, i32, i32) -> i64: {e}",
                    self.info.id
                ))
            })?;

        let input_len = i32::try_from(input.len()).map_err(|_| {
            DiagError::LimitExceeded("plugin request length does not fit in i32".into())
        })?;
        let in_ptr = if input.is_empty() {
            0i32
        } else {
            let ptr = alloc_func
                .call(&mut store, input_len)
                .map_err(|e| self.map_wasmi_error(&store, "allocation", e))?;
            if ptr <= 0 {
                return Err(DiagError::Adapter(format!(
                    "WASM plugin '{}' failed to allocate {input_len} bytes",
                    self.info.id
                )));
            }
            let start = ptr as usize;
            let end = start.checked_add(input.len()).ok_or_else(|| {
                DiagError::Adapter(format!(
                    "WASM plugin '{}' returned an overflowing allocation pointer",
                    self.info.id
                ))
            })?;
            let mem_len = memory.data(&store).len();
            if end > mem_len {
                return Err(DiagError::Adapter(format!(
                    "WASM plugin '{}' allocated {start}..{end} outside its {mem_len}-byte memory",
                    self.info.id
                )));
            }
            memory.data_mut(&mut store)[start..end].copy_from_slice(input);
            ptr
        };

        let packed = run_func
            .call(&mut store, (op, in_ptr, input_len))
            .map_err(|e| self.map_wasmi_error(&store, &format!("op {op}"), e))?;
        let packed = packed as u64;
        let out_ptr = (packed >> 32) as u32;
        let out_len = (packed & 0xffff_ffff) as u32;
        if out_ptr == 0 && out_len == 0 {
            return Err(DiagError::Adapter(format!(
                "WASM plugin '{}' reported failure for op {op}",
                self.info.id
            )));
        }
        if out_ptr == 0 {
            return Err(DiagError::Adapter(format!(
                "WASM plugin '{}' returned a null output pointer for op {op}",
                self.info.id
            )));
        }
        if out_len as usize > self.limits.max_output_bytes {
            return Err(DiagError::LimitExceeded(format!(
                "WASM plugin '{}' returned {out_len} bytes for op {op}, limit is {} bytes",
                self.info.id, self.limits.max_output_bytes
            )));
        }
        let start = out_ptr as usize;
        let end = start.checked_add(out_len as usize).ok_or_else(|| {
            DiagError::Adapter(format!(
                "WASM plugin '{}' returned an overflowing output range",
                self.info.id
            ))
        })?;
        let data = memory.data(&store);
        if end > data.len() {
            return Err(DiagError::Adapter(format!(
                "WASM plugin '{}' returned output range {start}..{end} outside its {}-byte memory",
                self.info.id,
                data.len()
            )));
        }
        Ok(data[start..end].to_vec())
    }
}

#[derive(Debug, Serialize, Deserialize)]
struct RunnerRequest {
    abi: u32,
    limits: WasmPluginLimits,
    op: i32,
    wasm_hex: String,
    input_hex: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct RunnerResponse {
    ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    output_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    error_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    error_message: Option<String>,
}

impl RunnerResponse {
    fn err(code: &str, message: impl Into<String>) -> Self {
        Self {
            ok: false,
            output_hex: None,
            error_code: Some(code.to_string()),
            error_message: Some(message.into()),
        }
    }
}

/// Serve one plugin-runner request on stdin/stdout and return the process exit
/// code. DiagHarbor binaries call this when their first argument is
/// [`RUNNER_ARG`]; the helper itself never touches user files, network or
/// environment, it only loads the supplied WASM bytes under the supplied
/// limits and runs one operation.
pub fn run_runner_stdio() -> i32 {
    use std::io::{Read, Write};
    let mut buf = String::new();
    let read = std::io::stdin()
        .take(MAX_RUNNER_REQUEST_BYTES as u64 + 1)
        .read_to_string(&mut buf);
    let response = match read {
        Ok(_) if buf.len() > MAX_RUNNER_REQUEST_BYTES => {
            RunnerResponse::err("E_LIMIT", "plugin runner request is too large")
        }
        Ok(_) => handle_runner_request(&buf),
        Err(e) => RunnerResponse::err("E_IO", format!("failed to read plugin runner request: {e}")),
    };
    let Ok(json) = serde_json::to_string(&response) else {
        return 1;
    };
    let mut stdout = std::io::stdout();
    if stdout
        .write_all(json.as_bytes())
        .and_then(|_| stdout.flush())
        .is_err()
    {
        return 1;
    }
    0
}

fn handle_runner_request(request_json: &str) -> RunnerResponse {
    match execute_runner_request(request_json) {
        Ok(output) => RunnerResponse {
            ok: true,
            output_hex: Some(hex::encode(output)),
            error_code: None,
            error_message: None,
        },
        Err((code, message)) => RunnerResponse::err(code, message),
    }
}

fn execute_runner_request(request_json: &str) -> Result<Vec<u8>, (&'static str, String)> {
    let request: RunnerRequest = serde_json::from_str(request_json)
        .map_err(|e| ("E_PARSE", format!("invalid plugin runner request: {e}")))?;
    if request.abi != RUNNER_ABI {
        return Err((
            "E_PARSE",
            format!("unsupported plugin runner ABI {}", request.abi),
        ));
    }
    let wasm = hex::decode(&request.wasm_hex).map_err(|e| {
        (
            "E_PARSE",
            format!("invalid wasm hex in runner request: {e}"),
        )
    })?;
    let input = hex::decode(&request.input_hex).map_err(|e| {
        (
            "E_PARSE",
            format!("invalid input hex in runner request: {e}"),
        )
    })?;
    // The parent enforces the wall-clock deadline by killing this process.
    let mut limits = request.limits;
    limits.wall_clock_timeout_ms = 0;
    let plugin = WasmPlugin::load(&wasm, limits).map_err(err_parts)?;
    plugin.call_raw_inner(request.op, &input).map_err(err_parts)
}

fn err_parts(err: DiagError) -> (&'static str, String) {
    (err.code(), diag_error_detail(&err))
}

fn diag_error_detail(err: &DiagError) -> String {
    match err {
        DiagError::Io(m)
        | DiagError::InvalidArchive(m)
        | DiagError::UnsupportedFormat(m)
        | DiagError::EntryNotFound(m)
        | DiagError::LimitExceeded(m)
        | DiagError::Parse(m)
        | DiagError::Schema(m)
        | DiagError::Adapter(m)
        | DiagError::Verification(m)
        | DiagError::Export(m)
        | DiagError::Database(m)
        | DiagError::NotFound(m)
        | DiagError::Other(m) => m.clone(),
        DiagError::Security(v) => v.to_string(),
        DiagError::Cancelled => "operation cancelled".into(),
    }
}

fn error_from_runner(code: &str, message: String) -> DiagError {
    match code {
        "E_LIMIT" => DiagError::LimitExceeded(message),
        "E_PARSE" => DiagError::Parse(message),
        "E_SCHEMA" => DiagError::Schema(message),
        "E_UNSUPPORTED_FORMAT" => DiagError::UnsupportedFormat(message),
        "E_ENTRY_NOT_FOUND" => DiagError::EntryNotFound(message),
        "E_NOT_FOUND" => DiagError::NotFound(message),
        "E_IO" => DiagError::Io(message),
        "E_INVALID_ARCHIVE" => DiagError::InvalidArchive(message),
        "E_CANCELLED" => DiagError::Cancelled,
        "E_OTHER" => DiagError::Other(message),
        _ => DiagError::Adapter(message),
    }
}

#[derive(Debug, Deserialize)]
struct DetectResponse {
    #[serde(default)]
    matched: bool,
    #[serde(default)]
    confidence: Option<f32>,
    #[serde(default)]
    detected_version: Option<String>,
    #[serde(default)]
    supported: Option<bool>,
    #[serde(default)]
    reasons: Vec<String>,
    #[serde(default)]
    warnings: Vec<String>,
    #[serde(default)]
    probe_files: Vec<String>,
}

/// Adapter wrapper so a loaded plugin can be registered in an
/// [`AdapterRegistry`](diag_adapters::AdapterRegistry).
pub struct WasmAdapter {
    plugin: Arc<WasmPlugin>,
    id: &'static str,
    name: &'static str,
    version: &'static str,
}

impl WasmAdapter {
    pub fn new(plugin: WasmPlugin) -> Self {
        Self::from_shared(Arc::new(plugin))
    }

    /// Wrap an already shared plugin. Used by hosts that keep the plugin loaded
    /// across multiple registries without re-reading the module.
    pub fn from_shared(plugin: Arc<WasmPlugin>) -> Self {
        let id: &'static str = Box::leak(plugin.info.id.clone().into_boxed_str());
        let name: &'static str = Box::leak(plugin.info.name.clone().into_boxed_str());
        let version: &'static str = Box::leak(plugin.info.version.clone().into_boxed_str());
        Self {
            plugin,
            id,
            name,
            version,
        }
    }

    pub fn plugin(&self) -> &WasmPlugin {
        &self.plugin
    }
}

impl DiagnosticAdapter for WasmAdapter {
    fn id(&self) -> &'static str {
        self.id
    }

    fn name(&self) -> &'static str {
        self.name
    }

    fn version(&self) -> &'static str {
        self.version
    }

    fn status(&self) -> AdapterStatus {
        self.plugin.info.status
    }

    fn detect(&self, source: &dyn ArchiveReader) -> DetectionResult {
        self.plugin.detect(source)
    }

    fn parse(&self, source: &dyn ArchiveReader) -> DiagResult<DiagnosticBundle> {
        self.plugin.parse(source)
    }
}

/// True when `id` is a syntactically valid plugin id: 1-32 characters of
/// lower-case ASCII letters, digits, `_` or `-`, starting with a letter or digit.
pub fn is_valid_plugin_id(id: &str) -> bool {
    let bytes = id.as_bytes();
    if bytes.is_empty() || bytes.len() > 32 {
        return false;
    }
    let first_ok = bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit();
    first_ok
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'_' || *b == b'-')
}

fn validate_info(info: &PluginInfo) -> DiagResult<()> {
    if info.abi != PLUGIN_ABI_VERSION as u32 {
        return Err(DiagError::Adapter(format!(
            "WASM plugin declares ABI {} but this host supports ABI {PLUGIN_ABI_VERSION}",
            info.abi
        )));
    }
    if !is_valid_plugin_id(&info.id) {
        return Err(DiagError::Adapter(format!(
            "WASM plugin id '{}' is invalid (expected 1-32 characters of [a-z0-9_-], starting with a letter or digit)",
            info.id
        )));
    }
    if info.id == "generic" {
        return Err(DiagError::Adapter(
            "WASM plugin id 'generic' is reserved for the built-in fallback adapter".into(),
        ));
    }
    if info.name.trim().is_empty() || info.name.chars().count() > 100 {
        return Err(DiagError::Adapter(
            "WASM plugin name must be 1-100 characters".into(),
        ));
    }
    if info.name.chars().any(char::is_control) {
        return Err(DiagError::Adapter(
            "WASM plugin name must not contain control characters".into(),
        ));
    }
    if info.version.trim().is_empty()
        || info.version.chars().count() > 32
        || info.version.chars().any(char::is_control)
    {
        return Err(DiagError::Adapter(
            "WASM plugin version must be 1-32 printable characters".into(),
        ));
    }
    if info.supported_versions.len() > 32
        || info.supported_versions.iter().any(|v| {
            v.trim().is_empty() || v.chars().count() > 64 || v.chars().any(char::is_control)
        })
    {
        return Err(DiagError::Adapter(
            "WASM plugin supported_versions must contain at most 32 short printable strings".into(),
        ));
    }
    if info.source_reference.chars().count() > 300
        || info.source_reference.chars().any(char::is_control)
    {
        return Err(DiagError::Adapter(
            "WASM plugin source_reference must be at most 300 printable characters".into(),
        ));
    }
    Ok(())
}

fn truncate_chars(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        let mut out: String = s.chars().take(max.saturating_sub(1)).collect();
        out.push('…');
        out
    }
}

fn bounded_list(items: Vec<String>, max_items: usize, max_chars: usize) -> Vec<String> {
    items
        .into_iter()
        .take(max_items)
        .map(|s| truncate_chars(&s, max_chars))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plugin_id_validation() {
        assert!(is_valid_plugin_id("acme"));
        assert!(is_valid_plugin_id("acme-diag_2"));
        assert!(!is_valid_plugin_id(""));
        assert!(!is_valid_plugin_id("Acme"));
        assert!(!is_valid_plugin_id("-acme"));
        assert!(!is_valid_plugin_id("acme diag"));
        assert!(!is_valid_plugin_id("acme.diag"));
        assert!(!is_valid_plugin_id(&"a".repeat(33)));
    }

    #[test]
    fn reserved_and_malformed_info_is_rejected() {
        let mut info = PluginInfo::placeholder();
        info.id = "generic".into();
        assert!(validate_info(&info).is_err());
        let mut info = PluginInfo::placeholder();
        info.id = "acme".into();
        info.name = "Acme".into();
        assert!(validate_info(&info).is_ok());
        info.abi = 2;
        assert!(validate_info(&info).is_err());
        info.abi = 1;
        info.name = "bad\nname".into();
        assert!(validate_info(&info).is_err());
    }

    #[test]
    fn truncation_keeps_utf8_valid() {
        let s = "日本語のテキストです";
        let t = truncate_chars(s, 5);
        assert_eq!(t.chars().count(), 5);
        assert!(t.ends_with('…'));
        assert_eq!(truncate_chars("short", 10), "short");
    }
}
