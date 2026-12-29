//! Cross-platform local system collection into a DiagHarbor Collection bundle.
//!
//! Collection is strictly local: it reads well-known system files and runs a
//! small fixed set of read-only system commands, bounded by time and size.
//! Nothing is uploaded. Redaction (via `diag-redact`) is applied by default to
//! every collected file and to the manifest before anything is written.
//!
//! The output is a directory or ZIP archive containing `collection.json`
//! (schema version [`COLLECTION_SCHEMA_VERSION`]) plus the raw evidence files
//! under `host/`, `processes/`, `network/` and `logs/`. The
//! `diagharbor-collect` adapter in `diag-adapters` imports it into the Unified
//! Diagnostic IR.

use chrono::{DateTime, Local, Utc};
use diag_core::{DiagError, DiagResult};
use diag_redact::{RedactionConfig, Redactor};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
#[cfg(any(not(windows), test))]
use std::collections::BTreeMap;
use std::collections::BTreeSet;
use std::fs;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// Supported collection manifest schema version.
pub const COLLECTION_SCHEMA_VERSION: &str = "1.0";
/// Marker written into `collection.json` (`collector.name`) so the adapter only
/// matches DiagHarbor collections.
pub const COLLECTION_COLLECTOR_NAME: &str = "diagharbor-collect";
/// Manifest file name at the root of a collection.
pub const COLLECTION_FILE: &str = "collection.json";
/// Default maximum bytes kept from each log file (tail).
pub const DEFAULT_MAX_LOG_BYTES: u64 = 4 * 1024 * 1024;
/// Maximum bytes captured from one system command.
pub const MAX_CAPTURE_BYTES: usize = 512 * 1024;
/// Maximum process entries recorded in the manifest.
pub const MAX_PROCESSES: usize = 2000;
/// Maximum network interfaces recorded in the manifest.
pub const MAX_INTERFACES: usize = 256;

const COMMAND_TIMEOUT: Duration = Duration::from_secs(5);
#[cfg(windows)]
const POWERSHELL_TIMEOUT: Duration = Duration::from_secs(8);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct CollectorInfo {
    pub name: String,
    pub version: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct RedactionClaim {
    pub applied: bool,
    #[serde(default)]
    pub categories: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct HostFacts {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hostname: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kernel_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub architecture: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pretty_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timezone: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uptime_seconds: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub boot_time: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct HardwareFacts {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu_model: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu_count: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_bytes: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessFact {
    pub pid: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ppid: Option<u32>,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct InterfaceFact {
    pub name: String,
    #[serde(default)]
    pub addresses: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mac: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct NetworkFacts {
    #[serde(default)]
    pub interfaces: Vec<InterfaceFact>,
    #[serde(default)]
    pub dns_servers: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CollectorStatus {
    pub id: String,
    /// `ok`, `partial` or `unavailable`.
    pub status: String,
    #[serde(default)]
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CollectedFile {
    pub path: String,
    pub category: String,
    pub size: u64,
    pub sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CollectionManifest {
    pub schema_version: String,
    pub collector: CollectorInfo,
    pub collected_at: DateTime<Utc>,
    pub redaction: RedactionClaim,
    #[serde(default)]
    pub host: HostFacts,
    #[serde(default)]
    pub hardware: HardwareFacts,
    #[serde(default)]
    pub processes: Vec<ProcessFact>,
    #[serde(default)]
    pub network: NetworkFacts,
    #[serde(default)]
    pub collectors: Vec<CollectorStatus>,
    #[serde(default)]
    pub files: Vec<CollectedFile>,
}

/// Options controlling local collection.
#[derive(Debug, Clone)]
pub struct CollectionOptions {
    /// Apply the default redaction pass to all collected files and metadata.
    pub redact: bool,
    /// Maximum bytes kept per log file (tail of the file).
    pub max_log_bytes: u64,
    /// Extra log files to include (read-only, tail-capped).
    pub logs: Vec<PathBuf>,
    /// Also include well-known system logs where the platform provides them.
    pub include_system_logs: bool,
}

impl Default for CollectionOptions {
    fn default() -> Self {
        Self {
            redact: true,
            max_log_bytes: DEFAULT_MAX_LOG_BYTES,
            logs: Vec::new(),
            include_system_logs: false,
        }
    }
}

/// Result of a local collection: the manifest and every file to write
/// (`collection.json` first, then the evidence files).
#[derive(Debug, Clone)]
pub struct Collection {
    pub manifest: CollectionManifest,
    /// Relative path -> file bytes (already redacted when redaction is enabled).
    pub files: Vec<(String, Vec<u8>)>,
    /// Total redaction replacements applied while collecting.
    pub redaction_total: usize,
}

/// Collect local system information into an in-memory [`Collection`].
///
/// Every probe is read-only and best-effort: missing commands or files are
/// recorded as collector notes instead of failing the collection. Explicitly
/// requested `--log` files that cannot be read are an error.
pub fn collect_system(options: &CollectionOptions) -> DiagResult<Collection> {
    let redactor = if options.redact {
        Some(Redactor::new(&RedactionConfig::default())?)
    } else {
        None
    };
    let collected_at = Utc::now();
    let mut redaction_total = 0usize;
    let mut collectors: Vec<CollectorStatus> = Vec::new();
    let mut files: Vec<(String, Vec<u8>)> = Vec::new();

    // ---- host / OS --------------------------------------------------------
    let mut host = HostFacts {
        hostname: hostname(),
        timezone: Some(Local::now().format("%:z").to_string()),
        ..HostFacts::default()
    };
    let (os_release_text, uname_text) = fill_platform_os(&mut host);
    if let Some(secs) = platform_uptime_seconds() {
        host.uptime_seconds = Some(secs);
        let boot_ts = collected_at.timestamp().saturating_sub(secs as i64);
        host.boot_time = DateTime::<Utc>::from_timestamp(boot_ts, 0).map(|dt| dt.to_rfc3339());
    }
    let mut host_notes = Vec::new();
    if host.hostname.is_none() {
        host_notes.push("hostname could not be determined".to_string());
    }
    if host.os_name.is_none() {
        host_notes.push("operating system could not be determined".to_string());
    }
    let host_status = if host_notes.is_empty() {
        "ok"
    } else {
        "partial"
    };
    collectors.push(CollectorStatus {
        id: "host".to_string(),
        status: host_status.to_string(),
        notes: host_notes,
    });

    let host_text = format!(
        "hostname: {}\ncollected_at: {}\ntimezone: {}\nuptime_seconds: {}\nboot_time: {}\n",
        host.hostname.as_deref().unwrap_or("unknown"),
        collected_at.to_rfc3339(),
        host.timezone.as_deref().unwrap_or("unknown"),
        host.uptime_seconds
            .map(|v| v.to_string())
            .unwrap_or_else(|| "unknown".to_string()),
        host.boot_time.as_deref().unwrap_or("unknown"),
    );
    push_text_file(
        &mut files,
        "host/host.txt",
        &host_text,
        redactor.as_ref(),
        &mut redaction_total,
    );
    let os_release_out = os_release_text.unwrap_or_else(|| synthesize_os_release(&host));
    push_text_file(
        &mut files,
        "host/os-release.txt",
        &os_release_out,
        redactor.as_ref(),
        &mut redaction_total,
    );
    let uname_out = uname_text.unwrap_or_else(|| synthesize_uname(&host));
    push_text_file(
        &mut files,
        "host/uname.txt",
        &uname_out,
        redactor.as_ref(),
        &mut redaction_total,
    );

    // ---- hardware ---------------------------------------------------------
    let hardware = HardwareFacts {
        cpu_model: cpu_model(),
        cpu_count: std::thread::available_parallelism()
            .ok()
            .map(|n| n.get() as u32),
        memory_bytes: memory_bytes(),
    };
    let hardware_present = hardware.cpu_model.is_some()
        || hardware.cpu_count.is_some()
        || hardware.memory_bytes.is_some();
    collectors.push(CollectorStatus {
        id: "hardware".to_string(),
        status: if hardware_present {
            "ok"
        } else {
            "unavailable"
        }
        .to_string(),
        notes: if hardware_present {
            Vec::new()
        } else {
            vec!["hardware details could not be determined".to_string()]
        },
    });
    let hardware_text = format!(
        "cpu_model: {}\ncpu_count: {}\nmemory_bytes: {}\n",
        hardware.cpu_model.as_deref().unwrap_or("unknown"),
        hardware
            .cpu_count
            .map(|v| v.to_string())
            .unwrap_or_else(|| "unknown".to_string()),
        hardware
            .memory_bytes
            .map(|v| v.to_string())
            .unwrap_or_else(|| "unknown".to_string()),
    );
    push_text_file(
        &mut files,
        "host/hardware.txt",
        &hardware_text,
        redactor.as_ref(),
        &mut redaction_total,
    );

    // ---- processes --------------------------------------------------------
    let (processes, process_raw, proc_notes) = collect_processes();
    collectors.push(CollectorStatus {
        id: "processes".to_string(),
        status: if process_raw.is_some() && !processes.is_empty() {
            "ok"
        } else if process_raw.is_some() {
            "partial"
        } else {
            "unavailable"
        }
        .to_string(),
        notes: proc_notes,
    });
    push_text_file(
        &mut files,
        "processes/processes.txt",
        process_raw
            .as_deref()
            .unwrap_or("process list unavailable\n"),
        redactor.as_ref(),
        &mut redaction_total,
    );

    // ---- network ----------------------------------------------------------
    let (network, network_raw, net_notes) = collect_platform_network();
    collectors.push(CollectorStatus {
        id: "network".to_string(),
        status: if network_raw.is_some() {
            "ok"
        } else {
            "unavailable"
        }
        .to_string(),
        notes: net_notes,
    });
    push_text_file(
        &mut files,
        "network/interfaces.txt",
        network_raw
            .as_deref()
            .unwrap_or("network information unavailable\n"),
        redactor.as_ref(),
        &mut redaction_total,
    );

    // ---- logs -------------------------------------------------------------
    let mut log_notes: Vec<String> = Vec::new();
    let mut used_names: BTreeSet<String> = BTreeSet::new();
    let mut log_sources: Vec<(PathBuf, bool)> = Vec::new();
    for path in &options.logs {
        log_sources.push((path.clone(), true));
    }
    if options.include_system_logs {
        for path in system_log_candidates() {
            if path.exists() {
                log_sources.push((path, false));
            }
        }
    }
    let requested_logs = log_sources.len();
    let mut collected_logs = 0usize;
    for (path, explicit) in log_sources {
        match read_tail(&path, options.max_log_bytes) {
            Ok(bytes) => {
                let text = String::from_utf8_lossy(&bytes).into_owned();
                let base = path
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_else(|| "log.txt".to_string());
                let safe = sanitize_file_name(&base);
                let mut name = safe.clone();
                let mut n = 2usize;
                while !used_names.insert(name.clone()) {
                    name = format!("{n}-{safe}");
                    n += 1;
                }
                push_text_file(
                    &mut files,
                    &format!("logs/{name}"),
                    &text,
                    redactor.as_ref(),
                    &mut redaction_total,
                );
                collected_logs += 1;
            }
            Err(e) => {
                if explicit {
                    return Err(DiagError::Io(format!("{}: {e}", path.display())));
                }
                log_notes.push(format!("skipped system log {}: {e}", path.display()));
            }
        }
    }
    let logs_status = if collected_logs > 0 {
        "ok"
    } else if requested_logs == 0 {
        log_notes.push("no log files requested; use --log <FILE> or --system-logs".to_string());
        "unavailable"
    } else {
        "partial"
    };
    collectors.push(CollectorStatus {
        id: "logs".to_string(),
        status: logs_status.to_string(),
        notes: log_notes,
    });

    // ---- manifest ---------------------------------------------------------
    let manifest_files: Vec<CollectedFile> = files
        .iter()
        .map(|(path, bytes)| CollectedFile {
            path: path.clone(),
            category: category_for_path(path).to_string(),
            size: bytes.len() as u64,
            sha256: sha256_hex(bytes),
        })
        .collect();
    let redaction = RedactionClaim {
        applied: options.redact,
        categories: if options.redact {
            RedactionConfig::default()
                .builtin_categories
                .iter()
                .map(|c| c.as_str().to_string())
                .collect()
        } else {
            Vec::new()
        },
    };
    let manifest = CollectionManifest {
        schema_version: COLLECTION_SCHEMA_VERSION.to_string(),
        collector: CollectorInfo {
            name: COLLECTION_COLLECTOR_NAME.to_string(),
            version: env!("CARGO_PKG_VERSION").to_string(),
        },
        collected_at,
        redaction,
        host,
        hardware,
        processes,
        network,
        collectors,
        files: manifest_files,
    };
    let mut json = serde_json::to_string_pretty(&manifest)
        .map_err(|e| DiagError::Other(format!("failed to serialize collection manifest: {e}")))?;
    json.push('\n');
    if let Some(r) = redactor.as_ref() {
        let result = r.redact(&json);
        redaction_total += result.total_redactions;
        json = result.text;
    }
    let manifest = serde_json::from_str::<CollectionManifest>(&json).unwrap_or(manifest);
    files.insert(0, (COLLECTION_FILE.to_string(), json.into_bytes()));

    Ok(Collection {
        manifest,
        files,
        redaction_total,
    })
}

/// Write a collection to `output`: a directory, or a ZIP archive when the path
/// ends in `.zip`. An existing output is replaced only when `force` is true.
pub fn write_collection(collection: &Collection, output: &Path, force: bool) -> DiagResult<()> {
    if output.exists() && !force {
        return Err(DiagError::Export(format!(
            "refusing to overwrite existing output {} (pass --force to replace it)",
            output.display()
        )));
    }
    let is_zip = output
        .extension()
        .map(|e| e.eq_ignore_ascii_case("zip"))
        .unwrap_or(false);
    if is_zip {
        write_zip(collection, output)
    } else {
        write_directory(collection, output)
    }
}

/// True when `path` names a ZIP output (`.zip` extension, case-insensitive).
pub fn is_zip_output(path: &Path) -> bool {
    path.extension()
        .map(|e| e.eq_ignore_ascii_case("zip"))
        .unwrap_or(false)
}

fn write_directory(collection: &Collection, output: &Path) -> DiagResult<()> {
    if output.exists() {
        if output.is_dir() {
            fs::remove_dir_all(output)
                .map_err(|e| DiagError::Io(format!("{}: {e}", output.display())))?;
        } else {
            fs::remove_file(output)
                .map_err(|e| DiagError::Io(format!("{}: {e}", output.display())))?;
        }
    }
    fs::create_dir_all(output).map_err(|e| DiagError::Io(format!("{}: {e}", output.display())))?;
    for (rel, bytes) in &collection.files {
        let target = output.join(rel);
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| DiagError::Io(format!("{}: {e}", parent.display())))?;
        }
        fs::write(&target, bytes)
            .map_err(|e| DiagError::Io(format!("{}: {e}", target.display())))?;
    }
    Ok(())
}

fn write_zip(collection: &Collection, output: &Path) -> DiagResult<()> {
    if output.exists() {
        fs::remove_file(output).map_err(|e| DiagError::Io(format!("{}: {e}", output.display())))?;
    }
    if let Some(parent) = output.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .map_err(|e| DiagError::Io(format!("{}: {e}", parent.display())))?;
        }
    }
    let file = fs::File::create(output)
        .map_err(|e| DiagError::Io(format!("{}: {e}", output.display())))?;
    let mut writer = zip::ZipWriter::new(file);
    let options = zip::write::SimpleFileOptions::default()
        .compression_method(zip::CompressionMethod::Deflated);
    for (rel, bytes) in &collection.files {
        writer
            .start_file(rel.as_str(), options)
            .map_err(|e| DiagError::Export(format!("zip error: {e}")))?;
        writer
            .write_all(bytes)
            .map_err(|e| DiagError::Io(e.to_string()))?;
    }
    writer
        .finish()
        .map_err(|e| DiagError::Export(format!("zip error: {e}")))?;
    Ok(())
}

fn category_for_path(path: &str) -> &'static str {
    if path.starts_with("logs/") {
        "log"
    } else if path.starts_with("processes/") || path.starts_with("network/") {
        "command_output"
    } else if path.starts_with("host/") {
        "text"
    } else {
        "other"
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn apply_redaction(redactor: Option<&Redactor>, text: String, total: &mut usize) -> String {
    match redactor {
        Some(r) => {
            let result = r.redact(&text);
            *total += result.total_redactions;
            result.text
        }
        None => text,
    }
}

fn push_text_file(
    files: &mut Vec<(String, Vec<u8>)>,
    path: &str,
    text: &str,
    redactor: Option<&Redactor>,
    total: &mut usize,
) {
    let text = apply_redaction(redactor, text.to_string(), total);
    files.push((path.to_string(), text.into_bytes()));
}

fn sanitize_file_name(name: &str) -> String {
    let mut out: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .collect();
    while out.starts_with('.') {
        out.remove(0);
    }
    if out.is_empty() {
        out = "log.txt".to_string();
    }
    out.truncate(80);
    out
}

fn read_tail(path: &Path, max_bytes: u64) -> std::io::Result<Vec<u8>> {
    let mut file = fs::File::open(path)?;
    let len = file.metadata()?.len();
    let start = len.saturating_sub(max_bytes);
    if start > 0 {
        file.seek(SeekFrom::Start(start))?;
    }
    let mut buf = Vec::with_capacity((len - start).min(1024 * 1024) as usize);
    (&mut file).take(max_bytes).read_to_end(&mut buf)?;
    Ok(buf)
}

fn synthesize_os_release(host: &HostFacts) -> String {
    let mut out = String::new();
    if let Some(v) = &host.os_name {
        out.push_str(&format!("NAME={v}\n"));
    }
    if let Some(v) = &host.os_id {
        out.push_str(&format!("ID={v}\n"));
    }
    if let Some(v) = &host.os_version {
        out.push_str(&format!("VERSION_ID={v}\n"));
    }
    if let Some(v) = &host.pretty_name {
        out.push_str(&format!("PRETTY_NAME={v}\n"));
    }
    if let Some(v) = &host.kernel_version {
        out.push_str(&format!("KERNEL_VERSION={v}\n"));
    }
    if let Some(v) = &host.architecture {
        out.push_str(&format!("ARCHITECTURE={v}\n"));
    }
    out
}

fn synthesize_uname(host: &HostFacts) -> String {
    format!(
        "os: {}\nversion: {}\nkernel: {}\narchitecture: {}\n",
        host.os_name.as_deref().unwrap_or("unknown"),
        host.os_version.as_deref().unwrap_or("unknown"),
        host.kernel_version.as_deref().unwrap_or("unknown"),
        host.architecture.as_deref().unwrap_or("unknown"),
    )
}

/// Parse `KEY=value` / `KEY="value"` lines (os-release / sw_vers style).
#[cfg(any(not(windows), test))]
fn parse_kv_lines(text: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for line in text.lines() {
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let key = key.trim();
        if key.is_empty() {
            continue;
        }
        let value = value.trim();
        let value = if value.len() >= 2
            && ((value.starts_with('"') && value.ends_with('"'))
                || (value.starts_with('\'') && value.ends_with('\'')))
        {
            &value[1..value.len() - 1]
        } else {
            value
        };
        if !value.is_empty() {
            map.insert(key.to_string(), value.to_string());
        }
    }
    map
}

/// Run a read-only command, capturing bounded stdout. Returns `None` when the
/// command cannot be started, fails, or exceeds `timeout`.
fn run_capture(
    program: &str,
    args: &[&str],
    timeout: Duration,
    max_bytes: usize,
) -> Option<String> {
    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let mut stdout = child.stdout.take()?;
    let reader = std::thread::spawn(move || {
        let mut buf: Vec<u8> = Vec::new();
        let mut chunk = [0u8; 8192];
        loop {
            match stdout.read(&mut chunk) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if buf.len() < max_bytes {
                        let take = (max_bytes - buf.len()).min(n);
                        buf.extend_from_slice(&chunk[..take]);
                    }
                }
            }
        }
        buf
    });
    let start = Instant::now();
    let mut timed_out = false;
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) => {
                if start.elapsed() >= timeout {
                    timed_out = true;
                    let _ = child.kill();
                    let _ = child.wait();
                    break;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(_) => break,
        }
    }
    let bytes = reader.join().ok()?;
    if timed_out && bytes.is_empty() {
        return None;
    }
    Some(decode_output(&bytes))
}

/// Decode captured command output. On Windows, console tools such as
/// `ipconfig`, `tasklist` and `ver` write narrow stdout in the system ANSI
/// code page (for example GBK on Chinese Windows) when stdout is a pipe, so
/// non-UTF-8 bytes are converted with `MultiByteToWideChar` instead of being
/// replaced with U+FFFD.
#[cfg(windows)]
fn decode_output(bytes: &[u8]) -> String {
    if let Ok(text) = std::str::from_utf8(bytes) {
        return text.to_string();
    }
    #[link(name = "kernel32")]
    extern "system" {
        fn GetACP() -> u32;
        fn GetOEMCP() -> u32;
        fn MultiByteToWideChar(
            code_page: u32,
            flags: u32,
            multi_byte: *const u8,
            multi_byte_len: i32,
            wide_char: *mut u16,
            wide_char_len: i32,
        ) -> i32;
    }
    fn convert(code_page: u32, bytes: &[u8]) -> Option<String> {
        if bytes.is_empty() || bytes.len() > i32::MAX as usize {
            return None;
        }
        let len = unsafe {
            MultiByteToWideChar(
                code_page,
                0,
                bytes.as_ptr(),
                bytes.len() as i32,
                std::ptr::null_mut(),
                0,
            )
        };
        if len <= 0 {
            return None;
        }
        let mut buf = vec![0u16; len as usize];
        let written = unsafe {
            MultiByteToWideChar(
                code_page,
                0,
                bytes.as_ptr(),
                bytes.len() as i32,
                buf.as_mut_ptr(),
                len,
            )
        };
        if written <= 0 {
            return None;
        }
        buf.truncate(written as usize);
        Some(String::from_utf16_lossy(&buf))
    }
    let acp = unsafe { GetACP() };
    if let Some(text) = convert(acp, bytes) {
        return text;
    }
    let oem = unsafe { GetOEMCP() };
    convert(oem, bytes).unwrap_or_else(|| String::from_utf8_lossy(bytes).into_owned())
}

#[cfg(not(windows))]
fn decode_output(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

#[cfg(not(windows))]
fn split_n_ws(s: &str, n: usize) -> Vec<&str> {
    let mut out = Vec::new();
    let mut rest = s.trim();
    for _ in 0..n.saturating_sub(1) {
        let Some(end) = rest.find(char::is_whitespace) else {
            break;
        };
        out.push(&rest[..end]);
        rest = rest[end..].trim_start();
    }
    if !rest.is_empty() {
        out.push(rest);
    }
    out
}

fn hostname() -> Option<String> {
    #[cfg(windows)]
    {
        if let Ok(h) = std::env::var("COMPUTERNAME") {
            let h = h.trim();
            if !h.is_empty() {
                return Some(h.to_string());
            }
        }
    }
    #[cfg(not(windows))]
    {
        if let Ok(h) = std::env::var("HOSTNAME") {
            let h = h.trim();
            if !h.is_empty() {
                return Some(h.to_string());
            }
        }
        if let Ok(text) = fs::read_to_string("/etc/hostname") {
            if let Some(line) = text.lines().map(str::trim).find(|l| !l.is_empty()) {
                return Some(line.to_string());
            }
        }
    }
    run_capture("hostname", &[], Duration::from_secs(3), 4096)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

#[cfg(target_os = "linux")]
fn platform_uptime_seconds() -> Option<u64> {
    let text = fs::read_to_string("/proc/uptime").ok()?;
    let first = text.split_whitespace().next()?;
    first.parse::<f64>().ok().map(|f| f as u64)
}

#[cfg(target_os = "macos")]
fn platform_uptime_seconds() -> Option<u64> {
    let out = run_capture(
        "sysctl",
        &["-n", "kern.boottime"],
        Duration::from_secs(3),
        4096,
    )?;
    // Example: { sec = 1735550000, usec = 0 } Thu Dec 29 ...
    let sec_str = out.split("sec =").nth(1)?.split(',').next()?.trim();
    let boot = sec_str.parse::<i64>().ok()?;
    let now = Utc::now().timestamp();
    Some(now.saturating_sub(boot).max(0) as u64)
}

#[cfg(windows)]
fn platform_uptime_seconds() -> Option<u64> {
    let out = run_capture(
        "powershell",
        &[
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "[int]((Get-Date) - (Get-CimInstance Win32_OperatingSystem).LastBootUpTime).TotalSeconds",
        ],
        POWERSHELL_TIMEOUT,
        MAX_CAPTURE_BYTES,
    )?;
    out.trim().parse::<u64>().ok()
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
fn platform_uptime_seconds() -> Option<u64> {
    None
}

#[cfg(target_os = "linux")]
fn fill_platform_os(host: &mut HostFacts) -> (Option<String>, Option<String>) {
    let release = fs::read_to_string("/etc/os-release").ok();
    if let Some(text) = &release {
        let map = parse_kv_lines(text);
        host.os_name = map.get("NAME").cloned();
        host.os_id = map.get("ID").cloned();
        host.os_version = map
            .get("VERSION_ID")
            .cloned()
            .or_else(|| map.get("VERSION").cloned());
        host.pretty_name = map.get("PRETTY_NAME").cloned();
    }
    host.kernel_version = run_capture("uname", &["-r"], Duration::from_secs(3), 4096)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    host.architecture = run_capture("uname", &["-m"], Duration::from_secs(3), 4096)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .or_else(|| Some(std::env::consts::ARCH.to_string()));
    let uname = run_capture("uname", &["-a"], Duration::from_secs(3), 4096);
    (release, uname)
}

#[cfg(target_os = "macos")]
fn fill_platform_os(host: &mut HostFacts) -> (Option<String>, Option<String>) {
    let sw = run_capture("sw_vers", &[], Duration::from_secs(3), 4096);
    if let Some(text) = &sw {
        let map = parse_kv_lines(text);
        host.os_name = map.get("ProductName").cloned();
        host.os_id = Some("macos".to_string());
        host.os_version = map.get("ProductVersion").cloned();
        host.pretty_name = match (&host.os_name, &host.os_version) {
            (Some(n), Some(v)) => Some(format!("{n} {v}")),
            _ => host.os_name.clone(),
        };
    }
    host.kernel_version = run_capture("uname", &["-r"], Duration::from_secs(3), 4096)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    host.architecture = run_capture("uname", &["-m"], Duration::from_secs(3), 4096)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .or_else(|| Some(std::env::consts::ARCH.to_string()));
    let uname = run_capture("uname", &["-a"], Duration::from_secs(3), 4096);
    (sw, uname)
}

#[cfg(windows)]
fn fill_platform_os(host: &mut HostFacts) -> (Option<String>, Option<String>) {
    let ver = run_capture("cmd", &["/C", "ver"], Duration::from_secs(3), 4096);
    let version = ver.as_deref().and_then(first_version_token);
    host.os_name = Some("Windows".to_string());
    host.os_id = Some("windows".to_string());
    host.os_version = version.clone();
    host.kernel_version = version.clone();
    host.pretty_name = Some(match &version {
        Some(v) => format!("Windows {v}"),
        None => "Windows".to_string(),
    });
    host.architecture = std::env::var("PROCESSOR_ARCHITECTURE")
        .ok()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .or_else(|| Some(std::env::consts::ARCH.to_string()));
    (None, ver)
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
fn fill_platform_os(host: &mut HostFacts) -> (Option<String>, Option<String>) {
    host.os_name = Some(std::env::consts::OS.to_string());
    host.os_id = Some(std::env::consts::OS.to_string());
    host.architecture = Some(std::env::consts::ARCH.to_string());
    (None, None)
}

/// Extract the first dotted numeric version token (e.g. `10.0.26300.1234`).
#[cfg(windows)]
fn first_version_token(s: &str) -> Option<String> {
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i].is_ascii_digit() {
            let start = i;
            while i < bytes.len() && (bytes[i].is_ascii_digit() || bytes[i] == b'.') {
                i += 1;
            }
            let token = s[start..i].trim_end_matches('.');
            if token.contains('.') && token.len() >= 3 {
                return Some(token.to_string());
            }
        } else {
            i += 1;
        }
    }
    None
}

#[cfg(target_os = "linux")]
fn cpu_model() -> Option<String> {
    let text = fs::read_to_string("/proc/cpuinfo").ok()?;
    for line in text.lines() {
        if let Some((key, value)) = line.split_once(':') {
            let key = key.trim();
            let value = value.trim();
            if matches!(key, "model name" | "Hardware" | "Processor") && !value.is_empty() {
                return Some(value.to_string());
            }
        }
    }
    None
}

#[cfg(target_os = "macos")]
fn cpu_model() -> Option<String> {
    run_capture(
        "sysctl",
        &["-n", "machdep.cpu.brand_string"],
        Duration::from_secs(3),
        4096,
    )
    .map(|s| s.trim().to_string())
    .filter(|s| !s.is_empty())
}

#[cfg(windows)]
fn cpu_model() -> Option<String> {
    std::env::var("PROCESSOR_IDENTIFIER")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
fn cpu_model() -> Option<String> {
    None
}

#[cfg(target_os = "linux")]
fn memory_bytes() -> Option<u64> {
    let text = fs::read_to_string("/proc/meminfo").ok()?;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("MemTotal:") {
            let kb: u64 = rest.split_whitespace().next()?.parse().ok()?;
            return Some(kb * 1024);
        }
    }
    None
}

#[cfg(target_os = "macos")]
fn memory_bytes() -> Option<u64> {
    run_capture(
        "sysctl",
        &["-n", "hw.memsize"],
        Duration::from_secs(3),
        4096,
    )
    .and_then(|s| s.trim().parse::<u64>().ok())
}

#[cfg(windows)]
fn memory_bytes() -> Option<u64> {
    let out = run_capture(
        "powershell",
        &[
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "(Get-CimInstance Win32_ComputerSystem).TotalPhysicalMemory",
        ],
        POWERSHELL_TIMEOUT,
        MAX_CAPTURE_BYTES,
    )?;
    out.trim().parse::<u64>().ok()
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
fn memory_bytes() -> Option<u64> {
    None
}

#[cfg(not(windows))]
fn collect_processes() -> (Vec<ProcessFact>, Option<String>, Vec<String>) {
    let mut notes = Vec::new();
    let raw = run_capture(
        "ps",
        &["-eo", "pid=,ppid=,user=,args="],
        COMMAND_TIMEOUT,
        MAX_CAPTURE_BYTES,
    );
    let mut processes = Vec::new();
    if let Some(text) = &raw {
        for line in text.lines() {
            let parts = split_n_ws(line, 4);
            if parts.len() < 4 {
                continue;
            }
            let Ok(pid) = parts[0].parse::<u32>() else {
                continue;
            };
            let ppid = parts[1].parse::<u32>().ok();
            let user = Some(parts[2].to_string()).filter(|u| !u.is_empty());
            let command = parts[3].trim();
            let name = command
                .split_whitespace()
                .next()
                .map(|p| p.rsplit(['/', '\\']).next().unwrap_or(p).to_string())
                .unwrap_or_default();
            if name.is_empty() && command.is_empty() {
                continue;
            }
            processes.push(ProcessFact {
                pid,
                ppid,
                name,
                user,
                command: (!command.is_empty()).then(|| command.to_string()),
            });
            if processes.len() >= MAX_PROCESSES {
                notes.push(format!("process list truncated at {MAX_PROCESSES} entries"));
                break;
            }
        }
    } else {
        notes.push("ps command unavailable; process list not collected".to_string());
    }
    (processes, raw, notes)
}

#[cfg(windows)]
fn collect_processes() -> (Vec<ProcessFact>, Option<String>, Vec<String>) {
    let mut notes = Vec::new();
    let raw = run_capture(
        "tasklist",
        &["/FO", "CSV", "/NH"],
        COMMAND_TIMEOUT,
        MAX_CAPTURE_BYTES,
    );
    let mut processes = Vec::new();
    if let Some(text) = &raw {
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            let fields: Vec<&str> = line.split("\",\"").map(|f| f.trim_matches('"')).collect();
            if fields.len() < 2 {
                continue;
            }
            let Ok(pid) = fields[1].parse::<u32>() else {
                continue;
            };
            processes.push(ProcessFact {
                pid,
                ppid: None,
                name: fields[0].to_string(),
                user: None,
                command: None,
            });
            if processes.len() >= MAX_PROCESSES {
                notes.push(format!("process list truncated at {MAX_PROCESSES} entries"));
                break;
            }
        }
    } else {
        notes.push("tasklist command unavailable; process list not collected".to_string());
    }
    (processes, raw, notes)
}

#[cfg(not(windows))]
fn resolv_conf_dns() -> Vec<String> {
    let mut out = Vec::new();
    if let Ok(text) = fs::read_to_string("/etc/resolv.conf") {
        for line in text.lines() {
            let line = line.trim();
            if let Some(rest) = line.strip_prefix("nameserver") {
                if let Some(server) = rest.split_whitespace().next() {
                    if !server.is_empty() && !out.iter().any(|s| s == server) {
                        out.push(server.to_string());
                    }
                }
            }
        }
    }
    out
}

#[cfg(target_os = "linux")]
fn collect_platform_network() -> (NetworkFacts, Option<String>, Vec<String>) {
    let mut notes = Vec::new();
    let addr = run_capture(
        "ip",
        &["-o", "addr", "show"],
        COMMAND_TIMEOUT,
        MAX_CAPTURE_BYTES,
    );
    let link = run_capture(
        "ip",
        &["-o", "link", "show"],
        COMMAND_TIMEOUT,
        MAX_CAPTURE_BYTES,
    );
    let mut raw = String::new();
    if let Some(a) = &addr {
        raw.push_str(a);
    }
    if let Some(l) = &link {
        if !raw.is_empty() {
            raw.push('\n');
        }
        raw.push_str(l);
    }
    let mut facts = NetworkFacts::default();
    if addr.is_none() && link.is_none() {
        notes.push("ip command unavailable; network information not collected".to_string());
        facts.dns_servers = resolv_conf_dns();
        return (facts, None, notes);
    }
    let mut interfaces: Vec<InterfaceFact> = Vec::new();
    if let Some(text) = &addr {
        for line in text.lines() {
            let Some((_, rest)) = line.split_once(": ") else {
                continue;
            };
            let mut tokens = rest.split_whitespace();
            let Some(raw_name) = tokens.next() else {
                continue;
            };
            let name = raw_name.split('@').next().unwrap_or(raw_name).to_string();
            if name.is_empty() {
                continue;
            }
            let rest_tokens: Vec<&str> = tokens.collect();
            let mut address: Option<String> = None;
            let mut mac: Option<String> = None;
            let mut i = 0;
            while i < rest_tokens.len() {
                match rest_tokens[i] {
                    "inet" | "inet6" => {
                        if let Some(a) = rest_tokens.get(i + 1) {
                            address = Some(a.split('/').next().unwrap_or(a).to_string());
                        }
                        i += 2;
                    }
                    "link/ether" => {
                        if let Some(m) = rest_tokens.get(i + 1) {
                            mac = Some(m.to_string());
                        }
                        i += 2;
                    }
                    _ => i += 1,
                }
            }
            if let Some(iface) = interfaces.iter_mut().find(|f| f.name == name) {
                if let Some(a) = address {
                    if !iface.addresses.contains(&a) {
                        iface.addresses.push(a);
                    }
                }
                if mac.is_some() {
                    iface.mac = mac;
                }
            } else if interfaces.len() < MAX_INTERFACES {
                interfaces.push(InterfaceFact {
                    name,
                    addresses: address.into_iter().collect(),
                    mac,
                    state: None,
                });
            }
        }
    }
    if let Some(text) = &link {
        for line in text.lines() {
            let Some((_, rest)) = line.split_once(": ") else {
                continue;
            };
            let mut tokens = rest.split_whitespace();
            let Some(raw_name) = tokens.next() else {
                continue;
            };
            let name = raw_name.split('@').next().unwrap_or(raw_name);
            let toks: Vec<&str> = tokens.collect();
            let state = toks
                .iter()
                .position(|t| *t == "state")
                .and_then(|i| toks.get(i + 1))
                .map(|s| s.to_ascii_lowercase());
            if let (Some(iface), Some(state)) =
                (interfaces.iter_mut().find(|f| f.name == name), state)
            {
                iface.state = Some(state);
            }
        }
    }
    facts.interfaces = interfaces;
    facts.dns_servers = resolv_conf_dns();
    (facts, Some(raw), notes)
}

#[cfg(target_os = "macos")]
fn collect_platform_network() -> (NetworkFacts, Option<String>, Vec<String>) {
    let raw = run_capture("ifconfig", &[], COMMAND_TIMEOUT, MAX_CAPTURE_BYTES);
    let mut facts = NetworkFacts::default();
    let mut notes = Vec::new();
    if let Some(text) = &raw {
        let mut current: Option<InterfaceFact> = None;
        for line in text.lines() {
            if !line.starts_with(char::is_whitespace) {
                if let Some(iface) = current.take() {
                    facts.interfaces.push(iface);
                }
                if facts.interfaces.len() >= MAX_INTERFACES {
                    break;
                }
                if let Some((name, rest)) = line.split_once(':') {
                    let name = name.trim();
                    if name.is_empty() || name.contains(' ') {
                        continue;
                    }
                    let flags = rest
                        .split_once('<')
                        .and_then(|(_, r)| r.split_once('>'))
                        .map(|(f, _)| f)
                        .unwrap_or("");
                    let state = if flags.split(',').any(|f| f.trim() == "UP") {
                        "up"
                    } else {
                        "down"
                    };
                    current = Some(InterfaceFact {
                        name: name.to_string(),
                        addresses: Vec::new(),
                        mac: None,
                        state: Some(state.to_string()),
                    });
                }
            } else if let Some(iface) = current.as_mut() {
                let tokens: Vec<&str> = line.split_whitespace().collect();
                match tokens.first().copied() {
                    Some("inet") => {
                        if let Some(a) = tokens.get(1) {
                            iface.addresses.push((*a).to_string());
                        }
                    }
                    Some("inet6") => {
                        if let Some(a) = tokens.get(1) {
                            iface
                                .addresses
                                .push(a.split('/').next().unwrap_or(a).to_string());
                        }
                    }
                    Some("ether") => {
                        if let Some(m) = tokens.get(1) {
                            iface.mac = Some((*m).to_string());
                        }
                    }
                    _ => {}
                }
            }
        }
        if let Some(iface) = current.take() {
            if facts.interfaces.len() < MAX_INTERFACES {
                facts.interfaces.push(iface);
            }
        }
    } else {
        notes.push("ifconfig command unavailable; network information not collected".to_string());
    }
    facts.dns_servers = resolv_conf_dns();
    (facts, raw, notes)
}

#[cfg(windows)]
fn collect_platform_network() -> (NetworkFacts, Option<String>, Vec<String>) {
    let raw = run_capture("ipconfig", &["/all"], COMMAND_TIMEOUT, MAX_CAPTURE_BYTES);
    let mut facts = NetworkFacts::default();
    let mut notes = Vec::new();
    if let Some(text) = &raw {
        let mut current: Option<InterfaceFact> = None;
        let mut in_dns = false;
        for line in text.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                in_dns = false;
                continue;
            }
            let indented = line.starts_with(char::is_whitespace);
            if !indented && trimmed.ends_with(':') && !trimmed.contains("Windows IP") {
                if let Some(iface) = current.take() {
                    facts.interfaces.push(iface);
                }
                if facts.interfaces.len() >= MAX_INTERFACES {
                    break;
                }
                let name = trimmed.trim_end_matches(':').trim();
                if name.is_empty() {
                    continue;
                }
                current = Some(InterfaceFact {
                    name: name.to_string(),
                    addresses: Vec::new(),
                    mac: None,
                    state: None,
                });
                in_dns = false;
                continue;
            }
            if !indented {
                continue;
            }
            let Some(iface) = current.as_mut() else {
                continue;
            };
            // Continuation lines of a DNS server list carry no label or colon.
            let Some((raw_label, value)) = trimmed.split_once(':') else {
                if in_dns {
                    for token in trimmed.split_whitespace() {
                        if let Some(ip) = ipv4_token(token) {
                            if !facts.dns_servers.contains(&ip) {
                                facts.dns_servers.push(ip);
                            }
                        }
                    }
                }
                continue;
            };
            let label = raw_label.trim().to_ascii_uppercase();
            if label.contains("DNS") {
                in_dns = true;
                for token in value.split_whitespace() {
                    if let Some(ip) = ipv4_token(token) {
                        if !facts.dns_servers.contains(&ip) {
                            facts.dns_servers.push(ip);
                        }
                    }
                }
            } else if label.contains("IPV4")
                || label.contains("IP ADDRESS")
                || label.contains("IP 地址")
            {
                for token in value.split_whitespace() {
                    if let Some(ip) = ipv4_token(token) {
                        if !iface.addresses.contains(&ip) {
                            iface.addresses.push(ip);
                        }
                    }
                }
            } else if label.contains("PHYSICAL")
                || label.contains("物理地址")
                || label.contains("MAC")
            {
                if let Some(mac) = mac_token(value) {
                    iface.mac = Some(mac);
                }
            }
        }
        if let Some(iface) = current.take() {
            if facts.interfaces.len() < MAX_INTERFACES {
                facts.interfaces.push(iface);
            }
        }
    } else {
        notes.push("ipconfig command unavailable; network information not collected".to_string());
    }
    (facts, raw, notes)
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
fn collect_platform_network() -> (NetworkFacts, Option<String>, Vec<String>) {
    (NetworkFacts::default(), None, Vec::new())
}

#[cfg(windows)]
fn ipv4_token(token: &str) -> Option<String> {
    let cleaned = token
        .trim()
        .trim_matches(|c| c == '(' || c == ')' || c == ',')
        .split('(')
        .next()
        .unwrap_or("")
        .trim();
    cleaned
        .parse::<std::net::Ipv4Addr>()
        .ok()
        .map(|_| cleaned.to_string())
}

#[cfg(windows)]
fn mac_token(value: &str) -> Option<String> {
    for token in value.split_whitespace() {
        let t = token.trim_matches(|c| c == '(' || c == ')');
        let parts: Vec<&str> = t.split(['-', ':']).collect();
        if parts.len() == 6
            && parts
                .iter()
                .all(|p| p.len() == 2 && p.chars().all(|c| c.is_ascii_hexdigit()))
        {
            return Some(parts.join(":").to_ascii_lowercase());
        }
    }
    None
}

#[cfg(target_os = "linux")]
fn system_log_candidates() -> Vec<PathBuf> {
    [
        "/var/log/syslog",
        "/var/log/syslog",
        "/var/log/messages",
        "/var/log/kern.log",
    ]
    .iter()
    .filter(|p| p.starts_with("/var/log/syslog") || !p.contains("syslog"))
    .map(PathBuf::from)
    .collect()
}

#[cfg(target_os = "macos")]
fn system_log_candidates() -> Vec<PathBuf> {
    vec![PathBuf::from("/var/log/system.log")]
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn system_log_candidates() -> Vec<PathBuf> {
    Vec::new()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn collects_directory_with_redacted_log() {
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("app.log");
        fs::write(
            &log,
            "2025-01-01T00:00:00Z ERROR login failed password=supersecret123 api_key=AKIAIOSFODNN7EXAMPLE\n",
        )
        .unwrap();
        let options = CollectionOptions {
            redact: true,
            logs: vec![log],
            ..CollectionOptions::default()
        };
        let collection = collect_system(&options).unwrap();
        assert_eq!(
            collection.manifest.schema_version,
            COLLECTION_SCHEMA_VERSION
        );
        assert_eq!(
            collection.manifest.collector.name,
            COLLECTION_COLLECTOR_NAME
        );
        assert!(collection.manifest.redaction.applied);
        assert!(collection
            .manifest
            .collectors
            .iter()
            .any(|c| c.id == "host"));
        assert!(collection
            .manifest
            .files
            .iter()
            .any(|f| f.path == "logs/app.log"));
        let json = String::from_utf8(
            collection
                .files
                .iter()
                .find(|(p, _)| p == COLLECTION_FILE)
                .unwrap()
                .1
                .clone(),
        )
        .unwrap();
        assert!(!json.contains("supersecret123"));
        assert!(!json.contains("AKIAIOSFODNN7EXAMPLE"));
        // The written manifest conforms to the bundled collection JSON Schema.
        let manifest_value: serde_json::Value = serde_json::from_str(&json).unwrap();
        diag_schema::validate_collection_value(&manifest_value).unwrap();
        let log_text = String::from_utf8(
            collection
                .files
                .iter()
                .find(|(p, _)| p == "logs/app.log")
                .unwrap()
                .1
                .clone(),
        )
        .unwrap();
        assert!(!log_text.contains("supersecret123"));
        assert!(log_text.contains("[REDACTED:password]"));
        assert!(collection.redaction_total >= 2);
    }

    #[test]
    fn writes_directory_and_zip() {
        let dir = tempfile::tempdir().unwrap();
        let collection = collect_system(&CollectionOptions {
            redact: false,
            ..CollectionOptions::default()
        })
        .unwrap();

        let out_dir = dir.path().join("collection");
        write_collection(&collection, &out_dir, false).unwrap();
        let manifest_path = out_dir.join(COLLECTION_FILE);
        assert!(manifest_path.exists());
        let parsed: CollectionManifest =
            serde_json::from_str(&fs::read_to_string(&manifest_path).unwrap()).unwrap();
        assert_eq!(parsed.schema_version, COLLECTION_SCHEMA_VERSION);
        assert!(!parsed.redaction.applied);

        // Existing output is refused without force.
        let err = write_collection(&collection, &out_dir, false).unwrap_err();
        assert!(matches!(err, DiagError::Export(_)));
        write_collection(&collection, &out_dir, true).unwrap();

        let out_zip = dir.path().join("collection.zip");
        write_collection(&collection, &out_zip, false).unwrap();
        assert!(is_zip_output(&out_zip));
        let file = fs::File::open(&out_zip).unwrap();
        let mut archive = zip::ZipArchive::new(file).unwrap();
        assert!(archive.by_name(COLLECTION_FILE).is_ok());
        assert!(archive.by_name("host/host.txt").is_ok());
    }

    #[test]
    fn missing_explicit_log_is_an_error() {
        let options = CollectionOptions {
            logs: vec![PathBuf::from("does-not-exist-xyz.log")],
            ..CollectionOptions::default()
        };
        let err = collect_system(&options).unwrap_err();
        assert!(matches!(err, DiagError::Io(_)));
    }

    #[test]
    fn decodes_ascii_and_utf8_output() {
        assert_eq!(
            decode_output(b"IPv4 Address: 10.0.0.1\n"),
            "IPv4 Address: 10.0.0.1\n"
        );
        assert_eq!(decode_output("以太网".as_bytes()), "以太网");
        assert_eq!(decode_output(b""), "");
    }

    #[test]
    fn parses_os_release_quotes() {
        let map = parse_kv_lines("NAME=\"Demo Linux\"\nID=demo\nVERSION_ID='1.2'\n# comment\n");
        assert_eq!(map.get("NAME").map(String::as_str), Some("Demo Linux"));
        assert_eq!(map.get("ID").map(String::as_str), Some("demo"));
        assert_eq!(map.get("VERSION_ID").map(String::as_str), Some("1.2"));
    }
}
