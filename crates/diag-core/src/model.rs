//! Unified Diagnostic IR (schema version 1.0.0).
//!
//! The IR deliberately keeps provenance on every derived item. `Fact<T>` encodes
//! the three-valued epistemic model: observed, inferred, or unknown.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;

/// A value together with how it is known.
///
/// Serialized as `{"state":"observed","value":...}`. Unknown carries no value and
/// therefore can never be mistaken for a default or an empty string.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", content = "value", rename_all = "snake_case")]
pub enum Fact<T> {
    Observed(T),
    Inferred(T),
    Unknown,
}

// A derive would add a `T: Default` bound, which is wrong for `Fact<T>`: the
// unknown state needs no value of `T` at all.
#[allow(clippy::derivable_impls)]
impl<T> Default for Fact<T> {
    fn default() -> Self {
        Self::Unknown
    }
}

impl<T> Fact<T> {
    pub fn observed(value: T) -> Self {
        Self::Observed(value)
    }

    pub fn inferred(value: T) -> Self {
        Self::Inferred(value)
    }

    pub fn value(&self) -> Option<&T> {
        match self {
            Self::Observed(v) | Self::Inferred(v) => Some(v),
            Self::Unknown => None,
        }
    }

    pub fn trust(&self) -> TrustState {
        match self {
            Self::Observed(_) => TrustState::Observed,
            Self::Inferred(_) => TrustState::Inferred,
            Self::Unknown => TrustState::Unknown,
        }
    }

    pub fn is_unknown(&self) -> bool {
        matches!(self, Self::Unknown)
    }

    pub fn map<U>(self, f: impl FnOnce(T) -> U) -> Fact<U> {
        match self {
            Self::Observed(v) => Fact::Observed(f(v)),
            Self::Inferred(v) => Fact::Inferred(f(v)),
            Self::Unknown => Fact::Unknown,
        }
    }
}

impl<T: fmt::Display> fmt::Display for Fact<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Observed(v) | Self::Inferred(v) => write!(f, "{v}"),
            Self::Unknown => write!(f, "unknown"),
        }
    }
}

/// Epistemic status of a value or conclusion.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum TrustState {
    /// Directly read from source evidence.
    Observed,
    /// Derived by a deterministic rule or parser.
    Inferred,
    /// Cannot be established from the available evidence.
    #[default]
    Unknown,
}

/// Status of parsing a file, log source or bundle.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ParseStatus {
    Parsed,
    Partial,
    Unparsed,
    Failed,
    #[default]
    Pending,
}

/// Whether the origin of a bundle has been authenticated.
///
/// Integrity verification (hashes match) never upgrades this to `SignedTrusted`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum AuthenticityStatus {
    /// No signature or trusted origin exists. This is the default for all imports.
    #[default]
    NotVerified,
    /// Internal hashes were checked, but the origin is still not authenticated.
    IntegrityVerifiedOnly,
    /// A signature was verified against an explicitly trusted key.
    SignedTrusted,
}

/// Pointer back to the raw evidence a record came from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct EvidenceRef {
    /// Normalized path inside the bundle.
    pub source_path: String,
    /// 1-based line number, when applicable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line: Option<u64>,
    /// 1-based column number, when applicable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub column: Option<u64>,
    /// Byte offset inside the uncompressed entry, when applicable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub byte_offset: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

impl EvidenceRef {
    pub fn file(path: impl Into<String>) -> Self {
        Self {
            source_path: path.into(),
            ..Self::default()
        }
    }

    pub fn line(path: impl Into<String>, line: u64) -> Self {
        Self {
            source_path: path.into(),
            line: Some(line),
            ..Self::default()
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BundleMetadata {
    pub bundle_id: String,
    pub title: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub collected_at: Option<DateTime<Utc>>,
    pub imported_at: DateTime<Utc>,
    pub parsed_at: DateTime<Utc>,
    pub adapter_id: String,
    pub adapter_name: String,
    pub adapter_version: String,
    pub schema_version: String,
    pub format: String,
    pub parse_status: ParseStatus,
    pub trust_state: TrustState,
    pub source_file_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_sha256: Option<String>,
    pub entry_count: usize,
    pub total_uncompressed_bytes: u64,
    #[serde(default)]
    pub warnings: Vec<String>,
    #[serde(default)]
    pub limitations: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceInfo {
    /// Adapter/source kind, e.g. `sosreport` or `generic`.
    pub kind: String,
    pub archive_format: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detected_version: Option<String>,
    #[serde(default)]
    pub authenticity: AuthenticityStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root_prefix: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manifest_path: Option<String>,
    #[serde(default)]
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct HostInfo {
    pub hostname: Fact<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub boot_time: Option<DateTime<Utc>>,
    pub timezone: Fact<String>,
    pub uptime_seconds: Fact<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct OperatingSystem {
    pub name: Fact<String>,
    pub version: Fact<String>,
    pub id: Fact<String>,
    pub kernel_version: Fact<String>,
    pub architecture: Fact<String>,
    pub pretty_name: Fact<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct HardwareInfo {
    pub cpu_model: Fact<String>,
    pub cpu_count: Fact<u32>,
    pub memory_bytes: Fact<u64>,
    pub architecture: Fact<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeComponent {
    pub name: String,
    pub kind: String,
    pub version: Fact<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence: Option<EvidenceRef>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackageRecord {
    pub name: String,
    pub version: Fact<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub architecture: Option<String>,
    pub manager: String,
    pub evidence: EvidenceRef,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServiceState {
    Running,
    Stopped,
    Failed,
    Activating,
    Inactive,
    Unknown,
    Other(String),
}

impl ServiceState {
    pub fn as_str(&self) -> &str {
        match self {
            Self::Running => "running",
            Self::Stopped => "stopped",
            Self::Failed => "failed",
            Self::Activating => "activating",
            Self::Inactive => "inactive",
            Self::Unknown => "unknown",
            Self::Other(s) => s,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceRecord {
    pub name: String,
    pub state: ServiceState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    pub evidence: EvidenceRef,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContainerRecord {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image: Option<String>,
    pub state: Fact<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runtime: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub namespace: Option<String>,
    pub evidence: EvidenceRef,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessRecord {
    pub pid: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ppid: Option<u32>,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
    pub evidence: EvidenceRef,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkInterface {
    pub name: String,
    #[serde(default)]
    pub addresses: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mac: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
    pub evidence: EvidenceRef,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListeningPort {
    pub protocol: String,
    pub address: String,
    pub port: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process: Option<String>,
    pub evidence: EvidenceRef,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct NetworkInfo {
    pub hostname: Fact<String>,
    #[serde(default)]
    pub interfaces: Vec<NetworkInterface>,
    #[serde(default)]
    pub dns_servers: Vec<String>,
    #[serde(default)]
    pub listening_ports: Vec<ListeningPort>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FileCategory {
    Log,
    Config,
    Json,
    Yaml,
    Toml,
    Env,
    Text,
    Binary,
    CommandOutput,
    PackageList,
    ServiceStatus,
    Manifest,
    NestedArchive,
    Other,
}

impl FileCategory {
    pub const ALL: [FileCategory; 14] = [
        Self::Log,
        Self::Config,
        Self::Json,
        Self::Yaml,
        Self::Toml,
        Self::Env,
        Self::Text,
        Self::Binary,
        Self::CommandOutput,
        Self::PackageList,
        Self::ServiceStatus,
        Self::Manifest,
        Self::NestedArchive,
        Self::Other,
    ];

    pub fn all() -> Vec<FileCategory> {
        Self::ALL.to_vec()
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Log => "log",
            Self::Config => "config",
            Self::Json => "json",
            Self::Yaml => "yaml",
            Self::Toml => "toml",
            Self::Env => "env",
            Self::Text => "text",
            Self::Binary => "binary",
            Self::CommandOutput => "command_output",
            Self::PackageList => "package_list",
            Self::ServiceStatus => "service_status",
            Self::Manifest => "manifest",
            Self::NestedArchive => "nested_archive",
            Self::Other => "other",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileRecord {
    pub path: String,
    pub size: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compressed_size: Option<u64>,
    pub category: FileCategory,
    pub parse_status: ParseStatus,
    pub trust_state: TrustState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub modified: Option<DateTime<Utc>>,
    /// Timestamp text preserved when the source has no timezone (for example
    /// ZIP DOS timestamps, which are local time by definition).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub modified_raw: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogSource {
    pub path: String,
    pub category: FileCategory,
    pub encoding: String,
    pub had_encoding_errors: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line_count: Option<u64>,
    pub event_count: usize,
    pub parse_status: ParseStatus,
    pub evidence: EvidenceRef,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum EventKind {
    Error,
    Warning,
    Info,
    Debug,
    System,
    Network,
    Security,
    Process,
    Service,
}

impl EventKind {
    pub const ALL: [EventKind; 9] = [
        Self::Error,
        Self::Warning,
        Self::Info,
        Self::Debug,
        Self::System,
        Self::Network,
        Self::Security,
        Self::Process,
        Self::Service,
    ];

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Error => "error",
            Self::Warning => "warning",
            Self::Info => "info",
            Self::Debug => "debug",
            Self::System => "system",
            Self::Network => "network",
            Self::Security => "security",
            Self::Process => "process",
            Self::Service => "service",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Critical,
    Error,
    Warning,
    Info,
    Debug,
    Unknown,
}

impl Severity {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Critical => "critical",
            Self::Error => "error",
            Self::Warning => "warning",
            Self::Info => "info",
            Self::Debug => "debug",
            Self::Unknown => "unknown",
        }
    }
}

/// Whether a timestamp carried an explicit zone. Unspecified timestamps are never
/// converted to UTC; their `timestamp_utc` stays `None`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TimezoneStatus {
    /// Explicit UTC (`Z` or `+00:00`).
    Utc,
    /// Explicit non-zero numeric offset; the offset is in `tz_offset_minutes`.
    Offset,
    /// No zone information was present in the source.
    Unspecified,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TimestampPrecision {
    Seconds,
    Milliseconds,
    Microseconds,
    Nanoseconds,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiagnosticEvent {
    pub id: String,
    /// Normalized UTC instant. Present only when the source timestamp had an
    /// explicit zone or offset.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timestamp_utc: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timestamp_raw: Option<String>,
    pub timezone: TimezoneStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tz_offset_minutes: Option<i32>,
    pub timestamp_precision: TimestampPrecision,
    pub kind: EventKind,
    pub severity: Severity,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub component: Option<String>,
    #[serde(default)]
    pub fields: BTreeMap<String, String>,
    pub evidence: EvidenceRef,
    pub trust_state: TrustState,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiagnosticFinding {
    pub id: String,
    pub rule_id: String,
    pub title: String,
    pub description: String,
    pub severity: Severity,
    pub category: String,
    /// Findings are conclusions derived from evidence, so this is `Inferred`
    /// for rule-based findings. It is stored explicitly so future signed findings
    /// can be distinguished.
    pub trust_state: TrustState,
    #[serde(default)]
    pub evidence: Vec<EvidenceRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recommendation: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceItem {
    pub id: String,
    pub path: String,
    pub kind: String,
    pub size: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    pub adapter_id: String,
    pub trust_state: TrustState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

/// The Unified Diagnostic IR root object.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiagnosticBundle {
    pub schema_version: String,
    pub metadata: BundleMetadata,
    pub source: SourceInfo,
    pub host: HostInfo,
    pub operating_system: OperatingSystem,
    pub hardware: HardwareInfo,
    #[serde(default)]
    pub runtime: Vec<RuntimeComponent>,
    #[serde(default)]
    pub packages: Vec<PackageRecord>,
    #[serde(default)]
    pub services: Vec<ServiceRecord>,
    #[serde(default)]
    pub containers: Vec<ContainerRecord>,
    #[serde(default)]
    pub processes: Vec<ProcessRecord>,
    #[serde(default)]
    pub network: NetworkInfo,
    #[serde(default)]
    pub files: Vec<FileRecord>,
    #[serde(default)]
    pub logs: Vec<LogSource>,
    #[serde(default)]
    pub events: Vec<DiagnosticEvent>,
    #[serde(default)]
    pub findings: Vec<DiagnosticFinding>,
    #[serde(default)]
    pub evidence: Vec<EvidenceItem>,
}

impl DiagnosticBundle {
    /// Compact summary used by dashboards, lists and CLI `inspect`.
    pub fn summary(&self) -> BundleSummary {
        let error_count = self
            .events
            .iter()
            .filter(|e| matches!(e.severity, Severity::Error | Severity::Critical))
            .count();
        let warning_count = self
            .events
            .iter()
            .filter(|e| e.severity == Severity::Warning)
            .count();
        let undated_event_count = self
            .events
            .iter()
            .filter(|e| e.timestamp_utc.is_none())
            .count();
        BundleSummary {
            bundle_id: self.metadata.bundle_id.clone(),
            title: self.metadata.title.clone(),
            adapter_id: self.metadata.adapter_id.clone(),
            adapter_name: self.metadata.adapter_name.clone(),
            adapter_version: self.metadata.adapter_version.clone(),
            format: self.metadata.format.clone(),
            source_file_name: self.metadata.source_file_name.clone(),
            source_sha256: self.metadata.source_sha256.clone(),
            imported_at: self.metadata.imported_at,
            parse_status: self.metadata.parse_status,
            authenticity: self.source.authenticity,
            file_count: self.metadata.entry_count,
            total_uncompressed_bytes: self.metadata.total_uncompressed_bytes,
            log_count: self.logs.len(),
            event_count: self.events.len(),
            error_count,
            warning_count,
            undated_event_count,
            finding_count: self.findings.len(),
            critical_finding_count: self
                .findings
                .iter()
                .filter(|f| f.severity == Severity::Critical)
                .count(),
            package_count: self.packages.len(),
            service_count: self.services.len(),
            container_count: self.containers.len(),
            hostname: self.host.hostname.value().cloned(),
            os: self
                .operating_system
                .pretty_name
                .value()
                .or_else(|| self.operating_system.name.value())
                .cloned(),
            warnings: self.metadata.warnings.len(),
            limitations: self.metadata.limitations.clone(),
        }
    }
}

/// Denormalized summary stored in SQLite and returned to UI/CLI callers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BundleSummary {
    pub bundle_id: String,
    pub title: String,
    pub adapter_id: String,
    pub adapter_name: String,
    pub adapter_version: String,
    pub format: String,
    pub source_file_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_sha256: Option<String>,
    pub imported_at: DateTime<Utc>,
    pub parse_status: ParseStatus,
    pub authenticity: AuthenticityStatus,
    pub file_count: usize,
    pub total_uncompressed_bytes: u64,
    pub log_count: usize,
    pub event_count: usize,
    pub error_count: usize,
    pub warning_count: usize,
    pub undated_event_count: usize,
    pub finding_count: usize,
    pub critical_finding_count: usize,
    pub package_count: usize,
    pub service_count: usize,
    pub container_count: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hostname: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os: Option<String>,
    pub warnings: usize,
    pub limitations: Vec<String>,
}
