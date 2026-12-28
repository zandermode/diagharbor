//! Before/after bundle comparison.
//!
//! Structured records are matched by exact identity keys (package manager+name,
//! service name, container name, file path). Files are never fuzzy-matched: a
//! renamed file appears as one REMOVED and one ADDED entry.

use chrono::{DateTime, Utc};
use diag_archive::{ArchiveReader, EntryKind, MAX_RANGE_LENGTH};
use diag_core::{
    analysis::event_stats, DiagnosticBundle, DiagnosticEvent, Fact, FileCategory, FileRecord,
    NetworkInterface, PackageRecord, RuntimeComponent, ServiceRecord,
};
use diag_parser::{decode_text, is_probably_binary};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use similar::{ChangeTag, TextDiff as SimilarDiff};
use std::collections::{BTreeMap, BTreeSet};

pub const DEFAULT_MAX_TEXT_FILE_BYTES: u64 = 1024 * 1024;
pub const DEFAULT_MAX_TEXT_DIFF_FILES: usize = 200;
pub const DEFAULT_MAX_LINE_OPS: usize = 5_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiffType {
    Added,
    Removed,
    Modified,
    Unchanged,
    Unknown,
}

impl DiffType {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Added => "added",
            Self::Removed => "removed",
            Self::Modified => "modified",
            Self::Unchanged => "unchanged",
            Self::Unknown => "unknown",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FieldChange {
    pub field: String,
    pub before: Option<String>,
    pub after: Option<String>,
    pub change: DiffType,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackageDiff {
    pub manager: String,
    pub name: String,
    pub before_version: Option<String>,
    pub after_version: Option<String>,
    pub change: DiffType,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeDiff {
    pub name: String,
    pub kind: String,
    pub before_version: Option<String>,
    pub after_version: Option<String>,
    pub change: DiffType,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceDiff {
    pub name: String,
    pub before_state: Option<String>,
    pub after_state: Option<String>,
    pub before_enabled: Option<bool>,
    pub after_enabled: Option<bool>,
    pub change: DiffType,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContainerDiff {
    pub name: String,
    pub before_state: Option<String>,
    pub after_state: Option<String>,
    pub before_image: Option<String>,
    pub after_image: Option<String>,
    pub change: DiffType,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkDiff {
    pub fields: Vec<FieldChange>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileDiff {
    pub path: String,
    pub change: DiffType,
    pub before_size: Option<u64>,
    pub after_size: Option<u64>,
    pub before_sha256: Option<String>,
    pub after_sha256: Option<String>,
    pub before_category: Option<FileCategory>,
    pub after_category: Option<FileCategory>,
    pub binary: Option<bool>,
    pub note: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LineOp {
    Equal,
    Insert,
    Delete,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LineDiff {
    pub op: LineOp,
    /// 1-based line number in the before file (for Equal/Delete).
    pub before_line: Option<u64>,
    /// 1-based line number in the after file (for Equal/Insert).
    pub after_line: Option<u64>,
    pub text: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TextDiff {
    pub path: String,
    pub before_sha256: Option<String>,
    pub after_sha256: Option<String>,
    pub lines: Vec<LineDiff>,
    pub additions: usize,
    pub deletions: usize,
    pub truncated: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CountChange {
    pub before: usize,
    pub after: usize,
    pub delta: i64,
}

impl CountChange {
    fn new(before: usize, after: usize) -> Self {
        Self {
            before,
            after,
            delta: after as i64 - before as i64,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceEventDiff {
    pub source: String,
    pub before: usize,
    pub after: usize,
    pub delta: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct DiffSummary {
    pub files_added: usize,
    pub files_removed: usize,
    pub files_modified: usize,
    pub files_unchanged: usize,
    pub files_unknown: usize,
    pub packages_added: usize,
    pub packages_removed: usize,
    pub packages_modified: usize,
    pub services_changed: usize,
    pub containers_changed: usize,
    pub runtime_changed: usize,
    pub network_changed: usize,
    pub system_changed: usize,
    pub text_files_diffed: usize,
    pub line_additions: usize,
    pub line_deletions: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BundleDiff {
    pub before_id: String,
    pub after_id: String,
    pub before_title: String,
    pub after_title: String,
    pub generated_at: DateTime<Utc>,
    pub summary: DiffSummary,
    pub system: Vec<FieldChange>,
    pub runtime: Vec<RuntimeDiff>,
    pub packages: Vec<PackageDiff>,
    pub services: Vec<ServiceDiff>,
    pub containers: Vec<ContainerDiff>,
    pub network: NetworkDiff,
    pub files: Vec<FileDiff>,
    pub text_diffs: Vec<TextDiff>,
    pub text_diffs_truncated: bool,
    pub event_counts: CountChange,
    pub error_counts: CountChange,
    pub warning_counts: CountChange,
    pub critical_counts: CountChange,
    pub event_counts_by_source: Vec<SourceEventDiff>,
    pub log_files: Vec<FileDiff>,
}

#[derive(Debug, Clone)]
pub struct DiffOptions {
    pub max_text_file_bytes: u64,
    pub max_text_diff_files: usize,
    pub max_line_ops: usize,
}

impl Default for DiffOptions {
    fn default() -> Self {
        Self {
            max_text_file_bytes: DEFAULT_MAX_TEXT_FILE_BYTES,
            max_text_diff_files: DEFAULT_MAX_TEXT_DIFF_FILES,
            max_line_ops: DEFAULT_MAX_LINE_OPS,
        }
    }
}

/// Compare two bundles and their underlying archives.
pub fn diff_bundles(
    before: &DiagnosticBundle,
    before_source: &dyn ArchiveReader,
    after: &DiagnosticBundle,
    after_source: &dyn ArchiveReader,
) -> diag_core::DiagResult<BundleDiff> {
    diff_bundles_with_options(
        before,
        before_source,
        after,
        after_source,
        &DiffOptions::default(),
    )
}

pub fn diff_bundles_with_options(
    before: &DiagnosticBundle,
    before_source: &dyn ArchiveReader,
    after: &DiagnosticBundle,
    after_source: &dyn ArchiveReader,
    options: &DiffOptions,
) -> diag_core::DiagResult<BundleDiff> {
    let system = diff_system(before, after);
    let runtime = diff_runtime(&before.runtime, &after.runtime);
    let packages = diff_packages(&before.packages, &after.packages);
    let services = diff_services(&before.services, &after.services);
    let containers = diff_containers(&before.containers, &after.containers);
    let network = diff_network(before, after);

    let mut text_diffs = Vec::new();
    let mut text_diffs_truncated = false;
    let files = diff_files(
        before,
        before_source,
        after,
        after_source,
        options,
        &mut text_diffs,
        &mut text_diffs_truncated,
    )?;

    let log_files: Vec<FileDiff> = files
        .iter()
        .filter(|f| {
            f.before_category == Some(FileCategory::Log)
                || f.after_category == Some(FileCategory::Log)
        })
        .cloned()
        .collect();

    let before_stats = event_stats(before);
    let after_stats = event_stats(after);
    let sources: BTreeSet<&String> = before_stats
        .by_source
        .keys()
        .chain(after_stats.by_source.keys())
        .collect();
    let event_counts_by_source = sources
        .into_iter()
        .map(|s| {
            let b = before_stats.by_source.get(s).copied().unwrap_or(0);
            let a = after_stats.by_source.get(s).copied().unwrap_or(0);
            SourceEventDiff {
                source: s.clone(),
                before: b,
                after: a,
                delta: a as i64 - b as i64,
            }
        })
        .collect();

    let mut summary = DiffSummary::default();
    for f in &files {
        match f.change {
            DiffType::Added => summary.files_added += 1,
            DiffType::Removed => summary.files_removed += 1,
            DiffType::Modified => summary.files_modified += 1,
            DiffType::Unchanged => summary.files_unchanged += 1,
            DiffType::Unknown => summary.files_unknown += 1,
        }
    }
    for p in &packages {
        match p.change {
            DiffType::Added => summary.packages_added += 1,
            DiffType::Removed => summary.packages_removed += 1,
            DiffType::Modified => summary.packages_modified += 1,
            _ => {}
        }
    }
    // `Unknown` means the comparison could not be determined (for example both
    // sides lack a value). It stays visible in the detail lists but is not
    // counted as a change.
    fn is_changed(change: DiffType) -> bool {
        matches!(
            change,
            DiffType::Added | DiffType::Removed | DiffType::Modified
        )
    }
    summary.services_changed = services.iter().filter(|d| is_changed(d.change)).count();
    summary.containers_changed = containers.iter().filter(|d| is_changed(d.change)).count();
    summary.runtime_changed = runtime.iter().filter(|d| is_changed(d.change)).count();
    summary.network_changed = network
        .fields
        .iter()
        .filter(|d| is_changed(d.change))
        .count();
    summary.system_changed = system.iter().filter(|d| is_changed(d.change)).count();
    summary.text_files_diffed = text_diffs.len();
    summary.line_additions = text_diffs.iter().map(|t| t.additions).sum();
    summary.line_deletions = text_diffs.iter().map(|t| t.deletions).sum();

    Ok(BundleDiff {
        before_id: before.metadata.bundle_id.clone(),
        after_id: after.metadata.bundle_id.clone(),
        before_title: before.metadata.title.clone(),
        after_title: after.metadata.title.clone(),
        generated_at: Utc::now(),
        summary,
        system,
        runtime,
        packages,
        services,
        containers,
        network,
        files,
        text_diffs,
        text_diffs_truncated,
        event_counts: CountChange::new(before_stats.total, after_stats.total),
        error_counts: CountChange::new(
            before_stats.error + before_stats.critical,
            after_stats.error + after_stats.critical,
        ),
        warning_counts: CountChange::new(before_stats.warning, after_stats.warning),
        critical_counts: CountChange::new(before_stats.critical, after_stats.critical),
        event_counts_by_source,
        log_files,
    })
}

fn fact_str<T: ToString>(fact: &Fact<T>) -> Option<String> {
    fact.value().map(|v| v.to_string())
}

/// Compare two optional values using the three-valued trust rules: if either side
/// is unknown, the change cannot be determined and is reported as `Unknown`.
fn compare_values(
    before: Option<String>,
    after: Option<String>,
) -> (DiffType, Option<String>, Option<String>) {
    let change = match (&before, &after) {
        (None, None) | (None, Some(_)) | (Some(_), None) => DiffType::Unknown,
        (Some(b), Some(a)) if b == a => DiffType::Unchanged,
        (Some(_), Some(_)) => DiffType::Modified,
    };
    (change, before, after)
}

fn diff_system(before: &DiagnosticBundle, after: &DiagnosticBundle) -> Vec<FieldChange> {
    let mut out = Vec::new();
    let mut push = |field: &str, b: Option<String>, a: Option<String>| {
        let (change, before, after) = compare_values(b, a);
        out.push(FieldChange {
            field: field.to_string(),
            before,
            after,
            change,
        });
    };
    push(
        "host.hostname",
        fact_str(&before.host.hostname),
        fact_str(&after.host.hostname),
    );
    push(
        "os.id",
        fact_str(&before.operating_system.id),
        fact_str(&after.operating_system.id),
    );
    push(
        "os.name",
        fact_str(&before.operating_system.name),
        fact_str(&after.operating_system.name),
    );
    push(
        "os.version",
        fact_str(&before.operating_system.version),
        fact_str(&after.operating_system.version),
    );
    push(
        "os.pretty_name",
        fact_str(&before.operating_system.pretty_name),
        fact_str(&after.operating_system.pretty_name),
    );
    push(
        "os.kernel_version",
        fact_str(&before.operating_system.kernel_version),
        fact_str(&after.operating_system.kernel_version),
    );
    push(
        "os.architecture",
        fact_str(&before.operating_system.architecture),
        fact_str(&after.operating_system.architecture),
    );
    push(
        "hardware.cpu_model",
        fact_str(&before.hardware.cpu_model),
        fact_str(&after.hardware.cpu_model),
    );
    push(
        "hardware.cpu_count",
        fact_str(&before.hardware.cpu_count),
        fact_str(&after.hardware.cpu_count),
    );
    push(
        "hardware.memory_bytes",
        fact_str(&before.hardware.memory_bytes),
        fact_str(&after.hardware.memory_bytes),
    );
    out
}

fn diff_runtime(before: &[RuntimeComponent], after: &[RuntimeComponent]) -> Vec<RuntimeDiff> {
    let bmap: BTreeMap<(String, String), &RuntimeComponent> = before
        .iter()
        .map(|r| ((r.kind.clone(), r.name.clone()), r))
        .collect();
    let amap: BTreeMap<(String, String), &RuntimeComponent> = after
        .iter()
        .map(|r| ((r.kind.clone(), r.name.clone()), r))
        .collect();
    let keys: BTreeSet<(String, String)> = bmap.keys().chain(amap.keys()).cloned().collect();
    keys.into_iter()
        .map(|key| {
            let (kind, name) = key;
            let b = bmap.get(&(kind.clone(), name.clone())).copied();
            let a = amap.get(&(kind.clone(), name.clone())).copied();
            let (change, before_version, after_version) = match (b, a) {
                (None, Some(_)) => (DiffType::Added, None, a.and_then(|r| fact_str(&r.version))),
                (Some(_), None) => (
                    DiffType::Removed,
                    b.and_then(|r| fact_str(&r.version)),
                    None,
                ),
                (Some(b), Some(a)) => compare_values(fact_str(&b.version), fact_str(&a.version)),
                (None, None) => (DiffType::Unknown, None, None),
            };
            RuntimeDiff {
                name,
                kind,
                before_version,
                after_version,
                change,
            }
        })
        .collect()
}

fn diff_packages(before: &[PackageRecord], after: &[PackageRecord]) -> Vec<PackageDiff> {
    let bmap: BTreeMap<(String, String), &PackageRecord> = before
        .iter()
        .map(|p| ((p.manager.clone(), p.name.clone()), p))
        .collect();
    let amap: BTreeMap<(String, String), &PackageRecord> = after
        .iter()
        .map(|p| ((p.manager.clone(), p.name.clone()), p))
        .collect();
    let keys: BTreeSet<(String, String)> = bmap.keys().chain(amap.keys()).cloned().collect();
    keys.into_iter()
        .map(|key| {
            let (manager, name) = key;
            let b = bmap.get(&(manager.clone(), name.clone())).copied();
            let a = amap.get(&(manager.clone(), name.clone())).copied();
            let (change, before_version, after_version) = match (b, a) {
                (None, Some(_)) => (DiffType::Added, None, a.and_then(|p| fact_str(&p.version))),
                (Some(_), None) => (
                    DiffType::Removed,
                    b.and_then(|p| fact_str(&p.version)),
                    None,
                ),
                (Some(b), Some(a)) => compare_values(fact_str(&b.version), fact_str(&a.version)),
                (None, None) => (DiffType::Unknown, None, None),
            };
            PackageDiff {
                manager,
                name,
                before_version,
                after_version,
                change,
            }
        })
        .collect()
}

fn diff_services(before: &[ServiceRecord], after: &[ServiceRecord]) -> Vec<ServiceDiff> {
    let bmap: BTreeMap<&str, &ServiceRecord> =
        before.iter().map(|s| (s.name.as_str(), s)).collect();
    let amap: BTreeMap<&str, &ServiceRecord> = after.iter().map(|s| (s.name.as_str(), s)).collect();
    let keys: BTreeSet<&str> = bmap.keys().chain(amap.keys()).copied().collect();
    keys.into_iter()
        .map(|name| {
            let b = bmap.get(name).copied();
            let a = amap.get(name).copied();
            let change = match (b, a) {
                (None, Some(_)) => DiffType::Added,
                (Some(_), None) => DiffType::Removed,
                (Some(b), Some(a)) => {
                    let bs = b.state.as_str();
                    let as_ = a.state.as_str();
                    if bs == "unknown" || as_ == "unknown" {
                        DiffType::Unknown
                    } else {
                        let state_changed = bs != as_;
                        let enabled_changed = match (b.enabled, a.enabled) {
                            (Some(x), Some(y)) => x != y,
                            (None, None) => false,
                            _ => {
                                return ServiceDiff {
                                    name: name.to_string(),
                                    before_state: Some(bs.to_string()),
                                    after_state: Some(as_.to_string()),
                                    before_enabled: b.enabled,
                                    after_enabled: a.enabled,
                                    change: DiffType::Unknown,
                                }
                            }
                        };
                        if state_changed || enabled_changed {
                            DiffType::Modified
                        } else {
                            DiffType::Unchanged
                        }
                    }
                }
                (None, None) => DiffType::Unknown,
            };
            ServiceDiff {
                name: name.to_string(),
                before_state: b.map(|s| s.state.as_str().to_string()),
                after_state: a.map(|s| s.state.as_str().to_string()),
                before_enabled: b.and_then(|s| s.enabled),
                after_enabled: a.and_then(|s| s.enabled),
                change,
            }
        })
        .collect()
}

fn diff_containers(
    before: &[diag_core::ContainerRecord],
    after: &[diag_core::ContainerRecord],
) -> Vec<ContainerDiff> {
    let bmap: BTreeMap<&str, &diag_core::ContainerRecord> =
        before.iter().map(|c| (c.name.as_str(), c)).collect();
    let amap: BTreeMap<&str, &diag_core::ContainerRecord> =
        after.iter().map(|c| (c.name.as_str(), c)).collect();
    let keys: BTreeSet<&str> = bmap.keys().chain(amap.keys()).copied().collect();
    keys.into_iter()
        .map(|name| {
            let b = bmap.get(name).copied();
            let a = amap.get(name).copied();
            let change = match (b, a) {
                (None, Some(_)) => DiffType::Added,
                (Some(_), None) => DiffType::Removed,
                (Some(b), Some(a)) => {
                    let bs = fact_str(&b.state);
                    let as_ = fact_str(&a.state);
                    match (&bs, &as_) {
                        (Some(x), Some(y)) if x != y => DiffType::Modified,
                        (Some(_), Some(_)) => {
                            // States equal: images may still differ.
                            match (&b.image, &a.image) {
                                (Some(bi), Some(ai)) if bi != ai => DiffType::Modified,
                                (Some(_), Some(_)) | (None, None) => DiffType::Unchanged,
                                _ => DiffType::Unknown,
                            }
                        }
                        _ => DiffType::Unknown,
                    }
                }
                (None, None) => DiffType::Unknown,
            };
            ContainerDiff {
                name: name.to_string(),
                before_state: b.and_then(|c| fact_str(&c.state)),
                after_state: a.and_then(|c| fact_str(&c.state)),
                before_image: b.and_then(|c| c.image.clone()),
                after_image: a.and_then(|c| c.image.clone()),
                change,
            }
        })
        .collect()
}

fn interface_signature(i: &NetworkInterface) -> String {
    let mut addrs = i.addresses.clone();
    addrs.sort();
    format!(
        "addresses=[{}] mac={} state={}",
        addrs.join(","),
        i.mac.as_deref().unwrap_or(""),
        i.state.as_deref().unwrap_or("")
    )
}

fn diff_network(before: &DiagnosticBundle, after: &DiagnosticBundle) -> NetworkDiff {
    let mut fields = Vec::new();
    let mut push = |field: String, b: Option<String>, a: Option<String>| {
        let (change, before, after) = compare_values(b, a);
        fields.push(FieldChange {
            field,
            before,
            after,
            change,
        });
    };

    let bhost = fact_str(&before.network.hostname).or_else(|| fact_str(&before.host.hostname));
    let ahost = fact_str(&after.network.hostname).or_else(|| fact_str(&after.host.hostname));
    push("network.hostname".into(), bhost, ahost);

    let b_if: BTreeMap<&str, &NetworkInterface> = before
        .network
        .interfaces
        .iter()
        .map(|i| (i.name.as_str(), i))
        .collect();
    let a_if: BTreeMap<&str, &NetworkInterface> = after
        .network
        .interfaces
        .iter()
        .map(|i| (i.name.as_str(), i))
        .collect();
    let names: BTreeSet<&str> = b_if.keys().chain(a_if.keys()).copied().collect();
    for name in names {
        let b = b_if.get(name).map(|i| interface_signature(i));
        let a = a_if.get(name).map(|i| interface_signature(i));
        push(format!("network.interface.{name}"), b, a);
    }

    let mut bdns = before.network.dns_servers.clone();
    bdns.sort();
    let mut adns = after.network.dns_servers.clone();
    adns.sort();
    push(
        "network.dns_servers".into(),
        (!bdns.is_empty()).then(|| bdns.join(",")),
        (!adns.is_empty()).then(|| adns.join(",")),
    );

    let port_key =
        |p: &diag_core::ListeningPort| format!("{}://{}:{}", p.protocol, p.address, p.port);
    let bports: BTreeMap<String, Option<&str>> = before
        .network
        .listening_ports
        .iter()
        .map(|p| (port_key(p), p.process.as_deref()))
        .collect();
    let aports: BTreeMap<String, Option<&str>> = after
        .network
        .listening_ports
        .iter()
        .map(|p| (port_key(p), p.process.as_deref()))
        .collect();
    let keys: BTreeSet<String> = bports.keys().chain(aports.keys()).cloned().collect();
    for key in keys {
        let b = bports.get(&key).copied().flatten();
        let a = aports.get(&key).copied().flatten();
        let (change, bv, av) = match (bports.contains_key(&key), aports.contains_key(&key)) {
            (false, true) => (DiffType::Added, None, a.map(str::to_string)),
            (true, false) => (DiffType::Removed, b.map(str::to_string), None),
            (true, true) => match (b, a) {
                (Some(x), Some(y)) if x == y => (
                    DiffType::Unchanged,
                    Some(x.to_string()),
                    Some(y.to_string()),
                ),
                (Some(x), Some(y)) => {
                    (DiffType::Modified, Some(x.to_string()), Some(y.to_string()))
                }
                (None, None) => (DiffType::Unchanged, None, None),
                _ => (
                    DiffType::Unknown,
                    b.map(str::to_string),
                    a.map(str::to_string),
                ),
            },
            _ => (DiffType::Unknown, None, None),
        };
        fields.push(FieldChange {
            field: format!("network.listening_port.{key}"),
            before: bv,
            after: av,
            change,
        });
    }

    NetworkDiff { fields }
}

fn sha256_entry(source: &dyn ArchiveReader, path: &str) -> Option<String> {
    let entry = source.entry(path)?;
    if entry.kind != EntryKind::File {
        return None;
    }
    let mut hasher = Sha256::new();
    let mut offset = 0u64;
    while offset < entry.size {
        let want = (entry.size - offset).min(MAX_RANGE_LENGTH as u64) as usize;
        match source.read_range(path, offset, want) {
            Ok(chunk) if !chunk.is_empty() => {
                offset += chunk.len() as u64;
                hasher.update(&chunk);
            }
            _ => return None,
        }
    }
    Some(hex::encode(hasher.finalize()))
}

fn read_text_bounded(source: &dyn ArchiveReader, path: &str, max_bytes: u64) -> Option<String> {
    let entry = source.entry(path)?;
    if entry.kind != EntryKind::File || entry.size > max_bytes {
        return None;
    }
    let bytes = source.read_entry(path).ok()?;
    if is_probably_binary(&bytes) {
        return None;
    }
    Some(decode_text(&bytes).text)
}

fn is_binary(
    source: &dyn ArchiveReader,
    path: &str,
    category: Option<FileCategory>,
) -> Option<bool> {
    if matches!(
        category,
        Some(FileCategory::Binary | FileCategory::NestedArchive)
    ) {
        return Some(true);
    }
    let entry = source.entry(path)?;
    if entry.kind != EntryKind::File {
        return None;
    }
    let len = entry.size.min(8192) as usize;
    let chunk = source.read_range(path, 0, len).ok()?;
    Some(is_probably_binary(&chunk))
}

#[allow(clippy::too_many_arguments)]
fn diff_files(
    before: &DiagnosticBundle,
    before_source: &dyn ArchiveReader,
    after: &DiagnosticBundle,
    after_source: &dyn ArchiveReader,
    options: &DiffOptions,
    text_diffs: &mut Vec<TextDiff>,
    text_diffs_truncated: &mut bool,
) -> diag_core::DiagResult<Vec<FileDiff>> {
    let bmap: BTreeMap<&str, &FileRecord> =
        before.files.iter().map(|f| (f.path.as_str(), f)).collect();
    let amap: BTreeMap<&str, &FileRecord> =
        after.files.iter().map(|f| (f.path.as_str(), f)).collect();
    let paths: BTreeSet<&str> = bmap.keys().chain(amap.keys()).copied().collect();
    let mut out = Vec::new();

    for path in paths {
        let b = bmap.get(path).copied();
        let a = amap.get(path).copied();
        let mut note: Option<String> = None;

        let mut diff = match (b, a) {
            (None, Some(a)) => {
                let sha = sha256_entry(after_source, path);
                if sha.is_none() {
                    note = Some("after entry could not be hashed".into());
                }
                FileDiff {
                    path: path.to_string(),
                    change: DiffType::Added,
                    before_size: None,
                    after_size: Some(a.size),
                    before_sha256: None,
                    after_sha256: sha,
                    before_category: None,
                    after_category: Some(a.category),
                    binary: is_binary(after_source, path, Some(a.category)),
                    note: note.clone(),
                }
            }
            (Some(b), None) => {
                let sha = sha256_entry(before_source, path);
                if sha.is_none() {
                    note = Some("before entry could not be hashed".into());
                }
                FileDiff {
                    path: path.to_string(),
                    change: DiffType::Removed,
                    before_size: Some(b.size),
                    after_size: None,
                    before_sha256: sha,
                    after_sha256: None,
                    before_category: Some(b.category),
                    after_category: None,
                    binary: is_binary(before_source, path, Some(b.category)),
                    note: note.clone(),
                }
            }
            (Some(b), Some(a)) => {
                let bsha = sha256_entry(before_source, path);
                let asha = sha256_entry(after_source, path);
                let change = match (&bsha, &asha) {
                    (Some(x), Some(y)) if x == y => DiffType::Unchanged,
                    (Some(_), Some(_)) => DiffType::Modified,
                    _ => {
                        note = Some(
                            "one or both entries could not be hashed; content relation unknown"
                                .into(),
                        );
                        DiffType::Unknown
                    }
                };
                let binary = match (
                    is_binary(before_source, path, Some(b.category)),
                    is_binary(after_source, path, Some(a.category)),
                ) {
                    (Some(true), _) | (_, Some(true)) => Some(true),
                    (Some(false), Some(false)) => Some(false),
                    _ => None,
                };
                FileDiff {
                    path: path.to_string(),
                    change,
                    before_size: Some(b.size),
                    after_size: Some(a.size),
                    before_sha256: bsha,
                    after_sha256: asha,
                    before_category: Some(b.category),
                    after_category: Some(a.category),
                    binary,
                    note: note.clone(),
                }
            }
            (None, None) => continue,
        };

        // Line-level diffs for text files up to the configured size.
        if diff.change != DiffType::Unchanged
            && diff.binary != Some(true)
            && diff.change != DiffType::Unknown
        {
            let before_size = diff.before_size.unwrap_or(0);
            let after_size = diff.after_size.unwrap_or(0);
            let oversized = before_size > options.max_text_file_bytes
                || after_size > options.max_text_file_bytes;
            if oversized {
                append_note(
                    &mut diff.note,
                    &format!(
                        "line diff skipped: file exceeds {} bytes",
                        options.max_text_file_bytes
                    ),
                );
            } else if text_diffs.len() >= options.max_text_diff_files {
                *text_diffs_truncated = true;
            } else {
                let btext = if diff.before_size.is_some() {
                    read_text_bounded(before_source, path, options.max_text_file_bytes)
                } else {
                    Some(String::new())
                };
                let atext = if diff.after_size.is_some() {
                    read_text_bounded(after_source, path, options.max_text_file_bytes)
                } else {
                    Some(String::new())
                };
                match (btext, atext) {
                    (Some(bt), Some(at)) => {
                        let td = build_text_diff(
                            path,
                            &bt,
                            &at,
                            diff.before_sha256.clone(),
                            diff.after_sha256.clone(),
                            options.max_line_ops,
                        );
                        text_diffs.push(td);
                    }
                    _ => {
                        diff.binary = Some(true);
                        append_note(
                            &mut diff.note,
                            "line diff skipped: content is not decodable text",
                        );
                    }
                }
            }
        }
        out.push(diff);
    }
    Ok(out)
}

fn append_note(note: &mut Option<String>, extra: &str) {
    match note {
        Some(existing) => {
            existing.push_str("; ");
            existing.push_str(extra);
        }
        None => *note = Some(extra.to_string()),
    }
}

fn build_text_diff(
    path: &str,
    before: &str,
    after: &str,
    before_sha256: Option<String>,
    after_sha256: Option<String>,
    max_ops: usize,
) -> TextDiff {
    let diff = SimilarDiff::from_lines(before, after);
    let mut lines = Vec::new();
    let mut old_line: u64 = 1;
    let mut new_line: u64 = 1;
    let mut additions = 0usize;
    let mut deletions = 0usize;
    let mut truncated = false;
    for change in diff.iter_all_changes() {
        if lines.len() >= max_ops {
            truncated = true;
            break;
        }
        let text = change
            .value()
            .trim_end_matches('\n')
            .trim_end_matches('\r')
            .to_string();
        match change.tag() {
            ChangeTag::Equal => {
                lines.push(LineDiff {
                    op: LineOp::Equal,
                    before_line: Some(old_line),
                    after_line: Some(new_line),
                    text,
                });
                old_line += 1;
                new_line += 1;
            }
            ChangeTag::Delete => {
                lines.push(LineDiff {
                    op: LineOp::Delete,
                    before_line: Some(old_line),
                    after_line: None,
                    text,
                });
                old_line += 1;
                deletions += 1;
            }
            ChangeTag::Insert => {
                lines.push(LineDiff {
                    op: LineOp::Insert,
                    before_line: None,
                    after_line: Some(new_line),
                    text,
                });
                new_line += 1;
                additions += 1;
            }
        }
    }
    TextDiff {
        path: path.to_string(),
        before_sha256,
        after_sha256,
        lines,
        additions,
        deletions,
        truncated,
    }
}

/// Convenience for diffing in-memory event lists by source counts (used in tests).
pub fn event_count_delta(before: &[DiagnosticEvent], after: &[DiagnosticEvent]) -> CountChange {
    CountChange::new(before.len(), after.len())
}
