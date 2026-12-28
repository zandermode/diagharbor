//! Shared, adapter-independent helpers. These functions never interpret
//! adapter-specific semantics; they only read bounded files, build the common
//! IR shell and parse well-known operating-system files.

use chrono::Utc;
use diag_archive::{ArchiveEntry, ArchiveReader, EntryKind, MAX_RANGE_LENGTH};
use diag_core::{
    short_id, AuthenticityStatus, BundleMetadata, DiagError, DiagResult, DiagnosticBundle,
    EvidenceItem, EvidenceRef, Fact, FileCategory, FileRecord, HardwareInfo, HostInfo, LogSource,
    NetworkInfo, OperatingSystem, ParseStatus, SourceInfo, TrustState, SCHEMA_VERSION,
};
use diag_parser::{classify_path, parse_log_bytes};
use std::collections::{BTreeMap, BTreeSet};

/// Maximum size of a manifest or metadata file read eagerly during detection.
pub const MAX_MANIFEST_BYTES: u64 = 4 * 1024 * 1024;
/// Default maximum bytes read from a single log source.
pub const DEFAULT_MAX_LOG_BYTES: u64 = 16 * 1024 * 1024;
/// Default maximum events extracted from a single log source.
pub const DEFAULT_MAX_EVENTS_PER_LOG: usize = 20_000;
/// Default maximum events across a bundle.
pub const DEFAULT_MAX_TOTAL_EVENTS: usize = 50_000;

/// Read a small entry, returning `None` when it is missing, not a regular file,
/// larger than `limit`, or unreadable. Used by detectors, which must never fail
/// just because a candidate file is malformed.
pub fn read_small(source: &dyn ArchiveReader, path: &str, limit: u64) -> Option<Vec<u8>> {
    let entry = source.entry(path)?;
    if entry.kind != EntryKind::File || entry.size > limit {
        return None;
    }
    source.read_entry(path).ok()
}

/// Read a small entry and decode it as UTF-8 lossily; returns text only when
/// decoding succeeded without replacement characters.
pub fn read_text_small(source: &dyn ArchiveReader, path: &str, limit: u64) -> Option<String> {
    let bytes = read_small(source, path, limit)?;
    if diag_parser::is_probably_binary(&bytes) {
        return None;
    }
    let decoded = diag_parser::decode_text(&bytes);
    Some(decoded.text)
}

/// Read a small entry that must exist for parsing, with explicit errors.
pub fn read_required(source: &dyn ArchiveReader, path: &str, limit: u64) -> DiagResult<Vec<u8>> {
    let entry = source
        .entry(path)
        .ok_or_else(|| DiagError::EntryNotFound(path.to_string()))?;
    if entry.kind != EntryKind::File {
        return Err(DiagError::Security(
            diag_core::SecurityViolation::NotRegularFile(path.to_string()),
        ));
    }
    if entry.size > limit {
        return Err(DiagError::LimitExceeded(format!(
            "{path} is {} bytes, limit is {limit}",
            entry.size
        )));
    }
    source.read_entry(path)
}

/// Candidate logical roots: the archive root (`""`) followed by every top-level
/// directory name. Adapters test their structural markers against each candidate.
pub fn candidate_roots(source: &dyn ArchiveReader) -> Vec<String> {
    let mut roots = BTreeSet::new();
    for entry in source.entries() {
        if entry.kind != EntryKind::File && entry.kind != EntryKind::Directory {
            continue;
        }
        if let Some((first, _)) = entry.path.split_once('/') {
            if !first.is_empty() {
                roots.insert(first.to_string());
            }
        }
    }
    let mut out = vec![String::new()];
    out.extend(roots);
    out
}

/// Path relative to an optional root prefix.
pub fn rel_path<'a>(full: &'a str, prefix: Option<&str>) -> Option<&'a str> {
    match prefix {
        None | Some("") => Some(full),
        Some(p) => full.strip_prefix(p).and_then(|rest| rest.strip_prefix('/')),
    }
}

/// Join an optional prefix with a relative path.
pub fn join_prefix(prefix: Option<&str>, rel: &str) -> String {
    match prefix {
        None | Some("") => rel.to_string(),
        Some(p) if rel.is_empty() => p.to_string(),
        Some(p) => format!("{p}/{rel}"),
    }
}

pub fn find_entry<'a>(
    source: &'a dyn ArchiveReader,
    prefix: Option<&str>,
    rel: &str,
) -> Option<&'a ArchiveEntry> {
    let full = join_prefix(prefix, rel);
    source.entry(&full)
}

/// Return the full archive path for an exact regular-file entry, if present.
pub fn find_file(source: &dyn ArchiveReader, prefix: Option<&str>, rel: &str) -> Option<String> {
    let full = join_prefix(prefix, rel);
    let entry = source.entry(&full)?;
    (entry.kind == EntryKind::File).then_some(full)
}

/// True when `rel_dir` exists as a directory entry or has any descendant entry.
pub fn dir_exists(source: &dyn ArchiveReader, prefix: Option<&str>, rel_dir: &str) -> bool {
    let full = join_prefix(prefix, rel_dir);
    let with_slash = format!("{full}/");
    source.entries().iter().any(|e| {
        (e.path == full && e.kind == EntryKind::Directory) || e.path.starts_with(&with_slash)
    })
}

/// Build the common IR shell: metadata, source, file inventory and evidence list.
/// Adapters fill host/OS/services/etc. afterwards.
pub fn base_bundle(
    source: &dyn ArchiveReader,
    adapter_id: &str,
    adapter_name: &str,
    adapter_version: &str,
    kind: &str,
    root_prefix: Option<&str>,
) -> DiagResult<DiagnosticBundle> {
    let now = Utc::now();
    let mut warnings = Vec::new();
    let source_sha256 = match source.source_hash() {
        Ok(hash) => Some(hash),
        Err(e) => {
            warnings.push(format!("unable to hash source: {e}"));
            None
        }
    };
    let prefix = root_prefix.filter(|p| !p.is_empty());
    let bundle_id = short_id(
        "bnd",
        format!(
            "{adapter_id}:{}:{}",
            source.source_name(),
            source_sha256.as_deref().unwrap_or("unhashed")
        )
        .as_bytes(),
    );

    let mut files = Vec::new();
    let mut evidence = Vec::new();
    let mut total: u64 = 0;
    for entry in source.entries() {
        if entry.kind != EntryKind::File {
            continue;
        }
        if source.is_cancelled() {
            return Err(DiagError::Cancelled);
        }
        let rel = rel_path(&entry.path, prefix).unwrap_or(&entry.path);
        let category = classify_path(rel);
        total = total.saturating_add(entry.size);
        files.push(FileRecord {
            path: entry.path.clone(),
            size: entry.size,
            compressed_size: entry.compressed_size,
            category,
            parse_status: ParseStatus::Pending,
            trust_state: TrustState::Observed,
            sha256: None,
            modified: entry.modified,
            modified_raw: entry.modified_raw.clone(),
        });
        evidence.push(EvidenceItem {
            id: short_id("ev", entry.path.as_bytes()),
            path: entry.path.clone(),
            kind: category.as_str().to_string(),
            size: entry.size,
            sha256: None,
            adapter_id: adapter_id.to_string(),
            trust_state: TrustState::Observed,
            note: None,
        });
    }

    Ok(DiagnosticBundle {
        schema_version: SCHEMA_VERSION.to_string(),
        metadata: BundleMetadata {
            bundle_id,
            title: format!("{} · {}", adapter_name, source.source_name()),
            collected_at: None,
            imported_at: now,
            parsed_at: now,
            adapter_id: adapter_id.to_string(),
            adapter_name: adapter_name.to_string(),
            adapter_version: adapter_version.to_string(),
            schema_version: SCHEMA_VERSION.to_string(),
            format: source.format().as_str().to_string(),
            parse_status: ParseStatus::Pending,
            trust_state: TrustState::Observed,
            source_file_name: source.source_name(),
            source_sha256,
            entry_count: source.entries().len(),
            total_uncompressed_bytes: total,
            warnings,
            limitations: Vec::new(),
        },
        source: SourceInfo {
            kind: kind.to_string(),
            archive_format: source.format().as_str().to_string(),
            detected_version: None,
            authenticity: AuthenticityStatus::NotVerified,
            root_prefix: prefix.map(str::to_string),
            manifest_path: None,
            notes: Vec::new(),
        },
        host: HostInfo::default(),
        operating_system: OperatingSystem::default(),
        hardware: HardwareInfo::default(),
        runtime: Vec::new(),
        packages: Vec::new(),
        services: Vec::new(),
        containers: Vec::new(),
        processes: Vec::new(),
        network: NetworkInfo::default(),
        files,
        logs: Vec::new(),
        events: Vec::new(),
        findings: Vec::new(),
        evidence,
    })
}

/// Read at most `cap` bytes of an entry in bounded chunks. Returns
/// `(bytes, truncated)`. Works for multi-megabyte logs without loading whole
/// entries beyond the cap.
pub fn read_capped(
    source: &dyn ArchiveReader,
    path: &str,
    cap: u64,
) -> DiagResult<(Vec<u8>, bool)> {
    let entry = source
        .entry(path)
        .ok_or_else(|| DiagError::EntryNotFound(path.to_string()))?;
    if entry.kind != EntryKind::File {
        return Err(DiagError::Security(
            diag_core::SecurityViolation::NotRegularFile(path.to_string()),
        ));
    }
    let expected = entry.size.min(cap);
    let mut out = Vec::with_capacity(expected.min(1024 * 1024) as usize);
    let mut offset: u64 = 0;
    while offset < expected {
        if source.is_cancelled() {
            return Err(DiagError::Cancelled);
        }
        let want = (expected - offset).min(MAX_RANGE_LENGTH as u64) as usize;
        let chunk = source.read_range(path, offset, want)?;
        if chunk.is_empty() {
            break;
        }
        offset += chunk.len() as u64;
        out.extend_from_slice(&chunk);
    }
    if out.len() as u64 != expected {
        return Err(DiagError::Security(
            diag_core::SecurityViolation::SizeMismatch {
                path: path.to_string(),
                reason: format!("expected {expected} bytes, read {}", out.len()),
            },
        ));
    }
    Ok((out, entry.size > cap))
}

/// Parse every recognized log source in the bundle and update file statuses.
/// Failures on individual logs become warnings and `Failed` log records rather
/// than aborting the whole import.
pub fn collect_logs(
    source: &dyn ArchiveReader,
    bundle: &mut DiagnosticBundle,
    prefix: Option<&str>,
    max_log_bytes: u64,
    max_events_per_log: usize,
    max_total_events: usize,
) {
    let candidates: Vec<(String, FileCategory)> = source
        .entries()
        .iter()
        .filter(|e| e.kind == EntryKind::File)
        .filter_map(|e| {
            let rel = rel_path(&e.path, prefix).unwrap_or(&e.path);
            let category = classify_path(rel);
            (category == FileCategory::Log).then(|| (e.path.clone(), category))
        })
        .collect();

    for (path, category) in candidates {
        if bundle.events.len() >= max_total_events {
            let msg = format!(
                "event cap ({max_total_events}) reached; remaining log sources were not parsed"
            );
            if !bundle.metadata.warnings.contains(&msg) {
                bundle.metadata.warnings.push(msg);
            }
            break;
        }
        if source.is_cancelled() {
            break;
        }
        let remaining = max_total_events - bundle.events.len();
        let per_log_cap = remaining.min(max_events_per_log);
        let (bytes, size_truncated) = match read_capped(source, &path, max_log_bytes) {
            Ok(v) => v,
            Err(e) => {
                bundle
                    .metadata
                    .warnings
                    .push(format!("failed to read log {path}: {e}"));
                record_log(
                    bundle,
                    &path,
                    category,
                    LogSource {
                        path: path.clone(),
                        category,
                        encoding: "unknown".into(),
                        had_encoding_errors: false,
                        line_count: None,
                        event_count: 0,
                        parse_status: ParseStatus::Failed,
                        evidence: EvidenceRef::file(&path),
                    },
                    Vec::new(),
                );
                continue;
            }
        };
        let mut parsed = parse_log_bytes(&path, &bytes, per_log_cap);
        if size_truncated {
            parsed.truncated = true;
            if parsed.parse_status == ParseStatus::Parsed {
                parsed.parse_status = ParseStatus::Partial;
            }
            bundle.metadata.warnings.push(format!(
                "log {path} exceeds {max_log_bytes} bytes; only the first {max_log_bytes} bytes were parsed"
            ));
        }
        if parsed.had_encoding_errors {
            bundle.metadata.warnings.push(format!(
                "log {path} contained invalid byte sequences; replacement characters were used"
            ));
        }
        if parsed.truncated && !size_truncated {
            bundle.metadata.warnings.push(format!(
                "log {path} exceeded the per-log event cap; later lines were not classified"
            ));
        }
        let log = LogSource {
            path: path.clone(),
            category,
            encoding: parsed.encoding.clone(),
            had_encoding_errors: parsed.had_encoding_errors,
            line_count: Some(parsed.total_lines),
            event_count: parsed.events.len(),
            parse_status: parsed.parse_status,
            evidence: EvidenceRef::file(&path),
        };
        record_log(bundle, &path, category, log, parsed.events);
    }
}

fn record_log(
    bundle: &mut DiagnosticBundle,
    path: &str,
    _category: FileCategory,
    log: LogSource,
    events: Vec<diag_core::DiagnosticEvent>,
) {
    bundle.events.extend(events);
    bundle.logs.push(log);
    if let Ok(idx) = bundle.files.binary_search_by(|f| f.path.as_str().cmp(path)) {
        bundle.files[idx].parse_status = bundle
            .logs
            .last()
            .map(|l| l.parse_status)
            .unwrap_or(ParseStatus::Pending);
    }
}

/// Compute the bundle-level parse status from log statuses and set it.
pub fn finalize_status(bundle: &mut DiagnosticBundle) -> ParseStatus {
    let status = if bundle.logs.iter().any(|l| {
        matches!(
            l.parse_status,
            ParseStatus::Partial | ParseStatus::Failed | ParseStatus::Unparsed
        )
    }) {
        ParseStatus::Partial
    } else {
        ParseStatus::Parsed
    };
    bundle.metadata.parse_status = status;
    bundle.metadata.parsed_at = Utc::now();
    status
}

/// Parse an `os-release`-style file into key/value pairs (quotes stripped).
pub fn parse_os_release(text: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            let key = k.trim();
            if key.is_empty() {
                continue;
            }
            let mut value = v.trim().to_string();
            if value.len() >= 2 {
                let bytes = value.as_bytes();
                if (bytes[0] == b'"' && bytes[bytes.len() - 1] == b'"')
                    || (bytes[0] == b'\'' && bytes[bytes.len() - 1] == b'\'')
                {
                    value = value[1..value.len() - 1].to_string();
                }
            }
            map.insert(key.to_string(), value);
        }
    }
    map
}

/// Apply observed values from `etc/os-release` to the bundle.
pub fn apply_os_release(bundle: &mut DiagnosticBundle, text: &str) {
    let map = parse_os_release(text);
    if let Some(v) = map.get("ID") {
        bundle.operating_system.id = Fact::observed(v.clone());
    }
    if let Some(v) = map.get("NAME") {
        bundle.operating_system.name = Fact::observed(v.clone());
    }
    if let Some(v) = map.get("VERSION_ID").or_else(|| map.get("VERSION")) {
        bundle.operating_system.version = Fact::observed(v.clone());
    }
    if let Some(v) = map.get("PRETTY_NAME") {
        bundle.operating_system.pretty_name = Fact::observed(v.clone());
    }
}

pub fn apply_hostname(bundle: &mut DiagnosticBundle, text: &str) {
    if let Some(line) = text.lines().map(str::trim).find(|l| !l.is_empty()) {
        if line.len() <= 255 && !line.chars().any(char::is_whitespace) {
            bundle.host.hostname = Fact::observed(line.to_string());
            if bundle.network.hostname.is_unknown() {
                bundle.network.hostname = Fact::observed(line.to_string());
            }
        }
    }
}

pub fn apply_meminfo(bundle: &mut DiagnosticBundle, text: &str) {
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("MemTotal:") {
            let number = rest
                .split_whitespace()
                .next()
                .and_then(|n| n.parse::<u64>().ok());
            if let Some(kb) = number {
                bundle.hardware.memory_bytes = Fact::observed(kb.saturating_mul(1024));
            }
            break;
        }
    }
}

pub fn apply_cpuinfo(bundle: &mut DiagnosticBundle, text: &str) {
    let mut count: u32 = 0;
    let mut model: Option<String> = None;
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("processor") && trimmed.contains(':') {
            count += 1;
        } else if model.is_none() {
            if let Some((k, v)) = trimmed.split_once(':') {
                if k.trim().eq_ignore_ascii_case("model name") && !v.trim().is_empty() {
                    model = Some(v.trim().to_string());
                }
            }
        }
    }
    if count > 0 {
        bundle.hardware.cpu_count = Fact::observed(count);
    }
    if let Some(m) = model {
        bundle.hardware.cpu_model = Fact::observed(m);
    }
}

pub fn apply_kernel_release(bundle: &mut DiagnosticBundle, text: &str) {
    if let Some(line) = text.lines().map(str::trim).find(|l| !l.is_empty()) {
        if line.len() <= 256 {
            bundle.operating_system.kernel_version = Fact::observed(line.to_string());
        }
    }
}

/// Apply values from `uname -a` output. Only fields that are explicitly present
/// in the line are set.
pub fn apply_uname(bundle: &mut DiagnosticBundle, text: &str) {
    let Some(line) = text.lines().map(str::trim).find(|l| !l.is_empty()) else {
        return;
    };
    let parts: Vec<&str> = line.split_whitespace().collect();
    if parts.len() >= 3 && parts[0].eq_ignore_ascii_case("linux") {
        if bundle.host.hostname.is_unknown() && parts[1].len() <= 255 {
            bundle.host.hostname = Fact::observed(parts[1].to_string());
            bundle.network.hostname = Fact::observed(parts[1].to_string());
        }
        bundle.operating_system.kernel_version = Fact::observed(parts[2].to_string());
        // `uname -a` ends with the machine followed by the OS name (e.g.
        // `x86_64 GNU/Linux`); `uname -srm` ends with the machine directly.
        let arch_token = if parts.last() == Some(&"GNU/Linux") {
            if parts.len() >= 4 {
                Some(parts[parts.len() - 2])
            } else {
                None
            }
        } else {
            parts.last().copied()
        };
        if let Some(arch) = arch_token {
            if arch != "GNU/Linux" && arch.len() <= 64 {
                bundle.operating_system.architecture = Fact::observed(arch.to_string());
                bundle.hardware.architecture = Fact::observed(arch.to_string());
            }
        }
    } else if parts.len() == 2 {
        // `uname -m` style output: only accept a short architecture-like token.
        if parts[0].len() <= 32
            && parts[0]
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
        {
            bundle.operating_system.architecture = Fact::observed(parts[0].to_string());
            bundle.hardware.architecture = Fact::observed(parts[0].to_string());
        }
    }
}

/// Read well-known generic system files (`etc/os-release`, `etc/hostname`,
/// `proc/meminfo`, `proc/cpuinfo`, `proc/sys/kernel/osrelease`) when present.
pub fn apply_common_system_files(
    source: &dyn ArchiveReader,
    bundle: &mut DiagnosticBundle,
    prefix: Option<&str>,
) {
    let limit = 1024 * 1024;
    if let Some(p) = find_file(source, prefix, "etc/os-release") {
        if let Some(text) = read_text_small(source, &p, limit) {
            apply_os_release(bundle, &text);
        }
    }
    if let Some(p) = find_file(source, prefix, "etc/hostname") {
        if let Some(text) = read_text_small(source, &p, limit) {
            apply_hostname(bundle, &text);
        }
    }
    if let Some(p) = find_file(source, prefix, "proc/meminfo") {
        if let Some(text) = read_text_small(source, &p, limit) {
            apply_meminfo(bundle, &text);
        }
    }
    if let Some(p) = find_file(source, prefix, "proc/cpuinfo") {
        if let Some(text) = read_text_small(source, &p, limit) {
            apply_cpuinfo(bundle, &text);
        }
    }
    if let Some(p) = find_file(source, prefix, "proc/sys/kernel/osrelease") {
        if let Some(text) = read_text_small(source, &p, limit) {
            apply_kernel_release(bundle, &text);
        }
    }
}

/// Parse a systemd `list-units` table (as captured by command collectors).
/// Columns: UNIT LOAD ACTIVE SUB DESCRIPTION. Only lines with at least 4 columns
/// are interpreted.
pub fn parse_systemctl_units(text: &str, path: &str) -> Vec<diag_core::ServiceRecord> {
    let mut out = Vec::new();
    let mut in_table = false;
    for (idx, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() {
            if in_table && !out.is_empty() {
                break;
            }
            continue;
        }
        if line.starts_with("UNIT") && line.contains("ACTIVE") && line.contains("SUB") {
            in_table = true;
            continue;
        }
        // systemd tables may begin with bullet/legend lines; skip until the
        // header has been seen.
        if !in_table {
            continue;
        }
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 4 || cols[0].contains('=') || cols[0].starts_with('●') {
            continue;
        }
        let unit = cols[0].trim_end_matches(".service").to_string();
        let active = cols[2].to_ascii_lowercase();
        let sub = cols[3].to_ascii_lowercase();
        // ACTIVE is the primary state; SUB refines it. A failed or inactive
        // ACTIVE column must win even if the SUB column says "running".
        let state = if active == "failed" || sub == "failed" {
            diag_core::ServiceState::Failed
        } else if active == "inactive" || sub == "dead" || sub == "exited" {
            diag_core::ServiceState::Inactive
        } else if active == "activating" || sub == "auto-restart" || sub == "start" {
            diag_core::ServiceState::Activating
        } else if sub == "running" || active == "active" {
            diag_core::ServiceState::Running
        } else {
            diag_core::ServiceState::Other(active)
        };
        let description = if cols.len() > 4 {
            Some(cols[4..].join(" "))
        } else {
            None
        };
        out.push(diag_core::ServiceRecord {
            name: unit,
            state,
            enabled: None,
            description,
            evidence: EvidenceRef::line(path, idx as u64 + 1),
        });
    }
    out
}

/// Parse `dpkg -l` output into package records.
pub fn parse_dpkg_list(text: &str, path: &str) -> Vec<diag_core::PackageRecord> {
    let mut out = Vec::new();
    for (idx, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if !(line.starts_with("ii ") || line.starts_with("hi ") || line.starts_with("rc ")) {
            continue;
        }
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 3 {
            continue;
        }
        let arch = cols.get(3).map(|s| s.to_string());
        out.push(diag_core::PackageRecord {
            name: cols[1].to_string(),
            version: Fact::observed(cols[2].to_string()),
            architecture: arch,
            manager: "dpkg".into(),
            evidence: EvidenceRef::line(path, idx as u64 + 1),
        });
    }
    out
}

/// Parse `rpm -qa` output (`name-version-release.arch`) into package records.
/// The split is greedy on the last two dashes; lines that do not fit are skipped
/// rather than guessed.
pub fn parse_rpm_qa(text: &str, path: &str) -> Vec<diag_core::PackageRecord> {
    let mut out = Vec::new();
    for (idx, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (name_ver, arch) = match line.rsplit_once('.') {
            Some((nv, arch)) if !arch.contains('-') => (nv, Some(arch.to_string())),
            _ => (line, None),
        };
        let Some((name, version)) = name_ver.rsplit_once('-') else {
            continue;
        };
        let Some((name, version_part)) = name.rsplit_once('-') else {
            continue;
        };
        if name.is_empty() || version_part.is_empty() || version.is_empty() {
            continue;
        }
        out.push(diag_core::PackageRecord {
            name: name.to_string(),
            version: Fact::observed(format!("{version_part}-{version}")),
            architecture: arch,
            manager: "rpm".into(),
            evidence: EvidenceRef::line(path, idx as u64 + 1),
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn os_release_parses_quotes_and_comments() {
        let map = parse_os_release("# c\nNAME=\"Demo Linux\"\nVERSION_ID=9\nID=demo\n");
        assert_eq!(map.get("NAME").map(String::as_str), Some("Demo Linux"));
        assert_eq!(map.get("VERSION_ID").map(String::as_str), Some("9"));
    }

    #[test]
    fn systemctl_units_parse_states() {
        let text = "  UNIT                 LOAD   ACTIVE SUB     DESCRIPTION\n  nginx.service        loaded active running Web server\n  db.service           loaded failed failed  Database\n  old.service          loaded inactive dead  Old\n\n3 loaded units listed.\n";
        let units = parse_systemctl_units(text, "sos_commands/systemd/systemctl_list-units");
        assert_eq!(units.len(), 3);
        assert_eq!(units[0].name, "nginx");
        assert_eq!(units[0].state, diag_core::ServiceState::Running);
        assert_eq!(units[1].state, diag_core::ServiceState::Failed);
        assert_eq!(units[2].state, diag_core::ServiceState::Inactive);
    }

    #[test]
    fn rpm_qa_splits_last_fields() {
        let pkgs = parse_rpm_qa(
            "bash-5.1.8-9.el9.x86_64\nkernel-core-5.14.0-362.el9.x86_64\nbadline\n",
            "x",
        );
        assert_eq!(pkgs.len(), 2);
        assert_eq!(pkgs[0].name, "bash");
        assert_eq!(
            pkgs[0].version.value().map(String::as_str),
            Some("5.1.8-9.el9")
        );
        assert_eq!(pkgs[0].architecture.as_deref(), Some("x86_64"));
    }
}
