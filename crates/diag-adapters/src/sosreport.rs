//! Adapter for `sos report` archives (sosreport / sos).
//!
//! Verified against upstream `sosreport/sos` source (`sos/report/__init__.py`):
//! the archive contains `sos_commands/`, `sos_logs/`, `sos_reports/` (including
//! `manifest.json`, `sos.txt`, `sos.json`, `sos.html`), `version.txt`,
//! `environment`, and a mirror of selected system paths such as `etc/`, `proc/`
//! and `var/log/`. Recent sos releases usually wrap these in a top-level
//! `sosreport-<host>-<date>-<hash>/` directory; bare-root archives also occur.
//!
//! Only well-known files and command outputs are structured. Everything else is
//! kept as raw evidence; unknown manifest fields are never mapped into the IR.

use crate::common::{
    self, apply_hostname, apply_kernel_release, apply_os_release, apply_uname, candidate_roots,
    dir_exists, find_file, join_prefix, parse_dpkg_list, parse_rpm_qa, parse_systemctl_units,
    read_small, read_text_small, rel_path, DEFAULT_MAX_EVENTS_PER_LOG, DEFAULT_MAX_LOG_BYTES,
    DEFAULT_MAX_TOTAL_EVENTS, MAX_MANIFEST_BYTES,
};
use crate::{AdapterStatus, DetectionResult, DiagnosticAdapter};
use diag_archive::{ArchiveReader, EntryKind};
use diag_core::{DiagResult, DiagnosticBundle, Fact};
use diag_parser::file_name;

#[derive(Debug, Clone, Copy)]
pub struct SosReportAdapter;

struct SosRoot {
    prefix: Option<String>,
    confidence: f32,
    markers: Vec<String>,
}

fn detect_root(source: &dyn ArchiveReader) -> Option<SosRoot> {
    let mut best: Option<SosRoot> = None;
    for prefix in candidate_roots(source) {
        let p = if prefix.is_empty() {
            None
        } else {
            Some(prefix.as_str())
        };
        let has_commands = dir_exists(source, p, "sos_commands");
        let has_logs = dir_exists(source, p, "sos_logs");
        let has_reports = dir_exists(source, p, "sos_reports");
        if !has_commands || !(has_logs || has_reports) {
            continue;
        }
        let mut markers = vec!["sos_commands/".to_string()];
        if has_logs {
            markers.push("sos_logs/".into());
        }
        if has_reports {
            markers.push("sos_reports/".into());
        }
        let mut confidence = 0.86 + 0.03 * markers.len() as f32;
        let last_segment = prefix.rsplit('/').next().unwrap_or("");
        if last_segment.starts_with("sosreport-") || last_segment == "sosreport" {
            confidence += 0.04;
            markers.push(format!(
                "top-level directory '{last_segment}' follows sosreport naming"
            ));
        }
        let candidate = SosRoot {
            prefix: p.map(str::to_string),
            confidence: confidence.min(0.98),
            markers,
        };
        if best
            .as_ref()
            .map(|b| candidate.confidence > b.confidence)
            .unwrap_or(true)
        {
            best = Some(candidate);
        }
    }
    best
}

fn detect_version(source: &dyn ArchiveReader, prefix: Option<&str>) -> Option<String> {
    if let Some(path) = find_file(source, prefix, "sos_reports/manifest.json") {
        if let Some(bytes) = read_small(source, &path, MAX_MANIFEST_BYTES) {
            if let Ok(value) = serde_json::from_slice::<serde_json::Value>(&bytes) {
                for key in ["version", "sos_version", "sosVersion"] {
                    if let Some(v) = value.get(key).and_then(|v| v.as_str()) {
                        if !v.is_empty() && v.len() <= 128 {
                            return Some(v.to_string());
                        }
                    }
                }
            }
        }
    }
    if let Some(path) = find_file(source, prefix, "version.txt") {
        if let Some(text) = read_text_small(source, &path, 64 * 1024) {
            if let Some(line) = text.lines().map(str::trim).find(|l| !l.is_empty()) {
                if line.len() <= 128
                    && line.chars().any(|c| c.is_ascii_digit())
                    && line.contains('.')
                {
                    return Some(line.to_string());
                }
            }
        }
    }
    None
}

impl DiagnosticAdapter for SosReportAdapter {
    fn id(&self) -> &'static str {
        "sosreport"
    }

    fn name(&self) -> &'static str {
        "SOSReport"
    }

    fn status(&self) -> AdapterStatus {
        AdapterStatus::Stable
    }

    fn detect(&self, source: &dyn ArchiveReader) -> DetectionResult {
        match detect_root(source) {
            Some(root) => {
                let version = detect_version(source, root.prefix.as_deref());
                DetectionResult {
                    adapter_id: self.id().to_string(),
                    adapter_name: self.name().to_string(),
                    matched: true,
                    confidence: root.confidence,
                    detected_version: version,
                    supported: true,
                    status: self.status(),
                    reasons: root.markers,
                    warnings: Vec::new(),
                }
            }
            None => DetectionResult::no_match(
                self.id(),
                self.name(),
                self.status(),
                "requires sos_commands/ plus sos_logs/ or sos_reports/ directories",
            ),
        }
    }

    fn parse(&self, source: &dyn ArchiveReader) -> DiagResult<DiagnosticBundle> {
        let root = detect_root(source).ok_or_else(|| {
            diag_core::DiagError::Adapter("SOSReport structure not found in archive".into())
        })?;
        let prefix = root.prefix.as_deref();
        let version = detect_version(source, prefix);
        let mut bundle = common::base_bundle(
            source,
            self.id(),
            self.name(),
            self.version(),
            "sosreport",
            prefix,
        )?;
        bundle.source.detected_version = version;
        bundle
            .source
            .notes
            .push(format!("detected sos layout: {}", root.markers.join(", ")));

        // Manifest: validate JSON when present, preserve as raw evidence only.
        if let Some(manifest_path) = find_file(source, prefix, "sos_reports/manifest.json") {
            bundle.source.manifest_path = Some(manifest_path.clone());
            if let Some(bytes) = read_small(source, &manifest_path, MAX_MANIFEST_BYTES) {
                match serde_json::from_slice::<serde_json::Value>(&bytes) {
                    Ok(_) => bundle.source.notes.push(format!(
                        "sos_reports/manifest.json is valid JSON ({} bytes); its fields are preserved as raw evidence and not mapped into the IR",
                        bytes.len()
                    )),
                    Err(e) => bundle
                        .metadata
                        .warnings
                        .push(format!("sos_reports/manifest.json is not valid JSON: {e}")),
                }
            }
        }

        common::apply_common_system_files(source, &mut bundle, prefix);

        // Release files as fallback when etc/os-release is absent.
        for rel in [
            "etc/redhat-release",
            "etc/system-release",
            "etc/centos-release",
            "etc/fedora-release",
        ] {
            if bundle.operating_system.pretty_name.is_unknown() {
                if let Some(path) = find_file(source, prefix, rel) {
                    if let Some(text) = read_text_small(source, &path, 64 * 1024) {
                        if let Some(line) = text.lines().map(str::trim).find(|l| !l.is_empty()) {
                            bundle.operating_system.pretty_name = Fact::observed(line.to_string());
                            if bundle.operating_system.name.is_unknown() {
                                bundle.operating_system.name = Fact::observed(line.to_string());
                            }
                        }
                    }
                }
            }
        }
        if bundle.operating_system.version.is_unknown() {
            if let Some(path) = find_file(source, prefix, "etc/debian_version") {
                if let Some(text) = read_text_small(source, &path, 16 * 1024) {
                    if let Some(line) = text.lines().map(str::trim).find(|l| !l.is_empty()) {
                        bundle.operating_system.version = Fact::observed(line.to_string());
                    }
                }
            }
        }

        // Hostname and uname fallbacks.
        if bundle.host.hostname.is_unknown() {
            for rel in ["sos_commands/host/hostname", "sos_commands/host/uname_-n"] {
                if let Some(path) = find_file(source, prefix, rel) {
                    if let Some(text) = read_text_small(source, &path, 16 * 1024) {
                        apply_hostname(&mut bundle, &text);
                        if !bundle.host.hostname.is_unknown() {
                            break;
                        }
                    }
                }
            }
        }
        if bundle.operating_system.kernel_version.is_unknown() {
            for rel in [
                "sos_commands/kernel/uname_-a",
                "sos_commands/host/uname_-a",
                "sos_commands/uname_-a",
            ] {
                if let Some(path) = find_file(source, prefix, rel) {
                    if let Some(text) = read_text_small(source, &path, 64 * 1024) {
                        apply_uname(&mut bundle, &text);
                        if !bundle.operating_system.kernel_version.is_unknown() {
                            break;
                        }
                    }
                }
            }
        }
        if bundle.operating_system.kernel_version.is_unknown() {
            if let Some(path) = find_file(source, prefix, "proc/version") {
                if let Some(text) = read_text_small(source, &path, 16 * 1024) {
                    if let Some(rest) = text.trim().strip_prefix("Linux version ") {
                        if let Some(kernel) = rest.split_whitespace().next() {
                            apply_kernel_release(&mut bundle, kernel);
                        }
                    }
                }
            }
        }
        // `etc/os-release` may exist under the root but without PRETTY_NAME.
        if bundle.operating_system.pretty_name.is_unknown()
            && bundle.operating_system.name.is_unknown()
        {
            if let Some(path) = find_file(source, prefix, "etc/os-release") {
                if let Some(text) = read_text_small(source, &path, 64 * 1024) {
                    apply_os_release(&mut bundle, &text);
                }
            }
        }

        parse_packages(source, &mut bundle, prefix);
        parse_services(source, &mut bundle, prefix);

        common::collect_logs(
            source,
            &mut bundle,
            prefix,
            DEFAULT_MAX_LOG_BYTES,
            DEFAULT_MAX_EVENTS_PER_LOG,
            DEFAULT_MAX_TOTAL_EVENTS,
        );

        bundle.metadata.limitations.push(
            "Only recognized command outputs (rpm/dpkg package lists and systemctl list-units) are structured; all other sos_commands outputs remain raw evidence.".into(),
        );
        bundle.metadata.limitations.push(
            "Fields inside sos_reports/manifest.json are not mapped into the IR because the upstream schema is not treated as a stable public contract.".into(),
        );
        common::finalize_status(&mut bundle);
        Ok(bundle)
    }
}

fn parse_packages(source: &dyn ArchiveReader, bundle: &mut DiagnosticBundle, prefix: Option<&str>) {
    const MAX_PACKAGES: usize = 5_000;
    let mut rpm_candidates: Vec<String> = source
        .entries()
        .iter()
        .filter(|e| e.kind == EntryKind::File)
        .filter_map(|e| {
            let rel = rel_path(&e.path, prefix)?;
            let rest = rel.strip_prefix("sos_commands/rpm/")?;
            file_name(rest)
                .starts_with("rpm_-qa")
                .then(|| e.path.clone())
        })
        .collect();
    rpm_candidates.sort();

    for path in rpm_candidates.into_iter().take(1) {
        if let Some(text) = read_text_small(source, &path, 16 * 1024 * 1024) {
            let mut pkgs = parse_rpm_qa(&text, &path);
            if pkgs.len() > MAX_PACKAGES {
                pkgs.truncate(MAX_PACKAGES);
                bundle.metadata.warnings.push(format!(
                    "package list {path} truncated to {MAX_PACKAGES} records"
                ));
            }
            bundle.packages.extend(pkgs);
        }
    }

    if let Some(path) = find_file(source, prefix, "sos_commands/dpkg/dpkg_-l") {
        if let Some(text) = read_text_small(source, &path, 16 * 1024 * 1024) {
            let mut pkgs = parse_dpkg_list(&text, &path);
            if pkgs.len() > MAX_PACKAGES {
                pkgs.truncate(MAX_PACKAGES);
                bundle.metadata.warnings.push(format!(
                    "package list {path} truncated to {MAX_PACKAGES} records"
                ));
            }
            bundle.packages.extend(pkgs);
        }
    }
}

fn parse_services(source: &dyn ArchiveReader, bundle: &mut DiagnosticBundle, prefix: Option<&str>) {
    const MAX_SERVICES: usize = 5_000;
    let mut candidates: Vec<String> = source
        .entries()
        .iter()
        .filter(|e| e.kind == EntryKind::File)
        .filter_map(|e| {
            let rel = rel_path(&e.path, prefix)?;
            let rest = rel.strip_prefix("sos_commands/systemd/")?;
            let name = file_name(rest);
            (name.starts_with("systemctl_list-units")
                && !name.starts_with("systemctl_list-unit-files"))
            .then(|| e.path.clone())
        })
        .collect();
    candidates.sort();
    if let Some(path) = candidates.into_iter().next() {
        if let Some(text) = read_text_small(source, &path, 8 * 1024 * 1024) {
            let mut services = parse_systemctl_units(&text, &path);
            if services.len() > MAX_SERVICES {
                services.truncate(MAX_SERVICES);
                bundle.metadata.warnings.push(format!(
                    "service list {path} truncated to {MAX_SERVICES} records"
                ));
            }
            bundle.services.extend(services);
        }
    }
    // A commonly collected alternative name under the same plugin directory.
    if bundle.services.is_empty() {
        let alt = join_prefix(prefix, "sos_commands/systemd/systemctl_list-units_--all");
        if let Some(text) = read_text_small(source, &alt, 8 * 1024 * 1024) {
            bundle.services.extend(parse_systemctl_units(&text, &alt));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::AdapterRegistry;
    use diag_archive::ArchiveOptions;
    use std::fs;
    use tempfile::tempdir;

    fn fixture() -> tempfile::TempDir {
        let dir = tempdir().unwrap();
        let root = dir.path().join("sosreport-demo-2025-01-01-abc");
        fs::create_dir_all(root.join("sos_commands/rpm")).unwrap();
        fs::create_dir_all(root.join("sos_commands/systemd")).unwrap();
        fs::create_dir_all(root.join("sos_commands/kernel")).unwrap();
        fs::create_dir_all(root.join("sos_logs")).unwrap();
        fs::create_dir_all(root.join("sos_reports")).unwrap();
        fs::create_dir_all(root.join("etc")).unwrap();
        fs::create_dir_all(root.join("var/log")).unwrap();
        fs::write(
            root.join("sos_commands/rpm/rpm_-qa"),
            "bash-5.1.8-9.el9.x86_64\n",
        )
        .unwrap();
        fs::write(
            root.join("sos_commands/systemd/systemctl_list-units_--all"),
            "UNIT LOAD ACTIVE SUB DESCRIPTION\nnginx.service loaded active running Web server\n",
        )
        .unwrap();
        fs::write(
            root.join("sos_commands/kernel/uname_-a"),
            "Linux demo 5.14.0-demo #1 SMP x86_64 GNU/Linux\n",
        )
        .unwrap();
        fs::write(
            root.join("sos_logs/sos.log"),
            "2025-01-01T00:00:00Z INFO sos started\n",
        )
        .unwrap();
        fs::write(
            root.join("sos_reports/manifest.json"),
            "{\"version\":\"4.7.0\"}\n",
        )
        .unwrap();
        fs::write(root.join("sos_reports/sos.txt"), "SOS report\n").unwrap();
        fs::write(
            root.join("etc/os-release"),
            "NAME=\"Demo Linux\"\nID=demo\nVERSION_ID=9\nPRETTY_NAME=\"Demo Linux 9\"\n",
        )
        .unwrap();
        fs::write(
            root.join("var/log/messages"),
            "2025-01-01T00:00:05Z ERROR service failed\n",
        )
        .unwrap();
        fs::write(root.join("version.txt"), "sos-4.7.0\n").unwrap();
        dir
    }

    #[test]
    fn detects_and_parses_synthetic_sos_layout() {
        let dir = fixture();
        let reader =
            diag_archive::open_with_options(dir.path(), &ArchiveOptions::default()).unwrap();
        let registry = AdapterRegistry::new();
        let best = registry.detect_best(&*reader);
        assert_eq!(best.adapter_id, "sosreport");
        assert!(best.matched && best.supported);
        assert_eq!(best.detected_version.as_deref(), Some("4.7.0"));
        let (bundle, _) = registry.detect_and_parse(&*reader).unwrap();
        assert_eq!(bundle.metadata.adapter_id, "sosreport");
        assert_eq!(
            bundle.source.root_prefix.as_deref(),
            Some("sosreport-demo-2025-01-01-abc")
        );
        assert_eq!(bundle.packages.len(), 1);
        assert_eq!(bundle.packages[0].name, "bash");
        assert_eq!(bundle.services.len(), 1);
        assert_eq!(
            bundle.operating_system.name.value().map(String::as_str),
            Some("Demo Linux")
        );
        assert_eq!(
            bundle
                .operating_system
                .kernel_version
                .value()
                .map(String::as_str),
            Some("5.14.0-demo")
        );
        assert_eq!(
            bundle.host.hostname.value().map(String::as_str),
            Some("demo")
        );
        assert!(bundle.events.len() >= 2);
        assert_eq!(
            bundle.source.manifest_path.as_deref(),
            Some("sosreport-demo-2025-01-01-abc/sos_reports/manifest.json")
        );
    }

    #[test]
    fn name_alone_does_not_trigger_detection() {
        let dir = tempdir().unwrap();
        fs::create_dir_all(dir.path().join("sosreport-just-a-name")).unwrap();
        fs::write(
            dir.path().join("sosreport-just-a-name/readme.txt"),
            "not a report",
        )
        .unwrap();
        let reader = diag_archive::open(dir.path()).unwrap();
        let d = SosReportAdapter.detect(&*reader);
        assert!(!d.matched);
    }
}
