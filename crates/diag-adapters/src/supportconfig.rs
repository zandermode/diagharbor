//! Adapter for SUSE `supportconfig` archives (`supportutils`).
//!
//! Verified against upstream `openSUSE/supportutils` source (`bin/supportconfig`
//! and `bin/supportconfig.rc`, script version 3.2.14):
//! - the archive unpacks into a directory named `scc_<host>_<yymmdd>_<hhmm>`
//!   (or a bare root when re-packed);
//! - minimum files: `basic-environment.txt`, `basic-health-check.txt`,
//!   `hardware.txt`, `messages.txt`, `rpm.txt`, `summary.xml`,
//!   `supportconfig.txt`, `y2log.txt`;
//! - `summary.xml` contains `<summary>` with `<scriptversion>`, `<scriptdate>`,
//!   `<rundate>`, `<runtime>`, `<hostname>`, `<arch>`, `<kernel>`, `<sle_type>`,
//!   `<sle_version>` and `<sle_patchlevel>`, followed by `<customer>` and
//!   `<products>`;
//! - command collectors write `#==[ Command ]===#` headers, a `# <command>`
//!   line and the captured output; `rpm.txt` contains a fixed-width
//!   `NAME DISTRIBUTION VERSION` table from `rpm -qa --queryformat`.
//!
//! Only these well-known structures are mapped into the IR. `<customer>`,
//! `<products>`, the header/contact information and all other feature files
//! remain raw evidence. Only supportconfig 3.x is supported; other declared
//! script versions are rejected explicitly.

use crate::common::{
    self, apply_uname, candidate_roots, collect_logs, find_file, parse_systemctl_units,
    read_text_small, DEFAULT_MAX_EVENTS_PER_LOG, DEFAULT_MAX_LOG_BYTES, DEFAULT_MAX_TOTAL_EVENTS,
};
use crate::{AdapterStatus, DetectionResult, DiagnosticAdapter};
use diag_archive::ArchiveReader;
use diag_core::{DiagResult, DiagnosticBundle, EvidenceRef, Fact, PackageRecord};

pub const SUPPORTED_SCRIPT_MAJOR: &str = "3";
const MAX_SUMMARY_BYTES: u64 = 256 * 1024;
const MAX_COMMAND_FILE_BYTES: u64 = 16 * 1024 * 1024;
const MAX_PACKAGES: usize = 5_000;
const MAX_SERVICES: usize = 5_000;

/// Minimum files that upstream `supportconfig` always creates. Detection
/// requires the three core markers plus at least one of `rpm.txt`/`messages.txt`.
const MINIMUM_FILES: [&str; 8] = [
    "basic-environment.txt",
    "basic-health-check.txt",
    "hardware.txt",
    "messages.txt",
    "rpm.txt",
    "summary.xml",
    "supportconfig.txt",
    "y2log.txt",
];

#[derive(Debug, Clone, Copy)]
pub struct SupportconfigAdapter;

struct SupportRoot {
    prefix: Option<String>,
    confidence: f32,
    markers: Vec<String>,
    script_version: Option<String>,
}

fn detect_root(source: &dyn ArchiveReader) -> Option<SupportRoot> {
    let mut best: Option<SupportRoot> = None;
    for prefix in candidate_roots(source) {
        let p = if prefix.is_empty() {
            None
        } else {
            Some(prefix.as_str())
        };
        let has_basic = find_file(source, p, "basic-environment.txt").is_some();
        let has_summary = find_file(source, p, "summary.xml").is_some();
        let has_script = find_file(source, p, "supportconfig.txt").is_some();
        let has_rpm = find_file(source, p, "rpm.txt").is_some();
        let has_messages = find_file(source, p, "messages.txt").is_some();
        if !(has_basic && has_summary && has_script && (has_rpm || has_messages)) {
            continue;
        }
        let mut markers = vec![
            "basic-environment.txt".to_string(),
            "summary.xml".to_string(),
            "supportconfig.txt".to_string(),
        ];
        let mut present = 0usize;
        for name in MINIMUM_FILES {
            if find_file(source, p, name).is_some() {
                present += 1;
                if !markers.iter().any(|m| m == name) {
                    markers.push(name.to_string());
                }
            }
        }
        let mut confidence = 0.84 + 0.015 * present as f32;
        let last_segment = prefix.rsplit('/').next().unwrap_or("");
        if last_segment.starts_with("scc_") {
            confidence += 0.04;
            markers.push(format!(
                "top-level directory '{last_segment}' follows scc_<host>_<date>_<time> naming"
            ));
        }
        let script_version = read_summary(source, p).and_then(|xml| xml_tag(&xml, "scriptversion"));
        let candidate = SupportRoot {
            prefix: p.map(str::to_string),
            confidence: confidence.min(0.98),
            markers,
            script_version,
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

fn read_summary(source: &dyn ArchiveReader, prefix: Option<&str>) -> Option<String> {
    let path = find_file(source, prefix, "summary.xml")?;
    let text = read_text_small(source, &path, MAX_SUMMARY_BYTES)?;
    // Only trust tags inside the `<summary>` block; `<note>` may embed a user
    // supplied header file and `<products>` embeds product XML.
    let open = text.find("<summary>")?;
    let close = text[open..].find("</summary>")? + open;
    Some(text[open + "<summary>".len()..close].to_string())
}

fn unescape_xml(value: &str) -> String {
    value
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}

/// Extract a simple `<tag>value</tag>` text element. Self-closing `<tag />`
/// elements and empty values yield `None`.
fn xml_tag(text: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = text.find(&open)? + open.len();
    let end = text[start..].find(&close)? + start;
    let value = text[start..end].trim();
    if value.is_empty() {
        None
    } else {
        Some(unescape_xml(value))
    }
}

fn version_supported(version: Option<&str>) -> bool {
    version
        .map(|v| v.starts_with(&format!("{SUPPORTED_SCRIPT_MAJOR}.")))
        .unwrap_or(false)
}

impl DiagnosticAdapter for SupportconfigAdapter {
    fn id(&self) -> &'static str {
        "supportconfig"
    }

    fn name(&self) -> &'static str {
        "SUSE supportconfig"
    }

    fn status(&self) -> AdapterStatus {
        AdapterStatus::Beta
    }

    fn detect(&self, source: &dyn ArchiveReader) -> DetectionResult {
        match detect_root(source) {
            Some(root) => {
                let supported = version_supported(root.script_version.as_deref());
                let mut reasons = root.markers;
                if let Some(version) = &root.script_version {
                    if !supported {
                        reasons.push(format!(
                            "summary.xml declares supportconfig scriptversion {version}; only {SUPPORTED_SCRIPT_MAJOR}.x is supported"
                        ));
                    }
                } else {
                    reasons.push(
                        "summary.xml does not declare a <scriptversion> inside <summary>; only 3.x is supported"
                            .to_string(),
                    );
                }
                DetectionResult {
                    adapter_id: self.id().to_string(),
                    adapter_name: self.name().to_string(),
                    matched: true,
                    confidence: root.confidence,
                    detected_version: root.script_version,
                    supported,
                    status: self.status(),
                    reasons,
                    warnings: Vec::new(),
                }
            }
            None => DetectionResult::no_match(
                self.id(),
                self.name(),
                self.status(),
                "requires basic-environment.txt, summary.xml, supportconfig.txt and rpm.txt or messages.txt",
            ),
        }
    }

    fn parse(&self, source: &dyn ArchiveReader) -> DiagResult<DiagnosticBundle> {
        let root = detect_root(source).ok_or_else(|| {
            diag_core::DiagError::Adapter(
                "SUSE supportconfig structure not found in archive".into(),
            )
        })?;
        let prefix = root.prefix.as_deref();
        let mut bundle = common::base_bundle(
            source,
            self.id(),
            self.name(),
            self.version(),
            "supportconfig",
            prefix,
        )?;
        bundle.source.detected_version = root.script_version.clone();
        bundle.source.notes.push(format!(
            "detected supportconfig layout: {}",
            root.markers.join(", ")
        ));

        let summary_path = find_file(source, prefix, "summary.xml");
        if let Some(path) = &summary_path {
            bundle.source.manifest_path = Some(path.clone());
        }

        // Structured fields from <summary> in summary.xml.
        if let Some(xml) = read_summary(source, prefix) {
            if let Some(hostname) = xml_tag(&xml, "hostname") {
                if hostname.len() <= 255 && !hostname.chars().any(char::is_whitespace) {
                    bundle.host.hostname = Fact::observed(hostname.clone());
                    bundle.network.hostname = Fact::observed(hostname);
                }
            }
            if let Some(arch) = xml_tag(&xml, "arch") {
                if arch.len() <= 64 {
                    bundle.operating_system.architecture = Fact::observed(arch.clone());
                    bundle.hardware.architecture = Fact::observed(arch);
                }
            }
            if let Some(kernel) = xml_tag(&xml, "kernel") {
                if kernel.len() <= 256 {
                    bundle.operating_system.kernel_version = Fact::observed(kernel);
                }
            }
            let sle_type = xml_tag(&xml, "sle_type");
            let sle_version = xml_tag(&xml, "sle_version");
            let patchlevel = xml_tag(&xml, "sle_patchlevel");
            if let Some(name) = &sle_type {
                bundle.operating_system.name = Fact::observed(name.clone());
            }
            let version = match (&sle_version, &patchlevel) {
                (Some(v), Some(p)) => Some(format!("{v}.{p}")),
                (Some(v), None) => Some(v.clone()),
                _ => None,
            };
            if let Some(version) = &version {
                bundle.operating_system.version = Fact::observed(version.clone());
            }
            match (&sle_type, &version) {
                (Some(name), Some(version)) => {
                    bundle.operating_system.pretty_name =
                        Fact::observed(format!("{name} {version}"));
                }
                (Some(name), None) => {
                    bundle.operating_system.pretty_name = Fact::observed(name.clone());
                }
                _ => {}
            }
        }

        // basic-environment.txt: `uname -a` command section fills missing facts.
        if let Some(path) = find_file(source, prefix, "basic-environment.txt") {
            if let Some(text) = read_text_small(source, &path, MAX_COMMAND_FILE_BYTES) {
                if let Some((body, _)) = command_section(&text, "uname -a") {
                    apply_uname(&mut bundle, &body);
                }
            }
        }

        parse_packages(source, &mut bundle, prefix);
        parse_services(source, &mut bundle, prefix);

        collect_logs(
            source,
            &mut bundle,
            prefix,
            DEFAULT_MAX_LOG_BYTES,
            DEFAULT_MAX_EVENTS_PER_LOG,
            DEFAULT_MAX_TOTAL_EVENTS,
        );

        bundle.metadata.limitations.push(
            "Only <summary> fields from summary.xml, the rpm.txt NAME/DISTRIBUTION/VERSION table, the systemd.txt list-units table, basic-environment.txt uname output and recognized log files are structured; all other supportconfig files remain raw evidence.".into(),
        );
        bundle.metadata.limitations.push(
            "summary.xml <customer>, <products> and the supportconfig header/contact information are preserved as raw evidence and not mapped into the IR.".into(),
        );
        bundle.metadata.limitations.push(
            "Redaction performed by the bundle producer is not independently verified.".into(),
        );
        common::finalize_status(&mut bundle);
        Ok(bundle)
    }
}

/// Split a supportconfig command-collector file into `(# command, body)` pairs.
/// Each section starts with `#==[ ... ]===#` followed by a `# <command>` line;
/// the body runs until the next `#==[ ` header.
fn command_sections(text: &str) -> Vec<(String, String, usize)> {
    let lines: Vec<&str> = text.lines().collect();
    let mut out = Vec::new();
    let mut i = 0;
    while i < lines.len() {
        if lines[i].starts_with("#==[ ") {
            i += 1;
            if i >= lines.len() {
                break;
            }
            let command = lines[i].trim_start_matches('#').trim().to_string();
            i += 1;
            let start = i;
            while i < lines.len() && !lines[i].starts_with("#==[ ") {
                i += 1;
            }
            let body = lines[start..i].join("\n");
            out.push((command, body, start));
        } else {
            i += 1;
        }
    }
    out
}

fn command_section(text: &str, command: &str) -> Option<(String, usize)> {
    command_sections(text)
        .into_iter()
        .find(|(cmd, _, _)| cmd == command)
        .map(|(_, body, start)| (body, start))
}

fn parse_packages(source: &dyn ArchiveReader, bundle: &mut DiagnosticBundle, prefix: Option<&str>) {
    let Some(path) = find_file(source, prefix, "rpm.txt") else {
        return;
    };
    let Some(text) = read_text_small(source, &path, MAX_COMMAND_FILE_BYTES) else {
        bundle
            .metadata
            .warnings
            .push(format!("rpm.txt ({path}) could not be read as text"));
        return;
    };
    let mut packages = Vec::new();
    let mut in_table = false;
    for (idx, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if !in_table {
            if line.starts_with("NAME") && line.contains("DISTRIBUTION") && line.contains("VERSION")
            {
                in_table = true;
            }
            continue;
        }
        if line.is_empty() || line.starts_with('#') {
            break;
        }
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 2 {
            continue;
        }
        let name = cols[0];
        let version = cols[cols.len() - 1];
        if !is_package_name(name) || !is_rpm_version(version) {
            continue;
        }
        let distribution = if cols.len() > 2 {
            let dist = cols[1..cols.len() - 1].join(" ");
            (!dist.is_empty() && dist != "(none)").then_some(dist)
        } else {
            None
        };
        packages.push(PackageRecord {
            name: name.to_string(),
            version: Fact::observed(version.to_string()),
            architecture: None,
            manager: match distribution {
                Some(dist) => format!("rpm ({dist})"),
                None => "rpm".into(),
            },
            evidence: EvidenceRef::line(&path, idx as u64 + 1),
        });
        if packages.len() >= MAX_PACKAGES {
            bundle.metadata.warnings.push(format!(
                "package list {path} truncated to {MAX_PACKAGES} records"
            ));
            break;
        }
    }
    bundle.packages.extend(packages);
}

fn is_package_name(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '+' | '-' | ':'))
}

fn is_rpm_version(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value.contains('-')
        && value.chars().next().is_some_and(|c| c.is_ascii_digit())
        && value.chars().all(|c| {
            c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '+' | '-' | '~' | '^' | ':')
        })
}

fn parse_services(source: &dyn ArchiveReader, bundle: &mut DiagnosticBundle, prefix: Option<&str>) {
    let Some(path) = find_file(source, prefix, "systemd.txt") else {
        return;
    };
    let Some(text) = read_text_small(source, &path, MAX_COMMAND_FILE_BYTES) else {
        return;
    };
    let Some((body, start)) = command_sections(&text)
        .into_iter()
        .find(|(cmd, _, _)| cmd.contains("list-units") && !cmd.contains("list-unit-files"))
        .map(|(_, body, start)| (body, start))
    else {
        return;
    };
    let mut services = parse_systemctl_units(&body, &path);
    for service in &mut services {
        if let Some(line) = service.evidence.line {
            service.evidence.line = Some(line + start as u64);
        }
    }
    if services.len() > MAX_SERVICES {
        services.truncate(MAX_SERVICES);
        bundle.metadata.warnings.push(format!(
            "service list {path} truncated to {MAX_SERVICES} records"
        ));
    }
    bundle.services.extend(services);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::AdapterRegistry;
    use diag_archive::ArchiveOptions;
    use std::fs;
    use tempfile::tempdir;

    fn fixture(script_version: &str) -> tempfile::TempDir {
        let dir = tempdir().unwrap();
        let root = dir.path().join("scc_demo_250101_1200");
        fs::create_dir_all(&root).unwrap();
        fs::write(
            root.join("summary.xml"),
            format!(
                r#"<?xml version="1.0"?>
<summary>
  <scriptversion>{script_version}</scriptversion>
  <scriptdate>2026 May 13</scriptdate>
  <rundate>250101</rundate>
  <runtime>1200</runtime>
  <logdir>/var/log/scc_demo_250101_1200</logdir>
  <hostname>demo.suse.test</hostname>
  <arch>x86_64</arch>
  <kernel>6.4.0-150600.23.17-default</kernel>
  <sle_type>SUSE Linux Enterprise Server</sle_type>
  <sle_version>15</sle_version>
  <sle_patchlevel>6</sle_patchlevel>
</summary>
<customer>
  <contact>Support Contact</contact>
  <email>contact@example.test</email>
</customer>
<products>
  <product>
    <name>SLES</name>
    <version>15.6</version>
  </product>
</products>
"#
            ),
        )
        .unwrap();
        fs::write(
            root.join("basic-environment.txt"),
            "#==[ Command ]======================================#\n# uname -a\nLinux demo.suse.test 6.4.0-150600.23.17-default #1 SMP PREEMPT_DYNAMIC x86_64 GNU/Linux\n\n#==[ System ]=======================================#\n# Product\nSUSE Linux Enterprise Server\n",
        )
        .unwrap();
        fs::write(root.join("supportconfig.txt"), "Script Version: 3.2.14\n").unwrap();
        fs::write(
            root.join("rpm.txt"),
            "#==[ Command ]======================================#\n# rpm -qa --queryformat \"%-35{NAME} %-35{DISTRIBUTION} %{VERSION}-%{RELEASE}\\n\" | sort -k 1,2 -t \" \" -i\nNAME                                DISTRIBUTION                        VERSION\nbash                                 SUSE Linux Enterprise Server 15 SP6  5.2.21-150600.3.9.1\nkernel-default                       (none)                              6.4.0-150600.23.17.1\n\n#==[ Command ]======================================#\n# rpm -qa --last\nkernel-default-6.4.0-150600.23.17.1.x86_64  Mon 01 Jan 2025\n",
        )
        .unwrap();
        fs::write(
            root.join("systemd.txt"),
            "#==[ Command ]======================================#\n# systemctl --failed\n  UNIT LOAD ACTIVE SUB DESCRIPTION\n  0 loaded units listed.\n\n#==[ Command ]======================================#\n# systemctl --no-pager --all list-units\n  UNIT                  LOAD   ACTIVE SUB     DESCRIPTION\n  nginx.service         loaded active running Web server\n  db.service            loaded failed failed  Database\n\n2 loaded units listed.\n",
        )
        .unwrap();
        fs::write(
            root.join("messages.txt"),
            "#==[ Command ]======================================#\n# journalctl --no-pager -o short-iso\n2025-01-01T12:00:05+0000 demo systemd[1]: ERROR service db.service failed\n",
        )
        .unwrap();
        fs::write(root.join("basic-health-check.txt"), "#==[ Command ]==#\n").unwrap();
        fs::write(root.join("hardware.txt"), "#==[ Command ]==#\n").unwrap();
        fs::write(root.join("y2log.txt"), "YaST logs\n").unwrap();
        dir
    }

    #[test]
    fn detects_and_parses_synthetic_supportconfig_layout() {
        let dir = fixture("3.2.14");
        let reader =
            diag_archive::open_with_options(dir.path(), &ArchiveOptions::default()).unwrap();
        let registry = AdapterRegistry::new();
        let best = registry.detect_best(&*reader);
        assert_eq!(best.adapter_id, "supportconfig");
        assert!(best.matched && best.supported);
        assert_eq!(best.detected_version.as_deref(), Some("3.2.14"));
        assert_eq!(best.status, AdapterStatus::Beta);

        let (bundle, _) = registry.detect_and_parse(&*reader).unwrap();
        assert_eq!(bundle.metadata.adapter_id, "supportconfig");
        assert_eq!(
            bundle.source.root_prefix.as_deref(),
            Some("scc_demo_250101_1200")
        );
        assert_eq!(
            bundle.source.manifest_path.as_deref(),
            Some("scc_demo_250101_1200/summary.xml")
        );
        assert_eq!(
            bundle.host.hostname.value().map(String::as_str),
            Some("demo.suse.test")
        );
        assert_eq!(
            bundle.operating_system.name.value().map(String::as_str),
            Some("SUSE Linux Enterprise Server")
        );
        assert_eq!(
            bundle.operating_system.version.value().map(String::as_str),
            Some("15.6")
        );
        assert_eq!(
            bundle
                .operating_system
                .pretty_name
                .value()
                .map(String::as_str),
            Some("SUSE Linux Enterprise Server 15.6")
        );
        assert_eq!(
            bundle
                .operating_system
                .kernel_version
                .value()
                .map(String::as_str),
            Some("6.4.0-150600.23.17-default")
        );
        assert_eq!(
            bundle
                .operating_system
                .architecture
                .value()
                .map(String::as_str),
            Some("x86_64")
        );
        assert_eq!(bundle.packages.len(), 2);
        assert_eq!(bundle.packages[0].name, "bash");
        assert_eq!(
            bundle.packages[0].version.value().map(String::as_str),
            Some("5.2.21-150600.3.9.1")
        );
        assert_eq!(
            bundle.packages[0].manager,
            "rpm (SUSE Linux Enterprise Server 15 SP6)"
        );
        assert_eq!(bundle.packages[1].name, "kernel-default");
        assert_eq!(bundle.packages[1].manager, "rpm");
        assert_eq!(bundle.services.len(), 2);
        assert_eq!(bundle.services[0].name, "nginx");
        assert_eq!(bundle.services[0].state, diag_core::ServiceState::Running);
        assert_eq!(bundle.services[1].name, "db");
        assert_eq!(bundle.services[1].state, diag_core::ServiceState::Failed);
        assert!(bundle
            .events
            .iter()
            .any(|ev| ev.message.contains("service db.service failed")));
        // Contact details are preserved as raw evidence only, never mapped.
        assert!(bundle
            .metadata
            .limitations
            .iter()
            .any(|l| l.contains("<customer>")));
        assert!(diag_schema::validate_bundle(&bundle).is_ok());
    }

    #[test]
    fn unsupported_script_version_is_rejected_explicitly() {
        let dir = fixture("4.0.0");
        let reader = diag_archive::open(dir.path()).unwrap();
        let registry = AdapterRegistry::new();
        let best = registry.detect_best(&*reader);
        assert_eq!(best.adapter_id, "supportconfig");
        assert!(best.matched && !best.supported);
        assert_eq!(best.detected_version.as_deref(), Some("4.0.0"));
        let err = registry.detect_and_parse(&*reader).unwrap_err();
        assert!(matches!(err, diag_core::DiagError::UnsupportedFormat(_)));
        assert!(err.to_string().contains("4.0.0"));
    }

    #[test]
    fn missing_script_version_is_not_supported() {
        let dir = fixture("3.2.14");
        let root = dir.path().join("scc_demo_250101_1200");
        fs::write(
            root.join("summary.xml"),
            "<summary><hostname>x</hostname></summary>",
        )
        .unwrap();
        let reader = diag_archive::open(dir.path()).unwrap();
        let d = SupportconfigAdapter.detect(&*reader);
        assert!(d.matched && !d.supported);
    }

    #[test]
    fn name_alone_does_not_trigger_detection() {
        let dir = tempdir().unwrap();
        fs::create_dir_all(dir.path().join("scc_just_a_name")).unwrap();
        fs::write(dir.path().join("scc_just_a_name/summary.xml"), "<summary/>").unwrap();
        let reader = diag_archive::open(dir.path()).unwrap();
        let d = SupportconfigAdapter.detect(&*reader);
        assert!(!d.matched);
    }
}
