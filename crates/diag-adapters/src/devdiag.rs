//! Adapter for DevDiag Capsules (`.tgz` / `.tar.gz` support capsules).
//!
//! Verified against upstream `meedoomostafa/devdiag` source
//! (`internal/capsule/builder.go`, `inspector.go`, `internal/schema/*.go`):
//! - root `manifest.json` with `capsule_schema_version`, `devdiag_version`,
//!   `run_id`, `created_at`, `redaction_status`, `files[]` (`path`, `size_bytes`,
//!   `sha256`) and optional `notes[]`;
//! - root `report.json`, `report.md`, `findings.json`, optional `repro.json`;
//! - optional `logs/*`, `snapshot/*.json`, `redaction/rules-applied.json`.
//!
//! Capsule schema version `0.1` is supported. Other versions are reported as
//! unsupported rather than guessed. `run.sh`-style content is never executed;
//! redaction status is recorded as a producer claim.

use crate::common::{
    self, candidate_roots, find_file, read_required, read_small, DEFAULT_MAX_EVENTS_PER_LOG,
    DEFAULT_MAX_LOG_BYTES, DEFAULT_MAX_TOTAL_EVENTS, MAX_MANIFEST_BYTES,
};
use crate::{AdapterStatus, DetectionResult, DiagnosticAdapter};
use chrono::{DateTime, Utc};
use diag_archive::ArchiveReader;
use diag_core::{
    short_id, DiagError, DiagResult, DiagnosticBundle, DiagnosticFinding, EvidenceRef, Fact,
    RuntimeComponent, Severity, TrustState,
};
use serde::Deserialize;

pub const SUPPORTED_CAPSULE_SCHEMA: &str = "0.1";
const MAX_REPORT_BYTES: u64 = 16 * 1024 * 1024;

#[derive(Debug, Clone, Copy)]
pub struct DevDiagAdapter;

#[derive(Debug, Deserialize)]
struct CapsuleManifest {
    capsule_schema_version: String,
    #[serde(default)]
    devdiag_version: String,
    #[serde(default)]
    run_id: String,
    #[serde(default)]
    created_at: Option<String>,
    #[serde(default)]
    redaction_status: Option<String>,
    #[serde(default)]
    files: Vec<CapsuleFile>,
    #[serde(default)]
    notes: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct CapsuleFile {
    #[allow(dead_code)]
    path: String,
    #[allow(dead_code)]
    size_bytes: Option<u64>,
    #[allow(dead_code)]
    sha256: Option<String>,
}

struct CapsuleRoot {
    prefix: Option<String>,
    manifest_path: String,
    manifest: CapsuleManifest,
    confidence: f32,
}

fn detect_root(source: &dyn ArchiveReader) -> Option<CapsuleRoot> {
    let mut best: Option<CapsuleRoot> = None;
    for prefix in candidate_roots(source) {
        let p = if prefix.is_empty() {
            None
        } else {
            Some(prefix.as_str())
        };
        let Some(manifest_path) = find_file(source, p, "manifest.json") else {
            continue;
        };
        let Some(bytes) = read_small(source, &manifest_path, MAX_MANIFEST_BYTES) else {
            continue;
        };
        let Ok(value) = serde_json::from_slice::<serde_json::Value>(&bytes) else {
            continue;
        };
        // Require the DevDiag-specific marker keys; an arbitrary manifest.json
        // must not trigger this adapter.
        let has_marker = value
            .get("capsule_schema_version")
            .and_then(|v| v.as_str())
            .is_some()
            && value
                .get("devdiag_version")
                .and_then(|v| v.as_str())
                .is_some()
            && value.get("run_id").and_then(|v| v.as_str()).is_some()
            && value.get("files").map(|v| v.is_array()).unwrap_or(false);
        if !has_marker {
            continue;
        }
        let Ok(manifest) = serde_json::from_value::<CapsuleManifest>(value) else {
            continue;
        };
        let mut confidence: f32 = 0.94;
        if p.is_none() {
            confidence += 0.02;
        }
        if find_file(source, p, "report.json").is_some()
            || find_file(source, p, "findings.json").is_some()
        {
            confidence += 0.02;
        }
        let candidate = CapsuleRoot {
            prefix: p.map(str::to_string),
            manifest_path,
            manifest,
            confidence: confidence.min(0.98),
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

impl DiagnosticAdapter for DevDiagAdapter {
    fn id(&self) -> &'static str {
        "devdiag"
    }

    fn name(&self) -> &'static str {
        "DevDiag Capsule"
    }

    fn status(&self) -> AdapterStatus {
        AdapterStatus::Beta
    }

    fn detect(&self, source: &dyn ArchiveReader) -> DetectionResult {
        match detect_root(source) {
            Some(root) => {
                let version = root.manifest.capsule_schema_version.clone();
                let supported = version == SUPPORTED_CAPSULE_SCHEMA;
                let mut reasons = vec![
                    "manifest.json contains capsule_schema_version, devdiag_version, run_id and files[]".into(),
                    format!("capsule_schema_version = {version}"),
                ];
                if !supported {
                    reasons.push(format!(
                        "unsupported capsule schema version {version}; this build supports {SUPPORTED_CAPSULE_SCHEMA}"
                    ));
                }
                DetectionResult {
                    adapter_id: self.id().to_string(),
                    adapter_name: self.name().to_string(),
                    matched: true,
                    confidence: root.confidence,
                    detected_version: Some(version),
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
                "requires manifest.json with DevDiag capsule_schema_version/devdiag_version/run_id/files fields",
            ),
        }
    }

    fn parse(&self, source: &dyn ArchiveReader) -> DiagResult<DiagnosticBundle> {
        let root = detect_root(source)
            .ok_or_else(|| DiagError::Adapter("DevDiag capsule manifest not found".into()))?;
        if root.manifest.capsule_schema_version != SUPPORTED_CAPSULE_SCHEMA {
            return Err(DiagError::UnsupportedFormat(format!(
                "DevDiag capsule schema version {} is not supported (supported: {})",
                root.manifest.capsule_schema_version, SUPPORTED_CAPSULE_SCHEMA
            )));
        }
        let prefix = root.prefix.as_deref();
        let mut bundle = common::base_bundle(
            source,
            self.id(),
            self.name(),
            self.version(),
            "devdiag",
            prefix,
        )?;
        bundle.source.detected_version = Some(root.manifest.capsule_schema_version.clone());
        bundle.source.manifest_path = Some(root.manifest_path.clone());
        bundle
            .source
            .notes
            .push(format!("run_id: {}", root.manifest.run_id));
        bundle.source.notes.push(format!(
            "producer-reported redaction_status: {}",
            root.manifest
                .redaction_status
                .as_deref()
                .unwrap_or("not stated")
        ));
        if let Some(created) = &root.manifest.created_at {
            match DateTime::parse_from_rfc3339(created) {
                Ok(dt) => bundle.metadata.collected_at = Some(dt.with_timezone(&Utc)),
                Err(_) => bundle
                    .metadata
                    .warnings
                    .push(format!("manifest created_at is not RFC 3339: {created}")),
            }
        }
        for note in &root.manifest.notes {
            bundle.source.notes.push(format!("capsule note: {note}"));
        }
        if !root.manifest.files.is_empty() {
            bundle.source.notes.push(format!(
                "manifest lists {} file(s) with producer-supplied SHA-256 values; run `diag-harbor verify` to recompute hashes",
                root.manifest.files.len()
            ));
        }
        if !root.manifest.devdiag_version.is_empty() {
            bundle.runtime.push(RuntimeComponent {
                name: "devdiag".into(),
                kind: "diagnostic_tool".into(),
                version: Fact::observed(root.manifest.devdiag_version.clone()),
                evidence: Some(EvidenceRef::file(root.manifest_path.clone())),
            });
        }

        let report_path = find_file(source, prefix, "report.json");
        let mut mapped_findings: Vec<DiagnosticFinding> = Vec::new();
        if let Some(path) = &report_path {
            match read_required(source, path, MAX_REPORT_BYTES) {
                Ok(bytes) => match serde_json::from_slice::<serde_json::Value>(&bytes) {
                    Ok(report) => {
                        apply_report(&mut bundle, &report, path);
                        if let Some(findings) = report.get("findings").and_then(|v| v.as_array()) {
                            mapped_findings = map_findings(findings, path);
                        }
                        if bundle.source.detected_version.is_none() {
                            if let Some(v) = report.get("schema_version").and_then(|v| v.as_str()) {
                                bundle
                                    .source
                                    .notes
                                    .push(format!("report.json schema_version: {v}"));
                            }
                        }
                    }
                    Err(e) => bundle
                        .metadata
                        .warnings
                        .push(format!("report.json is not valid JSON: {e}")),
                },
                Err(e) => bundle
                    .metadata
                    .warnings
                    .push(format!("unable to read report.json: {e}")),
            }
        }
        if mapped_findings.is_empty() {
            if let Some(path) = find_file(source, prefix, "findings.json") {
                match read_required(source, &path, MAX_REPORT_BYTES) {
                    Ok(bytes) => match serde_json::from_slice::<serde_json::Value>(&bytes) {
                        Ok(serde_json::Value::Array(items)) => {
                            mapped_findings = map_findings(&items, &path);
                        }
                        Ok(_) => bundle.metadata.warnings.push(
                            "findings.json is not a JSON array; findings not imported".into(),
                        ),
                        Err(e) => bundle
                            .metadata
                            .warnings
                            .push(format!("findings.json is not valid JSON: {e}")),
                    },
                    Err(e) => bundle
                        .metadata
                        .warnings
                        .push(format!("unable to read findings.json: {e}")),
                }
            }
        }
        bundle.findings.extend(mapped_findings);

        common::collect_logs(
            source,
            &mut bundle,
            prefix,
            DEFAULT_MAX_LOG_BYTES,
            DEFAULT_MAX_EVENTS_PER_LOG,
            DEFAULT_MAX_TOTAL_EVENTS,
        );

        bundle.metadata.limitations.push(
            "DevDiag findings are producer-generated inferences imported from report.json/findings.json; they are marked inferred and cite the producer's evidence labels, which may not be archive paths.".into(),
        );
        bundle.metadata.limitations.push(
            "Capsule entries were redacted by DevDiag before packaging. The producer-reported redaction_status is not independently verified. Snapshot collector JSON is preserved as raw evidence.".into(),
        );
        common::finalize_status(&mut bundle);
        Ok(bundle)
    }
}

fn apply_report(bundle: &mut DiagnosticBundle, report: &serde_json::Value, path: &str) {
    let host = report.get("host");
    if let Some(host) = host {
        let os = host
            .get("os")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty());
        let distro = host
            .get("distro")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty());
        let version = host
            .get("version")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty());
        let kernel = host
            .get("kernel")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty());
        let arch = host
            .get("arch")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty());

        if let Some(os) = os {
            bundle.operating_system.name = Fact::observed(os.to_string());
        }
        if let Some(distro) = distro {
            bundle.operating_system.id = Fact::observed(distro.to_string());
        }
        if let Some(version) = version {
            bundle.operating_system.version = Fact::observed(version.to_string());
        }
        if let Some(kernel) = kernel {
            bundle.operating_system.kernel_version = Fact::observed(kernel.to_string());
        }
        if let Some(arch) = arch {
            bundle.operating_system.architecture = Fact::observed(arch.to_string());
            bundle.hardware.architecture = Fact::observed(arch.to_string());
        }
        // Compose a readable label from explicitly observed fields; mark inferred
        // because the composition itself is ours.
        let parts: Vec<&str> = [os, distro, version].into_iter().flatten().collect();
        if !parts.is_empty() {
            bundle.operating_system.pretty_name = Fact::inferred(parts.join(" "));
        }
        if let Some(session) = host
            .get("session")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
        {
            bundle
                .source
                .notes
                .push(format!("devdiag host.session: {session}"));
        }
    }
    if let Some(version) = report
        .get("devdiag_version")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
    {
        if !bundle.runtime.iter().any(|r| r.name == "devdiag") {
            bundle.runtime.push(RuntimeComponent {
                name: "devdiag".into(),
                kind: "diagnostic_tool".into(),
                version: Fact::observed(version.to_string()),
                evidence: Some(EvidenceRef::file(path)),
            });
        }
    }
}

fn map_findings(items: &[serde_json::Value], source_path: &str) -> Vec<DiagnosticFinding> {
    let mut out = Vec::new();
    for item in items {
        if out.len() >= 500 {
            break;
        }
        let raw_id = item.get("id").and_then(|v| v.as_str()).unwrap_or("");
        let title = item
            .get("title")
            .and_then(|v| v.as_str())
            .filter(|s| !s.trim().is_empty())
            .unwrap_or("DevDiag finding");
        let severity = match item
            .get("severity")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_ascii_lowercase()
            .as_str()
        {
            "critical" => Severity::Critical,
            "high" => Severity::Error,
            "medium" => Severity::Warning,
            "low" | "info" => Severity::Info,
            _ => Severity::Unknown,
        };
        let symptom = item.get("symptom").and_then(|v| v.as_str()).unwrap_or("");
        let causes: Vec<&str> = item
            .get("likely_causes")
            .and_then(|v| v.as_array())
            .map(|a| a.iter().filter_map(|v| v.as_str()).collect())
            .unwrap_or_default();
        let mut description = symptom.trim().to_string();
        if !causes.is_empty() {
            if !description.is_empty() {
                description.push(' ');
            }
            description.push_str("Likely causes (producer inference): ");
            description.push_str(&causes.join("; "));
        }
        if description.is_empty() {
            description = "No symptom text was provided by the capsule producer.".into();
        }

        let mut recommendations: Vec<String> = Vec::new();
        if let Some(fixes) = item.get("fixes").and_then(|v| v.as_array()) {
            for fix in fixes {
                if let Some(t) = fix.get("title").and_then(|v| v.as_str()) {
                    let class = fix
                        .get("class")
                        .and_then(|v| v.as_str())
                        .unwrap_or("manual");
                    recommendations.push(format!("[{class}] {t}"));
                }
            }
        }
        if let Some(hints) = item.get("fix_hints").and_then(|v| v.as_array()) {
            for hint in hints.iter().filter_map(|v| v.as_str()) {
                recommendations.push(hint.to_string());
            }
        }

        let mut evidence: Vec<EvidenceRef> = Vec::new();
        if let Some(evs) = item.get("evidence").and_then(|v| v.as_array()) {
            for ev in evs.iter().take(20) {
                let src = ev.get("source").and_then(|v| v.as_str()).unwrap_or("");
                let val = ev.get("value").and_then(|v| v.as_str()).unwrap_or("");
                if src.is_empty() && val.is_empty() {
                    continue;
                }
                evidence.push(EvidenceRef {
                    source_path: if src.is_empty() {
                        source_path.to_string()
                    } else {
                        src.to_string()
                    },
                    line: None,
                    column: None,
                    byte_offset: None,
                    note: (!val.is_empty()).then(|| format!("producer evidence: {val}")),
                });
            }
        }
        if evidence.is_empty() {
            evidence.push(EvidenceRef::file(source_path));
        }

        let rule_id = if raw_id.is_empty() {
            "DEVDIAG-UNKNOWN".to_string()
        } else {
            format!("DEVDIAG-{raw_id}")
        };
        let id = short_id("fnd", format!("devdiag:{raw_id}:{title}").as_bytes());
        out.push(DiagnosticFinding {
            id,
            rule_id,
            title: title.to_string(),
            description,
            severity,
            category: "devdiag".into(),
            trust_state: TrustState::Inferred,
            evidence,
            recommendation: (!recommendations.is_empty()).then(|| recommendations.join(" | ")),
        });
    }
    out.sort_by(|a, b| a.id.cmp(&b.id));
    out.dedup_by(|a, b| a.id == b.id);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::AdapterRegistry;
    use std::fs;
    use tempfile::tempdir;

    fn fixture(version: &str) -> tempfile::TempDir {
        let dir = tempdir().unwrap();
        fs::create_dir_all(dir.path().join("logs")).unwrap();
        fs::create_dir_all(dir.path().join("snapshot")).unwrap();
        fs::write(
            dir.path().join("manifest.json"),
            serde_json::json!({
                "capsule_schema_version": version,
                "devdiag_version": "0.2.7",
                "run_id": "run-demo-1",
                "created_at": "2025-01-01T10:00:00Z",
                "redaction_status": "default",
                "files": [{"path": "report.json", "size_bytes": 1, "sha256": "00"}],
                "notes": ["synthetic fixture"]
            })
            .to_string(),
        )
        .unwrap();
        fs::write(
            dir.path().join("report.json"),
            serde_json::json!({
                "schema_version": "1.0",
                "devdiag_version": "0.2.7",
                "run_id": "run-demo-1",
                "redaction_status": "default",
                "repo": {"root": "/home/demo/app", "signals": ["go"]},
                "host": {"os": "linux", "distro": "ubuntu", "version": "24.04", "kernel": "6.8.0-demo", "arch": "amd64"},
                "collectors": [],
                "findings": [{
                    "id": "PORT_IN_USE",
                    "title": "Port 8080 already in use",
                    "severity": "high",
                    "confidence": 0.9,
                    "symptom": "bind: address already in use",
                    "evidence": [{"source": "logs/stdout.log", "value": "EADDRINUSE"}],
                    "likely_causes": ["another process is listening"],
                    "fixes": [{"class": "manual", "title": "Stop the conflicting process", "commands": ["kill 1"]}],
                    "fix_hints": ["check listeners"],
                    "redaction_status": "default"
                }]
            })
            .to_string(),
        )
        .unwrap();
        fs::write(
            dir.path().join("logs/stdout.log"),
            "2025-01-01T10:00:00Z ERROR EADDRINUSE\n",
        )
        .unwrap();
        fs::write(dir.path().join("redaction/rules-applied.json"), "{}").ok();
        dir
    }

    #[test]
    fn detects_and_parses_capsule_v0_1() {
        let dir = fixture("0.1");
        let reader = diag_archive::open(dir.path()).unwrap();
        let registry = AdapterRegistry::new();
        let best = registry.detect_best(&*reader);
        assert_eq!(best.adapter_id, "devdiag");
        assert!(best.supported);
        let (bundle, _) = registry.detect_and_parse(&*reader).unwrap();
        assert_eq!(bundle.metadata.adapter_id, "devdiag");
        assert_eq!(bundle.source.root_prefix, None);
        assert_eq!(
            bundle.source.manifest_path.as_deref(),
            Some("manifest.json")
        );
        assert_eq!(
            bundle.operating_system.id.value().map(String::as_str),
            Some("ubuntu")
        );
        assert_eq!(
            bundle.operating_system.pretty_name.trust(),
            TrustState::Inferred
        );
        assert!(bundle
            .findings
            .iter()
            .any(|f| f.rule_id == "DEVDIAG-PORT_IN_USE" && f.trust_state == TrustState::Inferred));
        // Commands from untrusted capsules are not copied into recommendations.
        let f = bundle
            .findings
            .iter()
            .find(|f| f.rule_id == "DEVDIAG-PORT_IN_USE")
            .unwrap();
        assert!(!f.recommendation.as_deref().unwrap_or("").contains("kill 1"));
    }

    #[test]
    fn unsupported_capsule_version_is_explicit() {
        let dir = fixture("0.2");
        let reader = diag_archive::open(dir.path()).unwrap();
        let d = DevDiagAdapter.detect(&*reader);
        assert!(d.matched);
        assert!(!d.supported);
        let registry = AdapterRegistry::new();
        let err = registry.detect_and_parse(&*reader).unwrap_err();
        assert!(matches!(err, DiagError::UnsupportedFormat(_)));
    }
}
