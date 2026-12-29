//! Adapter for DiagHarbor Collection bundles produced by `diag-harbor collect`
//! (the `diag-collect` crate).
//!
//! A collection is a directory or ZIP archive with `collection.json` at the
//! root (or under a single top-level directory) plus raw evidence files under
//! `host/`, `processes/`, `network/` and `logs/`. The manifest is self-reported
//! by the collector; redaction is recorded as a producer claim and never
//! treated as independently verified.

use crate::common::{
    self, candidate_roots, find_file, read_small, DEFAULT_MAX_EVENTS_PER_LOG,
    DEFAULT_MAX_LOG_BYTES, DEFAULT_MAX_TOTAL_EVENTS, MAX_MANIFEST_BYTES,
};
use crate::{AdapterStatus, DetectionResult, DiagnosticAdapter};
use chrono::{DateTime, Utc};
use diag_archive::ArchiveReader;
use diag_collect::{CollectionManifest, COLLECTION_COLLECTOR_NAME, COLLECTION_FILE};
use diag_core::{
    DiagError, DiagResult, DiagnosticBundle, EvidenceRef, Fact, NetworkInterface, ProcessRecord,
    RuntimeComponent,
};

/// Collection schema version understood by this adapter.
pub const SUPPORTED_COLLECTION_SCHEMA: &str = "1.0";

#[derive(Debug, Clone, Copy)]
pub struct CollectionAdapter;

struct CollectionRoot {
    prefix: Option<String>,
    manifest_path: String,
    manifest: CollectionManifest,
    confidence: f32,
}

fn detect_root(source: &dyn ArchiveReader) -> Option<CollectionRoot> {
    let mut best: Option<CollectionRoot> = None;
    for prefix in candidate_roots(source) {
        let p = if prefix.is_empty() {
            None
        } else {
            Some(prefix.as_str())
        };
        let Some(manifest_path) = find_file(source, p, COLLECTION_FILE) else {
            continue;
        };
        let Some(bytes) = read_small(source, &manifest_path, MAX_MANIFEST_BYTES) else {
            continue;
        };
        let Ok(value) = serde_json::from_slice::<serde_json::Value>(&bytes) else {
            continue;
        };
        let collector_name = value
            .get("collector")
            .and_then(|c| c.get("name"))
            .and_then(|v| v.as_str());
        let has_marker = collector_name == Some(COLLECTION_COLLECTOR_NAME)
            && value
                .get("schema_version")
                .and_then(|v| v.as_str())
                .is_some()
            && value.get("collected_at").and_then(|v| v.as_str()).is_some()
            && value.get("files").map(|v| v.is_array()).unwrap_or(false);
        if !has_marker {
            continue;
        }
        let Ok(manifest) = serde_json::from_value::<CollectionManifest>(value) else {
            continue;
        };
        let mut confidence: f32 = 0.96;
        if p.is_none() {
            confidence += 0.02;
        }
        if find_file(source, p, "host/host.txt").is_some() {
            confidence += 0.01;
        }
        let candidate = CollectionRoot {
            prefix: p.map(str::to_string),
            manifest_path,
            manifest,
            confidence: confidence.min(0.99),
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

impl DiagnosticAdapter for CollectionAdapter {
    fn id(&self) -> &'static str {
        COLLECTION_COLLECTOR_NAME
    }

    fn name(&self) -> &'static str {
        "DiagHarbor Collection"
    }

    fn status(&self) -> AdapterStatus {
        AdapterStatus::Stable
    }

    fn detect(&self, source: &dyn ArchiveReader) -> DetectionResult {
        match detect_root(source) {
            Some(root) => {
                let version = root.manifest.schema_version.clone();
                let supported = version == SUPPORTED_COLLECTION_SCHEMA;
                let mut reasons = vec![
                    "collection.json contains collector.name = diagharbor-collect, schema_version, collected_at and files[]".into(),
                    format!("collection schema_version = {version}"),
                ];
                if !supported {
                    reasons.push(format!(
                        "unsupported collection schema version {version}; this build supports {SUPPORTED_COLLECTION_SCHEMA}"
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
                "requires collection.json with collector.name = diagharbor-collect, schema_version, collected_at and files fields",
            ),
        }
    }

    fn parse(&self, source: &dyn ArchiveReader) -> DiagResult<DiagnosticBundle> {
        let root = detect_root(source)
            .ok_or_else(|| DiagError::Adapter("DiagHarbor collection manifest not found".into()))?;
        if root.manifest.schema_version != SUPPORTED_COLLECTION_SCHEMA {
            return Err(DiagError::UnsupportedFormat(format!(
                "collection schema version {} is not supported (supported: {})",
                root.manifest.schema_version, SUPPORTED_COLLECTION_SCHEMA
            )));
        }
        let prefix = root.prefix.as_deref();
        let mut bundle = common::base_bundle(
            source,
            self.id(),
            self.name(),
            self.version(),
            "diagharbor-collect",
            prefix,
        )?;
        let manifest = &root.manifest;
        bundle.source.detected_version = Some(manifest.schema_version.clone());
        bundle.source.manifest_path = Some(root.manifest_path.clone());
        bundle.metadata.collected_at = Some(manifest.collected_at);

        let host = &manifest.host;
        if let Some(v) = non_empty(&host.hostname) {
            bundle.host.hostname = Fact::observed(v.to_string());
            bundle.network.hostname = Fact::observed(v.to_string());
        }
        if let Some(v) = non_empty(&host.timezone) {
            bundle.host.timezone = Fact::observed(v.to_string());
        }
        if let Some(v) = host.uptime_seconds {
            bundle.host.uptime_seconds = Fact::observed(v);
        }
        if let Some(v) = non_empty(&host.boot_time) {
            match DateTime::parse_from_rfc3339(v) {
                Ok(dt) => bundle.host.boot_time = Some(dt.with_timezone(&Utc)),
                Err(_) => bundle
                    .metadata
                    .warnings
                    .push(format!("manifest host.boot_time is not RFC 3339: {v}")),
            }
        }

        if let Some(v) = non_empty(&host.os_name) {
            bundle.operating_system.name = Fact::observed(v.to_string());
        }
        if let Some(v) = non_empty(&host.os_version) {
            bundle.operating_system.version = Fact::observed(v.to_string());
        }
        if let Some(v) = non_empty(&host.os_id) {
            bundle.operating_system.id = Fact::observed(v.to_string());
        }
        if let Some(v) = non_empty(&host.kernel_version) {
            bundle.operating_system.kernel_version = Fact::observed(v.to_string());
        }
        if let Some(v) = non_empty(&host.architecture) {
            bundle.operating_system.architecture = Fact::observed(v.to_string());
            bundle.hardware.architecture = Fact::observed(v.to_string());
        }
        if let Some(v) = non_empty(&host.pretty_name) {
            bundle.operating_system.pretty_name = Fact::observed(v.to_string());
        }

        let hw = &manifest.hardware;
        if let Some(v) = non_empty(&hw.cpu_model) {
            bundle.hardware.cpu_model = Fact::observed(v.to_string());
        }
        if let Some(v) = hw.cpu_count {
            bundle.hardware.cpu_count = Fact::observed(v);
        }
        if let Some(v) = hw.memory_bytes {
            bundle.hardware.memory_bytes = Fact::observed(v);
        }

        let processes_evidence = common::join_prefix(prefix, "processes/processes.txt");
        for p in &manifest.processes {
            bundle.processes.push(ProcessRecord {
                pid: p.pid,
                ppid: p.ppid,
                name: p.name.clone(),
                user: p.user.clone(),
                command: p.command.clone(),
                evidence: EvidenceRef::file(processes_evidence.clone()),
            });
        }

        let network_evidence = common::join_prefix(prefix, "network/interfaces.txt");
        for iface in &manifest.network.interfaces {
            bundle.network.interfaces.push(NetworkInterface {
                name: iface.name.clone(),
                addresses: iface.addresses.clone(),
                mac: iface.mac.clone(),
                state: iface.state.clone(),
                evidence: EvidenceRef::file(network_evidence.clone()),
            });
        }
        bundle.network.dns_servers = manifest.network.dns_servers.clone();

        bundle.runtime.push(RuntimeComponent {
            name: COLLECTION_COLLECTOR_NAME.to_string(),
            kind: "diagnostic_tool".to_string(),
            version: non_empty(&Some(manifest.collector.version.clone()))
                .map(|v| Fact::observed(v.to_string()))
                .unwrap_or(Fact::Unknown),
            evidence: Some(EvidenceRef::file(root.manifest_path.clone())),
        });

        bundle.source.notes.push(format!(
            "producer-reported redaction applied: {}",
            if manifest.redaction.applied {
                "yes"
            } else {
                "no"
            }
        ));
        if manifest.redaction.applied && !manifest.redaction.categories.is_empty() {
            bundle.source.notes.push(format!(
                "producer-reported redaction categories: {}",
                manifest.redaction.categories.join(", ")
            ));
        }
        for c in &manifest.collectors {
            if c.status != "ok" {
                let detail = if c.notes.is_empty() {
                    c.status.clone()
                } else {
                    format!("{}: {}", c.status, c.notes.join("; "))
                };
                bundle
                    .source
                    .notes
                    .push(format!("collector '{}' status {}", c.id, detail));
            }
        }
        if !manifest.files.is_empty() {
            bundle.source.notes.push(format!(
                "manifest lists {} file(s) with producer-supplied SHA-256 values; run `diag-harbor verify` to recompute hashes",
                manifest.files.len()
            ));
        }

        common::collect_logs(
            source,
            &mut bundle,
            prefix,
            DEFAULT_MAX_LOG_BYTES,
            DEFAULT_MAX_EVENTS_PER_LOG,
            DEFAULT_MAX_TOTAL_EVENTS,
        );

        bundle.metadata.limitations.push(
            "Collection manifest facts (host, hardware, processes, network) are self-reported by diagharbor-collect and imported as observed from the manifest; raw command output and system files are preserved as evidence.".into(),
        );
        bundle.metadata.limitations.push(
            "Collected files were redacted by diagharbor-collect before packaging when redaction was enabled. The producer-reported redaction claim is not independently verified.".into(),
        );
        common::finalize_status(&mut bundle);
        Ok(bundle)
    }
}

fn non_empty(value: &Option<String>) -> Option<&str> {
    value.as_deref().map(str::trim).filter(|s| !s.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::AdapterRegistry;
    use diag_collect::{collect_system, write_collection, CollectionOptions};
    use diag_core::TrustState;
    use std::fs;
    use tempfile::tempdir;

    fn collection_dir() -> tempfile::TempDir {
        let dir = tempdir().unwrap();
        let log = dir.path().join("app.log");
        fs::write(&log, "2025-01-01T00:00:00Z ERROR disk full\n").unwrap();
        let collection = collect_system(&CollectionOptions {
            logs: vec![log],
            ..CollectionOptions::default()
        })
        .unwrap();
        let out = dir.path().join("out");
        write_collection(&collection, &out, false).unwrap();
        dir
    }

    #[test]
    fn detects_and_parses_collection() {
        let dir = collection_dir();
        let reader = diag_archive::open(dir.path().join("out")).unwrap();
        let registry = AdapterRegistry::new();
        let best = registry.detect_best(&*reader);
        assert_eq!(best.adapter_id, "diagharbor-collect");
        assert!(best.supported);
        let (bundle, _) = registry.detect_and_parse(&*reader).unwrap();
        assert_eq!(bundle.metadata.adapter_id, "diagharbor-collect");
        assert_eq!(
            bundle.source.manifest_path.as_deref(),
            Some("collection.json")
        );
        assert!(bundle.metadata.collected_at.is_some());
        assert!(bundle.host.hostname.value().is_some());
        assert!(bundle
            .runtime
            .iter()
            .any(|r| r.name == "diagharbor-collect"));
        assert!(bundle.logs.iter().any(|l| l.path == "logs/app.log"));
        assert!(!bundle.events.is_empty());
        assert!(bundle
            .source
            .notes
            .iter()
            .any(|n| n.contains("producer-reported redaction applied: yes")));
        assert!(bundle.metadata.parse_status != diag_core::ParseStatus::Pending);
        assert_eq!(bundle.metadata.trust_state, TrustState::Observed);
    }

    #[test]
    fn unsupported_collection_version_is_explicit() {
        let dir = collection_dir();
        let out = dir.path().join("out");
        let manifest_path = out.join("collection.json");
        let mut value: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&manifest_path).unwrap()).unwrap();
        value["schema_version"] = serde_json::json!("2.0");
        fs::write(&manifest_path, value.to_string()).unwrap();
        let reader = diag_archive::open(&out).unwrap();
        let d = CollectionAdapter.detect(&*reader);
        assert!(d.matched);
        assert!(!d.supported);
        let registry = AdapterRegistry::new();
        let err = registry.detect_and_parse(&*reader).unwrap_err();
        assert!(matches!(err, DiagError::UnsupportedFormat(_)));
    }

    #[test]
    fn zip_collection_is_detected() {
        let dir = collection_dir();
        let log = dir.path().join("app2.log");
        fs::write(&log, "INFO ok\n").unwrap();
        let collection = collect_system(&CollectionOptions {
            logs: vec![log],
            ..CollectionOptions::default()
        })
        .unwrap();
        let zip_path = dir.path().join("bundle.zip");
        write_collection(&collection, &zip_path, false).unwrap();
        let reader = diag_archive::open(&zip_path).unwrap();
        let registry = AdapterRegistry::new();
        let (bundle, detection) = registry.detect_and_parse(&*reader).unwrap();
        assert_eq!(detection.adapter_id, "diagharbor-collect");
        assert_eq!(bundle.metadata.adapter_id, "diagharbor-collect");
    }
}
