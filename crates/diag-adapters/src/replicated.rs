//! Adapter for Replicated Troubleshoot support bundles (`support-bundle` tar.gz).
//!
//! Verified against `replicatedhq/troubleshoot` source:
//! - `pkg/constants/constants.go` defines `version.yaml`, `analysis.json`,
//!   `cluster-resources/...`, `host-collectors/...` and `execution-data/`.
//! - `pkg/supportbundle/supportbundle.go` writes `version.yaml`,
//!   `metadata/user.json`, `analysis.json` and `execution-data/summary.txt`.
//! - `pkg/collect/cluster_info.go` writes `cluster-info/cluster_version.json`.
//! - `pkg/collect/cluster_resources.go` writes pod JSON and pod logs under
//!   `cluster-resources/pods/...`.
//! - `pkg/collect/support_bundle_metadata.go` writes `metadata/cluster.json`.
//!
//! The adapter structures Kubernetes version and pod/container status. Other
//! collected resources remain raw evidence. Upstream `analysis.json` outcomes are
//! not copied into DiagHarbor findings because their schema is analyzer-specific.

use crate::common::{
    self, candidate_roots, dir_exists, find_file, read_small, read_text_small, rel_path,
    DEFAULT_MAX_EVENTS_PER_LOG, DEFAULT_MAX_LOG_BYTES, DEFAULT_MAX_TOTAL_EVENTS,
    MAX_MANIFEST_BYTES,
};
use crate::{AdapterStatus, DetectionResult, DiagnosticAdapter};
use diag_archive::{ArchiveReader, EntryKind};
use diag_core::{
    ContainerRecord, DiagResult, DiagnosticBundle, EvidenceRef, Fact, RuntimeComponent,
};

#[derive(Debug, Clone, Copy)]
pub struct ReplicatedAdapter;

const VERSION_FILE: &str = "version.yaml";
const MARKER_DIRS: [&str; 5] = [
    "cluster-resources",
    "cluster-info",
    "host-collectors",
    "metadata",
    "execution-data",
];
const MARKER_FILES: [&str; 2] = ["analysis.json", "metadata/user.json"];

struct ReplicatedRoot {
    prefix: Option<String>,
    confidence: f32,
    markers: Vec<String>,
}

fn detect_root(source: &dyn ArchiveReader) -> Option<ReplicatedRoot> {
    let mut best: Option<ReplicatedRoot> = None;
    for prefix in candidate_roots(source) {
        let p = if prefix.is_empty() {
            None
        } else {
            Some(prefix.as_str())
        };
        if find_file(source, p, VERSION_FILE).is_none() {
            continue;
        }
        let mut markers = vec![VERSION_FILE.to_string()];
        for dir in MARKER_DIRS {
            if dir_exists(source, p, dir) {
                markers.push(format!("{dir}/"));
            }
        }
        for file in MARKER_FILES {
            if find_file(source, p, file).is_some() && !markers.iter().any(|m| m.as_str() == file) {
                // metadata/user.json is already covered by metadata/; avoid duplicates.
                if file == "metadata/user.json" && markers.iter().any(|m| m == "metadata/") {
                    continue;
                }
                markers.push(file.to_string());
            }
        }
        if markers.len() < 2 {
            // version.yaml alone is not enough evidence of a Troubleshoot bundle.
            continue;
        }
        let mut confidence = 0.84 + 0.02 * markers.len() as f32;
        if p.is_none() {
            confidence += 0.04;
        }
        let candidate = ReplicatedRoot {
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

fn parse_version_text(text: &str) -> Option<String> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return None;
    }
    let candidate = match serde_yaml::from_str::<serde_json::Value>(trimmed) {
        Ok(serde_json::Value::String(s)) => s.trim().to_string(),
        Ok(serde_json::Value::Object(map)) => map
            .get("version")
            .and_then(|v| v.as_str())
            .map(|s| s.trim().to_string())
            .unwrap_or_default(),
        _ => trimmed
            .lines()
            .next()
            .unwrap_or("")
            .trim()
            .trim_matches('"')
            .to_string(),
    };
    if candidate.is_empty() || candidate.len() > 128 {
        None
    } else {
        Some(candidate)
    }
}

fn detect_version(source: &dyn ArchiveReader, prefix: Option<&str>) -> Option<String> {
    let path = find_file(source, prefix, VERSION_FILE)?;
    let text = read_text_small(source, &path, 64 * 1024)?;
    parse_version_text(&text)
}

impl DiagnosticAdapter for ReplicatedAdapter {
    fn id(&self) -> &'static str {
        "replicated"
    }

    fn name(&self) -> &'static str {
        "Replicated Troubleshoot"
    }

    fn status(&self) -> AdapterStatus {
        AdapterStatus::Stable
    }

    fn detect(&self, source: &dyn ArchiveReader) -> DetectionResult {
        match detect_root(source) {
            Some(root) => DetectionResult {
                adapter_id: self.id().to_string(),
                adapter_name: self.name().to_string(),
                matched: true,
                confidence: root.confidence,
                detected_version: detect_version(source, root.prefix.as_deref()),
                supported: true,
                status: self.status(),
                reasons: root.markers,
                warnings: Vec::new(),
            },
            None => DetectionResult::no_match(
                self.id(),
                self.name(),
                self.status(),
                "requires version.yaml plus at least one Troubleshoot collector directory or metadata file",
            ),
        }
    }

    fn parse(&self, source: &dyn ArchiveReader) -> DiagResult<DiagnosticBundle> {
        let root = detect_root(source).ok_or_else(|| {
            diag_core::DiagError::Adapter("Troubleshoot support bundle structure not found".into())
        })?;
        let prefix = root.prefix.as_deref();
        let version = detect_version(source, prefix);
        let mut bundle = common::base_bundle(
            source,
            self.id(),
            self.name(),
            self.version(),
            "replicated",
            prefix,
        )?;
        bundle.source.detected_version = version.clone();
        if let Some(p) = find_file(source, prefix, VERSION_FILE) {
            bundle.source.manifest_path = Some(p);
        }
        bundle.source.notes.push(format!(
            "detected Troubleshoot layout: {}",
            root.markers.join(", ")
        ));
        bundle.source.notes.push(
            "Troubleshoot analysis.json is preserved as raw evidence; upstream analyzer outcomes are not imported as DiagHarbor findings.".into(),
        );

        for rel in ["metadata/user.json", "metadata/cluster.json"] {
            if let Some(path) = find_file(source, prefix, rel) {
                if let Some(bytes) = read_small(source, &path, MAX_MANIFEST_BYTES) {
                    let note = match serde_json::from_slice::<serde_json::Value>(&bytes) {
                        Ok(_) => format!("{rel} present ({} bytes, valid JSON); values are not copied into the IR", bytes.len()),
                        Err(e) => format!("{rel} present ({} bytes) but is not valid JSON: {e}", bytes.len()),
                    };
                    bundle.source.notes.push(note);
                }
            }
        }
        if let Some(path) = find_file(source, prefix, "analysis.json") {
            if let Some(bytes) = read_small(source, &path, MAX_MANIFEST_BYTES) {
                let valid = serde_json::from_slice::<serde_json::Value>(&bytes).is_ok();
                bundle.source.notes.push(format!(
                    "analysis.json present ({} bytes, {})",
                    bytes.len(),
                    if valid {
                        "valid JSON"
                    } else {
                        "not valid JSON"
                    }
                ));
            }
        }

        common::apply_common_system_files(source, &mut bundle, prefix);
        parse_cluster_version(source, &mut bundle, prefix);
        parse_pods(source, &mut bundle, prefix);

        common::collect_logs(
            source,
            &mut bundle,
            prefix,
            DEFAULT_MAX_LOG_BYTES,
            DEFAULT_MAX_EVENTS_PER_LOG,
            DEFAULT_MAX_TOTAL_EVENTS,
        );

        bundle.metadata.limitations.push(
            "Only cluster-info/cluster_version.json and pod JSON under cluster-resources/pods/ are structured. Other cluster resources, host collectors and custom collectors remain raw evidence.".into(),
        );
        bundle.metadata.limitations.push(
            "Redaction performed by Troubleshoot is a producer claim and is not independently verified by DiagHarbor.".into(),
        );
        common::finalize_status(&mut bundle);
        Ok(bundle)
    }
}

fn parse_cluster_version(
    source: &dyn ArchiveReader,
    bundle: &mut DiagnosticBundle,
    prefix: Option<&str>,
) {
    let Some(path) = find_file(source, prefix, "cluster-info/cluster_version.json") else {
        return;
    };
    let Some(bytes) = read_small(source, &path, MAX_MANIFEST_BYTES) else {
        return;
    };
    let Ok(value) = serde_json::from_slice::<serde_json::Value>(&bytes) else {
        bundle.metadata.warnings.push(format!(
            "{path} is not valid JSON; Kubernetes version not extracted"
        ));
        return;
    };
    // Upstream ClusterVersion: { "info": <k8s version.Info>, "string": "v1.30.0" }.
    let version = value
        .get("string")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .or_else(|| {
            value
                .get("info")
                .and_then(|i| i.get("gitVersion"))
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
        })
        .map(str::to_string);
    if let Some(v) = version {
        bundle.runtime.push(RuntimeComponent {
            name: "kubernetes".into(),
            kind: "orchestrator".into(),
            version: Fact::observed(v),
            evidence: Some(EvidenceRef::file(path)),
        });
    }
}

fn parse_pods(source: &dyn ArchiveReader, bundle: &mut DiagnosticBundle, prefix: Option<&str>) {
    const MAX_POD_FILES: usize = 500;
    const MAX_CONTAINERS: usize = 5_000;
    let pod_prefix = match prefix {
        Some(p) => format!("{p}/cluster-resources/pods/"),
        None => "cluster-resources/pods/".to_string(),
    };
    let mut files: Vec<String> = source
        .entries()
        .iter()
        .filter(|e| e.kind == EntryKind::File)
        .filter(|e| e.path.starts_with(&pod_prefix))
        .filter_map(|e| {
            let rel = rel_path(&e.path, prefix)?;
            let rest = rel.strip_prefix("cluster-resources/pods/")?;
            if rest.starts_with("logs/")
                || rest.contains("/logs/")
                || !rest.to_ascii_lowercase().ends_with(".json")
            {
                return None;
            }
            Some(e.path.clone())
        })
        .collect();
    files.sort();
    files.truncate(MAX_POD_FILES);

    for path in files {
        if bundle.containers.len() >= MAX_CONTAINERS {
            bundle.metadata.warnings.push(format!(
                "container cap ({MAX_CONTAINERS}) reached; remaining pod JSON files were not parsed"
            ));
            break;
        }
        let Some(bytes) = read_small(source, &path, 16 * 1024 * 1024) else {
            continue;
        };
        let Ok(value) = serde_json::from_slice::<serde_json::Value>(&bytes) else {
            bundle
                .metadata
                .warnings
                .push(format!("{path} is not valid JSON; skipped pod parsing"));
            continue;
        };
        let pods: Vec<&serde_json::Value> =
            if let Some(items) = value.get("items").and_then(|v| v.as_array()) {
                items.iter().collect()
            } else if value.get("metadata").is_some() && value.get("status").is_some() {
                vec![&value]
            } else {
                Vec::new()
            };
        for pod in pods {
            extract_pod_containers(pod, &path, &mut bundle.containers);
        }
    }
}

fn extract_pod_containers(pod: &serde_json::Value, path: &str, out: &mut Vec<ContainerRecord>) {
    let pod_name = pod
        .pointer("/metadata/name")
        .and_then(|v| v.as_str())
        .unwrap_or("unknown-pod");
    let namespace = pod
        .pointer("/metadata/namespace")
        .and_then(|v| v.as_str())
        .map(str::to_string);
    let phase = pod
        .pointer("/status/phase")
        .and_then(|v| v.as_str())
        .unwrap_or("Unknown");

    // Map statuses by container name.
    let mut statuses: Vec<(String, String)> = Vec::new();
    for key in ["/status/containerStatuses", "/status/initContainerStatuses"] {
        if let Some(arr) = pod.pointer(key).and_then(|v| v.as_array()) {
            for cs in arr {
                let name = cs.get("name").and_then(|v| v.as_str()).unwrap_or("unknown");
                let state = describe_container_state(cs);
                statuses.push((name.to_string(), state));
            }
        }
    }

    let mut specs: Vec<(String, Option<String>)> = Vec::new();
    for key in ["/spec/containers", "/spec/initContainers"] {
        if let Some(arr) = pod.pointer(key).and_then(|v| v.as_array()) {
            for c in arr {
                let name = c
                    .get("name")
                    .and_then(|v| v.as_str())
                    .unwrap_or("unknown")
                    .to_string();
                let image = c.get("image").and_then(|v| v.as_str()).map(str::to_string);
                specs.push((name, image));
            }
        }
    }
    if specs.is_empty() {
        for (name, _) in &statuses {
            specs.push((name.clone(), None));
        }
    }

    for (name, image) in specs {
        if out.len() >= 5_000 {
            break;
        }
        let state = statuses
            .iter()
            .find(|(n, _)| n == &name)
            .map(|(_, s)| s.clone())
            .unwrap_or_else(|| format!("Pod phase: {phase}"));
        out.push(ContainerRecord {
            name: format!("{pod_name}/{name}"),
            image,
            state: Fact::observed(state),
            runtime: Some("kubernetes".into()),
            namespace: namespace.clone(),
            evidence: EvidenceRef {
                source_path: path.to_string(),
                line: None,
                column: None,
                byte_offset: None,
                note: Some(format!("pod {pod_name}, container {name}")),
            },
        });
    }
}

fn describe_container_state(cs: &serde_json::Value) -> String {
    let Some(state) = cs.get("state") else {
        return "Unknown".into();
    };
    if let Some(running) = state.get("running") {
        let _ = running;
        return "Running".into();
    }
    if let Some(waiting) = state.get("waiting") {
        let reason = waiting
            .get("reason")
            .and_then(|v| v.as_str())
            .unwrap_or("Waiting");
        return format!("Waiting: {reason}");
    }
    if let Some(terminated) = state.get("terminated") {
        let reason = terminated
            .get("reason")
            .and_then(|v| v.as_str())
            .unwrap_or("Terminated");
        return match terminated.get("exitCode").and_then(|v| v.as_i64()) {
            Some(code) => format!("Terminated: {reason} (exit {code})"),
            None => format!("Terminated: {reason}"),
        };
    }
    "Unknown".into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::AdapterRegistry;
    use std::fs;
    use tempfile::tempdir;

    fn fixture() -> tempfile::TempDir {
        let dir = tempdir().unwrap();
        fs::create_dir_all(dir.path().join("cluster-info")).unwrap();
        fs::create_dir_all(dir.path().join("cluster-resources/pods/logs/default/api-0")).unwrap();
        fs::create_dir_all(dir.path().join("metadata")).unwrap();
        fs::write(dir.path().join("version.yaml"), "v0.100.0\n").unwrap();
        fs::write(
            dir.path().join("cluster-info/cluster_version.json"),
            r#"{"info":{"gitVersion":"v1.30.2"},"string":"v1.30.2"}"#,
        )
        .unwrap();
        fs::write(
            dir.path().join("cluster-resources/pods/default.json"),
            r#"{"kind":"PodList","items":[{"metadata":{"name":"api-0","namespace":"default"},"spec":{"containers":[{"name":"api","image":"example/api:1.2"}]},"status":{"phase":"Running","containerStatuses":[{"name":"api","state":{"waiting":{"reason":"CrashLoopBackOff"}}}]}}]}"#,
        )
        .unwrap();
        fs::write(
            dir.path()
                .join("cluster-resources/pods/logs/default/api-0/api.log"),
            "2025-01-01T00:00:00Z ERROR crashed\n",
        )
        .unwrap();
        fs::write(
            dir.path().join("metadata/user.json"),
            r#"{"ticketID":"DEMO-1"}"#,
        )
        .unwrap();
        fs::write(dir.path().join("analysis.json"), "[]").unwrap();
        dir
    }

    #[test]
    fn detects_and_parses_troubleshoot_layout() {
        let dir = fixture();
        let reader = diag_archive::open(dir.path()).unwrap();
        let registry = AdapterRegistry::new();
        let best = registry.detect_best(&*reader);
        assert_eq!(best.adapter_id, "replicated");
        assert_eq!(best.detected_version.as_deref(), Some("v0.100.0"));
        let (bundle, _) = registry.detect_and_parse(&*reader).unwrap();
        assert_eq!(bundle.runtime.len(), 1);
        assert_eq!(
            bundle.runtime[0].version.value().map(String::as_str),
            Some("v1.30.2")
        );
        assert_eq!(bundle.containers.len(), 1);
        assert_eq!(bundle.containers[0].name, "api-0/api");
        assert_eq!(
            bundle.containers[0].state.value().map(String::as_str),
            Some("Waiting: CrashLoopBackOff")
        );
        assert_eq!(bundle.containers[0].namespace.as_deref(), Some("default"));
        assert_eq!(bundle.events.len(), 1);
    }

    #[test]
    fn version_yaml_alone_is_not_enough() {
        let dir = tempdir().unwrap();
        fs::write(dir.path().join("version.yaml"), "v1.0.0\n").unwrap();
        let reader = diag_archive::open(dir.path()).unwrap();
        assert!(!ReplicatedAdapter.detect(&*reader).matched);
    }

    #[test]
    fn version_parser_handles_scalar_and_mapping() {
        assert_eq!(
            parse_version_text("v0.100.0\n").as_deref(),
            Some("v0.100.0")
        );
        assert_eq!(
            parse_version_text("version: 1.2.3\n").as_deref(),
            Some("1.2.3")
        );
    }
}
