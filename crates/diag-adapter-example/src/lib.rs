//! Reference adapter for the DiagHarbor Adapter SDK.
//!
//! This crate implements a complete, independent adapter for a **synthetic**
//! upstream format called the *AcmeDiag capsule*. It exists to demonstrate the
//! SDK contract end to end and is intentionally **not** registered in the
//! default registry used by the CLI or desktop app.
//!
//! # The toy AcmeDiag capsule format (version 1)
//!
//! A capsule is an archive (or directory) containing a manifest named
//! `acme-diag.json` at the archive root or inside a single top-level directory:
//!
//! ```json
//! {
//!   "format": "acmediag-capsule",
//!   "format_version": 1,
//!   "collected_at": "2026-01-15T08:00:00Z",
//!   "host": { "hostname": "acme-web-01" },
//!   "os": { "name": "AcmeOS", "version": "4.2", "kernel": "6.1.0-acme" },
//!   "logs": { "app": "logs/app.log" }
//! }
//! ```
//!
//! Detection matches on the manifest's `format` marker and structure — never on
//! filenames alone. Versions other than `1` are structurally recognised but
//! reported as unsupported so the registry rejects them explicitly instead of
//! guessing.
//!
//! # Registering an adapter
//!
//! ```no_run
//! use diag_adapter_example::AcmeDiagAdapter;
//! use diag_adapters::AdapterRegistry;
//!
//! let mut registry = AdapterRegistry::new();
//! registry.register(Box::new(AcmeDiagAdapter));
//! ```

use chrono::{DateTime, Utc};
use diag_adapters::common::{
    self, candidate_roots, find_file, read_small, read_text_small, DEFAULT_MAX_EVENTS_PER_LOG,
    DEFAULT_MAX_LOG_BYTES, DEFAULT_MAX_TOTAL_EVENTS, MAX_MANIFEST_BYTES,
};
use diag_adapters::{AdapterStatus, DetectionResult, DiagnosticAdapter};
use diag_archive::ArchiveReader;
use diag_core::{
    short_id, DiagError, DiagResult, DiagnosticBundle, DiagnosticFinding, Fact, Severity,
    TrustState,
};
use serde::Deserialize;

/// The manifest file name defined by the AcmeDiag capsule format.
pub const MANIFEST_NAME: &str = "acme-diag.json";
/// The `format` marker value required for a manifest to be recognised.
pub const FORMAT_MARKER: &str = "acmediag-capsule";
/// The only capsule version this adapter implements.
pub const SUPPORTED_CAPSULE_VERSION: u64 = 1;

/// AcmeDiag capsule adapter (reference implementation).
#[derive(Debug, Clone, Copy)]
pub struct AcmeDiagAdapter;

#[derive(Debug, Deserialize)]
struct AcmeManifest {
    format: String,
    format_version: u64,
    #[serde(default)]
    collected_at: Option<String>,
    #[serde(default)]
    host: AcmeHost,
    #[serde(default)]
    os: AcmeOs,
    #[serde(default)]
    logs: AcmeLogs,
}

#[derive(Debug, Default, Deserialize)]
struct AcmeHost {
    #[serde(default)]
    hostname: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
struct AcmeOs {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    version: Option<String>,
    #[serde(default)]
    kernel: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
struct AcmeLogs {
    #[serde(default)]
    app: Option<String>,
}

struct AcmeRoot {
    prefix: Option<String>,
    manifest_path: String,
    manifest: AcmeManifest,
}

/// Locate and parse a plausible AcmeDiag manifest. Cheap and bounded: at most a
/// handful of candidate roots and a 4 MiB manifest cap.
fn detect_root(source: &dyn ArchiveReader) -> Option<AcmeRoot> {
    for prefix in candidate_roots(source) {
        let p = if prefix.is_empty() {
            None
        } else {
            Some(prefix.as_str())
        };
        let Some(manifest_path) = find_file(source, p, MANIFEST_NAME) else {
            continue;
        };
        let Some(bytes) = read_small(source, &manifest_path, MAX_MANIFEST_BYTES) else {
            continue;
        };
        let Ok(value) = serde_json::from_slice::<serde_json::Value>(&bytes) else {
            continue;
        };
        // Content-based marker: the format string and version must both be
        // present with the right JSON types.
        let marker_ok = value.get("format").and_then(|v| v.as_str()) == Some(FORMAT_MARKER);
        let version_ok = value
            .get("format_version")
            .and_then(|v| v.as_u64())
            .is_some();
        if !marker_ok || !version_ok {
            continue;
        }
        let Ok(manifest) = serde_json::from_value::<AcmeManifest>(value) else {
            continue;
        };
        return Some(AcmeRoot {
            prefix: p.map(str::to_string),
            manifest_path,
            manifest,
        });
    }
    None
}

impl DiagnosticAdapter for AcmeDiagAdapter {
    fn id(&self) -> &'static str {
        "acmediag"
    }

    fn name(&self) -> &'static str {
        "AcmeDiag Capsule"
    }

    fn status(&self) -> AdapterStatus {
        AdapterStatus::Stable
    }

    fn detect(&self, source: &dyn ArchiveReader) -> DetectionResult {
        match detect_root(source) {
            Some(root) => {
                let version = root.manifest.format_version;
                let supported = version == SUPPORTED_CAPSULE_VERSION;
                let mut reasons = vec![
                    format!("{MANIFEST_NAME} declares format = {FORMAT_MARKER}"),
                    format!("format_version = {version}"),
                ];
                if !supported {
                    reasons.push(format!(
                        "unsupported AcmeDiag format_version {version}; this adapter supports {SUPPORTED_CAPSULE_VERSION}"
                    ));
                }
                DetectionResult {
                    adapter_id: self.id().to_string(),
                    adapter_name: self.name().to_string(),
                    matched: true,
                    confidence: 0.95,
                    detected_version: Some(version.to_string()),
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
                &format!(
                    "requires {MANIFEST_NAME} with format = {FORMAT_MARKER} and an integer format_version"
                ),
            ),
        }
    }

    fn parse(&self, source: &dyn ArchiveReader) -> DiagResult<DiagnosticBundle> {
        let root = detect_root(source).ok_or_else(|| {
            DiagError::Adapter(format!("AcmeDiag manifest {MANIFEST_NAME} not found"))
        })?;
        if root.manifest.format_version != SUPPORTED_CAPSULE_VERSION {
            return Err(DiagError::UnsupportedFormat(format!(
                "AcmeDiag format_version {} is not supported (supported: {})",
                root.manifest.format_version, SUPPORTED_CAPSULE_VERSION
            )));
        }
        // Defensive re-check: `parse` may be called directly without `detect`.
        if root.manifest.format != FORMAT_MARKER {
            return Err(DiagError::Adapter(format!(
                "{MANIFEST_NAME} format is '{}', expected '{FORMAT_MARKER}'",
                root.manifest.format
            )));
        }
        let prefix = root.prefix.as_deref();
        let mut bundle = common::base_bundle(
            source,
            self.id(),
            self.name(),
            self.version(),
            "acmediag",
            prefix,
        )?;
        bundle.source.detected_version = Some(root.manifest.format_version.to_string());
        bundle.source.manifest_path = Some(root.manifest_path.clone());

        if let Some(collected) = &root.manifest.collected_at {
            match DateTime::parse_from_rfc3339(collected) {
                Ok(dt) => bundle.metadata.collected_at = Some(dt.with_timezone(&Utc)),
                Err(_) => bundle.metadata.warnings.push(format!(
                    "{MANIFEST_NAME} collected_at is not RFC 3339: {collected}"
                )),
            }
        }

        // Manifest values are declared by the capsule producer. They are stored
        // as Observed *of the manifest* with the manifest as provenance; fields
        // the manifest omits stay Unknown and are never inferred from names.
        if let Some(hostname) = non_empty(root.manifest.host.hostname.as_deref()) {
            bundle.host.hostname = Fact::observed(hostname.to_string());
        }
        if let Some(name) = non_empty(root.manifest.os.name.as_deref()) {
            bundle.operating_system.name = Fact::observed(name.to_string());
        }
        if let Some(version) = non_empty(root.manifest.os.version.as_deref()) {
            bundle.operating_system.version = Fact::observed(version.to_string());
        }
        if let Some(kernel) = non_empty(root.manifest.os.kernel.as_deref()) {
            bundle.operating_system.kernel_version = Fact::observed(kernel.to_string());
        }
        match (
            non_empty(root.manifest.os.name.as_deref()),
            non_empty(root.manifest.os.version.as_deref()),
        ) {
            (Some(name), Some(version)) => {
                bundle.operating_system.pretty_name = Fact::inferred(format!("{name} {version}"));
            }
            (Some(name), None) => {
                bundle.operating_system.pretty_name = Fact::observed(name.to_string());
            }
            _ => {}
        }

        // The manifest points at an application log. It is read through the
        // archive reader like any other evidence — never executed.
        if let Some(rel_log) = non_empty(root.manifest.logs.app.as_deref()) {
            let log_path = match prefix {
                Some(p) => format!("{p}/{}", rel_log.trim_start_matches('/')),
                None => rel_log.trim_start_matches('/').to_string(),
            };
            if source.entry(&log_path).is_some() {
                bundle
                    .source
                    .notes
                    .push(format!("application log declared by manifest: {log_path}"));
            } else {
                bundle.metadata.warnings.push(format!(
                    "manifest declares logs.app = {rel_log} but no such entry exists in the bundle"
                ));
            }
        }

        common::collect_logs(
            source,
            &mut bundle,
            prefix,
            DEFAULT_MAX_LOG_BYTES,
            DEFAULT_MAX_EVENTS_PER_LOG,
            DEFAULT_MAX_TOTAL_EVENTS,
        );

        // Deterministic rule: surface error-level events as an Inferred finding
        // that points back at the first error's evidence location.
        if let Some(first_error) = bundle
            .events
            .iter()
            .find(|e| matches!(e.severity, Severity::Error | Severity::Critical))
        {
            let error_count = bundle
                .events
                .iter()
                .filter(|e| matches!(e.severity, Severity::Error | Severity::Critical))
                .count();
            bundle.findings.push(DiagnosticFinding {
                id: short_id(
                    "fnd",
                    format!("acmediag:error:{}", first_error.evidence.source_path).as_bytes(),
                ),
                rule_id: "ACME-001".into(),
                title: format!("{error_count} error-level log event(s) recorded in the capsule"),
                description: format!(
                    "The AcmeDiag capsule contains {error_count} event(s) parsed with error or critical severity. The first occurs at {}:{}. This is a rule-based signal and not a proven root cause.",
                    first_error.evidence.source_path,
                    first_error.evidence.line.unwrap_or(0)
                ),
                severity: Severity::Warning,
                category: "logs".into(),
                trust_state: TrustState::Inferred,
                evidence: vec![first_error.evidence.clone()],
                recommendation: Some(
                    "Open the referenced log location and review the surrounding events in the Timeline."
                        .into(),
                ),
            });
        }

        bundle.metadata.limitations.push(
            "AcmeDiag capsules are declared by their producer; manifest values are not independently authenticated."
                .into(),
        );
        common::finalize_status(&mut bundle);
        Ok(bundle)
    }
}

fn non_empty(value: Option<&str>) -> Option<&str> {
    value.map(str::trim).filter(|s| !s.is_empty())
}

/// Convenience helper used by tests and docs: read a small text entry through
/// the adapter's manifest root, or `None` when it is absent.
pub fn read_declared_log(source: &dyn ArchiveReader, rel_path: &str) -> Option<String> {
    let root = detect_root(source)?;
    let full = match root.prefix.as_deref() {
        Some(p) => format!("{p}/{}", rel_path.trim_start_matches('/')),
        None => rel_path.trim_start_matches('/').to_string(),
    };
    read_text_small(source, &full, 64 * 1024)
}

/// Expose the manifest's `format` marker for documentation tests.
pub fn format_marker() -> &'static str {
    FORMAT_MARKER
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manifest_marker_is_stable() {
        assert_eq!(format_marker(), "acmediag-capsule");
        assert_eq!(SUPPORTED_CAPSULE_VERSION, 1);
        assert_eq!(AcmeDiagAdapter.id(), "acmediag");
        assert_eq!(AcmeDiagAdapter.status(), AdapterStatus::Stable);
    }
}
