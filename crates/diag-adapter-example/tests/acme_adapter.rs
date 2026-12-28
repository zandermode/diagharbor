//! Integration tests for the reference AcmeDiag adapter.
//!
//! These tests exercise the Adapter SDK contract: content-based detection,
//! explicit rejection of unsupported versions, provenance-preserving parsing,
//! Inferred findings, and registration into an `AdapterRegistry`.

use diag_adapter_example::{AcmeDiagAdapter, SUPPORTED_CAPSULE_VERSION};
use diag_adapters::{AdapterRegistry, AdapterStatus, DiagnosticAdapter};
use diag_core::{DiagError, ParseStatus, TrustState};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

fn write_zip(path: &Path, entries: &[(&str, &[u8])]) -> PathBuf {
    let file = fs::File::create(path).unwrap();
    let mut writer = zip::ZipWriter::new(file);
    let opts =
        zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);
    for (name, data) in entries {
        writer.start_file(*name, opts).unwrap();
        writer.write_all(data).unwrap();
    }
    writer.finish().unwrap();
    path.to_path_buf()
}

fn manifest(version: u64) -> String {
    format!(
        r#"{{
  "format": "acmediag-capsule",
  "format_version": {version},
  "collected_at": "2026-01-15T08:00:00Z",
  "host": {{ "hostname": "acme-web-01" }},
  "os": {{ "name": "AcmeOS", "version": "4.2", "kernel": "6.1.0-acme" }},
  "logs": {{ "app": "logs/app.log" }}
}}"#
    )
}

fn capsule_zip(dir: &Path, name: &str, version: u64) -> PathBuf {
    let manifest = manifest(version);
    let log = concat!(
        "2026-01-15T08:00:00Z INFO  acme starting up\n",
        "2026-01-15T08:00:05Z ERROR acme worker failed to bind port 8080\n",
        "2026-01-15T08:00:06Z WARN  acme retrying\n"
    );
    write_zip(
        &dir.join(name),
        &[
            ("acme-diag.json", manifest.as_bytes()),
            ("logs/app.log", log.as_bytes()),
        ],
    )
}

#[test]
fn detects_and_parses_capsule_from_zip() {
    let dir = tempfile::tempdir().unwrap();
    let path = capsule_zip(dir.path(), "capsule.zip", SUPPORTED_CAPSULE_VERSION);
    let reader = diag_archive::open(&path).unwrap();

    let adapter = AcmeDiagAdapter;
    let detection = adapter.detect(&*reader);
    assert!(detection.matched);
    assert!(detection.supported);
    assert_eq!(detection.adapter_id, "acmediag");
    assert_eq!(detection.detected_version.as_deref(), Some("1"));
    assert!(detection.confidence > 0.9);

    let bundle = adapter.parse(&*reader).unwrap();
    assert_eq!(bundle.metadata.adapter_id, "acmediag");
    assert_eq!(bundle.metadata.parse_status, ParseStatus::Parsed);
    assert_eq!(
        bundle.host.hostname.value().map(String::as_str),
        Some("acme-web-01")
    );
    assert_eq!(
        bundle.operating_system.name.value().map(String::as_str),
        Some("AcmeOS")
    );
    assert_eq!(
        bundle
            .operating_system
            .kernel_version
            .value()
            .map(String::as_str),
        Some("6.1.0-acme")
    );
    // Pretty name is explicitly marked Inferred, not Observed.
    assert_eq!(
        bundle
            .operating_system
            .pretty_name
            .value()
            .map(String::as_str),
        Some("AcmeOS 4.2")
    );
    assert_eq!(
        bundle.source.manifest_path.as_deref(),
        Some("acme-diag.json")
    );
    // Unknown fields stay Unknown instead of being guessed.
    assert!(bundle.hardware.cpu_count.value().is_none());

    assert_eq!(bundle.events.len(), 3);
    assert!(bundle.events.iter().all(|e| e.timestamp_utc.is_some()));

    // Finding is Inferred and points at the first error event's evidence.
    let finding = bundle
        .findings
        .iter()
        .find(|f| f.rule_id == "ACME-001")
        .expect("ACME-001 finding");
    assert_eq!(finding.trust_state, TrustState::Inferred);
    assert_eq!(finding.evidence.len(), 1);
    assert_eq!(finding.evidence[0].source_path, "logs/app.log");
    assert_eq!(finding.evidence[0].line, Some(2));
}

#[test]
fn rejects_unsupported_capsule_version_explicitly() {
    let dir = tempfile::tempdir().unwrap();
    let path = capsule_zip(dir.path(), "capsule-v2.zip", 2);
    let reader = diag_archive::open(&path).unwrap();

    let adapter = AcmeDiagAdapter;
    let detection = adapter.detect(&*reader);
    assert!(detection.matched);
    assert!(!detection.supported);
    assert_eq!(detection.detected_version.as_deref(), Some("2"));
    assert!(detection
        .reasons
        .iter()
        .any(|r| r.contains("unsupported AcmeDiag format_version 2")));

    match adapter.parse(&*reader) {
        Err(DiagError::UnsupportedFormat(msg)) => {
            assert!(msg.contains("format_version 2"));
        }
        other => panic!("expected UnsupportedFormat, got {other:?}"),
    }
}

#[test]
fn ignores_unrelated_json_without_marker() {
    let dir = tempfile::tempdir().unwrap();
    let path = write_zip(
        &dir.path().join("other.zip"),
        &[(
            "acme-diag.json",
            br#"{"format":"something-else","format_version":1}"#,
        )],
    );
    let reader = diag_archive::open(&path).unwrap();
    let adapter = AcmeDiagAdapter;
    let detection = adapter.detect(&*reader);
    assert!(!detection.matched);
    assert!(matches!(
        adapter.parse(&*reader),
        Err(DiagError::Adapter(_))
    ));
}

#[test]
fn registry_prefers_registered_adapter_and_keeps_generic_fallback() {
    let dir = tempfile::tempdir().unwrap();
    let capsule = capsule_zip(dir.path(), "capsule.zip", SUPPORTED_CAPSULE_VERSION);
    let unrelated = write_zip(
        &dir.path().join("plain.zip"),
        &[("notes/readme.txt", b"hello")],
    );

    let mut registry = AdapterRegistry::new();
    registry.register(Box::new(AcmeDiagAdapter));
    // Registered adapter sits before the generic fallback.
    let ids: Vec<&str> = registry.adapters().iter().map(|a| a.id()).collect();
    let acme_pos = ids.iter().position(|id| *id == "acmediag").unwrap();
    let generic_pos = ids.iter().position(|id| *id == "generic").unwrap();
    assert!(acme_pos < generic_pos);
    assert_eq!(ids.last(), Some(&"generic"));

    let reader = diag_archive::open(&capsule).unwrap();
    let (bundle, detection) = registry.detect_and_parse(&*reader).unwrap();
    assert_eq!(detection.adapter_id, "acmediag");
    assert_eq!(bundle.metadata.adapter_id, "acmediag");

    // Unrecognised archives still fall back to Generic Archive.
    let plain_reader = diag_archive::open(&unrelated).unwrap();
    let (plain_bundle, plain_detection) = registry.detect_and_parse(&*plain_reader).unwrap();
    assert_eq!(plain_detection.adapter_id, "generic");
    assert_eq!(plain_bundle.metadata.adapter_id, "generic");

    // Unsupported version is rejected by the registry, not silently downgraded.
    let v2 = capsule_zip(dir.path(), "capsule-v2.zip", 2);
    let v2_reader = diag_archive::open(&v2).unwrap();
    match registry.detect_and_parse(&*v2_reader) {
        Err(DiagError::UnsupportedFormat(msg)) => assert!(msg.contains("version 2")),
        other => panic!("expected UnsupportedFormat, got {other:?}"),
    }
}

#[test]
fn parses_capsule_from_directory_with_single_root_prefix() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("acme-capsule-2026");
    fs::create_dir_all(root.join("logs")).unwrap();
    fs::write(
        root.join("acme-diag.json"),
        manifest(SUPPORTED_CAPSULE_VERSION),
    )
    .unwrap();
    fs::write(
        root.join("logs/app.log"),
        "2026-01-15T08:00:00Z INFO  nothing wrong here\n",
    )
    .unwrap();

    let reader = diag_archive::open(dir.path()).unwrap();
    let adapter = AcmeDiagAdapter;
    let detection = adapter.detect(&*reader);
    assert!(detection.matched && detection.supported);

    let bundle = adapter.parse(&*reader).unwrap();
    assert_eq!(
        bundle.host.hostname.value().map(String::as_str),
        Some("acme-web-01")
    );
    assert_eq!(
        bundle.source.root_prefix.as_deref(),
        Some("acme-capsule-2026")
    );
    assert_eq!(bundle.events.len(), 1);
    // No error events -> no ACME-001 finding.
    assert!(!bundle.findings.iter().any(|f| f.rule_id == "ACME-001"));
    assert_eq!(adapter.status(), AdapterStatus::Stable);
}
