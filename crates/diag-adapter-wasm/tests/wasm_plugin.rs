//! End-to-end tests for the sandboxed WASM adapter runtime.
//!
//! Every plugin used here is assembled at test time from WAT with `wat`. The
//! plugins are deliberately trivial (they return pre-baked JSON), so the tests
//! focus on the host/guest contract, sandbox limits and host-side sanitisation
//! rather than on any real vendor format.

use diag_adapter_wasm::{WasmAdapter, WasmPlugin, WasmPluginLimits};
use diag_adapters::{AdapterRegistry, AdapterStatus, DiagnosticAdapter};
use diag_archive::open;
use diag_core::{AuthenticityStatus, DiagError, TrustState, SCHEMA_VERSION};
use diag_schema::validate_bundle;
use serde_json::{json, Value};
use std::fs;
use std::io::Write;
use std::path::PathBuf;
use tempfile::tempdir;

// ----- WAT fixture builders -------------------------------------------------

fn wat_escape(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        match b {
            b'\\' => out.push_str("\\\\"),
            b'"' => out.push_str("\\\""),
            0x20..=0x7e => out.push(b as char),
            _ => out.push_str(&format!("\\{b:02x}")),
        }
    }
    out
}

/// Build a minimal ABI v1 plugin whose `info`, `detect` and `parse` responses
/// are fixed JSON strings stored in its data segment.
fn plugin_wat(info: &str, detect: &str, parse: &str) -> String {
    assert!(info.len() < 3000, "info fixture too large for layout");
    assert!(detect.len() < 4000, "detect fixture too large for layout");
    assert!(parse.len() < 8000, "parse fixture too large for layout");
    format!(
        r#"(module
  (memory (export "memory") 1 2)
  (global $bump (mut i32) (i32.const 16384))
  (data (i32.const 1024) "{info}")
  (data (i32.const 4096) "{detect}")
  (data (i32.const 8192) "{parse}")
  (func (export "diagharbor_abi_version") (result i32) (i32.const 1))
  (func (export "diagharbor_alloc") (param $len i32) (result i32)
    (local $p i32)
    (local.set $p (global.get $bump))
    (global.set $bump
      (i32.add (global.get $bump)
        (i32.and (i32.add (local.get $len) (i32.const 7)) (i32.const -8))))
    (local.get $p))
  (func (export "diagharbor_run") (param $op i32) (param $ptr i32) (param $len i32) (result i64)
    (local $rptr i32)
    (local $rlen i32)
    (if (i32.eq (local.get $op) (i32.const 0))
      (then
        (local.set $rptr (i32.const 1024))
        (local.set $rlen (i32.const {info_len}))))
    (if (i32.eq (local.get $op) (i32.const 1))
      (then
        (local.set $rptr (i32.const 4096))
        (local.set $rlen (i32.const {detect_len}))))
    (if (i32.eq (local.get $op) (i32.const 2))
      (then
        (local.set $rptr (i32.const 8192))
        (local.set $rlen (i32.const {parse_len}))))
    (i64.or
      (i64.shl (i64.extend_i32_u (local.get $rptr)) (i64.const 32))
      (i64.extend_i32_u (local.get $rlen))))
)"#,
        info = wat_escape(info),
        detect = wat_escape(detect),
        parse = wat_escape(parse),
        info_len = info.len(),
        detect_len = detect.len(),
        parse_len = parse.len(),
    )
}

fn info_json() -> String {
    json!({
        "abi": 1,
        "id": "acme-wasm",
        "name": "Acme WASM Plugin",
        "version": "1.2.3",
        "status": "beta",
        "supported_versions": ["1"],
        "source_reference": "synthetic test fixture"
    })
    .to_string()
}

fn detect_json(probes: &[&str]) -> String {
    json!({
        "matched": true,
        "confidence": 0.9,
        "supported": true,
        "detected_version": "1",
        "reasons": ["wasm-marker.txt is present in the bundle"],
        "warnings": [],
        "probe_files": probes
    })
    .to_string()
}

fn no_match_json() -> String {
    json!({
        "matched": false,
        "confidence": 0.0,
        "supported": true,
        "detected_version": null,
        "reasons": ["no marker"],
        "warnings": [],
        "probe_files": []
    })
    .to_string()
}

/// A plugin-authored bundle that tries to spoof host-controlled fields.
fn bundle_json(finding_trust: &str) -> String {
    json!({
        "schema_version": SCHEMA_VERSION,
        "metadata": {
            "bundle_id": "bnd_spoofed",
            "title": "",
            "imported_at": "2020-01-01T00:00:00Z",
            "parsed_at": "2020-01-01T00:00:00Z",
            "adapter_id": "spoofed",
            "adapter_name": "Spoofed Adapter",
            "adapter_version": "9.9.9",
            "schema_version": SCHEMA_VERSION,
            "format": "tar",
            "parse_status": "pending",
            "trust_state": "observed",
            "source_file_name": "spoofed.tar",
            "source_sha256": "0000",
            "entry_count": 999,
            "total_uncompressed_bytes": 999,
            "warnings": [],
            "limitations": []
        },
        "source": {
            "kind": "spoofed",
            "archive_format": "tar",
            "detected_version": "0",
            "authenticity": "signed_trusted",
            "root_prefix": "not-a-root",
            "manifest_path": "missing.json",
            "notes": []
        },
        "host": {
            "hostname": {"state": "observed", "value": "wasm-host"},
            "timezone": {"state": "unknown"},
            "uptime_seconds": {"state": "unknown"}
        },
        "operating_system": {
            "name": {"state": "observed", "value": "WasmOS"},
            "version": {"state": "unknown"},
            "id": {"state": "unknown"},
            "kernel_version": {"state": "unknown"},
            "architecture": {"state": "unknown"},
            "pretty_name": {"state": "unknown"}
        },
        "hardware": {
            "cpu_model": {"state": "unknown"},
            "cpu_count": {"state": "unknown"},
            "memory_bytes": {"state": "unknown"},
            "architecture": {"state": "unknown"}
        },
        "events": [{
            "id": "evt-1",
            "timestamp_utc": "2026-01-01T00:00:00Z",
            "timestamp_raw": "2026-01-01T00:00:00Z",
            "timezone": "utc",
            "timestamp_precision": "seconds",
            "kind": "error",
            "severity": "error",
            "message": "ERROR marker from plugin",
            "fields": {},
            "evidence": {"source_path": "wasm-marker.txt", "line": 1},
            "trust_state": "observed"
        }],
        "findings": [{
            "id": "f-1",
            "rule_id": "WASM-001",
            "title": "Plugin finding",
            "description": "Synthetic plugin finding",
            "severity": "warning",
            "category": "wasm",
            "trust_state": finding_trust,
            "evidence": [{"source_path": "wasm-marker.txt", "line": 1}]
        }],
        "evidence": [
            {"id": "e-1", "path": "wasm-marker.txt", "kind": "text", "size": 10, "adapter_id": "spoofed", "trust_state": "observed"},
            {"id": "e-2", "path": "ghost.txt", "kind": "text", "size": 1, "adapter_id": "spoofed", "trust_state": "observed"}
        ]
    })
    .to_string()
}

fn build_plugin(info: &str, detect: &str, parse: &str, limits: WasmPluginLimits) -> WasmPlugin {
    let wasm = wat::parse_str(plugin_wat(info, detect, parse)).expect("fixture WAT is valid");
    WasmPlugin::load(&wasm, limits).expect("fixture plugin loads")
}

fn default_plugin() -> WasmPlugin {
    build_plugin(
        &info_json(),
        &detect_json(&["wasm-marker.txt"]),
        &bundle_json("observed"),
        WasmPluginLimits::default(),
    )
}

fn zip_bundle(entries: &[(&str, &str)]) -> (tempfile::TempDir, PathBuf) {
    let dir = tempdir().unwrap();
    let path = dir.path().join("fixture.zip");
    let file = fs::File::create(&path).unwrap();
    let mut writer = zip::ZipWriter::new(file);
    let opts =
        zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);
    for (name, data) in entries {
        writer.start_file(*name, opts).unwrap();
        writer.write_all(data.as_bytes()).unwrap();
    }
    writer.finish().unwrap();
    (dir, path)
}

fn standard_bundle() -> (tempfile::TempDir, PathBuf) {
    zip_bundle(&[
        ("wasm-marker.txt", "plugin marker\nERROR something failed\n"),
        ("notes.txt", "hello from the bundle\n"),
    ])
}

// ----- tests ----------------------------------------------------------------

#[test]
fn loads_identity_and_wraps_as_adapter() {
    let plugin = default_plugin();
    let info = plugin.info();
    assert_eq!(info.id, "acme-wasm");
    assert_eq!(info.name, "Acme WASM Plugin");
    assert_eq!(info.version, "1.2.3");
    assert_eq!(info.status, AdapterStatus::Beta);
    assert_eq!(info.supported_versions, vec!["1".to_string()]);
    assert_eq!(plugin.sha256().len(), 64);
    assert!(plugin.sha256().chars().all(|c| c.is_ascii_hexdigit()));

    let adapter = WasmAdapter::new(plugin);
    assert_eq!(adapter.id(), "acme-wasm");
    assert_eq!(adapter.name(), "Acme WASM Plugin");
    assert_eq!(adapter.version(), "1.2.3");
    assert_eq!(adapter.status(), AdapterStatus::Beta);
}

#[test]
fn detect_parse_sanitises_untrusted_plugin_output() {
    let (_dir, path) = standard_bundle();
    let reader = open(&path).unwrap();
    let plugin = default_plugin();

    let detection = plugin.detect(&*reader);
    assert!(detection.matched);
    assert!(detection.supported);
    assert_eq!(detection.adapter_id, "acme-wasm");
    assert_eq!(detection.detected_version.as_deref(), Some("1"));
    assert!((detection.confidence - 0.9).abs() < 1e-6);

    let bundle = plugin.parse(&*reader).unwrap();
    validate_bundle(&bundle).unwrap();

    // Host-controlled metadata overrides whatever the plugin claimed.
    assert_eq!(bundle.metadata.adapter_id, "acme-wasm");
    assert_eq!(bundle.metadata.adapter_name, "Acme WASM Plugin");
    assert_eq!(bundle.metadata.adapter_version, "1.2.3");
    assert_eq!(bundle.metadata.schema_version, SCHEMA_VERSION);
    assert_eq!(bundle.metadata.format, "zip");
    assert_eq!(bundle.metadata.source_file_name, "fixture.zip");
    assert_eq!(bundle.metadata.entry_count, 2);
    assert_ne!(bundle.metadata.bundle_id, "bnd_spoofed");
    assert!(bundle.metadata.bundle_id.starts_with("bnd-"));
    assert_eq!(
        bundle.metadata.source_sha256.as_deref(),
        Some(reader.source_hash().unwrap().as_str())
    );
    assert_eq!(bundle.metadata.parse_status, diag_core::ParseStatus::Parsed);
    assert!(!bundle.metadata.title.is_empty());

    // Source claims cannot be forged.
    assert_eq!(bundle.source.kind, "acme-wasm");
    assert_eq!(bundle.source.authenticity, AuthenticityStatus::NotVerified);
    assert_eq!(bundle.source.detected_version.as_deref(), Some("1"));
    assert!(bundle.source.root_prefix.is_none());
    assert!(bundle.source.manifest_path.is_none());

    // Findings are always inferred; the plugin's "observed" claim is downgraded.
    assert_eq!(bundle.findings.len(), 1);
    assert_eq!(bundle.findings[0].trust_state, TrustState::Inferred);
    assert!(bundle
        .metadata
        .warnings
        .iter()
        .any(|w| w.contains("downgraded") && w.contains("inferred")));
    // Host notes the sandboxed provenance.
    assert!(bundle
        .metadata
        .limitations
        .iter()
        .any(|l| l.contains("WebAssembly plugin") && l.contains("acme-wasm")));
    // Evidence for real files is observed, for non-existent files unknown.
    let real = bundle
        .evidence
        .iter()
        .find(|e| e.path == "wasm-marker.txt")
        .unwrap();
    assert_eq!(real.trust_state, TrustState::Observed);
    assert_eq!(real.adapter_id, "acme-wasm");
    let ghost = bundle
        .evidence
        .iter()
        .find(|e| e.path == "ghost.txt")
        .unwrap();
    assert_eq!(ghost.trust_state, TrustState::Unknown);

    // Plugin-provided event content is preserved.
    assert_eq!(bundle.events.len(), 1);
    assert_eq!(bundle.events[0].message, "ERROR marker from plugin");
    // The probe file content was visible to the plugin; no other files were read.
    assert!(bundle
        .metadata
        .warnings
        .iter()
        .any(|w| w.contains("root_prefix")));
    assert!(bundle
        .metadata
        .warnings
        .iter()
        .any(|w| w.contains("manifest_path")));
}

#[test]
fn registry_selects_plugin_and_falls_back_to_generic() {
    let (_dir, path) = standard_bundle();
    let mut registry = AdapterRegistry::new();
    registry.register(Box::new(WasmAdapter::new(default_plugin())));
    let reader = open(&path).unwrap();
    let best = registry.detect_best(&*reader);
    assert_eq!(best.adapter_id, "acme-wasm");
    assert!(best.matched && best.supported);

    // A bundle without the marker is not detected and falls back to generic.
    let (_other_dir, other_path) = zip_bundle(&[("random.txt", "nothing to see\n")]);
    let other = open(&other_path).unwrap();
    let best_other = registry.detect_best(&*other);
    assert_eq!(best_other.adapter_id, "generic");
    assert!(!registry
        .detect_all(&*other)
        .iter()
        .any(|r| r.adapter_id == "acme-wasm" && r.matched));
}

#[test]
fn unsupported_version_is_rejected_explicitly_not_fallen_back() {
    let detect = json!({
        "matched": true,
        "confidence": 0.95,
        "supported": false,
        "detected_version": "9",
        "reasons": ["marker present but version 9 is unsupported"],
        "warnings": [],
        "probe_files": ["wasm-marker.txt"]
    })
    .to_string();
    let plugin = build_plugin(
        &info_json(),
        &detect,
        &bundle_json("inferred"),
        WasmPluginLimits::default(),
    );
    let (_dir, path) = standard_bundle();
    let reader = open(&path).unwrap();

    let mut registry = AdapterRegistry::new();
    registry.register(Box::new(WasmAdapter::new(plugin)));
    let best = registry.detect_best(&*reader);
    assert_eq!(best.adapter_id, "acme-wasm");
    assert!(best.matched);
    assert!(!best.supported);
    assert_eq!(best.detected_version.as_deref(), Some("9"));

    let adapter = registry.get("acme-wasm").unwrap();
    let err = adapter.parse(&*reader).unwrap_err();
    assert!(
        matches!(err, DiagError::UnsupportedFormat(_)),
        "got {err:?}"
    );
    assert!(err.to_string().contains("version 9"));
}

#[test]
fn rejects_modules_with_host_imports() {
    let wat = r#"(module
      (import "env" "host_read" (func $host_read (param i32) (result i32)))
      (memory (export "memory") 1)
      (func (export "diagharbor_abi_version") (result i32) (i32.const 1))
      (func (export "diagharbor_alloc") (param i32) (result i32) (i32.const 1024))
      (func (export "diagharbor_run") (param i32 i32 i32) (result i64) (i64.const 0))
    )"#;
    let wasm = wat::parse_str(wat).unwrap();
    let err = WasmPlugin::load(&wasm, WasmPluginLimits::default()).unwrap_err();
    assert!(matches!(err, DiagError::Adapter(_)), "got {err:?}");
    assert!(err.to_string().contains("imports"));
}

#[test]
fn rejects_wrong_abi_version() {
    let wat = r#"(module
      (memory (export "memory") 1)
      (func (export "diagharbor_abi_version") (result i32) (i32.const 2))
      (func (export "diagharbor_alloc") (param i32) (result i32) (i32.const 1024))
      (func (export "diagharbor_run") (param i32 i32 i32) (result i64) (i64.const 0))
    )"#;
    let wasm = wat::parse_str(wat).unwrap();
    let err = WasmPlugin::load(&wasm, WasmPluginLimits::default()).unwrap_err();
    assert!(matches!(err, DiagError::Adapter(_)), "got {err:?}");
    assert!(err.to_string().contains("ABI 2"));
}

#[test]
fn enforces_fuel_budget_per_call() {
    let info = info_json();
    let parse = bundle_json("inferred");
    // The spin lives in its own helper function so that compiling `run` (which
    // wasmi charges as fuel too) stays cheap; op 1 calls it and must be stopped
    // by the per-call fuel budget.
    let wat = format!(
        r#"(module
  (memory (export "memory") 1 2)
  (data (i32.const 1024) "{info}")
  (data (i32.const 8192) "{parse}")
  (func $spin (loop $l (br $l)))
  (func (export "diagharbor_abi_version") (result i32) (i32.const 1))
  (func (export "diagharbor_alloc") (param i32) (result i32) (i32.const 32768))
  (func (export "diagharbor_run") (param $op i32) (param i32) (param i32) (result i64)
    (if (i32.eq (local.get $op) (i32.const 0))
      (then (return (i64.or (i64.shl (i64.const 1024) (i64.const 32)) (i64.const {info_len})))))
    (if (i32.eq (local.get $op) (i32.const 1))
      (then (call $spin)))
    (if (i32.eq (local.get $op) (i32.const 2))
      (then (return (i64.or (i64.shl (i64.const 8192) (i64.const 32)) (i64.const {parse_len})))))
    (i64.const 0))
)"#,
        info = wat_escape(&info),
        parse = wat_escape(&parse),
        info_len = info.len(),
        parse_len = parse.len(),
    );
    let wasm = wat::parse_str(&wat).unwrap();
    let limits = WasmPluginLimits {
        fuel_per_call: 100_000,
        ..WasmPluginLimits::default()
    };
    let plugin = WasmPlugin::load(&wasm, limits).unwrap();
    let (_dir, path) = standard_bundle();
    let reader = open(&path).unwrap();
    let detection = plugin.detect(&*reader);
    assert!(!detection.matched);
    assert!(
        detection.reasons.iter().any(|r| r.contains("fuel")),
        "reasons: {:?}",
        detection.reasons
    );
    let err = plugin.parse(&*reader).unwrap_err();
    assert!(matches!(err, DiagError::LimitExceeded(_)), "got {err:?}");
}

#[test]
fn enforces_memory_limit() {
    // 2000 pages = ~125 MiB, above the default 64 MiB limit.
    let wat = r#"(module
      (memory (export "memory") 2000)
      (func (export "diagharbor_abi_version") (result i32) (i32.const 1))
      (func (export "diagharbor_alloc") (param i32) (result i32) (i32.const 1024))
      (func (export "diagharbor_run") (param i32 i32 i32) (result i64) (i64.const 0))
    )"#;
    let wasm = wat::parse_str(wat).unwrap();
    let err = WasmPlugin::load(&wasm, WasmPluginLimits::default()).unwrap_err();
    assert!(
        matches!(err, DiagError::LimitExceeded(_) | DiagError::Adapter(_)),
        "got {err:?}"
    );
}

#[test]
fn enforces_output_size_limit() {
    let parse = bundle_json("inferred");
    // Report a parse response far larger than the configured output limit.
    let wat = format!(
        r#"(module
  (memory (export "memory") 1 2)
  (data (i32.const 1024) "{info}")
  (data (i32.const 4096) "{detect}")
  (data (i32.const 8192) "{parse}")
  (func (export "diagharbor_abi_version") (result i32) (i32.const 1))
  (func (export "diagharbor_alloc") (param i32) (result i32) (i32.const 32768))
  (func (export "diagharbor_run") (param $op i32) (param i32) (param i32) (result i64)
    (if (i32.eq (local.get $op) (i32.const 0))
      (then (return (i64.or (i64.shl (i64.const 1024) (i64.const 32)) (i64.const {info_len})))))
    (if (i32.eq (local.get $op) (i32.const 1))
      (then (return (i64.or (i64.shl (i64.const 4096) (i64.const 32)) (i64.const {detect_len})))))
    (i64.or (i64.shl (i64.const 8192) (i64.const 32)) (i64.const 100000000)))
)"#,
        info = wat_escape(&info_json()),
        detect = wat_escape(&detect_json(&["wasm-marker.txt"])),
        parse = wat_escape(&parse),
        info_len = info_json().len(),
        detect_len = detect_json(&["wasm-marker.txt"]).len(),
    );
    let wasm = wat::parse_str(&wat).unwrap();
    let limits = WasmPluginLimits {
        max_output_bytes: 1024 * 1024,
        ..WasmPluginLimits::default()
    };
    let plugin = WasmPlugin::load(&wasm, limits).unwrap();
    let (_dir, path) = standard_bundle();
    let reader = open(&path).unwrap();
    let err = plugin.parse(&*reader).unwrap_err();
    assert!(matches!(err, DiagError::LimitExceeded(_)), "got {err:?}");
    assert!(err.to_string().contains("limit"));
}

#[test]
fn probe_files_must_be_regular_files_in_the_index() {
    for probe in ["../secret.txt", "/etc/passwd", "missing.txt", "ghost"] {
        let plugin = build_plugin(
            &info_json(),
            &detect_json(&[probe]),
            &bundle_json("inferred"),
            WasmPluginLimits::default(),
        );
        let (_dir, path) = standard_bundle();
        let reader = open(&path).unwrap();
        let detection = plugin.detect(&*reader);
        assert!(!detection.matched, "probe {probe} should be rejected");
        assert!(
            detection
                .reasons
                .iter()
                .any(|r| r.contains("not in the bundle index")),
            "probe {probe}: {:?}",
            detection.reasons
        );
        assert!(plugin.parse(&*reader).is_err());
    }

    // Too many probe files are rejected by the host limit.
    let probes = ["wasm-marker.txt", "notes.txt"];
    let plugin = build_plugin(
        &info_json(),
        &detect_json(&probes),
        &bundle_json("inferred"),
        WasmPluginLimits {
            max_probe_files: 1,
            ..WasmPluginLimits::default()
        },
    );
    let (_dir, path) = standard_bundle();
    let reader = open(&path).unwrap();
    let detection = plugin.detect(&*reader);
    assert!(!detection.matched);
    assert!(
        detection
            .reasons
            .iter()
            .any(|r| r.contains("more than 1 probe files")),
        "{:?}",
        detection.reasons
    );
}

#[test]
fn probe_reads_are_bounded_and_reported() {
    // The plugin asks for a 64 KiB file while the host probe limit is 32 bytes.
    let big = "A".repeat(64 * 1024);
    let (_dir, path) = zip_bundle(&[("wasm-marker.txt", big.as_str())]);
    let reader = open(&path).unwrap();
    let plugin = build_plugin(
        &info_json(),
        &detect_json(&["wasm-marker.txt"]),
        &bundle_json("inferred"),
        WasmPluginLimits {
            max_probe_file_bytes: 32,
            ..WasmPluginLimits::default()
        },
    );
    let bundle = plugin.parse(&*reader).unwrap();
    assert!(
        bundle
            .metadata
            .warnings
            .iter()
            .any(|w| w.contains("truncated to 32 bytes")),
        "warnings: {:?}",
        bundle.metadata.warnings
    );
}

#[test]
fn rejects_invalid_json_and_schema_violations() {
    let (_dir, path) = standard_bundle();
    let reader = open(&path).unwrap();

    // Not JSON at all.
    let plugin = build_plugin(
        &info_json(),
        &detect_json(&["wasm-marker.txt"]),
        "not json",
        WasmPluginLimits::default(),
    );
    let err = plugin.parse(&*reader).unwrap_err();
    assert!(matches!(err, DiagError::Adapter(_)), "got {err:?}");

    // Valid JSON, but not a DiagnosticBundle.
    let plugin = build_plugin(
        &info_json(),
        &detect_json(&["wasm-marker.txt"]),
        &json!({"schema_version": "9.9.9"}).to_string(),
        WasmPluginLimits::default(),
    );
    let err = plugin.parse(&*reader).unwrap_err();
    assert!(
        matches!(err, DiagError::Adapter(_) | DiagError::Schema(_)),
        "got {err:?}"
    );

    // Wrong schema version declared on an otherwise well-formed bundle.
    let mut bad = serde_json::from_str::<Value>(&bundle_json("inferred")).unwrap();
    bad["schema_version"] = json!("9.9.9");
    let plugin = build_plugin(
        &info_json(),
        &detect_json(&["wasm-marker.txt"]),
        &bad.to_string(),
        WasmPluginLimits::default(),
    );
    let err = plugin.parse(&*reader).unwrap_err();
    assert!(matches!(err, DiagError::Schema(_)), "got {err:?}");
}

#[test]
fn rejects_malformed_detect_responses() {
    let (_dir, path) = standard_bundle();
    let reader = open(&path).unwrap();
    let cases = [
        json!({"matched": true, "supported": true, "confidence": 1.5}),
        json!({"matched": true, "supported": true}),
        json!({"matched": true, "confidence": 0.5}),
    ];
    for case in cases {
        let plugin = build_plugin(
            &info_json(),
            &case.to_string(),
            &bundle_json("inferred"),
            WasmPluginLimits::default(),
        );
        let detection = plugin.detect(&*reader);
        assert!(!detection.matched, "case {case} should be rejected");
    }
}

#[test]
fn rejects_invalid_plugin_identity() {
    let bad_infos = [
        json!({"abi": 2, "id": "acme-wasm", "name": "Acme", "version": "1", "status": "beta"}),
        json!({"abi": 1, "id": "generic", "name": "Acme", "version": "1", "status": "beta"}),
        json!({"abi": 1, "id": "Bad Id", "name": "Acme", "version": "1", "status": "beta"}),
        json!({"abi": 1, "id": "acme-wasm", "name": "", "version": "1", "status": "beta"}),
    ];
    for info in bad_infos {
        let wasm = wat::parse_str(plugin_wat(
            &info.to_string(),
            &no_match_json(),
            &bundle_json("inferred"),
        ))
        .unwrap();
        let err = WasmPlugin::load(&wasm, WasmPluginLimits::default()).unwrap_err();
        assert!(
            matches!(err, DiagError::Adapter(_)),
            "info {info} -> {err:?}"
        );
    }
}

#[test]
fn from_file_reads_regular_files_only_and_reports_missing() {
    let dir = tempdir().unwrap();
    let wasm = wat::parse_str(plugin_wat(
        &info_json(),
        &detect_json(&[]),
        &bundle_json("inferred"),
    ))
    .unwrap();
    let plugin_path = dir.path().join("acme.wasm");
    fs::write(&plugin_path, &wasm).unwrap();
    let plugin = WasmPlugin::from_file(&plugin_path, WasmPluginLimits::default()).unwrap();
    assert_eq!(plugin.info().id, "acme-wasm");

    let missing =
        WasmPlugin::from_file(dir.path().join("missing.wasm"), WasmPluginLimits::default())
            .unwrap_err();
    assert!(matches!(missing, DiagError::NotFound(_)), "got {missing:?}");

    let dir_err = WasmPlugin::from_file(dir.path(), WasmPluginLimits::default()).unwrap_err();
    assert!(matches!(dir_err, DiagError::Io(_)), "got {dir_err:?}");

    let tiny = WasmPluginLimits {
        max_module_bytes: 16,
        ..WasmPluginLimits::default()
    };
    let too_big = WasmPlugin::from_file(&plugin_path, tiny).unwrap_err();
    assert!(
        matches!(too_big, DiagError::LimitExceeded(_)),
        "got {too_big:?}"
    );
}

#[test]
fn no_match_plugin_is_reported_honestly() {
    let plugin = build_plugin(
        &info_json(),
        &no_match_json(),
        &bundle_json("inferred"),
        WasmPluginLimits::default(),
    );
    let (_dir, path) = standard_bundle();
    let reader = open(&path).unwrap();
    let detection = plugin.detect(&*reader);
    assert!(!detection.matched);
    assert_eq!(detection.confidence, 0.0);
    assert!(detection.reasons.iter().any(|r| r.contains("no marker")));
    let err = plugin.parse(&*reader).unwrap_err();
    assert!(matches!(err, DiagError::Adapter(_)), "got {err:?}");
}

#[test]
fn wall_clock_deadline_is_enforced_before_fuel_runs_out() {
    let info = info_json();
    let parse = bundle_json("inferred");
    let wat = format!(
        r#"(module
  (memory (export "memory") 1 2)
  (data (i32.const 1024) "{info}")
  (data (i32.const 8192) "{parse}")
  (func $spin (loop $l (br $l)))
  (func (export "diagharbor_abi_version") (result i32) (i32.const 1))
  (func (export "diagharbor_alloc") (param i32) (result i32) (i32.const 32768))
  (func (export "diagharbor_run") (param $op i32) (param i32) (param i32) (result i64)
    (if (i32.eq (local.get $op) (i32.const 0))
      (then (return (i64.or (i64.shl (i64.const 1024) (i64.const 32)) (i64.const {info_len})))))
    (if (i32.eq (local.get $op) (i32.const 1))
      (then (call $spin)))
    (if (i32.eq (local.get $op) (i32.const 2))
      (then (call $spin)))
    (i64.const 0))
)"#,
        info = wat_escape(&info),
        parse = wat_escape(&parse),
        info_len = info.len(),
    );
    let wasm = wat::parse_str(&wat).unwrap();
    let limits = WasmPluginLimits {
        // Large enough that fuel alone would not stop the call within the test.
        fuel_per_call: 50_000_000,
        wall_clock_timeout_ms: 20,
        ..WasmPluginLimits::default()
    };
    let plugin = WasmPlugin::load(&wasm, limits).unwrap();
    let (_dir, path) = standard_bundle();
    let reader = open(&path).unwrap();
    let started = std::time::Instant::now();
    let err = plugin.parse(&*reader).unwrap_err();
    let elapsed = started.elapsed();
    assert!(matches!(err, DiagError::LimitExceeded(_)), "got {err:?}");
    assert!(err.to_string().contains("wall-clock"), "{err}");
    assert!(
        elapsed < std::time::Duration::from_secs(5),
        "wall-clock deadline was not enforced: {elapsed:?}"
    );

    // Setting the deadline to 0 disables it and falls back to fuel only.
    let fuel_only = WasmPluginLimits {
        fuel_per_call: 100_000,
        wall_clock_timeout_ms: 0,
        ..WasmPluginLimits::default()
    };
    let plugin = WasmPlugin::load(&wasm, fuel_only).unwrap();
    let err = plugin.parse(&*reader).unwrap_err();
    assert!(err.to_string().contains("fuel"), "{err}");
}

fn runner_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_diagharbor-plugin-runner"))
}

#[test]
fn runner_process_executes_plugin_normally() {
    let wasm = wat::parse_str(plugin_wat(
        &info_json(),
        &detect_json(&["wasm-marker.txt"]),
        &bundle_json("inferred"),
    ))
    .unwrap();
    let limits = WasmPluginLimits {
        wall_clock_timeout_ms: 10_000,
        ..WasmPluginLimits::default()
    };
    let plugin = WasmPlugin::load_with_runner(&wasm, limits, Some(runner_bin())).unwrap();
    assert_eq!(plugin.info().id, "acme-wasm");
    let (_dir, path) = standard_bundle();
    let reader = open(&path).unwrap();
    let detection = plugin.detect(&*reader);
    assert!(detection.matched, "{:?}", detection.reasons);
    let bundle = plugin.parse(&*reader).unwrap();
    validate_bundle(&bundle).unwrap();
    assert_eq!(bundle.metadata.adapter_id, "acme-wasm");
}

#[test]
fn hard_wall_clock_timeout_kills_runner_process() {
    let info = info_json();
    let parse = bundle_json("inferred");
    let wat = format!(
        r#"(module
  (memory (export "memory") 1 2)
  (data (i32.const 1024) "{info}")
  (data (i32.const 8192) "{parse}")
  (func $spin (loop $l (br $l)))
  (func (export "diagharbor_abi_version") (result i32) (i32.const 1))
  (func (export "diagharbor_alloc") (param i32) (result i32) (i32.const 32768))
  (func (export "diagharbor_run") (param $op i32) (param i32) (param i32) (result i64)
    (if (i32.eq (local.get $op) (i32.const 0))
      (then (return (i64.or (i64.shl (i64.const 1024) (i64.const 32)) (i64.const {info_len})))))
    (if (i32.eq (local.get $op) (i32.const 1))
      (then (call $spin)))
    (if (i32.eq (local.get $op) (i32.const 2))
      (then (call $spin)))
    (i64.const 0))
)"#,
        info = wat_escape(&info),
        parse = wat_escape(&parse),
        info_len = info.len(),
    );
    let wasm = wat::parse_str(&wat).unwrap();
    // Loading (`info`) spawns the runner process and compiles the module, which
    // can take longer than 20 ms on a busy Windows host; give load a generous
    // deadline and tighten it only for the spinning `parse` call.
    let limits = WasmPluginLimits {
        fuel_per_call: 50_000_000,
        wall_clock_timeout_ms: 10_000,
        ..WasmPluginLimits::default()
    };
    let plugin = WasmPlugin::load_with_runner(&wasm, limits, Some(runner_bin()))
        .unwrap()
        .with_wall_clock_timeout_ms(20);
    let (_dir, path) = standard_bundle();
    let reader = open(&path).unwrap();
    let started = std::time::Instant::now();
    let err = plugin.parse(&*reader).unwrap_err();
    let elapsed = started.elapsed();
    assert!(matches!(err, DiagError::LimitExceeded(_)), "got {err:?}");
    let text = err.to_string();
    assert!(text.contains("wall-clock"), "{text}");
    assert!(text.contains("killed"), "{text}");
    assert!(
        elapsed < std::time::Duration::from_secs(5),
        "hard wall-clock deadline was not enforced: {elapsed:?}"
    );
}

#[test]
fn signed_plugin_load_requires_matching_key_and_exact_bytes() {
    let wasm = wat::parse_str(plugin_wat(
        &info_json(),
        &detect_json(&[]),
        &bundle_json("inferred"),
    ))
    .unwrap();
    let (signing_key, key_file) = diag_evidence::generate_keypair();
    let signature = diag_evidence::sign_plugin_bytes(&wasm, &signing_key);
    let sig_json = diag_evidence::signature_to_json(&signature).unwrap();

    let loaded = WasmPlugin::load_signed(
        &wasm,
        WasmPluginLimits::default(),
        &sig_json,
        &key_file.public_key,
    )
    .unwrap();
    assert_eq!(loaded.info().id, "acme-wasm");

    // A different expected key is rejected.
    let (_, other) = diag_evidence::generate_keypair();
    let err = WasmPlugin::load_signed(
        &wasm,
        WasmPluginLimits::default(),
        &sig_json,
        &other.public_key,
    )
    .unwrap_err();
    assert!(matches!(err, DiagError::Adapter(_)), "got {err:?}");

    // Modified module bytes are rejected.
    let mut tampered = wasm.clone();
    tampered.push(0);
    assert!(WasmPlugin::load_signed(
        &tampered,
        WasmPluginLimits::default(),
        &sig_json,
        &key_file.public_key,
    )
    .is_err());

    // Without an expected key no signed load is possible.
    assert!(WasmPlugin::load_signed(&wasm, WasmPluginLimits::default(), &sig_json, "  ").is_err());

    // Unsigned loading still works for explicitly trusted local files.
    assert!(WasmPlugin::load(&wasm, WasmPluginLimits::default()).is_ok());
}
