//! Example WebAssembly adapter plugin for DiagHarbor (ABI v1).
//!
//! Implements a synthetic toy format — **Acme WASM capsule**, version 1 — on
//! top of [`diag_plugin_sdk`]. The capsule is an archive containing a single
//! JSON document `acme-wasm.json` at the archive root:
//!
//! ```json
//! {
//!   "format": "acme-wasm-capsule",
//!   "format_version": 1,
//!   "hostname": "web-01",
//!   "component": "acme-agent",
//!   "error": "connection refused"
//! }
//! ```
//!
//! Build the plugin module for the host runtime with:
//!
//! ```text
//! rustup target add wasm32-unknown-unknown
//! cargo build -p diag-plugin-example --target wasm32-unknown-unknown --release
//! diag-harbor --plugin target/wasm32-unknown-unknown/release/diag_plugin_example.wasm adapters
//! ```
//!
//! The same logic can be exercised on the host target through
//! [`diag_plugin_sdk::handle_request`] (see the tests below).

use diag_plugin_sdk::{
    DetectRequest, DetectResponse, InfoResponse, ParseRequest, Plugin, PluginStatus,
};
use serde_json::{json, Value};

/// Marker file at the archive root.
pub const CAPSULE_FILE: &str = "acme-wasm.json";
/// `format` marker value inside the capsule file.
pub const CAPSULE_FORMAT: &str = "acme-wasm-capsule";
/// Supported capsule format version.
pub const SUPPORTED_FORMAT_VERSION: u64 = 1;
/// Unified Diagnostic IR schema version written into the returned bundle.
pub const IR_SCHEMA_VERSION: &str = "1.0.0";

/// The example plugin.
#[derive(Debug, Default, Clone, Copy)]
pub struct AcmeWasmPlugin;

fn unknown() -> Value {
    json!({ "state": "unknown" })
}

fn observed(value: impl Into<Value>) -> Value {
    json!({ "state": "observed", "value": value.into() })
}

impl Plugin for AcmeWasmPlugin {
    fn info(&self) -> InfoResponse {
        InfoResponse::new("acme-wasm", "Acme WASM Capsule", env!("CARGO_PKG_VERSION"))
            .with_status(PluginStatus::Beta)
            .with_supported_versions(&["1"])
            .with_source_reference("synthetic example format (crates/diag-plugin-example)")
    }

    fn detect(&self, request: &DetectRequest) -> DetectResponse {
        match request.find_ending_with(CAPSULE_FILE) {
            Some(entry) if entry.path == CAPSULE_FILE => DetectResponse::matched(0.9, true, None)
                .with_reason("acme-wasm.json found at the archive root")
                .with_probe(CAPSULE_FILE),
            Some(entry) => DetectResponse::no_match(&format!(
                "{} found at '{}' but only an archive-root capsule is supported",
                CAPSULE_FILE, entry.path
            )),
            None => DetectResponse::no_match("acme-wasm.json not present"),
        }
    }

    fn parse(&self, request: &ParseRequest) -> Result<Value, String> {
        let content = request
            .content(CAPSULE_FILE)
            .ok_or_else(|| format!("{CAPSULE_FILE} was not provided as a probe file"))?;
        if content.truncated {
            return Err(format!("{CAPSULE_FILE} was truncated by the host"));
        }
        let doc: Value = serde_json::from_str(&content.text)
            .map_err(|e| format!("{CAPSULE_FILE} is not valid JSON: {e}"))?;
        if doc.get("format").and_then(Value::as_str) != Some(CAPSULE_FORMAT) {
            return Err(format!(
                "{CAPSULE_FILE} is not an {CAPSULE_FORMAT} document"
            ));
        }
        let version = doc
            .get("format_version")
            .and_then(Value::as_u64)
            .ok_or_else(|| "format_version is missing or not an integer".to_string())?;
        if version != SUPPORTED_FORMAT_VERSION {
            return Err(format!(
                "unsupported capsule format_version {version} (this plugin supports {SUPPORTED_FORMAT_VERSION})"
            ));
        }
        let hostname = doc
            .get("hostname")
            .and_then(Value::as_str)
            .map(str::to_string);
        let component = doc
            .get("component")
            .and_then(Value::as_str)
            .unwrap_or("acme-agent")
            .to_string();
        let error_text = doc.get("error").and_then(Value::as_str).map(str::to_string);

        let mut findings = Vec::new();
        if let Some(error) = &error_text {
            findings.push(json!({
                "id": "acme-wasm-001",
                "rule_id": "ACME-WASM-001",
                "title": "Acme agent reported an error",
                "description": format!("The capsule records an error from {component}: {error}"),
                "severity": "error",
                "category": "application",
                "trust_state": "inferred",
                "evidence": [{ "source_path": CAPSULE_FILE, "note": "error field" }],
                "recommendation": "Check the acme-agent service logs on the host for the same timeframe."
            }));
        }

        let hostname_fact = match &hostname {
            Some(h) => observed(h.clone()),
            None => unknown(),
        };

        // Identity fields (bundle_id, adapter_*, imported_at, source_sha256, ...)
        // are overwritten by the host after schema validation.
        Ok(json!({
            "schema_version": IR_SCHEMA_VERSION,
            "metadata": {
                "bundle_id": "pending",
                "title": format!("Acme WASM capsule ({component})"),
                "imported_at": "1970-01-01T00:00:00Z",
                "parsed_at": "1970-01-01T00:00:00Z",
                "adapter_id": "acme-wasm",
                "adapter_name": "Acme WASM Capsule",
                "adapter_version": env!("CARGO_PKG_VERSION"),
                "schema_version": IR_SCHEMA_VERSION,
                "format": CAPSULE_FORMAT,
                "parse_status": "parsed",
                "trust_state": "observed",
                "source_file_name": CAPSULE_FILE,
                "entry_count": 1,
                "total_uncompressed_bytes": content.text.len(),
                "warnings": [],
                "limitations": [
                    "example plugin: only acme-wasm.json at the archive root is read"
                ]
            },
            "source": {
                "kind": "acme-wasm",
                "archive_format": "zip",
                "detected_version": version.to_string(),
                "authenticity": "not_verified",
                "manifest_path": CAPSULE_FILE,
                "notes": []
            },
            "host": {
                "hostname": hostname_fact,
                "timezone": unknown(),
                "uptime_seconds": unknown()
            },
            "operating_system": {
                "name": unknown(),
                "version": unknown(),
                "id": unknown(),
                "kernel_version": unknown(),
                "architecture": unknown(),
                "pretty_name": unknown()
            },
            "hardware": {
                "cpu_model": unknown(),
                "cpu_count": unknown(),
                "memory_bytes": unknown(),
                "architecture": unknown()
            },
            "runtime": [],
            "packages": [],
            "services": [],
            "containers": [],
            "processes": [],
            "network": {
                "hostname": hostname_fact,
                "interfaces": [],
                "dns_servers": [],
                "listening_ports": []
            },
            "files": [],
            "logs": [],
            "events": [],
            "findings": findings,
            "evidence": []
        }))
    }
}

// On wasm32 this emits the ABI exports (`diagharbor_abi_version`,
// `diagharbor_alloc`, `diagharbor_run`); on other targets it expands to nothing.
diag_plugin_sdk::export_plugin!(AcmeWasmPlugin);

#[cfg(test)]
mod tests {
    use super::*;
    use diag_plugin_sdk::{handle_request, OP_DETECT, OP_INFO, OP_PARSE};

    fn detect(files: &[(&str, &str)]) -> Value {
        let req = json!({
            "abi": 1,
            "op": "detect",
            "index_truncated": false,
            "files": files
                .iter()
                .map(|(path, kind)| json!({"path": path, "size": 10, "kind": kind}))
                .collect::<Vec<_>>()
        });
        let out = handle_request(&AcmeWasmPlugin, OP_DETECT, req.to_string().as_bytes());
        serde_json::from_slice(&out).unwrap()
    }

    fn parse(capsule: &str) -> Value {
        let req = json!({
            "abi": 1,
            "op": "parse",
            "index_truncated": false,
            "files": [{"path": CAPSULE_FILE, "size": capsule.len(), "kind": "file"}],
            "contents": [{"path": CAPSULE_FILE, "text": capsule, "truncated": false}]
        });
        let out = handle_request(&AcmeWasmPlugin, OP_PARSE, req.to_string().as_bytes());
        serde_json::from_slice(&out).unwrap()
    }

    #[test]
    fn info_identifies_the_plugin() {
        let out = handle_request(&AcmeWasmPlugin, OP_INFO, b"");
        let v: Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(v["abi"], 1);
        assert_eq!(v["id"], "acme-wasm");
        assert_eq!(v["status"], "beta");
        assert_eq!(v["supported_versions"][0], "1");
    }

    #[test]
    fn detects_only_root_capsule_file() {
        let hit = detect(&[(CAPSULE_FILE, "file")]);
        assert_eq!(hit["matched"], true);
        assert_eq_confidence(&hit);
        assert_eq!(hit["probe_files"][0], CAPSULE_FILE);

        let nested = detect(&[("wrapper/acme-wasm.json", "file")]);
        assert_eq!(nested["matched"], false);

        let dir = detect(&[(CAPSULE_FILE, "directory")]);
        assert_eq!(dir["matched"], false);
    }

    fn assert_eq_confidence(v: &Value) {
        let c = v["confidence"].as_f64().unwrap();
        assert!((0.0..=1.0).contains(&c), "confidence {c} out of range");
    }

    #[test]
    fn parse_builds_schema_valid_bundle() {
        let capsule = json!({
            "format": CAPSULE_FORMAT,
            "format_version": 1,
            "hostname": "web-01",
            "component": "acme-agent",
            "error": "connection refused"
        })
        .to_string();
        let value = parse(&capsule);
        // The plugin's JSON deserializes into the IR and validates against the
        // bundled JSON Schema before the host overwrites identity fields.
        let bundle: diag_core::DiagnosticBundle = serde_json::from_value(value.clone()).unwrap();
        assert_eq!(
            bundle.host.hostname.value().map(String::as_str),
            Some("web-01")
        );
        assert_eq!(bundle.findings.len(), 1);
        assert_eq!(bundle.findings[0].rule_id, "ACME-WASM-001");
        assert_eq!(
            bundle.findings[0].trust_state,
            diag_core::TrustState::Inferred
        );
        diag_schema::validate_bundle(&bundle).unwrap();
    }

    #[test]
    fn parse_without_error_has_no_findings() {
        let capsule = json!({"format": CAPSULE_FORMAT, "format_version": 1}).to_string();
        let value = parse(&capsule);
        assert!(value["findings"].as_array().unwrap().is_empty());
        assert_eq!(value["host"]["hostname"]["state"], "unknown");
        let bundle: diag_core::DiagnosticBundle = serde_json::from_value(value).unwrap();
        diag_schema::validate_bundle(&bundle).unwrap();
    }

    #[test]
    fn parse_rejects_bad_documents() {
        let v = parse(&json!({"format": CAPSULE_FORMAT, "format_version": 2}).to_string());
        assert!(v["error"]
            .as_str()
            .unwrap()
            .contains("unsupported capsule format_version 2"));

        let v = parse(&json!({"format": "other", "format_version": 1}).to_string());
        assert!(v["error"]
            .as_str()
            .unwrap()
            .contains("not an acme-wasm-capsule"));

        let v = parse("not json");
        assert!(v["error"].as_str().unwrap().contains("not valid JSON"));
    }
}
