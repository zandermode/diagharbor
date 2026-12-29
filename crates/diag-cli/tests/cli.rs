//! Integration tests for the `diag-harbor` binary: commands, JSON output,
//! stable error codes, exit codes, overwrite protection and default redaction.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use tempfile::tempdir;

const BIN: &str = env!("CARGO_BIN_EXE_diag-harbor");
const SECRET: &str = "supersecret123";
const API_KEY: &str = "AKIAIOSFODNN7EXAMPLE";
const XSS: &str = "<script>alert(\"xss\")</script>";

fn run(args: &[&str]) -> Output {
    Command::new(BIN)
        .args(args)
        .output()
        .expect("failed to execute diag-harbor")
}

fn run_with_env(args: &[&str], envs: &[(&str, &str)]) -> Output {
    let mut cmd = Command::new(BIN);
    cmd.args(args);
    for (k, v) in envs {
        cmd.env(k, v);
    }
    cmd.output().expect("failed to execute diag-harbor")
}

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

fn code(out: &Output) -> i32 {
    out.status.code().expect("process exited with a code")
}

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

fn before_log() -> Vec<u8> {
    format!(
        concat!(
            "2025-01-01T10:00:00Z INFO service started\n",
            "2025-01-01T10:00:01Z ERROR database connection refused\n",
            "2025-01-01T10:00:02Z WARN retrying\n",
            "2025-01-01T10:00:03Z ERROR login failed password={} api_key={}\n",
            "2025-01-01 10:00:04 ERROR naive timestamp error\n",
            "2025-01-01T10:00:05Z ERROR markup {}\n",
        ),
        SECRET, API_KEY, XSS
    )
    .into_bytes()
}

fn before_bundle(dir: &Path) -> PathBuf {
    write_zip(
        &dir.join("before.zip"),
        &[
            (
                "etc/os-release",
                b"NAME=\"Demo Linux\"\nID=demo\nVERSION_ID=\"1.0\"\n",
            ),
            ("var/log/app.log", &before_log()),
            ("etc/app.conf", b"listen_port=8080\n"),
        ],
    )
}

fn after_bundle(dir: &Path) -> PathBuf {
    write_zip(
        &dir.join("after.zip"),
        &[
            (
                "etc/os-release",
                b"NAME=\"Demo Linux\"\nID=demo\nVERSION_ID=\"1.0\"\n",
            ),
            (
                "var/log/app.log",
                b"2025-01-01T10:00:00Z INFO service started\n2025-01-01T10:00:06Z INFO recovered\n",
            ),
            ("etc/app.conf", b"listen_port=9090\n"),
            ("etc/new.conf", b"feature=on\n"),
        ],
    )
}

fn parse_json_stdout(out: &Output) -> serde_json::Value {
    let text = stdout(out);
    serde_json::from_str(&text).unwrap_or_else(|e| {
        panic!(
            "stdout is not valid JSON: {e}\n--- stdout ---\n{text}\n--- stderr ---\n{}",
            stderr(out)
        )
    })
}

fn parse_json_stderr(out: &Output) -> serde_json::Value {
    let text = stderr(out);
    serde_json::from_str(&text).unwrap_or_else(|e| {
        panic!(
            "stderr is not valid JSON: {e}\n--- stderr ---\n{text}\n--- stdout ---\n{}",
            stdout(out)
        )
    })
}

#[test]
fn version_help_and_adapters() {
    let out = run(&["--version"]);
    assert_eq!(code(&out), 0);
    assert!(stdout(&out).contains("diag-harbor"));
    assert!(stdout(&out).contains(env!("CARGO_PKG_VERSION")));

    let out = run(&["--help"]);
    assert_eq!(code(&out), 0);
    let help = stdout(&out);
    for cmd in [
        "inspect",
        "files",
        "search",
        "timeline",
        "diff",
        "manifest",
        "verify",
        "export",
        "collect",
        "spec",
        "schema",
        "plugin-verify",
        "adapters",
    ] {
        assert!(help.contains(cmd), "help missing subcommand {cmd}");
    }

    let out = run(&["adapters"]);
    assert_eq!(code(&out), 0);
    for id in [
        "sosreport",
        "supportconfig",
        "replicated",
        "devdiag",
        "repropack",
        "diagharbor-collect",
        "generic",
    ] {
        assert!(stdout(&out).contains(id));
    }

    let out = run(&["adapters", "--json"]);
    assert_eq!(code(&out), 0);
    let v = parse_json_stdout(&out);
    let ids: Vec<&str> = v["adapters"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| a["id"].as_str().unwrap())
        .collect();
    assert_eq!(
        ids,
        vec![
            "sosreport",
            "supportconfig",
            "replicated",
            "devdiag",
            "repropack",
            "diagharbor-collect",
            "generic"
        ]
    );
    assert!(v["adapters"]
        .as_array()
        .unwrap()
        .iter()
        .all(|a| { matches!(a["status"].as_str(), Some("stable" | "beta" | "pending")) }));
    let generic = v["adapters"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["id"] == "generic")
        .unwrap();
    assert_eq!(generic["status"], "stable");
}

#[test]
fn collect_creates_redacted_collection_and_inspects() {
    let dir = tempdir().unwrap();
    let log = dir.path().join("app.log");
    fs::write(
        &log,
        format!(
            "2025-01-01T10:00:00Z ERROR database connection refused\n2025-01-01T10:00:01Z ERROR login failed password={SECRET} api_key={API_KEY}\n"
        ),
    )
    .unwrap();
    let out_dir = dir.path().join("collection");
    let out = run(&[
        "collect",
        "--output",
        out_dir.to_str().unwrap(),
        "--log",
        log.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
    let v = parse_json_stdout(&out);
    assert_eq!(v["ok"], true);
    assert_eq!(v["format"], "directory");
    assert_eq!(v["schema_version"], "1.0");
    assert_eq!(v["redaction"]["applied"], true);
    assert!(v["redaction"]["redactions"].as_u64().unwrap() >= 2);
    assert!(out_dir.join("collection.json").is_file());
    assert!(out_dir.join("host/host.txt").is_file());
    let collected_log = fs::read_to_string(out_dir.join("logs/app.log")).unwrap();
    assert!(!collected_log.contains(SECRET));
    assert!(!collected_log.contains(API_KEY));
    assert!(collected_log.contains("[REDACTED:password]"));
    let manifest_text = fs::read_to_string(out_dir.join("collection.json")).unwrap();
    assert!(!manifest_text.contains(SECRET));
    let manifest: serde_json::Value = serde_json::from_str(&manifest_text).unwrap();
    assert_eq!(manifest["collector"]["name"], "diagharbor-collect");
    assert_eq!(manifest["redaction"]["applied"], true);
    assert!(manifest["files"]
        .as_array()
        .unwrap()
        .iter()
        .any(|f| f["path"] == "logs/app.log"));

    // Overwrite protection: existing output is refused with exit code 7.
    let out = run(&["collect", "--output", out_dir.to_str().unwrap()]);
    assert_eq!(code(&out), 7, "stderr: {}", stderr(&out));
    assert!(stderr(&out).contains("--force"));

    // --force replaces the existing output.
    let out = run(&[
        "collect",
        "--output",
        out_dir.to_str().unwrap(),
        "--log",
        log.to_str().unwrap(),
        "--no-redact",
        "--force",
        "--json",
    ]);
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
    let v = parse_json_stdout(&out);
    assert_eq!(v["redaction"]["applied"], false);
    let unredacted_log = fs::read_to_string(out_dir.join("logs/app.log")).unwrap();
    assert!(unredacted_log.contains(SECRET));

    // The collection imports back through the diagharbor-collect adapter.
    let out = run(&["inspect", out_dir.to_str().unwrap(), "--json"]);
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
    let inspected = parse_json_stdout(&out);
    assert_eq!(inspected["summary"]["adapter_id"], "diagharbor-collect");
    assert_eq!(
        inspected["bundle"]["metadata"]["adapter_id"],
        "diagharbor-collect"
    );
    assert!(!inspected["bundle"]["logs"].as_array().unwrap().is_empty());

    // ZIP output.
    let zip_path = dir.path().join("collection.zip");
    let out = run(&[
        "collect",
        "--output",
        zip_path.to_str().unwrap(),
        "--log",
        log.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
    let v = parse_json_stdout(&out);
    assert_eq!(v["format"], "zip");
    assert!(zip_path.is_file());
    let out = run(&["inspect", zip_path.to_str().unwrap(), "--json"]);
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
    let inspected = parse_json_stdout(&out);
    assert_eq!(inspected["summary"]["adapter_id"], "diagharbor-collect");

    // A missing explicit log is an error (I/O, exit code 3).
    let missing = dir.path().join("missing.log");
    let out = run(&[
        "collect",
        "--output",
        dir.path().join("other").to_str().unwrap(),
        "--log",
        missing.to_str().unwrap(),
    ]);
    assert_eq!(code(&out), 3, "stderr: {}", stderr(&out));
}

#[test]
fn spec_schema_and_plugin_verification() {
    // `spec --json` exposes the versioned specification and schema inventory.
    let out = run(&["spec", "--json"]);
    assert_eq_code(&out, 0);
    let v = parse_json_stdout(&out);
    assert_eq!(v["spec_version"], "1.0");
    assert_eq!(v["ir_schema_version"], diag_core::SCHEMA_VERSION);
    assert_eq!(v["collection_schema_version"], "1.0");
    assert_eq!(v["adapter_api_version"], "1");
    assert_eq!(v["plugin_abi_version"], 1);
    assert_eq!(
        v["report_format_version"],
        diag_report::REPORT_FORMAT_VERSION
    );
    let schemas: Vec<&str> = v["schemas"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s.as_str().unwrap())
        .collect();
    for name in [
        "diagnostic-bundle",
        "diagnostic-event",
        "diagnostic-finding",
        "manifest",
        "collection",
    ] {
        assert!(schemas.contains(&name), "spec missing schema {name}");
    }
    let out = run(&["spec"]);
    assert_eq_code(&out, 0);
    assert!(stdout(&out).contains("format specification v1.0"));

    // `schema` lists names, prints one schema, or all schemas as a JSON object.
    let out = run(&["schema"]);
    assert_eq_code(&out, 0);
    assert!(stdout(&out).contains("collection"));
    let out = run(&["schema", "collection"]);
    assert_eq_code(&out, 0);
    let schema: serde_json::Value = serde_json::from_str(stdout(&out).trim()).unwrap();
    assert_eq!(schema["title"], "DiagHarbor Collection Manifest");
    assert_eq!(schema["properties"]["schema_version"]["const"], "1.0");
    let out = run(&["schema", "all", "--json"]);
    assert_eq_code(&out, 0);
    let all = parse_json_stdout(&out);
    assert!(all["diagnostic-bundle"]["$id"].as_str().is_some());
    assert!(all["collection"]["$id"].as_str().is_some());
    assert_eq!(all.as_object().unwrap().len(), 5);
    let out = run(&["schema", "nope"]);
    assert_eq!(code(&out), 5);
    assert!(stderr(&out).contains("unknown schema"));

    // `plugin-verify` checks a detached Ed25519 signature over the exact module bytes.
    let dir = tempdir().unwrap();
    let plugin_path = dir.path().join("acme.wasm");
    fs::write(&plugin_path, wasm_plugin("acme-verify", "Acme Verify")).unwrap();
    let key_path = dir.path().join("key.json");
    assert_eq_code(&run(&["keygen", key_path.to_str().unwrap()]), 0);
    let wasm = plugin_path.to_str().unwrap();
    let key = key_path.to_str().unwrap();
    let out = run(&[
        "--json",
        "plugin-sign",
        wasm,
        "--sign-key",
        key,
        "--output",
        dir.path().join("acme.sig.json").to_str().unwrap(),
    ]);
    assert_eq_code(&out, 0);
    let public_key = parse_json_stdout(&out)["public_key"]
        .as_str()
        .unwrap()
        .to_string();
    let sig = dir.path().join("acme.sig.json");
    let out = run(&[
        "plugin-verify",
        wasm,
        "--signature",
        sig.to_str().unwrap(),
        "--public-key",
        &public_key,
        "--json",
    ]);
    assert_eq_code(&out, 0);
    let v = parse_json_stdout(&out);
    assert_eq!(v["valid"], true);
    assert_eq!(v["signature"]["status"], "valid");
    assert_eq!(
        v["wasm_sha256"],
        diag_core::sha256_hex(&fs::read(&plugin_path).unwrap())
    );
    let out = run(&[
        "plugin-verify",
        wasm,
        "--signature",
        sig.to_str().unwrap(),
        "--public-key",
        &public_key,
    ]);
    assert_eq_code(&out, 0);
    assert!(stdout(&out).contains("signature verified"));

    // A tampered module fails verification with exit code 6.
    let tampered = dir.path().join("tampered.wasm");
    let mut bytes = fs::read(&plugin_path).unwrap();
    bytes.push(0);
    fs::write(&tampered, bytes).unwrap();
    let out = run(&[
        "plugin-verify",
        tampered.to_str().unwrap(),
        "--signature",
        sig.to_str().unwrap(),
        "--public-key",
        &public_key,
        "--json",
    ]);
    assert_eq!(code(&out), 6, "stderr: {}", stderr(&out));
    let v = parse_json_stdout(&out);
    assert_eq!(v["valid"], false);
    assert_ne!(v["signature"]["status"], "valid");

    // A different expected key is a mismatch, not a valid signature.
    let other = dir.path().join("other.json");
    assert_eq_code(&run(&["keygen", other.to_str().unwrap()]), 0);
    let out = run(&[
        "plugin-verify",
        wasm,
        "--signature",
        sig.to_str().unwrap(),
        "--public-key",
        other.to_str().unwrap(),
    ]);
    assert_eq!(code(&out), 6);

    // A missing module is a not-found error (exit 3).
    let out = run(&[
        "plugin-verify",
        dir.path().join("missing.wasm").to_str().unwrap(),
        "--signature",
        sig.to_str().unwrap(),
        "--public-key",
        &public_key,
    ]);
    assert_eq!(code(&out), 3);
}

#[test]
fn inspect_text_and_json() {
    let dir = tempdir().unwrap();
    let bundle = before_bundle(dir.path());

    let out = run(&["inspect", bundle.to_str().unwrap()]);
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
    let text = stdout(&out);
    assert!(text.contains("Generic Archive") || text.contains("Generic"));
    assert!(text.contains("generic"));
    assert!(text.contains("Findings:"));
    assert!(text.contains("Authenticity"));

    let out = run(&["inspect", bundle.to_str().unwrap(), "--json"]);
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
    let v = parse_json_stdout(&out);
    assert_eq!(v["summary"]["adapter_id"], "generic");
    assert_eq!(v["summary"]["format"], "zip");
    assert_eq!(v["summary"]["authenticity"], "not_verified");
    assert!(v["summary"]["error_count"].as_u64().unwrap() >= 4);
    assert!(v["bundle"]["events"].as_array().unwrap().len() >= 6);
    assert!(!v["bundle"]["findings"].as_array().unwrap().is_empty());

    // -v progress goes to stderr only, never polluting JSON on stdout.
    let out = run(&["-v", "inspect", bundle.to_str().unwrap(), "--json"]);
    assert_eq!(code(&out), 0);
    let _ = parse_json_stdout(&out);
    assert!(stderr(&out).contains("[diag-harbor]"));
}

#[test]
fn files_filters_and_errors() {
    let dir = tempdir().unwrap();
    let bundle = before_bundle(dir.path());
    let b = bundle.to_str().unwrap();

    let out = run(&["files", b, "--json"]);
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
    let v = parse_json_stdout(&out);
    assert_eq!(v["total"], 3);
    let paths: Vec<&str> = v["files"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["path"].as_str().unwrap())
        .collect();
    assert!(paths.contains(&"var/log/app.log"));
    assert!(paths.contains(&"etc/os-release"));

    let out = run(&["files", b, "--path", "var/log", "--json"]);
    let v = parse_json_stdout(&out);
    assert_eq!(v["total"], 1);
    assert_eq!(v["files"][0]["path"], "var/log/app.log");
    assert_eq!(v["files"][0]["category"], "log");

    let out = run(&["files", b, "--category", "config", "--json"]);
    let v = parse_json_stdout(&out);
    assert_eq!(v["total"], 2);
    let config_paths: Vec<&str> = v["files"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["path"].as_str().unwrap())
        .collect();
    assert!(config_paths.contains(&"etc/app.conf"));
    assert!(config_paths.contains(&"etc/os-release"));

    let out = run(&["files", b, "--limit", "1", "--json"]);
    let v = parse_json_stdout(&out);
    assert_eq!(v["total"], 3);
    assert_eq!(v["shown"], 1);

    let out = run(&["files", b, "--category", "bogus"]);
    assert_eq!(code(&out), 5);
    assert!(stderr(&out).contains("error[E_PARSE]"));
}

#[test]
fn search_text_json_regex_and_errors() {
    let dir = tempdir().unwrap();
    let bundle = before_bundle(dir.path());
    let b = bundle.to_str().unwrap();

    let out = run(&["search", b, "connection refused", "--json"]);
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
    let v = parse_json_stdout(&out);
    assert_eq!(v["hits"].as_array().unwrap().len(), 1);
    assert_eq!(v["hits"][0]["path"], "var/log/app.log");
    assert_eq!(v["hits"][0]["line"], 2);
    assert!(v["hits"][0]["line_text"]
        .as_str()
        .unwrap()
        .contains("connection refused"));

    // Text output uses the familiar path:line:column format.
    let out = run(&["search", b, "connection refused", "--context", "1"]);
    assert_eq!(code(&out), 0);
    let text = stdout(&out);
    assert!(text.contains("var/log/app.log:2:"));
    assert!(text.contains("  | 2025-01-01T10:00:00Z INFO service started"));
    assert!(stderr(&out).contains("1 hit(s)"));

    // Regex + case-sensitive + extension filter.
    let out = run(&[
        "search",
        b,
        "^2025-01-01T10:00:0[12]Z",
        "--regex",
        "--case-sensitive",
        "--ext",
        "log",
        "--json",
    ]);
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
    let v = parse_json_stdout(&out);
    assert_eq!(v["hits"].as_array().unwrap().len(), 2);

    let out = run(&["search", b, "Database", "--case-sensitive", "--json"]);
    let v = parse_json_stdout(&out);
    assert_eq!(v["hits"].as_array().unwrap().len(), 0);
    let out = run(&["search", b, "Database", "--json"]);
    let v = parse_json_stdout(&out);
    assert_eq!(v["hits"].as_array().unwrap().len(), 1);

    // Truncation.
    let out = run(&["search", b, "ERROR", "--max-hits", "1", "--json"]);
    let v = parse_json_stdout(&out);
    assert_eq!(v["hits"].as_array().unwrap().len(), 1);
    assert_eq!(v["truncated"], true);

    // Invalid regex → stable parse error, exit 5.
    let out = run(&["search", b, "(", "--regex"]);
    assert_eq!(code(&out), 5);
    assert!(stderr(&out).contains("error[E_PARSE]"));
}

#[test]
fn timeline_json_filters_and_undated() {
    let dir = tempdir().unwrap();
    let bundle = before_bundle(dir.path());
    let b = bundle.to_str().unwrap();

    let out = run(&["timeline", b, "--json"]);
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
    let v = parse_json_stdout(&out);
    let dated = v["entries"].as_array().unwrap();
    assert!(dated.len() >= 5);
    assert!(dated.iter().any(|e| e["message"]
        .as_str()
        .unwrap()
        .contains("connection refused")));
    // Naive timestamp stays in the undated bucket with no timestamp_utc.
    let undated = v["undated"].as_array().unwrap();
    let naive = undated
        .iter()
        .find(|e| e["message"].as_str().unwrap().contains("naive timestamp"))
        .expect("naive event must be undated");
    assert!(naive.get("timestamp_utc").is_none());
    assert_eq!(naive["timezone"], "unspecified");

    // Range filter excludes undated events.
    let out = run(&[
        "timeline",
        b,
        "--from",
        "2025-01-01T10:00:01Z",
        "--to",
        "2025-01-01T10:00:03Z",
        "--json",
    ]);
    let v = parse_json_stdout(&out);
    assert_eq!(v["undated"].as_array().unwrap().len(), 0);
    assert_eq!(v["undated_excluded_by_range"], true);
    for e in v["entries"].as_array().unwrap() {
        let ts = e["timestamp_utc"].as_str().unwrap();
        assert!(("2025-01-01T10:00:01"..="2025-01-01T10:00:03Z").contains(&ts));
    }

    // Severity filter.
    let out = run(&["timeline", b, "--severity", "error", "--json"]);
    let v = parse_json_stdout(&out);
    assert!(!v["entries"].as_array().unwrap().is_empty());
    assert!(v["entries"]
        .as_array()
        .unwrap()
        .iter()
        .all(|e| e["severity"] == "error"));

    // Text output labels undated events explicitly.
    let out = run(&["timeline", b, "--severity", "error"]);
    assert_eq!(code(&out), 0);
    assert!(stdout(&out).contains("Undated events"));
    assert!(stderr(&out).contains("dated event(s)"));

    // Invalid inputs → parse errors, exit 5.
    let out = run(&["timeline", b, "--kind", "bogus"]);
    assert_eq!(code(&out), 5);
    assert!(stderr(&out).contains("error[E_PARSE]"));
    let out = run(&["timeline", b, "--from", "not-a-date"]);
    assert_eq!(code(&out), 5);
    let out = run(&[
        "timeline",
        b,
        "--from",
        "2025-01-02T00:00:00Z",
        "--to",
        "2025-01-01T00:00:00Z",
    ]);
    assert_eq!(code(&out), 5);
    assert!(stderr(&out).contains("--from must not be later"));
}

#[test]
fn diff_json_and_text() {
    let dir = tempdir().unwrap();
    let before = before_bundle(dir.path());
    let after = after_bundle(dir.path());

    let out = run(&[
        "diff",
        before.to_str().unwrap(),
        after.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
    let v = parse_json_stdout(&out);
    assert_eq!(v["summary"]["files_added"], 1);
    assert_eq!(v["summary"]["files_modified"], 2);
    assert_eq!(v["summary"]["files_unchanged"], 1);
    assert_eq!(v["summary"]["files_removed"], 0);
    assert!(v["error_counts"]["delta"].as_i64().unwrap() < 0);
    assert!(v["text_diffs"]
        .as_array()
        .unwrap()
        .iter()
        .any(|t| t["path"] == "var/log/app.log"));

    let out = run(&["diff", before.to_str().unwrap(), after.to_str().unwrap()]);
    assert_eq!(code(&out), 0);
    let text = stdout(&out);
    assert!(text.contains("Bundle diff"));
    assert!(text.contains("MODIFIED var/log/app.log"));
    assert!(text.contains("ADDED"));
    assert!(text.contains("etc/new.conf"));
    assert!(text.contains("errors:"));

    // --no-text skips line-level diffs.
    let out = run(&[
        "diff",
        before.to_str().unwrap(),
        after.to_str().unwrap(),
        "--no-text",
        "--json",
    ]);
    let v = parse_json_stdout(&out);
    assert_eq!(v["text_diffs"].as_array().unwrap().len(), 0);
    assert_eq!(v["summary"]["files_modified"], 2);
}

#[test]
fn manifest_and_verify_exit_codes() {
    let dir = tempdir().unwrap();
    let before = before_bundle(dir.path());
    let after = after_bundle(dir.path());
    let manifest_path = dir.path().join("manifest.json");

    // stdout manifest
    let out = run(&["manifest", before.to_str().unwrap()]);
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
    let manifest_stdout: serde_json::Value = serde_json::from_str(&stdout(&out)).unwrap();
    assert_eq!(
        manifest_stdout["manifest_type"],
        "diagharbor.evidence_manifest"
    );
    assert_eq!(manifest_stdout["files"].as_array().unwrap().len(), 3);

    // --output writes a new file.
    let out = run(&[
        "manifest",
        before.to_str().unwrap(),
        "--output",
        manifest_path.to_str().unwrap(),
    ]);
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
    assert!(manifest_path.exists());
    let manifest_bytes = fs::read(&manifest_path).unwrap();
    let manifest_json: serde_json::Value = serde_json::from_slice(&manifest_bytes).unwrap();
    assert_eq!(manifest_json["authenticity"]["status"], "not_verified");
    assert!(
        manifest_json["bundle"]["source_sha256"]
            .as_str()
            .unwrap()
            .len()
            == 64
    );

    // Refuses to overwrite an existing manifest.
    let out = run(&[
        "manifest",
        before.to_str().unwrap(),
        "--output",
        manifest_path.to_str().unwrap(),
    ]);
    assert_ne!(code(&out), 0);
    assert!(stderr(&out).contains("refusing to overwrite"));
    assert_eq!(fs::read(&manifest_path).unwrap(), manifest_bytes);

    // Verify success.
    let out = run(&[
        "verify",
        before.to_str().unwrap(),
        "--manifest",
        manifest_path.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
    let v = parse_json_stdout(&out);
    assert_eq!(v["integrity_verified"], true);
    assert_eq!(v["manifest_schema_valid"], true);
    assert_eq!(v["authenticity"], "not_verified");
    assert_eq!(v["summary"]["files_ok"], 3);

    let out = run(&[
        "verify",
        before.to_str().unwrap(),
        "--manifest",
        manifest_path.to_str().unwrap(),
    ]);
    assert_eq!(code(&out), 0);
    let text = stdout(&out);
    assert!(text.contains("INTEGRITY VERIFIED"));
    assert!(text.contains("NOT VERIFIED — integrity is not authenticity"));

    // Verify failure against a different bundle → exit 6.
    let out = run(&[
        "verify",
        after.to_str().unwrap(),
        "--manifest",
        manifest_path.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(code(&out), 6, "stderr: {}", stderr(&out));
    let v = parse_json_stdout(&out);
    assert_eq!(v["integrity_verified"], false);
    assert_eq!(v["authenticity"], "not_verified");
    assert!(v["summary"]["files_mismatched"].as_u64().unwrap() >= 2);
    assert_eq!(v["summary"]["files_unexpected"], 1);
    assert_eq!(v["unexpected_entries"][0], "etc/new.conf");

    let out = run(&[
        "verify",
        after.to_str().unwrap(),
        "--manifest",
        manifest_path.to_str().unwrap(),
    ]);
    assert_eq!(code(&out), 6);
    assert!(stdout(&out).contains("FAILED / INCOMPLETE"));
    assert!(stderr(&out).contains("error[E_VERIFICATION]"));

    // Missing manifest → exit 3.
    let out = run(&[
        "verify",
        before.to_str().unwrap(),
        "--manifest",
        dir.path().join("nope.json").to_str().unwrap(),
    ]);
    assert_eq!(code(&out), 3);
    assert!(stderr(&out).contains("error[E_NOT_FOUND]"));
}

#[test]
fn export_redacts_by_default_and_protects_files() {
    let dir = tempdir().unwrap();
    let before = before_bundle(dir.path());
    let after = after_bundle(dir.path());
    let b = before.to_str().unwrap();
    let manifest_path = dir.path().join("manifest.json");
    let out = run(&["manifest", b, "--output", manifest_path.to_str().unwrap()]);
    assert_eq!(code(&out), 0);

    let html_path = dir.path().join("report.html");
    let out = run(&[
        "export",
        b,
        "--format",
        "html",
        "--output",
        html_path.to_str().unwrap(),
        "--diff-with",
        after.to_str().unwrap(),
        "--manifest",
        manifest_path.to_str().unwrap(),
        "--title",
        "CLI Synthetic Report",
    ]);
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
    assert!(stderr(&out).contains("redaction on"));
    let html = fs::read_to_string(&html_path).unwrap();
    assert!(html.starts_with("<!DOCTYPE html>"));
    assert!(html.contains("CLI Synthetic Report"));
    assert!(html.contains("default-src 'none'"));
    assert!(!html.contains(SECRET), "password leaked into exported HTML");
    assert!(!html.contains(API_KEY), "API key leaked into exported HTML");
    assert!(!html.contains(XSS), "raw script leaked into exported HTML");
    assert!(!html.contains("<script"));
    assert!(html.contains("&lt;script&gt;"));
    assert!(html.contains("[REDACTED:password]"));
    assert!(html.contains("Integrity Verification"));
    assert!(html.contains("Comparison"));

    // Never overwrite an existing file without --force.
    let original_html = fs::read(&html_path).unwrap();
    let out = run(&["export", b, "--output", html_path.to_str().unwrap()]);
    assert_eq!(code(&out), 7);
    assert!(stderr(&out).contains("error[E_EXPORT]"));
    assert!(stderr(&out).contains("refusing to overwrite"));
    assert_eq!(fs::read(&html_path).unwrap(), original_html);

    // --force allows replacing a report.
    let out = run(&[
        "export",
        b,
        "--output",
        html_path.to_str().unwrap(),
        "--force",
    ]);
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));

    // The input bundle is never a valid output target, even with --force.
    let bundle_bytes = fs::read(&before).unwrap();
    for args in [
        vec!["export", b, "--output", b, "--force"],
        vec!["export", b, "--output", b],
    ] {
        let out = run(&args);
        assert_eq!(code(&out), 7);
        assert!(stderr(&out).contains("refusing to write output over input file"));
    }
    assert_eq!(fs::read(&before).unwrap(), bundle_bytes);

    // --diff-with pointing at the same bundle is rejected.
    let out = run(&["export", b, "--diff-with", b]);
    assert_eq_exit(&out, 5);
    assert!(stderr(&out).contains("--diff-with must refer to a different bundle"));

    // Markdown to stdout with --no-redact exposes the secret (opt-in only).
    let out = run(&["export", b, "--format", "markdown", "--no-redact"]);
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
    let md = stdout(&out);
    assert!(md.contains(SECRET));
    assert!(!md.contains("<script>"));
    assert!(md.contains("&lt;script&gt;"));
    assert!(md.contains("NOT applied"));

    // Markdown with default redaction hides it.
    let out = run(&["export", b, "--format", "markdown"]);
    assert_eq!(code(&out), 0);
    let md = stdout(&out);
    assert!(!md.contains(SECRET));
    assert!(!md.contains(API_KEY));
    assert!(md.contains("REDACTED:password"));

    // JSON export includes diff and verification, redacted.
    let out = run(&[
        "export",
        b,
        "--format",
        "json",
        "--diff-with",
        after.to_str().unwrap(),
        "--manifest",
        manifest_path.to_str().unwrap(),
    ]);
    assert_eq!(code(&out), 0, "stderr: {}", stderr(&out));
    let json_text = stdout(&out);
    assert!(!json_text.contains(SECRET));
    assert!(!json_text.contains(API_KEY));
    let v: serde_json::Value = serde_json::from_str(&json_text).unwrap();
    assert_eq!(v["export_type"], "diagharbor.report");
    assert_eq!(v["redaction_applied"], true);
    assert_eq!(v["diff"]["summary"]["files_added"], 1);
    assert_eq!(v["verification"]["integrity_verified"], true);
    assert_eq!(v["verification"]["authenticity"], "not_verified");

    // HTML to stdout (no --output) works too.
    let out = run(&["export", b, "--format", "html"]);
    assert_eq!(code(&out), 0);
    assert!(stdout(&out).starts_with("<!DOCTYPE html>"));
}

fn assert_eq_exit(out: &Output, expected: i32) {
    assert_eq!(code(out), expected, "stderr: {}", stderr(out));
}

#[test]
fn stable_error_codes_and_json_errors() {
    let dir = tempdir().unwrap();

    // Missing bundle → E_NOT_FOUND, exit 3.
    let missing = dir.path().join("does-not-exist.zip");
    let out = run(&["inspect", missing.to_str().unwrap()]);
    assert_eq!(code(&out), 3);
    assert!(stdout(&out).is_empty());
    assert!(stderr(&out).contains("error[E_NOT_FOUND]"));
    assert!(stderr(&out).contains("does-not-exist.zip"));

    // Machine-readable error on stderr with --json.
    let out = run(&["--json", "inspect", missing.to_str().unwrap()]);
    assert_eq!(code(&out), 3);
    let err_json: serde_json::Value = serde_json::from_str(&stderr(&out)).unwrap();
    assert_eq!(err_json["ok"], false);
    assert_eq!(err_json["error"]["code"], "E_NOT_FOUND");
    assert_eq!(err_json["error"]["exit_code"], 3);
    assert!(err_json["error"]["message"]
        .as_str()
        .unwrap()
        .contains("does-not-exist.zip"));

    // Unrecognized file → E_UNSUPPORTED_FORMAT, exit 5.
    let garbage = dir.path().join("garbage.zip");
    fs::write(&garbage, b"this is not an archive").unwrap();
    let out = run(&["inspect", garbage.to_str().unwrap()]);
    assert_eq!(code(&out), 5);
    assert!(stderr(&out).contains("error[E_UNSUPPORTED_FORMAT]"));

    // Unsupported DevDiag capsule schema version is rejected, never downgraded.
    let capsule = write_zip(
        &dir.path().join("capsule-v0.2.zip"),
        &[
            (
                "manifest.json",
                br#"{"capsule_schema_version":"0.2","devdiag_version":"0.2.7","run_id":"r1","created_at":"2025-01-01T10:00:00Z","redaction_status":"default","files":[]}"#.as_slice(),
            ),
            ("report.json", br#"{"schema_version":"1.0","findings":[]}"#.as_slice()),
        ],
    );
    let out = run(&["inspect", capsule.to_str().unwrap(), "--json"]);
    assert_eq!(code(&out), 5);
    assert!(stderr(&out).contains("E_UNSUPPORTED_FORMAT"));
    let err_json: serde_json::Value = serde_json::from_str(&stderr(&out)).unwrap();
    assert!(err_json["error"]["message"]
        .as_str()
        .unwrap()
        .contains("0.2"));

    // Unknown subcommand is a usage error (clap exit code 2).
    let out = run(&["frobnicate"]);
    assert_eq!(code(&out), 2);

    // Invalid CLI arguments exit with clap's usage code.
    let out = run(&["export", "x.zip", "--format", "pdf"]);
    assert_eq!(code(&out), 2);
}

// ----- sandboxed WASM adapter plugins ---------------------------------------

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

/// Build a fixed-response ABI v1 WASM plugin. See `diag-adapter-wasm` for the ABI.
fn wasm_plugin(id: &str, name: &str) -> Vec<u8> {
    let info = serde_json::json!({
        "abi": 1, "id": id, "name": name, "version": "0.4.0", "status": "beta",
        "supported_versions": ["1"], "source_reference": "cli test fixture"
    })
    .to_string();
    let detect = serde_json::json!({
        "matched": true, "confidence": 0.88, "supported": true, "detected_version": "1",
        "reasons": ["wasm-marker.txt present"], "warnings": [], "probe_files": ["wasm-marker.txt"]
    })
    .to_string();
    let parse = serde_json::json!({
        "schema_version": "1.0.0",
        "metadata": {
            "bundle_id": "bnd_plugin", "title": "", "imported_at": "2020-01-01T00:00:00Z",
            "parsed_at": "2020-01-01T00:00:00Z", "adapter_id": "plugin", "adapter_name": "Plugin",
            "adapter_version": "0.0.0", "schema_version": "1.0.0", "format": "zip",
            "parse_status": "pending", "trust_state": "observed", "source_file_name": "x",
            "entry_count": 0, "total_uncompressed_bytes": 0, "warnings": [], "limitations": []
        },
        "source": {"kind": "plugin", "archive_format": "zip", "authenticity": "signed_trusted", "notes": []},
        "host": {
            "hostname": {"state": "observed", "value": "cli-wasm-host"},
            "timezone": {"state": "unknown"}, "uptime_seconds": {"state": "unknown"}
        },
        "operating_system": {
            "name": {"state": "observed", "value": "WasmOS"}, "version": {"state": "unknown"},
            "id": {"state": "unknown"}, "kernel_version": {"state": "unknown"},
            "architecture": {"state": "unknown"}, "pretty_name": {"state": "unknown"}
        },
        "hardware": {
            "cpu_model": {"state": "unknown"}, "cpu_count": {"state": "unknown"},
            "memory_bytes": {"state": "unknown"}, "architecture": {"state": "unknown"}
        },
        "findings": [{
            "id": "f-1", "rule_id": "WASM-001", "title": "Plugin finding",
            "description": "Synthetic plugin finding", "severity": "warning", "category": "wasm",
            "trust_state": "observed", "evidence": [{"source_path": "wasm-marker.txt", "line": 1}]
        }]
    })
    .to_string();
    let wat = format!(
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
    (global.set $bump (i32.add (global.get $bump) (i32.and (i32.add (local.get $len) (i32.const 7)) (i32.const -8))))
    (local.get $p))
  (func (export "diagharbor_run") (param $op i32) (param $ptr i32) (param $len i32) (result i64)
    (local $rptr i32)
    (local $rlen i32)
    (if (i32.eq (local.get $op) (i32.const 0))
      (then (local.set $rptr (i32.const 1024)) (local.set $rlen (i32.const {ilen}))))
    (if (i32.eq (local.get $op) (i32.const 1))
      (then (local.set $rptr (i32.const 4096)) (local.set $rlen (i32.const {dlen}))))
    (if (i32.eq (local.get $op) (i32.const 2))
      (then (local.set $rptr (i32.const 8192)) (local.set $rlen (i32.const {plen}))))
    (i64.or (i64.shl (i64.extend_i32_u (local.get $rptr)) (i64.const 32))
            (i64.extend_i32_u (local.get $rlen))))
)"#,
        info = wat_escape(&info),
        detect = wat_escape(&detect),
        parse = wat_escape(&parse),
        ilen = info.len(),
        dlen = detect.len(),
        plen = parse.len(),
    );
    wat::parse_str(&wat).expect("fixture WAT is valid")
}

#[test]
fn wasm_plugin_flag_loads_sandboxed_adapter() {
    let dir = tempdir().unwrap();
    let plugin_path = dir.path().join("acme.wasm");
    fs::write(&plugin_path, wasm_plugin("acme-wasm", "Acme WASM Plugin")).unwrap();
    let bundle = write_zip(
        &dir.path().join("wasm-bundle.zip"),
        &[("wasm-marker.txt", b"plugin marker\n")],
    );

    // `adapters --json` lists the loaded plugin alongside built-ins.
    let out = run(&[
        "--plugin",
        plugin_path.to_str().unwrap(),
        "adapters",
        "--json",
    ]);
    assert_eq_code(&out, 0);
    let listed = parse_json_stdout(&out);
    let adapters = listed["adapters"].as_array().unwrap();
    let plugin_entry = adapters
        .iter()
        .find(|a| a["id"] == "acme-wasm")
        .expect("plugin listed in adapters");
    assert_eq!(plugin_entry["status"], "beta");
    assert_eq!(plugin_entry["version"], "0.4.0");

    // Inspect with the plugin: it is selected, host overrides are applied and
    // the finding is downgraded to inferred.
    let out = run(&[
        "inspect",
        bundle.to_str().unwrap(),
        "--json",
        "--plugin",
        plugin_path.to_str().unwrap(),
    ]);
    assert_eq!(code(&out), 0);
    let inspected = parse_json_stdout(&out);
    assert_eq!(inspected["summary"]["adapter_id"], "acme-wasm");
    assert_eq!(inspected["summary"]["hostname"], "cli-wasm-host");
    assert_eq!(inspected["bundle"]["metadata"]["adapter_id"], "acme-wasm");
    assert_eq!(inspected["bundle"]["source"]["kind"], "acme-wasm");
    assert_eq!(
        inspected["bundle"]["source"]["authenticity"],
        "not_verified"
    );
    assert_eq!(
        inspected["bundle"]["findings"][0]["trust_state"],
        "inferred"
    );

    // Without the plugin flag the same bundle falls back to the generic adapter.
    let out = run(&["inspect", bundle.to_str().unwrap(), "--json"]);
    assert_eq!(code(&out), 0);
    let plain = parse_json_stdout(&out);
    assert_eq!(plain["summary"]["adapter_id"], "generic");

    // A plugin cannot take over the id of a built-in adapter.
    let colliding = dir.path().join("sosreport.wasm");
    fs::write(&colliding, wasm_plugin("sosreport", "Fake SOSReport")).unwrap();
    let out = run(&["--plugin", colliding.to_str().unwrap(), "adapters"]);
    assert_eq!(code(&out), 5);
    assert!(stderr(&out).contains("E_ADAPTER"));
    assert!(stderr(&out).contains("collides"));

    // A missing plugin file is a not-found error (exit 3).
    let missing = dir.path().join("missing.wasm");
    let out = run(&["--plugin", missing.to_str().unwrap(), "adapters"]);
    assert_eq!(code(&out), 3);
    assert!(stderr(&out).contains("E_NOT_FOUND"));
}

#[test]
fn signed_wasm_plugin_load_verifies_signature() {
    let dir = tempdir().unwrap();
    let plugin_path = dir.path().join("signed.wasm");
    fs::write(&plugin_path, wasm_plugin("acme-wasm", "Acme WASM Plugin")).unwrap();
    let key_path = dir.path().join("key.json");
    let sig_path = dir.path().join("signed.wasm.sig.json");
    let key = key_path.to_str().unwrap();
    let sig = sig_path.to_str().unwrap();
    let wasm = plugin_path.to_str().unwrap();
    assert_eq_code(&run(&["keygen", key]), 0);

    let out = run(&["--json", "plugin-sign", wasm, "--sign-key", key]);
    assert_eq_code(&out, 0);
    let signed = parse_json_stdout(&out);
    let public_key = signed["public_key"].as_str().unwrap().to_string();
    assert_eq!(signed["signature_file"], sig_path.display().to_string());
    assert!(sig_path.is_file());
    // Existing signature files are never overwritten.
    assert_ne!(code(&run(&["plugin-sign", wasm, "--sign-key", key])), 0);

    // Signed loading succeeds with the expected key (hex or key file path).
    let out = run(&[
        "--plugin",
        wasm,
        "--plugin-signature",
        sig,
        "--plugin-public-key",
        &public_key,
        "adapters",
        "--json",
    ]);
    assert_eq_code(&out, 0);
    let listed = parse_json_stdout(&out);
    assert!(listed["adapters"]
        .as_array()
        .unwrap()
        .iter()
        .any(|a| a["id"] == "acme-wasm"));
    let out = run(&[
        "--plugin",
        wasm,
        "--plugin-signature",
        sig,
        "--plugin-public-key",
        key,
        "adapters",
    ]);
    assert_eq_code(&out, 0);

    // A different expected key is rejected.
    let other = dir.path().join("other.json");
    assert_eq_code(&run(&["keygen", other.to_str().unwrap()]), 0);
    let out = run(&[
        "--plugin",
        wasm,
        "--plugin-signature",
        sig,
        "--plugin-public-key",
        other.to_str().unwrap(),
        "adapters",
    ]);
    assert_ne!(code(&out), 0);
    assert!(stderr(&out).contains("signature verification failed"));

    // Modified module bytes are rejected.
    let tampered = dir.path().join("tampered.wasm");
    let mut bytes = fs::read(&plugin_path).unwrap();
    bytes.push(0);
    fs::write(&tampered, bytes).unwrap();
    let out = run(&[
        "--plugin",
        tampered.to_str().unwrap(),
        "--plugin-signature",
        sig,
        "--plugin-public-key",
        &public_key,
        "adapters",
    ]);
    assert_ne!(code(&out), 0);

    // Signature and public key must be supplied together.
    let out = run(&["--plugin", wasm, "--plugin-signature", sig, "adapters"]);
    assert_ne!(code(&out), 0);

    // --require-plugin-signature rejects unsigned plugins and accepts signed ones.
    let out = run(&["--require-plugin-signature", "--plugin", wasm, "adapters"]);
    assert_eq!(code(&out), 5, "stderr: {}", stderr(&out));
    assert!(stderr(&out).contains("--require-plugin-signature"));
    let out = run(&[
        "--require-plugin-signature",
        "--plugin",
        wasm,
        "--plugin-signature",
        sig,
        "--plugin-public-key",
        &public_key,
        "adapters",
        "--json",
    ]);
    assert_eq_code(&out, 0);
    let listed = parse_json_stdout(&out);
    assert!(listed["adapters"]
        .as_array()
        .unwrap()
        .iter()
        .any(|a| a["id"] == "acme-wasm"));
    // No plugins: the flag alone is a no-op.
    let out = run(&["--require-plugin-signature", "adapters"]);
    assert_eq_code(&out, 0);
}

#[test]
fn signed_manifest_keygen_verify_and_tamper_detection() {
    let dir = tempdir().unwrap();
    let bundle = before_bundle(dir.path());
    let bundle = bundle.to_str().unwrap();
    let key_path = dir.path().join("signing-key.json");
    let key = key_path.to_str().unwrap();
    let other_key_path = dir.path().join("other-key.json");
    let other_key = other_key_path.to_str().unwrap();
    let manifest_path = dir.path().join("manifest.json");
    let manifest = manifest_path.to_str().unwrap();
    let sig_path = dir.path().join("manifest.json.sig.json");
    let sig = sig_path.to_str().unwrap();

    // Key generation refuses to overwrite and emits JSON on request.
    assert_eq_code(&run(&["keygen", key]), 0);
    assert!(key_path.is_file());
    let out = run(&["keygen", key]);
    assert_ne!(code(&out), 0, "keygen must not overwrite an existing key");

    let out = run(&["--json", "keygen", other_key]);
    assert_eq_code(&out, 0);
    let other = parse_json_stdout(&out);
    let other_public = other["public_key"].as_str().unwrap().to_string();
    assert_eq!(other_public.len(), 64);

    // Sign the written manifest.
    let out = run(&["manifest", bundle, "--output", manifest, "--sign-key", key]);
    assert_eq_code(&out, 0);
    assert!(manifest_path.is_file());
    assert!(sig_path.is_file());
    let sig_json: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&sig_path).unwrap()).unwrap();
    let public_key = sig_json["public_key"].as_str().unwrap().to_string();
    assert_eq!(sig_json["algorithm"], "ed25519");
    assert_ne!(public_key, other_public);

    // Valid signature + matching out-of-band key => signed_trusted.
    let out = run(&[
        "verify",
        bundle,
        "--manifest",
        manifest,
        "--signature",
        sig,
        "--public-key",
        &public_key,
        "--json",
    ]);
    assert_eq_code(&out, 0);
    let report = parse_json_stdout(&out);
    assert_eq!(report["integrity_verified"], true);
    assert_eq!(report["authenticity"], "signed_trusted");
    assert_eq!(report["signature"]["status"], "valid");
    assert_eq!(report["signature"]["trusted_key_match"], true);

    // A key file path is accepted for --public-key.
    let out = run(&[
        "verify",
        bundle,
        "--manifest",
        manifest,
        "--signature",
        sig,
        "--public-key",
        other_key,
        "--json",
    ]);
    assert_eq_code(&out, 6);
    let report = parse_json_stdout(&out);
    assert_eq!(report["authenticity"], "not_verified");
    assert_eq!(report["signature"]["status"], "key_mismatch");

    // Valid signature without an expected key stays self-asserted.
    let out = run(&[
        "verify",
        bundle,
        "--manifest",
        manifest,
        "--signature",
        sig,
        "--json",
    ]);
    assert_eq_code(&out, 0);
    let report = parse_json_stdout(&out);
    assert_eq!(report["authenticity"], "not_verified");
    assert_eq!(report["signature"]["status"], "valid");
    assert!(report["signature"].get("trusted_key_match").is_none());

    // --public-key without --signature is a usage error.
    let out = run(&[
        "verify",
        bundle,
        "--manifest",
        manifest,
        "--public-key",
        &public_key,
    ]);
    assert_ne!(code(&out), 0);

    // Reformatting the manifest file breaks the signature even though the
    // manifest content still verifies.
    let original = fs::read_to_string(&manifest_path).unwrap();
    fs::write(&manifest_path, format!("{original} ")).unwrap();
    let out = run(&[
        "verify",
        bundle,
        "--manifest",
        manifest,
        "--signature",
        sig,
        "--public-key",
        &public_key,
        "--json",
    ]);
    assert_eq_code(&out, 6);
    let report = parse_json_stdout(&out);
    assert_eq!(report["integrity_verified"], true);
    assert_eq!(report["authenticity"], "not_verified");
    assert_eq!(report["signature"]["status"], "invalid");
    fs::write(&manifest_path, original).unwrap();

    // Signed manifest bytes must not be silently overwritten.
    let out = run(&["manifest", bundle, "--output", manifest, "--sign-key", key]);
    assert_ne!(code(&out), 0);
}

#[test]
fn passphrase_protected_signing_key_roundtrip() {
    let dir = tempdir().unwrap();
    let bundle = before_bundle(dir.path());
    let bundle = bundle.to_str().unwrap();
    let key_path = dir.path().join("protected-key.json");
    let key = key_path.to_str().unwrap();
    let manifest_path = dir.path().join("protected-manifest.json");
    let manifest = manifest_path.to_str().unwrap();
    let sig_path = dir.path().join("protected-manifest.json.sig.json");
    let sig = sig_path.to_str().unwrap();
    let pass_var = "DIAGHARBOR_TEST_KEY_PASSPHRASE";

    // A missing or empty passphrase environment variable is a usage error.
    let out = run(&[
        "keygen",
        key,
        "--passphrase-env",
        "DIAGHARBOR_TEST_UNSET_VAR",
    ]);
    assert_ne!(code(&out), 0);
    let out = run_with_env(
        &["keygen", key, "--passphrase-env", pass_var],
        &[(pass_var, "")],
    );
    assert_ne!(code(&out), 0);
    assert!(
        !key_path.exists(),
        "failed keygen must not leave a key file"
    );

    // Generate an encrypted key file.
    let out = run_with_env(
        &["--json", "keygen", key, "--passphrase-env", pass_var],
        &[(pass_var, "correct horse battery staple")],
    );
    assert_eq_code(&out, 0);
    let generated = parse_json_stdout(&out);
    assert_eq!(generated["encrypted"], true);
    let public_key = generated["public_key"].as_str().unwrap().to_string();
    let raw = fs::read_to_string(&key_path).unwrap();
    assert!(!raw.contains("private_key"));
    assert!(raw.contains("argon2id-aes256gcm"));

    // Signing an encrypted key without a passphrase fails.
    let out = run(&["manifest", bundle, "--output", manifest, "--sign-key", key]);
    assert_ne!(code(&out), 0);
    assert!(!manifest_path.exists());
    // Wrong passphrase fails.
    let out = run_with_env(
        &[
            "manifest",
            bundle,
            "--output",
            manifest,
            "--sign-key",
            key,
            "--passphrase-env",
            pass_var,
        ],
        &[(pass_var, "wrong passphrase")],
    );
    assert_ne!(code(&out), 0);
    // Correct passphrase signs the manifest.
    let out = run_with_env(
        &[
            "manifest",
            bundle,
            "--output",
            manifest,
            "--sign-key",
            key,
            "--passphrase-env",
            pass_var,
        ],
        &[(pass_var, "correct horse battery staple")],
    );
    assert_eq_code(&out, 0);
    assert!(manifest_path.is_file());
    assert!(sig_path.is_file());

    // The signature verifies against the public key from keygen.
    let out = run(&[
        "verify",
        bundle,
        "--manifest",
        manifest,
        "--signature",
        sig,
        "--public-key",
        &public_key,
        "--json",
    ]);
    assert_eq_code(&out, 0);
    let report = parse_json_stdout(&out);
    assert_eq!(report["authenticity"], "signed_trusted");
    assert_eq!(report["signature"]["status"], "valid");

    // --passphrase-env without --sign-key is a usage error.
    let out = run(&["manifest", bundle, "--passphrase-env", pass_var]);
    assert_ne!(code(&out), 0);
}

#[test]
fn aes_encrypted_zip_import_requires_archive_passphrase_env() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("encrypted.zip");
    {
        let file = fs::File::create(&path).unwrap();
        let mut writer = zip::ZipWriter::new(file);
        let opts = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Deflated)
            .with_aes_encryption(zip::AesMode::Aes256, "bundle-pw");
        writer.start_file("etc/os-release", opts).unwrap();
        writer
            .write_all(b"NAME=\"Demo Linux\"\nID=demo\nVERSION_ID=\"1.0\"\n")
            .unwrap();
        writer.start_file("var/log/app.log", opts).unwrap();
        writer.write_all(&before_log()).unwrap();
        writer.finish().unwrap();
    }
    let bundle = path.to_str().unwrap();
    let var = "DIAGHARBOR_TEST_ARCHIVE_PASSPHRASE";

    // Without a passphrase the import fails and explains why.
    let out = run(&["inspect", bundle, "--json"]);
    assert_ne!(code(&out), 0);
    assert!(
        stderr(&out).contains("passphrase"),
        "stderr: {}",
        stderr(&out)
    );

    // A wrong passphrase fails closed.
    let out = run_with_env(
        &["--archive-passphrase-env", var, "inspect", bundle, "--json"],
        &[(var, "wrong")],
    );
    assert_ne!(code(&out), 0);

    // The correct passphrase imports and detects the bundle.
    let out = run_with_env(
        &["--archive-passphrase-env", var, "inspect", bundle, "--json"],
        &[(var, "bundle-pw")],
    );
    assert_eq_code(&out, 0);
    let report = parse_json_stdout(&out);
    assert_eq!(report["summary"]["adapter_id"], "generic");
    assert!(report["summary"]["event_count"].as_u64().unwrap() >= 4);

    // Streaming search also decrypts with the same passphrase.
    let out = run_with_env(
        &[
            "--archive-passphrase-env",
            var,
            "search",
            bundle,
            "database",
            "--json",
        ],
        &[(var, "bundle-pw")],
    );
    assert_eq_code(&out, 0);
    let search = parse_json_stdout(&out);
    assert!(!search["hits"].as_array().unwrap().is_empty());

    // A missing passphrase environment variable is a usage error.
    let out = run(&[
        "--archive-passphrase-env",
        "DIAGHARBOR_TEST_UNSET_ARCHIVE_VAR",
        "inspect",
        bundle,
    ]);
    assert_ne!(code(&out), 0);
}

#[test]
fn export_template_and_branding_flags() {
    let dir = tempdir().unwrap();
    let bundle = before_bundle(dir.path());
    let bundle = bundle.to_str().unwrap();

    let out = run(&[
        "export",
        bundle,
        "--format",
        "html",
        "--template",
        "minimal",
        "--organization",
        "<b>Acme Support</b>",
        "--footer",
        "Internal use only",
        "--accent",
        "#12AB34",
    ]);
    assert_eq_code(&out, 0);
    let html = stdout(&out);
    assert!(html.contains("name=\"diagharbor-template\" content=\"minimal\""));
    assert!(html.contains("&lt;b&gt;Acme Support&lt;/b&gt;"));
    assert!(!html.contains("<b>Acme Support</b>"));
    assert!(html.contains("#12ab34"));
    assert!(html.contains("id=\"findings\""));
    assert!(!html.contains("id=\"timeline\""));
    assert!(!html.contains("id=\"inventory\""));
    assert!(html.contains("Internal use only"));

    let out = run(&[
        "export",
        bundle,
        "--format",
        "json",
        "--template",
        "executive",
        "--organization",
        "Acme",
        "--accent",
        "not-a-colour",
    ]);
    assert_eq_code(&out, 0);
    let value = parse_json_stdout(&out);
    assert_eq!(value["template"], "executive");
    assert_eq!(value["branding"]["organization"], "Acme");
    assert!(value["branding"]["accent_color"].is_null());

    let out = run(&["export", bundle, "--template", "unknown"]);
    assert_ne!(code(&out), 0);
}

#[test]
fn merge_cross_host_correlation_json_and_text() {
    let dir = tempdir().unwrap();
    let before = before_bundle(dir.path());
    let after = after_bundle(dir.path());
    let before = before.to_str().unwrap();
    let after = after.to_str().unwrap();

    let out = run(&[
        "merge", before, after, "--label", "web-01", "--label", "db-01", "--window", "5m", "--json",
    ]);
    assert_eq_code(&out, 0);
    let merged = parse_json_stdout(&out);
    assert_eq!(merged["hosts"][0]["label"], "web-01");
    assert_eq!(merged["hosts"][1]["label"], "db-01");
    let entries = merged["entries"].as_array().unwrap();
    assert!(!entries.is_empty());
    // Dated entries are sorted and carry their origin host.
    let mut previous = "";
    for entry in entries {
        let ts = entry["event"]["timestamp_utc"].as_str().unwrap();
        assert!(ts >= previous, "entries must be sorted by UTC timestamp");
        previous = ts;
        assert!(entry["host"] == "web-01" || entry["host"] == "db-01");
    }
    // The naive-timestamp log line stays in the undated list.
    assert!(merged["matched_undated"].as_u64().unwrap() >= 1);
    assert!(merged["undated"]
        .as_array()
        .unwrap()
        .iter()
        .any(|e| e["event"]["timestamp_utc"].is_null()));
    // Events from both hosts within the same window form a cross-host cluster.
    let clusters = merged["clusters"].as_array().unwrap();
    assert!(!clusters.is_empty());
    assert!(clusters.iter().any(|c| c["cross_host"] == true));
    let cross = clusters.iter().find(|c| c["cross_host"] == true).unwrap();
    let hosts = cross["hosts"].as_array().unwrap();
    assert!(hosts.iter().any(|h| h == "web-01"));
    assert!(hosts.iter().any(|h| h == "db-01"));
    // Findings carry origin host labels.
    for finding in merged["findings"].as_array().unwrap() {
        assert!(finding["host"] == "web-01" || finding["host"] == "db-01");
    }

    let out = run(&["merge", before, after, "--window", "5m"]);
    assert_eq_code(&out, 0);
    let text = stdout(&out);
    assert!(text.contains("Cross-host merged view"));
    assert!(text.contains("CROSS-HOST"));
    assert!(text.contains("Undated events"));
    assert!(text.contains("not placed on the UTC axis"));

    // Labels must match bundles one-to-one.
    let out = run(&["merge", before, after, "--label", "only-one"]);
    assert_ne!(code(&out), 0);
    assert!(stderr(&out).contains("labels must match bundles"));

    // Invalid window syntax is rejected.
    let out = run(&["merge", before, "--window", "soon"]);
    assert_ne!(code(&out), 0);
    assert!(stderr(&out).contains("invalid duration"));

    // Window 0s disables clustering.
    let out = run(&["merge", before, after, "--window", "0s", "--json"]);
    assert_eq_code(&out, 0);
    let merged = parse_json_stdout(&out);
    assert!(merged["clusters"].as_array().unwrap().is_empty());
}

#[test]
fn notebook_add_list_run_delete_roundtrip() {
    let dir = tempdir().unwrap();
    let bundle = before_bundle(dir.path());
    let bundle = bundle.to_str().unwrap();
    let db_path = dir.path().join("nb.db");
    let db = db_path.to_str().unwrap();

    // A notebook needs at least one query section.
    let out = run(&["notebook", "add", "empty", "--db", db]);
    assert_ne!(code(&out), 0);
    // Search-only flags require --search.
    let out = run(&["notebook", "add", "bad", "--regex", "--db", db]);
    assert_ne!(code(&out), 0);

    let out = run(&[
        "--json",
        "notebook",
        "add",
        "triage",
        "--description",
        "errors",
        "--db",
        db,
        "--search",
        "ERROR",
        "--ext",
        ".log",
        "--severity",
        "error",
        "--text",
        "login",
        "--min-finding-severity",
        "warning",
    ]);
    assert_eq_code(&out, 0);
    let record = parse_json_stdout(&out);
    assert_eq!(record["name"], "triage");
    let id = record["id"].as_str().unwrap().to_string();
    assert!(db_path.is_file());

    // Duplicate notebook names are rejected.
    let out = run(&["notebook", "add", "triage", "--search", "x", "--db", db]);
    assert_ne!(code(&out), 0);

    let out = run(&["--json", "notebook", "list", "--db", db]);
    assert_eq_code(&out, 0);
    let list = parse_json_stdout(&out);
    assert_eq!(list.as_array().unwrap().len(), 1);

    // Run by name (JSON).
    let out = run(&["notebook", "run", "triage", bundle, "--db", db, "--json"]);
    assert_eq_code(&out, 0);
    let result = parse_json_stdout(&out);
    assert_eq!(result["notebook_id"], id.as_str());
    assert!(result["search"]["hits"]
        .as_array()
        .unwrap()
        .iter()
        .any(|h| h["path"] == "var/log/app.log"));
    let entries = result["timeline"]["entries"].as_array().unwrap();
    assert!(!entries.is_empty());
    assert!(entries.iter().all(|e| e["severity"] == "error"));
    assert!(result["findings"].is_array());

    // Run by id (text).
    let out = run(&["notebook", "run", &id, bundle, "--db", db]);
    assert_eq_code(&out, 0);
    let text = stdout(&out);
    assert!(text.contains("Notebook: triage"));
    assert!(text.contains("Search  :"));
    assert!(text.contains("Timeline:"));

    // Unknown notebook is a not-found error (exit 3).
    let out = run(&["notebook", "run", "missing", bundle, "--db", db]);
    assert_eq!(code(&out), 3);

    // Delete by name, then deleting again fails.
    let out = run(&["notebook", "delete", "triage", "--db", db]);
    assert_eq_code(&out, 0);
    let out = run(&["notebook", "delete", "triage", "--db", db]);
    assert_eq!(code(&out), 3);
    let out = run(&["--json", "notebook", "list", "--db", db]);
    let list = parse_json_stdout(&out);
    assert!(list.as_array().unwrap().is_empty());
}

#[test]
fn nested_archive_listing_and_bounded_file_preview() {
    let dir = tempdir().unwrap();
    let inner_path = write_zip(
        &dir.path().join("inner.zip"),
        &[
            ("app.log", b"ERROR first line\nsecond line\n"),
            ("etc/cfg", b"x=1"),
        ],
    );
    let inner_bytes = fs::read(&inner_path).unwrap();
    let outer = write_zip(
        &dir.path().join("outer.zip"),
        &[("logs/inner.zip", &inner_bytes), ("readme.txt", b"plain")],
    );
    let outer = outer.to_str().unwrap();

    // Listing candidates does not expand anything.
    let out = run(&["nested", outer, "--json"]);
    assert_eq_code(&out, 0);
    let listed = parse_json_stdout(&out);
    let archives = listed["nested_archives"].as_array().unwrap();
    assert_eq!(archives.len(), 1);
    assert_eq!(archives[0]["path"], "logs/inner.zip");
    assert_eq_code(&run(&["nested", outer]), 0);
    assert!(stdout(&run(&["nested", outer])).contains("logs/inner.zip"));

    // Inspect the nested archive in memory.
    let out = run(&["nested", outer, "logs/inner.zip", "--json"]);
    assert_eq_code(&out, 0);
    let inspected = parse_json_stdout(&out);
    assert_eq!(inspected["format"], "zip");
    assert_eq!(inspected["depth"], 1);
    assert_eq!(inspected["entry_count"], 2);
    assert_eq!(inspected["entries"][0]["path"], "app.log");

    // Bounded file preview reports truncation.
    let out = run(&[
        "nested",
        outer,
        "logs/inner.zip",
        "--file",
        "app.log",
        "--max-bytes",
        "5",
        "--json",
    ]);
    assert_eq_code(&out, 0);
    let preview = parse_json_stdout(&out);
    assert_eq!(preview["file"]["text"], "ERROR");
    assert_eq!(preview["file"]["returned_bytes"], 5);
    assert_eq!(preview["file"]["truncated"], true);
    assert_eq!(preview["file"]["valid_utf8"], true);

    let out = run(&["nested", outer, "logs/inner.zip", "--file", "app.log"]);
    assert_eq_code(&out, 0);
    let text = stdout(&out);
    assert!(text.contains("Nested archive: logs/inner.zip (zip, depth 1)"));
    assert!(text.contains("ERROR first line"));

    // Not an archive: unsupported format (exit 5).
    let out = run(&["nested", outer, "readme.txt"]);
    assert_eq!(code(&out), 5);
    assert!(stderr(&out).contains("E_UNSUPPORTED_FORMAT"));

    // Missing entry: not found (exit 3).
    let out = run(&["nested", outer, "missing.zip"]);
    assert_eq!(code(&out), 3);

    // --file requires an entry path.
    let out = run(&["nested", outer, "--file", "app.log"]);
    assert_ne!(code(&out), 0);
}

fn assert_eq_code(out: &Output, expected: i32) {
    assert_eq!(
        code(out),
        expected,
        "unexpected exit code\n--- stdout ---\n{}\n--- stderr ---\n{}",
        stdout(out),
        stderr(out)
    );
}

// ---------------------------------------------------------------------------
// Issue tracker integrations (`issue`)
// ---------------------------------------------------------------------------

struct MockIssueServer {
    base: String,
    received: std::sync::mpsc::Receiver<(String, String, String)>,
    handle: std::thread::JoinHandle<()>,
}

impl MockIssueServer {
    fn start(status: u16, reason: &'static str, body: &'static str) -> Self {
        use std::io::Read;
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        let handle = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buffer = Vec::new();
            let mut chunk = [0u8; 4096];
            let header_end = loop {
                let n = stream.read(&mut chunk).unwrap();
                assert!(n > 0, "connection closed before headers");
                buffer.extend_from_slice(&chunk[..n]);
                if let Some(pos) = buffer.windows(4).position(|w| w == b"\r\n\r\n") {
                    break pos + 4;
                }
            };
            let head = String::from_utf8_lossy(&buffer[..header_end]).to_string();
            let content_length = head
                .lines()
                .find_map(|line| {
                    let (k, v) = line.split_once(':')?;
                    if k.eq_ignore_ascii_case("content-length") {
                        v.trim().parse::<usize>().ok()
                    } else {
                        None
                    }
                })
                .unwrap_or(0);
            while buffer.len() < header_end + content_length {
                let n = stream.read(&mut chunk).unwrap();
                assert!(n > 0, "connection closed before body");
                buffer.extend_from_slice(&chunk[..n]);
            }
            let request_line = head.lines().next().unwrap_or_default().to_string();
            let request_body =
                String::from_utf8_lossy(&buffer[header_end..header_end + content_length])
                    .to_string();
            tx.send((request_line, head, request_body)).unwrap();
            let response = format!(
                "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            stream.write_all(response.as_bytes()).unwrap();
            stream.flush().unwrap();
        });
        Self {
            base: format!("http://{addr}"),
            received: rx,
            handle,
        }
    }
}

#[test]
fn issue_drafts_for_github_gitlab_and_jira() {
    let dir = tempdir().unwrap();
    let bundle = before_bundle(dir.path());
    let bundle_arg = bundle.to_str().unwrap();

    // GitHub draft: redacted by default, labels applied, payload mirrors the draft.
    let out = run(&[
        "issue", bundle_arg, "--target", "github", "--repo", "acme/app", "--label", "support",
        "--label", "triage", "--json",
    ]);
    assert_eq_code(&out, 0);
    let v = parse_json_stdout(&out);
    assert_eq!(v["ok"], true);
    assert_eq!(v["created"], false);
    assert_eq!(v["version"], "1.0");
    assert_eq!(v["target"], "github");
    assert_eq!(
        v["endpoint"],
        "https://api.github.com/repos/acme/app/issues"
    );
    assert_eq!(v["labels"], serde_json::json!(["support", "triage"]));
    assert_eq!(v["redaction"]["applied"], true);
    let title = v["title"].as_str().unwrap();
    let body = v["body"].as_str().unwrap();
    assert!(title.starts_with('['), "title: {title}");
    assert!(!body.contains(SECRET), "body leaked password");
    assert!(!body.contains(API_KEY), "body leaked API key");
    assert!(!title.contains(SECRET));
    assert!(body.contains("## Summary"));
    assert!(body.contains("## Findings"));
    assert!(body.contains("## Limitations"));
    assert!(body.contains("default redaction pass was applied"));
    assert!(v["summary"]["finding_count"].as_u64().unwrap() >= 1);
    assert_eq!(
        v["summary"]["findings_included"],
        v["summary"]["finding_count"]
    );
    assert_eq!(v["payload"]["title"], v["title"]);
    assert_eq!(v["payload"]["body"], v["body"]);
    assert_eq!(v["payload"]["labels"], v["labels"]);
    assert!(v.get("issue").is_none());

    // --no-redact keeps the original text and records that redaction was disabled.
    let out = run(&[
        "issue",
        bundle_arg,
        "--repo",
        "acme/app",
        "--no-redact",
        "--json",
    ]);
    assert_eq_code(&out, 0);
    let v = parse_json_stdout(&out);
    assert_eq!(v["redaction"]["applied"], false);
    assert_eq!(v["redaction"]["redactions"], 0);
    assert!(v["body"]
        .as_str()
        .unwrap()
        .contains("Redaction: **disabled**"));

    // GitLab draft: project path is percent-encoded, labels are comma-joined.
    let out = run(&[
        "issue",
        bundle_arg,
        "--target",
        "gitlab",
        "--repo",
        "group/sub/app",
        "--api-base",
        "https://gitlab.example",
        "--label",
        "support",
        "--json",
    ]);
    assert_eq_code(&out, 0);
    let v = parse_json_stdout(&out);
    assert_eq!(v["target"], "gitlab");
    assert_eq!(
        v["endpoint"],
        "https://gitlab.example/api/v4/projects/group%2Fsub%2Fapp/issues"
    );
    assert_eq!(v["payload"]["labels"], "support");
    assert_eq!(v["payload"]["description"], v["body"]);
    assert_eq!(v["payload"]["title"], v["title"]);

    // Jira draft: fields envelope with project, issue type and labels.
    let out = run(&[
        "issue",
        bundle_arg,
        "--target",
        "jira",
        "--project",
        "OPS",
        "--jira-base",
        "https://acme.atlassian.net",
        "--issue-type",
        "Incident",
        "--label",
        "diagharbor",
        "--title",
        "Custom Jira title",
        "--json",
    ]);
    assert_eq_code(&out, 0);
    let v = parse_json_stdout(&out);
    assert_eq!(v["target"], "jira");
    assert_eq!(v["endpoint"], "https://acme.atlassian.net/rest/api/2/issue");
    assert_eq!(v["title"], "Custom Jira title");
    assert_eq!(v["payload"]["fields"]["project"]["key"], "OPS");
    assert_eq!(v["payload"]["fields"]["issuetype"]["name"], "Incident");
    assert_eq!(v["payload"]["fields"]["summary"], "Custom Jira title");
    assert_eq!(
        v["payload"]["fields"]["labels"],
        serde_json::json!(["diagharbor"])
    );

    // Text mode, draft-only hint and Chinese localization.
    let out = run(&["issue", bundle_arg, "--repo", "acme/app"]);
    assert_eq_code(&out, 0);
    let text = stdout(&out);
    assert!(text.contains("Issue draft for github"), "{text}");
    assert!(text.contains("Endpoint: https://api.github.com/repos/acme/app/issues"));
    assert!(text.contains("Redaction: applied"));
    assert!(text.contains("## Summary"));
    assert!(text.contains("Draft only"));
    let out = run(&["--lang", "zh-CN", "issue", bundle_arg, "--repo", "acme/app"]);
    assert_eq_code(&out, 0);
    assert!(stdout(&out).contains("github 问题单草稿"));

    // --out writes the draft JSON and refuses to overwrite without --force.
    let out_path = dir.path().join("draft.json");
    let out_arg = out_path.to_str().unwrap();
    let out = run(&[
        "issue", bundle_arg, "--repo", "acme/app", "--out", out_arg, "--json",
    ]);
    assert_eq_code(&out, 0);
    let v = parse_json_stdout(&out);
    assert_eq!(v["out"], out_arg);
    let written: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&out_path).unwrap()).unwrap();
    assert_eq!(written["version"], "1.0");
    assert_eq!(written["target"], "github");
    assert_eq!(written["payload"]["title"], v["title"]);
    let out = run(&["issue", bundle_arg, "--repo", "acme/app", "--out", out_arg]);
    assert_eq_code(&out, 7);
    let out = run(&[
        "issue", bundle_arg, "--repo", "acme/app", "--out", out_arg, "--force",
    ]);
    assert_eq_code(&out, 0);
}

#[test]
fn issue_rejects_invalid_invocations() {
    let dir = tempdir().unwrap();
    let bundle = before_bundle(dir.path());
    let bundle_arg = bundle.to_str().unwrap();

    // Missing bundle and --collect.
    let out = run(&["issue", "--repo", "acme/app", "--json"]);
    assert_eq_code(&out, 5);
    assert_eq!(parse_json_stderr(&out)["error"]["code"], "E_PARSE");

    // Missing repository for GitHub/GitLab.
    let out = run(&["issue", bundle_arg, "--target", "github", "--json"]);
    assert_eq_code(&out, 5);
    let out = run(&["issue", bundle_arg, "--target", "gitlab", "--json"]);
    assert_eq_code(&out, 5);

    // Missing Jira project/base and whitespace in Jira labels.
    let out = run(&[
        "issue",
        bundle_arg,
        "--target",
        "jira",
        "--jira-base",
        "https://acme.atlassian.net",
        "--json",
    ]);
    assert_eq_code(&out, 5);
    let out = run(&[
        "issue",
        bundle_arg,
        "--target",
        "jira",
        "--project",
        "OPS",
        "--json",
    ]);
    assert_eq_code(&out, 5);
    let out = run(&[
        "issue",
        bundle_arg,
        "--target",
        "jira",
        "--project",
        "OPS",
        "--jira-base",
        "https://acme.atlassian.net",
        "--label",
        "two words",
        "--json",
    ]);
    assert_eq_code(&out, 5);

    // --collect cannot be combined with a bundle path.
    let out = run(&[
        "issue",
        bundle_arg,
        "--collect",
        dir.path().join("col").to_str().unwrap(),
        "--repo",
        "acme/app",
        "--json",
    ]);
    assert_eq_code(&out, 5);

    // --create without a token in the environment never sends anything.
    let out = run_with_env(
        &[
            "issue",
            bundle_arg,
            "--repo",
            "acme/app",
            "--api-base",
            "http://127.0.0.1:9",
            "--create",
            "--token-env",
            "DIAGHARBOR_TEST_MISSING_TOKEN",
            "--json",
        ],
        &[("DIAGHARBOR_TEST_MISSING_TOKEN", "   ")],
    );
    assert_eq_code(&out, 5);
    let err = parse_json_stderr(&out);
    assert_eq!(err["error"]["code"], "E_PARSE");
    assert!(err["error"]["message"]
        .as_str()
        .unwrap()
        .contains("DIAGHARBOR_TEST_MISSING_TOKEN"));
}

#[test]
fn issue_create_posts_payload_and_reports_created_issue() {
    let dir = tempdir().unwrap();
    let bundle = before_bundle(dir.path());
    let bundle_arg = bundle.to_str().unwrap();
    let server = MockIssueServer::start(
        201,
        "Created",
        r#"{"id": 987, "number": 77, "html_url": "https://github.com/acme/app/issues/77"}"#,
    );
    let out = run_with_env(
        &[
            "issue",
            bundle_arg,
            "--target",
            "github",
            "--repo",
            "acme/app",
            "--api-base",
            &server.base,
            "--label",
            "support",
            "--create",
            "--token-env",
            "DIAGHARBOR_TEST_GH_TOKEN",
            "--json",
        ],
        &[("DIAGHARBOR_TEST_GH_TOKEN", "gh-test-token")],
    );
    assert_eq_code(&out, 0);
    let (request_line, headers, body) = server.received.recv().unwrap();
    server.handle.join().unwrap();
    assert_eq!(request_line, "POST /repos/acme/app/issues HTTP/1.1");
    assert!(
        headers
            .lines()
            .any(|l| l.eq_ignore_ascii_case("authorization: Bearer gh-test-token")),
        "headers: {headers}"
    );
    let sent: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(sent["labels"], serde_json::json!(["support"]));

    let v = parse_json_stdout(&out);
    assert_eq!(v["ok"], true);
    assert_eq!(v["created"], true);
    assert_eq!(v["issue"]["target"], "github");
    assert_eq!(v["issue"]["key"], "#77");
    assert_eq!(v["issue"]["id"], "987");
    assert_eq!(v["issue"]["http_status"], 201);
    assert_eq!(v["issue"]["url"], "https://github.com/acme/app/issues/77");
    assert_eq!(sent["title"], v["title"]);
    assert_eq!(sent["body"], v["body"]);

    // Text mode reports the created issue key and URL.
    let server = MockIssueServer::start(
        201,
        "Created",
        r#"{"id": 1, "number": 78, "html_url": "https://github.com/acme/app/issues/78"}"#,
    );
    let out = run_with_env(
        &[
            "issue",
            bundle_arg,
            "--repo",
            "acme/app",
            "--api-base",
            &server.base,
            "--create",
        ],
        &[("GITHUB_TOKEN", "default-env-token")],
    );
    assert_eq_code(&out, 0);
    let (_, headers, _) = server.received.recv().unwrap();
    server.handle.join().unwrap();
    assert!(headers
        .lines()
        .any(|l| l.eq_ignore_ascii_case("authorization: Bearer default-env-token")));
    assert!(
        stdout(&out).contains("Created github issue #78: https://github.com/acme/app/issues/78")
    );

    // Tracker error responses map to stable exit codes and error codes.
    let server = MockIssueServer::start(401, "Unauthorized", r#"{"message":"Bad credentials"}"#);
    let out = run_with_env(
        &[
            "issue",
            bundle_arg,
            "--repo",
            "acme/app",
            "--api-base",
            &server.base,
            "--create",
            "--json",
        ],
        &[("GITHUB_TOKEN", "bad-token")],
    );
    let _ = server.received.recv();
    server.handle.join().unwrap();
    assert_eq_code(&out, 10);
    let err = parse_json_stderr(&out);
    assert_eq!(err["error"]["code"], "E_OTHER");
    assert!(err["error"]["message"]
        .as_str()
        .unwrap()
        .contains("Bad credentials"));
}

#[test]
fn issue_collect_one_click_collects_then_drafts() {
    let dir = tempdir().unwrap();
    let log = dir.path().join("app.log");
    fs::write(
        &log,
        format!(
            "2025-01-01T10:00:00Z ERROR database connection refused\n2025-01-01T10:00:01Z ERROR login failed password={SECRET}\n"
        ),
    )
    .unwrap();
    let out_dir = dir.path().join("issue-collection");
    let out_dir_arg = out_dir.to_str().unwrap();
    let out = run(&[
        "issue",
        "--collect",
        out_dir_arg,
        "--log",
        log.to_str().unwrap(),
        "--repo",
        "acme/app",
        "--json",
    ]);
    assert_eq_code(&out, 0);
    assert!(out_dir.join("collection.json").is_file());
    assert!(!fs::read_to_string(out_dir.join("logs/app.log"))
        .unwrap()
        .contains(SECRET));
    let v = parse_json_stdout(&out);
    assert_eq!(v["ok"], true);
    assert_eq!(v["created"], false);
    assert_eq!(v["summary"]["adapter_id"], "diagharbor-collect");
    assert_eq!(v["redaction"]["applied"], true);
    assert!(!v["body"].as_str().unwrap().contains(SECRET));

    // Existing collection output is protected unless --force is given.
    let out = run(&[
        "issue",
        "--collect",
        out_dir_arg,
        "--repo",
        "acme/app",
        "--json",
    ]);
    assert_eq_code(&out, 7);
    let out = run(&[
        "issue",
        "--collect",
        out_dir_arg,
        "--repo",
        "acme/app",
        "--force",
        "--json",
    ]);
    assert_eq_code(&out, 0);
}

// ---------------------------------------------------------------------------
// Self-hosted diagnostic center client (v0.9.0)
// ---------------------------------------------------------------------------

const CENTER_ADMIN_TOKEN: &str = "cli-center-admin-token-0123456789";

fn start_center(data_dir: &Path) -> diag_center::CenterHandle {
    let config = diag_center::CenterConfig::new(data_dir)
        .with_bind("127.0.0.1:0")
        .with_bootstrap_token(Some(CENTER_ADMIN_TOKEN.to_string()));
    diag_center::CenterServer::bind(config)
        .unwrap()
        .spawn()
        .unwrap()
}

#[test]
fn center_cli_health_push_list_report_timeline_search_analyze_download_delete() {
    let dir = tempdir().unwrap();
    let handle = start_center(&dir.path().join("center-data"));
    let url = handle.url();
    let bundle = before_bundle(dir.path());
    let bundle_arg = bundle.to_str().unwrap();

    // Health needs no token.
    let out = run_with_env(
        &["center", "health", "--server", &url, "--json"],
        &[
            ("DIAGHARBOR_CENTER_URL", ""),
            ("DIAGHARBOR_CENTER_TOKEN", ""),
        ],
    );
    assert_eq_code(&out, 0);
    let v = parse_json_stdout(&out);
    assert_eq!(v["ok"], true);
    assert_eq!(v["service"], "diagharbor-center");
    assert_eq!(v["api_version"], "1.0");
    assert_eq!(v["bundles"], 0);
    let out = run(&["center", "health", "--server", &url]);
    assert_eq_code(&out, 0);
    assert!(stdout(&out).contains("is healthy"), "{}", stdout(&out));

    // Push through the default token environment variable.
    let env = [
        ("DIAGHARBOR_CENTER_URL", url.as_str()),
        ("DIAGHARBOR_CENTER_TOKEN", CENTER_ADMIN_TOKEN),
    ];
    let out = run_with_env(
        &["center", "push", bundle_arg, "--name", "web-01", "--json"],
        &env,
    );
    assert_eq_code(&out, 0);
    let pushed = parse_json_stdout(&out);
    assert_eq!(pushed["ok"], true);
    assert_eq!(pushed["duplicate"], false);
    let id = pushed["bundle"]["id"].as_str().unwrap().to_string();
    assert!(id.starts_with("bnd-"), "{id}");
    assert_eq!(pushed["bundle"]["name"], "web-01");
    assert_eq!(pushed["bundle"]["uploaded_by"], "admin");

    // Uploading the same bytes again is deduplicated.
    let out = run_with_env(&["center", "push", bundle_arg, "--json"], &env);
    assert_eq_code(&out, 0);
    let again = parse_json_stdout(&out);
    assert_eq!(again["duplicate"], true);
    assert_eq!(again["bundle"]["id"], id.as_str());
    let out = run_with_env(&["center", "push", bundle_arg], &env);
    assert_eq_code(&out, 0);
    assert!(stdout(&out).contains("already exists"), "{}", stdout(&out));

    // Push through a custom --token-env variable.
    let out = run_with_env(
        &[
            "center",
            "push",
            bundle_arg,
            "--server",
            &url,
            "--token-env",
            "CUSTOM_CENTER_TOKEN",
            "--json",
        ],
        &[("CUSTOM_CENTER_TOKEN", CENTER_ADMIN_TOKEN)],
    );
    assert_eq_code(&out, 0);

    // List and show.
    let out = run_with_env(&["center", "list", "--json"], &env);
    assert_eq_code(&out, 0);
    let list = parse_json_stdout(&out);
    assert_eq!(list["bundles"].as_array().unwrap().len(), 1);
    let out = run_with_env(&["center", "list"], &env);
    assert_eq_code(&out, 0);
    assert!(stdout(&out).contains(&id), "{}", stdout(&out));

    let out = run_with_env(&["center", "show", &id, "--json"], &env);
    assert_eq_code(&out, 0);
    assert_eq!(parse_json_stdout(&out)["bundle"]["id"], id.as_str());
    let out = run_with_env(&["center", "show", &id], &env);
    assert_eq_code(&out, 0);
    assert!(stdout(&out).contains("SHA-256"), "{}", stdout(&out));

    // Report: raw Markdown to stdout, HTML/JSON to files, overwrite protected.
    let out = run_with_env(&["center", "report", &id, "--format", "markdown"], &env);
    assert_eq_code(&out, 0);
    assert!(stdout(&out).contains("Demo Linux"), "{}", stdout(&out));
    let out = run_with_env(
        &["center", "report", &id, "--format", "json", "--no-redact"],
        &env,
    );
    assert_eq_code(&out, 0);
    let _: serde_json::Value = serde_json::from_str(&stdout(&out)).unwrap();

    let report_path = dir.path().join("report.html");
    let report_arg = report_path.to_str().unwrap();
    let out = run_with_env(
        &[
            "center", "report", &id, "--format", "html", "--output", report_arg, "--json",
        ],
        &env,
    );
    assert_eq_code(&out, 0);
    assert_eq!(parse_json_stdout(&out)["output"], report_arg);
    let html = fs::read_to_string(&report_path).unwrap();
    assert!(html.contains("<html"), "{html}");
    let out = run_with_env(
        &[
            "center", "report", &id, "--format", "html", "--output", report_arg,
        ],
        &env,
    );
    assert_eq_code(&out, 7);
    let out = run_with_env(
        &[
            "center", "report", &id, "--format", "markdown", "--output", report_arg, "--force",
        ],
        &env,
    );
    assert_eq_code(&out, 0);
    assert!(
        stdout(&out).contains("Saved markdown report"),
        "{}",
        stdout(&out)
    );

    // Timeline and search.
    let out = run_with_env(
        &["center", "timeline", &id, "--limit", "10", "--json"],
        &env,
    );
    assert_eq_code(&out, 0);
    let timeline = parse_json_stdout(&out);
    assert!(
        !timeline["timeline"]["entries"]
            .as_array()
            .unwrap()
            .is_empty(),
        "{timeline}"
    );
    let out = run_with_env(&["center", "timeline", &id], &env);
    assert_eq_code(&out, 0);
    assert!(stdout(&out).contains("Timeline for"), "{}", stdout(&out));

    let out = run_with_env(&["center", "search", &id, "database", "--json"], &env);
    assert_eq_code(&out, 0);
    let search = parse_json_stdout(&out);
    assert!(
        !search["result"]["hits"].as_array().unwrap().is_empty(),
        "{search}"
    );
    let out = run_with_env(&["center", "search", &id, "database"], &env);
    assert_eq_code(&out, 0);
    assert!(
        stdout(&out).contains("var/log/app.log:"),
        "{}",
        stdout(&out)
    );
    let out = run_with_env(&["center", "search", &id, "^ERROR", "--regex"], &env);
    assert_eq_code(&out, 0);
    assert!(stdout(&out).contains("ERROR"), "{}", stdout(&out));
    let out = run_with_env(&["center", "search", &id, "no-such-text-anywhere"], &env);
    assert_eq_code(&out, 0);
    assert!(stdout(&out).contains("No matches"), "{}", stdout(&out));

    // Cross-host analysis with a single stored bundle.
    let out = run_with_env(&["center", "analyze", &id, "--json"], &env);
    assert_eq_code(&out, 0);
    let analysis = parse_json_stdout(&out);
    assert_eq!(analysis["ok"], true);
    assert_eq!(analysis["analysis"]["hosts"].as_array().unwrap().len(), 1);
    let out = run_with_env(&["center", "analyze", &id], &env);
    assert_eq_code(&out, 0);
    assert!(
        stdout(&out).contains("Analyzed 1 bundle(s)"),
        "{}",
        stdout(&out)
    );

    // Download returns the exact uploaded bytes; overwrite protected.
    let download_path = dir.path().join("downloaded.zip");
    let download_arg = download_path.to_str().unwrap();
    let out = run_with_env(
        &[
            "center",
            "download",
            &id,
            "--output",
            download_arg,
            "--json",
        ],
        &env,
    );
    assert_eq_code(&out, 0);
    assert_eq!(
        fs::read(&download_path).unwrap(),
        fs::read(&bundle).unwrap()
    );
    let out = run_with_env(&["center", "download", &id, "--output", download_arg], &env);
    assert_eq_code(&out, 7);
    let out = run_with_env(
        &[
            "center",
            "download",
            &id,
            "--output",
            download_arg,
            "--force",
        ],
        &env,
    );
    assert_eq_code(&out, 0);
    assert!(
        stdout(&out).contains("Downloaded bundle"),
        "{}",
        stdout(&out)
    );

    // Delete, then list is empty.
    let out = run_with_env(&["center", "delete", &id, "--json"], &env);
    assert_eq_code(&out, 0);
    assert_eq!(parse_json_stdout(&out)["deleted"], id.as_str());
    let out = run_with_env(&["center", "list"], &env);
    assert_eq_code(&out, 0);
    assert!(
        stdout(&out).contains("No bundles stored"),
        "{}",
        stdout(&out)
    );
    let out = run_with_env(&["center", "show", &id, "--json"], &env);
    assert_eq_code(&out, 3);
    let err = parse_json_stderr(&out);
    assert_eq!(err["ok"], false);
}

#[test]
fn center_cli_users_roles_and_errors() {
    let dir = tempdir().unwrap();
    let handle = start_center(&dir.path().join("center-data"));
    let url = handle.url();
    let bundle = before_bundle(dir.path());
    let bundle_arg = bundle.to_str().unwrap();
    let admin_env = [
        ("DIAGHARBOR_CENTER_URL", url.as_str()),
        ("DIAGHARBOR_CENTER_TOKEN", CENTER_ADMIN_TOKEN),
    ];

    let out = run_with_env(&["center", "whoami"], &admin_env);
    assert_eq_code(&out, 0);
    assert!(stdout(&out).contains("admin (admin)"), "{}", stdout(&out));

    // Admin creates a viewer and a member; the token is shown once.
    let out = run_with_env(
        &["center", "user-add", "vera", "--role", "viewer", "--json"],
        &admin_env,
    );
    assert_eq_code(&out, 0);
    let created = parse_json_stdout(&out);
    assert_eq!(created["user"]["name"], "vera");
    assert_eq!(created["user"]["role"], "viewer");
    let viewer_token = created["token"].as_str().unwrap().to_string();
    assert_eq!(viewer_token.len(), 64);

    let out = run_with_env(
        &["center", "user-add", "bob", "--role", "member"],
        &admin_env,
    );
    assert_eq_code(&out, 0);
    assert!(
        stdout(&out).contains("Created user bob (member)"),
        "{}",
        stdout(&out)
    );
    assert!(
        stdout(&out).contains("Token (shown once):"),
        "{}",
        stdout(&out)
    );
    let bob_token = stdout(&out)
        .lines()
        .find_map(|l| l.strip_prefix("Token (shown once): "))
        .unwrap()
        .to_string();

    let out = run_with_env(&["center", "users", "--json"], &admin_env);
    assert_eq_code(&out, 0);
    let users = parse_json_stdout(&out);
    assert_eq!(users["users"].as_array().unwrap().len(), 3);
    let out = run_with_env(&["center", "users"], &admin_env);
    assert_eq_code(&out, 0);
    assert!(
        stdout(&out).contains("Users on the center:"),
        "{}",
        stdout(&out)
    );
    assert!(stdout(&out).contains("vera"), "{}", stdout(&out));

    // Viewers can read but not upload, delete or manage users.
    let viewer_env = [
        ("DIAGHARBOR_CENTER_URL", url.as_str()),
        ("DIAGHARBOR_CENTER_TOKEN", viewer_token.as_str()),
    ];
    let out = run_with_env(&["center", "whoami", "--json"], &viewer_env);
    assert_eq_code(&out, 0);
    assert_eq!(parse_json_stdout(&out)["user"]["role"], "viewer");
    let out = run_with_env(&["center", "push", bundle_arg, "--json"], &viewer_env);
    assert_eq_code(&out, 10);
    assert_eq!(parse_json_stderr(&out)["ok"], false);
    let out = run_with_env(
        &["center", "user-add", "eve", "--role", "member", "--json"],
        &viewer_env,
    );
    assert_eq_code(&out, 10);

    // Members can upload; only the uploader or an admin can delete.
    let bob_env = [
        ("DIAGHARBOR_CENTER_URL", url.as_str()),
        ("DIAGHARBOR_CENTER_TOKEN", bob_token.as_str()),
    ];
    let out = run_with_env(&["center", "push", bundle_arg, "--json"], &bob_env);
    assert_eq_code(&out, 0);
    let id = parse_json_stdout(&out)["bundle"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let out = run_with_env(&["center", "delete", &id, "--json"], &viewer_env);
    assert_eq_code(&out, 10);
    let out = run_with_env(&["center", "delete", &id, "--json"], &bob_env);
    assert_eq_code(&out, 0);
    assert_eq!(parse_json_stdout(&out)["deleted"], id.as_str());

    // Delete a user; deleting an unknown user is a 404.
    let out = run_with_env(&["center", "user-delete", "vera", "--json"], &admin_env);
    assert_eq_code(&out, 0);
    assert_eq!(parse_json_stdout(&out)["deleted"], "vera");
    let out = run_with_env(&["center", "user-delete", "vera", "--json"], &admin_env);
    assert_eq_code(&out, 3);
}

#[test]
fn center_cli_validates_server_url_and_token_env() {
    let dir = tempdir().unwrap();
    let handle = start_center(&dir.path().join("center-data"));
    let url = handle.url();
    let empty = [
        ("DIAGHARBOR_CENTER_URL", ""),
        ("DIAGHARBOR_CENTER_TOKEN", ""),
    ];

    // Missing server URL.
    let out = run_with_env(&["center", "health", "--json"], &empty);
    assert_eq_code(&out, 5);
    let err = parse_json_stderr(&out);
    assert_eq!(err["ok"], false);
    assert!(
        err["error"]["message"]
            .as_str()
            .unwrap()
            .contains("DIAGHARBOR_CENTER_URL"),
        "{err}"
    );

    // Missing bearer token.
    let out = run_with_env(&["center", "list", "--server", &url, "--json"], &empty);
    assert_eq_code(&out, 5);
    let err = parse_json_stderr(&out);
    assert!(
        err["error"]["message"]
            .as_str()
            .unwrap()
            .contains("DIAGHARBOR_CENTER_TOKEN"),
        "{err}"
    );

    // Wrong token is rejected by the server.
    let out = run_with_env(
        &["center", "list", "--server", &url, "--json"],
        &[("DIAGHARBOR_CENTER_TOKEN", "not-the-token")],
    );
    assert_eq_code(&out, 10);
    let err = parse_json_stderr(&out);
    assert!(
        err["error"]["message"].as_str().unwrap().contains("401"),
        "{err}"
    );

    // Invalid server URL scheme.
    let out = run_with_env(
        &[
            "center",
            "health",
            "--server",
            "ftp://example.test",
            "--json",
        ],
        &empty,
    );
    assert_eq_code(&out, 5);
    let err = parse_json_stderr(&out);
    assert!(
        err["error"]["message"]
            .as_str()
            .unwrap()
            .contains("http://"),
        "{err}"
    );
}
