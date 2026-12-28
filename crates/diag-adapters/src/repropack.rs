//! Adapter for ReproPack bundles.
//!
//! Verified against upstream `snarang181/repropack` source (`src/manifest.rs`,
//! `src/bundle.rs`, `src/capture/env.rs`, `src/capture/tools.rs`):
//! - `repropack.json` manifest: `schema_version` (currently `1`),
//!   `created_at_utc`, `command { argv, cwd }`, `result { exit_code, wall_time_ms }`;
//! - `README.md`, `run.sh`, `logs/stdout.log`, `logs/stderr.log`;
//! - `env/sw_vers.txt`, `env/uname.txt`, `env/sysctl.txt`,
//!   `env/tool_versions.txt` (sections `== tool args ==`);
//! - `repo/head_sha.txt`, `repo/status.txt`, `repo/patch.diff`, `repo/remotes.txt`;
//! - optional `files/`.
//!
//! `run.sh` is never executed. Its presence is reported as raw evidence only.

use crate::common::{
    self, apply_uname, candidate_roots, find_file, read_small, read_text_small,
    DEFAULT_MAX_EVENTS_PER_LOG, DEFAULT_MAX_LOG_BYTES, DEFAULT_MAX_TOTAL_EVENTS,
    MAX_MANIFEST_BYTES,
};
use crate::{AdapterStatus, DetectionResult, DiagnosticAdapter};
use chrono::{DateTime, Utc};
use diag_archive::ArchiveReader;
use diag_core::{
    short_id, DiagError, DiagResult, DiagnosticBundle, DiagnosticFinding, EvidenceRef, Fact,
    RuntimeComponent, Severity, TrustState,
};
use regex::Regex;
use serde::Deserialize;
use std::sync::OnceLock;

pub const SUPPORTED_REPROPACK_SCHEMA: u64 = 1;
const MAX_ENV_FILE_BYTES: u64 = 4 * 1024 * 1024;

#[derive(Debug, Clone, Copy)]
pub struct ReproPackAdapter;

#[derive(Debug, Deserialize)]
struct ReproManifest {
    schema_version: u64,
    #[serde(default)]
    created_at_utc: Option<String>,
    command: ReproCommand,
    result: ReproResult,
}

#[derive(Debug, Deserialize)]
struct ReproCommand {
    #[serde(default)]
    argv: Vec<String>,
    #[serde(default)]
    cwd: String,
}

#[derive(Debug, Deserialize)]
struct ReproResult {
    exit_code: i32,
    #[serde(default)]
    wall_time_ms: u64,
}

struct ReproRoot {
    prefix: Option<String>,
    manifest_path: String,
    manifest: ReproManifest,
}

fn detect_root(source: &dyn ArchiveReader) -> Option<ReproRoot> {
    for prefix in candidate_roots(source) {
        let p = if prefix.is_empty() {
            None
        } else {
            Some(prefix.as_str())
        };
        let Some(manifest_path) = find_file(source, p, "repropack.json") else {
            continue;
        };
        let Some(bytes) = read_small(source, &manifest_path, MAX_MANIFEST_BYTES) else {
            continue;
        };
        let Ok(value) = serde_json::from_slice::<serde_json::Value>(&bytes) else {
            continue;
        };
        // Marker keys specific to the upstream Manifest struct.
        let looks_right = value
            .get("schema_version")
            .and_then(|v| v.as_u64())
            .is_some()
            && value
                .pointer("/command/argv")
                .map(|v| v.is_array())
                .unwrap_or(false)
            && value
                .pointer("/result/exit_code")
                .map(|v| v.is_i64() || v.is_u64())
                .unwrap_or(false);
        if !looks_right {
            continue;
        }
        let Ok(manifest) = serde_json::from_value::<ReproManifest>(value) else {
            continue;
        };
        return Some(ReproRoot {
            prefix: p.map(str::to_string),
            manifest_path,
            manifest,
        });
    }
    None
}

impl DiagnosticAdapter for ReproPackAdapter {
    fn id(&self) -> &'static str {
        "repropack"
    }

    fn name(&self) -> &'static str {
        "ReproPack"
    }

    fn status(&self) -> AdapterStatus {
        AdapterStatus::Beta
    }

    fn detect(&self, source: &dyn ArchiveReader) -> DetectionResult {
        match detect_root(source) {
            Some(root) => {
                let version = root.manifest.schema_version;
                let supported = version == SUPPORTED_REPROPACK_SCHEMA;
                let mut reasons = vec![
                    "repropack.json contains schema_version, command.argv and result.exit_code"
                        .into(),
                    format!("schema_version = {version}"),
                ];
                if !supported {
                    reasons.push(format!(
                        "unsupported ReproPack schema_version {version}; this build supports {SUPPORTED_REPROPACK_SCHEMA}"
                    ));
                }
                DetectionResult {
                    adapter_id: self.id().to_string(),
                    adapter_name: self.name().to_string(),
                    matched: true,
                    confidence: 0.96,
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
                "requires repropack.json with schema_version, command.argv and result.exit_code",
            ),
        }
    }

    fn parse(&self, source: &dyn ArchiveReader) -> DiagResult<DiagnosticBundle> {
        let root = detect_root(source).ok_or_else(|| {
            DiagError::Adapter("ReproPack manifest repropack.json not found".into())
        })?;
        if root.manifest.schema_version != SUPPORTED_REPROPACK_SCHEMA {
            return Err(DiagError::UnsupportedFormat(format!(
                "ReproPack schema_version {} is not supported (supported: {})",
                root.manifest.schema_version, SUPPORTED_REPROPACK_SCHEMA
            )));
        }
        let prefix = root.prefix.as_deref();
        let mut bundle = common::base_bundle(
            source,
            self.id(),
            self.name(),
            self.version(),
            "repropack",
            prefix,
        )?;
        bundle.source.detected_version = Some(root.manifest.schema_version.to_string());
        bundle.source.manifest_path = Some(root.manifest_path.clone());
        if let Some(created) = &root.manifest.created_at_utc {
            match DateTime::parse_from_rfc3339(created) {
                Ok(dt) => bundle.metadata.collected_at = Some(dt.with_timezone(&Utc)),
                Err(_) => bundle.metadata.warnings.push(format!(
                    "repropack.json created_at_utc is not RFC 3339: {created}"
                )),
            }
        }
        let command_line = root
            .manifest
            .command
            .argv
            .iter()
            .map(|a| shell_display(a))
            .collect::<Vec<_>>()
            .join(" ");
        bundle
            .source
            .notes
            .push(format!("recorded command (not executed): {command_line}"));
        if !root.manifest.command.cwd.is_empty() {
            bundle.source.notes.push(format!(
                "recorded working directory: {}",
                root.manifest.command.cwd
            ));
        }
        if find_file(source, prefix, "run.sh").is_some() {
            bundle.source.notes.push(
                "run.sh is present as raw evidence and is never executed by DiagHarbor".into(),
            );
        }

        // Environment captures.
        if let Some(path) = find_file(source, prefix, "env/uname.txt") {
            if let Some(text) = read_text_small(source, &path, 64 * 1024) {
                apply_uname(&mut bundle, &text);
            }
        }
        if let Some(path) = find_file(source, prefix, "env/sw_vers.txt") {
            if let Some(text) = read_text_small(source, &path, 64 * 1024) {
                apply_sw_vers(&mut bundle, &text);
            }
        }
        if let Some(path) = find_file(source, prefix, "env/tool_versions.txt") {
            if let Some(text) = read_text_small(source, &path, MAX_ENV_FILE_BYTES) {
                apply_tool_versions(&mut bundle, &text, &path);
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

        if root.manifest.result.exit_code != 0 {
            let evidence = vec![EvidenceRef::file(root.manifest_path.clone())];
            bundle.findings.push(DiagnosticFinding {
                id: short_id(
                    "fnd",
                    format!("repropack:{}:{}", root.manifest.result.exit_code, root.manifest_path).as_bytes(),
                ),
                rule_id: "REPRO-001".into(),
                title: format!("Recorded command exited with code {}", root.manifest.result.exit_code),
                description: format!(
                    "The ReproPack manifest records exit code {} and wall time {} ms for the captured command. This is an observed result; the cause must be investigated in stdout/stderr and the repository diff.",
                    root.manifest.result.exit_code, root.manifest.result.wall_time_ms
                ),
                severity: Severity::Warning,
                category: "command".into(),
                trust_state: TrustState::Inferred,
                evidence,
                recommendation: Some(
                    "Inspect logs/stdout.log, logs/stderr.log and repo/patch.diff; run.sh is not executed automatically.".into(),
                ),
            });
        }

        bundle.metadata.limitations.push(
            "ReproPack redaction is best-effort and performed by the producer before packaging; it is not independently verified.".into(),
        );
        bundle.metadata.limitations.push(
            "run.sh and repo/ contents are preserved as raw evidence and are never executed or applied.".into(),
        );
        common::finalize_status(&mut bundle);
        Ok(bundle)
    }
}

fn shell_display(arg: &str) -> String {
    if !arg.is_empty()
        && arg
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "/._-:=@%+".contains(c))
    {
        arg.to_string()
    } else {
        format!("'{}'", arg.replace('\'', "'\"'\"'"))
    }
}

fn apply_sw_vers(bundle: &mut DiagnosticBundle, text: &str) {
    let mut name: Option<String> = None;
    let mut version: Option<String> = None;
    for line in text.lines() {
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        let value = v.trim();
        if value.is_empty() {
            continue;
        }
        match k.trim() {
            "ProductName" => name = Some(value.to_string()),
            "ProductVersion" => version = Some(value.to_string()),
            _ => {}
        }
    }
    if let Some(n) = &name {
        bundle.operating_system.name = Fact::observed(n.clone());
    }
    if let Some(v) = &version {
        bundle.operating_system.version = Fact::observed(v.clone());
    }
    match (&name, &version) {
        (Some(n), Some(v)) => {
            bundle.operating_system.pretty_name = Fact::inferred(format!("{n} {v}"));
        }
        (Some(n), None) => {
            bundle.operating_system.pretty_name = Fact::observed(n.clone());
        }
        _ => {}
    }
}

fn version_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\d+\.\d+(?:\.\d+)?").unwrap())
}

fn apply_tool_versions(bundle: &mut DiagnosticBundle, text: &str, path: &str) {
    let mut current_tool: Option<String> = None;
    let mut collected = false;
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("==") && trimmed.ends_with("==") {
            let header = trimmed.trim_matches('=').trim();
            let tool = header.split_whitespace().next().unwrap_or("").to_string();
            if tool.is_empty() || bundle.runtime.len() >= 50 {
                current_tool = None;
            } else {
                current_tool = Some(tool);
            }
            collected = false;
            continue;
        }
        let Some(tool) = &current_tool else {
            continue;
        };
        if collected || trimmed.is_empty() || trimmed.starts_with("---") {
            continue;
        }
        if trimmed.starts_with("Failed to run") {
            collected = true;
            bundle.runtime.push(RuntimeComponent {
                name: tool.clone(),
                kind: "toolchain".into(),
                version: Fact::Unknown,
                evidence: Some(EvidenceRef::file(path)),
            });
            continue;
        }
        let version = version_regex()
            .find(trimmed)
            .map(|m| m.as_str().to_string())
            .unwrap_or_else(|| trimmed.chars().take(120).collect());
        bundle.runtime.push(RuntimeComponent {
            name: tool.clone(),
            kind: "toolchain".into(),
            version: Fact::observed(version),
            evidence: Some(EvidenceRef::file(path)),
        });
        collected = true;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::AdapterRegistry;
    use std::fs;
    use tempfile::tempdir;

    fn fixture(version: u64) -> tempfile::TempDir {
        let dir = tempdir().unwrap();
        let root = dir.path().join("repro_2025-01-01_120000");
        fs::create_dir_all(root.join("logs")).unwrap();
        fs::create_dir_all(root.join("env")).unwrap();
        fs::create_dir_all(root.join("repo")).unwrap();
        fs::write(
            root.join("repropack.json"),
            serde_json::json!({
                "schema_version": version,
                "created_at_utc": "2025-01-01T12:00:00Z",
                "command": {"argv": ["cargo", "test", "--", "demo test"], "cwd": "/home/demo/project"},
                "result": {"exit_code": 101, "wall_time_ms": 1234}
            })
            .to_string(),
        )
        .unwrap();
        fs::write(root.join("README.md"), "# ReproPack Bundle\n").unwrap();
        fs::write(root.join("run.sh"), "#!/usr/bin/env bash\nrm -rf /\n").unwrap();
        fs::write(root.join("logs/stdout.log"), "running 1 test\n").unwrap();
        fs::write(
            root.join("logs/stderr.log"),
            "2025-01-01T12:00:00Z ERROR test failed: assertion left == right\n",
        )
        .unwrap();
        fs::write(
            root.join("env/uname.txt"),
            "Linux demo 6.8.0-demo #1 SMP x86_64 GNU/Linux\n",
        )
        .unwrap();
        fs::write(root.join("env/tool_versions.txt"), "== rustc --version ==\nrustc 1.85.0 (abcd 2025-01-01)\n\n== gcc --version ==\nFailed to run gcc: not found\n").unwrap();
        fs::write(root.join("repo/head_sha.txt"), "deadbeef\n").unwrap();
        dir
    }

    #[test]
    fn detects_and_parses_repropack() {
        let dir = fixture(1);
        let reader = diag_archive::open(dir.path()).unwrap();
        let registry = AdapterRegistry::new();
        let best = registry.detect_best(&*reader);
        assert_eq!(best.adapter_id, "repropack");
        assert_eq!(best.detected_version.as_deref(), Some("1"));
        let (bundle, _) = registry.detect_and_parse(&*reader).unwrap();
        assert_eq!(bundle.metadata.adapter_id, "repropack");
        assert_eq!(
            bundle.source.root_prefix.as_deref(),
            Some("repro_2025-01-01_120000")
        );
        assert_eq!(
            bundle.source.manifest_path.as_deref(),
            Some("repro_2025-01-01_120000/repropack.json")
        );
        assert_eq!(
            bundle
                .operating_system
                .kernel_version
                .value()
                .map(String::as_str),
            Some("6.8.0-demo")
        );
        assert_eq!(
            bundle
                .operating_system
                .architecture
                .value()
                .map(String::as_str),
            Some("x86_64")
        );
        assert_eq!(bundle.runtime.len(), 2);
        assert_eq!(bundle.runtime[0].name, "rustc");
        assert_eq!(
            bundle.runtime[0].version.value().map(String::as_str),
            Some("1.85.0")
        );
        assert!(bundle.findings.iter().any(|f| f.rule_id == "REPRO-001"));
        // run.sh content must never be interpreted as instructions.
        assert!(bundle
            .metadata
            .limitations
            .iter()
            .any(|l| l.contains("never executed")));
    }

    #[test]
    fn unsupported_schema_version_is_explicit() {
        let dir = fixture(2);
        let reader = diag_archive::open(dir.path()).unwrap();
        let d = ReproPackAdapter.detect(&*reader);
        assert!(d.matched && !d.supported);
        assert!(matches!(
            ReproPackAdapter.parse(&*reader),
            Err(DiagError::UnsupportedFormat(_))
        ));
    }
}
