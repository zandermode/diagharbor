//! Parsing primitives shared by adapters and analysis engines.

pub mod encoding;
pub mod logparse;
pub mod structured;
pub mod timestamp;

pub use encoding::{decode_text, is_probably_binary, DecodedText};
pub use logparse::{parse_log_bytes, parse_log_text, ParsedLog};
pub use structured::{
    parse_env, parse_json, parse_jsonl, parse_toml, parse_yaml, EnvEntry, JsonlResult,
};
pub use timestamp::{extract_timestamp, ParsedTimestamp};

use diag_core::FileCategory;
use std::path::Path;

/// Classify a file path into a coarse category. This is a hint for browsing and
/// parsing; it is never used to claim a bundle format by itself.
pub fn classify_path(path: &str) -> FileCategory {
    let lower = path.to_ascii_lowercase();
    let name = lower.rsplit('/').next().unwrap_or(&lower);

    if name.ends_with(".zip")
        || name.ends_with(".tar")
        || name.ends_with(".tar.gz")
        || name.ends_with(".tgz")
        || name.ends_with(".tar.xz")
        || name.ends_with(".txz")
    {
        return FileCategory::NestedArchive;
    }
    if name == "manifest.json"
        || name == "sos_reports/manifest.json"
        || name == "repropack.json"
        || name == "version.yaml"
    {
        return FileCategory::Manifest;
    }
    if name.ends_with(".json") {
        return FileCategory::Json;
    }
    if name.ends_with(".jsonl") || name.ends_with(".ndjson") {
        return FileCategory::Json;
    }
    if name.ends_with(".yaml") || name.ends_with(".yml") {
        return FileCategory::Yaml;
    }
    if name.ends_with(".toml") {
        return FileCategory::Toml;
    }
    if name == ".env" || name.starts_with(".env.") || name.ends_with(".env") {
        return FileCategory::Env;
    }
    if name.ends_with(".log")
        || lower.contains("/log/")
        || lower.contains("/logs/")
        || lower.starts_with("var/log/")
        || lower.contains("messages")
        || lower.contains("syslog")
        || lower.contains("dmesg")
        || name.starts_with("journalctl")
        || name.ends_with(".out")
    {
        return FileCategory::Log;
    }
    if name.ends_with(".conf")
        || name.ends_with(".cfg")
        || name.ends_with(".ini")
        || name.ends_with(".properties")
        || lower.starts_with("etc/")
    {
        return FileCategory::Config;
    }
    if lower.starts_with("sos_commands/")
        || lower.starts_with("host-collectors/")
        || lower.contains("/commands/")
        || name.starts_with("rpm_-q")
        || name.starts_with("dpkg")
        || name.contains("systemctl")
    {
        return FileCategory::CommandOutput;
    }
    if name.ends_with(".txt")
        || name.ends_with(".md")
        || name.ends_with(".rst")
        || name == "os-release"
        || name == "hostname"
        || name == "environment"
    {
        return FileCategory::Text;
    }
    FileCategory::Other
}

/// True when a path is a well-known log location (used by adapters).
pub fn is_log_path(path: &str) -> bool {
    classify_path(path) == FileCategory::Log
}

/// File name component of a normalized path.
pub fn file_name(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

/// Strip one common top-level directory from every path, when present.
pub fn common_root_prefix(paths: &[String]) -> Option<String> {
    let first = paths.first()?;
    let prefix = first.split('/').next()?;
    if prefix.is_empty()
        || !paths
            .iter()
            .all(|p| p == prefix || p.starts_with(&format!("{prefix}/")))
    {
        return None;
    }
    Some(prefix.to_string())
}

/// Strip a root prefix from a path (`prefix/rest` -> `rest`).
pub fn strip_root<'a>(path: &'a str, prefix: Option<&str>) -> &'a str {
    match prefix {
        Some(p) if path == p => "",
        Some(p) => path
            .strip_prefix(p)
            .and_then(|r| r.strip_prefix('/'))
            .unwrap_or(path),
        None => path,
    }
}

/// Convenience: extension in lowercase without the dot.
pub fn extension(path: &str) -> Option<String> {
    Path::new(path)
        .extension()
        .map(|e| e.to_string_lossy().to_ascii_lowercase())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_common_paths() {
        assert_eq!(classify_path("var/log/messages"), FileCategory::Log);
        assert_eq!(classify_path("etc/os-release"), FileCategory::Config);
        assert_eq!(classify_path("config/app.yaml"), FileCategory::Yaml);
        assert_eq!(
            classify_path("nested/inner.tar.gz"),
            FileCategory::NestedArchive
        );
        assert_eq!(
            classify_path("repro_1/repropack.json"),
            FileCategory::Manifest
        );
    }

    #[test]
    fn strips_common_prefix() {
        let paths = vec!["root/a".to_string(), "root/b/c".to_string()];
        assert_eq!(common_root_prefix(&paths).as_deref(), Some("root"));
        assert_eq!(strip_root("root/a", Some("root")), "a");
        let mixed = vec!["root/a".to_string(), "other/b".to_string()];
        assert!(common_root_prefix(&mixed).is_none());
    }
}
