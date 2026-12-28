//! JSON, JSONL, YAML, TOML and .env parsers.
//!
//! All parsers return structured values plus line information where applicable.
//! None of them evaluate code, resolve remote references, or expand custom tags.

use serde::{Deserialize, Serialize};
use serde_json::Value;

pub fn parse_json(text: &str) -> Result<Value, String> {
    serde_json::from_str(text).map_err(|e| format!("invalid JSON: {e}"))
}

pub fn parse_yaml(text: &str) -> Result<Value, String> {
    // serde_yaml resolves anchors/aliases in memory only; no tags are executed.
    serde_yaml::from_str::<Value>(text).map_err(|e| format!("invalid YAML: {e}"))
}

pub fn parse_toml(text: &str) -> Result<Value, String> {
    let value: toml::Value = toml::from_str(text).map_err(|e| format!("invalid TOML: {e}"))?;
    serde_json::to_value(value).map_err(|e| format!("unable to convert TOML to JSON: {e}"))
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct JsonlRecord {
    pub line: u64,
    pub value: Value,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JsonlError {
    pub line: u64,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct JsonlResult {
    pub records: Vec<JsonlRecord>,
    pub errors: Vec<JsonlError>,
    pub total_lines: u64,
    pub blank_lines: u64,
}

/// Parse newline-delimited JSON. Invalid lines are reported with their line
/// numbers and do not prevent later valid records from being parsed.
pub fn parse_jsonl(text: &str) -> JsonlResult {
    let mut result = JsonlResult::default();
    for (idx, line) in text.lines().enumerate() {
        let line_no = idx as u64 + 1;
        result.total_lines = line_no;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            result.blank_lines += 1;
            continue;
        }
        match serde_json::from_str::<Value>(trimmed) {
            Ok(value) => result.records.push(JsonlRecord {
                line: line_no,
                value,
            }),
            Err(e) => result.errors.push(JsonlError {
                line: line_no,
                message: e.to_string(),
            }),
        }
    }
    result
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvEntry {
    pub key: String,
    /// `None` when the line assigns no value (`KEY=` yields `Some("")`).
    pub value: Option<String>,
    pub line: u64,
    pub exported: bool,
}

/// Parse a `.env`-style file. No shell expansion, command substitution or
/// interpolation is performed.
pub fn parse_env(text: &str) -> Vec<EnvEntry> {
    let mut entries = Vec::new();
    for (idx, raw_line) in text.lines().enumerate() {
        let line_no = idx as u64 + 1;
        let mut line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let exported = if let Some(rest) = line.strip_prefix("export ") {
            line = rest.trim_start();
            true
        } else {
            false
        };
        let Some((key_raw, value_raw)) = line.split_once('=') else {
            continue;
        };
        let key = key_raw.trim();
        if key.is_empty()
            || !key
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'))
            || key
                .chars()
                .next()
                .map(|c| c.is_ascii_digit())
                .unwrap_or(true)
        {
            continue;
        }
        let value_trimmed = value_raw.trim();
        let value = unquote(value_trimmed);
        entries.push(EnvEntry {
            key: key.to_string(),
            value: Some(value),
            line: line_no,
            exported,
        });
    }
    entries
}

fn unquote(value: &str) -> String {
    let bytes = value.as_bytes();
    if bytes.len() >= 2 {
        let first = bytes[0];
        let last = bytes[bytes.len() - 1];
        if (first == b'"' && last == b'"') || (first == b'\'' && last == b'\'') {
            let inner = &value[1..value.len() - 1];
            if first == b'"' {
                // Minimal escapes only; unknown escapes are preserved verbatim.
                let mut out = String::with_capacity(inner.len());
                let mut chars = inner.chars();
                while let Some(c) = chars.next() {
                    if c == '\\' {
                        match chars.next() {
                            Some('n') => out.push('\n'),
                            Some('r') => out.push('\r'),
                            Some('t') => out.push('\t'),
                            Some('"') => out.push('"'),
                            Some('\\') => out.push('\\'),
                            Some(other) => {
                                out.push('\\');
                                out.push(other);
                            }
                            None => out.push('\\'),
                        }
                    } else {
                        out.push(c);
                    }
                }
                return out;
            }
            return inner.to_string();
        }
    }
    value.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_json() {
        let v = parse_json(r#"{"a":[1,2],"b":true}"#).unwrap();
        assert_eq!(v["a"][1], 2);
        assert!(parse_json("{not json").is_err());
    }

    #[test]
    fn parses_jsonl_with_line_errors() {
        let r = parse_jsonl("{\"a\":1}\n\nnot-json\n{\"b\":2}\n");
        assert_eq!(r.records.len(), 2);
        assert_eq!(r.records[1].line, 4);
        assert_eq!(r.errors.len(), 1);
        assert_eq!(r.errors[0].line, 3);
        assert_eq!(r.blank_lines, 1);
    }

    #[test]
    fn parses_yaml_and_toml() {
        let y = parse_yaml("name: demo\nitems:\n  - one\n  - two\n").unwrap();
        assert_eq!(y["items"][1], "two");
        let t = parse_toml("name = \"demo\"\n[server]\nport = 8080\n").unwrap();
        assert_eq!(t["server"]["port"], 8080);
    }

    #[test]
    fn parses_env_without_executing_anything() {
        let entries = parse_env(
            "# comment\nexport API_URL=https://example.test\nPASSWORD=\"p@ss word\"\nEMPTY=\nBROKEN LINE\n",
        );
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[0].key, "API_URL");
        assert!(entries[0].exported);
        assert_eq!(entries[1].value.as_deref(), Some("p@ss word"));
        assert_eq!(entries[2].value.as_deref(), Some(""));
        // Command substitution is not executed and stays literal text.
        let e = parse_env("X=$(whoami)\n");
        assert_eq!(e[0].value.as_deref(), Some("$(whoami)"));
    }
}
