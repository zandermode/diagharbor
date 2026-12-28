//! Line-oriented log parsing into `DiagnosticEvent` records.
//!
//! Every non-empty line is preserved as an event with its 1-based line number, so
//! classification is always traceable back to raw evidence. Lines without an
//! explicit timestamp stay undated.

use crate::encoding::{decode_text, is_probably_binary};
use crate::timestamp::extract_timestamp;
use diag_core::{
    short_id, DiagnosticEvent, EventKind, EvidenceRef, ParseStatus, Severity, TimestampPrecision,
    TimezoneStatus, TrustState,
};
use regex::Regex;
use serde_json::Value;
use std::collections::BTreeMap;
use std::sync::OnceLock;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedLog {
    pub events: Vec<DiagnosticEvent>,
    pub total_lines: u64,
    pub non_empty_lines: u64,
    pub truncated: bool,
    pub encoding: String,
    pub had_encoding_errors: bool,
    pub parse_status: ParseStatus,
}

fn re_critical() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)\b(critical|crit|fatal|panic|emerg|emergency)\b").unwrap())
}
fn re_error() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)\b(error|errors|err|failed|failure|exception|traceback)\b").unwrap()
    })
}
fn re_warning() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)\b(warn|warning|deprecated)\b").unwrap())
}
fn re_debug() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)\b(debug|trace)\b").unwrap())
}
fn re_info() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)\b(info|notice)\b").unwrap())
}
fn re_security() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)\b(auth(?:entication|orization)?|sudo|ssh|sshd|pam|selinux|apparmor|login|failed password|invalid user|permission denied|unauthorized|forbidden|access denied|privilege)\b").unwrap()
    })
}
fn re_network() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)\b(network|tcp|udp|dns|socket|connection|connect(?:ed|ing)?|refused|reset by peer|bind|listen(?:ing)?|nginx|upstream|unreachable|no route to host|tls|ssl|certificate)\b").unwrap()
    })
}
fn re_service() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)\b(systemd|service|unit|daemon|restarted|restarting|restarting|started|stopped|stopping|kubelet|containerd|docker)\b").unwrap()
    })
}
fn re_process() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)\b(process|pid|fork|exec(?:ve)?|oom-kill|oom_kill|killed process|signal|segfault|core dumped)\b").unwrap()
    })
}
fn re_system() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)\b(kernel|boot|booting|mount|filesystem|ext4|xfs|memory|cpu|udev|cron|hardware|firmware|acpi)\b").unwrap()
    })
}
fn re_component() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"([A-Za-z][A-Za-z0-9_.\-]{1,40})(?:\[\d+\])?:").unwrap())
}

/// Map an explicit level token from a structured log to a severity.
pub fn severity_from_token(token: &str) -> Severity {
    match token.trim().to_ascii_lowercase().as_str() {
        "critical" | "crit" | "fatal" | "panic" | "emerg" | "emergency" | "alert" => {
            Severity::Critical
        }
        "error" | "err" => Severity::Error,
        "warn" | "warning" => Severity::Warning,
        "info" | "notice" | "information" => Severity::Info,
        "debug" | "trace" | "verbose" => Severity::Debug,
        _ => Severity::Unknown,
    }
}

/// Infer severity from free text. This is a keyword heuristic and is always used
/// only to label events (the finding rules remain explicitly `Inferred`).
pub fn severity_from_text(text: &str) -> Severity {
    if re_critical().is_match(text) {
        Severity::Critical
    } else if re_error().is_match(text) {
        Severity::Error
    } else if re_warning().is_match(text) {
        Severity::Warning
    } else if re_debug().is_match(text) {
        Severity::Debug
    } else if re_info().is_match(text) {
        Severity::Info
    } else {
        Severity::Unknown
    }
}

/// Classify an event into the timeline event-type taxonomy.
pub fn classify_kind(message: &str, severity: Severity) -> EventKind {
    if re_security().is_match(message) {
        EventKind::Security
    } else if re_network().is_match(message) {
        EventKind::Network
    } else if re_service().is_match(message) {
        EventKind::Service
    } else if re_process().is_match(message) {
        EventKind::Process
    } else if re_system().is_match(message) {
        EventKind::System
    } else {
        match severity {
            Severity::Critical | Severity::Error => EventKind::Error,
            Severity::Warning => EventKind::Warning,
            Severity::Debug => EventKind::Debug,
            Severity::Info | Severity::Unknown => EventKind::Info,
        }
    }
}

fn extract_component(line: &str) -> Option<String> {
    const STOP: &[&str] = &[
        "error",
        "warn",
        "warning",
        "info",
        "debug",
        "notice",
        "fatal",
        "critical",
        "trace",
        "http",
        "https",
        "err",
        "level",
        "msg",
        "time",
        "timestamp",
    ];
    for cap in re_component().captures_iter(line) {
        let candidate = cap.get(1)?.as_str();
        if STOP.contains(&candidate.to_ascii_lowercase().as_str()) {
            continue;
        }
        // Avoid matching the timestamp's own colon (`2025-01-01T10:20:30`).
        if candidate
            .chars()
            .all(|c| c.is_ascii_digit() || c == '-' || c == 'T')
        {
            continue;
        }
        return Some(candidate.to_string());
    }
    None
}

/// Parse decoded log text. `max_events` bounds memory and CPU for hostile inputs.
pub fn parse_log_text(path: &str, text: &str, max_events: usize) -> ParsedLog {
    let mut events = Vec::new();
    let mut total_lines = 0u64;
    let mut non_empty_lines = 0u64;
    let mut truncated = false;

    for (idx, line) in text.lines().enumerate() {
        let line_no = idx as u64 + 1;
        total_lines = line_no;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        non_empty_lines += 1;
        if events.len() >= max_events {
            truncated = true;
            continue;
        }
        events.push(parse_line(path, line_no, line, trimmed));
    }

    let parse_status = if events.is_empty() {
        ParseStatus::Unparsed
    } else if truncated {
        ParseStatus::Partial
    } else {
        ParseStatus::Parsed
    };

    ParsedLog {
        events,
        total_lines,
        non_empty_lines,
        truncated,
        encoding: "utf-8".into(),
        had_encoding_errors: false,
        parse_status,
    }
}

/// Decode bytes (UTF-8/UTF-16, lossy fallback flagged) and parse log lines.
pub fn parse_log_bytes(path: &str, bytes: &[u8], max_events: usize) -> ParsedLog {
    if is_probably_binary(bytes) {
        return ParsedLog {
            events: Vec::new(),
            total_lines: 0,
            non_empty_lines: 0,
            truncated: false,
            encoding: "binary".into(),
            had_encoding_errors: false,
            parse_status: ParseStatus::Unparsed,
        };
    }
    let decoded = decode_text(bytes);
    let mut parsed = parse_log_text(path, &decoded.text, max_events);
    parsed.encoding = decoded.encoding;
    parsed.had_encoding_errors = decoded.had_errors;
    if decoded.had_errors && parsed.parse_status == ParseStatus::Parsed {
        parsed.parse_status = ParseStatus::Partial;
    }
    parsed
}

fn parse_line(path: &str, line_no: u64, raw_line: &str, trimmed: &str) -> DiagnosticEvent {
    let mut fields = BTreeMap::new();
    let mut severity_override: Option<Severity> = None;
    let mut timestamp = None;
    let mut message = trimmed.to_string();
    let mut component = extract_component(trimmed);

    if trimmed.starts_with('{') && trimmed.ends_with('}') {
        if let Ok(Value::Object(map)) = serde_json::from_str::<Value>(trimmed) {
            for (k, v) in &map {
                if fields.len() >= 32 {
                    break;
                }
                match v {
                    Value::String(s) => {
                        fields.insert(k.clone(), s.clone());
                    }
                    Value::Number(n) => {
                        fields.insert(k.clone(), n.to_string());
                    }
                    Value::Bool(b) => {
                        fields.insert(k.clone(), b.to_string());
                    }
                    _ => {}
                }
            }
            let level_key = ["level", "severity", "lvl", "log.level"]
                .iter()
                .find(|k| map.contains_key(**k));
            if let Some(k) = level_key {
                if let Some(Value::String(s)) = map.get(*k) {
                    severity_override = Some(severity_from_token(s));
                }
            }
            let msg_key = ["msg", "message", "event", "log"]
                .iter()
                .find(|k| matches!(map.get(**k), Some(Value::String(_))));
            if let Some(k) = msg_key {
                if let Some(Value::String(s)) = map.get(*k) {
                    message = s.clone();
                }
            }
            let ts_key = [
                "timestamp",
                "time",
                "ts",
                "@timestamp",
                "datetime",
                "created_at",
            ]
            .iter()
            .find(|k| map.contains_key(**k));
            if let Some(k) = ts_key {
                match map.get(*k) {
                    Some(Value::String(s)) => timestamp = extract_timestamp(s),
                    Some(Value::Number(n)) => {
                        timestamp = extract_timestamp(&format!("{n} "));
                    }
                    _ => {}
                }
            }
            if let Some(c) = fields
                .get("component")
                .or_else(|| fields.get("logger"))
                .or_else(|| fields.get("service"))
                .cloned()
            {
                component = Some(c);
            }
        }
    }

    if timestamp.is_none() {
        timestamp = extract_timestamp(raw_line);
    }

    let severity = match severity_override {
        Some(s) if s != Severity::Unknown => s,
        _ => severity_from_text(&message),
    };
    let kind = classify_kind(&message, severity);

    let (timestamp_utc, timestamp_raw, timezone, tz_offset_minutes, timestamp_precision) =
        match timestamp {
            Some(ts) => (
                ts.utc,
                Some(ts.raw),
                ts.timezone,
                ts.offset_minutes,
                ts.precision,
            ),
            None => (
                None,
                None,
                TimezoneStatus::Unspecified,
                None,
                TimestampPrecision::Unknown,
            ),
        };

    let id = short_id("evt", format!("{path}:{line_no}:{raw_line}").as_bytes());
    DiagnosticEvent {
        id,
        timestamp_utc,
        timestamp_raw,
        timezone,
        tz_offset_minutes,
        timestamp_precision,
        kind,
        severity,
        message,
        component,
        fields,
        evidence: EvidenceRef::line(path, line_no),
        trust_state: TrustState::Observed,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_mixed_log_lines_and_preserves_evidence() {
        let text = "2025-01-01T10:00:00Z INFO service started\n\
                    2025-01-01T10:00:05Z ERROR connection refused to db:5432\n\
                    2025-01-01 10:00:06 WARN naive timestamp warning\n";
        let parsed = parse_log_text("var/log/app.log", text, 100);
        assert_eq!(parsed.events.len(), 3);
        assert_eq!(parsed.parse_status, ParseStatus::Parsed);
        assert_eq!(parsed.events[0].severity, Severity::Info);
        assert_eq!(parsed.events[1].severity, Severity::Error);
        assert_eq!(parsed.events[1].kind, EventKind::Network);
        assert_eq!(parsed.events[1].evidence.line, Some(2));
        assert!(parsed.events[1].timestamp_utc.is_some());
        assert!(parsed.events[2].timestamp_utc.is_none());
        assert_eq!(parsed.events[2].timezone, TimezoneStatus::Unspecified);
        assert_eq!(parsed.events[2].severity, Severity::Warning);
    }

    #[test]
    fn security_keywords_win_over_generic_error() {
        let parsed = parse_log_text(
            "auth.log",
            "sshd[42]: Failed password for root from 10.0.0.5",
            10,
        );
        assert_eq!(parsed.events[0].kind, EventKind::Security);
        assert_eq!(parsed.events[0].severity, Severity::Error);
        assert_eq!(parsed.events[0].component.as_deref(), Some("sshd"));
    }

    #[test]
    fn parses_json_lines_with_structured_fields() {
        let line = r#"{"time":"2025-01-01T10:00:00+02:00","level":"warn","msg":"disk almost full","service":"storage","free":12}"#;
        let parsed = parse_log_text("app.jsonl", line, 10);
        let ev = &parsed.events[0];
        assert_eq!(ev.severity, Severity::Warning);
        assert_eq!(ev.message, "disk almost full");
        assert_eq!(
            ev.fields.get("service").map(String::as_str),
            Some("storage")
        );
        assert_eq!(ev.fields.get("free").map(String::as_str), Some("12"));
        assert_eq!(
            ev.timestamp_utc.unwrap().to_rfc3339(),
            "2025-01-01T08:00:00+00:00"
        );
    }

    #[test]
    fn truncates_at_max_events_but_counts_all_lines() {
        let text = (0..10)
            .map(|i| format!("line {i}"))
            .collect::<Vec<_>>()
            .join("\n");
        let parsed = parse_log_text("a.log", &text, 4);
        assert_eq!(parsed.events.len(), 4);
        assert!(parsed.truncated);
        assert_eq!(parsed.total_lines, 10);
        assert_eq!(parsed.parse_status, ParseStatus::Partial);
    }

    #[test]
    fn binary_input_is_unparsed_not_garbage_events() {
        let parsed = parse_log_bytes("blob.bin", b"abc\0def\x01\x02", 100);
        assert!(parsed.events.is_empty());
        assert_eq!(parsed.parse_status, ParseStatus::Unparsed);
    }

    #[test]
    fn invalid_utf8_is_flagged() {
        let parsed = parse_log_bytes("bad.log", b"2025-01-01T00:00:00Z ERROR bad\xffbyte\n", 100);
        assert!(parsed.had_encoding_errors);
        assert_eq!(parsed.parse_status, ParseStatus::Partial);
        assert_eq!(parsed.events.len(), 1);
    }
}
