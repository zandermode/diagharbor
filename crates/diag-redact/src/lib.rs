//! Redaction of secrets and personal data.
//!
//! This crate is a pure text transformation. It never opens, modifies or
//! overwrites the original diagnostic bundle; callers decide what to do with the
//! returned text. Redaction is best-effort pattern matching and is not a
//! guarantee that all sensitive data has been removed.

use diag_core::{DiagError, DiagResult};
use regex::Regex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

/// Maximum number of detailed match previews retained in a result. Redaction of
/// the text itself is never truncated; only the preview list is capped.
pub const MAX_STORED_MATCHES: usize = 5_000;
/// Maximum characters of the original sensitive value kept for Before/After
/// preview. Longer values (for example private keys) are truncated.
pub const MAX_PREVIEW_CHARS: usize = 160;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RedactionCategory {
    ApiKey,
    AccessToken,
    Password,
    Jwt,
    Bearer,
    PrivateKey,
    DatabaseUrl,
    Email,
    IpAddress,
    PhoneNumber,
    SensitiveEnvVar,
    Custom,
}

impl RedactionCategory {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::ApiKey => "api_key",
            Self::AccessToken => "access_token",
            Self::Password => "password",
            Self::Jwt => "jwt",
            Self::Bearer => "bearer",
            Self::PrivateKey => "private_key",
            Self::DatabaseUrl => "database_url",
            Self::Email => "email",
            Self::IpAddress => "ip_address",
            Self::PhoneNumber => "phone_number",
            Self::SensitiveEnvVar => "sensitive_env_var",
            Self::Custom => "custom",
        }
    }

    pub fn label(&self) -> &'static str {
        match self {
            Self::ApiKey => "API keys",
            Self::AccessToken => "Access tokens",
            Self::Password => "Passwords",
            Self::Jwt => "JWT",
            Self::Bearer => "Bearer tokens",
            Self::PrivateKey => "Private keys",
            Self::DatabaseUrl => "Database URLs",
            Self::Email => "Email addresses",
            Self::IpAddress => "IP addresses",
            Self::PhoneNumber => "Phone numbers",
            Self::SensitiveEnvVar => "Sensitive environment variables",
            Self::Custom => "Custom rules",
        }
    }

    pub fn all_builtin() -> Vec<RedactionCategory> {
        vec![
            Self::ApiKey,
            Self::AccessToken,
            Self::Password,
            Self::Jwt,
            Self::Bearer,
            Self::PrivateKey,
            Self::DatabaseUrl,
            Self::Email,
            Self::IpAddress,
            Self::PhoneNumber,
            Self::SensitiveEnvVar,
        ]
    }
}

/// A user-supplied regex rule. `pattern` is compiled with the `regex` crate
/// (linear time, no backtracking). When `replacement` is omitted the placeholder
/// `[REDACTED:custom:<id>]` is used.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustomRule {
    pub id: String,
    pub name: String,
    pub pattern: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replacement: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedactionConfig {
    /// Enabled built-in categories.
    pub builtin_categories: BTreeSet<RedactionCategory>,
    #[serde(default)]
    pub custom_rules: Vec<CustomRule>,
    /// Literal values that must never be redacted (for example a public example
    /// key). Matching is exact against the sensitive value, not the whole line.
    #[serde(default)]
    pub whitelist: Vec<String>,
}

impl Default for RedactionConfig {
    fn default() -> Self {
        Self {
            builtin_categories: RedactionCategory::all_builtin().into_iter().collect(),
            custom_rules: Vec::new(),
            whitelist: Vec::new(),
        }
    }
}

impl RedactionConfig {
    pub fn with_categories(categories: &[RedactionCategory]) -> Self {
        Self {
            builtin_categories: categories.iter().copied().collect(),
            custom_rules: Vec::new(),
            whitelist: Vec::new(),
        }
    }

    pub fn with_custom(mut self, rules: Vec<CustomRule>) -> Self {
        self.custom_rules = rules;
        self
    }

    pub fn with_whitelist(mut self, values: Vec<String>) -> Self {
        self.whitelist = values;
        self
    }

    pub fn set_enabled(&mut self, category: RedactionCategory, enabled: bool) {
        if enabled {
            self.builtin_categories.insert(category);
        } else {
            self.builtin_categories.remove(&category);
        }
    }
}

/// One redaction occurrence. `before` is a truncated preview of the sensitive
/// value; the full value is never duplicated into this structure.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedactionMatch {
    pub rule_id: String,
    pub category: RedactionCategory,
    pub start: usize,
    pub end: usize,
    pub line: usize,
    pub column: usize,
    pub before: String,
    pub after: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedactionResult {
    pub text: String,
    pub matches: Vec<RedactionMatch>,
    pub matches_truncated: bool,
    pub total_redactions: usize,
    pub counts_by_category: BTreeMap<String, usize>,
    pub input_sha256: String,
    pub output_sha256: String,
}

struct BuiltinRule {
    id: &'static str,
    category: RedactionCategory,
    regex: Regex,
    /// Capture groups that may hold the sensitive value. Empty means whole match.
    value_groups: &'static [usize],
}

fn builtin_rule_defs() -> Vec<(
    &'static str,
    RedactionCategory,
    &'static str,
    &'static [usize],
)> {
    use RedactionCategory::*;
    vec![
        (
            "private-key",
            PrivateKey,
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
            &[],
        ),
        (
            "jwt",
            Jwt,
            r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b",
            &[],
        ),
        (
            "bearer",
            Bearer,
            r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{8,}",
            &[],
        ),
        (
            "database-url",
            DatabaseUrl,
            r#"(?i)\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|amqp|mssql|sqlserver|clickhouse|oracle)://[^\s"'<>]+"#,
            &[],
        ),
        (
            "aws-access-key",
            ApiKey,
            r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b",
            &[],
        ),
        (
            "github-token",
            AccessToken,
            r"\b(?:ghp|gho|ghu|ghs|ghr|github_pat)_[A-Za-z0-9_]{20,}\b",
            &[],
        ),
        (
            "openai-style-key",
            AccessToken,
            r"\bsk-[A-Za-z0-9_-]{20,}\b",
            &[],
        ),
        (
            "slack-token",
            AccessToken,
            r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b",
            &[],
        ),
        ("google-api-key", ApiKey, r"\bAIza[0-9A-Za-z_-]{35}\b", &[]),
        (
            "api-key-assignment",
            ApiKey,
            r#"(?i)\b(?:api[_-]?key|apikey|secret[_-]?key|client[_-]?secret|access[_-]?key)["']?\s*[:=]\s*(?:"([^"\r\n]{4,})"|'([^'\r\n]{4,})'|([A-Za-z0-9._~+/=-]{8,}))"#,
            &[1, 2, 3],
        ),
        (
            "sensitive-env-var",
            SensitiveEnvVar,
            r#"(?m)^[ \t]*(?:export[ \t]+)?([A-Z][A-Z0-9_]*(?:PASSWORD|PASSWD|SECRET|TOKEN|API_KEY|APIKEY|ACCESS_KEY|PRIVATE_KEY|CREDENTIALS?|AUTH)[A-Z0-9_]*)[ \t]*=[ \t]*(?:"([^"\r\n]*)"|'([^'\r\n]*)'|([^\s#\r\n]+))"#,
            &[2, 3, 4],
        ),
        (
            "password-assignment",
            Password,
            r#"(?i)\b(?:password|passwd|pwd|passphrase)["']?\s*[:=]\s*(?:"([^"\r\n]{1,})"|'([^'\r\n]{1,})'|([^\s"',;<>]{1,}))"#,
            &[1, 2, 3],
        ),
        (
            "email",
            Email,
            r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b",
            &[],
        ),
        (
            "ipv4",
            IpAddress,
            r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b",
            &[],
        ),
        (
            "ipv6-full",
            IpAddress,
            r"\b(?:[0-9A-Fa-f]{1,4}:){7}[0-9A-Fa-f]{1,4}\b",
            &[],
        ),
        (
            "ipv6-compressed",
            IpAddress,
            r"\b(?:[0-9A-Fa-f]{1,4}:){1,7}:(?:[0-9A-Fa-f]{1,4}(?::[0-9A-Fa-f]{1,4}){0,6})?\b",
            &[],
        ),
        (
            "phone",
            PhoneNumber,
            r"\b(?:\+\d{1,3}[\s.-]?)?(?:\(\d{2,4}\)[\s.-]?|\d{3}[\s.-])\d{3,4}[\s.-]\d{3,4}\b",
            &[],
        ),
    ]
}

fn compile_builtin_rules(config: &RedactionConfig) -> DiagResult<Vec<BuiltinRule>> {
    let mut rules = Vec::new();
    for (id, category, pattern, value_groups) in builtin_rule_defs() {
        if !config.builtin_categories.contains(&category) {
            continue;
        }
        let regex = Regex::new(pattern).map_err(|e| {
            DiagError::Other(format!(
                "built-in redaction rule '{id}' failed to compile: {e}"
            ))
        })?;
        rules.push(BuiltinRule {
            id,
            category,
            regex,
            value_groups,
        });
    }
    Ok(rules)
}

struct Candidate {
    start: usize,
    end: usize,
    priority: usize,
    rule_id: String,
    category: RedactionCategory,
    replacement: String,
}

fn placeholder(category: RedactionCategory) -> String {
    format!("[REDACTED:{}]", category.as_str())
}

fn is_already_redacted(value: &str) -> bool {
    value.starts_with("[REDACTED:") && value.ends_with(']')
}

fn preview(value: &str) -> String {
    if value.chars().count() <= MAX_PREVIEW_CHARS {
        value.to_string()
    } else {
        let mut s: String = value.chars().take(MAX_PREVIEW_CHARS).collect();
        s.push('…');
        s
    }
}

#[allow(clippy::too_many_arguments)]
fn collect_from_regex(
    regex: &Regex,
    value_groups: &[usize],
    rule_id: &str,
    category: RedactionCategory,
    replacement: &str,
    priority: usize,
    text: &str,
    whitelist: &[String],
    candidates: &mut Vec<Candidate>,
) {
    for caps in regex.captures_iter(text) {
        let range = if value_groups.is_empty() {
            caps.get(0).map(|m| (m.start(), m.end()))
        } else {
            value_groups
                .iter()
                .find_map(|g| caps.get(*g).map(|m| (m.start(), m.end())))
        };
        let Some((start, end)) = range else { continue };
        if start >= end {
            continue;
        }
        let value = &text[start..end];
        if is_already_redacted(value) {
            continue;
        }
        if whitelist.iter().any(|w| !w.is_empty() && w == value) {
            continue;
        }
        candidates.push(Candidate {
            start,
            end,
            priority,
            rule_id: rule_id.to_string(),
            category,
            replacement: replacement.to_string(),
        });
    }
}

fn line_starts(text: &str) -> Vec<usize> {
    let mut starts = vec![0usize];
    for (i, b) in text.bytes().enumerate() {
        if b == b'\n' {
            starts.push(i + 1);
        }
    }
    starts
}

struct CompiledCustom {
    id: String,
    regex: Regex,
    replacement: String,
}

/// A compiled redaction configuration. Reuse one `Redactor` across many strings
/// (for example while rendering a report) to avoid recompiling regexes.
pub struct Redactor {
    rules: Vec<BuiltinRule>,
    custom: Vec<CompiledCustom>,
    whitelist: Vec<String>,
}

impl Redactor {
    pub fn new(config: &RedactionConfig) -> DiagResult<Self> {
        let rules = compile_builtin_rules(config)?;
        let mut seen_ids = BTreeSet::new();
        let mut custom = Vec::new();
        for rule in &config.custom_rules {
            let id = rule.id.trim();
            if id.is_empty() {
                return Err(DiagError::Parse(
                    "custom redaction rule id must not be empty".into(),
                ));
            }
            if !seen_ids.insert(id.to_string()) {
                return Err(DiagError::Parse(format!(
                    "duplicate custom redaction rule id '{id}'"
                )));
            }
            let regex = Regex::new(&rule.pattern).map_err(|e| {
                DiagError::Parse(format!(
                    "custom redaction rule '{id}' has an invalid regex: {e}"
                ))
            })?;
            custom.push(CompiledCustom {
                id: id.to_string(),
                regex,
                replacement: rule.replacement_or_default(id),
            });
        }
        Ok(Self {
            rules,
            custom,
            whitelist: config.whitelist.clone(),
        })
    }

    /// Redact one string. The original string is never modified.
    pub fn redact(&self, text: &str) -> RedactionResult {
        let mut candidates: Vec<Candidate> = Vec::new();

        for (priority, rule) in self.rules.iter().enumerate() {
            let replacement = placeholder(rule.category);
            collect_from_regex(
                &rule.regex,
                rule.value_groups,
                rule.id,
                rule.category,
                &replacement,
                priority,
                text,
                &self.whitelist,
                &mut candidates,
            );
        }

        for (offset, custom) in self.custom.iter().enumerate() {
            let priority = self.rules.len() + offset;
            collect_from_regex(
                &custom.regex,
                &[],
                &format!("custom:{}", custom.id),
                RedactionCategory::Custom,
                &custom.replacement,
                priority,
                text,
                &self.whitelist,
                &mut candidates,
            );
        }

        // Prefer earlier matches; on identical start prefer the longer match, then
        // the earlier rule in priority order. This makes `Bearer <jwt>` one match
        // rather than nested partial matches.
        candidates.sort_by(|a, b| {
            a.start
                .cmp(&b.start)
                .then_with(|| b.end.cmp(&a.end))
                .then_with(|| a.priority.cmp(&b.priority))
        });

        let starts = line_starts(text);
        let mut accepted: Vec<Candidate> = Vec::new();
        let mut last_end = 0usize;
        for c in candidates {
            if c.start < last_end {
                continue;
            }
            last_end = c.end;
            accepted.push(c);
        }

        let mut out = String::with_capacity(text.len());
        let mut cursor = 0usize;
        let mut counts: BTreeMap<String, usize> = BTreeMap::new();
        let mut matches = Vec::new();
        let mut matches_truncated = false;
        for c in &accepted {
            out.push_str(&text[cursor..c.start]);
            out.push_str(&c.replacement);
            cursor = c.end;
            *counts.entry(c.category.as_str().to_string()).or_insert(0) += 1;
            if matches.len() < MAX_STORED_MATCHES {
                let line_idx = starts.partition_point(|&s| s <= c.start).saturating_sub(1);
                let line_start = starts[line_idx];
                let column = text[line_start..c.start].chars().count() + 1;
                matches.push(RedactionMatch {
                    rule_id: c.rule_id.clone(),
                    category: c.category,
                    start: c.start,
                    end: c.end,
                    line: line_idx + 1,
                    column,
                    before: preview(&text[c.start..c.end]),
                    after: c.replacement.clone(),
                });
            } else {
                matches_truncated = true;
            }
        }
        out.push_str(&text[cursor..]);

        RedactionResult {
            input_sha256: hex::encode(Sha256::digest(text.as_bytes())),
            output_sha256: hex::encode(Sha256::digest(out.as_bytes())),
            text: out,
            matches,
            matches_truncated,
            total_redactions: accepted.len(),
            counts_by_category: counts,
        }
    }
}

/// Redact `text` according to `config`. Original input is never modified.
pub fn redact_text(text: &str, config: &RedactionConfig) -> DiagResult<RedactionResult> {
    let redactor = Redactor::new(config)?;
    Ok(redactor.redact(text))
}

impl CustomRule {
    fn replacement_or_default(&self, id: &str) -> String {
        match &self.replacement {
            Some(r) if !r.is_empty() => r.clone(),
            _ => format!("[REDACTED:custom:{id}]"),
        }
    }
}

/// Convenience wrapper for previewing without keeping the redacted text.
pub fn preview_text(text: &str, config: &RedactionConfig) -> DiagResult<RedactionResult> {
    redact_text(text, config)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn redact(text: &str) -> RedactionResult {
        redact_text(text, &RedactionConfig::default()).unwrap()
    }

    #[test]
    fn redacts_each_builtin_category() {
        let cases: Vec<(&str, RedactionCategory)> = vec![
            ("AKIAIOSFODNN7EXAMPLE", RedactionCategory::ApiKey),
            (
                "ghp_abcdefghijklmnopqrstuvwxyz0123456789",
                RedactionCategory::AccessToken,
            ),
            ("password=hunter2", RedactionCategory::Password),
            (
                "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U",
                RedactionCategory::Jwt,
            ),
            ("Bearer abcdef0123456789", RedactionCategory::Bearer),
            (
                "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n-----END RSA PRIVATE KEY-----",
                RedactionCategory::PrivateKey,
            ),
            (
                "postgres://user:pass@db.example.com:5432/app",
                RedactionCategory::DatabaseUrl,
            ),
            ("contact alice@example.com", RedactionCategory::Email),
            ("host 10.0.0.12", RedactionCategory::IpAddress),
            ("call +1 415-555-0199", RedactionCategory::PhoneNumber),
            (
                "export GITHUB_TOKEN=supersecretvalue",
                RedactionCategory::SensitiveEnvVar,
            ),
        ];
        for (input, expected) in cases {
            let r = redact(input);
            assert!(r.total_redactions >= 1, "no redaction for {input:?}");
            let placeholder = format!("[REDACTED:{}]", expected.as_str());
            assert!(r.text.contains(&placeholder), "{input:?} -> {:?}", r.text);
            assert!(r.counts_by_category.contains_key(expected.as_str()));
            assert_ne!(r.input_sha256, r.output_sha256);
        }
    }

    #[test]
    fn plain_text_is_unchanged() {
        let input = "service started successfully on port 8080\nno secrets here\n";
        let r = redact(input);
        assert_eq!(r.text, input);
        assert_eq!(r.total_redactions, 0);
        assert_eq!(r.input_sha256, r.output_sha256);
    }

    #[test]
    fn whitelist_prevents_redaction() {
        let config = RedactionConfig::default().with_whitelist(vec!["alice@example.com".into()]);
        let r = redact_text("alice@example.com and bob@example.com", &config).unwrap();
        assert!(r.text.contains("alice@example.com"));
        assert!(r.text.contains("[REDACTED:email]"));
        assert!(!r.text.contains("bob@example.com"));
        assert_eq!(r.total_redactions, 1);
    }

    #[test]
    fn custom_rule_and_invalid_regex() {
        let config = RedactionConfig::default().with_custom(vec![CustomRule {
            id: "ticket".into(),
            name: "Internal ticket".into(),
            pattern: r"TICKET-[0-9]{4}".into(),
            replacement: None,
        }]);
        let r = redact_text("see TICKET-1234", &config).unwrap();
        assert_eq!(r.text, "see [REDACTED:custom:ticket]");
        assert_eq!(r.matches[0].category, RedactionCategory::Custom);

        let bad = RedactionConfig::default().with_custom(vec![CustomRule {
            id: "bad".into(),
            name: "bad".into(),
            pattern: "(".into(),
            replacement: None,
        }]);
        assert!(redact_text("x", &bad).is_err());
    }

    #[test]
    fn redaction_is_idempotent() {
        let once = redact("password=hunter2 mail alice@example.com");
        let twice = redact(&once.text);
        assert_eq!(once.text, twice.text);
        assert_eq!(twice.total_redactions, 0);
    }

    #[test]
    fn disabled_category_is_not_redacted() {
        let config = RedactionConfig::with_categories(&[RedactionCategory::Email]);
        let r = redact_text("alice@example.com 10.0.0.1", &config).unwrap();
        assert!(r.text.contains("[REDACTED:email]"));
        assert!(r.text.contains("10.0.0.1"));
    }

    #[test]
    fn match_locations_are_one_based() {
        let r = redact("line one\nmail alice@example.com\n");
        let m = r
            .matches
            .iter()
            .find(|m| m.category == RedactionCategory::Email)
            .unwrap();
        assert_eq!(m.line, 2);
        assert_eq!(m.column, 6);
    }

    #[test]
    fn bearer_with_jwt_is_single_redaction() {
        let input = "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U";
        let r = redact(input);
        assert_eq!(r.total_redactions, 1);
        assert_eq!(r.text, "Authorization: [REDACTED:bearer]");
    }
}
