//! Backend localization helpers.
//!
//! The canonical IR, database rows and evidence stay in English so stored data
//! is stable and language-independent. Localization happens at presentation
//! boundaries (desktop DTOs, CLI output, reports) using these helpers.
//!
//! Keys are English source strings; missing keys fall back to the English
//! source, so untranslated strings are always visible rather than invented.

mod zh;

use crate::error::{DiagError, SecurityViolation};
use crate::model::{BundleSummary, DiagnosticBundle, DiagnosticFinding};

/// Output language for backend-authored text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum Lang {
    #[default]
    En,
    ZhCn,
}

impl Lang {
    /// Parse a language tag such as `en`, `en-US`, `zh`, `zh-CN` or `zh_CN`.
    pub fn parse(value: &str) -> Option<Self> {
        let normalized = value.trim().to_ascii_lowercase().replace('_', "-");
        if normalized == "en" || normalized.starts_with("en-") {
            return Some(Self::En);
        }
        if normalized == "zh"
            || normalized.starts_with("zh-")
            || normalized == "cn"
            || normalized == "chinese"
            || normalized == "中文"
        {
            return Some(Self::ZhCn);
        }
        None
    }

    /// Read `DIAGHARBOR_LANG` from the environment. Invalid or unset values
    /// return `None` so callers can keep their default.
    pub fn from_env() -> Option<Self> {
        std::env::var("DIAGHARBOR_LANG")
            .ok()
            .and_then(|v| Self::parse(&v))
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::En => "en",
            Self::ZhCn => "zh-CN",
        }
    }
}

/// Translate an English source string. Unknown keys fall back to the source.
pub fn tr(lang: Lang, key: &str) -> &str {
    match lang {
        Lang::En => key,
        Lang::ZhCn => zh::lookup(key).unwrap_or(key),
    }
}

/// Interpolate `{name}` placeholders in a translated template.
pub fn interpolate(template: &str, vars: &[(&str, &str)]) -> String {
    let mut out = template.to_string();
    for (name, value) in vars {
        out = out.replace(&format!("{{{name}}}"), value);
    }
    out
}

/// Translate a template and interpolate named variables.
pub fn trf(lang: Lang, key: &str, vars: &[(&str, &str)]) -> String {
    interpolate(tr(lang, key), vars)
}

// ---------------------------------------------------------------------------
// Template matching for dynamic messages
// ---------------------------------------------------------------------------

#[derive(Debug)]
enum Token {
    Literal(String),
    Var(String),
}

fn parse_template(template: &str) -> Vec<Token> {
    let mut tokens = Vec::new();
    let mut rest = template;
    while let Some(open) = rest.find('{') {
        if open > 0 {
            tokens.push(Token::Literal(rest[..open].to_string()));
        }
        let after_open = &rest[open + 1..];
        let Some(close) = after_open.find('}') else {
            tokens.push(Token::Literal(rest.to_string()));
            return tokens;
        };
        tokens.push(Token::Var(after_open[..close].to_string()));
        rest = &after_open[close + 1..];
    }
    if !rest.is_empty() {
        tokens.push(Token::Literal(rest.to_string()));
    }
    tokens
}

/// Match `input` against a template containing `{name}` placeholders.
/// Returns the captured variables when the whole input matches.
fn match_template(template: &str, input: &str) -> Option<Vec<(String, String)>> {
    let tokens = parse_template(template);
    let mut vars = Vec::new();
    let mut cursor = 0usize;
    for (index, token) in tokens.iter().enumerate() {
        match token {
            Token::Literal(lit) => {
                if input[cursor..].starts_with(lit.as_str()) {
                    cursor += lit.len();
                } else {
                    return None;
                }
            }
            Token::Var(name) => {
                let next_literal = tokens.iter().skip(index + 1).find_map(|t| match t {
                    Token::Literal(lit) => Some(lit.as_str()),
                    Token::Var(_) => None,
                });
                match next_literal {
                    Some(lit) => {
                        let found = input[cursor..].find(lit)?;
                        vars.push((name.clone(), input[cursor..cursor + found].to_string()));
                        cursor += found;
                    }
                    None => {
                        vars.push((name.clone(), input[cursor..].to_string()));
                        cursor = input.len();
                    }
                }
            }
        }
    }
    if cursor == input.len() {
        Some(vars)
    } else {
        None
    }
}

/// Templates (keys from the Chinese catalog) that may appear inside dynamic
/// error details or derived-data notes. Order matters: longer/more specific
/// templates come first.
const PATTERN_TEMPLATES: &[&str] = &[
    "WASM plugin '{name}' ({path}) declares id '{id}', which collides with a built-in adapter; refusing to override it",
    "WASM plugin '{name}' ({path}) declares id '{id}', which collides with an adapter that is already registered; refusing to override it",
    "WASM plugin file {path} changed since it was saved (sha256 {actual} != {expected}); load it explicitly again",
    "WASM plugin runner returned an invalid response (exit status {status}): {e}",
    "WASM plugin signature verification failed ({status}): {e}",
    "WASM plugin returned IR JSON that is not a valid DiagnosticBundle: {e}",
    "WASM plugin returned an invalid detect response: {e}",
    "WASM plugin returned an invalid info document: {e}",
    "WASM plugin runner returned invalid output hex: {e}",
    "WASM plugin {path} is {size} bytes, limit is {max_bytes} bytes",
    "WASM plugin is {size} bytes, limit is {limit} bytes",
    "manifest file is {size} bytes, limit is {limit} bytes",
    "manifest lists {count} file(s) with producer-supplied SHA-256 values; run `diag-harbor verify` to recompute hashes",
    "sos_reports/manifest.json is valid JSON ({size} bytes); its fields are preserved as raw evidence and not mapped into the IR",
    "analysis.json present ({size} bytes, {detail})",
    "log {path} exceeds {max} bytes; only the first {max} bytes were parsed",
    "log {path} contained invalid byte sequences; replacement characters were used",
    "log {path} exceeded the per-log event cap; later lines were not classified",
    "package list {path} truncated to {max} records",
    "service list {path} truncated to {max} records",
    "{path} is not valid JSON; Kubernetes version not extracted",
    "container cap ({max}) reached; remaining pod JSON files were not parsed",
    "repropack.json created_at_utc is not RFC 3339: {created}",
    "event cap ({max}) reached; remaining log sources were not parsed",
    "failed to read log {path}: {error}",
    "ZipCrypto-encrypted ZIP entries are rejected ({path}): legacy ZipCrypto is not supported; re-create the archive with AES-256 encryption",
    "ZIP archive contains AES-encrypted entries; a passphrase is required ({path})",
    "7z archive contains AES-encrypted entries; a passphrase is required ({normalized})",
    "7z decoder requires {actaul_kb} KiB of memory, limit is {max_kb} KiB",
    "7z archive declares {actual} entries, limit is {max}",
    "7z archive declares {actual} bytes total, limit is {max}",
    "unsupported 7z compression method: {method}",
    "unsupported 7z format version {major}.{minor}",
    "unsupported 7z feature: {message}",
    "'{name}' is not a recognized nested archive (expected ZIP, 7z, TAR, TAR.GZ or TAR.XZ)",
    "'{name}' is not a nested archive",
    "{path} is neither a regular file nor a directory",
    "{path} is not a directory",
    "{path} is a {kind} and cannot be read",
    "{path} is a {kind} and cannot be formatted",
    "file is {size} bytes; formatting is limited to {limit} bytes. Use the raw chunked view instead.",
    "{path} is not a regular file",
    "range length {length} exceeds maximum {max}",
    "refusing to overwrite existing file {path} (pass --force to replace it)",
    "refusing to overwrite existing file {path} (enable overwrite to replace it)",
    "refusing to write output over input file {path}",
    "refusing to overwrite existing file {path}",
    "{count} --label value(s) supplied for {bundles} bundle(s); labels must match bundles in order",
    "{count} label(s) supplied for {bundles} bundle(s); labels must match bundles in order",
    "bundle '{id}' was selected more than once; select distinct bundles to merge",
    "bundle '{id}' was not found",
    "notebook '{key}' was not found",
    "report '{report_id}' was not found",
    "a WASM plugin with id '{id}' is already loaded; remove it first",
    "plugin signature not found: {path}",
    "bundle not found: {path}",
    "entry not found: {path}",
    "notebook not found: {notebook}",
    "manifest not found: {path}",
    "WASM plugin not found: {path}",
    "adapter '{id}' is not registered",
    "unknown redaction category '{name}'",
    "unknown event kind '{k}'",
    "unknown severity '{other}'",
    "invalid RFC 3339 timestamp '{s}': {e}",
    "invalid duration '{raw}' (examples: 30s, 5m, 1h, 0s)",
    "duration '{raw}' is too large",
    "invalid search pattern: {e}",
    "invalid search extension '{ext}'",
    "public key file is not valid JSON: {e}",
    "{path} does not contain a public_key field",
    "environment variable '{var}' is not set; it must hold the signing key passphrase",
    "environment variable '{var}' is empty; it must hold the signing key passphrase",
    "invalid stored timestamp '{s}': {e}",
    "a notebook named '{name}' already exists",
    "unsupported signing key schema version '{version}'",
    "decrypted signing key has unexpected length {len}",
    "duplicate custom redaction rule id '{id}'",
    "custom redaction rule '{id}' has an invalid regex: {e}",
    "built-in redaction rule '{id}' failed to compile: {e}",
    "unsupported format '{format}' (expected json, yaml or toml)",
    "metadata changed but {rest}",
    "size {before} -> {after} bytes",
    "content hash changed ({before} -> {after})",
    "Host '{label}' has only undated events; they are listed separately and not placed on the UTC axis.",
    "Event lists were truncated to {max} entries each ({dated} dated, {undated} undated collected).",
    "Correlation clusters were capped at {max}; later clusters were omitted.",
    "Search hits were truncated at {max} ({files} files scanned).",
    "Timeline was truncated at {max} events ({matched} dated matched).",
    "detected Troubleshoot layout: {markers}",
    "detected supportconfig layout: {markers}",
    "producer-reported redaction_status: {status}",
    "producer-reported redaction categories: {categories}",
    "collector '{id}' status {detail}",
    "manifest host.boot_time is not RFC 3339: {v}",
    "capsule note: {note}",
    "recorded working directory: {cwd}",
    "unable to hash source: {error}",
    "invalid WASM plugin module: {e}",
    "failed to serialize JSON output: {e}",
    "failed to format document: {e}",
    "failed to serialize plugin record: {e}",
    "failed to start WASM plugin worker thread: {e}",
    "failed to wait for WASM plugin runner: {e}",
    "failed to start WASM plugin runner {path}: {e}",
    "failed to configure plugin fuel budget: {e}",
    "failed to encode plugin request: {e}",
    "failed to encode plugin runner request: {e}",
    "failed to start plugin runner I/O thread: {e}",
    "failed to serialize manifest: {e}",
    "failed to serialize signature: {e}",
    "failed to serialize signing key: {e}",
    "failed to encrypt signing key: {e}",
    "failed to initialize cipher: {e}",
    "key derivation failed: {e}",
    "invalid signing key file: {e}",
    "manifest is not valid JSON: {e}",
    "invalid key encryption parameters: {e}",
    "signing key nonce: {e}",
    "signing key salt: {e}",
    "signing key ciphertext: {e}",
    "unable to serialize bundle: {e}",
    "unable to serialize event: {e}",
    "unable to serialize finding: {e}",
    "failed to serialize JSON report: {e}",
];

fn translate_with_vars(lang: Lang, key: &str, vars: &[(&str, &str)]) -> String {
    let template = tr(lang, key);
    let mut out = template.to_string();
    for (name, value) in vars {
        let rendered = if key == "metadata changed but {rest}" && *name == "rest" {
            localize_text(lang, value)
        } else {
            (*value).to_string()
        };
        out = out.replace(&format!("{{{name}}}"), &rendered);
    }
    out
}

fn localize_manual_pattern(lang: Lang, text: &str) -> Option<String> {
    // "unknown file category 'x' (valid: ...)"
    if let Some(rest) = text.strip_prefix("unknown file category '") {
        if let Some((category, tail)) = rest.split_once("' (valid: ") {
            let tail = tail.strip_suffix(')').unwrap_or(tail);
            return Some(format!("未知文件类别“{category}”（有效值：{tail}）"));
        }
    }
    // "unknown report format 'x' (expected ...)"
    if let Some(rest) = text.strip_prefix("unknown report format '") {
        if let Some((format, tail)) = rest.split_once("' (expected ") {
            let tail = tail.strip_suffix(')').unwrap_or(tail);
            return Some(format!("未知报告格式“{format}”（应为 {tail}）"));
        }
    }
    // "unknown report template 'x' (expected ...)"
    if let Some(rest) = text.strip_prefix("unknown report template '") {
        if let Some((template, tail)) = rest.split_once("' (expected ") {
            let tail = tail.strip_suffix(')').unwrap_or(tail);
            return Some(format!("未知报告模板“{template}”（应为 {tail}）"));
        }
    }
    // "unsupported signing key encryption algorithm 'x'"
    if let Some(rest) = text.strip_prefix("unsupported signing key encryption algorithm '") {
        if let Some(alg) = rest.strip_suffix('\'') {
            return Some(format!("不支持的签名密钥加密算法“{alg}”"));
        }
    }
    // "{}: {e}" style I/O errors keep the path and OS error, but mark them.
    let _ = lang;
    None
}

fn localize_source_composite(lang: Lang, text: &str) -> Option<String> {
    const PREFIXES: &[&str] = &[
        "metadata changed but ",
        "size ",
        "modification time changed",
        "content hash ",
        "no stored content hash",
        "size and modification time",
    ];
    if !text.contains("; ") || !PREFIXES.iter().any(|p| text.starts_with(p)) {
        return None;
    }
    let parts: Vec<&str> = text.split("; ").collect();
    let translated: Vec<String> = parts.iter().map(|p| localize_text(lang, p)).collect();
    if translated.iter().zip(parts.iter()).any(|(t, p)| t != p) {
        Some(translated.join("；"))
    } else {
        None
    }
}

/// Localize a backend-authored dynamic string (error detail, warning,
/// limitation, note). Unknown strings are returned unchanged.
pub fn localize_text(lang: Lang, text: &str) -> String {
    if lang == Lang::En || text.is_empty() {
        return text.to_string();
    }
    if let Some(hit) = zh::lookup(text) {
        return hit.to_string();
    }
    if let Some(out) = localize_source_composite(lang, text) {
        return out;
    }
    if let Some(out) = localize_manual_pattern(lang, text) {
        return out;
    }
    for template in PATTERN_TEMPLATES {
        if !template.contains('{') {
            continue;
        }
        if zh::lookup(template).is_none() {
            continue;
        }
        if let Some(vars) = match_template(template, text) {
            let borrowed: Vec<(&str, &str)> =
                vars.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
            return translate_with_vars(lang, template, &borrowed);
        }
    }
    text.to_string()
}

/// Localize every string in a list, preserving order.
pub fn localize_text_list(lang: Lang, items: &mut [String]) {
    if lang == Lang::En {
        return;
    }
    for item in items {
        *item = localize_text(lang, item);
    }
}

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

impl SecurityViolation {
    /// Localized human-readable message. English returns the canonical Display.
    pub fn localized(&self, lang: Lang) -> String {
        if lang == Lang::En {
            return self.to_string();
        }
        match self {
            Self::PathTraversal(detail) => trf(
                lang,
                "path traversal is not allowed: {detail}",
                &[("detail", detail)],
            ),
            Self::AbsolutePath(detail) => trf(
                lang,
                "absolute paths are not allowed: {detail}",
                &[("detail", detail)],
            ),
            Self::InvalidName(detail) => {
                trf(lang, "invalid entry name: {detail}", &[("detail", detail)])
            }
            Self::DuplicatePath(detail) => trf(
                lang,
                "duplicate entry path after normalization: {detail}",
                &[("detail", detail)],
            ),
            Self::TooManyEntries { found, limit } => trf(
                lang,
                "too many archive entries: {found} exceeds limit {limit}",
                &[("found", &found.to_string()), ("limit", &limit.to_string())],
            ),
            Self::EntryTooLarge { path, size, limit } => trf(
                lang,
                "entry is too large: {path} is {size} bytes, limit is {limit} bytes",
                &[
                    ("path", path),
                    ("size", &size.to_string()),
                    ("limit", &limit.to_string()),
                ],
            ),
            Self::TotalTooLarge { size, limit } => trf(
                lang,
                "total uncompressed size {size} bytes exceeds limit {limit} bytes",
                &[("size", &size.to_string()), ("limit", &limit.to_string())],
            ),
            Self::CompressionRatio { path, ratio, limit } => trf(
                lang,
                "compression ratio {ratio}:1 exceeds limit {limit}:1 for {path}",
                &[
                    ("path", path),
                    ("ratio", &format!("{ratio:.1}")),
                    ("limit", &format!("{limit:.1}")),
                ],
            ),
            Self::NestedDepth { depth, limit } => trf(
                lang,
                "nested archive depth {depth} exceeds limit {limit}",
                &[("depth", &depth.to_string()), ("limit", &limit.to_string())],
            ),
            Self::NotRegularFile(detail) => trf(
                lang,
                "entry is not a regular file: {detail}",
                &[("detail", detail)],
            ),
            Self::SizeMismatch { path, reason } => trf(
                lang,
                "unable to verify declared size for {path}: {reason}",
                &[("path", path), ("reason", &localize_text(lang, reason))],
            ),
        }
    }
}

impl DiagError {
    /// Localized human-readable message. English returns the canonical Display.
    pub fn localized(&self, lang: Lang) -> String {
        if lang == Lang::En {
            return self.to_string();
        }
        match self {
            Self::Io(detail) => trf(
                lang,
                "I/O error: {detail}",
                &[("detail", &localize_text(lang, detail))],
            ),
            Self::InvalidArchive(detail) => trf(
                lang,
                "invalid archive: {detail}",
                &[("detail", &localize_text(lang, detail))],
            ),
            Self::Security(violation) => trf(
                lang,
                "security policy violation: {detail}",
                &[("detail", &violation.localized(lang))],
            ),
            Self::UnsupportedFormat(detail) => trf(
                lang,
                "unsupported format: {detail}",
                &[("detail", &localize_text(lang, detail))],
            ),
            Self::EntryNotFound(detail) => {
                let detail = localize_text(lang, detail);
                if detail.starts_with("未找到") {
                    detail
                } else {
                    trf(lang, "entry not found: {detail}", &[("detail", &detail)])
                }
            }
            Self::LimitExceeded(detail) => trf(
                lang,
                "limit exceeded: {detail}",
                &[("detail", &localize_text(lang, detail))],
            ),
            Self::Cancelled => tr(lang, "operation cancelled").to_string(),
            Self::Parse(detail) => trf(
                lang,
                "parse error: {detail}",
                &[("detail", &localize_text(lang, detail))],
            ),
            Self::Schema(detail) => trf(
                lang,
                "schema error: {detail}",
                &[("detail", &localize_text(lang, detail))],
            ),
            Self::Adapter(detail) => trf(
                lang,
                "adapter error: {detail}",
                &[("detail", &localize_text(lang, detail))],
            ),
            Self::Verification(detail) => trf(
                lang,
                "verification failed: {detail}",
                &[("detail", &localize_text(lang, detail))],
            ),
            Self::Export(detail) => trf(
                lang,
                "export error: {detail}",
                &[("detail", &localize_text(lang, detail))],
            ),
            Self::Database(detail) => trf(
                lang,
                "storage error: {detail}",
                &[("detail", &localize_text(lang, detail))],
            ),
            Self::NotFound(detail) => {
                let detail = localize_text(lang, detail);
                if detail.starts_with("未找到") {
                    detail
                } else {
                    trf(lang, "not found: {detail}", &[("detail", &detail)])
                }
            }
            Self::Other(detail) => localize_text(lang, detail),
        }
    }
}

// ---------------------------------------------------------------------------
// Findings and bundle-derived data
// ---------------------------------------------------------------------------

fn leading_count(title: &str) -> Option<usize> {
    title.split_whitespace().next()?.parse().ok()
}

/// Localize a finding produced by one of DiagHarbor's built-in rules.
/// Producer-imported findings (for example DevDiag) are returned unchanged
/// because their wording is source data, not backend-authored text.
pub fn localize_finding(lang: Lang, finding: &DiagnosticFinding) -> DiagnosticFinding {
    if lang == Lang::En {
        return finding.clone();
    }
    let mut out = finding.clone();
    match finding.rule_id.as_str() {
        "CRIT-001" => {
            if let Some(count) = leading_count(&finding.title) {
                let count = count.to_string();
                out.title = trf(
                    lang,
                    "{count} critical event(s) indicate possible crash or memory exhaustion",
                    &[("count", &count)],
                );
                out.description = tr(
                    lang,
                    "One or more log lines contain critical severity or kernel panic / OOM indicators. Review the cited lines to confirm impact.",
                )
                .to_string();
                out.recommendation = Some(
                    tr(
                        lang,
                        "Inspect the cited events and correlate with service restarts and memory metrics.",
                    )
                    .to_string(),
                );
            }
        }
        "ERR-001" => {
            if let Some(count) = leading_count(&finding.title) {
                let count = count.to_string();
                let path = finding
                    .evidence
                    .first()
                    .map(|e| e.source_path.clone())
                    .or_else(|| {
                        finding
                            .title
                            .split_once(" in ")
                            .map(|(_, path)| path.to_string())
                    })
                    .unwrap_or_default();
                out.title = trf(
                    lang,
                    "{count} error events in {path}",
                    &[("count", &count), ("path", &path)],
                );
                out.description = trf(
                    lang,
                    "The log source `{path}` contains {count} error-level events. This rule reports frequency, not root cause.",
                    &[("count", &count), ("path", &path)],
                );
                out.recommendation = Some(
                    tr(
                        lang,
                        "Open the timeline around the first error and inspect surrounding context.",
                    )
                    .to_string(),
                );
            }
        }
        "SEC-001" => {
            if let Some(count) = leading_count(&finding.title) {
                out.title = trf(
                    lang,
                    "{count} security-related event(s) detected",
                    &[("count", &count.to_string())],
                );
                out.description = tr(
                    lang,
                    "Log lines matched security keywords such as authentication failure, sudo denial, or SELinux/AppArmor denial. Keyword classification can produce false positives.",
                )
                .to_string();
                out.recommendation = Some(
                    tr(
                        lang,
                        "Validate each cited line in its original log context before drawing conclusions.",
                    )
                    .to_string(),
                );
            }
        }
        "SVC-001" => {
            if let Some(count) = leading_count(&finding.title) {
                out.title = trf(
                    lang,
                    "{count} service(s) reported as failed",
                    &[("count", &count.to_string())],
                );
                out.description = tr(
                    lang,
                    "Service status output marks the cited services as failed at collection time.",
                )
                .to_string();
                out.recommendation = Some(
                    tr(
                        lang,
                        "Check each service's unit logs for the first failure.",
                    )
                    .to_string(),
                );
            }
        }
        "CTR-001" => {
            if let Some(count) = leading_count(&finding.title) {
                out.title = trf(
                    lang,
                    "{count} container(s) are not running cleanly",
                    &[("count", &count.to_string())],
                );
                out.description = tr(
                    lang,
                    "Container state output contains exited, dead, restarting, or crash indicators.",
                )
                .to_string();
                out.recommendation = Some(
                    tr(
                        lang,
                        "Inspect the container runtime state and pod logs cited in the bundle.",
                    )
                    .to_string(),
                );
            }
        }
        "TZ-001" => {
            if let Some(count) = leading_count(&finding.title) {
                out.title = trf(
                    lang,
                    "{count} timestamped event(s) have no explicit timezone",
                    &[("count", &count.to_string())],
                );
                out.description = tr(
                    lang,
                    "These timestamps were preserved verbatim but are not placed on the UTC timeline, because assuming a timezone would fabricate evidence.",
                )
                .to_string();
                out.recommendation = Some(
                    tr(
                        lang,
                        "Interpret these events within their original log file order or supply the host timezone from a trusted source.",
                    )
                    .to_string(),
                );
            }
        }
        "PARSE-001" => {
            if let Some(count) = leading_count(&finding.title) {
                out.title = trf(
                    lang,
                    "{count} log source(s) could not be fully parsed",
                    &[("count", &count.to_string())],
                );
                out.description = tr(
                    lang,
                    "The parser could not extract structured events from these sources. The raw files remain available in the Explorer.",
                )
                .to_string();
                out.recommendation = Some(
                    tr(
                        lang,
                        "Inspect the raw files or contribute an adapter/parser improvement for this format.",
                    )
                    .to_string(),
                );
            }
        }
        _ => {}
    }
    out
}

/// Translate built-in adapter display names; plugin/brand names stay as-is.
pub fn localize_adapter_name(lang: Lang, name: &str) -> String {
    match (lang, name) {
        (Lang::ZhCn, "Generic Archive") => "通用归档".to_string(),
        (Lang::ZhCn, "DiagHarbor Collection") => "DiagHarbor 采集包".to_string(),
        _ => name.to_string(),
    }
}

/// Localize the presentation copy of a bundle (findings, limitations,
/// warnings, source notes and adapter name) in place.
pub fn localize_bundle_derived(lang: Lang, bundle: &mut DiagnosticBundle) {
    if lang == Lang::En {
        return;
    }
    for finding in &mut bundle.findings {
        *finding = localize_finding(lang, finding);
    }
    localize_text_list(lang, &mut bundle.metadata.limitations);
    localize_text_list(lang, &mut bundle.metadata.warnings);
    localize_text_list(lang, &mut bundle.source.notes);
    bundle.metadata.adapter_name = localize_adapter_name(lang, &bundle.metadata.adapter_name);
}

/// Localize the presentation copy of a stored bundle summary.
pub fn localize_summary_derived(lang: Lang, summary: &mut BundleSummary) {
    if lang == Lang::En {
        return;
    }
    localize_text_list(lang, &mut summary.limitations);
    summary.adapter_name = localize_adapter_name(lang, &summary.adapter_name);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{EvidenceRef, ParseStatus, Severity, TrustState};

    fn finding(rule_id: &str, title: &str, evidence: Vec<EvidenceRef>) -> DiagnosticFinding {
        DiagnosticFinding {
            id: "fnd-test".into(),
            rule_id: rule_id.into(),
            title: title.into(),
            description: "description".into(),
            severity: Severity::Warning,
            category: "logs".into(),
            trust_state: TrustState::Inferred,
            evidence,
            recommendation: Some("recommendation".into()),
        }
    }

    #[test]
    fn parses_language_tags() {
        assert_eq!(Lang::parse("en"), Some(Lang::En));
        assert_eq!(Lang::parse("en-US"), Some(Lang::En));
        assert_eq!(Lang::parse("zh-CN"), Some(Lang::ZhCn));
        assert_eq!(Lang::parse("zh_CN"), Some(Lang::ZhCn));
        assert_eq!(Lang::parse("zh"), Some(Lang::ZhCn));
        assert_eq!(Lang::parse("fr"), None);
        assert_eq!(Lang::En.as_str(), "en");
        assert_eq!(Lang::ZhCn.as_str(), "zh-CN");
    }

    #[test]
    fn english_is_identity_and_chinese_translates() {
        assert_eq!(tr(Lang::En, "operation cancelled"), "operation cancelled");
        assert_eq!(tr(Lang::ZhCn, "operation cancelled"), "操作已取消");
        assert_eq!(tr(Lang::ZhCn, "not in catalog"), "not in catalog");
    }

    #[test]
    fn interpolates_named_variables() {
        assert_eq!(
            trf(
                Lang::ZhCn,
                "{count} error events in {path}",
                &[("count", "3"), ("path", "var/log/app.log")]
            ),
            "var/log/app.log 中有 3 个错误事件"
        );
    }

    #[test]
    fn localizes_error_envelope_and_security_violation() {
        let err = DiagError::Security(SecurityViolation::PathTraversal("../etc/passwd".into()));
        let zh = err.localized(Lang::ZhCn);
        assert!(zh.contains("安全策略违规"));
        assert!(zh.contains("不允许路径穿越"));
        assert_eq!(err.localized(Lang::En), err.to_string());
    }

    #[test]
    fn localizes_dynamic_error_details() {
        let err = DiagError::NotFound("bundle not found: /tmp/demo.zip".into());
        let zh = err.localized(Lang::ZhCn);
        assert!(zh.contains("未找到诊断包"));
        assert!(zh.contains("/tmp/demo.zip"));

        let err = DiagError::Parse("unknown event kind 'bogus'".into());
        let zh = err.localized(Lang::ZhCn);
        assert!(zh.contains("未知事件类型"));
        assert!(zh.contains("bogus"));
    }

    #[test]
    fn localizes_builtin_findings_and_keeps_producer_findings() {
        let builtin = finding(
            "ERR-001",
            "4 error events in var/log/app.log",
            vec![EvidenceRef::line("var/log/app.log", 1)],
        );
        let zh = localize_finding(Lang::ZhCn, &builtin);
        assert_eq!(zh.title, "var/log/app.log 中有 4 个错误事件");
        assert!(zh.description.contains("错误级别事件"));
        assert!(zh.recommendation.as_deref().unwrap().contains("时间线"));

        let producer = finding("DEV-42", "Producer finding stays verbatim", vec![]);
        assert_eq!(localize_finding(Lang::ZhCn, &producer), producer);
        assert_eq!(localize_finding(Lang::En, &builtin), builtin);
    }

    #[test]
    fn localizes_adapter_limitations_warnings_and_notes() {
        let limitation = "No source-specific adapter matched. Only the archive inventory, well-known system files and log files were interpreted; all other files are preserved as raw evidence.";
        assert!(localize_text(Lang::ZhCn, limitation).contains("没有匹配到专用适配器"));

        let warning =
            "log var/log/app.log exceeds 1024 bytes; only the first 1024 bytes were parsed";
        assert_eq!(
            localize_text(Lang::ZhCn, warning),
            "日志 var/log/app.log 超过 1024 字节；仅解析了前 1024 字节"
        );

        let note = "manifest lists 3 file(s) with producer-supplied SHA-256 values; run `diag-harbor verify` to recompute hashes";
        assert!(localize_text(Lang::ZhCn, note).contains("清单列出了 3 个"));
    }

    #[test]
    fn localizes_source_check_details_and_keeps_unknown_text() {
        assert_eq!(
            localize_text(Lang::ZhCn, "metadata changed but size 1 -> 2 bytes; modification time changed; content hash matches stored SHA-256"),
            "元数据已变化，但 大小 1 -> 2 字节；修改时间已变化；内容哈希与存储的 SHA-256 一致"
        );
        assert_eq!(
            localize_text(Lang::ZhCn, "some third-party error text"),
            "some third-party error text"
        );
    }

    #[test]
    fn summary_limitations_and_adapter_name_are_localized() {
        let mut summary = BundleSummary {
            bundle_id: "b1".into(),
            title: "t".into(),
            adapter_id: "generic".into(),
            adapter_name: "Generic Archive".into(),
            adapter_version: "0.5.0".into(),
            format: "directory".into(),
            source_file_name: "fixture".into(),
            source_sha256: None,
            imported_at: chrono::Utc::now(),
            parse_status: ParseStatus::Parsed,
            authenticity: crate::model::AuthenticityStatus::NotVerified,
            file_count: 0,
            total_uncompressed_bytes: 0,
            log_count: 0,
            event_count: 0,
            error_count: 0,
            warning_count: 0,
            undated_event_count: 0,
            finding_count: 0,
            critical_finding_count: 0,
            package_count: 0,
            service_count: 0,
            container_count: 0,
            hostname: None,
            os: None,
            warnings: 0,
            limitations: vec![
                "No files were recognized as logs, so no timeline events were extracted.".into(),
            ],
        };
        localize_summary_derived(Lang::ZhCn, &mut summary);
        assert_eq!(summary.adapter_name, "通用归档");
        assert_eq!(
            summary.limitations[0],
            "没有文件被识别为日志，因此未提取时间线事件。"
        );
    }
}
