//! Report generation: standalone offline HTML, Markdown summary and JSON export.
//!
//! The HTML report is a single self-contained document: inline CSS only, no
//! scripts, no external fonts/images/CDNs, and a restrictive Content-Security-
//! Policy meta tag. Every piece of bundle-derived text is redacted (when
//! configured) and then HTML-escaped before it is written into the document.

use chrono::{DateTime, Utc};
use diag_core::{
    analysis::{event_stats, EventStats},
    AuthenticityStatus, BundleSummary, DiagnosticBundle, DiagnosticEvent, DiagnosticFinding,
    EvidenceRef, Fact, FileRecord, Severity, TrustState, APP_NAME, APP_VERSION,
};
use diag_diff::{BundleDiff, DiffType, LineOp};
use diag_evidence::VerificationReport;
use diag_redact::{RedactionCategory, RedactionConfig, Redactor};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::fmt::Write as _;

pub const REPORT_FORMAT_VERSION: &str = "1.0.0";

/// Section layout of a report. Every template keeps the same offline, escaped,
/// CSP-protected rendering; templates only choose which sections are emitted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ReportTemplate {
    /// All sections (default).
    #[default]
    Standard,
    /// Overview, system, findings, integrity, comparison, redaction and
    /// limitations — omits the detailed inventory, timeline, evidence,
    /// structured and network sections.
    Executive,
    /// Overview, findings and limitations only.
    Minimal,
}

impl ReportTemplate {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Standard => "standard",
            Self::Executive => "executive",
            Self::Minimal => "minimal",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "standard" => Some(Self::Standard),
            "executive" => Some(Self::Executive),
            "minimal" => Some(Self::Minimal),
            _ => None,
        }
    }

    /// Whether a section id (`overview`, `system`, `inventory`, `structured`,
    /// `network`, `timeline`, `findings`, `evidence`, `integrity`, `comparison`,
    /// `redaction`, `limitations`) is included in this template.
    pub fn includes(&self, section: &str) -> bool {
        match self {
            Self::Standard => true,
            Self::Executive => matches!(
                section,
                "overview"
                    | "system"
                    | "findings"
                    | "integrity"
                    | "comparison"
                    | "redaction"
                    | "limitations"
            ),
            Self::Minimal => matches!(section, "overview" | "findings" | "limitations"),
        }
    }
}

/// Optional report branding. Values are configuration, not evidence: they are
/// length-capped, stripped of control characters, escaped for the output format
/// and passed through the redactor like any other report text.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct ReportBranding {
    /// Organization or team name shown in the header and footer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub organization: Option<String>,
    /// Extra footer line.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub footer: Option<String>,
    /// Accent colour as `#rrggbb`. Invalid values are ignored.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accent_color: Option<String>,
}

fn clean_brand_text(value: &Option<String>, max_chars: usize) -> Option<String> {
    let raw = value.as_deref()?;
    let cleaned: String = raw
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        return None;
    }
    Some(trimmed.chars().take(max_chars).collect())
}

fn clean_accent(value: &Option<String>) -> Option<String> {
    let raw = value.as_deref()?.trim();
    let hex = raw.strip_prefix('#')?;
    if hex.len() == 6 && hex.chars().all(|c| c.is_ascii_hexdigit()) {
        Some(format!("#{}", hex.to_ascii_lowercase()))
    } else {
        None
    }
}

/// Sanitised branding derived from [`ReportOptions::branding`].
struct CleanBranding {
    organization: Option<String>,
    footer: Option<String>,
    accent_color: Option<String>,
}

impl CleanBranding {
    fn from_options(options: &ReportOptions) -> Self {
        Self {
            organization: clean_brand_text(&options.branding.organization, 120),
            footer: clean_brand_text(&options.branding.footer, 240),
            accent_color: clean_accent(&options.branding.accent_color),
        }
    }
}

#[derive(Debug, Clone)]
pub struct ReportOptions {
    pub title: Option<String>,
    pub generated_at: Option<DateTime<Utc>>,
    /// When present, every bundle-derived string is passed through the redactor
    /// before it is written into the HTML, Markdown or JSON output.
    pub redaction: Option<RedactionConfig>,
    pub diff: Option<BundleDiff>,
    pub verification: Option<VerificationReport>,
    /// Section layout. Defaults to [`ReportTemplate::Standard`].
    pub template: ReportTemplate,
    /// Optional organization / footer / accent colour. Defaults to empty.
    pub branding: ReportBranding,
    pub max_files: usize,
    pub max_events: usize,
    pub max_packages: usize,
    pub max_services: usize,
    pub max_containers: usize,
    pub max_findings: usize,
    pub max_text_diffs: usize,
    pub max_diff_lines: usize,
}

impl Default for ReportOptions {
    fn default() -> Self {
        Self {
            title: None,
            generated_at: None,
            redaction: None,
            diff: None,
            verification: None,
            template: ReportTemplate::Standard,
            branding: ReportBranding::default(),
            max_files: 2_000,
            max_events: 1_000,
            max_packages: 1_000,
            max_services: 1_000,
            max_containers: 1_000,
            max_findings: 500,
            max_text_diffs: 50,
            max_diff_lines: 2_000,
        }
    }
}

struct Renderer {
    redactor: Option<Redactor>,
    options: ReportOptions,
}

impl Renderer {
    fn new(options: &ReportOptions) -> diag_core::DiagResult<Self> {
        let redactor = match &options.redaction {
            Some(config) => Some(Redactor::new(config)?),
            None => None,
        };
        Ok(Self {
            redactor,
            options: options.clone(),
        })
    }

    fn clean(&self, s: &str) -> String {
        match &self.redactor {
            Some(r) => r.redact(s).text,
            None => s.to_string(),
        }
    }

    /// Clean and HTML-escape. Use for every bundle-derived string in HTML output.
    fn h(&self, s: &str) -> String {
        html_escape(&self.clean(s))
    }

    /// Clean and Markdown-escape (also neutralizes raw HTML).
    fn md(&self, s: &str) -> String {
        markdown_escape(&self.clean(s))
    }
}

fn html_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 16);
    for c in input.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(c),
        }
    }
    out
}

fn markdown_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 16);
    for c in input.chars() {
        match c {
            '\r' => {}
            '\n' => out.push(' '),
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '\\' | '`' | '*' | '_' | '{' | '}' | '[' | ']' | '#' | '+' | '!' | '|' => {
                out.push('\\');
                out.push(c);
            }
            _ => out.push(c),
        }
    }
    out
}

fn trust_badge(trust: TrustState) -> String {
    let (class, label) = match trust {
        TrustState::Observed => ("observed", "Observed"),
        TrustState::Inferred => ("inferred", "Inferred"),
        TrustState::Unknown => ("unknown", "Unknown"),
    };
    format!("<span class=\"badge {class}\">{label}</span>")
}

fn severity_badge(severity: Severity) -> String {
    format!(
        "<span class=\"badge sev-{}\">{}</span>",
        severity.as_str(),
        severity.as_str()
    )
}

fn diff_badge(change: DiffType) -> String {
    format!(
        "<span class=\"badge diff-{}\">{}</span>",
        change.as_str(),
        change.as_str().to_ascii_uppercase()
    )
}

fn fact_value_html<T: ToString>(r: &Renderer, fact: &Fact<T>) -> String {
    match fact.value() {
        Some(v) => format!("<span class=\"val\">{}</span>", r.h(&v.to_string())),
        None => "<span class=\"unknown\">Unknown</span>".to_string(),
    }
}

fn fact_with_badge<T: ToString>(r: &Renderer, fact: &Fact<T>) -> String {
    format!("{} {}", fact_value_html(r, fact), trust_badge(fact.trust()))
}

fn evidence_html(r: &Renderer, ev: &EvidenceRef) -> String {
    let loc = match ev.line {
        Some(line) => format!("{}:{}", ev.source_path, line),
        None => ev.source_path.clone(),
    };
    match &ev.note {
        Some(note) => format!(
            "<code>{}</code> <span class=\"muted\">{}</span>",
            r.h(&loc),
            r.h(note)
        ),
        None => format!("<code>{}</code>", r.h(&loc)),
    }
}

fn evidence_plain(ev: &EvidenceRef) -> String {
    match ev.line {
        Some(line) => format!("{}:{}", ev.source_path, line),
        None => ev.source_path.clone(),
    }
}

fn hash_short(hash: Option<&String>) -> String {
    match hash {
        Some(h) if h.len() > 16 => format!("{}…", &h[..16]),
        Some(h) => h.clone(),
        None => "—".to_string(),
    }
}

fn bytes_human(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut value = bytes as f64;
    let mut unit = 0usize;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} B")
    } else {
        format!("{value:.2} {}", UNITS[unit])
    }
}

fn table(out: &mut String, headers: &[&str], rows: &[Vec<String>]) {
    out.push_str("<div class=\"table-wrap\"><table><thead><tr>");
    for h in headers {
        let _ = write!(out, "<th>{h}</th>");
    }
    out.push_str("</tr></thead><tbody>");
    if rows.is_empty() {
        let _ = write!(
            out,
            "<tr><td colspan=\"{}\" class=\"muted\">No rows.</td></tr>",
            headers.len()
        );
    }
    for row in rows {
        out.push_str("<tr>");
        for cell in row {
            let _ = write!(out, "<td>{cell}</td>");
        }
        out.push_str("</tr>");
    }
    out.push_str("</tbody></table></div>");
}

fn kv_table(out: &mut String, rows: &[(&str, String)]) {
    out.push_str("<div class=\"table-wrap\"><table class=\"kv\"><tbody>");
    for (k, v) in rows {
        let _ = write!(out, "<tr><th>{k}</th><td>{v}</td></tr>");
    }
    out.push_str("</tbody></table></div>");
}

fn empty_note(out: &mut String, text: &str) {
    let _ = write!(out, "<p class=\"muted\">{}</p>", html_escape(text));
}

fn section_open(out: &mut String, id: &str, title: &str) {
    let _ = write!(out, "<section id=\"{id}\"><h2>{title}</h2>");
}

fn section_close(out: &mut String) {
    out.push_str("</section>\n");
}

fn sort_events(events: &[DiagnosticEvent]) -> Vec<&DiagnosticEvent> {
    let mut list: Vec<&DiagnosticEvent> = events.iter().collect();
    list.sort_by(|a, b| {
        let time_order = match (&a.timestamp_utc, &b.timestamp_utc) {
            (Some(x), Some(y)) => x.cmp(y),
            (Some(_), None) => std::cmp::Ordering::Less,
            (None, Some(_)) => std::cmp::Ordering::Greater,
            (None, None) => std::cmp::Ordering::Equal,
        };
        time_order
            .then_with(|| a.evidence.source_path.cmp(&b.evidence.source_path))
            .then_with(|| a.evidence.line.cmp(&b.evidence.line))
            .then_with(|| a.id.cmp(&b.id))
    });
    list
}

fn unknown_facts(bundle: &DiagnosticBundle) -> Vec<String> {
    let mut unknown = Vec::new();
    if bundle.host.hostname.is_unknown() {
        unknown.push("host.hostname".to_string());
    }
    if bundle.host.timezone.is_unknown() {
        unknown.push("host.timezone".to_string());
    }
    if bundle.host.uptime_seconds.is_unknown() {
        unknown.push("host.uptime_seconds".to_string());
    }
    let os_fields: [(&str, bool); 6] = [
        (
            "operating_system.name",
            bundle.operating_system.name.is_unknown(),
        ),
        (
            "operating_system.version",
            bundle.operating_system.version.is_unknown(),
        ),
        (
            "operating_system.id",
            bundle.operating_system.id.is_unknown(),
        ),
        (
            "operating_system.kernel_version",
            bundle.operating_system.kernel_version.is_unknown(),
        ),
        (
            "operating_system.architecture",
            bundle.operating_system.architecture.is_unknown(),
        ),
        (
            "operating_system.pretty_name",
            bundle.operating_system.pretty_name.is_unknown(),
        ),
    ];
    for (name, is_unknown) in os_fields {
        if is_unknown {
            unknown.push(name.to_string());
        }
    }
    let hw_fields: [(&str, bool); 4] = [
        ("hardware.cpu_model", bundle.hardware.cpu_model.is_unknown()),
        ("hardware.cpu_count", bundle.hardware.cpu_count.is_unknown()),
        (
            "hardware.memory_bytes",
            bundle.hardware.memory_bytes.is_unknown(),
        ),
        (
            "hardware.architecture",
            bundle.hardware.architecture.is_unknown(),
        ),
    ];
    for (name, is_unknown) in hw_fields {
        if is_unknown {
            unknown.push(name.to_string());
        }
    }
    if bundle.network.hostname.is_unknown() {
        unknown.push("network.hostname".to_string());
    }
    unknown
}

// ---------------------------------------------------------------------------
// HTML rendering
// ---------------------------------------------------------------------------

const CSS: &str = r#"
:root { color-scheme: dark; }
* { box-sizing: border-box; }
body { margin: 0; background: #0a0e14; color: #d5dee8; font: 14px/1.55 -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif; }
main { max-width: 1180px; margin: 0 auto; padding: 32px 24px 64px; }
.hero { border: 1px solid #1d2937; background: linear-gradient(135deg, #0f1722 0%, #0b1119 100%); border-radius: 14px; padding: 28px 28px 22px; }
.eyebrow { font-size: 11px; letter-spacing: .14em; text-transform: uppercase; color: #4cc9f0; font-weight: 700; }
h1 { font-size: 26px; margin: 8px 0 6px; color: #f1f6fb; letter-spacing: -0.01em; word-break: break-word; }
.meta { color: #8b9bb0; font-size: 12.5px; }
h2 { font-size: 18px; margin: 34px 0 12px; padding-bottom: 8px; border-bottom: 1px solid #1d2937; color: #f1f6fb; }
h3 { font-size: 14px; margin: 20px 0 8px; color: #b9c7d8; text-transform: uppercase; letter-spacing: .06em; }
h4 { font-size: 13px; margin: 16px 0 6px; color: #cfe0f0; font-family: ui-monospace, SFMono-Regular, Consolas, "Liberation Mono", Menlo, monospace; word-break: break-all; }
section { margin-bottom: 8px; }
nav { margin: 18px 0 0; display: flex; flex-wrap: wrap; gap: 8px; }
nav a { color: #9fb3c8; text-decoration: none; font-size: 12px; border: 1px solid #1d2937; border-radius: 999px; padding: 3px 10px; }
nav a:hover { color: #4cc9f0; border-color: #2b4a63; }
.banner { margin-top: 16px; padding: 10px 14px; border-radius: 8px; font-size: 12.5px; border: 1px solid; }
.banner.ok { background: #0d2318; border-color: #1f5c3a; color: #9be7bd; }
.banner.warn { background: #2a1e0a; border-color: #6b4c14; color: #f5cf7a; }
.banner.fail { background: #2b1013; border-color: #7a2630; color: #ffb3bb; }
.table-wrap { overflow-x: auto; border: 1px solid #1d2937; border-radius: 10px; margin: 10px 0 16px; }
table { border-collapse: collapse; width: 100%; font-size: 12.5px; }
th, td { text-align: left; padding: 8px 10px; border-bottom: 1px solid #17212d; vertical-align: top; }
thead th { background: #0f1620; color: #8b9bb0; font-size: 11px; text-transform: uppercase; letter-spacing: .06em; font-weight: 600; white-space: nowrap; }
table.kv th { width: 240px; background: #0f1620; color: #8b9bb0; font-weight: 500; }
tbody tr:last-child td, tbody tr:last-child th { border-bottom: 0; }
code, pre { font-family: ui-monospace, SFMono-Regular, Consolas, "Liberation Mono", Menlo, monospace; }
code { background: #101823; border: 1px solid #1d2937; border-radius: 5px; padding: 1px 5px; font-size: 12px; color: #a9d6ef; word-break: break-all; }
pre { background: #0c121b; border: 1px solid #1d2937; border-radius: 10px; padding: 12px 14px; overflow-x: auto; font-size: 12px; line-height: 1.5; white-space: pre; }
.badge { display: inline-block; font-size: 10.5px; font-weight: 600; letter-spacing: .04em; text-transform: uppercase; padding: 2px 7px; border-radius: 999px; border: 1px solid; white-space: nowrap; }
.badge.observed { color: #9be7bd; border-color: #1f5c3a; background: #0d2318; }
.badge.inferred { color: #f5cf7a; border-color: #6b4c14; background: #2a1e0a; }
.badge.unknown { color: #9aa8b8; border-color: #334155; background: #151d28; }
.badge.sev-critical { color: #ffb3bb; border-color: #7a2630; background: #2b1013; }
.badge.sev-error { color: #ffc2a8; border-color: #7a3a20; background: #2c1710; }
.badge.sev-warning { color: #f5cf7a; border-color: #6b4c14; background: #2a1e0a; }
.badge.sev-info { color: #9fd8f5; border-color: #1f4f6b; background: #0d202c; }
.badge.sev-debug, .badge.sev-unknown { color: #9aa8b8; border-color: #334155; background: #151d28; }
.badge.diff-added { color: #9be7bd; border-color: #1f5c3a; background: #0d2318; }
.badge.diff-removed { color: #ffb3bb; border-color: #7a2630; background: #2b1013; }
.badge.diff-modified { color: #f5cf7a; border-color: #6b4c14; background: #2a1e0a; }
.badge.diff-unchanged { color: #9aa8b8; border-color: #334155; background: #151d28; }
.badge.diff-unknown { color: #d3b8ff; border-color: #4c357a; background: #1d1530; }
.muted { color: #7d8ea3; }
.unknown { color: #8b9bb0; font-style: italic; }
.finding { border: 1px solid #1d2937; border-left: 3px solid #334155; border-radius: 10px; padding: 14px 16px; margin: 12px 0; background: #0e141d; }
.finding.sev-critical { border-left-color: #d9534f; }
.finding.sev-error { border-left-color: #e07a4f; }
.finding.sev-warning { border-left-color: #d9a441; }
.finding.sev-info { border-left-color: #4cc9f0; }
.finding h3 { margin: 0 0 4px; text-transform: none; letter-spacing: 0; font-size: 15px; color: #f1f6fb; }
.finding .row { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; margin-bottom: 6px; }
.finding p { margin: 6px 0; }
.finding ul { margin: 6px 0 0; padding-left: 20px; }
.grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 10px; margin: 12px 0 18px; }
.stat { border: 1px solid #1d2937; border-radius: 10px; background: #0e141d; padding: 10px 12px; }
.stat .n { font-size: 20px; font-weight: 700; color: #f1f6fb; }
.stat .l { font-size: 11px; color: #8b9bb0; text-transform: uppercase; letter-spacing: .06em; }
.diff { background: #0a1017; }
.dl { display: block; white-space: pre; }
.dl.ins { color: #9be7bd; background: #0d2318; }
.dl.del { color: #ffb3bb; background: #2b1013; }
.dl.eq { color: #8b9bb0; }
ul.plain { margin: 8px 0; padding-left: 20px; }
ul.plain li { margin: 3px 0; word-break: break-word; }
footer { margin-top: 40px; padding-top: 14px; border-top: 1px solid #1d2937; color: #6f8095; font-size: 11.5px; }
@media print { body { background: #fff; color: #111; } .hero, .table-wrap, .finding, .stat, pre { background: #fff; border-color: #ccc; } h1, h2, h3, .stat .n { color: #111; } code { background: #f3f3f3; color: #111; border-color: #ddd; } nav { display: none; } }
"#;

/// Render the full standalone HTML report.
pub fn render_html(
    bundle: &DiagnosticBundle,
    options: &ReportOptions,
) -> diag_core::DiagResult<String> {
    let r = Renderer::new(options)?;
    let generated_at = options.generated_at.unwrap_or_else(Utc::now);
    let stats = event_stats(bundle);
    let branding = CleanBranding::from_options(options);
    let template = options.template;
    let title_raw = options
        .title
        .clone()
        .unwrap_or_else(|| format!("Diagnostic Report — {}", bundle.metadata.title));

    let mut o = String::with_capacity(32_768);
    o.push_str("<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n");
    o.push_str("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n");
    o.push_str("<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'; img-src data:;\">\n");
    o.push_str("<meta name=\"referrer\" content=\"no-referrer\">\n");
    let _ = write!(
        o,
        "<meta name=\"generator\" content=\"{} {}\">\n<meta name=\"diagharbor-template\" content=\"{}\">\n<title>{}</title>\n<style>\n{}",
        APP_NAME,
        APP_VERSION,
        template.as_str(),
        r.h(&title_raw),
        CSS
    );
    if let Some(accent) = &branding.accent_color {
        // `accent` is validated as `#rrggbb` by `clean_accent`, so it cannot
        // break out of the inline stylesheet.
        let _ = writeln!(
            o,
            ".eyebrow {{ color: {accent}; }} nav a:hover {{ color: {accent}; }} .hero {{ border-top: 3px solid {accent}; }}"
        );
    }
    o.push_str("</style>\n</head>\n<body>\n<main>\n");

    // Header
    o.push_str("<header class=\"hero\">");
    match &branding.organization {
        Some(org) => {
            let _ = write!(
                o,
                "<div class=\"eyebrow\">{} · DiagHarbor · Universal Support Bundle Workbench</div>",
                r.h(org)
            );
        }
        None => {
            o.push_str(
                "<div class=\"eyebrow\">DiagHarbor · Universal Support Bundle Workbench</div>",
            );
        }
    }
    let _ = write!(o, "<h1>{}</h1>", r.h(&title_raw));
    let _ = write!(
        o,
        "<div class=\"meta\">Generated {} · Report format {} · Template {} · IR schema {} · Adapter {} {}</div>",
        generated_at.format("%Y-%m-%d %H:%M:%S UTC"),
        REPORT_FORMAT_VERSION,
        template.as_str(),
        r.h(&bundle.schema_version),
        r.h(&bundle.metadata.adapter_id),
        r.h(&bundle.metadata.adapter_version)
    );
    if options.redaction.is_some() {
        o.push_str("<div class=\"banner ok\">Redaction pass applied to this report (best-effort pattern matching; review before sharing). The original bundle was not modified.</div>");
    } else {
        o.push_str("<div class=\"banner warn\">Redaction pass was NOT applied. This report may contain secrets, credentials or personal data.</div>");
    }
    const NAV_ITEMS: [(&str, &str); 12] = [
        ("overview", "Overview"),
        ("system", "System"),
        ("inventory", "Files"),
        ("structured", "Packages &amp; Services"),
        ("network", "Network"),
        ("timeline", "Timeline"),
        ("findings", "Findings"),
        ("evidence", "Evidence"),
        ("integrity", "Integrity"),
        ("comparison", "Comparison"),
        ("redaction", "Redaction"),
        ("limitations", "Limitations"),
    ];
    o.push_str("<nav>");
    for (id, label) in NAV_ITEMS {
        if template.includes(id) {
            let _ = write!(o, "<a href=\"#{id}\">{label}</a>");
        }
    }
    o.push_str("</nav>");
    o.push_str("</header>\n");

    if template.includes("overview") {
        html_overview(&r, bundle, &mut o);
    }
    if template.includes("system") {
        html_system(&r, bundle, &mut o);
    }
    if template.includes("inventory") {
        html_inventory(&r, bundle, &mut o);
    }
    if template.includes("structured") {
        html_structured(&r, bundle, &mut o);
    }
    if template.includes("network") {
        html_network(&r, bundle, &mut o);
    }
    if template.includes("timeline") {
        html_timeline(&r, bundle, &stats, &mut o);
    }
    if template.includes("findings") {
        html_findings(&r, bundle, &mut o);
    }
    if template.includes("evidence") {
        html_evidence(&r, bundle, &mut o);
    }
    if template.includes("integrity") {
        html_integrity(&r, options, &mut o);
    }
    if template.includes("comparison") {
        html_comparison(&r, options, &mut o);
    }
    if template.includes("redaction") {
        html_redaction(&r, options, &mut o);
    }
    if template.includes("limitations") {
        html_limitations(&r, bundle, &mut o);
    }

    let _ = write!(
        o,
        "<footer>Generated offline by {} {} · Template {} · No scripts, no external resources, no network access. Integrity verification does not establish authenticity. Redaction is best-effort and must be reviewed before external sharing.",
        APP_NAME,
        APP_VERSION,
        template.as_str()
    );
    if let Some(org) = &branding.organization {
        let _ = write!(o, " · {}", r.h(org));
    }
    if let Some(footer) = &branding.footer {
        let _ = write!(o, " · {}", r.h(footer));
    }
    o.push_str("</footer>\n</main>\n</body>\n</html>\n");
    Ok(o)
}

fn html_overview(r: &Renderer, bundle: &DiagnosticBundle, o: &mut String) {
    section_open(o, "overview", "Bundle Overview");
    let m = &bundle.metadata;
    let rows = vec![
        ("Bundle ID", format!("<code>{}</code>", r.h(&m.bundle_id))),
        ("Title", r.h(&m.title)),
        (
            "Collected at",
            m.collected_at
                .map(|t| t.format("%Y-%m-%d %H:%M:%S UTC").to_string())
                .unwrap_or_else(|| "<span class=\"unknown\">Unknown</span>".to_string()),
        ),
        (
            "Imported at",
            m.imported_at.format("%Y-%m-%d %H:%M:%S UTC").to_string(),
        ),
        (
            "Parsed at",
            m.parsed_at.format("%Y-%m-%d %H:%M:%S UTC").to_string(),
        ),
        (
            "Adapter",
            format!(
                "{} <code>{}</code> v{} {}",
                r.h(&m.adapter_name),
                r.h(&m.adapter_id),
                r.h(&m.adapter_version),
                trust_badge(m.trust_state)
            ),
        ),
        ("IR schema", r.h(&m.schema_version)),
        ("Format", r.h(&m.format)),
        (
            "Parse status",
            format!(
                "<span class=\"badge\">{}</span>",
                r.h(&format!("{:?}", m.parse_status).to_lowercase())
            ),
        ),
        (
            "Source file",
            format!(
                "<code>{}</code> · SHA-256 <code>{}</code>",
                r.h(&m.source_file_name),
                r.h(m.source_sha256.as_deref().unwrap_or("not computed"))
            ),
        ),
        (
            "Entries",
            format!(
                "{} ({})",
                m.entry_count,
                bytes_human(m.total_uncompressed_bytes)
            ),
        ),
        ("Warnings", m.warnings.len().to_string()),
        ("Limitations", m.limitations.len().to_string()),
    ];
    kv_table(o, &rows);

    let _ = write!(o, "<h3>Adapter / Source Detection</h3>");
    let s = &bundle.source;
    let auth = match s.authenticity {
        AuthenticityStatus::NotVerified => "Not verified",
        AuthenticityStatus::IntegrityVerifiedOnly => {
            "Integrity verified only (origin not authenticated)"
        }
        AuthenticityStatus::SignedTrusted => "Signed and trusted",
    };
    let source_rows = vec![
        ("Source kind", format!("<code>{}</code>", r.h(&s.kind))),
        ("Archive format", r.h(&s.archive_format)),
        (
            "Detected version",
            s.detected_version
                .as_deref()
                .map(|v| r.h(v))
                .unwrap_or_else(|| "<span class=\"unknown\">Unknown</span>".to_string()),
        ),
        (
            "Authenticity",
            format!("<span class=\"badge unknown\">{}</span>", html_escape(auth)),
        ),
        (
            "Root prefix",
            s.root_prefix
                .as_deref()
                .map(|p| format!("<code>{}</code>", r.h(p)))
                .unwrap_or_else(|| "—".to_string()),
        ),
        (
            "Manifest path",
            s.manifest_path
                .as_deref()
                .map(|p| format!("<code>{}</code>", r.h(p)))
                .unwrap_or_else(|| "—".to_string()),
        ),
    ];
    kv_table(o, &source_rows);

    if !m.warnings.is_empty() {
        let _ = write!(o, "<h3>Import Warnings</h3><ul class=\"plain\">");
        for w in &m.warnings {
            let _ = write!(o, "<li>{}</li>", r.h(w));
        }
        o.push_str("</ul>");
    }
    if !m.limitations.is_empty() {
        let _ = write!(o, "<h3>Adapter Limitations</h3><ul class=\"plain\">");
        for l in &m.limitations {
            let _ = write!(o, "<li>{}</li>", r.h(l));
        }
        o.push_str("</ul>");
    }
    if !s.notes.is_empty() {
        let _ = write!(o, "<h3>Source Notes</h3><ul class=\"plain\">");
        for n in &s.notes {
            let _ = write!(o, "<li>{}</li>", r.h(n));
        }
        o.push_str("</ul>");
    }
    section_close(o);
}

fn html_system(r: &Renderer, bundle: &DiagnosticBundle, o: &mut String) {
    section_open(o, "system", "System &amp; Host");
    let _ = write!(o, "<h3>Host</h3>");
    let host_rows = vec![
        ("Hostname", fact_with_badge(r, &bundle.host.hostname)),
        ("Timezone", fact_with_badge(r, &bundle.host.timezone)),
        (
            "Boot time",
            bundle
                .host
                .boot_time
                .map(|t| t.format("%Y-%m-%d %H:%M:%S UTC").to_string())
                .unwrap_or_else(|| "<span class=\"unknown\">Unknown</span>".to_string()),
        ),
        ("Uptime", fact_with_badge(r, &bundle.host.uptime_seconds)),
    ];
    kv_table(o, &host_rows);

    let _ = write!(o, "<h3>Operating System</h3>");
    let os = &bundle.operating_system;
    let os_rows = vec![
        ("Pretty name", fact_with_badge(r, &os.pretty_name)),
        ("Name", fact_with_badge(r, &os.name)),
        ("Version", fact_with_badge(r, &os.version)),
        ("ID", fact_with_badge(r, &os.id)),
        ("Kernel version", fact_with_badge(r, &os.kernel_version)),
        ("Architecture", fact_with_badge(r, &os.architecture)),
    ];
    kv_table(o, &os_rows);

    let _ = write!(o, "<h3>Hardware</h3>");
    let hw = &bundle.hardware;
    let hw_rows = vec![
        ("CPU model", fact_with_badge(r, &hw.cpu_model)),
        ("CPU count", fact_with_badge(r, &hw.cpu_count)),
        (
            "Memory",
            match hw.memory_bytes.value() {
                Some(bytes) => format!(
                    "{} {} ({bytes} bytes)",
                    r.h(&bytes_human(*bytes)),
                    trust_badge(hw.memory_bytes.trust())
                ),
                None => format!(
                    "<span class=\"unknown\">Unknown</span> {}",
                    trust_badge(TrustState::Unknown)
                ),
            },
        ),
        ("Architecture", fact_with_badge(r, &hw.architecture)),
    ];
    kv_table(o, &hw_rows);

    let _ = write!(o, "<h3>Runtime Components</h3>");
    let rows: Vec<Vec<String>> = bundle
        .runtime
        .iter()
        .map(|c| {
            vec![
                format!("<code>{}</code>", r.h(&c.name)),
                r.h(&c.kind),
                fact_with_badge(r, &c.version),
                c.evidence
                    .as_ref()
                    .map(|e| evidence_html(r, e))
                    .unwrap_or_else(|| "—".into()),
            ]
        })
        .collect();
    table(o, &["Name", "Kind", "Version", "Evidence"], &rows);
    section_close(o);
}

fn html_inventory(r: &Renderer, bundle: &DiagnosticBundle, o: &mut String) {
    section_open(o, "inventory", "File Inventory");
    let total = bundle.files.len();
    let shown = total.min(r.options.max_files);
    let _ = write!(
        o,
        "<p class=\"muted\">{} entries indexed{}. Nested archives are listed but never auto-expanded or executed.</p>",
        total,
        if total > shown {
            format!(" · showing first {shown}")
        } else {
            String::new()
        }
    );
    let rows: Vec<Vec<String>> = bundle
        .files
        .iter()
        .take(shown)
        .map(|f: &FileRecord| {
            vec![
                format!("<code>{}</code>", r.h(&f.path)),
                r.h(f.category.as_str()),
                bytes_human(f.size),
                r.h(&format!("{:?}", f.parse_status).to_lowercase()),
                trust_badge(f.trust_state),
                format!(
                    "<code title=\"{}\">{}</code>",
                    r.h(f.sha256.as_deref().unwrap_or("")),
                    html_escape(&hash_short(f.sha256.as_ref()))
                ),
                f.modified
                    .map(|t| t.format("%Y-%m-%d %H:%M:%S UTC").to_string())
                    .or_else(|| f.modified_raw.clone().map(|raw| r.h(&raw)))
                    .unwrap_or_else(|| "—".to_string()),
            ]
        })
        .collect();
    table(
        o,
        &[
            "Path", "Category", "Size", "Parse", "Trust", "SHA-256", "Modified",
        ],
        &rows,
    );

    if !bundle.logs.is_empty() {
        let _ = write!(o, "<h3>Log Sources</h3>");
        let rows: Vec<Vec<String>> = bundle
            .logs
            .iter()
            .map(|l| {
                vec![
                    format!("<code>{}</code>", r.h(&l.path)),
                    r.h(l.category.as_str()),
                    r.h(&l.encoding),
                    if l.had_encoding_errors {
                        "yes".to_string()
                    } else {
                        "no".to_string()
                    },
                    l.line_count
                        .map(|n| n.to_string())
                        .unwrap_or_else(|| "—".into()),
                    l.event_count.to_string(),
                    r.h(&format!("{:?}", l.parse_status).to_lowercase()),
                ]
            })
            .collect();
        table(
            o,
            &[
                "Path",
                "Category",
                "Encoding",
                "Decode errors",
                "Lines",
                "Events",
                "Parse",
            ],
            &rows,
        );
    }
    section_close(o);
}

fn html_structured(r: &Renderer, bundle: &DiagnosticBundle, o: &mut String) {
    section_open(o, "structured", "Packages, Services &amp; Containers");
    let _ = write!(o, "<h3>Packages ({})</h3>", bundle.packages.len());
    let shown = bundle.packages.len().min(r.options.max_packages);
    let rows: Vec<Vec<String>> = bundle
        .packages
        .iter()
        .take(shown)
        .map(|p| {
            vec![
                format!("<code>{}</code>", r.h(&p.name)),
                fact_with_badge(r, &p.version),
                r.h(&p.manager),
                p.architecture
                    .as_deref()
                    .map(|a| r.h(a))
                    .unwrap_or_else(|| "—".into()),
                evidence_html(r, &p.evidence),
            ]
        })
        .collect();
    table(
        o,
        &["Name", "Version", "Manager", "Arch", "Evidence"],
        &rows,
    );
    if bundle.packages.len() > shown {
        let _ = write!(
            o,
            "<p class=\"muted\">Showing first {shown} of {} packages.</p>",
            bundle.packages.len()
        );
    }

    let _ = write!(o, "<h3>Services ({})</h3>", bundle.services.len());
    let shown = bundle.services.len().min(r.options.max_services);
    let rows: Vec<Vec<String>> = bundle
        .services
        .iter()
        .take(shown)
        .map(|s| {
            vec![
                format!("<code>{}</code>", r.h(&s.name)),
                r.h(s.state.as_str()),
                s.enabled
                    .map(|b| if b { "enabled" } else { "disabled" }.to_string())
                    .unwrap_or_else(|| "—".into()),
                s.description
                    .as_deref()
                    .map(|d| r.h(d))
                    .unwrap_or_else(|| "—".into()),
                evidence_html(r, &s.evidence),
            ]
        })
        .collect();
    table(
        o,
        &["Name", "State", "Enabled", "Description", "Evidence"],
        &rows,
    );
    if bundle.services.len() > shown {
        let _ = write!(
            o,
            "<p class=\"muted\">Showing first {shown} of {} services.</p>",
            bundle.services.len()
        );
    }

    let _ = write!(o, "<h3>Containers ({})</h3>", bundle.containers.len());
    let shown = bundle.containers.len().min(r.options.max_containers);
    let rows: Vec<Vec<String>> = bundle
        .containers
        .iter()
        .take(shown)
        .map(|c| {
            vec![
                format!("<code>{}</code>", r.h(&c.name)),
                c.image
                    .as_deref()
                    .map(|i| format!("<code>{}</code>", r.h(i)))
                    .unwrap_or_else(|| "—".into()),
                fact_with_badge(r, &c.state),
                c.runtime
                    .as_deref()
                    .map(|x| r.h(x))
                    .unwrap_or_else(|| "—".into()),
                c.namespace
                    .as_deref()
                    .map(|x| r.h(x))
                    .unwrap_or_else(|| "—".into()),
                evidence_html(r, &c.evidence),
            ]
        })
        .collect();
    table(
        o,
        &["Name", "Image", "State", "Runtime", "Namespace", "Evidence"],
        &rows,
    );
    if bundle.containers.len() > shown {
        let _ = write!(
            o,
            "<p class=\"muted\">Showing first {shown} of {} containers.</p>",
            bundle.containers.len()
        );
    }

    if !bundle.processes.is_empty() {
        let _ = write!(o, "<h3>Processes ({})</h3>", bundle.processes.len());
        let rows: Vec<Vec<String>> = bundle
            .processes
            .iter()
            .take(shown.max(500))
            .map(|p| {
                vec![
                    p.pid.to_string(),
                    p.ppid.map(|v| v.to_string()).unwrap_or_else(|| "—".into()),
                    r.h(&p.name),
                    p.user
                        .as_deref()
                        .map(|u| r.h(u))
                        .unwrap_or_else(|| "—".into()),
                    p.command
                        .as_deref()
                        .map(|c| format!("<code>{}</code>", r.h(c)))
                        .unwrap_or_else(|| "—".into()),
                ]
            })
            .collect();
        table(o, &["PID", "PPID", "Name", "User", "Command"], &rows);
    }
    section_close(o);
}

fn html_network(r: &Renderer, bundle: &DiagnosticBundle, o: &mut String) {
    section_open(o, "network", "Network");
    let n = &bundle.network;
    let rows = vec![
        ("Hostname", fact_with_badge(r, &n.hostname)),
        (
            "DNS servers",
            if n.dns_servers.is_empty() {
                "—".to_string()
            } else {
                n.dns_servers
                    .iter()
                    .map(|d| format!("<code>{}</code>", r.h(d)))
                    .collect::<Vec<_>>()
                    .join(", ")
            },
        ),
    ];
    kv_table(o, &rows);

    let _ = write!(o, "<h3>Interfaces ({})</h3>", n.interfaces.len());
    let if_rows: Vec<Vec<String>> = n
        .interfaces
        .iter()
        .map(|i| {
            vec![
                format!("<code>{}</code>", r.h(&i.name)),
                if i.addresses.is_empty() {
                    "—".into()
                } else {
                    i.addresses
                        .iter()
                        .map(|a| r.h(a))
                        .collect::<Vec<_>>()
                        .join("<br>")
                },
                i.mac
                    .as_deref()
                    .map(|m| format!("<code>{}</code>", r.h(m)))
                    .unwrap_or_else(|| "—".into()),
                i.state
                    .as_deref()
                    .map(|s| r.h(s))
                    .unwrap_or_else(|| "—".into()),
                evidence_html(r, &i.evidence),
            ]
        })
        .collect();
    table(
        o,
        &["Name", "Addresses", "MAC", "State", "Evidence"],
        &if_rows,
    );

    let _ = write!(o, "<h3>Listening Ports ({})</h3>", n.listening_ports.len());
    let port_rows: Vec<Vec<String>> = n
        .listening_ports
        .iter()
        .map(|p| {
            vec![
                r.h(&p.protocol),
                format!("<code>{}:{}", r.h(&p.address), p.port),
                p.process
                    .as_deref()
                    .map(|x| r.h(x))
                    .unwrap_or_else(|| "—".into()),
                evidence_html(r, &p.evidence),
            ]
        })
        .collect();
    table(
        o,
        &["Protocol", "Address", "Process", "Evidence"],
        &port_rows,
    );
    section_close(o);
}

fn html_timeline_stats(stats: &EventStats) -> String {
    let mut s = String::from("<div class=\"grid\">");
    let cells = [
        ("Events", stats.total),
        ("Critical", stats.critical),
        ("Errors", stats.error),
        ("Warnings", stats.warning),
        ("Info", stats.info),
        ("Debug", stats.debug),
        ("Unknown severity", stats.unknown_severity),
    ];
    for (label, n) in cells {
        let _ = write!(
            s,
            "<div class=\"stat\"><div class=\"n\">{n}</div><div class=\"l\">{label}</div></div>"
        );
    }
    s.push_str("</div>");
    s
}

fn html_timeline(r: &Renderer, bundle: &DiagnosticBundle, stats: &EventStats, o: &mut String) {
    section_open(o, "timeline", "Timeline &amp; Events");
    o.push_str(&html_timeline_stats(stats));
    let _ = write!(
        o,
        "<p class=\"muted\">Events with an explicit timezone are shown in UTC. Events without timezone information keep their raw timestamp and are never treated as UTC.</p>"
    );
    let sorted = sort_events(&bundle.events);
    let total = sorted.len();
    let shown = total.min(r.options.max_events);
    let rows: Vec<Vec<String>> = sorted
        .iter()
        .take(shown)
        .map(|e| {
            let time = match e.timestamp_utc {
                Some(t) => format!("{}", t.format("%Y-%m-%d %H:%M:%S%.3f UTC")),
                None => {
                    let raw = e.timestamp_raw.as_deref().map(|raw| r.h(raw)).unwrap_or_else(|| "no timestamp".into());
                    format!("<span class=\"unknown\">Undated</span><br><span class=\"muted\">raw: {raw}</span>")
                }
            };
            let tz = match e.timezone {
                diag_core::TimezoneStatus::Utc => "utc".to_string(),
                diag_core::TimezoneStatus::Offset => format!("offset {:+}m", e.tz_offset_minutes.unwrap_or(0)),
                diag_core::TimezoneStatus::Unspecified => "unspecified".to_string(),
            };
            vec![
                time,
                r.h(&tz),
                r.h(e.kind.as_str()),
                severity_badge(e.severity),
                r.h(&e.message),
                e.component.as_deref().map(|c| r.h(c)).unwrap_or_else(|| "—".into()),
                evidence_html(r, &e.evidence),
            ]
        })
        .collect();
    table(
        o,
        &[
            "Time (UTC)",
            "Zone",
            "Kind",
            "Severity",
            "Message",
            "Component",
            "Evidence",
        ],
        &rows,
    );
    if total > shown {
        let _ = write!(o, "<p class=\"muted\">Showing first {shown} of {total} events (sorted by UTC, undated last).</p>");
    }
    section_close(o);
}

fn finding_html(r: &Renderer, f: &DiagnosticFinding) -> String {
    let mut s = String::new();
    let _ = write!(s, "<article class=\"finding sev-{}\">", f.severity.as_str());
    s.push_str("<div class=\"row\">");
    let _ = write!(s, "<code>{}</code>", r.h(&f.rule_id));
    s.push_str(&severity_badge(f.severity));
    s.push_str(&trust_badge(f.trust_state));
    let _ = write!(
        s,
        "<span class=\"muted\">category: {}</span>",
        r.h(&f.category)
    );
    s.push_str("</div>");
    let _ = write!(s, "<h3>{}</h3>", r.h(&f.title));
    let _ = write!(s, "<p>{}</p>", r.h(&f.description));
    if !f.evidence.is_empty() {
        s.push_str("<div class=\"row\"><span class=\"muted\">Evidence:</span> ");
        for ev in &f.evidence {
            s.push_str(&evidence_html(r, ev));
            s.push(' ');
        }
        s.push_str("</div>");
    }
    if let Some(rec) = &f.recommendation {
        let _ = write!(
            s,
            "<p><span class=\"muted\">Recommendation:</span> {}</p>",
            r.h(rec)
        );
    }
    s.push_str("</article>");
    s
}

fn html_findings(r: &Renderer, bundle: &DiagnosticBundle, o: &mut String) {
    section_open(o, "findings", "Findings");
    let _ = write!(
        o,
        "<p class=\"muted\">Findings are deterministic conclusions derived from evidence and are marked <span class=\"badge inferred\">Inferred</span> unless explicitly labeled otherwise. Absence of evidence is never reported as a finding.</p>"
    );
    if bundle.findings.is_empty() {
        empty_note(o, "No findings were produced for this bundle.");
    }
    for f in bundle.findings.iter().take(r.options.max_findings) {
        o.push_str(&finding_html(r, f));
    }
    if bundle.findings.len() > r.options.max_findings {
        let _ = write!(
            o,
            "<p class=\"muted\">Showing first {} of {} findings.</p>",
            r.options.max_findings,
            bundle.findings.len()
        );
    }
    section_close(o);
}

fn html_evidence(r: &Renderer, bundle: &DiagnosticBundle, o: &mut String) {
    section_open(o, "evidence", "Evidence Index");
    let rows: Vec<Vec<String>> = bundle
        .evidence
        .iter()
        .take(5_000)
        .map(|e| {
            vec![
                format!("<code>{}</code>", r.h(&e.id)),
                format!("<code>{}</code>", r.h(&e.path)),
                r.h(&e.kind),
                bytes_human(e.size),
                r.h(&e.adapter_id),
                trust_badge(e.trust_state),
                format!(
                    "<code>{}</code>",
                    html_escape(&hash_short(e.sha256.as_ref()))
                ),
                e.note
                    .as_deref()
                    .map(|n| r.h(n))
                    .unwrap_or_else(|| "—".into()),
            ]
        })
        .collect();
    table(
        o,
        &[
            "ID", "Path", "Kind", "Size", "Adapter", "Trust", "SHA-256", "Note",
        ],
        &rows,
    );
    if bundle.evidence.len() > 5_000 {
        let _ = write!(
            o,
            "<p class=\"muted\">Showing first 5000 of {} evidence items.</p>",
            bundle.evidence.len()
        );
    }
    section_close(o);
}

fn html_integrity(r: &Renderer, options: &ReportOptions, o: &mut String) {
    section_open(o, "integrity", "Integrity Verification");
    let Some(v) = &options.verification else {
        empty_note(
            o,
            "No verification report was included. Run the verify command to compare the bundle against a SHA-256 manifest. Integrity never establishes authenticity.",
        );
        section_close(o);
        return;
    };
    if v.integrity_verified {
        o.push_str("<div class=\"banner ok\">Integrity verified: archive members and bundle-level fields match the supplied manifest. Origin is still NOT authenticated.</div>");
    } else {
        o.push_str("<div class=\"banner fail\">Integrity verification FAILED or was incomplete. Treat this bundle as untrusted until the discrepancies below are explained.</div>");
    }
    let s = &v.summary;
    let rows = vec![
        (
            "Manifest schema",
            if v.manifest_schema_valid {
                "valid".to_string()
            } else {
                format!("invalid: {}", r.h(&v.manifest_schema_errors.join("; ")))
            },
        ),
        (
            "Integrity verified",
            if v.integrity_verified {
                "yes".to_string()
            } else {
                "no".to_string()
            },
        ),
        (
            "Authenticity",
            format!(
                "<span class=\"badge unknown\">not verified</span> <span class=\"muted\">{}</span>",
                r.h(&v.authenticity_statement)
            ),
        ),
        (
            "Verified at",
            v.verified_at.format("%Y-%m-%d %H:%M:%S UTC").to_string(),
        ),
        (
            "Files",
            format!(
                "{} total · {} ok · {} mismatched · {} missing · {} unexpected · {} unreadable",
                s.files_total,
                s.files_ok,
                s.files_mismatched,
                s.files_missing,
                s.files_unexpected,
                s.files_unreadable
            ),
        ),
        (
            "Bundle fields",
            format!(
                "{} checked · {} mismatched",
                s.bundle_fields_checked, s.bundle_fields_mismatched
            ),
        ),
    ];
    kv_table(o, &rows);

    let problems: Vec<&diag_evidence::FileCheck> = v
        .files
        .iter()
        .filter(|f| f.status != diag_evidence::CheckStatus::Ok)
        .collect();
    if !problems.is_empty() {
        let _ = write!(o, "<h3>File Discrepancies</h3>");
        let rows: Vec<Vec<String>> = problems
            .iter()
            .take(500)
            .map(|f| {
                vec![
                    format!("<code>{}</code>", r.h(&f.path)),
                    r.h(&format!("{:?}", f.status).to_lowercase()),
                    f.declared_size.to_string(),
                    f.actual_size
                        .map(|n| n.to_string())
                        .unwrap_or_else(|| "—".into()),
                    format!(
                        "<code title=\"{}\">{}</code>",
                        r.h(&f.declared_sha256),
                        html_escape(&hash_short(Some(&f.declared_sha256)))
                    ),
                    f.actual_sha256
                        .as_ref()
                        .map(|h| {
                            format!(
                                "<code title=\"{}\">{}</code>",
                                r.h(h),
                                html_escape(&hash_short(Some(h)))
                            )
                        })
                        .unwrap_or_else(|| "—".into()),
                    f.detail
                        .as_deref()
                        .map(|d| r.h(d))
                        .unwrap_or_else(|| "—".into()),
                ]
            })
            .collect();
        table(
            o,
            &[
                "Path",
                "Status",
                "Declared size",
                "Actual size",
                "Declared SHA-256",
                "Actual SHA-256",
                "Detail",
            ],
            &rows,
        );
    }
    let bad_fields: Vec<_> = v
        .bundle_checks
        .iter()
        .filter(|c| c.status != diag_evidence::CheckStatus::Ok)
        .collect();
    if !bad_fields.is_empty() {
        let _ = write!(o, "<h3>Bundle-Level Discrepancies</h3>");
        let rows: Vec<Vec<String>> = bad_fields
            .iter()
            .map(|c| {
                vec![
                    r.h(&c.field),
                    r.h(&c.expected),
                    r.h(&c.actual),
                    r.h(&format!("{:?}", c.status).to_lowercase()),
                ]
            })
            .collect();
        table(o, &["Field", "Expected", "Actual", "Status"], &rows);
    }
    if !v.unexpected_entries.is_empty() {
        let _ = write!(o, "<h3>Unexpected Entries</h3><ul class=\"plain\">");
        for e in v.unexpected_entries.iter().take(500) {
            let _ = write!(o, "<li><code>{}</code></li>", r.h(e));
        }
        o.push_str("</ul>");
    }
    if !v.notes.is_empty() {
        let _ = write!(o, "<h3>Notes</h3><ul class=\"plain\">");
        for n in &v.notes {
            let _ = write!(o, "<li>{}</li>", r.h(n));
        }
        o.push_str("</ul>");
    }
    section_close(o);
}

fn field_change_rows(r: &Renderer, fields: &[diag_diff::FieldChange]) -> Vec<Vec<String>> {
    fields
        .iter()
        .map(|c| {
            vec![
                format!("<code>{}</code>", r.h(&c.field)),
                c.before
                    .as_deref()
                    .map(|v| r.h(v))
                    .unwrap_or_else(|| "<span class=\"unknown\">Unknown</span>".into()),
                c.after
                    .as_deref()
                    .map(|v| r.h(v))
                    .unwrap_or_else(|| "<span class=\"unknown\">Unknown</span>".into()),
                diff_badge(c.change),
            ]
        })
        .collect()
}

fn html_comparison(r: &Renderer, options: &ReportOptions, o: &mut String) {
    section_open(o, "comparison", "Comparison");
    let Some(d) = &options.diff else {
        empty_note(o, "No comparison was included in this report.");
        section_close(o);
        return;
    };
    let _ = write!(
        o,
        "<p><span class=\"muted\">Before:</span> {} <code>{}</code> &nbsp;→&nbsp; <span class=\"muted\">After:</span> {} <code>{}</code></p>",
        r.h(&d.before_title),
        r.h(&d.before_id),
        r.h(&d.after_title),
        r.h(&d.after_id)
    );
    let s = &d.summary;
    let mut grid = String::from("<div class=\"grid\">");
    let cells = [
        ("Files added", s.files_added),
        ("Files removed", s.files_removed),
        ("Files modified", s.files_modified),
        ("Files unchanged", s.files_unchanged),
        ("Files unknown", s.files_unknown),
        ("Packages added", s.packages_added),
        ("Packages removed", s.packages_removed),
        ("Packages modified", s.packages_modified),
        ("Services changed", s.services_changed),
        ("Containers changed", s.containers_changed),
        ("Runtime changed", s.runtime_changed),
        ("Network changed", s.network_changed),
        ("Line additions", s.line_additions),
        ("Line deletions", s.line_deletions),
    ];
    for (label, n) in cells {
        let _ = write!(
            grid,
            "<div class=\"stat\"><div class=\"n\">{n}</div><div class=\"l\">{label}</div></div>"
        );
    }
    grid.push_str("</div>");
    o.push_str(&grid);

    let _ = write!(o, "<h3>Event Count Changes</h3>");
    let rows = vec![
        (
            "All events",
            d.event_counts.before,
            d.event_counts.after,
            d.event_counts.delta,
        ),
        (
            "Errors + critical",
            d.error_counts.before,
            d.error_counts.after,
            d.error_counts.delta,
        ),
        (
            "Warnings",
            d.warning_counts.before,
            d.warning_counts.after,
            d.warning_counts.delta,
        ),
        (
            "Critical",
            d.critical_counts.before,
            d.critical_counts.after,
            d.critical_counts.delta,
        ),
    ];
    let rows: Vec<Vec<String>> = rows
        .into_iter()
        .map(|(l, b, a, delta)| {
            vec![
                html_escape(l),
                b.to_string(),
                a.to_string(),
                format!("{delta:+}"),
            ]
        })
        .collect();
    table(o, &["Metric", "Before", "After", "Delta"], &rows);

    if !d.event_counts_by_source.is_empty() {
        let _ = write!(o, "<h3>Events by Source</h3>");
        let rows: Vec<Vec<String>> = d
            .event_counts_by_source
            .iter()
            .map(|c| {
                vec![
                    format!("<code>{}</code>", r.h(&c.source)),
                    c.before.to_string(),
                    c.after.to_string(),
                    format!("{:+}", c.delta),
                ]
            })
            .collect();
        table(o, &["Source", "Before", "After", "Delta"], &rows);
    }

    let _ = write!(o, "<h3>System &amp; Hardware Changes</h3>");
    table(
        o,
        &["Field", "Before", "After", "Change"],
        &field_change_rows(r, &d.system),
    );

    if !d.runtime.is_empty() {
        let _ = write!(o, "<h3>Runtime Changes</h3>");
        let rows: Vec<Vec<String>> = d
            .runtime
            .iter()
            .map(|c| {
                vec![
                    format!("<code>{}</code>", r.h(&c.name)),
                    r.h(&c.kind),
                    c.before_version
                        .as_deref()
                        .map(|v| r.h(v))
                        .unwrap_or_else(|| "—".into()),
                    c.after_version
                        .as_deref()
                        .map(|v| r.h(v))
                        .unwrap_or_else(|| "—".into()),
                    diff_badge(c.change),
                ]
            })
            .collect();
        table(o, &["Name", "Kind", "Before", "After", "Change"], &rows);
    }

    if !d.packages.is_empty() {
        let _ = write!(o, "<h3>Package Changes</h3>");
        let rows: Vec<Vec<String>> = d
            .packages
            .iter()
            .map(|p| {
                vec![
                    format!("<code>{}</code>", r.h(&p.name)),
                    r.h(&p.manager),
                    p.before_version
                        .as_deref()
                        .map(|v| r.h(v))
                        .unwrap_or_else(|| "—".into()),
                    p.after_version
                        .as_deref()
                        .map(|v| r.h(v))
                        .unwrap_or_else(|| "—".into()),
                    diff_badge(p.change),
                ]
            })
            .collect();
        table(o, &["Name", "Manager", "Before", "After", "Change"], &rows);
    }

    if !d.services.is_empty() {
        let _ = write!(o, "<h3>Service Changes</h3>");
        let rows: Vec<Vec<String>> = d
            .services
            .iter()
            .map(|s| {
                vec![
                    format!("<code>{}</code>", r.h(&s.name)),
                    s.before_state
                        .as_deref()
                        .map(|v| r.h(v))
                        .unwrap_or_else(|| "—".into()),
                    s.after_state
                        .as_deref()
                        .map(|v| r.h(v))
                        .unwrap_or_else(|| "—".into()),
                    diff_badge(s.change),
                ]
            })
            .collect();
        table(o, &["Name", "Before state", "After state", "Change"], &rows);
    }

    if !d.containers.is_empty() {
        let _ = write!(o, "<h3>Container Changes</h3>");
        let rows: Vec<Vec<String>> = d
            .containers
            .iter()
            .map(|c| {
                vec![
                    format!("<code>{}</code>", r.h(&c.name)),
                    c.before_state
                        .as_deref()
                        .map(|v| r.h(v))
                        .unwrap_or_else(|| "—".into()),
                    c.after_state
                        .as_deref()
                        .map(|v| r.h(v))
                        .unwrap_or_else(|| "—".into()),
                    c.before_image
                        .as_deref()
                        .map(|v| format!("<code>{}</code>", r.h(v)))
                        .unwrap_or_else(|| "—".into()),
                    c.after_image
                        .as_deref()
                        .map(|v| format!("<code>{}</code>", r.h(v)))
                        .unwrap_or_else(|| "—".into()),
                    diff_badge(c.change),
                ]
            })
            .collect();
        table(
            o,
            &[
                "Name",
                "Before state",
                "After state",
                "Before image",
                "After image",
                "Change",
            ],
            &rows,
        );
    }

    if !d.network.fields.is_empty() {
        let _ = write!(o, "<h3>Network Changes</h3>");
        table(
            o,
            &["Field", "Before", "After", "Change"],
            &field_change_rows(r, &d.network.fields),
        );
    }

    let _ = write!(o, "<h3>File Changes ({})</h3>", d.files.len());
    let rows: Vec<Vec<String>> = d
        .files
        .iter()
        .take(2_000)
        .map(|f| {
            vec![
                format!("<code>{}</code>", r.h(&f.path)),
                diff_badge(f.change),
                f.before_size.map(bytes_human).unwrap_or_else(|| "—".into()),
                f.after_size.map(bytes_human).unwrap_or_else(|| "—".into()),
                format!(
                    "<code>{}</code>",
                    html_escape(&hash_short(f.before_sha256.as_ref()))
                ),
                format!(
                    "<code>{}</code>",
                    html_escape(&hash_short(f.after_sha256.as_ref()))
                ),
                f.note
                    .as_deref()
                    .map(|n| r.h(n))
                    .unwrap_or_else(|| "—".into()),
            ]
        })
        .collect();
    table(
        o,
        &[
            "Path",
            "Change",
            "Before size",
            "After size",
            "Before SHA-256",
            "After SHA-256",
            "Note",
        ],
        &rows,
    );
    if d.files.len() > 2_000 {
        let _ = write!(
            o,
            "<p class=\"muted\">Showing first 2000 of {} changed/unchanged files.</p>",
            d.files.len()
        );
    }

    if !d.log_files.is_empty() {
        let _ = write!(o, "<h3>Log File Changes ({})</h3>", d.log_files.len());
        let rows: Vec<Vec<String>> = d
            .log_files
            .iter()
            .map(|f| {
                vec![
                    format!("<code>{}</code>", r.h(&f.path)),
                    diff_badge(f.change),
                    f.before_size.map(bytes_human).unwrap_or_else(|| "—".into()),
                    f.after_size.map(bytes_human).unwrap_or_else(|| "—".into()),
                ]
            })
            .collect();
        table(o, &["Path", "Change", "Before size", "After size"], &rows);
    }

    let _ = write!(o, "<h3>Line-Level Text Diffs ({})</h3>", d.text_diffs.len());
    if d.text_diffs.is_empty() {
        empty_note(o, "No text diffs were produced.");
    }
    for td in d.text_diffs.iter().take(r.options.max_text_diffs) {
        let _ = write!(
            o,
            "<h4>{} <span class=\"muted\">(+{} / -{}{})</span></h4><pre class=\"diff\">",
            r.h(&td.path),
            td.additions,
            td.deletions,
            if td.truncated { ", truncated" } else { "" }
        );
        for line in td.lines.iter().take(r.options.max_diff_lines) {
            let (class, prefix) = match line.op {
                LineOp::Equal => ("eq", ' '),
                LineOp::Insert => ("ins", '+'),
                LineOp::Delete => ("del", '-'),
            };
            let old = line.before_line.map(|n| n.to_string()).unwrap_or_default();
            let new = line.after_line.map(|n| n.to_string()).unwrap_or_default();
            let _ = write!(
                o,
                "<span class=\"dl {class}\">{:>5} {:>5} {} {}</span>",
                old,
                new,
                prefix,
                r.h(&line.text)
            );
        }
        o.push_str("</pre>");
        if td.lines.len() > r.options.max_diff_lines {
            let _ = write!(
                o,
                "<p class=\"muted\">Showing first {} lines of this diff.</p>",
                r.options.max_diff_lines
            );
        }
    }
    if d.text_diffs.len() > r.options.max_text_diffs {
        let _ = write!(
            o,
            "<p class=\"muted\">Showing first {} of {} text diffs.</p>",
            r.options.max_text_diffs,
            d.text_diffs.len()
        );
    }
    if d.text_diffs_truncated {
        empty_note(o, "Additional text diffs were skipped because the configured text-diff file limit was reached.");
    }
    section_close(o);
}

fn html_redaction(r: &Renderer, options: &ReportOptions, o: &mut String) {
    section_open(o, "redaction", "Redaction Status");
    match &options.redaction {
        None => {
            empty_note(
                o,
                "No redaction configuration was applied. This report may contain API keys, tokens, passwords, private keys, database URLs, email addresses, IP addresses, phone numbers and sensitive environment variables.",
            );
        }
        Some(cfg) => {
            o.push_str("<div class=\"banner ok\">Redaction pass applied to all bundle-derived strings in this report. Pattern-based redaction is best-effort and does not guarantee removal of every sensitive value.</div>");
            let categories: Vec<String> = RedactionCategory::all_builtin()
                .into_iter()
                .map(|c| {
                    let state = if cfg.builtin_categories.contains(&c) {
                        "enabled"
                    } else {
                        "disabled"
                    };
                    format!(
                        "<li>{} — <code>{}</code> ({state})</li>",
                        html_escape(c.label()),
                        html_escape(c.as_str())
                    )
                })
                .collect();
            let _ = write!(
                o,
                "<h3>Built-in Categories</h3><ul class=\"plain\">{}</ul>",
                categories.join("")
            );
            if cfg.custom_rules.is_empty() {
                empty_note(o, "No custom redaction rules were configured.");
            } else {
                let _ = write!(
                    o,
                    "<h3>Custom Rules ({})</h3><ul class=\"plain\">",
                    cfg.custom_rules.len()
                );
                for c in &cfg.custom_rules {
                    let _ = write!(o, "<li><code>{}</code> — {}</li>", r.h(&c.id), r.h(&c.name));
                }
                o.push_str("</ul>");
            }
            let _ = write!(
                o,
                "<p class=\"muted\">Whitelisted literal values: {}. Placeholders use the form <code>[REDACTED:&lt;category&gt;]</code>. The original diagnostic bundle was not modified.</p>",
                cfg.whitelist.len()
            );
        }
    }
    section_close(o);
}

fn html_limitations(r: &Renderer, bundle: &DiagnosticBundle, o: &mut String) {
    section_open(o, "limitations", "Unknowns &amp; Limitations");
    let unknown = unknown_facts(bundle);
    if unknown.is_empty() {
        empty_note(
            o,
            "No top-level system facts were left unknown by the adapter.",
        );
    } else {
        let _ = write!(o, "<h3>Unknown System Facts</h3><ul class=\"plain\">");
        for u in &unknown {
            let _ = write!(o, "<li><code>{}</code></li>", html_escape(u));
        }
        o.push_str("</ul>");
    }
    let undated = bundle
        .events
        .iter()
        .filter(|e| e.timestamp_utc.is_none())
        .count();
    let _ = write!(
        o,
        "<h3>Timestamp Coverage</h3><p>{} of {} events have no explicit timezone and remain undated; they are never interpreted as UTC.</p>",
        undated,
        bundle.events.len()
    );
    let _ = write!(
        o,
        "<h3>Epistemic Separation</h3><p>Values are labeled <span class=\"badge observed\">Observed</span>, <span class=\"badge inferred\">Inferred</span> or <span class=\"badge unknown\">Unknown</span>. Inferred findings are derived by deterministic rules and are not direct evidence. Unknown values are never replaced with defaults.</p>"
    );
    if !bundle.metadata.limitations.is_empty() {
        let _ = write!(o, "<h3>Adapter Limitations</h3><ul class=\"plain\">");
        for l in &bundle.metadata.limitations {
            let _ = write!(o, "<li>{}</li>", r.h(l));
        }
        o.push_str("</ul>");
    }
    if !bundle.metadata.warnings.is_empty() {
        let _ = write!(o, "<h3>Import Warnings</h3><ul class=\"plain\">");
        for w in &bundle.metadata.warnings {
            let _ = write!(o, "<li>{}</li>", r.h(w));
        }
        o.push_str("</ul>");
    }
    let _ = write!(
        o,
        "<h3>Trust Boundary</h3><p>DiagHarbor operates fully locally. Imported files are treated as untrusted data: scripts and HTML are never executed, archives are never extracted to disk for browsing, and symlinks are never followed. Authenticity: <span class=\"badge unknown\">not verified</span>.</p>"
    );
    section_close(o);
}

// ---------------------------------------------------------------------------
// Markdown summary
// ---------------------------------------------------------------------------

/// Render a concise Markdown summary. All bundle-derived text is redacted (when
/// configured) and Markdown/HTML-escaped.
pub fn render_markdown(
    bundle: &DiagnosticBundle,
    options: &ReportOptions,
) -> diag_core::DiagResult<String> {
    let r = Renderer::new(options)?;
    let generated_at = options.generated_at.unwrap_or_else(Utc::now);
    let stats = event_stats(bundle);
    let summary: BundleSummary = bundle.summary();
    let branding = CleanBranding::from_options(options);
    let template = options.template;
    let title_raw = options
        .title
        .clone()
        .unwrap_or_else(|| format!("Diagnostic Report — {}", bundle.metadata.title));

    let mut o = String::new();
    let _ = writeln!(o, "# {}", r.md(&title_raw));
    let _ = writeln!(o);
    let _ = writeln!(
        o,
        "Generated {} by {} {} · Report format {} · Template {} · IR schema {}",
        generated_at.format("%Y-%m-%d %H:%M:%S UTC"),
        APP_NAME,
        APP_VERSION,
        REPORT_FORMAT_VERSION,
        template.as_str(),
        r.md(&bundle.schema_version)
    );
    if let Some(org) = &branding.organization {
        let _ = writeln!(o, "Organization: {}", r.md(org));
    }
    let _ = writeln!(o);
    if options.redaction.is_some() {
        let _ = writeln!(o, "> **Redaction:** applied (best-effort). Original bundle not modified. Review before sharing.");
    } else {
        let _ = writeln!(
            o,
            "> **Redaction:** NOT applied. This summary may contain secrets or personal data."
        );
    }
    let _ = writeln!(o);

    let _ = writeln!(o, "## Bundle overview");
    let _ = writeln!(o);
    let _ = writeln!(o, "| Field | Value |");
    let _ = writeln!(o, "| --- | --- |");
    let m = &bundle.metadata;
    let rows: Vec<(&str, String)> = vec![
        ("Bundle ID", r.md(&m.bundle_id)),
        ("Title", r.md(&m.title)),
        (
            "Adapter",
            format!(
                "{} (`{}` v{})",
                r.md(&m.adapter_name),
                r.md(&m.adapter_id),
                r.md(&m.adapter_version)
            ),
        ),
        ("Source file", r.md(&m.source_file_name)),
        (
            "Source SHA-256",
            r.md(m.source_sha256.as_deref().unwrap_or("not computed")),
        ),
        ("Archive format", r.md(&bundle.source.archive_format)),
        (
            "Parse status",
            r.md(&format!("{:?}", m.parse_status).to_lowercase()),
        ),
        ("Authenticity", "not verified".to_string()),
        (
            "Entries",
            format!(
                "{} ({})",
                m.entry_count,
                bytes_human(m.total_uncompressed_bytes)
            ),
        ),
        (
            "Hostname",
            summary
                .hostname
                .as_deref()
                .map(|h| r.md(h))
                .unwrap_or_else(|| "**unknown**".to_string()),
        ),
        (
            "Operating system",
            summary
                .os
                .as_deref()
                .map(|s| r.md(s))
                .unwrap_or_else(|| "**unknown**".to_string()),
        ),
        (
            "Events",
            format!(
                "{} ({} errors, {} warnings, {} undated)",
                stats.total,
                stats.error + stats.critical,
                stats.warning,
                summary.undated_event_count
            ),
        ),
        (
            "Findings",
            format!(
                "{} ({} critical)",
                summary.finding_count, summary.critical_finding_count
            ),
        ),
        (
            "Packages / services / containers",
            format!(
                "{} / {} / {}",
                summary.package_count, summary.service_count, summary.container_count
            ),
        ),
    ];
    for (k, v) in rows {
        let _ = writeln!(o, "| {k} | {v} |");
    }
    let _ = writeln!(o);

    let _ = writeln!(o, "## Findings");
    let _ = writeln!(o);
    if bundle.findings.is_empty() {
        let _ = writeln!(o, "No findings were produced for this bundle.");
    } else {
        let _ = writeln!(o, "| Rule | Severity | Trust | Title | Evidence |");
        let _ = writeln!(o, "| --- | --- | --- | --- | --- |");
        for f in bundle.findings.iter().take(options.max_findings) {
            let evidence = f
                .evidence
                .iter()
                .take(3)
                .map(|e| format!("`{}`", r.md(&evidence_plain(e))))
                .collect::<Vec<_>>()
                .join("<br>");
            let _ = writeln!(
                o,
                "| {} | {} | {} | {} | {} |",
                r.md(&f.rule_id),
                f.severity.as_str(),
                r.md(&format!("{:?}", f.trust_state).to_lowercase()),
                r.md(&f.title),
                evidence
            );
        }
        if bundle.findings.len() > options.max_findings {
            let _ = writeln!(
                o,
                "\n_Showing first {} of {} findings._",
                options.max_findings,
                bundle.findings.len()
            );
        }
    }
    let _ = writeln!(o);

    if template.includes("timeline") {
        let _ = writeln!(o, "## Timeline summary");
        let _ = writeln!(o);
        let _ = writeln!(
        o,
        "- Total events: **{}** (critical {}, error {}, warning {}, info {}, debug {}, unknown {})",
        stats.total,
        stats.critical,
        stats.error,
        stats.warning,
        stats.info,
        stats.debug,
        stats.unknown_severity
    );
        if !stats.by_kind.is_empty() {
            let kinds = stats
                .by_kind
                .iter()
                .map(|(k, v)| format!("{} {}", k, v))
                .collect::<Vec<_>>()
                .join(", ");
            let _ = writeln!(o, "- By kind: {}", r.md(&kinds));
        }
        let _ = writeln!(
            o,
            "- Undated events (no explicit timezone, never treated as UTC): **{}**",
            summary.undated_event_count
        );
        let notable: Vec<&DiagnosticEvent> = sort_events(&bundle.events)
            .into_iter()
            .filter(|e| matches!(e.severity, Severity::Critical | Severity::Error))
            .take(20)
            .collect();
        if !notable.is_empty() {
            let _ = writeln!(o);
            let _ = writeln!(o, "### Recent error / critical events");
            let _ = writeln!(o);
            let _ = writeln!(o, "| Time (UTC) | Severity | Kind | Message | Evidence |");
            let _ = writeln!(o, "| --- | --- | --- | --- | --- |");
            for e in notable {
                let time = e
                    .timestamp_utc
                    .map(|t| t.format("%Y-%m-%d %H:%M:%S UTC").to_string())
                    .unwrap_or_else(|| "undated".to_string());
                let _ = writeln!(
                    o,
                    "| {} | {} | {} | {} | `{}` |",
                    r.md(&time),
                    e.severity.as_str(),
                    r.md(e.kind.as_str()),
                    r.md(&e.message),
                    r.md(&evidence_plain(&e.evidence))
                );
            }
        }
        let _ = writeln!(o);
    }
    if template.includes("inventory") {
        let _ = writeln!(o, "## File inventory summary");
        let _ = writeln!(o);
        let _ = writeln!(
            o,
            "{} indexed entries ({}). Nested archives are never auto-expanded.",
            bundle.files.len(),
            bytes_human(bundle.files.iter().map(|f| f.size).sum())
        );
        let mut by_cat: std::collections::BTreeMap<&str, usize> = std::collections::BTreeMap::new();
        for f in &bundle.files {
            *by_cat.entry(f.category.as_str()).or_default() += 1;
        }
        if !by_cat.is_empty() {
            let _ = writeln!(o);
            let _ = writeln!(o, "| Category | Files |");
            let _ = writeln!(o, "| --- | --- |");
            for (cat, n) in by_cat {
                let _ = writeln!(o, "| {} | {} |", r.md(cat), n);
            }
        }
        let _ = writeln!(o);
    }
    if template.includes("system") {
        let _ = writeln!(o, "## System & runtime");
        let _ = writeln!(o);
        let os = &bundle.operating_system;
        let hw = &bundle.hardware;
        let fact_md = |label: &str, value: Option<String>| -> String {
            match value {
                Some(v) => format!("- {label}: {}", r.md(&v)),
                None => format!("- {label}: **unknown**"),
            }
        };
        let _ = writeln!(
            o,
            "{}",
            fact_md("Hostname", bundle.host.hostname.value().cloned())
        );
        let _ = writeln!(o, "{}", fact_md("OS", os.pretty_name.value().cloned()));
        let _ = writeln!(
            o,
            "{}",
            fact_md("Kernel", os.kernel_version.value().cloned())
        );
        let _ = writeln!(
            o,
            "{}",
            fact_md("Architecture", os.architecture.value().cloned())
        );
        let _ = writeln!(o, "{}", fact_md("CPU model", hw.cpu_model.value().cloned()));
        let _ = writeln!(
            o,
            "{}",
            fact_md("CPU count", hw.cpu_count.value().map(|v| v.to_string()))
        );
        let _ = writeln!(
            o,
            "{}",
            fact_md(
                "Memory",
                hw.memory_bytes
                    .value()
                    .map(|v| format!("{} ({v} bytes)", bytes_human(*v)))
            )
        );
        if !bundle.runtime.is_empty() {
            let rt = bundle
                .runtime
                .iter()
                .map(|c| format!("{} {}", c.name, c.version))
                .collect::<Vec<_>>()
                .join("; ");
            let _ = writeln!(o, "- Runtime: {}", r.md(&rt));
        }
        let _ = writeln!(o);
    }
    if template.includes("integrity") {
        let _ = writeln!(o, "## Integrity");
        let _ = writeln!(o);
        match &options.verification {
            None => {
                let _ = writeln!(
                    o,
                    "No verification report was included. Integrity is not authenticity."
                );
            }
            Some(v) => {
                let _ = writeln!(
                    o,
                    "- Result: **{}**",
                    if v.integrity_verified {
                        "integrity verified"
                    } else {
                        "FAILED / incomplete"
                    }
                );
                let _ = writeln!(
                    o,
                    "- Files: {} ok, {} mismatched, {} missing, {} unexpected, {} unreadable",
                    v.summary.files_ok,
                    v.summary.files_mismatched,
                    v.summary.files_missing,
                    v.summary.files_unexpected,
                    v.summary.files_unreadable
                );
                let _ = writeln!(
                    o,
                    "- Bundle fields: {} checked, {} mismatched",
                    v.summary.bundle_fields_checked, v.summary.bundle_fields_mismatched
                );
                let _ = writeln!(
                    o,
                    "- Authenticity: **not verified** — {}",
                    r.md(&v.authenticity_statement)
                );
            }
        }
        let _ = writeln!(o);
    }
    if template.includes("comparison") {
        if let Some(d) = &options.diff {
            let _ = writeln!(o, "## Comparison");
            let _ = writeln!(o);
            let _ = writeln!(
                o,
                "- Before: {} (`{}`)",
                r.md(&d.before_title),
                r.md(&d.before_id)
            );
            let _ = writeln!(
                o,
                "- After: {} (`{}`)",
                r.md(&d.after_title),
                r.md(&d.after_id)
            );
            let s = &d.summary;
            let _ = writeln!(
                o,
                "- Files: {} added, {} removed, {} modified, {} unchanged, {} unknown",
                s.files_added,
                s.files_removed,
                s.files_modified,
                s.files_unchanged,
                s.files_unknown
            );
            let _ = writeln!(
                o,
                "- Packages: {} added, {} removed, {} modified",
                s.packages_added, s.packages_removed, s.packages_modified
            );
            let _ = writeln!(o, "- Services changed: {} · containers changed: {} · runtime changed: {} · network changed: {}", s.services_changed, s.containers_changed, s.runtime_changed, s.network_changed);
            let _ = writeln!(
                o,
                "- Text lines: +{} / -{} across {} files",
                s.line_additions, s.line_deletions, s.text_files_diffed
            );
            let _ = writeln!(
                o,
                "- Events: {} → {} ({:+}); errors: {} → {} ({:+}); warnings: {} → {} ({:+})",
                d.event_counts.before,
                d.event_counts.after,
                d.event_counts.delta,
                d.error_counts.before,
                d.error_counts.after,
                d.error_counts.delta,
                d.warning_counts.before,
                d.warning_counts.after,
                d.warning_counts.delta
            );
            let changed: Vec<_> = d
                .files
                .iter()
                .filter(|f| f.change != DiffType::Unchanged)
                .take(50)
                .collect();
            if !changed.is_empty() {
                let _ = writeln!(o);
                let _ = writeln!(o, "| File | Change | Before | After |");
                let _ = writeln!(o, "| --- | --- | --- | --- |");
                for f in changed {
                    let _ = writeln!(
                        o,
                        "| `{}` | {} | {} | {} |",
                        r.md(&f.path),
                        f.change.as_str().to_ascii_uppercase(),
                        f.before_size.map(bytes_human).unwrap_or_else(|| "—".into()),
                        f.after_size.map(bytes_human).unwrap_or_else(|| "—".into())
                    );
                }
            }
            let _ = writeln!(o);
        }
    }
    if template.includes("redaction") {
        let _ = writeln!(o, "## Redaction");
        let _ = writeln!(o);
        match &options.redaction {
            None => {
                let _ = writeln!(o, "No redaction configuration was applied. Treat this summary as potentially sensitive.");
            }
            Some(cfg) => {
                let enabled: Vec<&str> = RedactionCategory::all_builtin()
                    .into_iter()
                    .filter(|c| cfg.builtin_categories.contains(c))
                    .map(|c| c.as_str())
                    .collect();
                let _ = writeln!(o, "- Status: applied (best-effort pattern matching)");
                let _ = writeln!(o, "- Enabled categories: {}", r.md(&enabled.join(", ")));
                let _ = writeln!(
                    o,
                    "- Custom rules: {} · whitelisted literals: {}",
                    cfg.custom_rules.len(),
                    cfg.whitelist.len()
                );
                let _ = writeln!(o, "- The original diagnostic bundle was not modified.");
            }
        }
        let _ = writeln!(o);
    }
    let _ = writeln!(o, "## Unknowns & limitations");
    let _ = writeln!(o);
    let unknown = unknown_facts(bundle);
    if unknown.is_empty() {
        let _ = writeln!(o, "- No top-level system facts are unknown.");
    } else {
        let _ = writeln!(o, "- Unknown system facts: {}", r.md(&unknown.join(", ")));
    }
    let _ = writeln!(
        o,
        "- Authenticity: **not verified** (integrity hashes do not authenticate origin)."
    );
    for l in bundle.metadata.limitations.iter().take(30) {
        let _ = writeln!(o, "- Adapter limitation: {}", r.md(l));
    }
    for w in bundle.metadata.warnings.iter().take(30) {
        let _ = writeln!(o, "- Import warning: {}", r.md(w));
    }
    let _ = writeln!(o);
    let _ = writeln!(o, "---");
    let _ = writeln!(
        o,
        "_Generated offline by {} {}. Template {}. No scripts, no external resources._",
        APP_NAME,
        APP_VERSION,
        template.as_str()
    );
    if let Some(org) = &branding.organization {
        let _ = writeln!(o, "_Organization: {}_", r.md(org));
    }
    if let Some(footer) = &branding.footer {
        let _ = writeln!(o, "_{}_", r.md(footer));
    }
    Ok(o)
}

// ---------------------------------------------------------------------------
// JSON export
// ---------------------------------------------------------------------------

fn redact_value(redactor: &Redactor, value: &mut Value) {
    match value {
        Value::String(s) => {
            *s = redactor.redact(s).text;
        }
        Value::Array(items) => {
            for item in items {
                redact_value(redactor, item);
            }
        }
        Value::Object(map) => {
            for (_k, v) in map.iter_mut() {
                redact_value(redactor, v);
            }
        }
        _ => {}
    }
}

/// Render a machine-readable JSON export. When redaction is configured, every
/// string value (never object keys) is passed through the redactor.
pub fn render_json(
    bundle: &DiagnosticBundle,
    options: &ReportOptions,
) -> diag_core::DiagResult<String> {
    let redactor = match &options.redaction {
        Some(config) => Some(Redactor::new(config)?),
        None => None,
    };
    let generated_at = options.generated_at.unwrap_or_else(Utc::now);
    let branding = CleanBranding::from_options(options);
    let mut doc = serde_json::json!({
        "export_type": "diagharbor.report",
        "export_version": REPORT_FORMAT_VERSION,
        "generated_at": generated_at,
        "generator": { "name": APP_NAME, "version": APP_VERSION },
        "template": options.template.as_str(),
        "branding": {
            "organization": branding.organization,
            "footer": branding.footer,
            "accent_color": branding.accent_color,
        },
        "redaction_applied": redactor.is_some(),
        "bundle": bundle,
        "diff": options.diff,
        "verification": options.verification,
    });
    if let Some(r) = &redactor {
        redact_value(r, &mut doc);
    }
    serde_json::to_string_pretty(&doc)
        .map_err(|e| diag_core::DiagError::Export(format!("failed to serialize JSON report: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;
    use diag_core::{
        BundleMetadata, ContainerRecord, DiagnosticFinding, EventKind, EvidenceItem, EvidenceRef,
        FileCategory, FileRecord, HardwareInfo, HostInfo, NetworkInfo, OperatingSystem,
        PackageRecord, ParseStatus, ServiceRecord, ServiceState, SourceInfo, TimestampPrecision,
        TimezoneStatus,
    };

    fn malicious_bundle() -> DiagnosticBundle {
        let now = Utc::now();
        let payload = "<script>alert('xss')</script>";
        let attr_payload = "\"><img src=x onerror=alert(1)>";
        DiagnosticBundle {
            schema_version: "1.0.0".into(),
            metadata: BundleMetadata {
                bundle_id: "b-1".into(),
                title: format!("Bundle {payload}"),
                collected_at: None,
                imported_at: now,
                parsed_at: now,
                adapter_id: "generic".into(),
                adapter_name: "Generic".into(),
                adapter_version: "0.1.0".into(),
                schema_version: "1.0.0".into(),
                format: "zip".into(),
                parse_status: ParseStatus::Parsed,
                trust_state: TrustState::Observed,
                source_file_name: "fixture.zip".into(),
                source_sha256: Some("a".repeat(64)),
                entry_count: 1,
                total_uncompressed_bytes: 5,
                warnings: vec![format!("warning {attr_payload}")],
                limitations: vec![format!("limitation {payload}")],
            },
            source: SourceInfo {
                kind: "generic".into(),
                archive_format: "zip".into(),
                detected_version: None,
                authenticity: AuthenticityStatus::NotVerified,
                root_prefix: None,
                manifest_path: None,
                notes: vec![],
            },
            host: HostInfo {
                hostname: Fact::Observed(format!("host-{payload}")),
                boot_time: None,
                timezone: Fact::Unknown,
                uptime_seconds: Fact::Unknown,
            },
            operating_system: OperatingSystem::default(),
            hardware: HardwareInfo::default(),
            runtime: vec![],
            packages: vec![PackageRecord {
                name: format!("pkg-{attr_payload}"),
                version: Fact::Observed("1.0".into()),
                architecture: None,
                manager: "dpkg".into(),
                evidence: EvidenceRef::line("sos_commands/dpkg/dpkg_-l", 1),
            }],
            services: vec![ServiceRecord {
                name: "nginx.service".into(),
                state: ServiceState::Running,
                enabled: Some(true),
                description: None,
                evidence: EvidenceRef::file("systemctl"),
            }],
            containers: vec![ContainerRecord {
                name: "pod/app".into(),
                image: Some("app:1".into()),
                state: Fact::Observed("Running".into()),
                runtime: Some("containerd".into()),
                namespace: None,
                evidence: EvidenceRef::file("pods.json"),
            }],
            processes: vec![],
            network: NetworkInfo::default(),
            files: vec![FileRecord {
                path: format!("var/log/{payload}.log"),
                size: 5,
                compressed_size: None,
                category: FileCategory::Log,
                parse_status: ParseStatus::Parsed,
                trust_state: TrustState::Observed,
                sha256: None,
                modified: None,
                modified_raw: None,
            }],
            logs: vec![],
            events: vec![
                DiagnosticEvent {
                    id: "e1".into(),
                    timestamp_utc: Some(now),
                    timestamp_raw: Some("2024-01-01T00:00:00Z".into()),
                    timezone: TimezoneStatus::Utc,
                    tz_offset_minutes: None,
                    timestamp_precision: TimestampPrecision::Seconds,
                    kind: EventKind::Error,
                    severity: Severity::Error,
                    message: format!("failure {payload} {attr_payload}"),
                    component: Some("app".into()),
                    fields: Default::default(),
                    evidence: EvidenceRef::line("var/log/app.log", 3),
                    trust_state: TrustState::Observed,
                },
                DiagnosticEvent {
                    id: "e2".into(),
                    timestamp_utc: None,
                    timestamp_raw: Some("Jan  1 12:00:00".into()),
                    timezone: TimezoneStatus::Unspecified,
                    tz_offset_minutes: None,
                    timestamp_precision: TimestampPrecision::Seconds,
                    kind: EventKind::Warning,
                    severity: Severity::Warning,
                    message: "undated warning".into(),
                    component: None,
                    fields: Default::default(),
                    evidence: EvidenceRef::line("var/log/messages", 1),
                    trust_state: TrustState::Observed,
                },
            ],
            findings: vec![DiagnosticFinding {
                id: "f1".into(),
                rule_id: "ERR-001".into(),
                title: format!("Finding {payload}"),
                description: format!("Description {attr_payload}"),
                severity: Severity::Warning,
                category: "logs".into(),
                trust_state: TrustState::Inferred,
                evidence: vec![EvidenceRef::line("var/log/app.log", 3)],
                recommendation: Some("Investigate".into()),
            }],
            evidence: vec![EvidenceItem {
                id: "ev1".into(),
                path: "var/log/app.log".into(),
                kind: "file".into(),
                size: 5,
                sha256: None,
                adapter_id: "generic".into(),
                trust_state: TrustState::Observed,
                note: None,
            }],
        }
    }

    #[test]
    fn html_escapes_injection_and_has_no_external_resources() {
        let bundle = malicious_bundle();
        let html = render_html(&bundle, &ReportOptions::default()).unwrap();
        assert!(!html.contains("<script"), "script tag leaked");
        assert!(!html.contains("<img"), "img tag leaked");
        assert!(!html.contains("<link"), "link tag leaked");
        assert!(!html.contains("<iframe"), "iframe tag leaked");
        assert!(!html.contains("javascript:"), "javascript URL leaked");
        assert!(!html.contains("@import"), "css import leaked");
        assert!(!html.contains("url("), "css url leaked");
        assert!(html.contains("&lt;script&gt;alert(&#39;xss&#39;)&lt;/script&gt;"));
        assert!(html.contains("&lt;img src=x onerror=alert(1)&gt;"));
        assert!(html.contains("default-src 'none'"));
        assert!(html.contains("Redaction pass was NOT applied"));
        assert!(html.contains("Undated"));
        assert!(html.contains("Integrity"));
        assert!(html.contains("Comparison"));
    }

    #[test]
    fn html_redacts_when_configured() {
        let mut bundle = malicious_bundle();
        bundle.events[0].message = "password=hunter2 email alice@example.com token=ghp_abcdefghijklmnopqrstuvwxyz0123456789".into();
        let options = ReportOptions {
            redaction: Some(RedactionConfig::default()),
            ..ReportOptions::default()
        };
        let html = render_html(&bundle, &options).unwrap();
        assert!(!html.contains("hunter2"));
        assert!(!html.contains("alice@example.com"));
        assert!(!html.contains("ghp_abcdefghijklmnopqrstuvwxyz0123456789"));
        assert!(html.contains("[REDACTED:password]"));
        assert!(html.contains("[REDACTED:email]"));
        assert!(html.contains("Redaction pass applied"));
        // Built-in secrets in unrelated fields are also redacted.
        assert!(!html.contains("<script"));
    }

    #[test]
    fn markdown_escapes_html_and_redacts() {
        let mut bundle = malicious_bundle();
        bundle.events[0].message = "password=hunter2 | pipe <script>alert(1)</script>".into();
        let options = ReportOptions {
            redaction: Some(RedactionConfig::default()),
            ..ReportOptions::default()
        };
        let md = render_markdown(&bundle, &options).unwrap();
        assert!(!md.contains("<script"));
        assert!(!md.contains("hunter2"));
        assert!(md.contains("REDACTED:password"));
        assert!(md.contains("&lt;script&gt;"));
        assert!(md.contains("Redaction:** applied"));
        assert!(md.contains("## Findings"));
        assert!(md.contains("## Integrity"));
        assert!(md.contains("not verified"));
    }

    #[test]
    fn json_export_redacts_values_and_keeps_structure() {
        let mut bundle = malicious_bundle();
        bundle.events[0].message = "password=hunter2".into();
        let options = ReportOptions {
            redaction: Some(RedactionConfig::default()),
            ..ReportOptions::default()
        };
        let json = render_json(&bundle, &options).unwrap();
        assert!(!json.contains("hunter2"));
        assert!(json.contains("[REDACTED:password]"));
        let value: Value = serde_json::from_str(&json).unwrap();
        assert_eq!(value["export_type"], "diagharbor.report");
        assert_eq!(value["redaction_applied"], true);
        assert_eq!(value["bundle"]["schema_version"], "1.0.0");
        assert_eq!(
            value["bundle"]["events"][0]["message"],
            "password=[REDACTED:password]"
        );
        // Keys are not redacted.
        assert!(value["bundle"]["events"][0].get("message").is_some());
    }

    #[test]
    fn integrity_and_comparison_sections_render() {
        use diag_diff_stub::*;
        let bundle = malicious_bundle();
        let diff = BundleDiff {
            before_id: "b-0".into(),
            after_id: "b-1".into(),
            before_title: "before".into(),
            after_title: "after".into(),
            generated_at: Utc::now(),
            summary: DiffSummary {
                files_added: 1,
                ..DiffSummary::default()
            },
            system: vec![],
            runtime: vec![],
            packages: vec![],
            services: vec![],
            containers: vec![],
            network: NetworkDiff { fields: vec![] },
            files: vec![FileDiff {
                path: "etc/new.conf".into(),
                change: DiffType::Added,
                before_size: None,
                after_size: Some(5),
                before_sha256: None,
                after_sha256: None,
                before_category: None,
                after_category: Some(FileCategory::Config),
                binary: Some(false),
                note: None,
            }],
            text_diffs: vec![TextDiff {
                path: "etc/new.conf".into(),
                before_sha256: None,
                after_sha256: None,
                lines: vec![LineDiff {
                    op: LineOp::Insert,
                    before_line: None,
                    after_line: Some(1),
                    text: "x=1 <b>".into(),
                }],
                additions: 1,
                deletions: 0,
                truncated: false,
            }],
            text_diffs_truncated: false,
            event_counts: CountChange {
                before: 0,
                after: 2,
                delta: 2,
            },
            error_counts: CountChange {
                before: 0,
                after: 1,
                delta: 1,
            },
            warning_counts: CountChange {
                before: 0,
                after: 1,
                delta: 1,
            },
            critical_counts: CountChange {
                before: 0,
                after: 0,
                delta: 0,
            },
            event_counts_by_source: vec![],
            log_files: vec![],
        };
        let options = ReportOptions {
            diff: Some(diff),
            ..ReportOptions::default()
        };
        let html = render_html(&bundle, &options).unwrap();
        assert!(html.contains("etc/new.conf"));
        assert!(html.contains("x=1 &lt;b&gt;"));
        assert!(html.contains("ADDED"));
        assert!(html.contains("No verification report was included"));
        assert!(html.contains("Line-Level Text Diffs"));
    }

    #[test]
    fn templates_select_sections_in_html_markdown_and_json() {
        let bundle = malicious_bundle();

        let standard = render_html(&bundle, &ReportOptions::default()).unwrap();
        assert!(standard.contains("id=\"inventory\""));
        assert!(standard.contains("id=\"timeline\""));
        assert!(standard.contains("name=\"diagharbor-template\" content=\"standard\""));

        let executive_options = ReportOptions {
            template: ReportTemplate::Executive,
            ..ReportOptions::default()
        };
        let executive = render_html(&bundle, &executive_options).unwrap();
        assert!(executive.contains("id=\"overview\""));
        assert!(executive.contains("id=\"system\""));
        assert!(executive.contains("id=\"findings\""));
        assert!(executive.contains("id=\"integrity\""));
        assert!(executive.contains("id=\"limitations\""));
        assert!(!executive.contains("id=\"inventory\""));
        assert!(!executive.contains("id=\"timeline\""));
        assert!(!executive.contains("id=\"evidence\""));
        assert!(!executive.contains("href=\"#inventory\""));

        let minimal_options = ReportOptions {
            template: ReportTemplate::Minimal,
            ..ReportOptions::default()
        };
        let minimal = render_html(&bundle, &minimal_options).unwrap();
        assert!(minimal.contains("id=\"overview\""));
        assert!(minimal.contains("id=\"findings\""));
        assert!(minimal.contains("id=\"limitations\""));
        assert!(!minimal.contains("id=\"system\""));
        assert!(!minimal.contains("id=\"integrity\""));
        assert!(!minimal.contains("id=\"redaction\""));

        let md_minimal = render_markdown(&bundle, &minimal_options).unwrap();
        assert!(md_minimal.contains("## Findings"));
        assert!(md_minimal.contains("## Unknowns & limitations"));
        assert!(!md_minimal.contains("## File inventory summary"));
        assert!(!md_minimal.contains("## Timeline summary"));
        assert!(!md_minimal.contains("## Integrity"));

        let md_exec = render_markdown(&bundle, &executive_options).unwrap();
        assert!(md_exec.contains("## System & runtime"));
        assert!(md_exec.contains("## Integrity"));
        assert!(!md_exec.contains("## File inventory summary"));

        let json = render_json(&bundle, &executive_options).unwrap();
        let value: Value = serde_json::from_str(&json).unwrap();
        assert_eq!(value["template"], "executive");
        assert!(value["branding"].is_object());

        assert_eq!(
            ReportTemplate::parse("Executive"),
            Some(ReportTemplate::Executive)
        );
        assert_eq!(
            ReportTemplate::parse("minimal"),
            Some(ReportTemplate::Minimal)
        );
        assert_eq!(ReportTemplate::parse("nope"), None);
    }

    #[test]
    fn branding_is_escaped_redacted_and_validated() {
        let bundle = malicious_bundle();
        let options = ReportOptions {
            redaction: Some(RedactionConfig::default()),
            branding: ReportBranding {
                organization: Some(format!(
                    "<script>alert(1)</script> password=hunter2 {}",
                    "x".repeat(200)
                )),
                footer: Some("Footer <b>bold</b>\nline2".into()),
                accent_color: Some("#A1B2C3".into()),
            },
            ..ReportOptions::default()
        };
        let html = render_html(&bundle, &options).unwrap();
        assert!(!html.contains("<script>alert(1)"));
        assert!(!html.contains("hunter2"));
        assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
        assert!(html.contains("REDACTED:password"));
        assert!(html.contains("Footer &lt;b&gt;bold&lt;/b&gt; line2"));
        assert!(html.contains(".eyebrow { color: #a1b2c3; }"));
        // Organization is capped at 120 characters before escaping.
        assert!(!html.contains(&"x".repeat(121)));

        let md = render_markdown(&bundle, &options).unwrap();
        assert!(!md.contains("<script>alert(1)"));
        assert!(!md.contains("hunter2"));
        assert!(md.contains("Organization:"));
        assert!(md.contains("Footer &lt;b&gt;bold&lt;/b&gt; line2"));

        // An invalid accent colour never reaches the stylesheet.
        let bad = ReportOptions {
            branding: ReportBranding {
                accent_color: Some("#fff; } body { display:none".into()),
                ..Default::default()
            },
            ..ReportOptions::default()
        };
        let html = render_html(&bundle, &bad).unwrap();
        assert!(!html.contains("display:none"));
        assert!(!html.contains("color: #fff"));

        let json = render_json(&bundle, &options).unwrap();
        let value: Value = serde_json::from_str(&json).unwrap();
        assert_eq!(value["branding"]["accent_color"], "#a1b2c3");
        assert!(!json.contains("hunter2"));
    }

    // Re-export names used by the comparison test without importing every type
    // into the whole test module.
    mod diag_diff_stub {
        pub use diag_diff::{
            BundleDiff, CountChange, DiffSummary, DiffType, FileDiff, LineDiff, LineOp,
            NetworkDiff, TextDiff,
        };
    }
}
