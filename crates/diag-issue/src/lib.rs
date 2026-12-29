//! Issue tracker integrations for DiagHarbor bundles.
//!
//! [`render_issue_draft`] turns a [`DiagnosticBundle`] into a redacted issue
//! draft (title, Markdown body, labels, API endpoint and JSON payload) for
//! GitHub Issues, GitLab Issues or Jira. [`create_issue`] submits that draft
//! through the tracker's HTTP API with credentials supplied by the caller.
//!
//! Tokens are never read from command-line arguments; [`credentials_from_env`]
//! resolves them from environment variables only.

use std::fmt::Write as _;
use std::time::Duration;

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use chrono::{DateTime, Utc};
use diag_core::{DiagError, DiagResult, DiagnosticBundle, DiagnosticFinding, Fact, Severity};
use diag_redact::{redact_text, RedactionConfig};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

/// Version of the issue draft document produced by this crate.
pub const ISSUE_DRAFT_VERSION: &str = "1.0";
/// Default maximum number of findings included in the issue body.
pub const DEFAULT_MAX_FINDINGS: usize = 10;
/// Default Jira issue type when none is configured.
pub const DEFAULT_JIRA_ISSUE_TYPE: &str = "Bug";

const HTTP_CONNECT_TIMEOUT_SECS: u64 = 15;
const HTTP_TIMEOUT_SECS: u64 = 60;
const DEFAULT_GITHUB_API: &str = "https://api.github.com";
const DEFAULT_GITLAB_API: &str = "https://gitlab.com";

/// Supported issue trackers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum IssueTarget {
    #[serde(rename = "github")]
    GitHub,
    #[serde(rename = "gitlab")]
    GitLab,
    #[serde(rename = "jira")]
    Jira,
}

impl IssueTarget {
    /// Stable lowercase name used in JSON and CLI output.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::GitHub => "github",
            Self::GitLab => "gitlab",
            Self::Jira => "jira",
        }
    }

    /// Parse a target name (`github`, `gitlab`, `jira`; `gh` and `gl` are accepted as aliases).
    pub fn parse(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "github" | "gh" => Some(Self::GitHub),
            "gitlab" | "gl" => Some(Self::GitLab),
            "jira" => Some(Self::Jira),
            _ => None,
        }
    }

    /// Default environment variables searched for a token, in order.
    pub fn token_env_defaults(self) -> &'static [&'static str] {
        match self {
            Self::GitHub => &["GITHUB_TOKEN", "GH_TOKEN"],
            Self::GitLab => &["GITLAB_TOKEN"],
            Self::Jira => &["JIRA_TOKEN"],
        }
    }
}

/// Options controlling draft rendering and target resolution.
#[derive(Debug, Clone)]
pub struct IssueOptions {
    pub target: IssueTarget,
    /// GitHub `owner/repo`, or GitLab project path (`group/project`) or numeric id.
    pub repository: Option<String>,
    /// Jira project key.
    pub project: Option<String>,
    /// Jira base URL, e.g. `https://acme.atlassian.net`.
    pub jira_base_url: Option<String>,
    /// Override the API base (GitHub Enterprise `https://ghe.example/api/v3`,
    /// self-hosted GitLab `https://gitlab.example`, Jira base URL).
    pub api_base: Option<String>,
    /// Issue title override. Defaults to a summary of the most severe finding and host.
    pub title: Option<String>,
    /// Labels applied to the issue.
    pub labels: Vec<String>,
    /// Jira issue type name (default `Bug`).
    pub issue_type: Option<String>,
    /// Run the default redaction pass over the title and body (default `true`).
    pub redact: bool,
    /// Maximum findings included in the body (default [`DEFAULT_MAX_FINDINGS`]).
    pub max_findings: usize,
    /// Extra note appended to the body (for example where the bundle is attached).
    pub note: Option<String>,
}

impl Default for IssueOptions {
    fn default() -> Self {
        Self {
            target: IssueTarget::GitHub,
            repository: None,
            project: None,
            jira_base_url: None,
            api_base: None,
            title: None,
            labels: Vec::new(),
            issue_type: None,
            redact: true,
            max_findings: DEFAULT_MAX_FINDINGS,
            note: None,
        }
    }
}

/// Redaction status recorded on a draft.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct DraftRedaction {
    pub applied: bool,
    pub redactions: usize,
}

/// Compact summary of the bundle a draft was rendered from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct IssueSummary {
    pub bundle_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    pub format: String,
    pub adapter_id: String,
    pub finding_count: usize,
    pub findings_included: usize,
    pub critical_finding_count: usize,
}

/// A ready-to-submit issue draft for one tracker.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct IssueDraft {
    pub version: String,
    pub target: IssueTarget,
    pub title: String,
    pub body: String,
    #[serde(default)]
    pub labels: Vec<String>,
    /// API endpoint the payload is POSTed to.
    pub endpoint: String,
    /// Web base URL used to build a browse link when the API response has none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub web_base: Option<String>,
    /// Tracker-specific JSON request body.
    pub payload: Value,
    pub redaction: DraftRedaction,
    pub summary: IssueSummary,
}

/// Credentials for issue creation. Tokens are never accepted on argv by the CLI.
#[derive(Debug, Clone)]
pub struct IssueCredentials {
    pub token: String,
    /// Account e-mail / user name for Jira Basic auth. Ignored by GitHub and GitLab.
    pub email: Option<String>,
}

impl IssueCredentials {
    /// Token for GitHub (Bearer) or GitLab (`PRIVATE-TOKEN`).
    pub fn token(token: impl Into<String>) -> Self {
        Self {
            token: token.into(),
            email: None,
        }
    }

    /// Jira credentials: account e-mail plus API token (Basic auth).
    pub fn jira(email: impl Into<String>, token: impl Into<String>) -> Self {
        Self {
            token: token.into(),
            email: Some(email.into()),
        }
    }
}

/// Result of creating an issue through a tracker API.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CreatedIssue {
    pub target: IssueTarget,
    /// Tracker-native key: `#42` for GitHub/GitLab, `PROJ-7` for Jira.
    pub key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    pub http_status: u16,
    /// Parsed JSON response (or the raw text as a JSON string when the body was not JSON).
    pub response: Value,
}

fn severity_rank(severity: &Severity) -> u8 {
    match severity {
        Severity::Critical => 5,
        Severity::Error => 4,
        Severity::Warning => 3,
        Severity::Info => 2,
        Severity::Debug => 1,
        Severity::Unknown => 0,
    }
}

fn enum_name<T: Serialize>(value: &T) -> String {
    match serde_json::to_value(value) {
        Ok(Value::String(s)) => s,
        _ => "unknown".to_string(),
    }
}

fn cell(value: &str) -> String {
    value
        .replace('|', "\\|")
        .replace(['\r', '\n'], " ")
        .trim()
        .to_string()
}

fn fact_cell(fact: &Fact<String>) -> String {
    match fact.value() {
        Some(value) => format!("{} ({})", cell(value), enum_name(&fact.trust())),
        None => "unknown".to_string(),
    }
}

fn os_cell(bundle: &DiagnosticBundle) -> String {
    let os = &bundle.operating_system;
    let parts: Vec<String> = [&os.pretty_name, &os.name, &os.version]
        .into_iter()
        .filter_map(|f| f.value().map(|v| v.trim().to_string()))
        .filter(|v| !v.is_empty())
        .collect();
    let text = if parts.is_empty() {
        "unknown".to_string()
    } else if os.pretty_name.value().is_some() {
        parts[0].clone()
    } else {
        parts.join(" ")
    };
    let trust = enum_name(&os.name.trust());
    format!("{} ({trust})", cell(&text))
}

fn sorted_findings(bundle: &DiagnosticBundle) -> Vec<&DiagnosticFinding> {
    let mut findings: Vec<&DiagnosticFinding> = bundle.findings.iter().collect();
    findings.sort_by_key(|f| std::cmp::Reverse(severity_rank(&f.severity)));
    findings
}

fn default_title(bundle: &DiagnosticBundle, findings: &[&DiagnosticFinding]) -> String {
    let host = bundle
        .host
        .hostname
        .value()
        .cloned()
        .unwrap_or_else(|| "unknown host".to_string());
    match findings.first() {
        Some(finding) => format!("[{host}] {}", finding.title),
        None => format!("[{host}] {}", bundle.metadata.title),
    }
}

fn evidence_list(finding: &DiagnosticFinding) -> Option<String> {
    if finding.evidence.is_empty() {
        return None;
    }
    let items: Vec<String> = finding
        .evidence
        .iter()
        .map(|e| match e.line {
            Some(line) => format!("`{}:{}`", e.source_path, line),
            None => format!("`{}`", e.source_path),
        })
        .collect();
    Some(items.join(", "))
}

fn render_body(
    bundle: &DiagnosticBundle,
    options: &IssueOptions,
    findings: &[&DiagnosticFinding],
    included: usize,
    generated_at: DateTime<Utc>,
) -> String {
    let summary = bundle.summary();
    let metadata = &bundle.metadata;
    let mut body = String::new();

    body.push_str("## Summary\n\n| Field | Value |\n| --- | --- |\n");
    let _ = writeln!(
        body,
        "| Bundle | `{}` — {} |",
        cell(&metadata.bundle_id),
        cell(&metadata.title)
    );
    let _ = writeln!(body, "| Host | {} |", fact_cell(&bundle.host.hostname));
    let _ = writeln!(body, "| Operating system | {} |", os_cell(bundle));
    let _ = writeln!(
        body,
        "| Format / adapter | `{}` via `{}` ({} {}) |",
        cell(&metadata.format),
        cell(&metadata.adapter_id),
        cell(&metadata.adapter_name),
        cell(&metadata.adapter_version)
    );
    let source_line = match &metadata.source_sha256 {
        Some(sha) => format!(
            "`{}` (SHA-256 `{}`)",
            cell(&metadata.source_file_name),
            cell(sha)
        ),
        None => format!("`{}`", cell(&metadata.source_file_name)),
    };
    let _ = writeln!(body, "| Source file | {source_line} |");
    let collected = metadata
        .collected_at
        .map(|t| t.to_rfc3339())
        .unwrap_or_else(|| "unknown".to_string());
    let _ = writeln!(body, "| Collected at | {collected} |");
    let _ = writeln!(
        body,
        "| Counts | {} files · {} logs · {} events ({} errors, {} warnings) · {} findings ({} critical) |",
        summary.file_count,
        summary.log_count,
        summary.event_count,
        summary.error_count,
        summary.warning_count,
        summary.finding_count,
        summary.critical_finding_count
    );
    let _ = writeln!(
        body,
        "| Trust | parse status `{}`, authenticity `{}` |",
        enum_name(&metadata.parse_status),
        enum_name(&bundle.source.authenticity)
    );

    body.push_str("\n## Findings\n\n");
    if included == 0 {
        if findings.is_empty() {
            body.push_str("No deterministic findings were produced for this bundle.\n");
        } else {
            body.push_str("Findings are omitted from this issue (maximum findings set to 0).\n");
        }
    }
    for (index, finding) in findings.iter().take(included).enumerate() {
        let _ = writeln!(
            body,
            "### {}. [{}] {}\n\n{}\n",
            index + 1,
            finding.severity.as_str(),
            finding.title.trim().replace(['\r', '\n'], " "),
            finding.description.trim()
        );
        let _ = writeln!(
            body,
            "- Rule: `{}` · Category: `{}` · Trust: `{}`",
            cell(&finding.rule_id),
            cell(&finding.category),
            enum_name(&finding.trust_state)
        );
        if let Some(evidence) = evidence_list(finding) {
            let _ = writeln!(body, "- Evidence: {evidence}");
        }
        if let Some(recommendation) = &finding.recommendation {
            let _ = writeln!(body, "- Recommendation: {}", recommendation.trim());
        }
        body.push('\n');
    }
    if findings.len() > included {
        let _ = writeln!(
            body,
            "_... and {} more finding(s) omitted from this issue._\n",
            findings.len() - included
        );
    }

    body.push_str("## Limitations\n\n");
    for limitation in &metadata.limitations {
        let _ = writeln!(body, "- {}", limitation.trim());
    }
    if let Some(note) = &options.note {
        let _ = writeln!(body, "- {}", note.trim());
    }
    if options.redact {
        body.push_str("- Redaction: the default redaction pass was applied to this text; review it before posting.\n");
    } else {
        body.push_str("- Redaction: **disabled** — this text may contain secrets.\n");
    }

    let attachment = match &metadata.source_sha256 {
        Some(sha) => format!(
            "Attach the bundle archive `{}` (SHA-256 `{}`) to this issue if maintainers need the raw evidence.",
            cell(&metadata.source_file_name),
            cell(sha)
        ),
        None => format!(
            "Attach the bundle archive `{}` to this issue if maintainers need the raw evidence.",
            cell(&metadata.source_file_name)
        ),
    };
    let _ = write!(
        body,
        "\n---\nGenerated by {} {} at {}. Findings are inferred conclusions derived from the bundle and must be reviewed by a human; observed facts are labelled as such. {}\n",
        diag_core::APP_NAME,
        diag_core::APP_VERSION,
        generated_at.to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
        attachment
    );
    body
}

fn validate_http_url(value: &str, what: &str) -> DiagResult<String> {
    let trimmed = value.trim().trim_end_matches('/');
    let rest = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"));
    match rest {
        Some(host)
            if !host.is_empty()
                && !trimmed.chars().any(|c| c.is_whitespace() || c.is_control()) =>
        {
            Ok(trimmed.to_string())
        }
        _ => Err(DiagError::Parse(format!(
            "{what} must be an http:// or https:// URL, got '{value}'"
        ))),
    }
}

fn validate_repo(value: &str) -> DiagResult<String> {
    let trimmed = value.trim().trim_matches('/');
    let valid_part = |part: &str| {
        !part.is_empty()
            && part
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    };
    match trimmed.split_once('/') {
        Some((owner, repo)) if valid_part(owner) && valid_part(repo) => {
            Ok(format!("{owner}/{repo}"))
        }
        _ => Err(DiagError::Parse(format!(
            "GitHub repository must be in 'owner/repo' form, got '{value}'"
        ))),
    }
}

fn percent_encode_path(input: &str) -> String {
    let mut out = String::with_capacity(input.len() * 3);
    for byte in input.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                out.push(byte as char)
            }
            other => {
                let _ = write!(out, "%{other:02X}");
            }
        }
    }
    out
}

/// Render a redacted issue draft for the configured tracker.
///
/// The returned [`IssueDraft::payload`] is ready to POST to
/// [`IssueDraft::endpoint`]. Redaction is applied to the title and body
/// separately when [`IssueOptions::redact`] is true (the default).
pub fn render_issue_draft(
    bundle: &DiagnosticBundle,
    options: &IssueOptions,
) -> DiagResult<IssueDraft> {
    let findings = sorted_findings(bundle);
    let included = findings.len().min(options.max_findings);
    let generated_at = Utc::now();

    let raw_title = match &options.title {
        Some(title) if !title.trim().is_empty() => title.trim().to_string(),
        _ => default_title(bundle, &findings),
    };
    let raw_body = render_body(bundle, options, &findings, included, generated_at);

    let (title, body, redaction) = if options.redact {
        let config = RedactionConfig::default();
        let redacted_title = redact_text(&raw_title, &config)?;
        let redacted_body = redact_text(&raw_body, &config)?;
        let redactions = redacted_title.total_redactions + redacted_body.total_redactions;
        (
            redacted_title.text,
            redacted_body.text,
            DraftRedaction {
                applied: true,
                redactions,
            },
        )
    } else {
        (
            raw_title,
            raw_body,
            DraftRedaction {
                applied: false,
                redactions: 0,
            },
        )
    };

    let labels: Vec<String> = options
        .labels
        .iter()
        .map(|l| l.trim().to_string())
        .filter(|l| !l.is_empty())
        .collect();

    let (endpoint, web_base, payload) = match options.target {
        IssueTarget::GitHub => {
            let repo_value = options.repository.as_deref().ok_or_else(|| {
                DiagError::Parse("GitHub target requires --repo owner/repo".to_string())
            })?;
            let repo = validate_repo(repo_value)?;
            let base = validate_http_url(
                options.api_base.as_deref().unwrap_or(DEFAULT_GITHUB_API),
                "GitHub API base",
            )?;
            let endpoint = format!("{base}/repos/{repo}/issues");
            let payload = json!({
                "title": title,
                "body": body,
                "labels": labels,
            });
            (endpoint, None, payload)
        }
        IssueTarget::GitLab => {
            let project = options
                .repository
                .as_deref()
                .map(|p| p.trim().trim_matches('/'))
                .filter(|p| !p.is_empty())
                .ok_or_else(|| {
                    DiagError::Parse(
                        "GitLab target requires --repo <project path or numeric id>".to_string(),
                    )
                })?;
            let base = validate_http_url(
                options.api_base.as_deref().unwrap_or(DEFAULT_GITLAB_API),
                "GitLab API base",
            )?;
            let endpoint = format!(
                "{base}/api/v4/projects/{}/issues",
                percent_encode_path(project)
            );
            let payload = json!({
                "title": title,
                "description": body,
                "labels": labels.join(","),
            });
            (endpoint, None, payload)
        }
        IssueTarget::Jira => {
            let project = options
                .project
                .as_deref()
                .map(|p| p.trim())
                .filter(|p| !p.is_empty())
                .ok_or_else(|| {
                    DiagError::Parse("Jira target requires --project KEY".to_string())
                })?;
            let raw_base = options
                .api_base
                .as_deref()
                .or(options.jira_base_url.as_deref())
                .ok_or_else(|| {
                    DiagError::Parse(
                        "Jira target requires --jira-base URL (or JIRA_BASE_URL)".to_string(),
                    )
                })?;
            let base = validate_http_url(raw_base, "Jira base URL")?;
            for label in &labels {
                if label.chars().any(|c| c.is_whitespace()) {
                    return Err(DiagError::Parse(format!(
                        "Jira labels must not contain whitespace, got '{label}'"
                    )));
                }
            }
            let issue_type = options
                .issue_type
                .as_deref()
                .map(|t| t.trim())
                .filter(|t| !t.is_empty())
                .unwrap_or(DEFAULT_JIRA_ISSUE_TYPE);
            let endpoint = format!("{base}/rest/api/2/issue");
            let payload = json!({
                "fields": {
                    "project": { "key": project },
                    "summary": title,
                    "description": body,
                    "issuetype": { "name": issue_type },
                    "labels": labels,
                }
            });
            (endpoint, Some(base), payload)
        }
    };

    let summary = IssueSummary {
        bundle_id: bundle.metadata.bundle_id.clone(),
        host: bundle.host.hostname.value().cloned(),
        format: bundle.metadata.format.clone(),
        adapter_id: bundle.metadata.adapter_id.clone(),
        finding_count: bundle.findings.len(),
        findings_included: included,
        critical_finding_count: bundle
            .findings
            .iter()
            .filter(|f| f.severity == Severity::Critical)
            .count(),
    };

    Ok(IssueDraft {
        version: ISSUE_DRAFT_VERSION.to_string(),
        target: options.target,
        title,
        body,
        labels,
        endpoint,
        web_base,
        payload,
        redaction,
        summary,
    })
}

fn truncate_for_error(text: &str, max: usize) -> String {
    let trimmed = text.trim();
    if trimmed.chars().count() <= max {
        return trimmed.to_string();
    }
    let mut out: String = trimmed.chars().take(max).collect();
    out.push('…');
    out
}

/// Create an issue through the tracker API using a rendered draft.
///
/// The draft's payload is POSTed as JSON to [`IssueDraft::endpoint`]. HTTP
/// errors are mapped to stable [`DiagError`] variants: authentication failures
/// (401/403) to `Other`, missing endpoints (404) to `NotFound`, rejected
/// payloads (400/422) to `Parse`.
pub fn create_issue(
    draft: &IssueDraft,
    credentials: &IssueCredentials,
) -> DiagResult<CreatedIssue> {
    let token = credentials.token.trim();
    if token.is_empty() {
        return Err(DiagError::Parse(
            "issue tracker token must not be empty".to_string(),
        ));
    }
    let email = credentials
        .email
        .as_deref()
        .map(str::trim)
        .filter(|e| !e.is_empty());
    if draft.target == IssueTarget::Jira && email.is_none() {
        return Err(DiagError::Parse(
            "Jira requires an account e-mail (JIRA_EMAIL) for Basic authentication".to_string(),
        ));
    }
    validate_http_url(&draft.endpoint, "issue endpoint")?;

    let agent = ureq::AgentBuilder::new()
        .timeout_connect(Duration::from_secs(HTTP_CONNECT_TIMEOUT_SECS))
        .timeout(Duration::from_secs(HTTP_TIMEOUT_SECS))
        .build();
    let mut request = agent
        .post(&draft.endpoint)
        .set(
            "User-Agent",
            &format!("diagharbor/{}", diag_core::APP_VERSION),
        )
        .set("Accept", "application/json");
    request = match draft.target {
        IssueTarget::GitHub => request
            .set("Authorization", &format!("Bearer {token}"))
            .set("X-GitHub-Api-Version", "2022-11-28"),
        IssueTarget::GitLab => request.set("PRIVATE-TOKEN", token),
        IssueTarget::Jira => {
            let encoded = BASE64.encode(format!("{}:{token}", email.unwrap_or_default()));
            request.set("Authorization", &format!("Basic {encoded}"))
        }
    };

    let response = match request.send_json(draft.payload.clone()) {
        Ok(response) => response,
        Err(ureq::Error::Status(code, response)) => {
            let detail = response
                .into_string()
                .map(|body| truncate_for_error(&body, 600))
                .unwrap_or_default();
            return Err(match code {
                401 | 403 => DiagError::Other(format!(
                    "{} rejected the credentials (HTTP {code}): {detail}",
                    draft.target.as_str()
                )),
                404 => DiagError::NotFound(format!(
                    "{} endpoint not found (HTTP 404): {}",
                    draft.target.as_str(),
                    draft.endpoint
                )),
                400 | 422 => DiagError::Parse(format!(
                    "{} rejected the issue (HTTP {code}): {detail}",
                    draft.target.as_str()
                )),
                _ => DiagError::Other(format!(
                    "{} returned HTTP {code}: {detail}",
                    draft.target.as_str()
                )),
            });
        }
        Err(ureq::Error::Transport(transport)) => {
            return Err(DiagError::Other(format!(
                "{} request failed: {transport}",
                draft.target.as_str()
            )));
        }
    };

    let http_status = response.status();
    let text = response.into_string().map_err(|e| {
        DiagError::Other(format!(
            "unable to read {} response: {e}",
            draft.target.as_str()
        ))
    })?;
    let value: Value = serde_json::from_str(&text).unwrap_or(Value::String(text.clone()));

    let id = value.get("id").map(|v| match v {
        Value::String(s) => s.clone(),
        other => other.to_string(),
    });
    let (key, url) = match draft.target {
        IssueTarget::GitHub => {
            let number = value.get("number").and_then(Value::as_u64);
            let url = value
                .get("html_url")
                .and_then(Value::as_str)
                .map(str::to_string);
            (number.map(|n| format!("#{n}")), url)
        }
        IssueTarget::GitLab => {
            let number = value
                .get("iid")
                .and_then(Value::as_u64)
                .or_else(|| value.get("number").and_then(Value::as_u64));
            let url = value
                .get("web_url")
                .and_then(Value::as_str)
                .map(str::to_string);
            (number.map(|n| format!("#{n}")), url)
        }
        IssueTarget::Jira => {
            let key = value.get("key").and_then(Value::as_str).map(str::to_string);
            let url = match (&key, &draft.web_base) {
                (Some(key), Some(base)) => Some(format!("{base}/browse/{key}")),
                _ => value
                    .get("self")
                    .and_then(Value::as_str)
                    .map(str::to_string),
            };
            (key, url)
        }
    };
    let key = key.ok_or_else(|| {
        DiagError::Other(format!(
            "{} response did not include an issue identifier (HTTP {http_status}): {}",
            draft.target.as_str(),
            truncate_for_error(&text, 300)
        ))
    })?;

    Ok(CreatedIssue {
        target: draft.target,
        key,
        url,
        id,
        http_status,
        response: value,
    })
}

/// Resolve a token from an explicit environment variable name or the target's
/// default variables, using `lookup` as the environment accessor.
pub fn resolve_token(
    target: IssueTarget,
    token_env: Option<&str>,
    lookup: &dyn Fn(&str) -> Option<String>,
) -> DiagResult<String> {
    let clean = |value: Option<String>| {
        value
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
    };
    if let Some(var) = token_env {
        return clean(lookup(var)).ok_or_else(|| {
            DiagError::Parse(format!(
                "environment variable {var} is not set or empty ({} token)",
                target.as_str()
            ))
        });
    }
    for var in target.token_env_defaults() {
        if let Some(value) = clean(lookup(var)) {
            return Ok(value);
        }
    }
    Err(DiagError::Parse(format!(
        "no {} token found in the environment; set {} or pass --token-env VAR",
        target.as_str(),
        target.token_env_defaults().join(" or ")
    )))
}

/// Resolve Jira base URL from an explicit value or `JIRA_BASE_URL`.
pub fn resolve_jira_base_url(
    explicit: Option<&str>,
    lookup: &dyn Fn(&str) -> Option<String>,
) -> Option<String> {
    explicit
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .map(str::to_string)
        .or_else(|| {
            lookup("JIRA_BASE_URL")
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty())
        })
}

/// Build credentials from environment variables. Tokens never appear on argv.
///
/// * GitHub: `GITHUB_TOKEN`, then `GH_TOKEN`
/// * GitLab: `GITLAB_TOKEN`
/// * Jira: `JIRA_TOKEN` plus `JIRA_EMAIL`
///
/// When `token_env` is given, that variable is used instead of the defaults.
pub fn credentials_from_env(
    target: IssueTarget,
    token_env: Option<&str>,
) -> DiagResult<IssueCredentials> {
    let lookup = |name: &str| std::env::var(name).ok();
    let token = resolve_token(target, token_env, &lookup)?;
    if target == IssueTarget::Jira {
        let email = lookup("JIRA_EMAIL")
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
            .ok_or_else(|| {
                DiagError::Parse(
                    "Jira requires JIRA_EMAIL (account e-mail for Basic auth) alongside JIRA_TOKEN"
                        .to_string(),
                )
            })?;
        Ok(IssueCredentials::jira(email, token))
    } else {
        Ok(IssueCredentials::token(token))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;
    use diag_core::*;

    fn sample_bundle() -> DiagnosticBundle {
        let now = Utc::now();
        DiagnosticBundle {
            schema_version: SCHEMA_VERSION.into(),
            metadata: BundleMetadata {
                bundle_id: "b-1".into(),
                title: "web-01 outage".into(),
                collected_at: Some(now),
                imported_at: now,
                parsed_at: now,
                adapter_id: "generic".into(),
                adapter_name: "Generic Archive".into(),
                adapter_version: "0.7.0".into(),
                schema_version: SCHEMA_VERSION.into(),
                format: "zip".into(),
                parse_status: ParseStatus::Parsed,
                trust_state: TrustState::Observed,
                source_file_name: "web-01.zip".into(),
                source_sha256: Some("a".repeat(64)),
                entry_count: 3,
                total_uncompressed_bytes: 100,
                warnings: vec![],
                limitations: vec!["Logs are tailed to 4 MiB.".into()],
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
                hostname: Fact::observed("web-01".into()),
                ..HostInfo::default()
            },
            operating_system: OperatingSystem {
                pretty_name: Fact::observed("Ubuntu 24.04 LTS".into()),
                ..OperatingSystem::default()
            },
            hardware: HardwareInfo::default(),
            runtime: vec![],
            packages: vec![],
            services: vec![],
            containers: vec![],
            processes: vec![],
            network: NetworkInfo::default(),
            files: vec![],
            logs: vec![],
            events: vec![],
            findings: vec![
                DiagnosticFinding {
                    id: "f-1".into(),
                    rule_id: "RULE_WARN".into(),
                    title: "Disk almost full".into(),
                    description: "Usage is at 95%.".into(),
                    severity: Severity::Warning,
                    category: "system".into(),
                    trust_state: TrustState::Inferred,
                    evidence: vec![EvidenceRef::line("logs/syslog", 12)],
                    recommendation: None,
                },
                DiagnosticFinding {
                    id: "f-2".into(),
                    rule_id: "RULE_ERR".into(),
                    title: "Service crashed with token ghp_abcdefghijklmnopqrstuvwxyz0123456789"
                        .into(),
                    description: "The service exited after an authentication error.".into(),
                    severity: Severity::Error,
                    category: "service".into(),
                    trust_state: TrustState::Inferred,
                    evidence: vec![EvidenceRef::file("logs/app.log")],
                    recommendation: Some("Check credentials.".into()),
                },
            ],
            evidence: vec![],
        }
    }

    #[test]
    fn renders_github_draft_with_redaction_and_severity_order() {
        let bundle = sample_bundle();
        let options = IssueOptions {
            target: IssueTarget::GitHub,
            repository: Some("acme/diagharbor".into()),
            labels: vec!["bug".into(), " ".into()],
            ..IssueOptions::default()
        };
        let draft = render_issue_draft(&bundle, &options).unwrap();
        assert_eq!(draft.version, ISSUE_DRAFT_VERSION);
        assert_eq!(
            draft.endpoint,
            "https://api.github.com/repos/acme/diagharbor/issues"
        );
        assert_eq!(draft.labels, vec!["bug".to_string()]);
        assert!(draft.redaction.applied);
        assert!(draft.redaction.redactions >= 1);
        assert!(!draft.title.contains("ghp_"));
        assert!(!draft.body.contains("ghp_"));
        assert!(draft.title.contains("[web-01]"));
        assert!(draft.title.contains("Service crashed"));
        let body = draft.body.as_str();
        assert!(body.contains("## Summary"));
        assert!(body.contains("Ubuntu 24.04 LTS"));
        assert!(body.contains("### 1. [error]"));
        assert!(body.contains("### 2. [warning]"));
        assert!(body.contains("`logs/app.log`"));
        assert!(body.contains("Logs are tailed to 4 MiB."));
        assert_eq!(draft.summary.findings_included, 2);
        assert_eq!(draft.summary.critical_finding_count, 0);
        let payload = draft.payload.as_object().unwrap();
        assert_eq!(payload["title"], draft.title);
        assert_eq!(payload["body"], draft.body);
        assert_eq!(payload["labels"], json!(["bug"]));
    }

    #[test]
    fn renders_gitlab_draft_with_encoded_project() {
        let bundle = sample_bundle();
        let options = IssueOptions {
            target: IssueTarget::GitLab,
            repository: Some("group/sub/project".into()),
            api_base: Some("https://gitlab.example/".into()),
            labels: vec!["support".into(), "diagharbor".into()],
            title: Some("Custom title".into()),
            ..IssueOptions::default()
        };
        let draft = render_issue_draft(&bundle, &options).unwrap();
        assert_eq!(
            draft.endpoint,
            "https://gitlab.example/api/v4/projects/group%2Fsub%2Fproject/issues"
        );
        assert_eq!(draft.title, "Custom title");
        assert_eq!(draft.payload["title"], "Custom title");
        assert_eq!(draft.payload["labels"], "support,diagharbor");
        assert!(draft.payload["description"]
            .as_str()
            .unwrap()
            .contains("## Findings"));
    }

    #[test]
    fn renders_jira_draft_and_validates_inputs() {
        let bundle = sample_bundle();
        let options = IssueOptions {
            target: IssueTarget::Jira,
            project: Some("OPS".into()),
            jira_base_url: Some("https://acme.atlassian.net/".into()),
            labels: vec!["diagharbor".into()],
            issue_type: Some("Incident".into()),
            max_findings: 1,
            redact: false,
            ..IssueOptions::default()
        };
        let draft = render_issue_draft(&bundle, &options).unwrap();
        assert_eq!(
            draft.endpoint,
            "https://acme.atlassian.net/rest/api/2/issue"
        );
        assert_eq!(
            draft.web_base.as_deref(),
            Some("https://acme.atlassian.net")
        );
        assert!(!draft.redaction.applied);
        assert_eq!(draft.summary.findings_included, 1);
        assert!(draft.body.contains("1 more finding(s) omitted"));
        assert_eq!(draft.payload["fields"]["project"]["key"], "OPS");
        assert_eq!(draft.payload["fields"]["issuetype"]["name"], "Incident");
        assert_eq!(draft.payload["fields"]["labels"], json!(["diagharbor"]));
        assert_eq!(draft.payload["fields"]["summary"], draft.title);

        let missing_project = IssueOptions {
            project: None,
            ..options.clone()
        };
        assert!(render_issue_draft(&bundle, &missing_project).is_err());

        let spaced_label = IssueOptions {
            labels: vec!["two words".into()],
            ..options.clone()
        };
        assert!(render_issue_draft(&bundle, &spaced_label).is_err());

        let missing_base = IssueOptions {
            jira_base_url: None,
            ..options.clone()
        };
        assert!(render_issue_draft(&bundle, &missing_base).is_err());
    }

    #[test]
    fn rejects_bad_repository_and_urls() {
        let bundle = sample_bundle();
        let bad_repo = IssueOptions {
            repository: Some("not-a-repo".into()),
            ..IssueOptions::default()
        };
        assert!(render_issue_draft(&bundle, &bad_repo).is_err());
        let missing_repo = IssueOptions::default();
        assert!(render_issue_draft(&bundle, &missing_repo).is_err());
        let bad_base = IssueOptions {
            repository: Some("acme/app".into()),
            api_base: Some("ftp://example".into()),
            ..IssueOptions::default()
        };
        assert!(render_issue_draft(&bundle, &bad_base).is_err());
        let gitlab_missing = IssueOptions {
            target: IssueTarget::GitLab,
            repository: None,
            ..IssueOptions::default()
        };
        assert!(render_issue_draft(&bundle, &gitlab_missing).is_err());
    }

    #[test]
    fn resolves_tokens_and_jira_base_from_lookup() {
        let lookup = |name: &str| match name {
            "GITHUB_TOKEN" => None,
            "GH_TOKEN" => Some("  gh-token  ".into()),
            "JIRA_TOKEN" => Some("jira-token".into()),
            "JIRA_BASE_URL" => Some("https://acme.atlassian.net".into()),
            "CUSTOM" => Some(String::new()),
            _ => None,
        };
        assert_eq!(
            resolve_token(IssueTarget::GitHub, None, &lookup).unwrap(),
            "gh-token"
        );
        assert_eq!(
            resolve_token(IssueTarget::GitLab, None, &lookup)
                .unwrap_err()
                .exit_code(),
            5
        );
        assert_eq!(
            resolve_token(IssueTarget::Jira, Some("CUSTOM"), &lookup)
                .unwrap_err()
                .exit_code(),
            5
        );
        assert_eq!(
            resolve_token(IssueTarget::Jira, Some("JIRA_TOKEN"), &lookup).unwrap(),
            "jira-token"
        );
        assert_eq!(
            resolve_jira_base_url(None, &lookup).as_deref(),
            Some("https://acme.atlassian.net")
        );
        assert_eq!(
            resolve_jira_base_url(Some("https://x.example"), &lookup).as_deref(),
            Some("https://x.example")
        );
    }

    #[test]
    fn target_parsing_and_percent_encoding() {
        assert_eq!(IssueTarget::parse("GitHub"), Some(IssueTarget::GitHub));
        assert_eq!(IssueTarget::parse("gl"), Some(IssueTarget::GitLab));
        assert_eq!(IssueTarget::parse("jira"), Some(IssueTarget::Jira));
        assert_eq!(IssueTarget::parse("nope"), None);
        assert_eq!(percent_encode_path("a/b c"), "a%2Fb%20c");
        assert_eq!(percent_encode_path("plain-1.2_x~"), "plain-1.2_x~");
    }
}
