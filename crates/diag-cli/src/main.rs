//! `diag-harbor` command-line interface.
//!
//! All work is done by the shared core crates; this binary contains only
//! argument parsing, presentation and exit-code handling. No GUI dependency.

mod text;

use chrono::{DateTime, Utc};
use clap::{CommandFactory, FromArgMatches, Parser, Subcommand, ValueEnum};
use diag_adapter_wasm::{WasmAdapter, WasmPlugin, WasmPluginLimits};
use diag_adapters::{import_bundle_with_registry, AdapterRegistry, ImportOptions, ImportProgress};
use diag_archive::{
    open_nested_entry, open_with_options, ArchiveLimits, ArchiveOptions, ArchiveReader,
    MAX_RANGE_LENGTH,
};
use diag_core::{
    DiagError, DiagResult, DiagnosticBundle, EventKind, FileCategory, Severity,
    ADAPTER_API_VERSION, APP_NAME, APP_VERSION, SCHEMA_VERSION, SPEC_VERSION,
};
use diag_diff::diff_bundles;
use diag_evidence::{
    generate_keypair, generate_manifest, generate_protected_keypair, manifest_file_bytes,
    manifest_to_json, read_signing_key_file, read_signing_key_file_with_passphrase,
    sign_manifest_bytes, sign_plugin_bytes, signing_key_file_is_encrypted, verify_manifest_json,
    verify_manifest_json_signed, write_manifest, write_manifest_bytes, write_signature,
    write_signing_key_file,
};
use diag_merge::{merge_bundles, MergeOptions, MergedEvent, MergedTimeline};
use diag_notebook::{
    run_notebook, NotebookFindings, NotebookQuery, NotebookRunOptions, NotebookSearch,
    NotebookTimeline,
};
use diag_redact::RedactionConfig;
use diag_report::{
    render_html, render_json, render_markdown, ReportBranding, ReportOptions, ReportTemplate,
    REPORT_FORMAT_VERSION,
};
use diag_search::{search_reader, SearchOptions};
use diag_store::{NotebookRecord, Store};
use diag_timeline::{build_timeline, TimelineQuery};
use std::io::Write;
use std::path::{Path, PathBuf};
use text::{lt, t, tf};

const MAX_MANIFEST_FILE_BYTES: u64 = 16 * 1024 * 1024;

/// Archive passphrase for this CLI invocation, read once from the environment
/// variable named by `--archive-passphrase-env`. Never accepted on argv and
/// never persisted.
static ARCHIVE_PASSPHRASE: std::sync::OnceLock<Option<String>> = std::sync::OnceLock::new();

fn archive_passphrase() -> Option<&'static str> {
    ARCHIVE_PASSPHRASE.get().and_then(|p| p.as_deref())
}

fn archive_options(limits: ArchiveLimits) -> ArchiveOptions {
    let options = ArchiveOptions::new(limits);
    match archive_passphrase() {
        Some(passphrase) => options.with_passphrase(passphrase),
        None => options,
    }
}

fn open_archive(path: &Path) -> DiagResult<Box<dyn ArchiveReader>> {
    open_with_options(path, &archive_options(ArchiveLimits::default()))
}

#[derive(Parser, Debug)]
#[command(
    name = "diag-harbor",
    version,
    about = "DiagHarbor — Universal Support Bundle Workbench CLI",
    long_about = "Inspect, search, compare, verify and export diagnostic support bundles. Fully local: nothing is uploaded."
)]
struct Cli {
    /// Emit machine-readable JSON on stdout. Errors are emitted as JSON on stderr.
    #[arg(long, global = true)]
    json: bool,
    /// Increase log verbosity on stderr (-v, -vv).
    #[arg(short, long, global = true, action = clap::ArgAction::Count)]
    verbose: u8,
    /// Load a sandboxed WebAssembly adapter plugin (.wasm). May be repeated.
    /// Plugins run with no host imports, bounded memory and a fuel budget.
    #[arg(long = "plugin", global = true, value_name = "WASM")]
    plugin: Vec<PathBuf>,
    /// Name of an environment variable holding the passphrase for
    /// AES-encrypted ZIP or 7z bundles. The passphrase is never accepted on argv.
    #[arg(long = "archive-passphrase-env", global = true, value_name = "VAR")]
    archive_passphrase_env: Option<String>,
    /// Detached Ed25519 signature JSON for every `--plugin`. Requires
    /// --plugin-public-key; the signature is verified before the plugin loads.
    #[arg(long = "plugin-signature", global = true, value_name = "JSON")]
    plugin_signature: Option<PathBuf>,
    /// Expected Ed25519 public key (hex or key JSON file) for signed `--plugin`
    /// verification. Requires --plugin-signature.
    #[arg(long = "plugin-public-key", global = true, value_name = "KEY")]
    plugin_public_key: Option<String>,
    /// Refuse to load any --plugin that is not verified by --plugin-signature and
    /// --plugin-public-key. Unsigned plugins are rejected instead of loaded.
    #[arg(long = "require-plugin-signature", global = true)]
    require_plugin_signature: bool,
    /// Language for CLI help and human-readable output: en or zh-CN. Defaults
    /// to $DIAGHARBOR_LANG or en.
    #[arg(long = "lang", global = true, value_name = "LANG")]
    lang: Option<String>,
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Import a bundle, run detection and rules, and print a summary or full IR JSON.
    Inspect {
        /// Bundle path (ZIP, 7z, TAR, TAR.GZ, TAR.XZ or directory).
        bundle: PathBuf,
        /// Include the full Unified Diagnostic IR in JSON output (implied by --json).
        #[arg(long)]
        full: bool,
    },
    /// List archive entries known to the imported bundle.
    Files {
        bundle: PathBuf,
        /// Case-insensitive substring filter on the path.
        #[arg(long)]
        path: Option<String>,
        /// Exact category filter (log, config, json, yaml, toml, env, text, binary, ...).
        #[arg(long)]
        category: Option<String>,
        /// Maximum number of rows.
        #[arg(long, default_value_t = 500)]
        limit: usize,
    },
    /// Search file contents (streaming) across the bundle.
    Search {
        bundle: PathBuf,
        /// Literal text, or a regex when --regex is set.
        query: String,
        #[arg(long)]
        regex: bool,
        #[arg(long)]
        case_sensitive: bool,
        /// Lines of context before and after each hit.
        #[arg(long, default_value_t = 2)]
        context: usize,
        #[arg(long, default_value_t = 200)]
        max_hits: usize,
        /// Case-insensitive substring filter on the archive path.
        #[arg(long)]
        path: Option<String>,
        /// Restrict to extensions, e.g. --ext .log --ext .conf.
        #[arg(long = "ext")]
        extensions: Vec<String>,
    },
    /// Inspect nested archives inside a bundle without extracting them to disk.
    Nested {
        bundle: PathBuf,
        /// Nested archive entry path inside the bundle. Omit to list candidates.
        entry: Option<String>,
        /// File inside the nested archive to preview (bounded, read-only).
        #[arg(long)]
        file: Option<String>,
        /// Maximum bytes returned for --file (1-4194304).
        #[arg(long, default_value_t = 65536)]
        max_bytes: usize,
        /// Maximum nesting depth allowed (1-4).
        #[arg(long, default_value_t = 2)]
        max_depth: u8,
        /// Maximum total uncompressed bytes allowed inside the nested archive.
        #[arg(long, default_value_t = 268435456)]
        max_total_bytes: u64,
    },
    /// Show the merged timeline; undated events are listed separately.
    Timeline {
        bundle: PathBuf,
        /// Inclusive lower bound, RFC 3339 (e.g. 2025-01-01T00:00:00Z).
        #[arg(long)]
        from: Option<String>,
        /// Inclusive upper bound, RFC 3339.
        #[arg(long)]
        to: Option<String>,
        /// Event kinds (comma separated): error,warning,info,debug,system,network,security,process,service.
        #[arg(long, value_delimiter = ',')]
        kind: Vec<String>,
        /// Severities (comma separated): critical,error,warning,info,debug,unknown.
        #[arg(long, value_delimiter = ',')]
        severity: Vec<String>,
        /// Case-insensitive substring filter on evidence path.
        #[arg(long)]
        source: Option<String>,
        /// Case-insensitive substring filter on message/component.
        #[arg(long)]
        text: Option<String>,
        #[arg(long, default_value_t = 500)]
        limit: usize,
    },
    /// Compare two bundles (before vs after).
    Diff {
        before: PathBuf,
        after: PathBuf,
        /// Skip line-level text diffs; only hashes and structured records are compared.
        #[arg(long)]
        no_text: bool,
    },
    /// Merge timelines and findings from multiple bundles for cross-host correlation.
    Merge {
        /// Bundle paths (ZIP, 7z, TAR, TAR.GZ, TAR.XZ or directory). At least one.
        #[arg(required = true)]
        bundles: Vec<PathBuf>,
        /// Optional display labels in the same order as bundles (repeat per bundle).
        #[arg(long = "label")]
        labels: Vec<String>,
        /// Correlation cluster window: seconds with optional suffix (30s, 5m, 1h).
        /// Events starting within the window of a cluster's first event are grouped.
        /// Use 0s to disable clustering.
        #[arg(long, default_value = "5m")]
        window: String,
        /// Maximum dated and undated events kept per list (1-100000).
        #[arg(long, default_value_t = 5000)]
        limit: usize,
    },
    /// Generate a SHA-256 integrity manifest for a bundle.
    Manifest {
        bundle: PathBuf,
        /// Write the manifest to a new file (refuses to overwrite). Prints to stdout otherwise.
        #[arg(long, short)]
        output: Option<PathBuf>,
        /// Sign the written manifest with this Ed25519 key file (from `keygen`). Requires --output.
        #[arg(long)]
        sign_key: Option<PathBuf>,
        /// Path for the detached signature JSON (default: <output>.sig.json). Refuses to overwrite.
        #[arg(long)]
        signature_out: Option<PathBuf>,
        /// Name of an environment variable holding the passphrase for an encrypted
        /// key file. The passphrase itself is never accepted as an argument.
        #[arg(long)]
        passphrase_env: Option<String>,
    },
    /// Verify a bundle against a manifest. Exit code 6 when verification fails.
    Verify {
        bundle: PathBuf,
        /// Path to a manifest JSON file produced by `manifest`.
        #[arg(long)]
        manifest: PathBuf,
        /// Detached signature JSON file to check against the exact manifest bytes.
        #[arg(long)]
        signature: Option<PathBuf>,
        /// Expected Ed25519 public key (hex), or a path to a key/signature JSON file
        /// containing `public_key`. With --signature, a matching key allows
        /// authenticity `signed_trusted`; without it the embedded key is self-asserted.
        #[arg(long)]
        public_key: Option<String>,
    },
    /// Sign a WebAssembly adapter plugin (.wasm) with an Ed25519 key, producing
    /// a detached signature JSON over the exact module bytes.
    PluginSign {
        /// WebAssembly plugin module to sign.
        wasm: PathBuf,
        /// Ed25519 signing key file (from `keygen`). Requires --output.
        #[arg(long)]
        sign_key: PathBuf,
        /// Signature output path (default: <wasm>.sig.json). Refuses to overwrite.
        #[arg(long, short)]
        output: Option<PathBuf>,
        /// Name of an environment variable holding the passphrase for an
        /// encrypted signing key file.
        #[arg(long)]
        passphrase_env: Option<String>,
    },
    /// Generate a local Ed25519 signing keypair for manifest signatures.
    Keygen {
        /// New file to store the signing key. Refuses to overwrite existing files.
        /// Without --passphrase-env the private key is stored unencrypted.
        output: PathBuf,
        /// Name of an environment variable holding a passphrase. When set, the
        /// private key is encrypted with Argon2id + AES-256-GCM.
        #[arg(long)]
        passphrase_env: Option<String>,
    },
    /// Export a standalone report (HTML, Markdown or JSON).
    Export {
        bundle: PathBuf,
        #[arg(long, value_enum, default_value_t = ExportFormat::Html)]
        format: ExportFormat,
        /// Output file. Refuses to overwrite existing files unless --force is given.
        /// Prints to stdout when omitted.
        #[arg(long, short)]
        output: Option<PathBuf>,
        /// Allow overwriting an existing output file. Original input bundles are never overwritten.
        #[arg(long)]
        force: bool,
        /// Disable the default redaction pass. Reports may then contain secrets.
        #[arg(long)]
        no_redact: bool,
        /// Include a comparison against another bundle.
        #[arg(long)]
        diff_with: Option<PathBuf>,
        /// Include an integrity verification section using this manifest file.
        #[arg(long)]
        manifest: Option<PathBuf>,
        /// Override the report title.
        #[arg(long)]
        title: Option<String>,
        /// Report section template: standard (all sections), executive or minimal.
        #[arg(long, value_enum, default_value_t = ExportTemplate::Standard)]
        template: ExportTemplate,
        /// Organization name shown in the report header and footer.
        #[arg(long)]
        organization: Option<String>,
        /// Extra footer line for the report.
        #[arg(long)]
        footer: Option<String>,
        /// Accent colour for HTML reports (#rrggbb). Invalid values are ignored.
        #[arg(long)]
        accent: Option<String>,
    },
    /// Collect local system information into a DiagHarbor Collection (directory or .zip).
    /// Read-only and fully local: nothing is uploaded.
    Collect {
        /// Output directory, or a .zip archive path. Refuses to overwrite existing output unless --force is given.
        #[arg(long, short)]
        output: PathBuf,
        /// Disable the default redaction pass. Collected files may then contain secrets.
        #[arg(long)]
        no_redact: bool,
        /// Log file to include (repeatable). The last --max-log-bytes bytes are kept.
        #[arg(long = "log", value_name = "FILE")]
        logs: Vec<PathBuf>,
        /// Also include well-known system logs where the platform provides them.
        #[arg(long)]
        system_logs: bool,
        /// Maximum bytes kept per log file (tail).
        #[arg(long, default_value_t = diag_collect::DEFAULT_MAX_LOG_BYTES)]
        max_log_bytes: u64,
        /// Allow replacing an existing output directory or archive.
        #[arg(long)]
        force: bool,
    },
    /// Draft or create a GitHub, GitLab or Jira issue from a diagnostic bundle.
    Issue {
        /// Bundle path. Omit when using --collect to collect the local system first.
        bundle: Option<PathBuf>,
        /// Issue tracker: github, gitlab or jira.
        #[arg(long, value_enum, default_value_t = IssueTargetArg::GitHub)]
        target: IssueTargetArg,
        /// GitHub repository (owner/repo) or GitLab project path / numeric id.
        #[arg(long)]
        repo: Option<String>,
        /// Jira project key (required for --target jira).
        #[arg(long)]
        project: Option<String>,
        /// Jira base URL, e.g. https://acme.atlassian.net. Defaults to $JIRA_BASE_URL.
        #[arg(long)]
        jira_base: Option<String>,
        /// Override the tracker API base URL (GitHub Enterprise, self-hosted GitLab, Jira).
        #[arg(long)]
        api_base: Option<String>,
        /// Issue title override.
        #[arg(long)]
        title: Option<String>,
        /// Label to apply (repeatable).
        #[arg(long = "label", value_name = "LABEL")]
        labels: Vec<String>,
        /// Jira issue type name (default Bug).
        #[arg(long)]
        issue_type: Option<String>,
        /// Extra note appended to the issue body (for example where the bundle is attached).
        #[arg(long)]
        note: Option<String>,
        /// Disable the default redaction pass over the issue title and body.
        #[arg(long)]
        no_redact: bool,
        /// Maximum number of findings included in the issue body.
        #[arg(long, default_value_t = diag_issue::DEFAULT_MAX_FINDINGS)]
        max_findings: usize,
        /// Create the issue through the tracker API. Without this flag only the draft is printed.
        #[arg(long)]
        create: bool,
        /// Environment variable holding the API token (defaults: GITHUB_TOKEN/GH_TOKEN, GITLAB_TOKEN, JIRA_TOKEN).
        #[arg(long, value_name = "VAR")]
        token_env: Option<String>,
        /// Collect the local system into a DiagHarbor Collection at this path first, then draft from it.
        #[arg(long, value_name = "OUT")]
        collect: Option<PathBuf>,
        /// Log file to include with --collect (repeatable).
        #[arg(long = "log", value_name = "FILE")]
        logs: Vec<PathBuf>,
        /// Also include well-known system logs with --collect.
        #[arg(long)]
        system_logs: bool,
        /// Maximum bytes kept per log file with --collect (tail).
        #[arg(long, default_value_t = diag_collect::DEFAULT_MAX_LOG_BYTES)]
        max_log_bytes: u64,
        /// Allow replacing an existing --collect output or --out file.
        #[arg(long)]
        force: bool,
        /// Write the issue draft JSON to this file.
        #[arg(long, value_name = "FILE")]
        out: Option<PathBuf>,
    },
    /// Manage bundles on a self-hosted DiagHarbor diagnostic center.
    Center {
        #[command(subcommand)]
        command: CenterCommand,
    },
    /// Save and run local analysis notebooks (saved deterministic queries).
    Notebook {
        #[command(subcommand)]
        command: NotebookCommand,
    },
    /// Print the DiagHarbor format specification version and bundled schema inventory.
    Spec,
    /// Print a bundled JSON Schema (bundle, event, finding, manifest, collection or all).
    Schema {
        /// Schema name: bundle, event, finding, manifest, collection or all. Omit to list names.
        name: Option<String>,
    },
    /// Verify a detached Ed25519 signature over a WebAssembly plugin module.
    /// Exit code 6 when verification fails.
    PluginVerify {
        /// WebAssembly plugin module to verify.
        wasm: PathBuf,
        /// Detached signature JSON produced by `plugin-sign`.
        #[arg(long)]
        signature: PathBuf,
        /// Expected Ed25519 public key (hex or key JSON file).
        #[arg(long)]
        public_key: String,
    },
    /// List registered adapters and their maturity.
    Adapters,
}

#[derive(Subcommand, Debug)]
// Parsed once at process start-up; the `Add` variant's clap argument set is much larger than the
// others, and boxing it would only complicate the clap derive for no runtime benefit.
#[allow(clippy::large_enum_variant)]
enum NotebookCommand {
    /// Save a deterministic query as a notebook in the local database.
    Add {
        /// Notebook name (must be unique in the database).
        name: String,
        /// Optional description.
        #[arg(long)]
        description: Option<String>,
        /// Content search text (literal, or regex with --regex).
        #[arg(long)]
        search: Option<String>,
        /// Treat --search as a regular expression.
        #[arg(long)]
        regex: bool,
        /// Case-sensitive search.
        #[arg(long)]
        case_sensitive: bool,
        /// Case-insensitive substring filter on archive paths for --search.
        #[arg(long)]
        search_path: Option<String>,
        /// Extension filter for --search, e.g. --ext .log (repeatable).
        #[arg(long = "ext")]
        extensions: Vec<String>,
        /// Timeline event kinds (comma separated).
        #[arg(long, value_delimiter = ',')]
        kind: Vec<String>,
        /// Timeline severities (comma separated).
        #[arg(long, value_delimiter = ',')]
        severity: Vec<String>,
        /// Timeline message/component substring filter.
        #[arg(long)]
        text: Option<String>,
        /// Timeline evidence path substring filter.
        #[arg(long)]
        source: Option<String>,
        /// Findings: keep findings at least this severe (critical, error, warning, info, debug).
        #[arg(long)]
        min_finding_severity: Option<String>,
        /// Findings: exact category filter (case-insensitive).
        #[arg(long)]
        finding_category: Option<String>,
        /// Local database path (default: $DIAGHARBOR_DB or the desktop app database).
        #[arg(long)]
        db: Option<PathBuf>,
    },
    /// List saved notebooks.
    List {
        #[arg(long)]
        db: Option<PathBuf>,
    },
    /// Run a saved notebook against a bundle (by id or exact name).
    Run {
        /// Notebook id or exact name.
        notebook: String,
        bundle: PathBuf,
        #[arg(long, default_value_t = 200)]
        max_hits: usize,
        #[arg(long, default_value_t = 500)]
        max_events: usize,
        #[arg(long)]
        db: Option<PathBuf>,
    },
    /// Delete a saved notebook (by id or exact name).
    Delete {
        /// Notebook id or exact name.
        notebook: String,
        #[arg(long)]
        db: Option<PathBuf>,
    },
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum ExportFormat {
    Html,
    Markdown,
    Json,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum IssueTargetArg {
    #[value(name = "github")]
    GitHub,
    #[value(name = "gitlab")]
    GitLab,
    #[value(name = "jira")]
    Jira,
}

impl From<IssueTargetArg> for diag_issue::IssueTarget {
    fn from(value: IssueTargetArg) -> Self {
        match value {
            IssueTargetArg::GitHub => Self::GitHub,
            IssueTargetArg::GitLab => Self::GitLab,
            IssueTargetArg::Jira => Self::Jira,
        }
    }
}

/// Connection options shared by every `diag-harbor center` subcommand.
#[derive(clap::Args, Debug)]
struct CenterConnArgs {
    /// Center base URL, e.g. http://127.0.0.1:8787. Defaults to $DIAGHARBOR_CENTER_URL.
    #[arg(long, value_name = "URL")]
    server: Option<String>,
    /// Environment variable holding the bearer token (default: DIAGHARBOR_CENTER_TOKEN).
    #[arg(long, value_name = "VAR")]
    token_env: Option<String>,
}

#[derive(Subcommand, Debug)]
enum CenterCommand {
    /// Check that a diagnostic center is reachable.
    Health {
        #[command(flatten)]
        conn: CenterConnArgs,
    },
    /// Show the authenticated center user and role.
    Whoami {
        #[command(flatten)]
        conn: CenterConnArgs,
    },
    /// Upload a bundle archive to the center.
    Push {
        /// Bundle archive to upload (ZIP, 7z, TAR, TAR.GZ or TAR.XZ).
        bundle: PathBuf,
        /// Name stored with the bundle. Defaults to the file name.
        #[arg(long)]
        name: Option<String>,
        #[command(flatten)]
        conn: CenterConnArgs,
    },
    /// List bundles stored on the center.
    List {
        #[command(flatten)]
        conn: CenterConnArgs,
    },
    /// Show one bundle record.
    Show {
        /// Bundle id (for example bnd-0123456789abcdef).
        id: String,
        #[command(flatten)]
        conn: CenterConnArgs,
    },
    /// Render a stored bundle as an HTML, Markdown or JSON report.
    Report {
        /// Bundle id (for example bnd-0123456789abcdef).
        id: String,
        /// Report format: html, markdown or json.
        #[arg(long, value_enum, default_value_t = ExportFormat::Html)]
        format: ExportFormat,
        /// Disable the default redaction pass.
        #[arg(long)]
        no_redact: bool,
        /// Write the report to this file instead of stdout. Refuses to overwrite unless --force is given.
        #[arg(long, short)]
        output: Option<PathBuf>,
        /// Allow replacing an existing --output file.
        #[arg(long)]
        force: bool,
        #[command(flatten)]
        conn: CenterConnArgs,
    },
    /// Show the merged timeline of a stored bundle.
    Timeline {
        /// Bundle id (for example bnd-0123456789abcdef).
        id: String,
        /// Maximum number of timeline entries.
        #[arg(long, default_value_t = 200)]
        limit: usize,
        #[command(flatten)]
        conn: CenterConnArgs,
    },
    /// Search file contents of a stored bundle.
    Search {
        /// Bundle id (for example bnd-0123456789abcdef).
        id: String,
        /// Search query (literal, or regex with --regex).
        query: String,
        /// Treat the query as a regular expression.
        #[arg(long)]
        regex: bool,
        /// Maximum number of hits.
        #[arg(long, default_value_t = 200)]
        limit: usize,
        #[command(flatten)]
        conn: CenterConnArgs,
    },
    /// Merge several stored bundles for cross-host fault analysis.
    Analyze {
        /// Bundle ids to analyze together.
        #[arg(required = true)]
        ids: Vec<String>,
        #[command(flatten)]
        conn: CenterConnArgs,
    },
    /// Download a stored bundle archive.
    Download {
        /// Bundle id (for example bnd-0123456789abcdef).
        id: String,
        /// Output file. Refuses to overwrite unless --force is given.
        #[arg(long, short)]
        output: PathBuf,
        /// Allow replacing an existing --output file.
        #[arg(long)]
        force: bool,
        #[command(flatten)]
        conn: CenterConnArgs,
    },
    /// Delete a stored bundle.
    Delete {
        /// Bundle id (for example bnd-0123456789abcdef).
        id: String,
        #[command(flatten)]
        conn: CenterConnArgs,
    },
    /// List center users (admin only).
    Users {
        #[command(flatten)]
        conn: CenterConnArgs,
    },
    /// Create a center user and print its token once (admin only).
    UserAdd {
        /// User name.
        name: String,
        /// User role: admin, member or viewer.
        #[arg(long, value_enum, default_value_t = CenterRoleArg::Member)]
        role: CenterRoleArg,
        #[command(flatten)]
        conn: CenterConnArgs,
    },
    /// Delete a center user (admin only).
    UserDelete {
        /// User name.
        name: String,
        #[command(flatten)]
        conn: CenterConnArgs,
    },
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum CenterRoleArg {
    #[value(name = "admin")]
    Admin,
    #[value(name = "member")]
    Member,
    #[value(name = "viewer")]
    Viewer,
}

impl From<CenterRoleArg> for diag_center::Role {
    fn from(value: CenterRoleArg) -> Self {
        match value {
            CenterRoleArg::Admin => Self::Admin,
            CenterRoleArg::Member => Self::Member,
            CenterRoleArg::Viewer => Self::Viewer,
        }
    }
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum ExportTemplate {
    Standard,
    Executive,
    Minimal,
}

impl ExportTemplate {
    fn to_template(self) -> ReportTemplate {
        match self {
            Self::Standard => ReportTemplate::Standard,
            Self::Executive => ReportTemplate::Executive,
            Self::Minimal => ReportTemplate::Minimal,
        }
    }
}

fn log(cli_verbose: u8, level: u8, msg: &str) {
    if cli_verbose >= level {
        eprintln!("[diag-harbor] {msg}");
    }
}

fn print_json<T: serde::Serialize>(value: &T) -> DiagResult<()> {
    let s = serde_json::to_string_pretty(value).map_err(|e| {
        DiagError::Other(text::tf(
            "failed to serialize JSON output: {e}",
            &[("e", &e.to_string())],
        ))
    })?;
    println!("{s}");
    Ok(())
}

fn print_text(text: &str) -> DiagResult<()> {
    let stdout = std::io::stdout();
    let mut lock = stdout.lock();
    lock.write_all(text.as_bytes())?;
    if !text.ends_with('\n') {
        lock.write_all(b"\n")?;
    }
    lock.flush()?;
    Ok(())
}

fn import_with_logging(
    path: &Path,
    verbose: u8,
    registry: &AdapterRegistry,
) -> DiagResult<DiagnosticBundle> {
    let options = ImportOptions {
        archive: archive_options(ArchiveLimits::default()),
        ..ImportOptions::default()
    };
    import_bundle_with_registry(path, &options, registry, |p: ImportProgress| {
        let message = text::lt(&p.message);
        log(
            verbose,
            1,
            &format!("{:>3}% [{}] {}", p.percent, p.stage.as_str(), message),
        );
    })
}

fn cmd_inspect(
    bundle_path: &Path,
    json: bool,
    verbose: u8,
    registry: &AdapterRegistry,
) -> DiagResult<i32> {
    let bundle = import_with_logging(bundle_path, verbose, registry)?;
    if json {
        let value = serde_json::json!({
            "summary": bundle.summary(),
            "bundle": bundle,
        });
        print_json(&value)?;
        return Ok(0);
    }
    let mut s = bundle.summary();
    diag_core::i18n::localize_summary_derived(text::lang(), &mut s);
    let adapter_name = diag_core::i18n::localize_adapter_name(text::lang(), &s.adapter_name);
    println!(
        "{}",
        tf(
            "{app} {version} — bundle inspection",
            &[("app", APP_NAME), ("version", APP_VERSION)]
        )
    );
    println!("{}", tf("Bundle ID      : {v}", &[("v", &s.bundle_id)]));
    println!("{}", tf("Title          : {v}", &[("v", &s.title)]));
    println!(
        "{}",
        tf(
            "Adapter        : {name} ({id}) v{version}",
            &[
                ("name", &adapter_name),
                ("id", &s.adapter_id),
                ("version", &s.adapter_version)
            ]
        )
    );
    println!("{}", tf("Format         : {v}", &[("v", &s.format)]));
    println!(
        "{}",
        tf("Source file    : {v}", &[("v", &s.source_file_name)])
    );
    println!(
        "{}",
        tf(
            "Source SHA-256 : {v}",
            &[(
                "v",
                s.source_sha256.as_deref().unwrap_or(&t("not computed"))
            )]
        )
    );
    println!(
        "{}",
        tf(
            "Parse status   : {v}",
            &[("v", &t(&format!("{:?}", s.parse_status)))]
        )
    );
    println!(
        "{}",
        tf(
            "Authenticity   : {v} (integrity is not authenticity)",
            &[("v", &t(&format!("{:?}", s.authenticity)))]
        )
    );
    let unknown = t("unknown");
    println!(
        "{}",
        tf(
            "Host / OS      : {host} / {os}",
            &[
                ("host", s.hostname.as_deref().unwrap_or(&unknown)),
                ("os", s.os.as_deref().unwrap_or(&unknown))
            ]
        )
    );
    println!(
        "{}",
        tf(
            "Entries        : {count} ({bytes} uncompressed bytes)",
            &[
                ("count", &s.file_count.to_string()),
                ("bytes", &s.total_uncompressed_bytes.to_string())
            ]
        )
    );
    println!(
        "{}",
        tf(
            "Logs / events  : {logs} log sources / {events} events ({errors} errors, {warnings} warnings, {undated} undated)",
            &[
                ("logs", &s.log_count.to_string()),
                ("events", &s.event_count.to_string()),
                ("errors", &s.error_count.to_string()),
                ("warnings", &s.warning_count.to_string()),
                ("undated", &s.undated_event_count.to_string())
            ]
        )
    );
    println!(
        "{}",
        tf(
            "Structured     : {packages} packages, {services} services, {containers} containers",
            &[
                ("packages", &s.package_count.to_string()),
                ("services", &s.service_count.to_string()),
                ("containers", &s.container_count.to_string())
            ]
        )
    );
    println!(
        "{}",
        tf(
            "Findings       : {count} ({critical} critical)",
            &[
                ("count", &s.finding_count.to_string()),
                ("critical", &s.critical_finding_count.to_string())
            ]
        )
    );
    if !bundle.findings.is_empty() {
        println!("\n{}", t("Findings:"));
        for f in &bundle.findings {
            let f = diag_core::i18n::localize_finding(text::lang(), f);
            println!(
                "{}",
                tf(
                    "  [{rule}] {severity} ({trust}, {category}): {title}",
                    &[
                        ("rule", &f.rule_id),
                        ("severity", &t(f.severity.as_str())),
                        ("trust", &t(&format!("{:?}", f.trust_state))),
                        ("category", &t(&f.category)),
                        ("title", &f.title)
                    ]
                )
            );
        }
    }
    if !s.limitations.is_empty() {
        println!("\n{}", t("Limitations:"));
        for l in &s.limitations {
            println!("  - {l}");
        }
    }
    Ok(0)
}

fn cmd_files(
    bundle_path: &Path,
    json: bool,
    path_filter: Option<&str>,
    category: Option<&str>,
    limit: usize,
    verbose: u8,
    registry: &AdapterRegistry,
) -> DiagResult<i32> {
    let bundle = import_with_logging(bundle_path, verbose, registry)?;
    let category = match category {
        Some(c) => Some(
            FileCategory::all()
                .into_iter()
                .find(|x| x.as_str().eq_ignore_ascii_case(c))
                .ok_or_else(|| {
                    DiagError::Parse(tf(
                        "unknown file category '{c}' (valid: log, config, json, yaml, toml, env, text, binary, command_output, package_list, service_status, manifest, nested_archive, other)",
                        &[("c", c)],
                    ))
                })?,
        ),
        None => None,
    };
    let needle = path_filter.map(|s| s.to_ascii_lowercase());
    let filtered: Vec<_> = bundle
        .files
        .iter()
        .filter(|f| {
            needle
                .as_ref()
                .map(|n| f.path.to_ascii_lowercase().contains(n))
                .unwrap_or(true)
        })
        .filter(|f| category.map(|c| f.category == c).unwrap_or(true))
        .collect();
    let total = filtered.len();
    let shown: Vec<_> = filtered.into_iter().take(limit).collect();
    if json {
        let value = serde_json::json!({
            "bundle_id": bundle.metadata.bundle_id,
            "total": total,
            "shown": shown.len(),
            "files": shown,
        });
        print_json(&value)?;
        return Ok(0);
    }
    for f in &shown {
        println!(
            "{:>10}  {:<14}  {:<8}  {}",
            f.size,
            f.category.as_str(),
            format!("{:?}", f.parse_status).to_lowercase(),
            f.path
        );
    }
    if total > shown.len() {
        eprintln!(
            "{}",
            tf(
                "Showing {shown} of {total} files.",
                &[
                    ("shown", &shown.len().to_string()),
                    ("total", &total.to_string())
                ]
            )
        );
    }
    Ok(0)
}

#[allow(clippy::too_many_arguments)]
fn cmd_search(
    bundle_path: &Path,
    query: &str,
    regex: bool,
    case_sensitive: bool,
    context: usize,
    max_hits: usize,
    path_filter: Option<&str>,
    extensions: &[String],
    json: bool,
    verbose: u8,
) -> DiagResult<i32> {
    log(
        verbose,
        1,
        &tf(
            "Opening {path} for streaming search",
            &[("path", &bundle_path.display().to_string())],
        ),
    );
    let reader = open_archive(bundle_path)?;
    let options = SearchOptions {
        case_sensitive,
        regex,
        max_hits,
        context_lines: context,
        path_filter: path_filter.map(str::to_string),
        extensions: extensions
            .iter()
            .map(|e| {
                let e = e.to_ascii_lowercase();
                if e.starts_with('.') {
                    e
                } else {
                    format!(".{e}")
                }
            })
            .collect(),
    };
    let result = search_reader(reader.as_ref(), query, &options)?;
    if json {
        print_json(&result)?;
        return Ok(0);
    }
    for hit in &result.hits {
        for line in &hit.context_before {
            println!("  | {line}");
        }
        println!(
            "{}:{}:{}: {}",
            hit.path, hit.line, hit.column, hit.line_text
        );
        for line in &hit.context_after {
            println!("  | {line}");
        }
    }
    let truncated = if result.truncated {
        t(" (truncated)")
    } else {
        String::new()
    };
    eprintln!(
        "{}",
        tf(
            "{hits} hit(s){truncated} · {scanned} file(s) scanned · {binary} binary skipped · {filtered} filtered out",
            &[
                ("hits", &result.hits.len().to_string()),
                ("truncated", &truncated),
                ("scanned", &result.files_scanned.to_string()),
                ("binary", &result.files_skipped_binary.to_string()),
                ("filtered", &result.files_skipped_filter.to_string())
            ]
        )
    );
    Ok(0)
}

fn parse_utc(s: &str) -> DiagResult<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(s)
        .map(|t| t.with_timezone(&Utc))
        .map_err(|e| {
            DiagError::Parse(tf(
                "invalid RFC 3339 timestamp '{s}': {e}",
                &[("s", s), ("e", &e.to_string())],
            ))
        })
}

#[allow(clippy::too_many_arguments)]
fn cmd_timeline(
    bundle_path: &Path,
    from: Option<&str>,
    to: Option<&str>,
    kinds: &[String],
    severities: &[String],
    source: Option<&str>,
    text: Option<&str>,
    limit: usize,
    json: bool,
    verbose: u8,
    registry: &AdapterRegistry,
) -> DiagResult<i32> {
    let bundle = import_with_logging(bundle_path, verbose, registry)?;
    let from = from.map(parse_utc).transpose()?;
    let to = to.map(parse_utc).transpose()?;
    if let (Some(f), Some(t)) = (from, to) {
        if f > t {
            return Err(DiagError::Parse(text::t(
                "--from must not be later than --to",
            )));
        }
    }
    let mut kind_filter = Vec::new();
    for k in kinds {
        let found = EventKind::ALL
            .into_iter()
            .find(|x| x.as_str().eq_ignore_ascii_case(k.trim()))
            .ok_or_else(|| DiagError::Parse(tf("unknown event kind '{k}'", &[("k", k)])))?;
        kind_filter.push(found);
    }
    let mut sev_filter = Vec::new();
    for s in severities {
        let found = match s.trim().to_ascii_lowercase().as_str() {
            "critical" => Severity::Critical,
            "error" => Severity::Error,
            "warning" => Severity::Warning,
            "info" => Severity::Info,
            "debug" => Severity::Debug,
            "unknown" => Severity::Unknown,
            other => {
                return Err(DiagError::Parse(tf(
                    "unknown severity '{other}'",
                    &[("other", other)],
                )))
            }
        };
        sev_filter.push(found);
    }
    let query = TimelineQuery {
        from,
        to,
        kinds: kind_filter,
        severities: sev_filter,
        source_filter: source.map(str::to_string),
        text_filter: text.map(str::to_string),
        max_events: limit.clamp(1, 100_000),
    };
    let timeline = build_timeline(&bundle.events, &query);
    if json {
        print_json(&timeline)?;
        return Ok(0);
    }
    let undated_label = t("undated");
    for e in &timeline.entries {
        let ts = e
            .timestamp_utc
            .map(|t| t.format("%Y-%m-%dT%H:%M:%S%.3fZ").to_string())
            .unwrap_or_else(|| undated_label.clone());
        let loc = match e.evidence.line {
            Some(l) => format!("{}:{}", e.evidence.source_path, l),
            None => e.evidence.source_path.clone(),
        };
        println!(
            "{ts}  {:<8} {:<8} {:<8} {}  [{}]",
            t(e.severity.as_str()),
            t(e.kind.as_str()),
            format!("{:?}", e.timezone).to_lowercase(),
            lt(&e.message),
            loc
        );
    }
    if !timeline.undated.is_empty() {
        println!(
            "\n{}",
            t("\nUndated events (no explicit timezone; NOT placed on the UTC axis):")
                .trim_start_matches('\n')
        );
        for e in &timeline.undated {
            let raw = e
                .timestamp_raw
                .as_deref()
                .map(|r| r.to_string())
                .unwrap_or_else(|| t("no timestamp"));
            println!(
                "  raw=\"{raw}\"  {:<8} {:<8} {}  [{}]",
                t(e.severity.as_str()),
                t(e.kind.as_str()),
                lt(&e.message),
                e.evidence.source_path
            );
        }
    }
    let truncated = if timeline.truncated {
        t("; output truncated")
    } else {
        String::new()
    };
    eprintln!(
        "{}",
        tf(
            "{shown} dated event(s) shown of {matched} matched; {undated} undated matched{truncated}",
            &[
                ("shown", &timeline.entries.len().to_string()),
                ("matched", &timeline.matched_dated.to_string()),
                ("undated", &timeline.matched_undated.to_string()),
                ("truncated", &truncated)
            ]
        )
    );
    Ok(0)
}

fn cmd_diff(
    before: &Path,
    after: &Path,
    no_text: bool,
    json: bool,
    verbose: u8,
    registry: &AdapterRegistry,
) -> DiagResult<i32> {
    log(verbose, 1, &t("Importing 'before' bundle"));
    let b_bundle = import_with_logging(before, verbose, registry)?;
    log(verbose, 1, &t("Importing 'after' bundle"));
    let a_bundle = import_with_logging(after, verbose, registry)?;
    let b_reader = open_archive(before)?;
    let a_reader = open_archive(after)?;
    let mut options = diag_diff::DiffOptions::default();
    if no_text {
        options.max_text_file_bytes = 0;
    }
    let diff = diag_diff::diff_bundles_with_options(
        &b_bundle,
        b_reader.as_ref(),
        &a_bundle,
        a_reader.as_ref(),
        &options,
    )?;
    if json {
        print_json(&diff)?;
        return Ok(0);
    }
    let s = &diff.summary;
    println!("{}", t("Bundle diff"));
    println!(
        "{}",
        tf(
            "  before: {title} ({id})",
            &[("title", &diff.before_title), ("id", &diff.before_id)]
        )
    );
    println!(
        "{}",
        tf(
            "  after : {title} ({id})",
            &[("title", &diff.after_title), ("id", &diff.after_id)]
        )
    );
    println!(
        "{}",
        tf(
            "  files : {added} added, {removed} removed, {modified} modified, {unchanged} unchanged, {unknown} unknown",
            &[
                ("added", &s.files_added.to_string()),
                ("removed", &s.files_removed.to_string()),
                ("modified", &s.files_modified.to_string()),
                ("unchanged", &s.files_unchanged.to_string()),
                ("unknown", &s.files_unknown.to_string())
            ]
        )
    );
    println!(
        "{}",
        tf(
            "  packages: {pa} added, {pr} removed, {pm} modified · services changed: {sc} · containers changed: {cc}",
            &[
                ("pa", &s.packages_added.to_string()),
                ("pr", &s.packages_removed.to_string()),
                ("pm", &s.packages_modified.to_string()),
                ("sc", &s.services_changed.to_string()),
                ("cc", &s.containers_changed.to_string())
            ]
        )
    );
    println!(
        "{}",
        tf(
            "  runtime changed: {r} · network changed: {n} · system fields changed: {s}",
            &[
                ("r", &s.runtime_changed.to_string()),
                ("n", &s.network_changed.to_string()),
                ("s", &s.system_changed.to_string())
            ]
        )
    );
    println!(
        "{}",
        tf(
            "  events: {eb} -> {ea} ({ed}) · errors: {erb} -> {era} ({erd}) · warnings: {wb} -> {wa} ({wd})",
            &[
                ("eb", &diff.event_counts.before.to_string()),
                ("ea", &diff.event_counts.after.to_string()),
                ("ed", &format!("{:+}", diff.event_counts.delta)),
                ("erb", &diff.error_counts.before.to_string()),
                ("era", &diff.error_counts.after.to_string()),
                ("erd", &format!("{:+}", diff.error_counts.delta)),
                ("wb", &diff.warning_counts.before.to_string()),
                ("wa", &diff.warning_counts.after.to_string()),
                ("wd", &format!("{:+}", diff.warning_counts.delta))
            ]
        )
    );
    println!(
        "{}",
        tf(
            "  text: +{add} / -{del} lines across {files} file(s)",
            &[
                ("add", &s.line_additions.to_string()),
                ("del", &s.line_deletions.to_string()),
                ("files", &s.text_files_diffed.to_string())
            ]
        )
    );
    for f in &diff.files {
        if f.change != diag_diff::DiffType::Unchanged {
            println!("  {:<8} {}", f.change.as_str().to_ascii_uppercase(), f.path);
        }
    }
    Ok(0)
}

#[allow(clippy::too_many_arguments)]
fn cmd_nested(
    bundle_path: &Path,
    entry: Option<&str>,
    file: Option<&str>,
    max_bytes: usize,
    max_depth: u8,
    max_total_bytes: u64,
    json: bool,
    verbose: u8,
    registry: &AdapterRegistry,
) -> DiagResult<i32> {
    if file.is_some() && entry.is_none() {
        return Err(DiagError::Parse(t(
            "--file requires a nested archive entry path",
        )));
    }
    let bundle = import_with_logging(bundle_path, verbose, registry)?;
    let reader = open_archive(bundle_path)?;

    let Some(entry_path) = entry else {
        let candidates: Vec<&diag_archive::ArchiveEntry> = reader
            .entries()
            .iter()
            .filter(|e| e.is_nested_archive)
            .collect();
        if json {
            let value = serde_json::json!({
                "bundle_id": bundle.metadata.bundle_id,
                "bundle_title": bundle.metadata.title,
                "nested_archives": candidates,
                "note": "Nested archives are listed by name only and are never auto-expanded. Pass an entry path to inspect one.",
            });
            print_json(&value)?;
        } else if candidates.is_empty() {
            println!("{}", t("No entries look like nested archives."));
        } else {
            println!(
                "{}",
                tf(
                    "Nested archive candidates in {title} ({count}):",
                    &[
                        ("title", &bundle.metadata.title),
                        ("count", &candidates.len().to_string())
                    ]
                )
            );
            for e in &candidates {
                println!("  {:<10} {:>12}  {}", e.kind.as_str(), e.size, e.path);
            }
            println!(
                "{}",
                t("\nNested archives are never auto-expanded. Run `nested <bundle> <entry>` to inspect one in memory.")
            );
        }
        return Ok(0);
    };

    let mut limits = ArchiveLimits::default();
    limits.max_nested_depth = max_depth.clamp(1, 4);
    limits.max_total_uncompressed = max_total_bytes.clamp(1, 2 * 1024 * 1024 * 1024);
    limits.max_entry_size = limits.max_entry_size.min(limits.max_total_uncompressed);
    let options = archive_options(limits.clone());
    let nested = open_nested_entry(reader.as_ref(), entry_path, &options)?;
    let total: u64 = nested
        .entries()
        .iter()
        .filter(|e| e.kind == diag_archive::EntryKind::File)
        .map(|e| e.size)
        .sum();

    let preview = match file {
        Some(file_path) => {
            let nested_entry = nested
                .entry(file_path)
                .ok_or_else(|| DiagError::EntryNotFound(file_path.to_string()))?;
            let want = max_bytes.clamp(1, MAX_RANGE_LENGTH);
            let data = nested.read_range(file_path, 0, want)?;
            let returned = data.len();
            let valid_utf8 = std::str::from_utf8(&data).is_ok();
            let text = String::from_utf8_lossy(&data).into_owned();
            Some((
                file_path.to_string(),
                nested_entry.size,
                returned,
                nested_entry.size > returned as u64,
                valid_utf8,
                text,
            ))
        }
        None => None,
    };

    if json {
        let mut_value = &mut serde_json::json!({
            "bundle_id": bundle.metadata.bundle_id,
            "entry": entry_path,
            "format": nested.format().as_str(),
            "depth": nested.nested_depth(),
            "entry_count": nested.entries().len(),
            "total_uncompressed_bytes": total,
            "entries": nested.entries(),
            "limits": {
                "max_nested_depth": limits.max_nested_depth,
                "max_total_uncompressed": limits.max_total_uncompressed,
                "max_entry_size": limits.max_entry_size,
            },
            "note": "Nested archive opened in memory only; nothing was extracted to disk.",
        });
        if let Some((path, size, returned, truncated, valid_utf8, text)) = &preview {
            mut_value["file"] = serde_json::json!({
                "path": path,
                "size": size,
                "returned_bytes": returned,
                "truncated": truncated,
                "valid_utf8": valid_utf8,
                "text": text,
            });
        }
        print_json(mut_value)?;
        return Ok(0);
    }

    println!(
        "{}",
        tf(
            "Nested archive: {entry} ({format}, depth {depth})",
            &[
                ("entry", entry_path),
                ("format", nested.format().as_str()),
                ("depth", &nested.nested_depth().to_string())
            ]
        )
    );
    println!(
        "{}",
        tf(
            "  entries: {count} ({bytes} uncompressed bytes)",
            &[
                ("count", &nested.entries().len().to_string()),
                ("bytes", &total.to_string())
            ]
        )
    );
    println!(
        "{}",
        tf(
            "  limits : depth <= {depth}, total <= {total} bytes, entry <= {entry} bytes",
            &[
                ("depth", &limits.max_nested_depth.to_string()),
                ("total", &limits.max_total_uncompressed.to_string()),
                ("entry", &limits.max_entry_size.to_string())
            ]
        )
    );
    for e in nested.entries() {
        println!("  {:<10} {:>12}  {}", e.kind.as_str(), e.size, e.path);
    }
    if let Some((path, size, returned, truncated, valid_utf8, text)) = preview {
        let truncated_text = if truncated {
            t(", truncated")
        } else {
            String::new()
        };
        let utf8_text = if valid_utf8 {
            String::new()
        } else {
            t(", not valid UTF-8 (lossy)")
        };
        println!(
            "{}",
            tf(
                "\nFile: {path} ({size} bytes, showing {returned} bytes{truncated}{utf8})",
                &[
                    ("path", &path),
                    ("size", &size.to_string()),
                    ("returned", &returned.to_string()),
                    ("truncated", &truncated_text),
                    ("utf8", &utf8_text)
                ]
            )
        );
        println!("{text}");
    }
    println!(
        "{}",
        t("\nNested archive opened in memory only; nothing was extracted to disk.")
    );
    Ok(0)
}

fn parse_duration_seconds(raw: &str) -> DiagResult<u64> {
    let text = raw.trim().to_ascii_lowercase();
    if text.is_empty() {
        return Err(DiagError::Parse(t("empty duration")));
    }
    if text.ends_with("ms") {
        return Err(DiagError::Parse(t(
            "millisecond windows are not supported; use seconds (s), minutes (m) or hours (h)",
        )));
    }
    let (digits, multiplier) = if let Some(v) = text.strip_suffix('s') {
        (v, 1u64)
    } else if let Some(v) = text.strip_suffix('m') {
        (v, 60u64)
    } else if let Some(v) = text.strip_suffix('h') {
        (v, 3600u64)
    } else {
        (text.as_str(), 1u64)
    };
    let value: u64 = digits.trim().parse().map_err(|_| {
        DiagError::Parse(tf(
            "invalid duration '{raw}' (examples: 30s, 5m, 1h, 0s)",
            &[("raw", raw)],
        ))
    })?;
    value
        .checked_mul(multiplier)
        .ok_or_else(|| DiagError::Parse(tf("duration '{raw}' is too large", &[("raw", raw)])))
}

fn format_merged_event_line(item: &MergedEvent) -> String {
    let time = item
        .event
        .timestamp_utc
        .map(|t| t.format("%Y-%m-%dT%H:%M:%SZ").to_string())
        .unwrap_or_else(|| t("undated").to_string());
    let location = match item.event.evidence.line {
        Some(line) => format!("{}:{}", item.event.evidence.source_path, line),
        None => item.event.evidence.source_path.clone(),
    };
    format!(
        "{} [{}] {:<8} {} ({})",
        time,
        item.host,
        t(item.event.severity.as_str()),
        item.event.message,
        location
    )
}

fn cmd_merge(
    bundle_paths: &[PathBuf],
    labels: &[String],
    window: &str,
    limit: usize,
    json: bool,
    verbose: u8,
    registry: &AdapterRegistry,
) -> DiagResult<i32> {
    if !labels.is_empty() && labels.len() != bundle_paths.len() {
        return Err(DiagError::Parse(tf(
            "{n} --label value(s) supplied for {m} bundle(s); labels must match bundles in order",
            &[
                ("n", &labels.len().to_string()),
                ("m", &bundle_paths.len().to_string()),
            ],
        )));
    }
    let window_seconds = parse_duration_seconds(window)?;
    let mut imported = Vec::with_capacity(bundle_paths.len());
    for path in bundle_paths {
        imported.push(import_with_logging(path, verbose, registry)?);
    }
    let label_options: Vec<Option<String>> = if labels.is_empty() {
        vec![None; imported.len()]
    } else {
        labels.iter().cloned().map(Some).collect()
    };
    let options = MergeOptions {
        window_seconds,
        max_events: limit.clamp(1, 100_000),
    };
    let merged = merge_bundles(&imported, &label_options, &options);
    if json {
        print_json(&merged)?;
        return Ok(0);
    }
    print_merged_text(&merged);
    Ok(0)
}

fn print_merged_text(merged: &MergedTimeline) {
    let unknown = t("unknown");
    let truncated_flag = if merged.truncated {
        t(" [truncated]")
    } else {
        String::new()
    };
    let capped_flag = if merged.clusters_truncated {
        t(" [capped]")
    } else {
        String::new()
    };
    println!("{}", t("Cross-host merged view"));
    println!(
        "{}",
        tf(
            "  bundles   : {n}",
            &[("n", &merged.hosts.len().to_string())]
        )
    );
    println!(
        "{}",
        tf(
            "  events    : {dated} dated ({shown} shown), {undated} undated ({undated_shown} shown){truncated}",
            &[
                ("dated", &merged.matched_dated.to_string()),
                ("shown", &merged.entries.len().to_string()),
                ("undated", &merged.matched_undated.to_string()),
                ("undated_shown", &merged.undated.len().to_string()),
                ("truncated", &truncated_flag)
            ]
        )
    );
    println!(
        "{}",
        tf(
            "  findings  : {n}",
            &[("n", &merged.findings.len().to_string())]
        )
    );
    println!(
        "{}",
        tf(
            "  clusters  : {n} (window {window}s){capped}",
            &[
                ("n", &merged.clusters.len().to_string()),
                ("window", &merged.options.window_seconds.to_string()),
                ("capped", &capped_flag)
            ]
        )
    );

    println!("\n{}", t("\nHosts:").trim_start_matches('\n'));
    for host in &merged.hosts {
        println!(
            "{}",
            tf(
                "  - {label} [{id}] hostname={hostname} os={os} dated={dated} undated={undated} findings={findings}",
                &[
                    ("label", &host.label),
                    ("id", &host.bundle_id),
                    ("hostname", host.hostname.as_deref().unwrap_or(&unknown)),
                    ("os", host.os.as_deref().unwrap_or(&unknown)),
                    ("dated", &host.dated_event_count.to_string()),
                    ("undated", &host.undated_event_count.to_string()),
                    ("findings", &host.finding_count.to_string())
                ]
            )
        );
    }

    if !merged.findings.is_empty() {
        println!(
            "\n{}",
            t("\nFindings (most severe first):").trim_start_matches('\n')
        );
        for item in &merged.findings {
            let finding = diag_core::i18n::localize_finding(text::lang(), &item.finding);
            println!(
                "{}",
                tf(
                    "  - [{severity}] {host} {rule}: {title} (inferred by rule)",
                    &[
                        ("severity", &t(finding.severity.as_str())),
                        ("host", &item.host),
                        ("rule", &finding.rule_id),
                        ("title", &finding.title)
                    ]
                )
            );
        }
    }

    if !merged.clusters.is_empty() {
        println!(
            "\n{}",
            tf(
                "\nCorrelation clusters (window {window}s):",
                &[("window", &merged.options.window_seconds.to_string())]
            )
            .trim_start_matches('\n')
        );
        for cluster in &merged.clusters {
            let cross = if cluster.cross_host {
                t("  CROSS-HOST")
            } else {
                String::new()
            };
            println!(
                "{}",
                tf(
                    "  - {start} .. {end}  hosts: {hosts}  events: {count} ({errors} error, {warnings} warning){cross}",
                    &[
                        ("start", &cluster.start.format("%Y-%m-%dT%H:%M:%SZ").to_string()),
                        ("end", &cluster.end.format("%Y-%m-%dT%H:%M:%SZ").to_string()),
                        ("hosts", &cluster.hosts.join(", ")),
                        ("count", &cluster.event_count.to_string()),
                        ("errors", &cluster.error_count.to_string()),
                        ("warnings", &cluster.warning_count.to_string()),
                        ("cross", &cross)
                    ]
                )
            );
            for sample in &cluster.sample_events {
                println!("      {}", format_merged_event_line(sample));
            }
        }
    }

    const TEXT_EVENT_LIMIT: usize = 200;
    println!(
        "\n{}",
        tf(
            "\nMerged timeline ({dated} dated event(s), showing up to {limit}):",
            &[
                ("dated", &merged.matched_dated.to_string()),
                ("limit", &TEXT_EVENT_LIMIT.to_string())
            ]
        )
        .trim_start_matches('\n')
    );
    for item in merged.entries.iter().take(TEXT_EVENT_LIMIT) {
        println!("  {}", format_merged_event_line(item));
    }
    if merged.entries.len() > TEXT_EVENT_LIMIT {
        println!(
            "{}",
            tf(
                "  ... {n} more dated event(s) omitted; use --json or raise --limit",
                &[("n", &(merged.entries.len() - TEXT_EVENT_LIMIT).to_string())]
            )
        );
    }

    if !merged.undated.is_empty() {
        println!(
            "\n{}",
            tf(
                "\nUndated events ({n}; not placed on the UTC axis):",
                &[("n", &merged.undated.len().to_string())]
            )
            .trim_start_matches('\n')
        );
        for item in merged.undated.iter().take(TEXT_EVENT_LIMIT) {
            println!("  {}", format_merged_event_line(item));
        }
        if merged.undated.len() > TEXT_EVENT_LIMIT {
            println!(
                "{}",
                tf(
                    "  ... {n} more undated event(s) omitted; use --json or raise --limit",
                    &[("n", &(merged.undated.len() - TEXT_EVENT_LIMIT).to_string())]
                )
            );
        }
    }

    if !merged.notes.is_empty() {
        println!("\n{}", t("\nNotes:").trim_start_matches('\n'));
        for note in &merged.notes {
            println!("  - {}", lt(note));
        }
    }
}

fn parse_kinds(kinds: &[String]) -> DiagResult<Vec<EventKind>> {
    let mut out = Vec::new();
    for k in kinds {
        let found = EventKind::ALL
            .into_iter()
            .find(|x| x.as_str().eq_ignore_ascii_case(k.trim()))
            .ok_or_else(|| DiagError::Parse(tf("unknown event kind '{k}'", &[("k", k)])))?;
        out.push(found);
    }
    Ok(out)
}

fn parse_severities(severities: &[String]) -> DiagResult<Vec<Severity>> {
    let mut out = Vec::new();
    for s in severities {
        let found = match s.trim().to_ascii_lowercase().as_str() {
            "critical" => Severity::Critical,
            "error" => Severity::Error,
            "warning" => Severity::Warning,
            "info" => Severity::Info,
            "debug" => Severity::Debug,
            "unknown" => Severity::Unknown,
            other => {
                return Err(DiagError::Parse(tf(
                    "unknown severity '{other}'",
                    &[("other", other)],
                )))
            }
        };
        out.push(found);
    }
    Ok(out)
}

fn default_db_path() -> PathBuf {
    if let Some(db) = std::env::var_os("DIAGHARBOR_DB").filter(|v| !v.is_empty()) {
        return PathBuf::from(db);
    }
    let identifier = "dev.diagharbor.workbench";
    #[cfg(target_os = "windows")]
    if let Some(appdata) = std::env::var_os("APPDATA") {
        return PathBuf::from(appdata)
            .join(identifier)
            .join("diagharbor.db");
    }
    #[cfg(target_os = "macos")]
    if let Some(home) = std::env::var_os("HOME") {
        return PathBuf::from(home)
            .join("Library")
            .join("Application Support")
            .join(identifier)
            .join("diagharbor.db");
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        if let Some(xdg) = std::env::var_os("XDG_DATA_HOME").filter(|v| !v.is_empty()) {
            return PathBuf::from(xdg).join(identifier).join("diagharbor.db");
        }
        if let Some(home) = std::env::var_os("HOME") {
            return PathBuf::from(home)
                .join(".local")
                .join("share")
                .join(identifier)
                .join("diagharbor.db");
        }
    }
    PathBuf::from(".diagharbor").join("diagharbor.db")
}

fn resolve_db_path(db: Option<&Path>) -> PathBuf {
    match db {
        Some(path) => path.to_path_buf(),
        None => default_db_path(),
    }
}

fn cmd_notebook(
    command: NotebookCommand,
    json: bool,
    verbose: u8,
    registry: &AdapterRegistry,
) -> DiagResult<i32> {
    match command {
        NotebookCommand::Add {
            name,
            description,
            search,
            regex,
            case_sensitive,
            search_path,
            extensions,
            kind,
            severity,
            text,
            source,
            min_finding_severity,
            finding_category,
            db,
        } => {
            let search_flags_used =
                regex || case_sensitive || search_path.is_some() || !extensions.is_empty();
            if search_flags_used && search.is_none() {
                return Err(DiagError::Parse(t(
                    "--regex, --case-sensitive, --search-path and --ext require --search",
                )));
            }
            let search_section = search.map(|query| NotebookSearch {
                query,
                regex,
                case_sensitive,
                path_filter: search_path,
                extensions,
            });
            let timeline_section =
                if kind.is_empty() && severity.is_empty() && text.is_none() && source.is_none() {
                    None
                } else {
                    Some(NotebookTimeline {
                        kinds: parse_kinds(&kind)?,
                        severities: parse_severities(&severity)?,
                        text,
                        source,
                    })
                };
            let findings_section = if min_finding_severity.is_none() && finding_category.is_none() {
                None
            } else {
                let min_severity = match min_finding_severity {
                    Some(raw) => Some(
                        parse_severities(&[raw])?
                            .into_iter()
                            .next()
                            .expect("one severity parsed"),
                    ),
                    None => None,
                };
                Some(NotebookFindings {
                    min_severity,
                    category: finding_category,
                })
            };
            let query = NotebookQuery {
                search: search_section,
                timeline: timeline_section,
                findings: findings_section,
            };
            query.validate()?;
            let db_path = resolve_db_path(db.as_deref());
            let store = Store::open(&db_path)?;
            let record = NotebookRecord::new(name, description.unwrap_or_default(), query);
            store.save_notebook(&record)?;
            if json {
                print_json(&record)?;
            } else {
                println!(
                    "{}",
                    tf(
                        "Notebook saved: {name} ({id})",
                        &[("name", &record.name), ("id", &record.id)]
                    )
                );
                println!(
                    "{}",
                    tf(
                        "  database: {path}",
                        &[("path", &db_path.display().to_string())]
                    )
                );
                println!(
                    "{}",
                    tf(
                        "  query   : {query}",
                        &[(
                            "query",
                            &serde_json::to_string(&record.query).unwrap_or_default()
                        )]
                    )
                );
            }
            Ok(0)
        }
        NotebookCommand::List { db } => {
            let db_path = resolve_db_path(db.as_deref());
            let store = Store::open(&db_path)?;
            let notebooks = store.list_notebooks()?;
            if json {
                print_json(&notebooks)?;
            } else if notebooks.is_empty() {
                println!(
                    "{}",
                    tf(
                        "No saved notebooks in {path}.",
                        &[("path", &db_path.display().to_string())]
                    )
                );
            } else {
                for n in &notebooks {
                    let desc = if n.description.is_empty() {
                        String::new()
                    } else {
                        format!(" — {}", n.description)
                    };
                    println!("{}  {}{}", n.id, n.name, desc);
                }
            }
            Ok(0)
        }
        NotebookCommand::Run {
            notebook,
            bundle,
            max_hits,
            max_events,
            db,
        } => {
            let db_path = resolve_db_path(db.as_deref());
            let store = Store::open(&db_path)?;
            let record = store.find_notebook(&notebook)?.ok_or_else(|| {
                DiagError::NotFound(tf("notebook not found: {name}", &[("name", &notebook)]))
            })?;
            let imported = import_with_logging(&bundle, verbose, registry)?;
            let reader = open_archive(&bundle)?;
            let result = run_notebook(
                &record.id,
                &record.name,
                &record.query,
                &imported,
                reader.as_ref(),
                &NotebookRunOptions {
                    max_hits,
                    max_events,
                },
            )?;
            if json {
                print_json(&result)?;
                return Ok(0);
            }
            println!(
                "{}",
                tf(
                    "Notebook: {name} ({id})",
                    &[("name", &record.name), ("id", &record.id)]
                )
            );
            println!(
                "{}",
                tf(
                    "Bundle  : {title} [{id}]",
                    &[("title", &result.bundle_title), ("id", &result.bundle_id)]
                )
            );
            if let Some(search) = &result.search {
                let truncated = if search.truncated {
                    t(" (truncated)")
                } else {
                    String::new()
                };
                println!(
                    "{}",
                    tf(
                        "Search  : \"{query}\" — {hits} hit(s), {scanned} file(s) scanned, {binary} skipped (binary), {filtered} skipped (filter){truncated}",
                        &[
                            ("query", &search.query),
                            ("hits", &search.hits.len().to_string()),
                            ("scanned", &search.files_scanned.to_string()),
                            ("binary", &search.files_skipped_binary.to_string()),
                            ("filtered", &search.files_skipped_filter.to_string()),
                            ("truncated", &truncated)
                        ]
                    )
                );
                for hit in &search.hits {
                    println!(
                        "  {}:{}:{}: {}",
                        hit.path, hit.line, hit.column, hit.line_text
                    );
                }
            }
            if let Some(timeline) = &result.timeline {
                let truncated = if timeline.truncated {
                    t(" [truncated]")
                } else {
                    String::new()
                };
                println!(
                    "{}",
                    tf(
                        "Timeline: {dated} dated ({shown} shown), {undated} undated{truncated}",
                        &[
                            ("dated", &timeline.matched_dated.to_string()),
                            ("shown", &timeline.entries.len().to_string()),
                            ("undated", &timeline.matched_undated.to_string()),
                            ("truncated", &truncated)
                        ]
                    )
                );
                for event in &timeline.entries {
                    let ts = event
                        .timestamp_utc
                        .map(|t| t.format("%Y-%m-%dT%H:%M:%SZ").to_string())
                        .unwrap_or_else(|| t("undated").to_string());
                    println!(
                        "  [{}] {:<8} {} ({})",
                        ts,
                        event.severity.as_str(),
                        event.message,
                        event.evidence.source_path
                    );
                }
                for event in &timeline.undated {
                    println!(
                        "{}",
                        tf(
                            "  [undated] {severity} {message} ({path})",
                            &[
                                ("severity", event.severity.as_str()),
                                ("message", &event.message),
                                ("path", &event.evidence.source_path)
                            ]
                        )
                    );
                }
            }
            if let Some(findings) = &result.findings {
                println!(
                    "{}",
                    tf("Findings: {n}", &[("n", &findings.len().to_string())])
                );
                for f in findings {
                    let f = diag_core::i18n::localize_finding(text::lang(), f);
                    println!(
                        "{}",
                        tf(
                            "  [{severity}] {rule}: {title} ({category}, {trust})",
                            &[
                                ("severity", &t(f.severity.as_str())),
                                ("rule", &f.rule_id),
                                ("title", &f.title),
                                ("category", &t(&f.category)),
                                ("trust", &t(&format!("{:?}", f.trust_state)))
                            ]
                        )
                    );
                }
            }
            if !result.notes.is_empty() {
                println!("{}", t("Notes:"));
                for note in &result.notes {
                    println!("  - {}", lt(note));
                }
            }
            Ok(0)
        }
        NotebookCommand::Delete { notebook, db } => {
            let db_path = resolve_db_path(db.as_deref());
            let store = Store::open(&db_path)?;
            let record = store.find_notebook(&notebook)?.ok_or_else(|| {
                DiagError::NotFound(tf("notebook not found: {name}", &[("name", &notebook)]))
            })?;
            store.delete_notebook(&record.id)?;
            if json {
                print_json(&serde_json::json!({
                    "deleted": true,
                    "id": record.id,
                    "name": record.name,
                }))?;
            } else {
                println!(
                    "{}",
                    tf(
                        "Deleted notebook: {name} ({id})",
                        &[("name", &record.name), ("id", &record.id)]
                    )
                );
            }
            Ok(0)
        }
    }
}

fn passphrase_from_env(var: &str) -> DiagResult<String> {
    let value = std::env::var(var).map_err(|_| {
        DiagError::Parse(tf(
            "environment variable '{var}' is not set; it must hold the signing key passphrase",
            &[("var", var)],
        ))
    })?;
    if value.is_empty() {
        return Err(DiagError::Parse(tf(
            "environment variable '{var}' is empty; it must hold the signing key passphrase",
            &[("var", var)],
        )));
    }
    Ok(value)
}

fn cmd_manifest(
    bundle_path: &Path,
    output: Option<&Path>,
    sign_key: Option<&Path>,
    signature_out: Option<&Path>,
    passphrase_env: Option<&str>,
    verbose: u8,
    registry: &AdapterRegistry,
) -> DiagResult<i32> {
    if sign_key.is_some() && output.is_none() {
        return Err(DiagError::Parse(t(
            "--sign-key requires --output so the exact signed manifest bytes are stored",
        )));
    }
    if signature_out.is_some() && sign_key.is_none() {
        return Err(DiagError::Parse(t("--signature-out requires --sign-key")));
    }
    if passphrase_env.is_some() && sign_key.is_none() {
        return Err(DiagError::Parse(t("--passphrase-env requires --sign-key")));
    }
    let bundle = import_with_logging(bundle_path, verbose, registry)?;
    let reader = open_archive(bundle_path)?;
    let manifest = generate_manifest(&bundle, reader.as_ref())?;
    if let Some(path) = output {
        if let Some(key_path) = sign_key {
            let signing_key = match passphrase_env {
                Some(var) => {
                    let passphrase = passphrase_from_env(var)?;
                    read_signing_key_file_with_passphrase(key_path, &passphrase)?
                }
                None => read_signing_key_file(key_path)?,
            };
            let bytes = manifest_file_bytes(&manifest)?;
            write_manifest_bytes(path, &bytes)?;
            let signature = sign_manifest_bytes(&bytes, &signing_key);
            let sig_path = match signature_out {
                Some(p) => p.to_path_buf(),
                None => {
                    let mut os = path.as_os_str().to_os_string();
                    os.push(".sig.json");
                    PathBuf::from(os)
                }
            };
            write_signature(&sig_path, &signature)?;
            eprintln!(
                "{}",
                tf(
                    "Manifest written to {path}",
                    &[("path", &path.display().to_string())]
                )
            );
            eprintln!(
                "{}",
                tf(
                    "Signature written to {path}",
                    &[("path", &sig_path.display().to_string())]
                )
            );
            eprintln!("{}", tf("Key id      : {v}", &[("v", &signature.key_id)]));
            eprintln!(
                "{}",
                tf("Public key  : {v}", &[("v", &signature.public_key)])
            );
            eprintln!(
                "{}",
                t("Share the public key out of band; verification trusts a signature only when --public-key matches it.")
            );
        } else {
            write_manifest(path, &manifest)?;
            eprintln!(
                "{}",
                tf(
                    "Manifest written to {path}",
                    &[("path", &path.display().to_string())]
                )
            );
        }
    } else {
        print_text(&manifest_to_json(&manifest)?)?;
    }
    Ok(0)
}

fn cmd_keygen(output: &Path, passphrase_env: Option<&str>, json: bool) -> DiagResult<i32> {
    let (_signing_key, key_file) = match passphrase_env {
        Some(var) => {
            let passphrase = passphrase_from_env(var)?;
            generate_protected_keypair(&passphrase)?
        }
        None => generate_keypair(),
    };
    write_signing_key_file(output, &key_file)?;
    let encrypted = signing_key_file_is_encrypted(&key_file);
    if json {
        let value = serde_json::json!({
            "key_id": key_file.key_id,
            "public_key": key_file.public_key,
            "key_file": output.display().to_string(),
            "encrypted": encrypted,
            "warning": key_file.warning,
        });
        print_json(&value)?;
    } else {
        println!("{}", t("Ed25519 signing key generated"));
        println!(
            "{}",
            tf("  key file  : {v}", &[("v", &output.display().to_string())])
        );
        println!("{}", tf("  key id    : {v}", &[("v", &key_file.key_id)]));
        println!(
            "{}",
            tf("  public key: {v}", &[("v", &key_file.public_key)])
        );
        println!(
            "{}",
            tf(
                "  encrypted : {v}",
                &[(
                    "v",
                    &if encrypted {
                        t("yes (Argon2id + AES-256-GCM)")
                    } else {
                        t("no")
                    }
                )]
            )
        );
        println!("{}", tf("  WARNING   : {v}", &[("v", &key_file.warning)]));
        println!(
            "{}",
            t("  Note      : local keys are not a PKI or identity certificate; share the public key out of band.")
        );
    }
    Ok(0)
}

fn cmd_plugin_sign(
    wasm_path: &Path,
    sign_key: &Path,
    output: Option<&Path>,
    passphrase_env: Option<&str>,
    json: bool,
) -> DiagResult<i32> {
    let meta = std::fs::metadata(wasm_path).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            DiagError::NotFound(tf(
                "WASM plugin not found: {path}",
                &[("path", &wasm_path.display().to_string())],
            ))
        } else {
            DiagError::Io(format!("{}: {e}", wasm_path.display()))
        }
    })?;
    if !meta.is_file() {
        return Err(DiagError::Io(tf(
            "{path} is not a regular file",
            &[("path", &wasm_path.display().to_string())],
        )));
    }
    let max_bytes = WasmPluginLimits::default().max_module_bytes as u64;
    if meta.len() > max_bytes {
        return Err(DiagError::LimitExceeded(tf(
            "WASM plugin {path} is {size} bytes, limit is {limit} bytes",
            &[
                ("path", &wasm_path.display().to_string()),
                ("size", &meta.len().to_string()),
                ("limit", &max_bytes.to_string()),
            ],
        )));
    }
    let wasm = std::fs::read(wasm_path)?;
    let signing_key = match passphrase_env {
        Some(var) => {
            let passphrase = passphrase_from_env(var)?;
            read_signing_key_file_with_passphrase(sign_key, &passphrase)?
        }
        None => read_signing_key_file(sign_key)?,
    };
    let signature = sign_plugin_bytes(&wasm, &signing_key);
    let sig_path = match output {
        Some(p) => p.to_path_buf(),
        None => {
            let mut os = wasm_path.as_os_str().to_os_string();
            os.push(".sig.json");
            PathBuf::from(os)
        }
    };
    write_signature(&sig_path, &signature)?;
    if json {
        let value = serde_json::json!({
            "wasm": wasm_path.display().to_string(),
            "signature_file": sig_path.display().to_string(),
            "key_id": signature.key_id,
            "public_key": signature.public_key,
            "wasm_sha256": signature.manifest_sha256,
            "statement": signature.statement,
        });
        print_json(&value)?;
    } else {
        println!("{}", t("WASM plugin signed"));
        println!(
            "{}",
            tf(
                "  wasm       : {v}",
                &[("v", &wasm_path.display().to_string())]
            )
        );
        println!(
            "{}",
            tf(
                "  signature  : {v}",
                &[("v", &sig_path.display().to_string())]
            )
        );
        println!("{}", tf("  key id     : {v}", &[("v", &signature.key_id)]));
        println!(
            "{}",
            tf("  public key : {v}", &[("v", &signature.public_key)])
        );
        println!(
            "{}",
            tf("  wasm sha256: {v}", &[("v", &signature.manifest_sha256)])
        );
        println!(
            "{}",
            t("  Note       : local keys are not a PKI; share the public key out of band and load with --plugin-signature/--plugin-public-key.")
        );
    }
    Ok(0)
}

fn resolve_public_key(value: &str) -> DiagResult<String> {
    let path = Path::new(value);
    if path.is_file() {
        let raw = read_manifest_file(path)?;
        let parsed: serde_json::Value = serde_json::from_str(&raw).map_err(|e| {
            DiagError::Parse(tf(
                "public key file is not valid JSON: {e}",
                &[("e", &e.to_string())],
            ))
        })?;
        let key = parsed
            .get("public_key")
            .and_then(|v| v.as_str())
            .ok_or_else(|| {
                DiagError::Parse(tf(
                    "{path} does not contain a public_key field",
                    &[("path", &path.display().to_string())],
                ))
            })?;
        return Ok(key.trim().to_string());
    }
    Ok(value.trim().to_string())
}

fn read_manifest_file(path: &Path) -> DiagResult<String> {
    let meta = std::fs::metadata(path).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            DiagError::NotFound(tf(
                "manifest not found: {path}",
                &[("path", &path.display().to_string())],
            ))
        } else {
            DiagError::Io(format!("{}: {e}", path.display()))
        }
    })?;
    if meta.len() > MAX_MANIFEST_FILE_BYTES {
        return Err(DiagError::LimitExceeded(tf(
            "manifest file is {size} bytes, limit is {limit} bytes",
            &[
                ("size", &meta.len().to_string()),
                ("limit", &MAX_MANIFEST_FILE_BYTES.to_string()),
            ],
        )));
    }
    Ok(std::fs::read_to_string(path)?)
}

fn cmd_verify(
    bundle_path: &Path,
    manifest_path: &Path,
    signature_path: Option<&Path>,
    public_key: Option<&str>,
    json: bool,
    verbose: u8,
) -> DiagResult<i32> {
    if public_key.is_some() && signature_path.is_none() {
        return Err(DiagError::Parse(t("--public-key requires --signature")));
    }
    log(verbose, 1, &t("Reading manifest"));
    let manifest_json = read_manifest_file(manifest_path)?;
    let signature_json = match signature_path {
        Some(p) => {
            log(verbose, 1, &t("Reading signature"));
            Some(read_manifest_file(p)?)
        }
        None => None,
    };
    let expected_key = match public_key {
        Some(value) => Some(resolve_public_key(value)?),
        None => None,
    };
    log(verbose, 1, &t("Opening bundle and verifying"));
    let reader = open_archive(bundle_path)?;
    let report = verify_manifest_json_signed(
        reader.as_ref(),
        &manifest_json,
        signature_json.as_deref(),
        expected_key.as_deref(),
    )?;
    let signature_ok = report
        .signature
        .as_ref()
        .is_none_or(|s| s.status == diag_evidence::SignatureStatus::Valid);
    let passed = report.integrity_verified && signature_ok;
    if json {
        print_json(&report)?;
    } else {
        let s = &report.summary;
        println!("{}", t("Integrity verification"));
        println!(
            "{}",
            tf(
                "  bundle      : {v}",
                &[("v", &bundle_path.display().to_string())]
            )
        );
        println!(
            "{}",
            tf(
                "  manifest    : {v}",
                &[("v", &manifest_path.display().to_string())]
            )
        );
        let schema = if report.manifest_schema_valid {
            t("valid")
        } else {
            tf(
                "INVALID ({errors})",
                &[("errors", &report.manifest_schema_errors.join("; "))],
            )
        };
        println!("{}", tf("  schema      : {v}", &[("v", &schema)]));
        let result = if passed {
            t("INTEGRITY VERIFIED")
        } else {
            t("FAILED / INCOMPLETE")
        };
        println!("{}", tf("  result      : {v}", &[("v", &result)]));
        match &report.signature {
            None => println!("{}", t("  signature   : not provided")),
            Some(sig) => {
                let trusted = match sig.trusted_key_match {
                    Some(true) => t("matches supplied key"),
                    Some(false) => t("DOES NOT match supplied key"),
                    None => t("no expected key supplied (self-asserted)"),
                };
                let detail = sig
                    .detail
                    .as_deref()
                    .map(|d| format!(" — {}", lt(d)))
                    .unwrap_or_default();
                println!(
                    "{}",
                    tf(
                        "  signature   : {status} (key {key}, {trusted}){detail}",
                        &[
                            ("status", &format!("{:?}", sig.status)),
                            ("key", sig.key_id.as_deref().unwrap_or(&t("unknown"))),
                            ("trusted", &trusted),
                            ("detail", &detail)
                        ]
                    )
                );
            }
        }
        let authenticity = match report.authenticity {
            diag_core::AuthenticityStatus::SignedTrusted => {
                t("SIGNED_TRUSTED — signature verified against supplied key; not a PKI identity")
            }
            diag_core::AuthenticityStatus::IntegrityVerifiedOnly => {
                t("INTEGRITY VERIFIED ONLY — origin not authenticated")
            }
            diag_core::AuthenticityStatus::NotVerified => {
                t("NOT VERIFIED — integrity is not authenticity")
            }
        };
        println!("{}", tf("  authenticity: {v}", &[("v", &authenticity)]));
        println!(
            "{}",
            tf(
                "  files       : {total} total, {ok} ok, {mismatched} mismatched, {missing} missing, {unexpected} unexpected, {unreadable} unreadable",
                &[
                    ("total", &s.files_total.to_string()),
                    ("ok", &s.files_ok.to_string()),
                    ("mismatched", &s.files_mismatched.to_string()),
                    ("missing", &s.files_missing.to_string()),
                    ("unexpected", &s.files_unexpected.to_string()),
                    ("unreadable", &s.files_unreadable.to_string())
                ]
            )
        );
        println!(
            "{}",
            tf(
                "  bundle      : {checked} field(s) checked, {mismatched} mismatched",
                &[
                    ("checked", &s.bundle_fields_checked.to_string()),
                    ("mismatched", &s.bundle_fields_mismatched.to_string())
                ]
            )
        );
        for f in &report.files {
            if f.status != diag_evidence::CheckStatus::Ok {
                println!(
                    "  - {:?} {} {}",
                    f.status,
                    f.path,
                    lt(f.detail.as_deref().unwrap_or(""))
                );
            }
        }
        for c in &report.bundle_checks {
            if c.status != diag_evidence::CheckStatus::Ok {
                println!(
                    "{}",
                    tf(
                        "  - {status} {field}: expected {expected}, actual {actual}",
                        &[
                            ("status", &format!("{:?}", c.status)),
                            ("field", &c.field),
                            ("expected", &c.expected),
                            ("actual", &c.actual)
                        ]
                    )
                );
            }
        }
        for e in &report.unexpected_entries {
            println!("{}", tf("  - Unexpected {entry}", &[("entry", e)]));
        }
        for note in &report.notes {
            println!("{}", tf("  note        : {note}", &[("note", &lt(note))]));
        }
    }
    if passed {
        Ok(0)
    } else {
        let message = if !report.integrity_verified {
            t("integrity verification failed or was incomplete")
        } else {
            t("manifest signature verification failed")
        };
        let err = DiagError::Verification(message);
        if !json {
            eprintln!(
                "{}",
                tf(
                    "error[{code}]: {message}",
                    &[
                        ("code", err.code()),
                        ("message", &err.localized(text::lang()).to_string())
                    ]
                )
            );
        }
        Ok(err.exit_code())
    }
}

fn same_file(a: &Path, b: &Path) -> bool {
    let canon = |p: &Path| -> Option<PathBuf> {
        if p.exists() {
            return std::fs::canonicalize(p).ok();
        }
        let parent = p
            .parent()
            .filter(|x| !x.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let name = p.file_name()?;
        std::fs::canonicalize(parent).ok().map(|c| c.join(name))
    };
    match (canon(a), canon(b)) {
        (Some(x), Some(y)) => x == y,
        _ => false,
    }
}

fn write_output(path: &Path, content: &str, force: bool, protected: &[&Path]) -> DiagResult<()> {
    for p in protected {
        if same_file(path, p) {
            return Err(DiagError::Export(tf(
                "refusing to write output over input file {path}",
                &[("path", &p.display().to_string())],
            )));
        }
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true);
    if force {
        opts.create(true).truncate(true);
    } else {
        opts.create_new(true);
    }
    let mut file = opts.open(path).map_err(|e| {
        if e.kind() == std::io::ErrorKind::AlreadyExists {
            DiagError::Export(tf(
                "refusing to overwrite existing file {path} (pass --force to replace it)",
                &[("path", &path.display().to_string())],
            ))
        } else {
            DiagError::Io(format!("{}: {e}", path.display()))
        }
    })?;
    file.write_all(content.as_bytes())?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn cmd_export(
    bundle_path: &Path,
    format: ExportFormat,
    output: Option<&Path>,
    force: bool,
    no_redact: bool,
    diff_with: Option<&Path>,
    manifest: Option<&Path>,
    title: Option<&str>,
    template: ExportTemplate,
    organization: Option<&str>,
    footer: Option<&str>,
    accent: Option<&str>,
    verbose: u8,
    registry: &AdapterRegistry,
) -> DiagResult<i32> {
    log(verbose, 1, &t("Importing bundle"));
    let mut bundle = import_with_logging(bundle_path, verbose, registry)?;
    diag_core::i18n::localize_bundle_derived(text::lang(), &mut bundle);

    let diff = match diff_with {
        Some(other) => {
            if same_file(bundle_path, other) {
                return Err(DiagError::Parse(t(
                    "--diff-with must refer to a different bundle",
                )));
            }
            log(verbose, 1, &t("Importing comparison bundle"));
            let other_bundle = import_with_logging(other, verbose, registry)?;
            // The exported bundle is the "before" side; --diff-with is the "after" side.
            let b_reader = open_archive(bundle_path)?;
            let a_reader = open_archive(other)?;
            Some(diff_bundles(
                &bundle,
                b_reader.as_ref(),
                &other_bundle,
                a_reader.as_ref(),
            )?)
        }
        None => None,
    };

    let verification = match manifest {
        Some(mpath) => {
            let text = read_manifest_file(mpath)?;
            let reader = open_archive(bundle_path)?;
            Some(verify_manifest_json(reader.as_ref(), &text)?)
        }
        None => None,
    };

    let options = ReportOptions {
        title: title.map(str::to_string),
        redaction: if no_redact {
            None
        } else {
            Some(RedactionConfig::default())
        },
        diff,
        verification,
        template: template.to_template(),
        branding: ReportBranding {
            organization: organization.map(str::to_string),
            footer: footer.map(str::to_string),
            accent_color: accent.map(str::to_string),
        },
        ..ReportOptions::default()
    };

    let content = match format {
        ExportFormat::Html => render_html(&bundle, &options)?,
        ExportFormat::Markdown => render_markdown(&bundle, &options)?,
        ExportFormat::Json => render_json(&bundle, &options)?,
    };

    let mut protected: Vec<&Path> = vec![bundle_path];
    if let Some(d) = diff_with {
        protected.push(d);
    }
    if let Some(m) = manifest {
        protected.push(m);
    }

    match output {
        Some(path) => {
            write_output(path, &content, force, &protected)?;
            let redaction = if options.redaction.is_some() {
                t("on")
            } else {
                t("OFF")
            };
            eprintln!(
                "{}",
                tf(
                    "Exported {format} report ({version}, redaction {redaction}) to {path}",
                    &[
                        (
                            "format",
                            match format {
                                ExportFormat::Html => "HTML",
                                ExportFormat::Markdown => "Markdown",
                                ExportFormat::Json => "JSON",
                            }
                        ),
                        ("version", REPORT_FORMAT_VERSION),
                        ("redaction", &redaction),
                        ("path", &path.display().to_string())
                    ]
                )
            );
        }
        None => print_text(&content)?,
    }
    Ok(0)
}

#[allow(clippy::too_many_arguments)]
fn cmd_collect(
    output: &Path,
    no_redact: bool,
    logs: &[PathBuf],
    system_logs: bool,
    max_log_bytes: u64,
    force: bool,
    json: bool,
    verbose: u8,
) -> DiagResult<i32> {
    if max_log_bytes == 0 {
        return Err(DiagError::Parse(t(
            "--max-log-bytes must be greater than 0",
        )));
    }
    if output.exists() && !force {
        return Err(DiagError::Export(tf(
            "refusing to overwrite existing output {path} (pass --force to replace it)",
            &[("path", &output.display().to_string())],
        )));
    }
    let options = diag_collect::CollectionOptions {
        redact: !no_redact,
        max_log_bytes,
        logs: logs.to_vec(),
        include_system_logs: system_logs,
    };
    log(verbose, 1, &t("Collecting local system information"));
    let collection = diag_collect::collect_system(&options)?;
    diag_collect::write_collection(&collection, output, force)?;
    let manifest = &collection.manifest;
    let redaction = if manifest.redaction.applied {
        t("on")
    } else {
        t("OFF")
    };
    if json {
        let collectors: Vec<serde_json::Value> = manifest
            .collectors
            .iter()
            .map(|c| {
                serde_json::json!({
                    "id": c.id,
                    "status": c.status,
                    "notes": c.notes,
                })
            })
            .collect();
        print_json(&serde_json::json!({
            "ok": true,
            "output": output.display().to_string(),
            "format": if diag_collect::is_zip_output(output) { "zip" } else { "directory" },
            "schema_version": manifest.schema_version,
            "collected_at": manifest.collected_at,
            "files": collection.files.len(),
            "redaction": {
                "applied": manifest.redaction.applied,
                "redactions": collection.redaction_total,
            },
            "collectors": collectors,
        }))?;
    } else {
        print_text(&tf(
            "Collected {files} file(s) into {path} (redaction {redaction})",
            &[
                ("files", &collection.files.len().to_string()),
                ("path", &output.display().to_string()),
                ("redaction", &redaction),
            ],
        ))?;
    }
    Ok(0)
}

struct IssueCliArgs<'a> {
    bundle: Option<&'a Path>,
    target: IssueTargetArg,
    repo: Option<&'a str>,
    project: Option<&'a str>,
    jira_base: Option<&'a str>,
    api_base: Option<&'a str>,
    title: Option<&'a str>,
    labels: &'a [String],
    issue_type: Option<&'a str>,
    note: Option<&'a str>,
    no_redact: bool,
    max_findings: usize,
    create: bool,
    token_env: Option<&'a str>,
    collect: Option<&'a Path>,
    logs: &'a [PathBuf],
    system_logs: bool,
    max_log_bytes: u64,
    force: bool,
    out: Option<&'a Path>,
}

fn cmd_issue(
    args: IssueCliArgs<'_>,
    json: bool,
    verbose: u8,
    registry: &AdapterRegistry,
) -> DiagResult<i32> {
    let target: diag_issue::IssueTarget = args.target.into();
    let bundle_path: PathBuf = match (args.bundle, args.collect) {
        (Some(_), Some(_)) => {
            return Err(DiagError::Parse(t(
                "--collect cannot be combined with a bundle path",
            )));
        }
        (None, None) => {
            return Err(DiagError::Parse(t(
                "issue requires a bundle path or --collect OUT",
            )));
        }
        (Some(bundle), None) => bundle.to_path_buf(),
        (None, Some(output)) => {
            if args.max_log_bytes == 0 {
                return Err(DiagError::Parse(t(
                    "--max-log-bytes must be greater than 0",
                )));
            }
            if output.exists() && !args.force {
                return Err(DiagError::Export(tf(
                    "refusing to overwrite existing output {path} (pass --force to replace it)",
                    &[("path", &output.display().to_string())],
                )));
            }
            let options = diag_collect::CollectionOptions {
                redact: !args.no_redact,
                max_log_bytes: args.max_log_bytes,
                logs: args.logs.to_vec(),
                include_system_logs: args.system_logs,
            };
            log(verbose, 1, &t("Collecting local system information"));
            let collection = diag_collect::collect_system(&options)?;
            diag_collect::write_collection(&collection, output, args.force)?;
            let redaction = if collection.manifest.redaction.applied {
                t("on")
            } else {
                t("OFF")
            };
            log(
                verbose,
                1,
                &tf(
                    "Collected {files} file(s) into {path} (redaction {redaction})",
                    &[
                        ("files", &collection.files.len().to_string()),
                        ("path", &output.display().to_string()),
                        ("redaction", &redaction),
                    ],
                ),
            );
            output.to_path_buf()
        }
    };

    let bundle = import_with_logging(&bundle_path, verbose, registry)?;
    let env_lookup = |name: &str| std::env::var(name).ok();
    let options = diag_issue::IssueOptions {
        target,
        repository: args.repo.map(str::to_string),
        project: args.project.map(str::to_string),
        jira_base_url: if target == diag_issue::IssueTarget::Jira {
            diag_issue::resolve_jira_base_url(args.jira_base, &env_lookup)
        } else {
            args.jira_base.map(str::to_string)
        },
        api_base: args.api_base.map(str::to_string),
        title: args.title.map(str::to_string),
        labels: args.labels.to_vec(),
        issue_type: args.issue_type.map(str::to_string),
        redact: !args.no_redact,
        max_findings: args.max_findings,
        note: args.note.map(str::to_string),
    };
    let draft = diag_issue::render_issue_draft(&bundle, &options)?;

    let created = if args.create {
        let credentials = diag_issue::credentials_from_env(target, args.token_env)?;
        log(
            verbose,
            1,
            &tf(
                "Creating {target} issue at {endpoint}",
                &[("target", target.as_str()), ("endpoint", &draft.endpoint)],
            ),
        );
        Some(diag_issue::create_issue(&draft, &credentials)?)
    } else {
        None
    };

    if let Some(out) = args.out {
        if out.exists() && !args.force {
            return Err(DiagError::Export(tf(
                "refusing to overwrite existing file {path} (pass --force to replace it)",
                &[("path", &out.display().to_string())],
            )));
        }
        let json_text = serde_json::to_string_pretty(&draft).map_err(|e| {
            DiagError::Other(tf(
                "failed to serialize JSON output: {e}",
                &[("e", &e.to_string())],
            ))
        })?;
        std::fs::write(out, json_text).map_err(|e| {
            DiagError::Io(tf(
                "unable to write {path}: {e}",
                &[("path", &out.display().to_string()), ("e", &e.to_string())],
            ))
        })?;
    }

    if json {
        let mut value = serde_json::to_value(&draft).map_err(|e| {
            DiagError::Other(tf(
                "failed to serialize JSON output: {e}",
                &[("e", &e.to_string())],
            ))
        })?;
        if let Some(map) = value.as_object_mut() {
            map.insert("ok".to_string(), serde_json::json!(true));
            map.insert("created".to_string(), serde_json::json!(created.is_some()));
            if let Some(issue) = &created {
                map.insert(
                    "issue".to_string(),
                    serde_json::to_value(issue).map_err(|e| {
                        DiagError::Other(tf(
                            "failed to serialize JSON output: {e}",
                            &[("e", &e.to_string())],
                        ))
                    })?,
                );
            }
            if let Some(out) = args.out {
                map.insert(
                    "out".to_string(),
                    serde_json::json!(out.display().to_string()),
                );
            }
        }
        print_json(&value)?;
        return Ok(0);
    }

    let mut lines: Vec<String> = Vec::new();
    lines.push(tf(
        "Issue draft for {target}",
        &[("target", target.as_str())],
    ));
    lines.push(tf("Endpoint: {endpoint}", &[("endpoint", &draft.endpoint)]));
    lines.push(tf("Title: {title}", &[("title", &draft.title)]));
    if !draft.labels.is_empty() {
        lines.push(tf(
            "Labels: {labels}",
            &[("labels", &draft.labels.join(", "))],
        ));
    }
    if draft.redaction.applied {
        lines.push(tf(
            "Redaction: applied ({n} replacement(s))",
            &[("n", &draft.redaction.redactions.to_string())],
        ));
    } else {
        lines.push(t("Redaction: disabled"));
    }
    if let Some(out) = args.out {
        lines.push(tf("Saved: {path}", &[("path", &out.display().to_string())]));
    }
    lines.push(String::new());
    lines.push(draft.body.clone());
    lines.push(String::new());
    match &created {
        Some(issue) => match &issue.url {
            Some(url) => lines.push(tf(
                "Created {target} issue {key}: {url}",
                &[
                    ("target", target.as_str()),
                    ("key", &issue.key),
                    ("url", url),
                ],
            )),
            None => lines.push(tf(
                "Created {target} issue {key}",
                &[("target", target.as_str()), ("key", &issue.key)],
            )),
        },
        None => lines.push(t("Draft only — pass --create to submit it to the tracker")),
    }
    print_text(&lines.join("\n"))?;
    Ok(0)
}

fn center_server_url(server: Option<&str>) -> DiagResult<String> {
    if let Some(url) = server.map(str::trim).filter(|s| !s.is_empty()) {
        return Ok(url.to_string());
    }
    match std::env::var(diag_center::DEFAULT_SERVER_ENV) {
        Ok(value) if !value.trim().is_empty() => Ok(value.trim().to_string()),
        _ => Err(DiagError::Parse(t(
            "center server URL is required: pass --server URL or set DIAGHARBOR_CENTER_URL",
        ))),
    }
}

fn center_token(token_env: Option<&str>) -> DiagResult<String> {
    let var = token_env
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(diag_center::DEFAULT_TOKEN_ENV);
    match std::env::var(var) {
        Ok(value) if !value.trim().is_empty() => Ok(value.trim().to_string()),
        _ => Err(DiagError::Parse(tf(
            "environment variable {var} is not set or empty (center bearer token)",
            &[("var", var)],
        ))),
    }
}

fn center_client(
    conn: &CenterConnArgs,
    require_auth: bool,
) -> DiagResult<diag_center::CenterClient> {
    let server = center_server_url(conn.server.as_deref())?;
    let token = if require_auth {
        Some(center_token(conn.token_env.as_deref())?)
    } else {
        None
    };
    diag_center::CenterClient::new(server, token)
}

fn json_str<'a>(value: &'a serde_json::Value, key: &str) -> &'a str {
    value.get(key).and_then(|v| v.as_str()).unwrap_or("")
}

fn json_u64(value: &serde_json::Value, key: &str) -> u64 {
    value.get(key).and_then(|v| v.as_u64()).unwrap_or(0)
}

fn center_report_format(format: ExportFormat) -> &'static str {
    match format {
        ExportFormat::Html => "html",
        ExportFormat::Markdown => "markdown",
        ExportFormat::Json => "json",
    }
}

fn write_new_file(path: &Path, bytes: &[u8], force: bool) -> DiagResult<()> {
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true);
    if force {
        opts.create(true).truncate(true);
    } else {
        opts.create_new(true);
    }
    let mut file = opts.open(path).map_err(|e| {
        if e.kind() == std::io::ErrorKind::AlreadyExists {
            DiagError::Export(tf(
                "refusing to overwrite existing file {path} (pass --force to replace it)",
                &[("path", &path.display().to_string())],
            ))
        } else {
            DiagError::Io(format!("{}: {e}", path.display()))
        }
    })?;
    file.write_all(bytes)?;
    Ok(())
}

fn cmd_center(command: CenterCommand, json: bool, verbose: u8) -> DiagResult<i32> {
    match command {
        CenterCommand::Health { conn } => {
            let client = center_client(&conn, false)?;
            let value = client.health()?;
            if verbose > 0 {
                eprintln!(
                    "[diag-harbor] center: GET {}/api/v1/health",
                    client.server()
                );
            }
            if json {
                print_json(&value)?;
                return Ok(0);
            }
            print_text(&tf(
                "Diagnostic center {server} is healthy (API v{version}, {bundles} bundle(s))",
                &[
                    ("server", client.server()),
                    ("version", json_str(&value, "api_version")),
                    ("bundles", &json_u64(&value, "bundles").to_string()),
                ],
            ))?;
            Ok(0)
        }
        CenterCommand::Whoami { conn } => {
            let client = center_client(&conn, true)?;
            let value = client.me()?;
            if json {
                print_json(&value)?;
                return Ok(0);
            }
            let user = value.get("user").cloned().unwrap_or_default();
            print_text(&tf(
                "Signed in as {name} ({role})",
                &[
                    ("name", json_str(&user, "name")),
                    ("role", json_str(&user, "role")),
                ],
            ))?;
            Ok(0)
        }
        CenterCommand::Push { bundle, name, conn } => {
            let client = center_client(&conn, true)?;
            let value = client.push(&bundle, name.as_deref())?;
            if json {
                print_json(&value)?;
                return Ok(0);
            }
            let record = value.get("bundle").cloned().unwrap_or_default();
            let duplicate = value
                .get("duplicate")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let key = if duplicate {
                "Bundle {id} already exists on the center ({name}, {findings} finding(s))"
            } else {
                "Uploaded bundle {id} to the center ({name}, {findings} finding(s))"
            };
            print_text(&tf(
                key,
                &[
                    ("id", json_str(&record, "id")),
                    ("name", json_str(&record, "name")),
                    ("findings", &json_u64(&record, "finding_count").to_string()),
                ],
            ))?;
            Ok(0)
        }
        CenterCommand::List { conn } => {
            let client = center_client(&conn, true)?;
            let value = client.list()?;
            if json {
                print_json(&value)?;
                return Ok(0);
            }
            let bundles = value
                .get("bundles")
                .and_then(|v| v.as_array())
                .cloned()
                .unwrap_or_default();
            if bundles.is_empty() {
                print_text(&t("No bundles stored on the center"))?;
                return Ok(0);
            }
            let mut lines = vec![t("Bundles on the center:")];
            for record in &bundles {
                lines.push(tf(
                    "  {id}  {name}  by {uploaded_by}  {uploaded_at}  findings={findings} critical={critical}",
                    &[
                        ("id", json_str(record, "id")),
                        ("name", json_str(record, "name")),
                        ("uploaded_by", json_str(record, "uploaded_by")),
                        ("uploaded_at", json_str(record, "uploaded_at")),
                        ("findings", &json_u64(record, "finding_count").to_string()),
                        (
                            "critical",
                            &json_u64(record, "critical_finding_count").to_string(),
                        ),
                    ],
                ));
            }
            print_text(&lines.join("\n"))?;
            Ok(0)
        }
        CenterCommand::Show { id, conn } => {
            let client = center_client(&conn, true)?;
            let value = client.show(&id)?;
            if json {
                print_json(&value)?;
                return Ok(0);
            }
            let record = value.get("bundle").cloned().unwrap_or_default();
            let lines = vec![
                tf("Bundle       : {id}", &[("id", json_str(&record, "id"))]),
                tf(
                    "Name         : {name}",
                    &[("name", json_str(&record, "name"))],
                ),
                tf(
                    "Title        : {title}",
                    &[("title", json_str(&record, "title"))],
                ),
                tf(
                    "Host         : {host}",
                    &[("host", json_str(&record, "host"))],
                ),
                tf(
                    "SHA-256      : {sha}",
                    &[("sha", json_str(&record, "sha256"))],
                ),
                tf(
                    "Size         : {size} bytes",
                    &[("size", &json_u64(&record, "size_bytes").to_string())],
                ),
                tf(
                    "Uploaded by  : {by} at {at}",
                    &[
                        ("by", json_str(&record, "uploaded_by")),
                        ("at", json_str(&record, "uploaded_at")),
                    ],
                ),
                tf(
                    "Adapter      : {adapter} ({adapter_name})",
                    &[
                        ("adapter", json_str(&record, "adapter_id")),
                        ("adapter_name", json_str(&record, "adapter_name")),
                    ],
                ),
                tf(
                    "Parse status : {status}",
                    &[("status", json_str(&record, "parse_status"))],
                ),
                tf(
                    "Findings     : {findings} ({critical} critical)",
                    &[
                        ("findings", &json_u64(&record, "finding_count").to_string()),
                        (
                            "critical",
                            &json_u64(&record, "critical_finding_count").to_string(),
                        ),
                    ],
                ),
                tf(
                    "Events       : {events} ({errors} errors, {warnings} warnings)",
                    &[
                        ("events", &json_u64(&record, "event_count").to_string()),
                        ("errors", &json_u64(&record, "error_count").to_string()),
                        ("warnings", &json_u64(&record, "warning_count").to_string()),
                    ],
                ),
                tf(
                    "Files        : {files}",
                    &[("files", &json_u64(&record, "file_count").to_string())],
                ),
                tf(
                    "Schema       : {schema}",
                    &[("schema", json_str(&record, "schema_version"))],
                ),
            ];
            print_text(&lines.join("\n"))?;
            Ok(0)
        }
        CenterCommand::Report {
            id,
            format,
            no_redact,
            output,
            force,
            conn,
        } => {
            let client = center_client(&conn, true)?;
            let format_name = center_report_format(format);
            let report = client.report(&id, format_name, !no_redact)?;
            if let Some(output) = output {
                write_output(&output, &report, force, &[])?;
                if json {
                    print_json(&serde_json::json!({
                        "ok": true,
                        "bundle_id": id,
                        "format": format_name,
                        "output": output.display().to_string(),
                        "size_bytes": report.len(),
                    }))?;
                } else {
                    print_text(&tf(
                        "Saved {format} report for {id} to {path} ({size} bytes)",
                        &[
                            ("format", format_name),
                            ("id", &id),
                            ("path", &output.display().to_string()),
                            ("size", &report.len().to_string()),
                        ],
                    ))?;
                }
                return Ok(0);
            }
            let stdout = std::io::stdout();
            let mut lock = stdout.lock();
            lock.write_all(report.as_bytes())?;
            if !report.ends_with('\n') {
                lock.write_all(b"\n")?;
            }
            lock.flush()?;
            Ok(0)
        }
        CenterCommand::Timeline { id, limit, conn } => {
            let client = center_client(&conn, true)?;
            let value = client.timeline(&id, Some(limit))?;
            if json {
                print_json(&value)?;
                return Ok(0);
            }
            let timeline = value.get("timeline").cloned().unwrap_or_default();
            let dated = timeline
                .get("entries")
                .and_then(|v| v.as_array())
                .cloned()
                .unwrap_or_default();
            let undated = timeline
                .get("undated")
                .and_then(|v| v.as_array())
                .cloned()
                .unwrap_or_default();
            let truncated = timeline
                .get("truncated")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let mut lines = vec![tf(
                "Timeline for {id}: {dated} dated, {undated} undated, truncated={truncated}",
                &[
                    ("id", &id),
                    ("dated", &dated.len().to_string()),
                    ("undated", &undated.len().to_string()),
                    ("truncated", if truncated { "yes" } else { "no" }),
                ],
            )];
            for event in dated.iter().chain(undated.iter()) {
                let timestamp = event
                    .get("timestamp_utc")
                    .and_then(|v| v.as_str())
                    .or_else(|| event.get("timestamp_raw").and_then(|v| v.as_str()))
                    .unwrap_or("undated");
                lines.push(tf(
                    "{ts} [{severity}] {message}",
                    &[
                        ("ts", timestamp),
                        ("severity", json_str(event, "severity")),
                        ("message", json_str(event, "message")),
                    ],
                ));
            }
            print_text(&lines.join("\n"))?;
            Ok(0)
        }
        CenterCommand::Search {
            id,
            query,
            regex,
            limit,
            conn,
        } => {
            let client = center_client(&conn, true)?;
            let value = client.search(&id, &query, regex, Some(limit))?;
            if json {
                print_json(&value)?;
                return Ok(0);
            }
            let result = value.get("result").cloned().unwrap_or_default();
            let hits = result
                .get("hits")
                .and_then(|v| v.as_array())
                .cloned()
                .unwrap_or_default();
            let truncated = result
                .get("truncated")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            if hits.is_empty() {
                print_text(&tf(
                    "No matches for {query} in {id}",
                    &[("query", &query), ("id", &id)],
                ))?;
                return Ok(0);
            }
            let mut lines = vec![tf(
                "Search results for {query} in {id}: {n} hit(s)",
                &[
                    ("query", &query),
                    ("id", &id),
                    ("n", &hits.len().to_string()),
                ],
            )];
            if truncated {
                lines.push(t("Results truncated — raise --limit for more hits"));
            }
            for hit in &hits {
                lines.push(tf(
                    "{path}:{line}:{column}: {text}",
                    &[
                        ("path", json_str(hit, "path")),
                        ("line", &json_u64(hit, "line").to_string()),
                        ("column", &json_u64(hit, "column").to_string()),
                        ("text", json_str(hit, "line_text")),
                    ],
                ));
            }
            print_text(&lines.join("\n"))?;
            Ok(0)
        }
        CenterCommand::Analyze { ids, conn } => {
            let client = center_client(&conn, true)?;
            let value = client.analyze(&ids)?;
            if json {
                print_json(&value)?;
                return Ok(0);
            }
            let analysis = value.get("analysis").cloned().unwrap_or_default();
            let count = |key: &str| -> String {
                analysis
                    .get(key)
                    .and_then(|v| v.as_array())
                    .map(|a| a.len())
                    .unwrap_or(0)
                    .to_string()
            };
            let truncated = analysis
                .get("truncated")
                .and_then(|v| v.as_bool())
                .unwrap_or(false)
                || analysis
                    .get("clusters_truncated")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
            let mut lines = vec![tf(
                "Analyzed {n} bundle(s): {hosts} host(s), {events} event(s), {findings} finding(s), {clusters} cluster(s)",
                &[
                    ("n", &ids.len().to_string()),
                    ("hosts", &count("hosts")),
                    ("events", &count("entries")),
                    ("findings", &count("findings")),
                    ("clusters", &count("clusters")),
                ],
            )];
            if truncated {
                lines.push(t(
                    "Analysis was truncated — narrow the inputs for full detail",
                ));
            }
            if let Some(clusters) = analysis.get("clusters").and_then(|v| v.as_array()) {
                for cluster in clusters {
                    let hosts: Vec<&str> = cluster
                        .get("hosts")
                        .and_then(|v| v.as_array())
                        .map(|a| a.iter().filter_map(|h| h.as_str()).collect())
                        .unwrap_or_default();
                    lines.push(tf(
                        "  cluster {start} .. {end}  hosts=[{hosts}]  events={events}  errors={errors}  warnings={warnings}",
                        &[
                            ("start", json_str(cluster, "start")),
                            ("end", json_str(cluster, "end")),
                            ("hosts", &hosts.join(", ")),
                            ("events", &json_u64(cluster, "event_count").to_string()),
                            ("errors", &json_u64(cluster, "error_count").to_string()),
                            ("warnings", &json_u64(cluster, "warning_count").to_string()),
                        ],
                    ));
                }
            }
            print_text(&lines.join("\n"))?;
            Ok(0)
        }
        CenterCommand::Download {
            id,
            output,
            force,
            conn,
        } => {
            let client = center_client(&conn, true)?;
            let bytes = client.download(&id)?;
            write_new_file(&output, &bytes, force)?;
            if json {
                print_json(&serde_json::json!({
                    "ok": true,
                    "bundle_id": id,
                    "output": output.display().to_string(),
                    "size_bytes": bytes.len(),
                }))?;
            } else {
                print_text(&tf(
                    "Downloaded bundle {id} to {path} ({size} bytes)",
                    &[
                        ("id", &id),
                        ("path", &output.display().to_string()),
                        ("size", &bytes.len().to_string()),
                    ],
                ))?;
            }
            Ok(0)
        }
        CenterCommand::Delete { id, conn } => {
            let client = center_client(&conn, true)?;
            let value = client.delete(&id)?;
            if json {
                print_json(&value)?;
                return Ok(0);
            }
            print_text(&tf(
                "Deleted bundle {id} from the center",
                &[("id", json_str(&value, "deleted"))],
            ))?;
            Ok(0)
        }
        CenterCommand::Users { conn } => {
            let client = center_client(&conn, true)?;
            let value = client.users()?;
            if json {
                print_json(&value)?;
                return Ok(0);
            }
            let users = value
                .get("users")
                .and_then(|v| v.as_array())
                .cloned()
                .unwrap_or_default();
            let mut lines = vec![t("Users on the center:")];
            for user in &users {
                lines.push(tf(
                    "  {name}  {role}",
                    &[
                        ("name", json_str(user, "name")),
                        ("role", json_str(user, "role")),
                    ],
                ));
            }
            print_text(&lines.join("\n"))?;
            Ok(0)
        }
        CenterCommand::UserAdd { name, role, conn } => {
            let client = center_client(&conn, true)?;
            let value = client.create_user(&name, role.into())?;
            if json {
                print_json(&value)?;
                return Ok(0);
            }
            let user = value.get("user").cloned().unwrap_or_default();
            let lines = [
                tf(
                    "Created user {name} ({role})",
                    &[
                        ("name", json_str(&user, "name")),
                        ("role", json_str(&user, "role")),
                    ],
                ),
                tf(
                    "Token (shown once): {token}",
                    &[("token", json_str(&value, "token"))],
                ),
            ];
            print_text(&lines.join("\n"))?;
            Ok(0)
        }
        CenterCommand::UserDelete { name, conn } => {
            let client = center_client(&conn, true)?;
            let value = client.delete_user(&name)?;
            if json {
                print_json(&value)?;
                return Ok(0);
            }
            print_text(&tf(
                "Deleted user {name}",
                &[("name", json_str(&value, "deleted"))],
            ))?;
            Ok(0)
        }
    }
}

fn cmd_spec(json: bool) -> DiagResult<i32> {
    let schemas: Vec<&str> = diag_schema::SchemaKind::all()
        .iter()
        .map(|k| k.name())
        .collect();
    if json {
        print_json(&serde_json::json!({
            "spec_version": SPEC_VERSION,
            "ir_schema_version": SCHEMA_VERSION,
            "collection_schema_version": diag_collect::COLLECTION_SCHEMA_VERSION,
            "adapter_api_version": ADAPTER_API_VERSION,
            "plugin_abi_version": diag_adapter_wasm::PLUGIN_ABI_VERSION,
            "report_format_version": REPORT_FORMAT_VERSION,
            "schemas": schemas,
            "cli_version": APP_VERSION,
        }))?;
        return Ok(0);
    }
    println!(
        "{}",
        tf(
            "{app} format specification v{version}",
            &[("app", APP_NAME), ("version", SPEC_VERSION)]
        )
    );
    println!(
        "{}",
        tf("  IR schema            : {v}", &[("v", SCHEMA_VERSION)])
    );
    println!(
        "{}",
        tf(
            "  Collection schema    : {v}",
            &[("v", diag_collect::COLLECTION_SCHEMA_VERSION)]
        )
    );
    println!(
        "{}",
        tf(
            "  Adapter API          : v{v}",
            &[("v", ADAPTER_API_VERSION)]
        )
    );
    println!(
        "{}",
        tf(
            "  Plugin ABI           : v{v}",
            &[("v", &diag_adapter_wasm::PLUGIN_ABI_VERSION.to_string())]
        )
    );
    println!(
        "{}",
        tf(
            "  Report format        : {v}",
            &[("v", REPORT_FORMAT_VERSION)]
        )
    );
    println!(
        "{}",
        tf(
            "  Bundled JSON Schemas : {v}",
            &[("v", &schemas.join(", "))]
        )
    );
    println!("{}", t("  Specification        : docs/SPECIFICATION.md"));
    Ok(0)
}

fn cmd_schema(name: Option<&str>, json: bool) -> DiagResult<i32> {
    let names: Vec<&str> = diag_schema::SchemaKind::all()
        .iter()
        .map(|k| k.name())
        .collect();
    match name {
        None => {
            if json {
                print_json(&serde_json::json!({ "schemas": names }))?;
            } else {
                for n in names {
                    println!("{n}");
                }
            }
            Ok(0)
        }
        Some("all") => {
            let mut map = serde_json::Map::new();
            for kind in diag_schema::SchemaKind::all() {
                let value: serde_json::Value = serde_json::from_str(kind.raw()).map_err(|e| {
                    DiagError::Schema(format!(
                        "bundled {} schema is invalid JSON: {e}",
                        kind.name()
                    ))
                })?;
                map.insert(kind.name().to_string(), value);
            }
            print_json(&serde_json::Value::Object(map))?;
            Ok(0)
        }
        Some(other) => {
            let kind = diag_schema::SchemaKind::parse(other).ok_or_else(|| {
                DiagError::Parse(tf(
                    "unknown schema '{name}' (expected bundle, event, finding, manifest, collection or all)",
                    &[("name", other)],
                ))
            })?;
            print_text(kind.raw())?;
            Ok(0)
        }
    }
}

fn cmd_plugin_verify(
    wasm_path: &Path,
    signature_path: &Path,
    public_key: &str,
    json: bool,
) -> DiagResult<i32> {
    let meta = std::fs::metadata(wasm_path).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            DiagError::NotFound(tf(
                "WASM plugin not found: {path}",
                &[("path", &wasm_path.display().to_string())],
            ))
        } else {
            DiagError::Io(format!("{}: {e}", wasm_path.display()))
        }
    })?;
    if !meta.is_file() {
        return Err(DiagError::Io(tf(
            "{path} is not a regular file",
            &[("path", &wasm_path.display().to_string())],
        )));
    }
    let max_bytes = WasmPluginLimits::default().max_module_bytes as u64;
    if meta.len() > max_bytes {
        return Err(DiagError::LimitExceeded(tf(
            "WASM plugin {path} is {size} bytes, limit is {limit} bytes",
            &[
                ("path", &wasm_path.display().to_string()),
                ("size", &meta.len().to_string()),
                ("limit", &max_bytes.to_string()),
            ],
        )));
    }
    let wasm = std::fs::read(wasm_path)?;
    let wasm_sha256 = diag_core::sha256_hex(&wasm);
    let signature_json = read_manifest_file(signature_path)?;
    let expected_key = resolve_public_key(public_key)?;
    let check = diag_evidence::check_plugin_signature(&wasm, &signature_json, Some(&expected_key));
    let valid = check.status == diag_evidence::SignatureStatus::Valid;
    if json {
        print_json(&serde_json::json!({
            "wasm": wasm_path.display().to_string(),
            "wasm_sha256": wasm_sha256,
            "valid": valid,
            "signature": check,
        }))?;
    } else {
        println!(
            "{}",
            if valid {
                t("WASM plugin signature verified")
            } else {
                t("WASM plugin signature verification failed")
            }
        );
        println!(
            "{}",
            tf(
                "  wasm       : {v}",
                &[("v", &wasm_path.display().to_string())]
            )
        );
        println!(
            "{}",
            tf(
                "  signature  : {v}",
                &[("v", &signature_path.display().to_string())]
            )
        );
        let status = match check.status {
            diag_evidence::SignatureStatus::Valid => "valid",
            diag_evidence::SignatureStatus::Invalid => "invalid",
            diag_evidence::SignatureStatus::KeyMismatch => "key_mismatch",
            diag_evidence::SignatureStatus::Malformed => "malformed",
        };
        println!("{}", tf("  status     : {v}", &[("v", status)]));
        if let Some(key_id) = &check.key_id {
            println!("{}", tf("  key id     : {v}", &[("v", key_id)]));
        }
        println!(
            "{}",
            tf(
                "  trusted key: {v}",
                &[(
                    "v",
                    if check.trusted_key_match == Some(true) {
                        "match"
                    } else {
                        "mismatch"
                    }
                )]
            )
        );
        println!("{}", tf("  wasm sha256: {v}", &[("v", &wasm_sha256)]));
        if let Some(detail) = &check.detail {
            println!("{}", tf("  detail     : {v}", &[("v", detail)]));
        }
    }
    Ok(if valid { 0 } else { 6 })
}

fn cmd_adapters(json: bool, registry: &AdapterRegistry) -> DiagResult<i32> {
    let items: Vec<serde_json::Value> = registry
        .adapters()
        .iter()
        .map(|a| {
            serde_json::json!({
                "id": a.id(),
                "name": a.name(),
                "version": a.version(),
                "status": a.status().as_str(),
            })
        })
        .collect();
    if json {
        print_json(&serde_json::json!({ "adapters": items }))?;
        return Ok(0);
    }
    for a in registry.adapters() {
        let name = diag_core::i18n::localize_adapter_name(text::lang(), a.name());
        println!(
            "{:<12} {:<20} v{:<8} [{}]",
            a.id(),
            name,
            a.version(),
            t(a.status().as_str())
        );
    }
    Ok(0)
}

/// Build the adapter registry: built-in adapters plus any `--plugin` WASM
/// adapters. A plugin may not reuse the id of an already-registered adapter.
fn build_registry(
    plugins: &[PathBuf],
    plugin_signature: Option<&Path>,
    plugin_public_key: Option<&str>,
    require_plugin_signature: bool,
    verbose: u8,
) -> DiagResult<AdapterRegistry> {
    if plugin_signature.is_some() != plugin_public_key.is_some() {
        return Err(DiagError::Parse(t(
            "--plugin-signature and --plugin-public-key must be supplied together",
        )));
    }
    if plugin_signature.is_some() && plugins.is_empty() {
        return Err(DiagError::Parse(t(
            "--plugin-signature/--plugin-public-key require at least one --plugin",
        )));
    }
    if require_plugin_signature && !plugins.is_empty() && plugin_signature.is_none() {
        return Err(DiagError::Parse(t(
            "--require-plugin-signature requires --plugin-signature and --plugin-public-key",
        )));
    }
    let expected_key = match plugin_public_key {
        Some(value) => Some(resolve_public_key(value)?),
        None => None,
    };
    let signature_json = match plugin_signature {
        Some(path) => Some(read_manifest_file(path)?),
        None => None,
    };
    let mut registry = AdapterRegistry::new();
    for path in plugins {
        // Use this binary as the helper runner so plugin calls get a hard
        // wall-clock deadline (the child process is killed on timeout).
        let runner = std::env::current_exe().ok();
        let plugin = match (&signature_json, &expected_key) {
            (Some(signature_json), Some(expected_key)) => WasmPlugin::from_file_signed_with_runner(
                path,
                WasmPluginLimits::default(),
                signature_json,
                expected_key,
                runner,
            )?,
            _ => WasmPlugin::from_file_with_runner(path, WasmPluginLimits::default(), runner)?,
        };
        let id = plugin.info().id.clone();
        if registry.get(&id).is_some() {
            return Err(DiagError::Adapter(tf(
                "WASM plugin '{name}' ({path}) declares id '{id}', which collides with an adapter that is already registered; refusing to override it",
                &[
                    ("name", &plugin.info().name),
                    ("path", &path.display().to_string()),
                    ("id", &id),
                ],
            )));
        }
        log(
            verbose,
            1,
            &tf(
                "Loaded WASM plugin '{id}' v{version} from {path} (sha256 {sha})",
                &[
                    ("id", &id),
                    ("version", &plugin.info().version),
                    ("path", &path.display().to_string()),
                    ("sha", plugin.sha256()),
                ],
            ),
        );
        registry.register(Box::new(WasmAdapter::new(plugin)));
    }
    Ok(registry)
}

fn run(cli: Cli) -> DiagResult<i32> {
    let Cli {
        json,
        verbose,
        plugin,
        archive_passphrase_env,
        plugin_signature,
        plugin_public_key,
        require_plugin_signature,
        lang: _,
        command,
    } = cli;
    let passphrase = match archive_passphrase_env.as_deref() {
        Some(var) => Some(passphrase_from_env(var)?),
        None => None,
    };
    let _ = ARCHIVE_PASSPHRASE.set(passphrase);
    let registry = build_registry(
        &plugin,
        plugin_signature.as_deref(),
        plugin_public_key.as_deref(),
        require_plugin_signature,
        verbose,
    )?;
    match command {
        Commands::Inspect { bundle, full: _ } => cmd_inspect(&bundle, json, verbose, &registry),
        Commands::Files {
            bundle,
            path,
            category,
            limit,
        } => cmd_files(
            &bundle,
            json,
            path.as_deref(),
            category.as_deref(),
            limit,
            verbose,
            &registry,
        ),
        Commands::Search {
            bundle,
            query,
            regex,
            case_sensitive,
            context,
            max_hits,
            path,
            extensions,
        } => cmd_search(
            &bundle,
            &query,
            regex,
            case_sensitive,
            context,
            max_hits,
            path.as_deref(),
            &extensions,
            json,
            verbose,
        ),
        Commands::Nested {
            bundle,
            entry,
            file,
            max_bytes,
            max_depth,
            max_total_bytes,
        } => cmd_nested(
            &bundle,
            entry.as_deref(),
            file.as_deref(),
            max_bytes,
            max_depth,
            max_total_bytes,
            json,
            verbose,
            &registry,
        ),
        Commands::Timeline {
            bundle,
            from,
            to,
            kind,
            severity,
            source,
            text,
            limit,
        } => cmd_timeline(
            &bundle,
            from.as_deref(),
            to.as_deref(),
            &kind,
            &severity,
            source.as_deref(),
            text.as_deref(),
            limit,
            json,
            verbose,
            &registry,
        ),
        Commands::Diff {
            before,
            after,
            no_text,
        } => cmd_diff(&before, &after, no_text, json, verbose, &registry),
        Commands::Merge {
            bundles,
            labels,
            window,
            limit,
        } => cmd_merge(&bundles, &labels, &window, limit, json, verbose, &registry),
        Commands::Manifest {
            bundle,
            output,
            sign_key,
            signature_out,
            passphrase_env,
        } => cmd_manifest(
            &bundle,
            output.as_deref(),
            sign_key.as_deref(),
            signature_out.as_deref(),
            passphrase_env.as_deref(),
            verbose,
            &registry,
        ),
        Commands::Verify {
            bundle,
            manifest,
            signature,
            public_key,
        } => cmd_verify(
            &bundle,
            &manifest,
            signature.as_deref(),
            public_key.as_deref(),
            json,
            verbose,
        ),
        Commands::PluginSign {
            wasm,
            sign_key,
            output,
            passphrase_env,
        } => cmd_plugin_sign(
            &wasm,
            &sign_key,
            output.as_deref(),
            passphrase_env.as_deref(),
            json,
        ),
        Commands::Keygen {
            output,
            passphrase_env,
        } => cmd_keygen(&output, passphrase_env.as_deref(), json),
        Commands::Export {
            bundle,
            format,
            output,
            force,
            no_redact,
            diff_with,
            manifest,
            title,
            template,
            organization,
            footer,
            accent,
        } => cmd_export(
            &bundle,
            format,
            output.as_deref(),
            force,
            no_redact,
            diff_with.as_deref(),
            manifest.as_deref(),
            title.as_deref(),
            template,
            organization.as_deref(),
            footer.as_deref(),
            accent.as_deref(),
            verbose,
            &registry,
        ),
        Commands::Collect {
            output,
            no_redact,
            logs,
            system_logs,
            max_log_bytes,
            force,
        } => cmd_collect(
            &output,
            no_redact,
            &logs,
            system_logs,
            max_log_bytes,
            force,
            json,
            verbose,
        ),
        Commands::Issue {
            bundle,
            target,
            repo,
            project,
            jira_base,
            api_base,
            title,
            labels,
            issue_type,
            note,
            no_redact,
            max_findings,
            create,
            token_env,
            collect,
            logs,
            system_logs,
            max_log_bytes,
            force,
            out,
        } => cmd_issue(
            IssueCliArgs {
                bundle: bundle.as_deref(),
                target,
                repo: repo.as_deref(),
                project: project.as_deref(),
                jira_base: jira_base.as_deref(),
                api_base: api_base.as_deref(),
                title: title.as_deref(),
                labels: &labels,
                issue_type: issue_type.as_deref(),
                note: note.as_deref(),
                no_redact,
                max_findings,
                create,
                token_env: token_env.as_deref(),
                collect: collect.as_deref(),
                logs: &logs,
                system_logs,
                max_log_bytes,
                force,
                out: out.as_deref(),
            },
            json,
            verbose,
            &registry,
        ),
        Commands::Center { command } => cmd_center(command, json, verbose),
        Commands::Notebook { command } => cmd_notebook(command, json, verbose, &registry),
        Commands::Spec => cmd_spec(json),
        Commands::Schema { name } => cmd_schema(name.as_deref(), json),
        Commands::PluginVerify {
            wasm,
            signature,
            public_key,
        } => cmd_plugin_verify(&wasm, &signature, &public_key, json),
        Commands::Adapters => cmd_adapters(json, &registry),
    }
}

fn main() {
    // Windows main-thread stacks are 1 MiB by default, and the clap-derived
    // command tree covering every subcommand needs more than that in debug
    // builds. Run the CLI on a worker thread with an explicit stack so argument
    // parsing never overflows regardless of the platform's default stack size.
    let worker = std::thread::Builder::new()
        .name("diag-harbor".to_string())
        .stack_size(32 * 1024 * 1024)
        .spawn(cli_main);
    match worker {
        Ok(handle) => {
            if handle.join().is_err() {
                std::process::exit(101);
            }
        }
        Err(err) => {
            eprintln!("[diag-harbor] unable to start worker thread: {err}");
            std::process::exit(1);
        }
    }
}

fn cli_main() {
    // Internal helper mode for hard wall-clock WASM plugin timeouts: the CLI
    // re-executes itself with this argument and kills the child on timeout.
    if std::env::args().nth(1).as_deref() == Some(diag_adapter_wasm::RUNNER_ARG) {
        std::process::exit(diag_adapter_wasm::run_runner_stdio());
    }
    let raw_args: Vec<std::ffi::OsString> = std::env::args_os().collect();
    text::set_lang(text::detect_lang(&raw_args));
    let cmd = text::localize_command(Cli::command());
    let matches = match cmd.try_get_matches_from(raw_args) {
        Ok(m) => m,
        Err(e) => {
            let code = e.exit_code();
            let is_help = matches!(
                e.kind(),
                clap::error::ErrorKind::DisplayHelp
                    | clap::error::ErrorKind::DisplayVersion
                    | clap::error::ErrorKind::DisplayHelpOnMissingArgumentOrSubcommand
            );
            if is_help {
                let _ = e.print();
            } else {
                let rendered = e.render().to_string();
                eprint!("{}", text::localize_clap_error(&rendered));
            }
            std::process::exit(code);
        }
    };
    let cli = Cli::from_arg_matches(&matches).unwrap_or_else(|e| e.exit());
    let json = cli.json;
    match run(cli) {
        Ok(code) => std::process::exit(code),
        Err(err) => {
            let localized = err.localized(text::lang());
            if json {
                let value = serde_json::json!({
                    "ok": false,
                    "error": {
                        "code": err.code(),
                        "message": localized.to_string(),
                        "exit_code": err.exit_code(),
                    }
                });
                eprintln!("{value}");
            } else {
                eprintln!(
                    "{}",
                    tf(
                        "error[{code}]: {message}",
                        &[("code", err.code()), ("message", &localized.to_string())]
                    )
                );
            }
            std::process::exit(err.exit_code());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_definition_is_valid() {
        use clap::CommandFactory;
        Cli::command().debug_assert();
    }

    #[test]
    fn parses_inspect_json_flag_after_subcommand() {
        let cli = Cli::try_parse_from(["diag-harbor", "inspect", "bundle.zip", "--json"]).unwrap();
        assert!(cli.json);
        assert!(matches!(cli.command, Commands::Inspect { .. }));
    }

    #[test]
    fn parses_export_defaults() {
        let cli = Cli::try_parse_from(["diag-harbor", "export", "bundle.zip"]).unwrap();
        match cli.command {
            Commands::Export {
                format,
                no_redact,
                output,
                ..
            } => {
                assert!(matches!(format, ExportFormat::Html));
                assert!(!no_redact);
                assert!(output.is_none());
            }
            _ => panic!("wrong command"),
        }
    }

    #[test]
    fn parses_verify_and_diff() {
        assert!(
            Cli::try_parse_from(["diag-harbor", "verify", "a.zip", "--manifest", "m.json"]).is_ok()
        );
        assert!(Cli::try_parse_from(["diag-harbor", "diff", "a.zip", "b.zip", "--json"]).is_ok());
        assert!(Cli::try_parse_from([
            "diag-harbor",
            "search",
            "a.zip",
            "needle",
            "--regex",
            "--ext",
            ".log"
        ])
        .is_ok());
    }

    #[test]
    fn every_help_string_has_chinese_translation() {
        fn walk(cmd: &clap::Command, missing: &mut Vec<String>) {
            for s in [cmd.get_about(), cmd.get_long_about()]
                .into_iter()
                .flatten()
            {
                let s = s.to_string();
                if !s.is_empty() && !text::has_translation(&s) {
                    missing.push(format!("{}: {s}", cmd.get_name()));
                }
            }
            for a in cmd.get_arguments() {
                for s in [a.get_help(), a.get_long_help()].into_iter().flatten() {
                    let s = s.to_string();
                    if !s.is_empty() && !text::has_translation(&s) {
                        missing.push(format!("{} {}: {s}", cmd.get_name(), a.get_id()));
                    }
                }
            }
            for sub in cmd.get_subcommands() {
                walk(sub, missing);
            }
        }
        let mut cmd = Cli::command();
        cmd.build();
        let mut missing = Vec::new();
        walk(&cmd, &mut missing);
        assert!(
            missing.is_empty(),
            "missing Chinese CLI help translations: {missing:#?}"
        );
    }

    #[test]
    fn chinese_help_is_rendered() {
        text::set_lang(diag_core::i18n::Lang::ZhCn);
        let mut cmd = text::localize_command(Cli::command());
        let help = cmd.render_help().to_string();
        text::set_lang(diag_core::i18n::Lang::En);
        assert!(help.contains("用法："), "{help}");
        assert!(help.contains("子命令"), "{help}");
        assert!(!help.contains("Usage:"), "{help}");
        assert!(help.contains("通用支持包工作台"), "{help}");
    }

    #[test]
    fn detects_language_from_args_and_env() {
        use std::ffi::OsString;
        let args = vec![
            OsString::from("diag-harbor"),
            OsString::from("--lang"),
            OsString::from("zh-CN"),
            OsString::from("inspect"),
        ];
        assert_eq!(text::detect_lang(&args), diag_core::i18n::Lang::ZhCn);
        let args = vec![OsString::from("diag-harbor"), OsString::from("--lang=en")];
        assert_eq!(text::detect_lang(&args), diag_core::i18n::Lang::En);
    }
}
