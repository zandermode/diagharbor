//! `diag-harbor` command-line interface.
//!
//! All work is done by the shared core crates; this binary contains only
//! argument parsing, presentation and exit-code handling. No GUI dependency.

use chrono::{DateTime, Utc};
use clap::{Parser, Subcommand, ValueEnum};
use diag_adapter_wasm::{WasmAdapter, WasmPlugin, WasmPluginLimits};
use diag_adapters::{import_bundle_with_registry, AdapterRegistry, ImportOptions, ImportProgress};
use diag_archive::{
    open_nested_entry, open_with_options, ArchiveLimits, ArchiveOptions, ArchiveReader,
    MAX_RANGE_LENGTH,
};
use diag_core::{
    DiagError, DiagResult, DiagnosticBundle, EventKind, FileCategory, Severity, APP_NAME,
    APP_VERSION,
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
    /// Save and run local analysis notebooks (saved deterministic queries).
    Notebook {
        #[command(subcommand)]
        command: NotebookCommand,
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
    let s = serde_json::to_string_pretty(value)
        .map_err(|e| DiagError::Other(format!("failed to serialize JSON output: {e}")))?;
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
        log(
            verbose,
            1,
            &format!("{:>3}% [{}] {}", p.percent, p.stage.as_str(), p.message),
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
    let s = bundle.summary();
    println!("{APP_NAME} {APP_VERSION} — bundle inspection");
    println!("Bundle ID      : {}", s.bundle_id);
    println!("Title          : {}", s.title);
    println!(
        "Adapter        : {} ({}) v{}",
        s.adapter_name, s.adapter_id, s.adapter_version
    );
    println!("Format         : {}", s.format);
    println!("Source file    : {}", s.source_file_name);
    println!(
        "Source SHA-256 : {}",
        s.source_sha256.as_deref().unwrap_or("not computed")
    );
    println!("Parse status   : {:?}", s.parse_status);
    println!(
        "Authenticity   : {:?} (integrity is not authenticity)",
        s.authenticity
    );
    println!(
        "Host / OS      : {} / {}",
        s.hostname.as_deref().unwrap_or("unknown"),
        s.os.as_deref().unwrap_or("unknown")
    );
    println!(
        "Entries        : {} ({} uncompressed bytes)",
        s.file_count, s.total_uncompressed_bytes
    );
    println!(
        "Logs / events  : {} log sources / {} events ({} errors, {} warnings, {} undated)",
        s.log_count, s.event_count, s.error_count, s.warning_count, s.undated_event_count
    );
    println!(
        "Structured     : {} packages, {} services, {} containers",
        s.package_count, s.service_count, s.container_count
    );
    println!(
        "Findings       : {} ({} critical)",
        s.finding_count, s.critical_finding_count
    );
    if !bundle.findings.is_empty() {
        println!("\nFindings:");
        for f in &bundle.findings {
            println!(
                "  [{}] {} ({:?}, {}): {}",
                f.rule_id,
                f.severity.as_str(),
                f.trust_state,
                f.category,
                f.title
            );
        }
    }
    if !s.limitations.is_empty() {
        println!("\nLimitations:");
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
                    DiagError::Parse(format!(
                        "unknown file category '{c}' (valid: log, config, json, yaml, toml, env, text, binary, command_output, package_list, service_status, manifest, nested_archive, other)"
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
        eprintln!("Showing {} of {} files.", shown.len(), total);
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
        &format!("Opening {} for streaming search", bundle_path.display()),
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
    eprintln!(
        "{} hit(s){} · {} file(s) scanned · {} binary skipped · {} filtered out",
        result.hits.len(),
        if result.truncated { " (truncated)" } else { "" },
        result.files_scanned,
        result.files_skipped_binary,
        result.files_skipped_filter
    );
    Ok(0)
}

fn parse_utc(s: &str) -> DiagResult<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(s)
        .map(|t| t.with_timezone(&Utc))
        .map_err(|e| DiagError::Parse(format!("invalid RFC 3339 timestamp '{s}': {e}")))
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
            return Err(DiagError::Parse(
                "--from must not be later than --to".into(),
            ));
        }
    }
    let mut kind_filter = Vec::new();
    for k in kinds {
        let found = EventKind::ALL
            .into_iter()
            .find(|x| x.as_str().eq_ignore_ascii_case(k.trim()))
            .ok_or_else(|| DiagError::Parse(format!("unknown event kind '{k}'")))?;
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
            other => return Err(DiagError::Parse(format!("unknown severity '{other}'"))),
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
    for e in &timeline.entries {
        let ts = e
            .timestamp_utc
            .map(|t| t.format("%Y-%m-%dT%H:%M:%S%.3fZ").to_string())
            .unwrap_or_else(|| "undated".into());
        let loc = match e.evidence.line {
            Some(l) => format!("{}:{}", e.evidence.source_path, l),
            None => e.evidence.source_path.clone(),
        };
        println!(
            "{ts}  {:<8} {:<8} {:<8} {}  [{}]",
            e.severity.as_str(),
            e.kind.as_str(),
            format!("{:?}", e.timezone).to_lowercase(),
            e.message,
            loc
        );
    }
    if !timeline.undated.is_empty() {
        println!("\nUndated events (no explicit timezone; NOT placed on the UTC axis):");
        for e in &timeline.undated {
            let raw = e.timestamp_raw.as_deref().unwrap_or("no timestamp");
            println!(
                "  raw=\"{raw}\"  {:<8} {:<8} {}  [{}]",
                e.severity.as_str(),
                e.kind.as_str(),
                e.message,
                e.evidence.source_path
            );
        }
    }
    eprintln!(
        "{} dated event(s) shown of {} matched; {} undated matched{}",
        timeline.entries.len(),
        timeline.matched_dated,
        timeline.matched_undated,
        if timeline.truncated {
            "; output truncated"
        } else {
            ""
        }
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
    log(verbose, 1, "Importing 'before' bundle");
    let b_bundle = import_with_logging(before, verbose, registry)?;
    log(verbose, 1, "Importing 'after' bundle");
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
    println!("Bundle diff");
    println!("  before: {} ({})", diff.before_title, diff.before_id);
    println!("  after : {} ({})", diff.after_title, diff.after_id);
    println!(
        "  files : {} added, {} removed, {} modified, {} unchanged, {} unknown",
        s.files_added, s.files_removed, s.files_modified, s.files_unchanged, s.files_unknown
    );
    println!(
        "  packages: {} added, {} removed, {} modified · services changed: {} · containers changed: {}",
        s.packages_added, s.packages_removed, s.packages_modified, s.services_changed, s.containers_changed
    );
    println!(
        "  runtime changed: {} · network changed: {} · system fields changed: {}",
        s.runtime_changed, s.network_changed, s.system_changed
    );
    println!(
        "  events: {} -> {} ({:+}) · errors: {} -> {} ({:+}) · warnings: {} -> {} ({:+})",
        diff.event_counts.before,
        diff.event_counts.after,
        diff.event_counts.delta,
        diff.error_counts.before,
        diff.error_counts.after,
        diff.error_counts.delta,
        diff.warning_counts.before,
        diff.warning_counts.after,
        diff.warning_counts.delta
    );
    println!(
        "  text: +{} / -{} lines across {} file(s)",
        s.line_additions, s.line_deletions, s.text_files_diffed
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
        return Err(DiagError::Parse(
            "--file requires a nested archive entry path".into(),
        ));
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
            println!("No entries look like nested archives.");
        } else {
            println!(
                "Nested archive candidates in {} ({}):",
                bundle.metadata.title,
                candidates.len()
            );
            for e in &candidates {
                println!("  {:<10} {:>12}  {}", e.kind.as_str(), e.size, e.path);
            }
            println!(
                "\nNested archives are never auto-expanded. Run `nested <bundle> <entry>` to inspect one in memory."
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
        "Nested archive: {entry_path} ({}, depth {})",
        nested.format().as_str(),
        nested.nested_depth()
    );
    println!(
        "  entries: {} ({} uncompressed bytes)",
        nested.entries().len(),
        total
    );
    println!(
        "  limits : depth <= {}, total <= {} bytes, entry <= {} bytes",
        limits.max_nested_depth, limits.max_total_uncompressed, limits.max_entry_size
    );
    for e in nested.entries() {
        println!("  {:<10} {:>12}  {}", e.kind.as_str(), e.size, e.path);
    }
    if let Some((path, size, returned, truncated, valid_utf8, text)) = preview {
        println!(
            "\nFile: {path} ({size} bytes, showing {returned} bytes{}{})",
            if truncated { ", truncated" } else { "" },
            if valid_utf8 {
                ""
            } else {
                ", not valid UTF-8 (lossy)"
            }
        );
        println!("{text}");
    }
    println!("\nNested archive opened in memory only; nothing was extracted to disk.");
    Ok(0)
}

fn parse_duration_seconds(raw: &str) -> DiagResult<u64> {
    let text = raw.trim().to_ascii_lowercase();
    if text.is_empty() {
        return Err(DiagError::Parse("empty duration".into()));
    }
    if text.ends_with("ms") {
        return Err(DiagError::Parse(
            "millisecond windows are not supported; use seconds (s), minutes (m) or hours (h)"
                .into(),
        ));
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
        DiagError::Parse(format!(
            "invalid duration '{raw}' (examples: 30s, 5m, 1h, 0s)"
        ))
    })?;
    value
        .checked_mul(multiplier)
        .ok_or_else(|| DiagError::Parse(format!("duration '{raw}' is too large")))
}

fn format_merged_event_line(item: &MergedEvent) -> String {
    let time = item
        .event
        .timestamp_utc
        .map(|t| t.format("%Y-%m-%dT%H:%M:%SZ").to_string())
        .unwrap_or_else(|| "undated".to_string());
    let location = match item.event.evidence.line {
        Some(line) => format!("{}:{}", item.event.evidence.source_path, line),
        None => item.event.evidence.source_path.clone(),
    };
    format!(
        "{} [{}] {:<8} {} ({})",
        time,
        item.host,
        item.event.severity.as_str(),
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
        return Err(DiagError::Parse(format!(
            "{} --label value(s) supplied for {} bundle(s); labels must match bundles in order",
            labels.len(),
            bundle_paths.len()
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
    println!("Cross-host merged view");
    println!("  bundles   : {}", merged.hosts.len());
    println!(
        "  events    : {} dated ({} shown), {} undated ({} shown){}",
        merged.matched_dated,
        merged.entries.len(),
        merged.matched_undated,
        merged.undated.len(),
        if merged.truncated { " [truncated]" } else { "" }
    );
    println!("  findings  : {}", merged.findings.len());
    println!(
        "  clusters  : {} (window {}s){}",
        merged.clusters.len(),
        merged.options.window_seconds,
        if merged.clusters_truncated {
            " [capped]"
        } else {
            ""
        }
    );

    println!("\nHosts:");
    for host in &merged.hosts {
        println!(
            "  - {} [{}] hostname={} os={} dated={} undated={} findings={}",
            host.label,
            host.bundle_id,
            host.hostname.as_deref().unwrap_or("unknown"),
            host.os.as_deref().unwrap_or("unknown"),
            host.dated_event_count,
            host.undated_event_count,
            host.finding_count
        );
    }

    if !merged.findings.is_empty() {
        println!("\nFindings (most severe first):");
        for item in &merged.findings {
            println!(
                "  - [{}] {} {}: {} (inferred by rule)",
                item.finding.severity.as_str(),
                item.host,
                item.finding.rule_id,
                item.finding.title
            );
        }
    }

    if !merged.clusters.is_empty() {
        println!(
            "\nCorrelation clusters (window {}s):",
            merged.options.window_seconds
        );
        for cluster in &merged.clusters {
            println!(
                "  - {} .. {}  hosts: {}  events: {} ({} error, {} warning){}",
                cluster.start.format("%Y-%m-%dT%H:%M:%SZ"),
                cluster.end.format("%Y-%m-%dT%H:%M:%SZ"),
                cluster.hosts.join(", "),
                cluster.event_count,
                cluster.error_count,
                cluster.warning_count,
                if cluster.cross_host {
                    "  CROSS-HOST"
                } else {
                    ""
                }
            );
            for sample in &cluster.sample_events {
                println!("      {}", format_merged_event_line(sample));
            }
        }
    }

    const TEXT_EVENT_LIMIT: usize = 200;
    println!(
        "\nMerged timeline ({} dated event(s), showing up to {}):",
        merged.matched_dated, TEXT_EVENT_LIMIT
    );
    for item in merged.entries.iter().take(TEXT_EVENT_LIMIT) {
        println!("  {}", format_merged_event_line(item));
    }
    if merged.entries.len() > TEXT_EVENT_LIMIT {
        println!(
            "  ... {} more dated event(s) omitted; use --json or raise --limit",
            merged.entries.len() - TEXT_EVENT_LIMIT
        );
    }

    if !merged.undated.is_empty() {
        println!(
            "\nUndated events ({}; not placed on the UTC axis):",
            merged.undated.len()
        );
        for item in merged.undated.iter().take(TEXT_EVENT_LIMIT) {
            println!("  {}", format_merged_event_line(item));
        }
        if merged.undated.len() > TEXT_EVENT_LIMIT {
            println!(
                "  ... {} more undated event(s) omitted; use --json or raise --limit",
                merged.undated.len() - TEXT_EVENT_LIMIT
            );
        }
    }

    if !merged.notes.is_empty() {
        println!("\nNotes:");
        for note in &merged.notes {
            println!("  - {note}");
        }
    }
}

fn parse_kinds(kinds: &[String]) -> DiagResult<Vec<EventKind>> {
    let mut out = Vec::new();
    for k in kinds {
        let found = EventKind::ALL
            .into_iter()
            .find(|x| x.as_str().eq_ignore_ascii_case(k.trim()))
            .ok_or_else(|| DiagError::Parse(format!("unknown event kind '{k}'")))?;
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
            other => return Err(DiagError::Parse(format!("unknown severity '{other}'"))),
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
                return Err(DiagError::Parse(
                    "--regex, --case-sensitive, --search-path and --ext require --search".into(),
                ));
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
                println!("Notebook saved: {} ({})", record.name, record.id);
                println!("  database: {}", db_path.display());
                println!(
                    "  query   : {}",
                    serde_json::to_string(&record.query).unwrap_or_default()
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
                println!("No saved notebooks in {}.", db_path.display());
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
            let record = store
                .find_notebook(&notebook)?
                .ok_or_else(|| DiagError::NotFound(format!("notebook not found: {notebook}")))?;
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
            println!("Notebook: {} ({})", record.name, record.id);
            println!("Bundle  : {} [{}]", result.bundle_title, result.bundle_id);
            if let Some(search) = &result.search {
                println!(
                    "Search  : \"{}\" — {} hit(s), {} file(s) scanned, {} skipped (binary), {} skipped (filter){}",
                    search.query,
                    search.hits.len(),
                    search.files_scanned,
                    search.files_skipped_binary,
                    search.files_skipped_filter,
                    if search.truncated { " [truncated]" } else { "" }
                );
                for hit in &search.hits {
                    println!(
                        "  {}:{}:{}: {}",
                        hit.path, hit.line, hit.column, hit.line_text
                    );
                }
            }
            if let Some(timeline) = &result.timeline {
                println!(
                    "Timeline: {} dated ({} shown), {} undated{}",
                    timeline.matched_dated,
                    timeline.entries.len(),
                    timeline.matched_undated,
                    if timeline.truncated {
                        " [truncated]"
                    } else {
                        ""
                    }
                );
                for event in &timeline.entries {
                    let ts = event
                        .timestamp_utc
                        .map(|t| t.format("%Y-%m-%dT%H:%M:%SZ").to_string())
                        .unwrap_or_else(|| "undated".to_string());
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
                        "  [undated] {:<8} {} ({})",
                        event.severity.as_str(),
                        event.message,
                        event.evidence.source_path
                    );
                }
            }
            if let Some(findings) = &result.findings {
                println!("Findings: {}", findings.len());
                for f in findings {
                    println!(
                        "  [{}] {}: {} ({}, {})",
                        f.severity.as_str(),
                        f.rule_id,
                        f.title,
                        f.category,
                        format!("{:?}", f.trust_state).to_ascii_lowercase()
                    );
                }
            }
            if !result.notes.is_empty() {
                println!("Notes:");
                for note in &result.notes {
                    println!("  - {note}");
                }
            }
            Ok(0)
        }
        NotebookCommand::Delete { notebook, db } => {
            let db_path = resolve_db_path(db.as_deref());
            let store = Store::open(&db_path)?;
            let record = store
                .find_notebook(&notebook)?
                .ok_or_else(|| DiagError::NotFound(format!("notebook not found: {notebook}")))?;
            store.delete_notebook(&record.id)?;
            if json {
                print_json(&serde_json::json!({
                    "deleted": true,
                    "id": record.id,
                    "name": record.name,
                }))?;
            } else {
                println!("Deleted notebook: {} ({})", record.name, record.id);
            }
            Ok(0)
        }
    }
}

fn passphrase_from_env(var: &str) -> DiagResult<String> {
    let value = std::env::var(var).map_err(|_| {
        DiagError::Parse(format!(
            "environment variable '{var}' is not set; it must hold the signing key passphrase"
        ))
    })?;
    if value.is_empty() {
        return Err(DiagError::Parse(format!(
            "environment variable '{var}' is empty; it must hold the signing key passphrase"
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
        return Err(DiagError::Parse(
            "--sign-key requires --output so the exact signed manifest bytes are stored".into(),
        ));
    }
    if signature_out.is_some() && sign_key.is_none() {
        return Err(DiagError::Parse(
            "--signature-out requires --sign-key".into(),
        ));
    }
    if passphrase_env.is_some() && sign_key.is_none() {
        return Err(DiagError::Parse(
            "--passphrase-env requires --sign-key".into(),
        ));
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
            eprintln!("Manifest written to {}", path.display());
            eprintln!("Signature written to {}", sig_path.display());
            eprintln!("Key id      : {}", signature.key_id);
            eprintln!("Public key  : {}", signature.public_key);
            eprintln!("Share the public key out of band; verification trusts a signature only when --public-key matches it.");
        } else {
            write_manifest(path, &manifest)?;
            eprintln!("Manifest written to {}", path.display());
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
        println!("Ed25519 signing key generated");
        println!("  key file  : {}", output.display());
        println!("  key id    : {}", key_file.key_id);
        println!("  public key: {}", key_file.public_key);
        println!(
            "  encrypted : {}",
            if encrypted {
                "yes (Argon2id + AES-256-GCM)"
            } else {
                "no"
            }
        );
        println!("  WARNING   : {}", key_file.warning);
        println!("  Note      : local keys are not a PKI or identity certificate; share the public key out of band.");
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
            DiagError::NotFound(format!("WASM plugin not found: {}", wasm_path.display()))
        } else {
            DiagError::Io(format!("{}: {e}", wasm_path.display()))
        }
    })?;
    if !meta.is_file() {
        return Err(DiagError::Io(format!(
            "{} is not a regular file",
            wasm_path.display()
        )));
    }
    let max_bytes = WasmPluginLimits::default().max_module_bytes as u64;
    if meta.len() > max_bytes {
        return Err(DiagError::LimitExceeded(format!(
            "WASM plugin {} is {} bytes, limit is {max_bytes} bytes",
            wasm_path.display(),
            meta.len()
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
        println!("WASM plugin signed");
        println!("  wasm       : {}", wasm_path.display());
        println!("  signature  : {}", sig_path.display());
        println!("  key id     : {}", signature.key_id);
        println!("  public key : {}", signature.public_key);
        println!("  wasm sha256: {}", signature.manifest_sha256);
        println!("  Note       : local keys are not a PKI; share the public key out of band and load with --plugin-signature/--plugin-public-key.");
    }
    Ok(0)
}

fn resolve_public_key(value: &str) -> DiagResult<String> {
    let path = Path::new(value);
    if path.is_file() {
        let raw = read_manifest_file(path)?;
        let parsed: serde_json::Value = serde_json::from_str(&raw)
            .map_err(|e| DiagError::Parse(format!("public key file is not valid JSON: {e}")))?;
        let key = parsed
            .get("public_key")
            .and_then(|v| v.as_str())
            .ok_or_else(|| {
                DiagError::Parse(format!(
                    "{} does not contain a public_key field",
                    path.display()
                ))
            })?;
        return Ok(key.trim().to_string());
    }
    Ok(value.trim().to_string())
}

fn read_manifest_file(path: &Path) -> DiagResult<String> {
    let meta = std::fs::metadata(path).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            DiagError::NotFound(format!("manifest not found: {}", path.display()))
        } else {
            DiagError::Io(format!("{}: {e}", path.display()))
        }
    })?;
    if meta.len() > MAX_MANIFEST_FILE_BYTES {
        return Err(DiagError::LimitExceeded(format!(
            "manifest file is {} bytes, limit is {} bytes",
            meta.len(),
            MAX_MANIFEST_FILE_BYTES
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
        return Err(DiagError::Parse("--public-key requires --signature".into()));
    }
    log(verbose, 1, "Reading manifest");
    let manifest_json = read_manifest_file(manifest_path)?;
    let signature_json = match signature_path {
        Some(p) => {
            log(verbose, 1, "Reading signature");
            Some(read_manifest_file(p)?)
        }
        None => None,
    };
    let expected_key = match public_key {
        Some(value) => Some(resolve_public_key(value)?),
        None => None,
    };
    log(verbose, 1, "Opening bundle and verifying");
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
        println!("Integrity verification");
        println!("  bundle      : {}", bundle_path.display());
        println!("  manifest    : {}", manifest_path.display());
        println!(
            "  schema      : {}",
            if report.manifest_schema_valid {
                "valid".to_string()
            } else {
                format!("INVALID ({})", report.manifest_schema_errors.join("; "))
            }
        );
        println!(
            "  result      : {}",
            if passed {
                "INTEGRITY VERIFIED"
            } else {
                "FAILED / INCOMPLETE"
            }
        );
        match &report.signature {
            None => println!("  signature   : not provided"),
            Some(sig) => {
                let trusted = match sig.trusted_key_match {
                    Some(true) => "matches supplied key",
                    Some(false) => "DOES NOT match supplied key",
                    None => "no expected key supplied (self-asserted)",
                };
                println!(
                    "  signature   : {:?} (key {}, {}){}",
                    sig.status,
                    sig.key_id.as_deref().unwrap_or("unknown"),
                    trusted,
                    sig.detail
                        .as_deref()
                        .map(|d| format!(" — {d}"))
                        .unwrap_or_default()
                );
            }
        }
        println!(
            "  authenticity: {}",
            match report.authenticity {
                diag_core::AuthenticityStatus::SignedTrusted =>
                    "SIGNED_TRUSTED — signature verified against supplied key; not a PKI identity",
                diag_core::AuthenticityStatus::IntegrityVerifiedOnly =>
                    "INTEGRITY VERIFIED ONLY — origin not authenticated",
                diag_core::AuthenticityStatus::NotVerified =>
                    "NOT VERIFIED — integrity is not authenticity",
            }
        );
        println!(
            "  files       : {} total, {} ok, {} mismatched, {} missing, {} unexpected, {} unreadable",
            s.files_total,
            s.files_ok,
            s.files_mismatched,
            s.files_missing,
            s.files_unexpected,
            s.files_unreadable
        );
        println!(
            "  bundle      : {} field(s) checked, {} mismatched",
            s.bundle_fields_checked, s.bundle_fields_mismatched
        );
        for f in &report.files {
            if f.status != diag_evidence::CheckStatus::Ok {
                println!(
                    "  - {:?} {} {}",
                    f.status,
                    f.path,
                    f.detail.as_deref().unwrap_or("")
                );
            }
        }
        for c in &report.bundle_checks {
            if c.status != diag_evidence::CheckStatus::Ok {
                println!(
                    "  - {:?} {}: expected {}, actual {}",
                    c.status, c.field, c.expected, c.actual
                );
            }
        }
        for e in &report.unexpected_entries {
            println!("  - Unexpected {e}");
        }
        for note in &report.notes {
            println!("  note        : {note}");
        }
    }
    if passed {
        Ok(0)
    } else {
        let message = if !report.integrity_verified {
            "integrity verification failed or was incomplete"
        } else {
            "manifest signature verification failed"
        };
        let err = DiagError::Verification(message.into());
        if !json {
            eprintln!("error[{}]: {}", err.code(), err);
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
            return Err(DiagError::Export(format!(
                "refusing to write output over input file {}",
                p.display()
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
            DiagError::Export(format!(
                "refusing to overwrite existing file {} (pass --force to replace it)",
                path.display()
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
    log(verbose, 1, "Importing bundle");
    let bundle = import_with_logging(bundle_path, verbose, registry)?;

    let diff = match diff_with {
        Some(other) => {
            if same_file(bundle_path, other) {
                return Err(DiagError::Parse(
                    "--diff-with must refer to a different bundle".into(),
                ));
            }
            log(verbose, 1, "Importing comparison bundle");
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
            eprintln!(
                "Exported {} report ({}, redaction {}) to {}",
                match format {
                    ExportFormat::Html => "HTML",
                    ExportFormat::Markdown => "Markdown",
                    ExportFormat::Json => "JSON",
                },
                REPORT_FORMAT_VERSION,
                if options.redaction.is_some() {
                    "on"
                } else {
                    "OFF"
                },
                path.display()
            );
        }
        None => print_text(&content)?,
    }
    Ok(0)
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
        println!(
            "{:<12} {:<20} v{:<8} [{}]",
            a.id(),
            a.name(),
            a.version(),
            a.status().as_str()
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
    verbose: u8,
) -> DiagResult<AdapterRegistry> {
    if plugin_signature.is_some() != plugin_public_key.is_some() {
        return Err(DiagError::Parse(
            "--plugin-signature and --plugin-public-key must be supplied together".into(),
        ));
    }
    if plugin_signature.is_some() && plugins.is_empty() {
        return Err(DiagError::Parse(
            "--plugin-signature/--plugin-public-key require at least one --plugin".into(),
        ));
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
            return Err(DiagError::Adapter(format!(
                "WASM plugin '{}' ({}) declares id '{id}', which collides with an adapter that is already registered; refusing to override it",
                plugin.info().name,
                path.display()
            )));
        }
        log(
            verbose,
            1,
            &format!(
                "Loaded WASM plugin '{id}' v{} from {} (sha256 {})",
                plugin.info().version,
                path.display(),
                plugin.sha256()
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
        Commands::Notebook { command } => cmd_notebook(command, json, verbose, &registry),
        Commands::Adapters => cmd_adapters(json, &registry),
    }
}

fn main() {
    // Internal helper mode for hard wall-clock WASM plugin timeouts: the CLI
    // re-executes itself with this argument and kills the child on timeout.
    if std::env::args().nth(1).as_deref() == Some(diag_adapter_wasm::RUNNER_ARG) {
        std::process::exit(diag_adapter_wasm::run_runner_stdio());
    }
    let cli = Cli::parse();
    let json = cli.json;
    match run(cli) {
        Ok(code) => std::process::exit(code),
        Err(err) => {
            if json {
                let value = serde_json::json!({
                    "ok": false,
                    "error": {
                        "code": err.code(),
                        "message": err.to_string(),
                        "exit_code": err.exit_code(),
                    }
                });
                eprintln!("{value}");
            } else {
                eprintln!("error[{}]: {}", err.code(), err);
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
}
