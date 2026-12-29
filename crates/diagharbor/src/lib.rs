//! # DiagHarbor developer API
//!
//! A stable, curated facade over the DiagHarbor core crates for applications
//! that want to open, search, analyze, report on, collect or verify diagnostic
//! bundles without depending on every internal crate.
//!
//! ```no_run
//! use diagharbor::report::{ReportFormat, ReportRequest};
//!
//! # fn main() -> diagharbor::DiagResult<()> {
//! // Open any supported bundle (ZIP, 7z, TAR, TAR.GZ, TAR.XZ or directory).
//! let bundle = diagharbor::open_bundle("support-bundle.zip")?;
//! println!("{} findings on {}", bundle.findings.len(), bundle.host.hostname.value().map(String::as_str).unwrap_or("unknown host"));
//!
//! // Search the raw archive contents.
//! let hits = diagharbor::search_bundle("support-bundle.zip", "connection refused", &Default::default())?;
//! println!("{} hits", hits.hits.len());
//!
//! // Render a redacted Markdown report.
//! let report = diagharbor::report::render(
//!     &bundle,
//!     &ReportRequest { format: ReportFormat::Markdown, ..ReportRequest::default() },
//! )?;
//! # let _ = report;
//! # Ok(())
//! # }
//! ```
//!
//! ## Stability policy
//!
//! - The crate version follows the workspace SemVer version. Breaking changes
//!   to the public API bump the major version of [`API_VERSION`] (currently
//!   `1.0`).
//! - Additive changes (new functions, new optional fields with `Default`) may
//!   land in minor releases.
//! - The wire formats (Unified IR, DiagHarbor Collection, Evidence Manifest,
//!   plugin ABI) are specified in `docs/SPECIFICATION.md` and versioned
//!   independently via [`SPEC_VERSION`], [`SCHEMA_VERSION`] and
//!   [`diag_collect::COLLECTION_SCHEMA_VERSION`].
//!
//! See `docs/DEVELOPER_API.md` for the full guide.

use std::path::Path;

pub use diag_core::{
    AuthenticityStatus, BundleSummary, DiagError, DiagResult, DiagnosticBundle, DiagnosticEvent,
    DiagnosticFinding, ParseStatus, Severity, TrustState, ADAPTER_API_VERSION, APP_NAME,
    APP_VERSION, SCHEMA_VERSION, SPEC_VERSION,
};

/// Version of this developer API surface.
pub const API_VERSION: &str = "1.0";

/// Options for opening and importing a bundle.
#[derive(Debug, Clone, Default)]
pub struct OpenOptions {
    /// Maximum bytes of each log file parsed into events.
    pub max_log_bytes: Option<u64>,
    /// Disable JSON Schema validation of the resulting bundle (not recommended).
    pub skip_validation: bool,
}

/// Open and import a bundle with the built-in adapter registry.
///
/// Supports ZIP, 7z, TAR, TAR.GZ, TAR.XZ archives and directories. The
/// returned bundle has been detected, parsed, analyzed and schema-validated.
pub fn open_bundle(path: impl AsRef<Path>) -> DiagResult<DiagnosticBundle> {
    open_bundle_with_options(path, &OpenOptions::default())
}

/// Open and import a bundle with explicit options.
pub fn open_bundle_with_options(
    path: impl AsRef<Path>,
    options: &OpenOptions,
) -> DiagResult<DiagnosticBundle> {
    let registry = diag_adapters::AdapterRegistry::new();
    open_bundle_with_registry_and_options(path, &registry, options)
}

/// Open and import a bundle with a caller-supplied adapter registry (for
/// example one extended with third-party or WebAssembly adapters).
pub fn open_bundle_with_registry(
    path: impl AsRef<Path>,
    registry: &diag_adapters::AdapterRegistry,
) -> DiagResult<DiagnosticBundle> {
    open_bundle_with_registry_and_options(path, registry, &OpenOptions::default())
}

/// Open and import a bundle with a caller-supplied registry and options.
pub fn open_bundle_with_registry_and_options(
    path: impl AsRef<Path>,
    registry: &diag_adapters::AdapterRegistry,
    options: &OpenOptions,
) -> DiagResult<DiagnosticBundle> {
    let mut import = diag_adapters::ImportOptions::default();
    if let Some(max) = options.max_log_bytes {
        import.max_log_bytes = max;
    }
    import.validate_schema = !options.skip_validation;
    diag_adapters::import_bundle_with_registry(path, &import, registry, |_| {})
}

/// Search the raw contents of a bundle archive (streaming, read-only).
///
/// Returns line-level hits with optional context lines; binary files and
/// symlinks are never followed. See [`diag_search::SearchOptions`].
pub fn search_bundle(
    path: impl AsRef<Path>,
    query: &str,
    options: &diag_search::SearchOptions,
) -> DiagResult<diag_search::SearchResult> {
    let archive_options = diag_archive::ArchiveOptions::default();
    let reader = diag_archive::open_with_options(path.as_ref(), &archive_options)?;
    diag_search::search_reader(reader.as_ref(), query, options)
}

/// Build the merged timeline for a bundle. Undated events are returned
/// separately by the timeline; timestamps are normalised to UTC only when an
/// explicit zone is present.
pub fn build_timeline(
    bundle: &DiagnosticBundle,
    query: &diag_timeline::TimelineQuery,
) -> diag_timeline::Timeline {
    diag_timeline::build_timeline(&bundle.events, query)
}

/// Compare two bundles (before vs after) and return the structured diff.
///
/// Both bundles are imported with the built-in adapter registry. Set
/// `include_text` to `false` to skip line-level text diffs.
pub fn compare_bundles(
    before: impl AsRef<Path>,
    after: impl AsRef<Path>,
    include_text: bool,
) -> DiagResult<diag_diff::BundleDiff> {
    let before_bundle = open_bundle(&before)?;
    let after_bundle = open_bundle(&after)?;
    let archive_options = diag_archive::ArchiveOptions::default();
    let before_reader = diag_archive::open_with_options(before.as_ref(), &archive_options)?;
    let after_reader = diag_archive::open_with_options(after.as_ref(), &archive_options)?;
    let mut options = diag_diff::DiffOptions::default();
    if !include_text {
        options.max_text_diff_files = 0;
    }
    diag_diff::diff_bundles_with_options(
        &before_bundle,
        before_reader.as_ref(),
        &after_bundle,
        after_reader.as_ref(),
        &options,
    )
}

/// Merge timelines and findings from multiple bundles for cross-host
/// correlation (UTC timeline, per-host findings, anchor-based clusters).
pub fn merge_bundles(
    bundles: &[DiagnosticBundle],
    labels: &[Option<String>],
    options: &diag_merge::MergeOptions,
) -> diag_merge::MergedTimeline {
    diag_merge::merge_bundles(bundles, labels, options)
}

/// Report rendering with the stable facade types.
pub mod report {
    pub use diag_report::{
        render_html, render_json, render_markdown, ReportBranding, ReportOptions, ReportTemplate,
        REPORT_FORMAT_VERSION,
    };

    use diag_core::{DiagResult, DiagnosticBundle};
    use diag_redact::RedactionConfig;

    /// Output format of a rendered report.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum ReportFormat {
        Html,
        Markdown,
        Json,
    }

    /// High-level report request. Redaction is enabled by default.
    #[derive(Debug, Clone)]
    pub struct ReportRequest {
        pub format: ReportFormat,
        pub template: ReportTemplate,
        /// Apply the default redaction pass to every bundle-derived string.
        pub redact: bool,
        pub title: Option<String>,
        pub organization: Option<String>,
        pub footer: Option<String>,
        pub accent: Option<String>,
    }

    impl Default for ReportRequest {
        fn default() -> Self {
            Self {
                format: ReportFormat::Html,
                template: ReportTemplate::Standard,
                redact: true,
                title: None,
                organization: None,
                footer: None,
                accent: None,
            }
        }
    }

    impl ReportRequest {
        /// Convert into the low-level [`ReportOptions`].
        pub fn to_options(&self) -> ReportOptions {
            ReportOptions {
                title: self.title.clone(),
                redaction: if self.redact {
                    Some(RedactionConfig::default())
                } else {
                    None
                },
                template: self.template,
                branding: ReportBranding {
                    organization: self.organization.clone(),
                    footer: self.footer.clone(),
                    accent_color: self.accent.clone(),
                },
                ..ReportOptions::default()
            }
        }
    }

    /// Render a report in the requested format.
    pub fn render(bundle: &DiagnosticBundle, request: &ReportRequest) -> DiagResult<String> {
        let options = request.to_options();
        match request.format {
            ReportFormat::Html => render_html(bundle, &options),
            ReportFormat::Markdown => render_markdown(bundle, &options),
            ReportFormat::Json => render_json(bundle, &options),
        }
    }
}

/// Local system collection into a DiagHarbor Collection (directory or `.zip`).
pub mod collect {
    pub use diag_collect::{
        collect_system, is_zip_output, write_collection, CollectedFile, Collection,
        CollectionManifest, CollectionOptions, CollectorInfo, CollectorStatus, HardwareFacts,
        HostFacts, InterfaceFact, NetworkFacts, ProcessFact, RedactionClaim,
        COLLECTION_COLLECTOR_NAME, COLLECTION_FILE, COLLECTION_SCHEMA_VERSION,
        DEFAULT_MAX_LOG_BYTES,
    };
}

/// Re-exported adapter registry types for custom adapter and plugin setups.
pub mod adapters {
    pub use diag_adapters::{
        AdapterInfo, AdapterRegistry, AdapterStatus, DetectionResult, DiagnosticAdapter,
        ImportOptions, ImportProgress, ImportStage,
    };
}

/// Re-exported search, timeline, diff, merge and redaction types.
pub mod analysis {
    pub use diag_diff::{BundleDiff, DiffOptions};
    pub use diag_merge::{MergeOptions, MergedTimeline};
    pub use diag_redact::{redact_text, RedactionCategory, RedactionConfig, RedactionResult};
    pub use diag_search::{search_reader, SearchHit, SearchOptions, SearchResult};
    pub use diag_timeline::{build_timeline as timeline_for_events, Timeline, TimelineQuery};
}

/// One-click issue reporting for third-party applications.
///
/// Open a bundle (or collect the local system first), render a redacted draft
/// for GitHub Issues, GitLab Issues or Jira, and optionally create the issue
/// through the tracker API.
pub mod issue {
    pub use diag_issue::{
        create_issue, credentials_from_env, render_issue_draft, resolve_jira_base_url,
        resolve_token, CreatedIssue, DraftRedaction, IssueCredentials, IssueDraft, IssueOptions,
        IssueSummary, IssueTarget, DEFAULT_JIRA_ISSUE_TYPE, DEFAULT_MAX_FINDINGS,
        ISSUE_DRAFT_VERSION,
    };

    use crate::open_bundle;
    use diag_collect::{collect_system, write_collection, CollectionOptions};
    use diag_core::{DiagError, DiagResult};
    use std::path::Path;

    /// Result of [`submit`]: the rendered draft and, when credentials were
    /// supplied, the issue created by the tracker.
    #[derive(Debug, Clone)]
    pub struct IssueOutcome {
        pub draft: IssueDraft,
        pub created: Option<CreatedIssue>,
    }

    /// Render a redacted issue draft from a bundle path using the default adapter registry.
    pub fn draft_from_path(
        path: impl AsRef<Path>,
        options: &IssueOptions,
    ) -> DiagResult<IssueDraft> {
        let bundle = open_bundle(path)?;
        render_issue_draft(&bundle, options)
    }

    /// Open the bundle, render the draft and, when `credentials` is `Some`,
    /// create the issue through the tracker API.
    pub fn submit(
        path: impl AsRef<Path>,
        options: &IssueOptions,
        credentials: Option<&IssueCredentials>,
    ) -> DiagResult<IssueOutcome> {
        let draft = draft_from_path(path, options)?;
        let created = match credentials {
            Some(credentials) => Some(create_issue(&draft, credentials)?),
            None => None,
        };
        Ok(IssueOutcome { draft, created })
    }

    /// One-click diagnostic bundle generation and issue reporting: collect the
    /// local system into `output` (directory or `.zip`), open the resulting
    /// collection, render the draft and optionally create the issue.
    pub fn collect_and_submit(
        collect: &CollectionOptions,
        output: impl AsRef<Path>,
        force: bool,
        options: &IssueOptions,
        credentials: Option<&IssueCredentials>,
    ) -> DiagResult<IssueOutcome> {
        let output = output.as_ref();
        if output.exists() && !force {
            return Err(DiagError::Export(format!(
                "refusing to overwrite existing output {} (pass force to replace it)",
                output.display()
            )));
        }
        let collection = collect_system(collect)?;
        write_collection(&collection, output, force)?;
        submit(output, options, credentials)
    }
}
