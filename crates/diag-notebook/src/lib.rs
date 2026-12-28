//! Local analysis notebooks: saved, deterministic query definitions.
//!
//! A notebook is not a script and executes no user-supplied code. It is a
//! declarative JSON query with up to three optional sections:
//!
//! * `search` — a literal or regex content search over archive entries,
//! * `timeline` — event filters (kind, severity, text, source),
//! * `findings` — a minimum severity and/or category filter over rule findings.
//!
//! Running a notebook re-executes those queries against a bundle with the
//! existing streaming search and timeline engines. Results are deterministic
//! for the same bundle and options; nothing is persisted or uploaded.

use diag_archive::ArchiveReader;
use diag_core::{DiagError, DiagResult, DiagnosticBundle, DiagnosticFinding, EventKind, Severity};
use diag_search::{search_reader, SearchOptions, SearchResult};
use diag_timeline::{build_timeline, Timeline, TimelineQuery};
use serde::{Deserialize, Serialize};

/// Content search section of a notebook.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NotebookSearch {
    /// Literal text, or a regular expression when `regex` is true.
    pub query: String,
    #[serde(default)]
    pub regex: bool,
    #[serde(default)]
    pub case_sensitive: bool,
    /// Case-insensitive substring filter on the archive path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path_filter: Option<String>,
    /// Extensions including the dot, e.g. `[".log"]`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extensions: Vec<String>,
}

/// Timeline filter section of a notebook. Empty filters mean "all".
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct NotebookTimeline {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub kinds: Vec<EventKind>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub severities: Vec<Severity>,
    /// Case-insensitive substring filter on message/component.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    /// Case-insensitive substring filter on the evidence path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
}

/// Finding filter section of a notebook.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct NotebookFindings {
    /// Keep findings at least as severe as this level. `None` keeps all.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_severity: Option<Severity>,
    /// Exact, case-insensitive category match. `None` keeps all categories.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub category: Option<String>,
}

/// Declarative notebook query. At least one section must be present.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct NotebookQuery {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub search: Option<NotebookSearch>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeline: Option<NotebookTimeline>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub findings: Option<NotebookFindings>,
}

impl NotebookQuery {
    /// True when no section is defined.
    pub fn is_empty(&self) -> bool {
        self.search.is_none() && self.timeline.is_none() && self.findings.is_none()
    }

    /// Validate the query before storing or running it.
    pub fn validate(&self) -> DiagResult<()> {
        if self.is_empty() {
            return Err(DiagError::Parse(
                "notebook query must define at least one of search, timeline or findings".into(),
            ));
        }
        if let Some(search) = &self.search {
            if search.query.trim().is_empty() {
                return Err(DiagError::Parse(
                    "notebook search query must not be empty".into(),
                ));
            }
            if search.query.len() > 4096 {
                return Err(DiagError::Parse(
                    "notebook search query is too long (max 4096 bytes)".into(),
                ));
            }
            for ext in &search.extensions {
                if ext.is_empty() || ext.len() > 32 {
                    return Err(DiagError::Parse(format!(
                        "invalid search extension '{ext}'"
                    )));
                }
            }
        }
        Ok(())
    }
}

/// Limits applied when running a notebook.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NotebookRunOptions {
    pub max_hits: usize,
    pub max_events: usize,
}

impl Default for NotebookRunOptions {
    fn default() -> Self {
        Self {
            max_hits: 200,
            max_events: 500,
        }
    }
}

/// Result of running a notebook against one bundle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NotebookResult {
    pub notebook_id: String,
    pub notebook_name: String,
    pub bundle_id: String,
    pub bundle_title: String,
    pub query: NotebookQuery,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub search: Option<SearchResult>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeline: Option<Timeline>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub findings: Option<Vec<DiagnosticFinding>>,
    #[serde(default)]
    pub notes: Vec<String>,
}

/// Filter findings by minimum severity and category.
pub fn filter_findings(
    findings: &[DiagnosticFinding],
    filter: &NotebookFindings,
) -> Vec<DiagnosticFinding> {
    let category = filter
        .category
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase);
    findings
        .iter()
        .filter(|f| match filter.min_severity {
            Some(min) => f.severity <= min,
            None => true,
        })
        .filter(|f| match &category {
            Some(want) => f.category.to_ascii_lowercase() == *want,
            None => true,
        })
        .cloned()
        .collect()
}

/// Run a notebook query against an imported bundle and its archive reader.
pub fn run_notebook(
    notebook_id: &str,
    notebook_name: &str,
    query: &NotebookQuery,
    bundle: &DiagnosticBundle,
    reader: &dyn ArchiveReader,
    options: &NotebookRunOptions,
) -> DiagResult<NotebookResult> {
    query.validate()?;
    let mut notes = Vec::new();

    let search = match &query.search {
        Some(section) => {
            let result = search_reader(
                reader,
                &section.query,
                &SearchOptions {
                    case_sensitive: section.case_sensitive,
                    regex: section.regex,
                    max_hits: options.max_hits.clamp(1, diag_search::MAX_HITS_LIMIT),
                    context_lines: 0,
                    path_filter: section.path_filter.clone(),
                    extensions: section.extensions.clone(),
                },
            )?;
            if result.truncated {
                notes.push(format!(
                    "Search hits were truncated at {} ({} files scanned).",
                    options.max_hits.clamp(1, diag_search::MAX_HITS_LIMIT),
                    result.files_scanned
                ));
            }
            Some(result)
        }
        None => None,
    };

    let timeline = match &query.timeline {
        Some(section) => {
            let result = build_timeline(
                &bundle.events,
                &TimelineQuery {
                    from: None,
                    to: None,
                    kinds: section.kinds.clone(),
                    severities: section.severities.clone(),
                    source_filter: section.source.clone(),
                    text_filter: section.text.clone(),
                    max_events: options.max_events.clamp(1, 100_000),
                },
            );
            if result.truncated {
                notes.push(format!(
                    "Timeline was truncated at {} events ({} dated matched).",
                    options.max_events.clamp(1, 100_000),
                    result.matched_dated
                ));
            }
            if result.undated_excluded_by_range {
                notes.push("Undated events were excluded by a time range.".into());
            }
            Some(result)
        }
        None => None,
    };

    let findings = query
        .findings
        .as_ref()
        .map(|section| filter_findings(&bundle.findings, section));

    Ok(NotebookResult {
        notebook_id: notebook_id.to_string(),
        notebook_name: notebook_name.to_string(),
        bundle_id: bundle.metadata.bundle_id.clone(),
        bundle_title: bundle.metadata.title.clone(),
        query: query.clone(),
        search,
        timeline,
        findings,
        notes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::{TimeZone, Utc};
    use diag_core::{EvidenceRef, TimestampPrecision, TimezoneStatus, TrustState};
    use std::collections::BTreeMap;

    fn event(id: &str, severity: Severity, message: &str) -> diag_core::DiagnosticEvent {
        diag_core::DiagnosticEvent {
            id: id.into(),
            timestamp_utc: Some(Utc.timestamp_opt(1_700_000_000, 0).unwrap()),
            timestamp_raw: Some("2023-11-14T22:13:20Z".into()),
            timezone: TimezoneStatus::Utc,
            tz_offset_minutes: None,
            timestamp_precision: TimestampPrecision::Seconds,
            kind: EventKind::Error,
            severity,
            message: message.into(),
            component: None,
            fields: BTreeMap::new(),
            evidence: EvidenceRef::line("var/log/app.log", 1),
            trust_state: TrustState::Observed,
        }
    }

    fn finding(id: &str, severity: Severity, category: &str) -> DiagnosticFinding {
        DiagnosticFinding {
            id: id.into(),
            rule_id: format!("rule.{id}"),
            title: format!("Finding {id}"),
            description: "desc".into(),
            severity,
            category: category.into(),
            trust_state: TrustState::Inferred,
            evidence: vec![],
            recommendation: None,
        }
    }

    fn bundle_with(
        events: Vec<diag_core::DiagnosticEvent>,
        findings: Vec<DiagnosticFinding>,
    ) -> DiagnosticBundle {
        let now = Utc::now();
        DiagnosticBundle {
            schema_version: diag_core::SCHEMA_VERSION.into(),
            metadata: diag_core::BundleMetadata {
                bundle_id: "b-nb".into(),
                title: "Notebook fixture".into(),
                collected_at: None,
                imported_at: now,
                parsed_at: now,
                adapter_id: "generic".into(),
                adapter_name: "Generic".into(),
                adapter_version: "0.1.0".into(),
                schema_version: diag_core::SCHEMA_VERSION.into(),
                format: "zip".into(),
                parse_status: diag_core::ParseStatus::Parsed,
                trust_state: TrustState::Observed,
                source_file_name: "nb.zip".into(),
                source_sha256: None,
                entry_count: 1,
                total_uncompressed_bytes: 1,
                warnings: vec![],
                limitations: vec![],
            },
            source: diag_core::SourceInfo {
                kind: "generic".into(),
                archive_format: "zip".into(),
                detected_version: None,
                authenticity: diag_core::AuthenticityStatus::NotVerified,
                root_prefix: None,
                manifest_path: None,
                notes: vec![],
            },
            host: diag_core::HostInfo::default(),
            operating_system: diag_core::OperatingSystem::default(),
            hardware: diag_core::HardwareInfo::default(),
            runtime: vec![],
            packages: vec![],
            services: vec![],
            containers: vec![],
            processes: vec![],
            network: diag_core::NetworkInfo::default(),
            files: vec![],
            logs: vec![],
            events,
            findings,
            evidence: vec![],
        }
    }

    fn reader_for(files: &[(&str, &[u8])]) -> (tempfile::TempDir, std::path::PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nb.zip");
        let file = std::fs::File::create(&path).unwrap();
        let mut zip = zip::ZipWriter::new(file);
        let opts = zip::write::SimpleFileOptions::default();
        for (name, data) in files {
            use std::io::Write;
            zip.start_file(*name, opts).unwrap();
            zip.write_all(data).unwrap();
        }
        zip.finish().unwrap();
        (dir, path)
    }

    #[test]
    fn query_validation_rejects_empty_and_invalid() {
        assert!(NotebookQuery::default().validate().is_err());
        let bad_search = NotebookQuery {
            search: Some(NotebookSearch {
                query: "  ".into(),
                regex: false,
                case_sensitive: false,
                path_filter: None,
                extensions: vec![],
            }),
            ..Default::default()
        };
        assert!(bad_search.validate().is_err());
        let ok = NotebookQuery {
            timeline: Some(NotebookTimeline::default()),
            ..Default::default()
        };
        assert!(ok.validate().is_ok());
    }

    #[test]
    fn notebook_runs_search_timeline_and_findings_deterministically() {
        let (_dir, path) = reader_for(&[
            ("var/log/app.log", b"ERROR boom token=abc\nINFO ok\n"),
            ("etc/app.conf", b"boom config\n"),
        ]);
        let reader = diag_archive::open(&path).unwrap();
        let bundle = bundle_with(
            vec![
                event("e1", Severity::Error, "boom"),
                event("e2", Severity::Info, "ok"),
            ],
            vec![
                finding("f1", Severity::Critical, "security"),
                finding("f2", Severity::Warning, "network"),
                finding("f3", Severity::Info, "network"),
            ],
        );
        let query = NotebookQuery {
            search: Some(NotebookSearch {
                query: "boom".into(),
                regex: false,
                case_sensitive: true,
                path_filter: None,
                extensions: vec![".log".into()],
            }),
            timeline: Some(NotebookTimeline {
                severities: vec![Severity::Error],
                text: Some("boom".into()),
                ..Default::default()
            }),
            findings: Some(NotebookFindings {
                min_severity: Some(Severity::Warning),
                category: Some("NETWORK".into()),
            }),
        };
        let result = run_notebook(
            "nb-1",
            "Triage",
            &query,
            &bundle,
            reader.as_ref(),
            &NotebookRunOptions::default(),
        )
        .unwrap();
        let search = result.search.as_ref().unwrap();
        assert_eq!(search.hits.len(), 1);
        assert_eq!(search.hits[0].path, "var/log/app.log");
        let timeline = result.timeline.as_ref().unwrap();
        assert_eq!(timeline.entries.len(), 1);
        assert_eq!(timeline.entries[0].id, "e1");
        let findings = result.findings.as_ref().unwrap();
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].id, "f2");

        // Running again yields identical results (deterministic).
        let again = run_notebook(
            "nb-1",
            "Triage",
            &query,
            &bundle,
            reader.as_ref(),
            &NotebookRunOptions::default(),
        )
        .unwrap();
        assert_eq!(result, again);

        // Truncation is reported in notes.
        let broad = NotebookQuery {
            search: Some(NotebookSearch {
                query: "boom".into(),
                regex: false,
                case_sensitive: true,
                path_filter: None,
                extensions: vec![],
            }),
            timeline: Some(NotebookTimeline::default()),
            findings: None,
        };
        let result = run_notebook(
            "nb-1",
            "Triage",
            &broad,
            &bundle,
            reader.as_ref(),
            &NotebookRunOptions {
                max_hits: 1,
                max_events: 1,
            },
        )
        .unwrap();
        assert!(result.search.as_ref().unwrap().truncated);
        assert!(result.timeline.as_ref().unwrap().truncated);
        assert_eq!(result.notes.len(), 2);
    }
}
