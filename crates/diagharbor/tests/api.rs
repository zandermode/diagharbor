//! Integration tests for the stable `diagharbor` developer API facade.

use diagharbor::report::{ReportFormat, ReportRequest};
use diagharbor::{
    analysis::SearchOptions, analysis::TimelineQuery, build_timeline, collect, compare_bundles,
    merge_bundles, open_bundle, open_bundle_with_options, open_bundle_with_registry, report,
    search_bundle, API_VERSION, SPEC_VERSION,
};
use std::fs;
use tempfile::tempdir;

const SECRET: &str = "supersecret123";

fn make_collection(dir: &std::path::Path) -> std::path::PathBuf {
    let log = dir.join("app.log");
    fs::write(
        &log,
        format!(
            "2025-01-01T10:00:00Z INFO service started\n2025-01-01T10:00:01Z ERROR database connection refused\n2025-01-01T10:00:02Z ERROR login failed password={SECRET}\n"
        ),
    )
    .unwrap();
    let options = collect::CollectionOptions {
        redact: true,
        logs: vec![log],
        ..collect::CollectionOptions::default()
    };
    let collection = collect::collect_system(&options).unwrap();
    let out = dir.join("collection");
    collect::write_collection(&collection, &out, false).unwrap();
    out
}

#[test]
fn versions_are_exposed() {
    assert_eq!(API_VERSION, "1.0");
    assert_eq!(SPEC_VERSION, "1.0");
    assert_eq!(diagharbor::SCHEMA_VERSION, "1.0.0");
    assert_eq!(collect::COLLECTION_SCHEMA_VERSION, "1.0");
}

#[test]
fn opens_searches_timelines_and_reports_a_collection() {
    let dir = tempdir().unwrap();
    let bundle_dir = make_collection(dir.path());

    let bundle = open_bundle(&bundle_dir).unwrap();
    assert_eq!(bundle.metadata.adapter_id, "diagharbor-collect");
    assert!(!bundle.logs.is_empty());
    assert!(!bundle.findings.is_empty());
    let summary = bundle.summary();
    assert!(summary.error_count >= 2);

    let via_registry =
        open_bundle_with_registry(&bundle_dir, &diagharbor::adapters::AdapterRegistry::new())
            .unwrap();
    assert_eq!(via_registry.metadata.adapter_id, "diagharbor-collect");
    let via_options = open_bundle_with_options(
        &bundle_dir,
        &diagharbor::OpenOptions {
            max_log_bytes: Some(1024),
            skip_validation: false,
        },
    )
    .unwrap();
    assert_eq!(via_options.metadata.adapter_id, "diagharbor-collect");

    // Content search over the raw archive.
    let hits = search_bundle(&bundle_dir, "connection refused", &SearchOptions::default()).unwrap();
    assert!(!hits.hits.is_empty());
    assert!(hits.hits.iter().any(|h| h.path.ends_with("app.log")));
    let regex_hits = search_bundle(
        &bundle_dir,
        r"login failed\s+password",
        &SearchOptions {
            regex: true,
            ..SearchOptions::default()
        },
    )
    .unwrap();
    assert!(!regex_hits.hits.is_empty());

    // Timeline.
    let timeline = build_timeline(&bundle, &TimelineQuery::default());
    assert!(!timeline.entries.is_empty());

    // Reports: redaction on by default, off on request.
    let markdown = report::render(
        &bundle,
        &ReportRequest {
            format: ReportFormat::Markdown,
            ..ReportRequest::default()
        },
    )
    .unwrap();
    assert!(markdown.contains("DiagHarbor"));
    assert!(!markdown.contains(SECRET));
    let json_report = report::render(
        &bundle,
        &ReportRequest {
            format: ReportFormat::Json,
            redact: false,
            ..ReportRequest::default()
        },
    )
    .unwrap();
    let parsed: serde_json::Value = serde_json::from_str(&json_report).unwrap();
    assert!(parsed.is_object());
    // Redaction helper exposed through the facade.
    let redacted = diagharbor::analysis::redact_text(
        &format!("login failed password={SECRET}"),
        &diagharbor::analysis::RedactionConfig::default(),
    )
    .unwrap();
    assert!(!redacted.text.contains(SECRET));
    assert!(redacted.text.contains("[REDACTED:password]"));
    let html = report::render(
        &bundle,
        &ReportRequest {
            format: ReportFormat::Html,
            organization: Some("Example Org".into()),
            ..ReportRequest::default()
        },
    )
    .unwrap();
    assert!(html.contains("<!DOCTYPE html>"));
    assert!(html.contains("Example Org"));

    // Compare a bundle with itself: no differences.
    let diff = compare_bundles(&bundle_dir, &bundle_dir, true).unwrap();
    assert_eq!(diff.summary.files_modified, 0);
    assert_eq!(diff.summary.files_added, 0);

    // Merge two copies for cross-host correlation.
    let merged = merge_bundles(
        &[bundle.clone(), bundle.clone()],
        &[Some("host-a".into()), Some("host-b".into())],
        &diagharbor::analysis::MergeOptions::default(),
    );
    assert_eq!(merged.hosts.len(), 2);
    assert!(merged.entries.len() >= 2);
}

#[test]
fn issue_module_renders_drafts_and_collects_one_click() {
    let dir = tempdir().unwrap();
    let bundle_dir = make_collection(dir.path());
    let options = diagharbor::issue::IssueOptions {
        target: diagharbor::issue::IssueTarget::GitHub,
        repository: Some("acme/app".into()),
        labels: vec!["support".into()],
        ..Default::default()
    };
    let outcome = diagharbor::issue::submit(&bundle_dir, &options, None).unwrap();
    assert!(outcome.created.is_none());
    assert_eq!(
        outcome.draft.endpoint,
        "https://api.github.com/repos/acme/app/issues"
    );
    assert_eq!(
        outcome.draft.payload["labels"],
        serde_json::json!(["support"])
    );
    assert!(outcome.draft.redaction.applied);
    assert!(!outcome.draft.body.contains(SECRET));
    assert!(outcome.draft.body.contains("## Summary"));

    // One-click: collect into a new directory and draft from it.
    let log = dir.path().join("app.log");
    let out_dir = dir.path().join("one-click");
    let collect_options = diagharbor::collect::CollectionOptions {
        redact: true,
        logs: vec![log],
        ..diagharbor::collect::CollectionOptions::default()
    };
    let outcome =
        diagharbor::issue::collect_and_submit(&collect_options, &out_dir, false, &options, None)
            .unwrap();
    assert!(out_dir.join("collection.json").is_file());
    assert_eq!(outcome.draft.summary.adapter_id, "diagharbor-collect");
    assert!(!outcome.draft.body.contains(SECRET));

    // Refuses to overwrite an existing collection without force.
    let err =
        diagharbor::issue::collect_and_submit(&collect_options, &out_dir, false, &options, None)
            .unwrap_err();
    assert_eq!(err.exit_code(), 7);
}
