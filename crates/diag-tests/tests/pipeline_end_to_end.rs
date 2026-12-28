//! End-to-end pipeline tests: import -> search -> timeline -> diff -> evidence
//! -> redaction -> report -> store, all on synthetic bundles.

use chrono::{TimeZone, Utc};
use diag_adapters::{import_bundle, ImportOptions};
use diag_archive::open;
use diag_core::analysis::event_stats;
use diag_core::{AuthenticityStatus, EventKind, Severity, TimezoneStatus};
use diag_diff::diff_bundles;
use diag_evidence::{
    generate_manifest, manifest_to_json, verify_manifest_json, verify_reader, write_manifest,
    CheckStatus,
};
use diag_parser::{
    decode_text, extract_timestamp, parse_env, parse_json, parse_jsonl, parse_toml, parse_yaml,
};
use diag_redact::{redact_text, RedactionCategory, RedactionConfig};
use diag_report::{render_html, render_json, render_markdown, ReportOptions};
use diag_search::{search_paths, search_reader, SearchOptions};
use diag_store::{ReportRecord, Store};
use diag_tests::*;
use diag_timeline::{build_timeline, context_around, first_error_context, TimelineQuery};
use tempfile::tempdir;

const SECRET_PASSWORD: &str = "supersecret123";
const SECRET_API_KEY: &str = "AKIAIOSFODNN7EXAMPLE";
const XSS_SCRIPT: &str = "<script>alert(\"xss\")</script>";
const XSS_IMG: &str = "<img src=x onerror=alert(1)>";

fn before_entries() -> Vec<(&'static str, &'static [u8])> {
    vec![
        (
            "etc/os-release",
            b"NAME=\"Demo Linux\"\nID=demo\nVERSION_ID=\"1.0\"\nPRETTY_NAME=\"Demo Linux 1.0\"\n".as_slice(),
        ),
        (
            "etc/app.conf",
            b"listen_port=8080\nmode=production\n".as_slice(),
        ),
        (
            "var/log/app.log",
            concat!(
                "2025-01-01T10:00:00Z INFO service started\n",
                "2025-01-01T10:00:01Z ERROR database connection refused\n",
                "2025-01-01T10:00:02Z WARN retrying\n",
                "2025-01-01T10:00:03Z ERROR first failure <script>alert(\"xss\")</script>\n",
                "2025-01-01T10:00:04Z ERROR second failure\n",
                "2025-01-01T12:00:00+02:00 ERROR offset error at ten utc\n",
                "2025-01-01 10:00:05 ERROR naive timestamp error\n",
                "Jan  1 10:00:06 host app[1]: ERROR syslog error\n",
                "2025-01-01T10:00:07Z ERROR login failed password=supersecret123 api_key=AKIAIOSFODNN7EXAMPLE\n",
                "2025-01-01T10:00:08Z ERROR markup <img src=x onerror=alert(1)>\n",
            )
            .as_bytes(),
        ),
        ("var/log/old.log", b"2024-12-31T23:59:59Z INFO old file\n".as_slice()),
    ]
}

fn after_entries() -> Vec<(&'static str, &'static [u8])> {
    vec![
        (
            "etc/os-release",
            b"NAME=\"Demo Linux\"\nID=demo\nVERSION_ID=\"1.0\"\nPRETTY_NAME=\"Demo Linux 1.0\"\n"
                .as_slice(),
        ),
        (
            "etc/app.conf",
            b"listen_port=9090\nmode=production\n".as_slice(),
        ),
        (
            "var/log/app.log",
            concat!(
                "2025-01-01T10:00:00Z INFO service started\n",
                "2025-01-01T10:00:01Z ERROR database connection refused\n",
                "2025-01-01T10:00:09Z INFO recovered after restart\n",
            )
            .as_bytes(),
        ),
        ("etc/new.conf", b"feature=on\n".as_slice()),
    ]
}

#[test]
fn full_pipeline_import_search_timeline_diff_evidence_report_store() {
    let dir = tempdir().unwrap();
    let before_path = write_bytes(
        &dir.path().join("before.zip"),
        &simple_zip(&before_entries()),
    );
    let after_path = write_bytes(&dir.path().join("after.zip"), &simple_zip(&after_entries()));

    // ---- Import -----------------------------------------------------------
    let before = import_bundle(&before_path, &ImportOptions::default(), |_| {}).unwrap();
    let after = import_bundle(&after_path, &ImportOptions::default(), |_| {}).unwrap();
    assert_eq!(before.metadata.adapter_id, "generic");
    assert_eq!(after.metadata.adapter_id, "generic");
    assert_eq!(before.source.authenticity, AuthenticityStatus::NotVerified);

    let before_reader = open(&before_path).unwrap();
    let after_reader = open(&after_path).unwrap();

    // ---- Explorer search --------------------------------------------------
    let opts = SearchOptions {
        case_sensitive: true,
        ..SearchOptions::default()
    };
    let result = search_reader(&*before_reader, "database connection refused", &opts).unwrap();
    assert_eq!(result.hits.len(), 1);
    let hit = &result.hits[0];
    assert_eq!(hit.path, "var/log/app.log");
    assert_eq!(hit.line, 2);
    assert!(hit.line_text.contains("database connection refused"));
    assert_eq!(
        &hit.line_text[hit.match_start..hit.match_end],
        "database connection refused"
    );
    assert!(hit.byte_offset > 0);

    // Case-insensitive default finds more; case-sensitive misses the lower-case form.
    let insensitive = search_reader(&*before_reader, "ERROR", &SearchOptions::default()).unwrap();
    assert!(insensitive.hits.len() >= 7);
    let sensitive = {
        let o = SearchOptions {
            case_sensitive: true,
            ..SearchOptions::default()
        };
        search_reader(&*before_reader, "error", &o).unwrap()
    };
    assert!(sensitive.hits.len() < insensitive.hits.len());

    // Regex + context lines + path filter + extension filter.
    let regex_opts = SearchOptions {
        regex: true,
        case_sensitive: true,
        context_lines: 1,
        path_filter: Some("var/log".into()),
        extensions: vec![".log".into()],
        ..SearchOptions::default()
    };
    let regex_hits =
        search_reader(&*before_reader, r"^2025-01-01T10:00:0[12]Z", &regex_opts).unwrap();
    assert_eq!(regex_hits.hits.len(), 2);
    assert_eq!(regex_hits.hits[0].line, 2);
    assert_eq!(regex_hits.hits[1].line, 3);
    assert_eq!(
        regex_hits.hits[1].context_before,
        vec!["2025-01-01T10:00:01Z ERROR database connection refused"]
    );
    assert_eq!(
        regex_hits.hits[0].context_after,
        vec!["2025-01-01T10:00:02Z WARN retrying"]
    );
    assert!(regex_hits.files_skipped_filter > 0);
    // Invalid regex is a parse error, not a panic.
    let bad = search_reader(&*before_reader, "(", &regex_opts).unwrap_err();
    assert_eq!(bad.code(), "E_PARSE");
    // max_hits truncation.
    let limited = SearchOptions {
        max_hits: 2,
        ..SearchOptions::default()
    };
    let truncated = search_reader(&*before_reader, "ERROR", &limited).unwrap();
    assert_eq!(truncated.hits.len(), 2);
    assert!(truncated.truncated);

    // Path search.
    let paths = search_paths(before_reader.entries(), "log", false, 50);
    let names: Vec<&str> = paths.iter().map(|p| p.path.as_str()).collect();
    assert_eq!(names, vec!["var/log/app.log", "var/log/old.log"]);

    // ---- Timeline ---------------------------------------------------------
    let timeline = build_timeline(&before.events, &TimelineQuery::default());
    assert!(!timeline.entries.is_empty());
    // Every dated entry has a UTC timestamp and is sorted.
    let times: Vec<_> = timeline
        .entries
        .iter()
        .map(|e| e.timestamp_utc.unwrap())
        .collect();
    assert!(times.windows(2).all(|w| w[0] <= w[1]));
    // Naive and syslog lines stay undated; they are never coerced to UTC.
    let undated: Vec<_> = timeline
        .undated
        .iter()
        .filter(|e| e.evidence.source_path == "var/log/app.log")
        .collect();
    assert!(undated
        .iter()
        .any(|e| e.message.contains("naive timestamp error")));
    assert!(undated.iter().any(|e| e.message.contains("syslog error")));
    for e in &undated {
        assert!(e.timestamp_utc.is_none());
        assert_eq!(e.timezone, TimezoneStatus::Unspecified);
    }
    // Explicit offset is converted to UTC while preserving raw text and offset.
    let offset_ev = timeline
        .entries
        .iter()
        .find(|e| e.message.contains("offset error at ten utc"))
        .expect("offset event dated");
    assert_eq!(
        offset_ev.timestamp_utc.unwrap(),
        Utc.with_ymd_and_hms(2025, 1, 1, 10, 0, 0).unwrap()
    );
    assert_eq!(offset_ev.timezone, TimezoneStatus::Offset);
    assert_eq!(offset_ev.tz_offset_minutes, Some(120));
    assert!(offset_ev
        .timestamp_raw
        .as_deref()
        .unwrap()
        .contains("+02:00"));

    // Range filter: excludes undated events explicitly.
    let range = TimelineQuery {
        from: Some(Utc.with_ymd_and_hms(2025, 1, 1, 10, 0, 1).unwrap()),
        to: Some(Utc.with_ymd_and_hms(2025, 1, 1, 10, 0, 4).unwrap()),
        ..TimelineQuery::default()
    };
    let ranged = build_timeline(&before.events, &range);
    assert!(ranged.undated.is_empty());
    assert!(ranged.undated_excluded_by_range);
    assert!(ranged
        .entries
        .iter()
        .all(|e| e.timestamp_utc.unwrap() >= range.from.unwrap()
            && e.timestamp_utc.unwrap() <= range.to.unwrap()));
    assert!(ranged.entries.len() >= 4);

    // Severity and kind filters.
    let errors_only = TimelineQuery {
        severities: vec![Severity::Error],
        ..TimelineQuery::default()
    };
    let errors_tl = build_timeline(&before.events, &errors_only);
    assert!(!errors_tl.entries.is_empty());
    assert!(errors_tl
        .entries
        .iter()
        .all(|e| e.severity == Severity::Error));
    let network_only = TimelineQuery {
        kinds: vec![EventKind::Network],
        ..TimelineQuery::default()
    };
    let network_tl = build_timeline(&before.events, &network_only);
    assert!(network_tl
        .entries
        .iter()
        .any(|e| e.message.contains("connection refused")));

    // Error context around the first error.
    let window = first_error_context(&timeline, None, 1, 1).expect("error context");
    assert_eq!(window.center.severity, Severity::Error);
    assert!(!window.before.is_empty() || !window.after.is_empty());
    let same = context_around(&timeline, &window.center.id, 1, 1).unwrap();
    assert_eq!(same.center.id, window.center.id);
    assert!(context_around(&timeline, "no-such-id", 1, 1).is_none());

    // ---- Diff -------------------------------------------------------------
    let diff = diff_bundles(&before, &*before_reader, &after, &*after_reader).unwrap();
    assert_eq!(diff.summary.files_added, 1);
    assert_eq!(diff.summary.files_removed, 1);
    assert_eq!(diff.summary.files_modified, 2);
    assert_eq!(diff.summary.files_unchanged, 1);
    assert_eq!(diff.summary.files_unknown, 0);
    let file_change = |p: &str| diff.files.iter().find(|f| f.path == p).unwrap();
    assert_eq!(file_change("etc/new.conf").change.as_str(), "added");
    assert_eq!(file_change("var/log/old.log").change.as_str(), "removed");
    assert_eq!(file_change("etc/os-release").change.as_str(), "unchanged");
    let app_diff = file_change("var/log/app.log");
    assert_eq!(app_diff.change.as_str(), "modified");
    assert_ne!(app_diff.before_sha256, app_diff.after_sha256);
    assert_eq!(app_diff.before_sha256.as_ref().unwrap().len(), 64);
    assert_eq!(
        app_diff.before_size,
        Some(before_entries()[2].1.len() as u64)
    );
    assert!(diff.summary.text_files_diffed >= 2);
    let text = diff
        .text_diffs
        .iter()
        .find(|t| t.path == "var/log/app.log")
        .expect("line diff for app.log");
    assert!(text.additions > 0);
    assert!(text.deletions > 0);
    assert!(text
        .lines
        .iter()
        .any(|l| l.op == diag_diff::LineOp::Insert && l.text.contains("recovered after restart")));
    assert!(text
        .lines
        .iter()
        .any(|l| l.op == diag_diff::LineOp::Delete && l.text.contains("second failure")));
    // Event counts track the bundles' own statistics.
    let before_stats = event_stats(&before);
    let after_stats = event_stats(&after);
    assert_eq!(diff.error_counts.before, before_stats.error);
    assert_eq!(diff.error_counts.after, after_stats.error);
    assert_eq!(
        diff.error_counts.delta,
        after_stats.error as i64 - before_stats.error as i64
    );
    assert!(diff.error_counts.delta < 0);
    assert_eq!(diff.event_counts.before, before_stats.total);
    assert_eq!(diff.event_counts.after, after_stats.total);
    assert!(diff
        .event_counts_by_source
        .iter()
        .any(|s| s.source == "var/log/old.log" && s.after == 0 && s.delta < 0));
    // Unchanged files are not text-diffed.
    assert!(diff.text_diffs.iter().all(|t| t.path != "etc/os-release"));

    // ---- Evidence manifest and verification -------------------------------
    let manifest = generate_manifest(&before, &*before_reader).unwrap();
    assert_eq!(manifest.files.len(), before_reader.entries().len());
    assert_eq!(
        manifest.bundle.source_sha256,
        before_reader.source_hash().ok()
    );
    assert_eq!(manifest.authenticity.status, "not_verified");
    let manifest_json = manifest_to_json(&manifest).unwrap();
    assert!(!manifest_json.contains(SECRET_PASSWORD));

    let manifest_path = dir.path().join("manifest.json");
    write_manifest(&manifest_path, &manifest).unwrap();
    let original_manifest_bytes = std::fs::read(&manifest_path).unwrap();
    // Existing manifests are never overwritten.
    let err = write_manifest(&manifest_path, &manifest).unwrap_err();
    assert!(err.to_string().contains("refusing to overwrite"));
    assert_eq!(
        std::fs::read(&manifest_path).unwrap(),
        original_manifest_bytes
    );

    let report = verify_reader(&*before_reader, &manifest).unwrap();
    assert!(report.integrity_verified);
    assert!(report.manifest_schema_valid);
    assert_eq!(report.authenticity, AuthenticityStatus::NotVerified);
    assert!(report.files.iter().all(|f| f.status == CheckStatus::Ok));
    assert_eq!(report.summary.files_mismatched, 0);

    // Verifying the "after" archive against the "before" manifest must fail.
    let tampered = verify_manifest_json(&*after_reader, &manifest_json).unwrap();
    assert!(!tampered.integrity_verified);
    assert_eq!(tampered.authenticity, AuthenticityStatus::NotVerified);
    assert!(tampered.summary.files_mismatched >= 2); // app.log and app.conf changed
    assert_eq!(tampered.summary.files_missing, 1); // old.log removed
    assert_eq!(tampered.summary.files_unexpected, 1); // new.conf added
    assert_eq!(
        tampered.unexpected_entries,
        vec!["etc/new.conf".to_string()]
    );
    assert!(tampered
        .files
        .iter()
        .any(|f| f.path == "var/log/old.log" && f.status == CheckStatus::Missing));

    // A manifest that violates the schema is rejected as a whole.
    let invalid = verify_manifest_json(&*before_reader, r#"{"schema_version":"1.0.0"}"#).unwrap();
    assert!(!invalid.manifest_schema_valid);
    assert!(!invalid.integrity_verified);
    assert!(!invalid.manifest_schema_errors.is_empty());

    // ---- Reports ----------------------------------------------------------
    let report_opts = ReportOptions {
        title: Some("DiagHarbor Synthetic Pipeline Report".into()),
        redaction: Some(RedactionConfig::default()),
        diff: Some(diff.clone()),
        verification: Some(report.clone()),
        ..ReportOptions::default()
    };

    let html = render_html(&before, &report_opts).unwrap();
    assert!(html.starts_with("<!DOCTYPE html>"));
    assert!(html.contains("Content-Security-Policy"));
    assert!(html.contains("default-src 'none'"));
    assert!(html.contains("DiagHarbor Synthetic Pipeline Report"));
    assert!(!html.contains(SECRET_PASSWORD), "password leaked into HTML");
    assert!(!html.contains(SECRET_API_KEY), "API key leaked into HTML");
    assert!(
        !html.contains(XSS_SCRIPT),
        "raw script tag leaked into HTML"
    );
    assert!(!html.contains(XSS_IMG), "raw img tag leaked into HTML");
    assert!(
        !html.contains("<script"),
        "HTML report must contain no scripts"
    );
    assert!(
        !html.contains("<link"),
        "HTML report must not load external CSS"
    );
    assert!(!html.contains("http://") && !html.contains("https://"));
    assert!(html.contains("&lt;script&gt;alert("));
    assert!(html.contains("[REDACTED:password]"));
    // Report includes evidence, integrity, comparison and redaction sections.
    assert!(html.contains("Integrity"));
    assert!(html.contains("Comparison") || html.contains("comparison"));
    assert!(html.contains("Redaction"));
    assert!(
        html.contains("not_verified")
            || html.contains("Not verified")
            || html.contains("not authenticated")
            || html.contains("does not authenticate")
            || html.contains("do not authenticate")
    );

    let markdown = render_markdown(&before, &report_opts).unwrap();
    assert!(!markdown.contains(SECRET_PASSWORD));
    assert!(!markdown.contains(SECRET_API_KEY));
    assert!(!markdown.contains("<script>"));
    assert!(markdown.contains("&lt;script&gt;"));
    assert!(markdown.contains("REDACTED:password"));
    assert!(markdown.contains("DiagHarbor Synthetic Pipeline Report"));

    let json_text = render_json(&before, &report_opts).unwrap();
    assert!(!json_text.contains(SECRET_PASSWORD));
    assert!(!json_text.contains(SECRET_API_KEY));
    let json_value: serde_json::Value = serde_json::from_str(&json_text).unwrap();
    assert_eq!(json_value["export_type"], "diagharbor.report");
    assert!(json_value.get("diff").is_some());
    assert!(json_value.get("verification").is_some());

    // Without redaction configured, the same secret is present (proving the
    // redaction above is what removed it, not missing data).
    let plain_html = render_html(&before, &ReportOptions::default()).unwrap();
    assert!(plain_html.contains(SECRET_PASSWORD));
    assert!(!plain_html.contains(XSS_SCRIPT));
    assert!(plain_html.contains("&lt;script&gt;"));

    // The original archives are never modified by any of the above.
    assert_eq!(
        std::fs::read(&before_path).unwrap(),
        simple_zip(&before_entries())
    );
    assert_eq!(
        std::fs::read(&after_path).unwrap(),
        simple_zip(&after_entries())
    );

    // ---- Store ------------------------------------------------------------
    let db_path = dir.path().join("state/diagharbor.db");
    {
        let store = Store::open(&db_path).unwrap();
        store
            .save_bundle(&before, &before_path.to_string_lossy())
            .unwrap();
        store
            .save_bundle(&after, &after_path.to_string_lossy())
            .unwrap();
        assert_eq!(store.bundle_count().unwrap(), 2);
        let listed = store.list_bundles().unwrap();
        assert_eq!(listed.len(), 2);
        assert!(listed
            .iter()
            .any(|s| s.summary.bundle_id == before.metadata.bundle_id
                && s.summary.adapter_id == "generic"));
        let loaded = store
            .get_bundle(&before.metadata.bundle_id)
            .unwrap()
            .unwrap();
        assert_eq!(loaded.metadata.bundle_id, before.metadata.bundle_id);
        assert_eq!(loaded.events.len(), before.events.len());
        assert_eq!(
            store
                .get_bundle_source_path(&before.metadata.bundle_id)
                .unwrap()
                .as_deref(),
            Some(before_path.to_string_lossy().as_ref())
        );
        // Upsert keeps one row per bundle id.
        store
            .save_bundle(&before, &before_path.to_string_lossy())
            .unwrap();
        assert_eq!(store.bundle_count().unwrap(), 2);

        let mut record = ReportRecord::new(
            "html",
            "DiagHarbor Synthetic Pipeline Report",
            vec![
                before.metadata.bundle_id.clone(),
                after.metadata.bundle_id.clone(),
            ],
        );
        record.redaction_applied = true;
        record.content = Some(html.clone());
        record.file_path = Some(
            dir.path()
                .join("report.html")
                .to_string_lossy()
                .into_owned(),
        );
        store.save_report(&record).unwrap();
        let reports = store.list_reports().unwrap();
        assert_eq!(reports.len(), 1);
        assert!(reports[0].content.is_none());
        let full = store.get_report(&record.id).unwrap().unwrap();
        assert_eq!(full.content.as_deref(), Some(html.as_str()));
        assert!(full.redaction_applied);

        assert_eq!(store.get_setting("theme").unwrap(), None);
        store.set_setting("theme", "dark").unwrap();
        store.set_setting("theme", "midnight").unwrap();
        assert_eq!(
            store.get_setting("theme").unwrap().as_deref(),
            Some("midnight")
        );
        store.set_setting("redaction.enabled", "true").unwrap();
        assert_eq!(store.all_settings().unwrap().len(), 2);
        assert!(store.delete_setting("theme").unwrap());
        assert!(!store.delete_setting("theme").unwrap());

        assert!(store.delete_report(&record.id).unwrap());
        assert!(!store.delete_report(&record.id).unwrap());
        assert!(store.delete_bundle(&after.metadata.bundle_id).unwrap());
        assert_eq!(store.bundle_count().unwrap(), 1);
    }
    // Reopen to confirm persistence.
    let reopened = Store::open(&db_path).unwrap();
    assert_eq!(reopened.bundle_count().unwrap(), 1);
    assert_eq!(
        reopened
            .get_setting("redaction.enabled")
            .unwrap()
            .as_deref(),
        Some("true")
    );
    assert!(reopened.list_reports().unwrap().is_empty());
}

#[test]
fn diff_reports_package_service_and_system_changes() {
    let dir = tempdir().unwrap();
    let mk = |bash_ver: &str,
              kernel: &str,
              nginx_state: &str,
              extra_rpm: Option<&str>|
     -> Vec<u8> {
        let root = "sosreport-demo-2025-01-01-abc";
        let mut entries: Vec<(String, Vec<u8>)> = vec![
            (
                format!("{root}/sos_commands/rpm/rpm_-qa"),
                format!("bash-{bash_ver}.x86_64\n{}", extra_rpm.unwrap_or("")).into_bytes(),
            ),
            (
                format!("{root}/sos_commands/systemd/systemctl_list-units_--all"),
                format!(
                    "UNIT LOAD ACTIVE SUB DESCRIPTION\nnginx.service loaded {nginx_state} running Web server\n"
                )
                .into_bytes(),
            ),
            (
                format!("{root}/sos_commands/kernel/uname_-a"),
                format!("Linux demo {kernel} #1 SMP x86_64 GNU/Linux\n").into_bytes(),
            ),
            (
                format!("{root}/sos_logs/sos.log"),
                "2025-01-01T00:00:00Z INFO sos started\n".as_bytes().to_vec(),
            ),
            (
                format!("{root}/sos_reports/manifest.json"),
                "{\"version\":\"4.7.0\"}\n".as_bytes().to_vec(),
            ),
            (
                format!("{root}/etc/os-release"),
                "NAME=\"Demo Linux\"\nID=demo\nVERSION_ID=9\n".as_bytes().to_vec(),
            ),
        ];
        entries.sort_by(|a, b| a.0.cmp(&b.0));
        let raw = raw_tar(
            &entries
                .iter()
                .map(|(n, d)| RawTarEntry::file(n.clone(), d.clone()))
                .collect::<Vec<_>>(),
        );
        gzip_bytes(&raw)
    };
    let before_path = write_bytes(
        &dir.path().join("sos-before.tar.gz"),
        &mk("5.1.8-9.el9", "5.14.0-demo", "active", None),
    );
    let after_path = write_bytes(
        &dir.path().join("sos-after.tar.gz"),
        &mk(
            "5.2.0-1.el9",
            "6.8.0-demo",
            "inactive",
            Some("curl-8.0.1-1.el9.x86_64\n"),
        ),
    );
    let before = import_bundle(&before_path, &ImportOptions::default(), |_| {}).unwrap();
    let after = import_bundle(&after_path, &ImportOptions::default(), |_| {}).unwrap();
    assert_eq!(before.metadata.adapter_id, "sosreport");
    assert_eq!(after.metadata.adapter_id, "sosreport");
    let br = open(&before_path).unwrap();
    let ar = open(&after_path).unwrap();
    let diff = diff_bundles(&before, &*br, &after, &*ar).unwrap();

    let bash = diff
        .packages
        .iter()
        .find(|p| p.name == "bash")
        .expect("bash package diff");
    assert_eq!(bash.change.as_str(), "modified");
    assert_eq!(bash.before_version.as_deref(), Some("5.1.8-9.el9"));
    assert_eq!(bash.after_version.as_deref(), Some("5.2.0-1.el9"));
    let curl = diff.packages.iter().find(|p| p.name == "curl").unwrap();
    assert_eq!(curl.change.as_str(), "added");
    assert_eq!(diff.summary.packages_added, 1);
    assert_eq!(diff.summary.packages_modified, 1);

    let nginx = diff.services.iter().find(|s| s.name == "nginx").unwrap();
    assert_eq!(nginx.change.as_str(), "modified");
    assert_eq!(nginx.before_state.as_deref(), Some("running"));
    assert_eq!(nginx.after_state.as_deref(), Some("inactive"));
    assert!(diff.summary.services_changed >= 1);

    let kernel = diff
        .system
        .iter()
        .find(|c| c.field.to_ascii_lowercase().contains("kernel"))
        .expect("kernel change recorded");
    assert_eq!(kernel.change.as_str(), "modified");
    assert_eq!(kernel.before.as_deref(), Some("5.14.0-demo"));
    assert_eq!(kernel.after.as_deref(), Some("6.8.0-demo"));
    assert!(diff.summary.system_changed >= 1);

    // Identical archives diff to nothing changed.
    let same = diff_bundles(&before, &*br, &before, &*br).unwrap();
    assert_eq!(same.summary.files_added, 0);
    assert_eq!(same.summary.files_removed, 0);
    assert_eq!(same.summary.files_modified, 0);
    assert_eq!(same.summary.packages_added, 0);
    assert_eq!(same.summary.packages_modified, 0);
    assert_eq!(same.summary.services_changed, 0);
    assert_eq!(same.summary.system_changed, 0);
    assert!(same.text_diffs.is_empty());
    assert_eq!(same.event_counts.delta, 0);
}

#[test]
fn encoding_errors_and_utf16_are_surfaced_and_searchable() {
    let dir = tempdir().unwrap();
    let mut bad_log = Vec::new();
    bad_log.extend_from_slice(b"2025-01-01T00:00:00Z INFO ok line\n");
    bad_log.extend_from_slice(b"2025-01-01T00:00:01Z ERROR broken bytes: \xFF\xFE tail\n");

    let utf16_text = "2025-01-01T00:00:02Z ERROR utf16 failure marker\n";
    let mut utf16_log: Vec<u8> = vec![0xFF, 0xFE];
    for unit in utf16_text.encode_utf16() {
        utf16_log.extend_from_slice(&unit.to_le_bytes());
    }

    let binary_log = b"2025-01-01T00:00:03Z ERROR hidden\0\0\0binary\x01\x02".to_vec();

    let zip_bytes = raw_zip(&[
        RawZipEntry::file("var/log/bad.log", bad_log),
        RawZipEntry::file("var/log/utf16.log", utf16_log),
        RawZipEntry::file("var/log/binary.log", binary_log),
        RawZipEntry::file("etc/os-release", b"NAME=Demo\nID=demo\n".to_vec()),
    ]);
    let path = write_bytes(&dir.path().join("encodings.zip"), &zip_bytes);
    let bundle = import_bundle(&path, &ImportOptions::default(), |_| {}).unwrap();

    let bad_src = bundle
        .logs
        .iter()
        .find(|l| l.path == "var/log/bad.log")
        .unwrap();
    assert!(bad_src.had_encoding_errors, "invalid UTF-8 must be flagged");
    let utf16_src = bundle
        .logs
        .iter()
        .find(|l| l.path == "var/log/utf16.log")
        .unwrap();
    assert_eq!(utf16_src.encoding, "utf-16le");
    assert!(!utf16_src.had_encoding_errors);
    assert!(bundle
        .events
        .iter()
        .any(|e| e.evidence.source_path == "var/log/bad.log" && e.message.contains('\u{FFFD}')));
    assert!(bundle
        .events
        .iter()
        .any(|e| e.evidence.source_path == "var/log/utf16.log"
            && e.message.contains("utf16 failure marker")));
    // Binary content is not decoded into fake log events.
    assert!(bundle
        .events
        .iter()
        .all(|e| e.evidence.source_path != "var/log/binary.log"));

    // Search reaches into BOM-marked UTF-16 files as well.
    let reader = open(&path).unwrap();
    let hits = search_reader(&*reader, "utf16 failure marker", &SearchOptions::default()).unwrap();
    assert_eq!(hits.hits.len(), 1);
    assert_eq!(hits.hits[0].path, "var/log/utf16.log");
    assert_eq!(hits.hits[0].line, 1);

    // Decoder-level checks.
    let decoded = decode_text(b"plain");
    assert_eq!(decoded.encoding, "utf-8");
    assert!(!decoded.had_errors);
    let decoded = decode_text(&[0xFF, 0xFE, b'h', 0, b'i', 0]);
    assert_eq!(decoded.encoding, "utf-16le");
    assert_eq!(decoded.text, "hi");
    let lossy = decode_text(&[b'o', b'k', 0xFF]);
    assert!(lossy.had_errors);
    assert!(lossy.text.contains('\u{FFFD}'));
}

#[test]
fn structured_parsers_and_timestamp_rules() {
    // JSON / YAML / TOML / JSONL / ENV
    let json = parse_json(r#"{"a":1,"b":[true,null]}"#).unwrap();
    assert_eq!(json["a"], 1);
    assert!(parse_json("{not json").is_err());

    let yaml = parse_yaml("a: 1\nb:\n  - x\n  - y\n").unwrap();
    assert_eq!(yaml["b"][1], "y");
    assert!(parse_yaml("a: [unclosed").is_err());

    let toml_v = parse_toml("[server]\nport = 8080\n").unwrap();
    assert_eq!(toml_v["server"]["port"], 8080);
    assert!(parse_toml("port = ").is_err());

    let jsonl = parse_jsonl("{\"n\":1}\n\nnot json\n{\"n\":2}\n");
    assert_eq!(jsonl.records.len(), 2);
    assert_eq!(jsonl.records[1].line, 4);
    assert_eq!(jsonl.errors.len(), 1);
    assert_eq!(jsonl.errors[0].line, 3);
    assert_eq!(jsonl.blank_lines, 1);

    let env =
        parse_env("# comment\nexport API_URL=http://localhost\nEMPTY=\nQUOTED=\"a b\"\nBAD LINE\n");
    assert_eq!(env.len(), 3);
    assert_eq!(env[0].key, "API_URL");
    assert_eq!(env[0].value.as_deref(), Some("http://localhost"));
    assert!(env[0].exported);
    assert_eq!(env[1].value.as_deref(), Some(""));
    assert_eq!(env[2].value.as_deref(), Some("a b"));
    // No shell expansion is performed.
    let raw = parse_env("CMD=$(whoami)\nREF=$HOME\n");
    assert_eq!(raw[0].value.as_deref(), Some("$(whoami)"));
    assert_eq!(raw[1].value.as_deref(), Some("$HOME"));

    // Timestamp strictness.
    let utc = extract_timestamp("2025-01-01T10:00:00Z ERROR x").unwrap();
    assert_eq!(utc.timezone, TimezoneStatus::Utc);
    assert!(utc.utc.is_some());

    let offset = extract_timestamp("2025-01-01T12:00:00+02:00 ERROR x").unwrap();
    assert_eq!(offset.timezone, TimezoneStatus::Offset);
    assert_eq!(offset.offset_minutes, Some(120));
    assert_eq!(
        offset.utc.unwrap(),
        Utc.with_ymd_and_hms(2025, 1, 1, 10, 0, 0).unwrap()
    );

    let naive = extract_timestamp("2025-01-01 10:00:00 ERROR x").unwrap();
    assert_eq!(naive.timezone, TimezoneStatus::Unspecified);
    assert!(naive.utc.is_none(), "naive timestamps must not become UTC");

    // RFC 3339 `-00:00` means "offset unknown" and must not be treated as UTC.
    let unknown_offset = extract_timestamp("2025-01-01T10:00:00-00:00 ERROR x").unwrap();
    assert!(unknown_offset.utc.is_none());
    assert_eq!(unknown_offset.timezone, TimezoneStatus::Unspecified);

    let syslog = extract_timestamp("Jan  1 10:00:06 host app[1]: ERROR x").unwrap();
    assert!(syslog.utc.is_none());
    assert_eq!(syslog.timezone, TimezoneStatus::Unspecified);

    assert!(extract_timestamp("no timestamp at all").is_none());
}

#[test]
fn redaction_api_is_idempotent_and_respects_whitelist() {
    let text = format!(
        "password={SECRET_PASSWORD} api_key={SECRET_API_KEY} contact admin@example.com ip 10.0.0.5"
    );
    let first = redact_text(&text, &RedactionConfig::default()).unwrap();
    assert!(!first.text.contains(SECRET_PASSWORD));
    assert!(!first.text.contains(SECRET_API_KEY));
    assert!(!first.text.contains("admin@example.com"));
    assert!(!first.text.contains("10.0.0.5"));
    assert!(first.text.contains("password=[REDACTED:password]"));
    assert!(first.counts_by_category.contains_key("password"));
    assert!(first.total_redactions >= 4);
    assert_ne!(first.input_sha256, first.output_sha256);

    // Idempotent: placeholders are never re-redacted.
    let second = redact_text(&first.text, &RedactionConfig::default()).unwrap();
    assert_eq!(second.text, first.text);
    assert_eq!(second.total_redactions, 0);

    // Whitelist keeps an explicitly allowed literal value.
    let mut config = RedactionConfig::with_categories(&[RedactionCategory::Password]);
    config = config.with_whitelist(vec![SECRET_PASSWORD.to_string()]);
    let whitelisted = redact_text(&text, &config).unwrap();
    assert!(whitelisted.text.contains(SECRET_PASSWORD));

    // Custom rule with explicit replacement.
    let custom = RedactionConfig::with_categories(&[]).with_custom(vec![diag_redact::CustomRule {
        id: "ticket".into(),
        name: "Ticket id".into(),
        pattern: r"TICKET-\d+".into(),
        replacement: Some("[TICKET]".into()),
    }]);
    let custom_result = redact_text("see TICKET-4242 now", &custom).unwrap();
    assert_eq!(custom_result.text, "see [TICKET] now");

    // Invalid custom regex is reported, not panicked on.
    let bad = RedactionConfig::with_categories(&[]).with_custom(vec![diag_redact::CustomRule {
        id: "bad".into(),
        name: "Bad".into(),
        pattern: "(".into(),
        replacement: None,
    }]);
    assert!(redact_text("anything", &bad).is_err());
}
