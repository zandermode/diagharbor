//! Property-based tests for security-critical invariants.
//!
//! These complement the example-based tests: `proptest` generates hundreds of
//! random inputs per property (including arbitrary Unicode and hostile path
//! shapes) and shrinks failures to minimal counterexamples.

use chrono::{DateTime, FixedOffset, Utc};
use diag_adapters::{import_bundle, ImportOptions};
use diag_archive::{normalize_entry_path, open};
use diag_core::{DiagError, TimezoneStatus};
use diag_diff::{diff_bundles, DiffType};
use diag_parser::extract_timestamp;
use diag_redact::{redact_text, RedactionConfig};
use diag_report::{render_html, ReportOptions};
use diag_search::{search_text, SearchOptions};
use proptest::prelude::*;
use std::fs;
use tempfile::tempdir;

fn arbitrary_text() -> impl Strategy<Value = String> {
    prop::collection::vec(any::<char>(), 0..120).prop_map(|chars| chars.into_iter().collect())
}

// ----- path normalisation ---------------------------------------------------

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    #[test]
    fn normalize_entry_path_is_safe_and_idempotent(raw in arbitrary_text(), max_len in 8usize..200) {
        if let Ok(path) = normalize_entry_path(&raw, max_len) {
            prop_assert!(path.len() <= max_len, "path {path:?} exceeds max_len {max_len}");
            if !path.is_empty() {
                prop_assert!(!path.starts_with('/'), "absolute path accepted: {path:?}");
                prop_assert!(!path.contains('\\'), "backslash survived: {path:?}");
                prop_assert!(!path.contains("//"), "empty segment survived: {path:?}");
                prop_assert!(!path.contains(':'), "colon survived: {path:?}");
                prop_assert!(path.chars().all(|c| !c.is_control() && c != '\0'));
                for segment in path.split('/') {
                    prop_assert!(!segment.is_empty());
                    prop_assert_ne!(segment, ".");
                    prop_assert_ne!(segment, "..");
                }
                let again = normalize_entry_path(&path, max_len).expect("normalized path re-normalizes");
                prop_assert_eq!(again, path);
            }
        }
    }

    #[test]
    fn traversal_segments_are_always_rejected(
        prefix in "[A-Za-z0-9._-]{0,12}",
        suffix in "[A-Za-z0-9._-]{0,12}",
        sep in prop_oneof![Just("/"), Just("\\")],
    ) {
        let raw = format!("{prefix}{sep}..{sep}{suffix}");
        let err = normalize_entry_path(&raw, 4096).expect_err("traversal must be rejected");
        prop_assert!(matches!(err, DiagError::Security(_)), "unexpected error: {err:?}");
    }

    #[test]
    fn absolute_paths_are_always_rejected(name in "[A-Za-z0-9._-]{1,20}") {
        for raw in [
            format!("/{name}"),
            format!("\\{name}"),
            format!("C:\\{name}"),
            format!("c:/{name}"),
            format!("\\\\server\\share\\{name}"),
        ] {
            let err = normalize_entry_path(&raw, 4096).expect_err("absolute path must be rejected");
            prop_assert!(matches!(err, DiagError::Security(_)), "{raw:?} -> {err:?}");
        }
    }
}

// ----- timestamps -----------------------------------------------------------

proptest! {
    #![proptest_config(ProptestConfig::with_cases(400))]

    #[test]
    fn explicit_offsets_convert_to_the_correct_utc_instant(
        secs in 946_684_800i64..4_102_444_800i64,
        offset_min in -720i32..=840i32,
    ) {
        let utc = DateTime::<Utc>::from_timestamp(secs, 0).unwrap();
        let offset = FixedOffset::east_opt(offset_min * 60).unwrap();
        let local = utc.with_timezone(&offset);
        let line = format!("{} INFO message", local.format("%Y-%m-%dT%H:%M:%S%:z"));
        let parsed = extract_timestamp(&line).expect("explicit-offset timestamp must parse");
        prop_assert_eq!(parsed.utc, Some(utc));
        if offset_min == 0 {
            prop_assert_eq!(parsed.timezone, TimezoneStatus::Utc);
        } else {
            prop_assert_eq!(parsed.timezone, TimezoneStatus::Offset);
        }
        prop_assert_eq!(parsed.offset_minutes, Some(offset_min));
    }

    #[test]
    fn naive_timestamps_never_become_utc(secs in 946_684_800i64..4_102_444_800i64) {
        let naive = DateTime::<Utc>::from_timestamp(secs, 0).unwrap().naive_utc();
        let stamp = naive.format("%Y-%m-%dT%H:%M:%S").to_string();
        let line = format!("{stamp} ERROR something happened");
        let parsed = extract_timestamp(&line).expect("naive timestamp is still recognized");
        prop_assert!(parsed.utc.is_none(), "naive timestamp was treated as UTC");
        prop_assert_eq!(parsed.timezone, TimezoneStatus::Unspecified);
        prop_assert_eq!(parsed.offset_minutes, None);
        prop_assert_eq!(parsed.raw, stamp);
    }

    #[test]
    fn minus_zero_offset_is_treated_as_unknown(secs in 946_684_800i64..4_102_444_800i64) {
        let naive = DateTime::<Utc>::from_timestamp(secs, 0).unwrap().naive_utc();
        let line = format!("{}-00:00 INFO unknown local time", naive.format("%Y-%m-%dT%H:%M:%S"));
        let parsed = extract_timestamp(&line).expect("RFC 3339 -00:00 timestamp is recognized");
        prop_assert!(parsed.utc.is_none());
        prop_assert_eq!(parsed.timezone, TimezoneStatus::Unspecified);
    }

    #[test]
    fn timestamp_extraction_never_panics(line in arbitrary_text()) {
        let _ = extract_timestamp(&line);
    }
}

// ----- redaction ------------------------------------------------------------

proptest! {
    #![proptest_config(ProptestConfig::with_cases(400))]

    #[test]
    fn redaction_is_idempotent_on_arbitrary_text(text in arbitrary_text()) {
        let config = RedactionConfig::default();
        let first = redact_text(&text, &config).expect("default config always compiles");
        let second = redact_text(&first.text, &config).expect("default config always compiles");
        prop_assert_eq!(&second.text, &first.text, "redaction is not idempotent for {:?}", text);
        prop_assert_eq!(second.total_redactions, 0);
    }

    #[test]
    fn bearer_tokens_never_survive(token in "[A-Za-z0-9]{16,40}") {
        let text = format!("request header: Authorization: Bearer {token}\n");
        let out = redact_text(&text, &RedactionConfig::default()).unwrap();
        prop_assert!(!out.text.contains(&token), "token survived redaction: {}", out.text);
        prop_assert!(out.text.contains("[REDACTED:bearer]"));
        prop_assert!(out.total_redactions >= 1);
    }

    #[test]
    fn passwords_never_survive_in_assignments(secret in "[A-Za-z0-9]{8,24}") {
        let text = format!("config: password={secret} host=db.internal\n");
        let out = redact_text(&text, &RedactionConfig::default()).unwrap();
        prop_assert!(!out.text.contains(&secret), "password survived: {}", out.text);
        prop_assert!(out.text.contains("[REDACTED:password]"));
    }

    #[test]
    fn whitelisted_values_are_never_redacted(token in "[A-Za-z0-9]{16,40}") {
        let text = format!("Authorization: Bearer {token}\n");
        // Whitelist matching is exact against the sensitive value. For the
        // Bearer rule the sensitive value is the whole `Bearer <token>` match.
        let config = RedactionConfig::default().with_whitelist(vec![format!("Bearer {token}")]);
        let out = redact_text(&text, &config).unwrap();
        prop_assert!(out.text.contains(&token), "whitelisted token was redacted: {}", out.text);
        prop_assert_eq!(out.total_redactions, 0);
    }
}

// ----- search ---------------------------------------------------------------

proptest! {
    #![proptest_config(ProptestConfig::with_cases(300))]

    #[test]
    fn search_hits_are_valid_utf8_ranges(text in arbitrary_text(), query in "[a-zA-Z0-9_]{1,6}") {
        let options = SearchOptions {
            case_sensitive: false,
            regex: false,
            max_hits: 40,
            context_lines: 0,
            path_filter: None,
            extensions: Vec::new(),
        };
        let result = search_text("file.log", &text, &query, &options).expect("literal search never fails");
        prop_assert!(result.hits.len() <= 40);
        for hit in &result.hits {
            prop_assert!(hit.match_start <= hit.match_end);
            prop_assert!(hit.match_end <= hit.line_text.len());
            prop_assert!(hit.line_text.is_char_boundary(hit.match_start));
            prop_assert!(hit.line_text.is_char_boundary(hit.match_end));
            prop_assert!(hit.byte_offset <= text.len() as u64);
            prop_assert!(!hit.line_text.contains('\n'));
            let matched = &hit.line_text[hit.match_start..hit.match_end];
            prop_assert_eq!(matched.to_ascii_lowercase(), query.to_ascii_lowercase());
            prop_assert!(hit.line >= 1);
        }
    }

    #[test]
    fn regex_metacharacters_in_literal_queries_never_fail(text in arbitrary_text(), query in "[.*+?()\\[\\]{}^$|\\\\]{1,4}") {
        let options = SearchOptions {
            case_sensitive: true,
            regex: false,
            max_hits: 20,
            context_lines: 0,
            path_filter: None,
            extensions: Vec::new(),
        };
        // A literal search must treat metacharacters as plain text, never as a
        // regex, and therefore never fail to compile.
        let result = search_text("file.log", &text, &query, &options);
        prop_assert!(result.is_ok(), "literal query {query:?} failed: {:?}", result.err());
    }
}

// ----- diff -----------------------------------------------------------------

fn write_bundle_dir(dir: &std::path::Path, log_text: &str, extra: Option<(&str, &str)>) {
    fs::create_dir_all(dir.join("etc")).unwrap();
    fs::create_dir_all(dir.join("var/log")).unwrap();
    fs::write(
        dir.join("etc/os-release"),
        "NAME=PropOS\nID=propos\nVERSION_ID=\"1\"\n",
    )
    .unwrap();
    fs::write(dir.join("var/log/app.log"), log_text).unwrap();
    if let Some((name, content)) = extra {
        fs::write(dir.join(name), content).unwrap();
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(16))]

    #[test]
    fn diff_is_reflexive(lines in prop::collection::vec("[A-Za-z0-9 ]{0,24}", 0..8)) {
        let dir = tempdir().unwrap();
        let log = lines.join("\n");
        write_bundle_dir(dir.path(), &log, Some(("etc/app.conf", "port=8080\n")));
        let bundle = import_bundle(dir.path(), &ImportOptions::default(), |_| {}).unwrap();
        let reader = open(dir.path()).unwrap();
        let diff = diff_bundles(&bundle, reader.as_ref(), &bundle, reader.as_ref()).unwrap();
        prop_assert_eq!(diff.summary.files_added, 0);
        prop_assert_eq!(diff.summary.files_removed, 0);
        prop_assert_eq!(diff.summary.files_modified, 0);
        prop_assert_eq!(diff.summary.line_additions, 0);
        prop_assert_eq!(diff.summary.line_deletions, 0);
        prop_assert_eq!(diff.summary.text_files_diffed, 0);
        prop_assert!(diff.files.iter().all(|f| f.change == DiffType::Unchanged));
        prop_assert!(diff.text_diffs.is_empty());
    }

    #[test]
    fn diff_is_antisymmetric_for_additions_and_deletions(
        before_lines in prop::collection::vec("[A-Za-z0-9 ]{0,24}", 0..8),
        after_lines in prop::collection::vec("[A-Za-z0-9 ]{0,24}", 0..8),
    ) {
        let dir_a = tempdir().unwrap();
        let dir_b = tempdir().unwrap();
        let log_a = before_lines.join("\n");
        let log_b = after_lines.join("\n");
        write_bundle_dir(dir_a.path(), &log_a, Some(("etc/app.conf", "port=8080\n")));
        write_bundle_dir(dir_b.path(), &log_b, Some(("etc/app.conf", "port=8080\n")));

        let a = import_bundle(dir_a.path(), &ImportOptions::default(), |_| {}).unwrap();
        let b = import_bundle(dir_b.path(), &ImportOptions::default(), |_| {}).unwrap();
        let ra = open(dir_a.path()).unwrap();
        let rb = open(dir_b.path()).unwrap();

        let ab = diff_bundles(&a, ra.as_ref(), &b, rb.as_ref()).unwrap();
        let ba = diff_bundles(&b, rb.as_ref(), &a, ra.as_ref()).unwrap();

        prop_assert_eq!(ab.summary.files_added, ba.summary.files_removed);
        prop_assert_eq!(ab.summary.files_removed, ba.summary.files_added);
        prop_assert_eq!(ab.summary.files_modified, ba.summary.files_modified);
        prop_assert_eq!(ab.summary.line_additions, ba.summary.line_deletions);
        prop_assert_eq!(ab.summary.line_deletions, ba.summary.line_additions);
        prop_assert_eq!(ab.event_counts.before, ba.event_counts.after);
        prop_assert_eq!(ab.event_counts.after, ba.event_counts.before);
    }
}

// ----- report escaping ------------------------------------------------------

proptest! {
    #![proptest_config(ProptestConfig::with_cases(32))]

    #[test]
    fn html_report_escapes_arbitrary_titles(suffix in "[A-Za-z0-9 _-]{1,24}") {
        let dir = tempdir().unwrap();
        write_bundle_dir(dir.path(), "2025-01-01T00:00:00Z ERROR boom\n", None);
        let bundle = import_bundle(dir.path(), &ImportOptions::default(), |_| {}).unwrap();
        let title = format!("<script>alert('{suffix}')</script>");
        let options = ReportOptions {
            title: Some(title.clone()),
            redaction: None,
            ..ReportOptions::default()
        };
        let html = render_html(&bundle, &options).unwrap();
        prop_assert!(!html.contains(&title), "raw title leaked into HTML");
        prop_assert!(!html.contains("<script>"), "unescaped script tag in report");
        prop_assert!(html.contains("Content-Security-Policy"));
        prop_assert!(html.contains("default-src 'none'"));
        let escaped_suffix = suffix.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;");
        let expected = format!(
            "&lt;script&gt;alert(&#39;{}&#39;)&lt;/script&gt;",
            escaped_suffix
        );
        prop_assert!(html.contains(&expected));
    }
}

// ----- arbitrary bytes ------------------------------------------------------

proptest! {
    #![proptest_config(ProptestConfig::with_cases(100))]

    #[test]
    fn arbitrary_bytes_never_panic_in_text_pipelines(bytes in prop::collection::vec(any::<u8>(), 0..600)) {
        // Encoding detection/decoding and log parsing must be total functions:
        // hostile or corrupt bytes may produce lossy text and errors, never a panic.
        let decoded = diag_parser::decode_text(&bytes);
        prop_assert!(decoded.text.is_char_boundary(decoded.text.len()));
        let _ = diag_parser::parse_log_bytes("hostile.log", &bytes, 500);
        let lossy = String::from_utf8_lossy(&bytes).into_owned();
        let config = RedactionConfig::default();
        let first = redact_text(&lossy, &config).unwrap();
        let second = redact_text(&first.text, &config).unwrap();
        prop_assert_eq!(second.text, first.text);
    }
}
