//! Cross-log timeline engine.
//!
//! Only events with an explicit timezone (and therefore a UTC instant) are placed
//! on the sorted timeline. Events with naive timestamps are returned in a separate
//! `undated` list in original file order; they are never silently assigned UTC.

use chrono::{DateTime, Utc};
use diag_core::{DiagnosticEvent, EventKind, Severity};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimelineQuery {
    /// Inclusive lower bound on UTC time.
    pub from: Option<DateTime<Utc>>,
    /// Inclusive upper bound on UTC time.
    pub to: Option<DateTime<Utc>>,
    /// Empty means all kinds.
    pub kinds: Vec<EventKind>,
    /// Empty means all severities.
    pub severities: Vec<Severity>,
    /// Case-insensitive substring filter on the evidence path.
    pub source_filter: Option<String>,
    /// Case-insensitive substring filter on the message/component.
    pub text_filter: Option<String>,
    pub max_events: usize,
}

impl Default for TimelineQuery {
    fn default() -> Self {
        Self {
            from: None,
            to: None,
            kinds: Vec::new(),
            severities: Vec::new(),
            source_filter: None,
            text_filter: None,
            max_events: 5_000,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimelineSourceSummary {
    pub path: String,
    pub dated_events: usize,
    pub undated_events: usize,
    pub error_events: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Timeline {
    /// Dated events sorted by UTC instant, then source path and line.
    pub entries: Vec<DiagnosticEvent>,
    /// Timestamped events without a timezone, in original order. These are not
    /// positioned on the UTC axis.
    pub undated: Vec<DiagnosticEvent>,
    /// Dated events that matched before `max_events` was applied.
    pub matched_dated: usize,
    /// Undated events that matched before `max_events` was applied.
    pub matched_undated: usize,
    pub truncated: bool,
    /// True when a time range filter was active and undated events were therefore
    /// excluded from the undated list.
    pub undated_excluded_by_range: bool,
    pub counts_by_kind: BTreeMap<String, usize>,
    pub counts_by_severity: BTreeMap<String, usize>,
    pub sources: Vec<TimelineSourceSummary>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContextWindow {
    pub center: DiagnosticEvent,
    pub before: Vec<DiagnosticEvent>,
    pub after: Vec<DiagnosticEvent>,
}

fn matches_filters(event: &DiagnosticEvent, query: &TimelineQuery) -> bool {
    if !query.kinds.is_empty() && !query.kinds.contains(&event.kind) {
        return false;
    }
    if !query.severities.is_empty() && !query.severities.contains(&event.severity) {
        return false;
    }
    if let Some(source) = &query.source_filter {
        if !source.is_empty()
            && !event
                .evidence
                .source_path
                .to_ascii_lowercase()
                .contains(&source.to_ascii_lowercase())
        {
            return false;
        }
    }
    if let Some(text) = &query.text_filter {
        let needle = text.to_ascii_lowercase();
        if !needle.is_empty() {
            let hay = format!(
                "{}\n{}",
                event.message,
                event.component.as_deref().unwrap_or("")
            )
            .to_ascii_lowercase();
            if !hay.contains(&needle) {
                return false;
            }
        }
    }
    true
}

/// Merge and filter events into a timeline.
pub fn build_timeline(events: &[DiagnosticEvent], query: &TimelineQuery) -> Timeline {
    let max_events = query.max_events.clamp(1, 100_000);
    let has_range = query.from.is_some() || query.to.is_some();

    let mut dated: Vec<DiagnosticEvent> = Vec::new();
    let mut undated: Vec<DiagnosticEvent> = Vec::new();
    let mut matched_dated = 0usize;
    let mut matched_undated = 0usize;
    let mut undated_excluded_by_range = false;
    let mut sources: BTreeMap<String, TimelineSourceSummary> = BTreeMap::new();

    for event in events {
        if !matches_filters(event, query) {
            continue;
        }
        let source = sources
            .entry(event.evidence.source_path.clone())
            .or_insert_with(|| TimelineSourceSummary {
                path: event.evidence.source_path.clone(),
                dated_events: 0,
                undated_events: 0,
                error_events: 0,
            });
        match event.timestamp_utc {
            Some(ts) => {
                if let Some(from) = query.from {
                    if ts < from {
                        continue;
                    }
                }
                if let Some(to) = query.to {
                    if ts > to {
                        continue;
                    }
                }
                matched_dated += 1;
                if dated.len() < max_events {
                    source.dated_events += 1;
                    if matches!(event.severity, Severity::Error | Severity::Critical) {
                        source.error_events += 1;
                    }
                    dated.push(event.clone());
                }
            }
            None => {
                if has_range {
                    undated_excluded_by_range = true;
                    continue;
                }
                matched_undated += 1;
                if undated.len() < max_events {
                    source.undated_events += 1;
                    undated.push(event.clone());
                }
            }
        }
    }

    dated.sort_by(|a, b| {
        a.timestamp_utc
            .cmp(&b.timestamp_utc)
            .then_with(|| a.evidence.source_path.cmp(&b.evidence.source_path))
            .then_with(|| a.evidence.line.cmp(&b.evidence.line))
            .then_with(|| a.id.cmp(&b.id))
    });

    let mut counts_by_kind: BTreeMap<String, usize> = BTreeMap::new();
    let mut counts_by_severity: BTreeMap<String, usize> = BTreeMap::new();
    for event in dated.iter().chain(undated.iter()) {
        *counts_by_kind
            .entry(event.kind.as_str().to_string())
            .or_default() += 1;
        *counts_by_severity
            .entry(event.severity.as_str().to_string())
            .or_default() += 1;
    }

    Timeline {
        truncated: matched_dated > dated.len() || matched_undated > undated.len(),
        entries: dated,
        undated,
        matched_dated,
        matched_undated,
        undated_excluded_by_range,
        counts_by_kind,
        counts_by_severity,
        sources: sources.into_values().collect(),
    }
}

/// Return `before` and `after` neighbors around an event in the sorted timeline.
pub fn context_around(
    timeline: &Timeline,
    event_id: &str,
    before: usize,
    after: usize,
) -> Option<ContextWindow> {
    let idx = timeline.entries.iter().position(|e| e.id == event_id)?;
    let before_n = before.min(100);
    let after_n = after.min(100);
    let start = idx.saturating_sub(before_n);
    let end = (idx + 1 + after_n).min(timeline.entries.len());
    Some(ContextWindow {
        center: timeline.entries[idx].clone(),
        before: timeline.entries[start..idx].to_vec(),
        after: timeline.entries[idx + 1..end].to_vec(),
    })
}

/// Return the context around the first error/critical event at or after `from`.
pub fn first_error_context(
    timeline: &Timeline,
    from: Option<DateTime<Utc>>,
    before: usize,
    after: usize,
) -> Option<ContextWindow> {
    let idx = timeline.entries.iter().position(|e| {
        matches!(e.severity, Severity::Error | Severity::Critical)
            && from
                .map(|f| e.timestamp_utc.map(|t| t >= f).unwrap_or(false))
                .unwrap_or(true)
    })?;
    context_around(timeline, &timeline.entries[idx].id, before, after)
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;
    use diag_core::{EvidenceRef, TimestampPrecision, TimezoneStatus, TrustState};
    use std::collections::BTreeMap;

    fn ev(
        id: &str,
        path: &str,
        line: u64,
        ts: Option<DateTime<Utc>>,
        kind: EventKind,
        sev: Severity,
        msg: &str,
    ) -> DiagnosticEvent {
        DiagnosticEvent {
            id: id.into(),
            timestamp_utc: ts,
            timestamp_raw: Some("raw".into()),
            timezone: if ts.is_some() {
                TimezoneStatus::Utc
            } else {
                TimezoneStatus::Unspecified
            },
            tz_offset_minutes: ts.map(|_| 0),
            timestamp_precision: TimestampPrecision::Seconds,
            kind,
            severity: sev,
            message: msg.into(),
            component: None,
            fields: BTreeMap::new(),
            evidence: EvidenceRef::line(path, line),
            trust_state: TrustState::Observed,
        }
    }

    fn sample() -> Vec<DiagnosticEvent> {
        let t = |s: i64| Utc.timestamp_opt(1_735_689_600 + s, 0).unwrap();
        vec![
            ev(
                "e1",
                "b.log",
                1,
                Some(t(10)),
                EventKind::Service,
                Severity::Info,
                "started",
            ),
            ev(
                "e2",
                "a.log",
                1,
                Some(t(5)),
                EventKind::Error,
                Severity::Error,
                "db down",
            ),
            ev(
                "e3",
                "a.log",
                2,
                None,
                EventKind::Warning,
                Severity::Warning,
                "naive warning",
            ),
            ev(
                "e4",
                "a.log",
                3,
                Some(t(5)),
                EventKind::Security,
                Severity::Error,
                "auth failed",
            ),
            ev(
                "e5",
                "c.log",
                1,
                Some(t(20)),
                EventKind::Network,
                Severity::Warning,
                "timeout",
            ),
        ]
    }

    #[test]
    fn merges_sources_and_sorts_by_utc() {
        let tl = build_timeline(&sample(), &TimelineQuery::default());
        let ids: Vec<&str> = tl.entries.iter().map(|e| e.id.as_str()).collect();
        assert_eq!(ids, vec!["e2", "e4", "e1", "e5"]);
        assert_eq!(tl.undated.len(), 1);
        assert_eq!(tl.undated[0].id, "e3");
        assert!(!tl.truncated);
        assert_eq!(tl.sources.len(), 3);
    }

    #[test]
    fn filters_by_kind_severity_and_time() {
        let q = TimelineQuery {
            kinds: vec![EventKind::Error, EventKind::Security],
            ..TimelineQuery::default()
        };
        let tl = build_timeline(&sample(), &q);
        assert_eq!(tl.entries.len(), 2);
        assert!(tl.undated.is_empty());

        let from = Utc.timestamp_opt(1_735_689_610, 0).unwrap();
        let q = TimelineQuery {
            from: Some(from),
            ..TimelineQuery::default()
        };
        let tl = build_timeline(&sample(), &q);
        let ids: Vec<&str> = tl.entries.iter().map(|e| e.id.as_str()).collect();
        assert_eq!(ids, vec!["e1", "e5"]);
        assert!(tl.undated_excluded_by_range);
        assert!(tl.undated.is_empty());
    }

    #[test]
    fn max_events_truncates_and_reports() {
        let q = TimelineQuery {
            max_events: 2,
            ..TimelineQuery::default()
        };
        let tl = build_timeline(&sample(), &q);
        assert_eq!(tl.entries.len(), 2);
        assert_eq!(tl.matched_dated, 4);
        assert!(tl.truncated);
    }

    #[test]
    fn context_window_around_error() {
        let tl = build_timeline(&sample(), &TimelineQuery::default());
        let ctx = context_around(&tl, "e4", 1, 1).unwrap();
        assert_eq!(ctx.center.id, "e4");
        assert_eq!(ctx.before.len(), 1);
        assert_eq!(ctx.before[0].id, "e2");
        assert_eq!(ctx.after[0].id, "e1");
        assert!(context_around(&tl, "missing", 1, 1).is_none());
    }

    #[test]
    fn text_filter_matches_message() {
        let q = TimelineQuery {
            text_filter: Some("TIMEOUT".into()),
            ..TimelineQuery::default()
        };
        let tl = build_timeline(&sample(), &q);
        assert_eq!(tl.entries.len(), 1);
        assert_eq!(tl.entries[0].id, "e5");
    }
}
