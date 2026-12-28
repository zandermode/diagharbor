//! Cross-host bundle merge and time-window correlation.
//!
//! This crate combines already-imported [`DiagnosticBundle`]s into a single
//! read-only view. It never invents timestamps or relationships:
//!
//! * Dated events are merged only by their normalized UTC instant. Undated
//!   events (naive timestamps) stay in a separate list and are never placed on
//!   the UTC axis.
//! * Every merged record keeps its origin bundle id and host label.
//! * Correlation clusters are a deterministic grouping of dated events whose
//!   timestamps fall within a fixed window of the cluster's first event. A
//!   cluster marked `cross_host` simply means events from more than one bundle
//!   landed in the same window — it is not a causal claim.
//! * Cross-host ordering assumes host clocks are reasonably synchronized; clock
//!   skew cannot be detected from bundle contents alone.

use chrono::{DateTime, Utc};
use diag_core::{DiagnosticBundle, DiagnosticEvent, DiagnosticFinding, Severity, TrustState};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const DEFAULT_MAX_EVENTS: usize = 5_000;
pub const DEFAULT_WINDOW_SECONDS: u64 = 300;
pub const MAX_CLUSTERS: usize = 500;
pub const MAX_CLUSTER_SAMPLE_EVENTS: usize = 5;

/// Options controlling a merge.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MergeOptions {
    /// Correlation cluster width in seconds, measured from the cluster's first
    /// event. `0` disables clustering.
    pub window_seconds: u64,
    /// Maximum number of dated events and undated events kept in each list.
    pub max_events: usize,
}

impl Default for MergeOptions {
    fn default() -> Self {
        Self {
            window_seconds: DEFAULT_WINDOW_SECONDS,
            max_events: DEFAULT_MAX_EVENTS,
        }
    }
}

/// One merged event with its origin.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MergedEvent {
    pub bundle_id: String,
    pub host: String,
    pub event: DiagnosticEvent,
}

/// One finding with its origin.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MergedFinding {
    pub bundle_id: String,
    pub host: String,
    pub finding: DiagnosticFinding,
}

/// Per-bundle host summary included in the merged view.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostSummary {
    /// Unique display label for this bundle (user label, hostname, title or id).
    pub label: String,
    pub bundle_id: String,
    pub title: String,
    pub adapter_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hostname: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os: Option<String>,
    pub source_file_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub collected_at: Option<DateTime<Utc>>,
    pub event_count: usize,
    pub dated_event_count: usize,
    pub undated_event_count: usize,
    pub finding_count: usize,
    pub critical_finding_count: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub earliest_event: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latest_event: Option<DateTime<Utc>>,
}

/// A deterministic time-window group of dated events.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CorrelationCluster {
    pub start: DateTime<Utc>,
    pub end: DateTime<Utc>,
    /// Distinct host labels in first-seen order.
    pub hosts: Vec<String>,
    /// Distinct bundle ids in first-seen order.
    pub bundles: Vec<String>,
    pub event_count: usize,
    pub error_count: usize,
    pub warning_count: usize,
    /// Up to [`MAX_CLUSTER_SAMPLE_EVENTS`] representative events (errors and
    /// warnings first, then chronological).
    pub sample_events: Vec<MergedEvent>,
    /// True when events from more than one bundle fall in this window.
    pub cross_host: bool,
}

/// Result of merging multiple bundles.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MergedTimeline {
    pub options: MergeOptions,
    pub hosts: Vec<HostSummary>,
    /// Dated events sorted by UTC instant, then host, source path, line and id.
    pub entries: Vec<MergedEvent>,
    /// Undated events in input order; never positioned on the UTC axis.
    pub undated: Vec<MergedEvent>,
    /// Dated events collected before `max_events` truncation.
    pub matched_dated: usize,
    /// Undated events collected before `max_events` truncation.
    pub matched_undated: usize,
    pub truncated: bool,
    pub findings: Vec<MergedFinding>,
    pub clusters: Vec<CorrelationCluster>,
    pub clusters_truncated: bool,
    pub notes: Vec<String>,
}

fn label_for(bundle: &DiagnosticBundle, override_label: Option<&str>) -> String {
    if let Some(label) = override_label.map(str::trim).filter(|s| !s.is_empty()) {
        return label.to_string();
    }
    if let Some(hostname) = bundle
        .host
        .hostname
        .value()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
    {
        return hostname.to_string();
    }
    let title = bundle.metadata.title.trim();
    if !title.is_empty() {
        return title.to_string();
    }
    bundle.metadata.bundle_id.clone()
}

fn unique_label(base: &str, used: &mut BTreeMap<String, usize>) -> String {
    let counter = used.entry(base.to_string()).or_insert(0);
    *counter += 1;
    if *counter == 1 {
        base.to_string()
    } else {
        format!("{base} ({})", *counter)
    }
}

fn os_label(bundle: &DiagnosticBundle) -> Option<String> {
    let os = &bundle.operating_system;
    if let Some(pretty) = os
        .pretty_name
        .value()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
    {
        return Some(pretty.to_string());
    }
    let name = os.name.value().map(|s| s.trim()).filter(|s| !s.is_empty());
    let version = os
        .version
        .value()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty());
    match (name, version) {
        (Some(n), Some(v)) => Some(format!("{n} {v}")),
        (Some(n), None) => Some(n.to_string()),
        (None, Some(v)) => Some(v.to_string()),
        (None, None) => None,
    }
}

fn is_error(severity: Severity) -> bool {
    matches!(severity, Severity::Critical | Severity::Error)
}

fn is_warning(severity: Severity) -> bool {
    severity == Severity::Warning
}

/// Merge multiple bundles into a cross-host timeline view.
///
/// `labels`, when non-empty, must have the same length as `bundles` and
/// overrides the derived host label for each bundle in order.
pub fn merge_bundles(
    bundles: &[DiagnosticBundle],
    labels: &[Option<String>],
    options: &MergeOptions,
) -> MergedTimeline {
    let max_events = options.max_events.max(1);
    let mut notes = Vec::new();
    let mut hosts = Vec::with_capacity(bundles.len());
    let mut entries: Vec<MergedEvent> = Vec::new();
    let mut undated: Vec<MergedEvent> = Vec::new();
    let mut findings: Vec<MergedFinding> = Vec::new();
    let mut used_labels: BTreeMap<String, usize> = BTreeMap::new();

    if bundles.is_empty() {
        notes.push("No bundles were supplied; nothing to merge.".into());
    }
    if bundles.len() > 1 {
        notes.push(
            "Cross-host ordering assumes host clocks are roughly synchronized; clock skew cannot be detected from bundle contents."
                .into(),
        );
    }

    for (index, bundle) in bundles.iter().enumerate() {
        let override_label = labels.get(index).and_then(|l| l.as_deref());
        let label = unique_label(&label_for(bundle, override_label), &mut used_labels);
        let mut dated_count = 0usize;
        let mut undated_count = 0usize;
        let mut earliest: Option<DateTime<Utc>> = None;
        let mut latest: Option<DateTime<Utc>> = None;

        for event in &bundle.events {
            let merged = MergedEvent {
                bundle_id: bundle.metadata.bundle_id.clone(),
                host: label.clone(),
                event: event.clone(),
            };
            match event.timestamp_utc {
                Some(ts) => {
                    dated_count += 1;
                    earliest = Some(match earliest {
                        Some(current) => current.min(ts),
                        None => ts,
                    });
                    latest = Some(match latest {
                        Some(current) => current.max(ts),
                        None => ts,
                    });
                    entries.push(merged);
                }
                None => {
                    undated_count += 1;
                    undated.push(merged);
                }
            }
        }

        let critical = bundle
            .findings
            .iter()
            .filter(|f| f.severity == Severity::Critical)
            .count();
        for finding in &bundle.findings {
            findings.push(MergedFinding {
                bundle_id: bundle.metadata.bundle_id.clone(),
                host: label.clone(),
                finding: finding.clone(),
            });
        }

        if dated_count == 0 && undated_count > 0 {
            notes.push(format!(
                "Host '{label}' has only undated events; they are listed separately and not placed on the UTC axis."
            ));
        }

        hosts.push(HostSummary {
            label,
            bundle_id: bundle.metadata.bundle_id.clone(),
            title: bundle.metadata.title.clone(),
            adapter_id: bundle.metadata.adapter_id.clone(),
            hostname: bundle.host.hostname.value().cloned(),
            os: os_label(bundle),
            source_file_name: bundle.metadata.source_file_name.clone(),
            collected_at: bundle.metadata.collected_at,
            event_count: bundle.events.len(),
            dated_event_count: dated_count,
            undated_event_count: undated_count,
            finding_count: bundle.findings.len(),
            critical_finding_count: critical,
            earliest_event: earliest,
            latest_event: latest,
        });
    }

    entries.sort_by(|a, b| {
        a.event
            .timestamp_utc
            .cmp(&b.event.timestamp_utc)
            .then_with(|| a.host.cmp(&b.host))
            .then_with(|| {
                a.event
                    .evidence
                    .source_path
                    .cmp(&b.event.evidence.source_path)
            })
            .then_with(|| a.event.evidence.line.cmp(&b.event.evidence.line))
            .then_with(|| a.event.id.cmp(&b.event.id))
    });

    let matched_dated = entries.len();
    let matched_undated = undated.len();
    let truncated = matched_dated > max_events || matched_undated > max_events;
    if truncated {
        notes.push(format!(
            "Event lists were truncated to {max_events} entries each ({matched_dated} dated, {matched_undated} undated collected)."
        ));
        entries.truncate(max_events);
        undated.truncate(max_events);
    }

    findings.sort_by(|a, b| {
        a.finding
            .severity
            .cmp(&b.finding.severity)
            .then_with(|| a.host.cmp(&b.host))
            .then_with(|| a.finding.rule_id.cmp(&b.finding.rule_id))
            .then_with(|| a.finding.id.cmp(&b.finding.id))
    });

    let (clusters, clusters_truncated) = if options.window_seconds == 0 {
        if !entries.is_empty() {
            notes.push("Correlation clustering is disabled (window 0s).".into());
        }
        (Vec::new(), false)
    } else {
        build_clusters(&entries, options.window_seconds, &mut notes)
    };

    MergedTimeline {
        options: options.clone(),
        hosts,
        entries,
        undated,
        matched_dated,
        matched_undated,
        truncated,
        findings,
        clusters,
        clusters_truncated,
        notes,
    }
}

fn build_clusters(
    sorted_entries: &[MergedEvent],
    window_seconds: u64,
    notes: &mut Vec<String>,
) -> (Vec<CorrelationCluster>, bool) {
    let mut clusters: Vec<CorrelationCluster> = Vec::new();
    let mut truncated = false;
    let window = chrono::Duration::seconds(window_seconds.min(i64::MAX as u64 / 2) as i64);
    let mut index = 0usize;

    while index < sorted_entries.len() {
        let start = sorted_entries[index]
            .event
            .timestamp_utc
            .expect("dated entry has a UTC timestamp");
        let mut end = start;
        let mut next = index;
        let mut members: Vec<&MergedEvent> = Vec::new();
        while next < sorted_entries.len() {
            let ts = sorted_entries[next]
                .event
                .timestamp_utc
                .expect("dated entry has a UTC timestamp");
            if ts > start + window {
                break;
            }
            end = end.max(ts);
            members.push(&sorted_entries[next]);
            next += 1;
        }

        // Only groups with at least two events are worth showing as clusters.
        if members.len() >= 2 {
            if clusters.len() >= MAX_CLUSTERS {
                truncated = true;
                notes.push(format!(
                    "Correlation clusters were capped at {MAX_CLUSTERS}; later clusters were omitted."
                ));
                break;
            }
            let mut hosts: Vec<String> = Vec::new();
            let mut bundles: Vec<String> = Vec::new();
            let mut error_count = 0usize;
            let mut warning_count = 0usize;
            for member in &members {
                if !hosts.contains(&member.host) {
                    hosts.push(member.host.clone());
                }
                if !bundles.contains(&member.bundle_id) {
                    bundles.push(member.bundle_id.clone());
                }
                if is_error(member.event.severity) {
                    error_count += 1;
                } else if is_warning(member.event.severity) {
                    warning_count += 1;
                }
            }
            let mut sample: Vec<&MergedEvent> = members
                .iter()
                .copied()
                .filter(|m| is_error(m.event.severity) || is_warning(m.event.severity))
                .collect();
            if sample.len() > MAX_CLUSTER_SAMPLE_EVENTS {
                sample.truncate(MAX_CLUSTER_SAMPLE_EVENTS);
            }
            if sample.is_empty() {
                sample = members
                    .iter()
                    .copied()
                    .take(MAX_CLUSTER_SAMPLE_EVENTS)
                    .collect();
            }
            let cross_host = bundles.len() > 1;
            clusters.push(CorrelationCluster {
                start,
                end,
                hosts,
                bundles,
                event_count: members.len(),
                error_count,
                warning_count,
                sample_events: sample.into_iter().cloned().collect(),
                cross_host,
            });
        }
        index = next.max(index + 1);
    }

    (clusters, truncated)
}

/// True when a finding's trust state is not observed evidence (findings are
/// inferred by rules). Exposed for callers that want to label merged findings.
pub fn finding_trust_label(finding: &DiagnosticFinding) -> &'static str {
    match finding.trust_state {
        TrustState::Observed => "observed",
        TrustState::Inferred => "inferred",
        TrustState::Unknown => "unknown",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;
    use diag_core::{
        BundleMetadata, EventKind, EvidenceRef, HardwareInfo, HostInfo, NetworkInfo,
        OperatingSystem, ParseStatus, SourceInfo, TimestampPrecision, TimezoneStatus,
    };

    fn ts(secs: i64) -> DateTime<Utc> {
        Utc.timestamp_opt(1_700_000_000 + secs, 0).unwrap()
    }

    fn event(id: &str, time: Option<DateTime<Utc>>, severity: Severity) -> DiagnosticEvent {
        DiagnosticEvent {
            id: id.into(),
            timestamp_utc: time,
            timestamp_raw: Some(if time.is_some() {
                "2023-11-14T22:13:20Z".into()
            } else {
                "2023-11-14 22:13:20".into()
            }),
            timezone: if time.is_some() {
                TimezoneStatus::Utc
            } else {
                TimezoneStatus::Unspecified
            },
            tz_offset_minutes: None,
            timestamp_precision: TimestampPrecision::Seconds,
            kind: EventKind::Error,
            severity,
            message: format!("event {id}"),
            component: None,
            fields: BTreeMap::new(),
            evidence: EvidenceRef {
                source_path: format!("var/log/{id}.log"),
                line: Some(1),
                ..EvidenceRef::default()
            },
            trust_state: TrustState::Observed,
        }
    }

    fn finding(id: &str, rule: &str, severity: Severity) -> DiagnosticFinding {
        DiagnosticFinding {
            id: id.into(),
            rule_id: rule.into(),
            title: format!("Finding {id}"),
            description: "desc".into(),
            severity,
            category: "test".into(),
            trust_state: TrustState::Inferred,
            evidence: vec![],
            recommendation: None,
        }
    }

    fn bundle(
        id: &str,
        hostname: Option<&str>,
        events: Vec<DiagnosticEvent>,
        findings: Vec<DiagnosticFinding>,
    ) -> DiagnosticBundle {
        let now = ts(0);
        DiagnosticBundle {
            schema_version: diag_core::SCHEMA_VERSION.into(),
            metadata: BundleMetadata {
                bundle_id: id.into(),
                title: format!("Bundle {id}"),
                collected_at: None,
                imported_at: now,
                parsed_at: now,
                adapter_id: "generic".into(),
                adapter_name: "Generic".into(),
                adapter_version: "0.1.0".into(),
                schema_version: diag_core::SCHEMA_VERSION.into(),
                format: "zip".into(),
                parse_status: ParseStatus::Parsed,
                trust_state: TrustState::Observed,
                source_file_name: format!("{id}.zip"),
                source_sha256: None,
                entry_count: 1,
                total_uncompressed_bytes: 1,
                warnings: vec![],
                limitations: vec![],
            },
            source: SourceInfo {
                kind: "generic".into(),
                archive_format: "zip".into(),
                detected_version: None,
                authenticity: diag_core::AuthenticityStatus::NotVerified,
                root_prefix: None,
                manifest_path: None,
                notes: vec![],
            },
            host: HostInfo {
                hostname: hostname
                    .map(|h| diag_core::Fact::observed(h.to_string()))
                    .unwrap_or(diag_core::Fact::Unknown),
                boot_time: None,
                timezone: diag_core::Fact::Unknown,
                uptime_seconds: diag_core::Fact::Unknown,
            },
            operating_system: OperatingSystem::default(),
            hardware: HardwareInfo::default(),
            runtime: vec![],
            packages: vec![],
            services: vec![],
            containers: vec![],
            processes: vec![],
            network: NetworkInfo::default(),
            files: vec![],
            logs: vec![],
            events,
            findings,
            evidence: vec![],
        }
    }

    #[test]
    fn merges_events_with_origin_and_keeps_undated_separate() {
        let a = bundle(
            "a",
            Some("web-01"),
            vec![
                event("a1", Some(ts(10)), Severity::Error),
                event("a2", Some(ts(5)), Severity::Info),
                event("a-undated", None, Severity::Warning),
            ],
            vec![finding("f1", "rule.one", Severity::Warning)],
        );
        let b = bundle(
            "b",
            Some("db-01"),
            vec![event("b1", Some(ts(7)), Severity::Critical)],
            vec![finding("f2", "rule.two", Severity::Critical)],
        );
        let merged = merge_bundles(&[a, b], &[], &MergeOptions::default());

        let order: Vec<&str> = merged.entries.iter().map(|e| e.event.id.as_str()).collect();
        assert_eq!(order, vec!["a2", "b1", "a1"]);
        assert_eq!(merged.entries[1].host, "db-01");
        assert_eq!(merged.entries[1].bundle_id, "b");
        assert_eq!(merged.undated.len(), 1);
        assert_eq!(merged.undated[0].event.id, "a-undated");
        assert_eq!(merged.matched_dated, 3);
        assert_eq!(merged.hosts.len(), 2);
        assert_eq!(merged.hosts[0].label, "web-01");
        assert_eq!(merged.hosts[0].dated_event_count, 2);
        assert_eq!(merged.hosts[0].undated_event_count, 1);
        assert_eq!(merged.hosts[1].critical_finding_count, 1);
        // Critical finding sorts first.
        assert_eq!(merged.findings[0].finding.id, "f2");
        assert_eq!(merged.findings[0].host, "db-01");
    }

    #[test]
    fn labels_override_and_duplicate_hostnames_are_disambiguated() {
        let a = bundle(
            "a",
            Some("same"),
            vec![event("e1", Some(ts(1)), Severity::Info)],
            vec![],
        );
        let b = bundle(
            "b",
            Some("same"),
            vec![event("e2", Some(ts(2)), Severity::Info)],
            vec![],
        );
        let merged = merge_bundles(&[a.clone(), b.clone()], &[], &MergeOptions::default());
        assert_eq!(merged.hosts[0].label, "same");
        assert_eq!(merged.hosts[1].label, "same (2)");

        let merged = merge_bundles(
            &[a, b],
            &[Some("web".into()), None],
            &MergeOptions::default(),
        );
        assert_eq!(merged.hosts[0].label, "web");
        assert_eq!(merged.hosts[1].label, "same");

        // Missing hostname falls back to title, then bundle id.
        let unnamed = bundle("c", None, vec![], vec![]);
        let merged = merge_bundles(&[unnamed], &[], &MergeOptions::default());
        assert_eq!(merged.hosts[0].label, "Bundle c");
    }

    #[test]
    fn clusters_group_within_window_and_flag_cross_host() {
        let a = bundle(
            "a",
            Some("web-01"),
            vec![
                event("a1", Some(ts(0)), Severity::Info),
                event("a2", Some(ts(40)), Severity::Error),
                event("a3", Some(ts(400)), Severity::Warning),
            ],
            vec![],
        );
        let b = bundle(
            "b",
            Some("db-01"),
            vec![
                event("b1", Some(ts(30)), Severity::Warning),
                event("b2", Some(ts(410)), Severity::Info),
            ],
            vec![],
        );
        let merged = merge_bundles(&[a.clone(), b.clone()], &[], &MergeOptions::default());
        // Window 300s: a1,a2,b1 form one cross-host cluster; a3,b2 form a
        // second cluster (410 - 400 = 10s <= 300s).
        assert_eq!(merged.clusters.len(), 2);
        let first = &merged.clusters[0];
        assert!(first.cross_host);
        assert_eq!(first.event_count, 3);
        assert_eq!(first.hosts, vec!["web-01".to_string(), "db-01".to_string()]);
        assert_eq!(first.bundles, vec!["a".to_string(), "b".to_string()]);
        assert_eq!(first.error_count, 1);
        assert_eq!(first.warning_count, 1);
        assert_eq!(first.start, ts(0));
        assert_eq!(first.end, ts(40));
        // Samples prioritize errors/warnings.
        assert!(first.sample_events.iter().all(|e| e.event.id != "a1"));
        assert_eq!(merged.clusters[1].event_count, 2);
        assert!(merged.clusters[1].cross_host);

        // Window 0 disables clustering.
        let merged = merge_bundles(
            &[a, b],
            &[],
            &MergeOptions {
                window_seconds: 0,
                ..MergeOptions::default()
            },
        );
        assert!(merged.clusters.is_empty());
        assert!(merged.notes.iter().any(|n| n.contains("disabled")));
    }

    #[test]
    fn truncation_is_reported_and_bounded() {
        let events: Vec<DiagnosticEvent> = (0..10)
            .map(|i| event(&format!("e{i}"), Some(ts(i)), Severity::Info))
            .collect();
        let undated: Vec<DiagnosticEvent> = (0..5)
            .map(|i| event(&format!("u{i}"), None, Severity::Info))
            .collect();
        let mut all = events;
        all.extend(undated);
        let b = bundle("a", Some("h"), all, vec![]);
        let merged = merge_bundles(
            &[b],
            &[],
            &MergeOptions {
                window_seconds: 300,
                max_events: 4,
            },
        );
        assert!(merged.truncated);
        assert_eq!(merged.entries.len(), 4);
        assert_eq!(merged.undated.len(), 4);
        assert_eq!(merged.matched_dated, 10);
        assert_eq!(merged.matched_undated, 5);
        assert!(merged.notes.iter().any(|n| n.contains("truncated")));
    }
}
