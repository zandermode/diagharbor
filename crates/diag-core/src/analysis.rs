//! Deterministic, evidence-backed findings.
//!
//! Every finding produced here is marked `Inferred` and cites the source lines that
//! triggered it. The rules are intentionally conservative: absence of evidence never
//! becomes a finding.

use crate::model::{
    DiagnosticBundle, DiagnosticFinding, EventKind, EvidenceRef, ParseStatus, ServiceState,
    Severity, TrustState,
};
use crate::short_id;
use std::collections::BTreeMap;

/// Counts used by the report generator and bundle diff.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct EventStats {
    pub total: usize,
    pub critical: usize,
    pub error: usize,
    pub warning: usize,
    pub info: usize,
    pub debug: usize,
    pub unknown_severity: usize,
    pub by_kind: BTreeMap<String, usize>,
    pub by_source: BTreeMap<String, usize>,
}

pub fn event_stats(bundle: &DiagnosticBundle) -> EventStats {
    let mut stats = EventStats {
        total: bundle.events.len(),
        ..EventStats::default()
    };
    for event in &bundle.events {
        match event.severity {
            Severity::Critical => stats.critical += 1,
            Severity::Error => stats.error += 1,
            Severity::Warning => stats.warning += 1,
            Severity::Info => stats.info += 1,
            Severity::Debug => stats.debug += 1,
            Severity::Unknown => stats.unknown_severity += 1,
        }
        *stats
            .by_kind
            .entry(event.kind.as_str().to_string())
            .or_default() += 1;
        *stats
            .by_source
            .entry(event.evidence.source_path.clone())
            .or_default() += 1;
    }
    stats
}

/// Run all built-in rules and append the findings to the bundle.
pub fn analyze_bundle(bundle: &mut DiagnosticBundle) {
    let mut findings = Vec::new();

    // Rule: critical kernel/OOM events are reported individually.
    let critical_events: Vec<_> = bundle
        .events
        .iter()
        .filter(|e| {
            e.severity == Severity::Critical
                || contains_any(
                    &e.message.to_ascii_lowercase(),
                    &["kernel panic", "out of memory", "oom-kill", "oom_kill"],
                )
        })
        .collect();
    if !critical_events.is_empty() {
        let evidence: Vec<EvidenceRef> = critical_events
            .iter()
            .take(20)
            .map(|e| e.evidence.clone())
            .collect();
        findings.push(DiagnosticFinding {
            id: finding_id("CRIT-001", &evidence),
            rule_id: "CRIT-001".into(),
            title: format!(
                "{} critical event(s) indicate possible crash or memory exhaustion",
                critical_events.len()
            ),
            description: "One or more log lines contain critical severity or kernel panic / OOM indicators. Review the cited lines to confirm impact.".into(),
            severity: Severity::Critical,
            category: "reliability".into(),
            trust_state: TrustState::Inferred,
            evidence,
            recommendation: Some("Inspect the cited events and correlate with service restarts and memory metrics.".into()),
        });
    }

    // Rule: repeated errors in one source.
    let mut errors_by_source: BTreeMap<&str, Vec<EvidenceRef>> = BTreeMap::new();
    for event in &bundle.events {
        if matches!(event.severity, Severity::Error | Severity::Critical) {
            errors_by_source
                .entry(event.evidence.source_path.as_str())
                .or_default()
                .push(event.evidence.clone());
        }
    }
    for (path, refs) in &errors_by_source {
        if refs.len() >= 3 {
            let evidence: Vec<EvidenceRef> = refs.iter().take(20).cloned().collect();
            findings.push(DiagnosticFinding {
                id: finding_id("ERR-001", &evidence),
                rule_id: "ERR-001".into(),
                title: format!("{} error events in {path}", refs.len()),
                description: format!(
                    "The log source `{path}` contains {} error-level events. This rule reports frequency, not root cause.",
                    refs.len()
                ),
                severity: if refs.len() >= 10 {
                    Severity::Error
                } else {
                    Severity::Warning
                },
                category: "logs".into(),
                trust_state: TrustState::Inferred,
                evidence,
                recommendation: Some(
                    "Open the timeline around the first error and inspect surrounding context.".into(),
                ),
            });
        }
    }

    // Rule: security-category events.
    let security: Vec<_> = bundle
        .events
        .iter()
        .filter(|e| e.kind == EventKind::Security)
        .collect();
    if !security.is_empty() {
        let evidence: Vec<EvidenceRef> = security
            .iter()
            .take(20)
            .map(|e| e.evidence.clone())
            .collect();
        findings.push(DiagnosticFinding {
            id: finding_id("SEC-001", &evidence),
            rule_id: "SEC-001".into(),
            title: format!("{} security-related event(s) detected", security.len()),
            description: "Log lines matched security keywords such as authentication failure, sudo denial, or SELinux/AppArmor denial. Keyword classification can produce false positives.".into(),
            severity: Severity::Warning,
            category: "security".into(),
            trust_state: TrustState::Inferred,
            evidence,
            recommendation: Some("Validate each cited line in its original log context before drawing conclusions.".into()),
        });
    }

    // Rule: failed services.
    let failed_services: Vec<_> = bundle
        .services
        .iter()
        .filter(|s| s.state == ServiceState::Failed)
        .collect();
    if !failed_services.is_empty() {
        let evidence: Vec<EvidenceRef> = failed_services
            .iter()
            .take(20)
            .map(|s| s.evidence.clone())
            .collect();
        findings.push(DiagnosticFinding {
            id: finding_id("SVC-001", &evidence),
            rule_id: "SVC-001".into(),
            title: format!("{} service(s) reported as failed", failed_services.len()),
            description:
                "Service status output marks the cited services as failed at collection time."
                    .into(),
            severity: Severity::Error,
            category: "services".into(),
            trust_state: TrustState::Inferred,
            evidence,
            recommendation: Some("Check each service's unit logs for the first failure.".into()),
        });
    }

    // Rule: unhealthy containers (state text is kept verbatim from evidence).
    let unhealthy: Vec<_> = bundle
        .containers
        .iter()
        .filter(|c| {
            c.state
                .value()
                .map(|s| {
                    let s = s.to_ascii_lowercase();
                    s.contains("exited")
                        || s.contains("dead")
                        || s.contains("restarting")
                        || s.contains("crash")
                })
                .unwrap_or(false)
        })
        .collect();
    if !unhealthy.is_empty() {
        let evidence: Vec<EvidenceRef> = unhealthy
            .iter()
            .take(20)
            .map(|c| c.evidence.clone())
            .collect();
        findings.push(DiagnosticFinding {
            id: finding_id("CTR-001", &evidence),
            rule_id: "CTR-001".into(),
            title: format!("{} container(s) are not running cleanly", unhealthy.len()),
            description:
                "Container state output contains exited, dead, restarting, or crash indicators."
                    .into(),
            severity: Severity::Warning,
            category: "containers".into(),
            trust_state: TrustState::Inferred,
            evidence,
            recommendation: Some(
                "Inspect the container runtime state and pod logs cited in the bundle.".into(),
            ),
        });
    }

    // Rule: timestamps lacking an explicit zone.
    let undated: Vec<&crate::model::DiagnosticEvent> = bundle
        .events
        .iter()
        .filter(|e| e.timestamp_raw.is_some() && e.timestamp_utc.is_none())
        .collect();
    if !undated.is_empty() {
        let evidence: Vec<EvidenceRef> = undated
            .iter()
            .take(10)
            .map(|e| e.evidence.clone())
            .collect();
        findings.push(DiagnosticFinding {
            id: finding_id("TZ-001", &evidence),
            rule_id: "TZ-001".into(),
            title: format!(
                "{} timestamped event(s) have no explicit timezone",
                undated.len()
            ),
            description: "These timestamps were preserved verbatim but are not placed on the UTC timeline, because assuming a timezone would fabricate evidence.".into(),
            severity: Severity::Info,
            category: "data_quality".into(),
            trust_state: TrustState::Inferred,
            evidence,
            recommendation: Some("Interpret these events within their original log file order or supply the host timezone from a trusted source.".into()),
        });
    }

    // Rule: unparsed or failed log sources.
    let unparsed: Vec<_> = bundle
        .logs
        .iter()
        .filter(|l| matches!(l.parse_status, ParseStatus::Failed | ParseStatus::Unparsed))
        .collect();
    if !unparsed.is_empty() {
        let evidence: Vec<EvidenceRef> = unparsed
            .iter()
            .take(20)
            .map(|l| l.evidence.clone())
            .collect();
        findings.push(DiagnosticFinding {
            id: finding_id("PARSE-001", &evidence),
            rule_id: "PARSE-001".into(),
            title: format!("{} log source(s) could not be fully parsed", unparsed.len()),
            description: "The parser could not extract structured events from these sources. The raw files remain available in the Explorer.".into(),
            severity: Severity::Info,
            category: "data_quality".into(),
            trust_state: TrustState::Inferred,
            evidence,
            recommendation: Some("Inspect the raw files or contribute an adapter/parser improvement for this format.".into()),
        });
    }

    // Preserve findings imported from a bundle's own analyzer (for example
    // DevDiag) and append built-in rules. Deduplicate by finding id so repeated
    // analysis runs are idempotent.
    for finding in findings {
        if !bundle.findings.iter().any(|f| f.id == finding.id) {
            bundle.findings.push(finding);
        }
    }
    bundle.findings.sort_by(|a, b| {
        severity_rank(b.severity)
            .cmp(&severity_rank(a.severity))
            .then_with(|| a.rule_id.cmp(&b.rule_id))
            .then_with(|| a.id.cmp(&b.id))
    });
}

fn severity_rank(s: Severity) -> u8 {
    match s {
        Severity::Critical => 5,
        Severity::Error => 4,
        Severity::Warning => 3,
        Severity::Info => 2,
        Severity::Debug => 1,
        Severity::Unknown => 0,
    }
}

fn contains_any(haystack: &str, needles: &[&str]) -> bool {
    needles.iter().any(|n| haystack.contains(n))
}

fn finding_id(rule_id: &str, evidence: &[EvidenceRef]) -> String {
    let mut key = String::from(rule_id);
    for e in evidence {
        key.push('|');
        key.push_str(&e.source_path);
        key.push(':');
        key.push_str(&e.line.unwrap_or(0).to_string());
    }
    short_id("fnd", key.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::*;
    use chrono::Utc;

    fn event(kind: EventKind, severity: Severity, msg: &str, line: u64) -> DiagnosticEvent {
        DiagnosticEvent {
            id: format!("evt-{line}"),
            timestamp_utc: None,
            timestamp_raw: Some("2025-01-01 00:00:00".into()),
            timezone: TimezoneStatus::Unspecified,
            tz_offset_minutes: None,
            timestamp_precision: TimestampPrecision::Seconds,
            kind,
            severity,
            message: msg.into(),
            component: None,
            fields: BTreeMap::new(),
            evidence: EvidenceRef::line("var/log/app.log", line),
            trust_state: TrustState::Observed,
        }
    }

    fn empty_bundle(events: Vec<DiagnosticEvent>) -> DiagnosticBundle {
        DiagnosticBundle {
            schema_version: crate::SCHEMA_VERSION.into(),
            metadata: BundleMetadata {
                bundle_id: "b1".into(),
                title: "t".into(),
                collected_at: None,
                imported_at: Utc::now(),
                parsed_at: Utc::now(),
                adapter_id: "test".into(),
                adapter_name: "Test".into(),
                adapter_version: "0".into(),
                schema_version: crate::SCHEMA_VERSION.into(),
                format: "directory".into(),
                parse_status: ParseStatus::Parsed,
                trust_state: TrustState::Observed,
                source_file_name: "fixture".into(),
                source_sha256: None,
                entry_count: 0,
                total_uncompressed_bytes: 0,
                warnings: vec![],
                limitations: vec![],
            },
            source: SourceInfo {
                kind: "test".into(),
                archive_format: "directory".into(),
                detected_version: None,
                authenticity: AuthenticityStatus::NotVerified,
                root_prefix: None,
                manifest_path: None,
                notes: vec![],
            },
            host: HostInfo::default(),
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
            findings: vec![],
            evidence: vec![],
        }
    }

    #[test]
    fn error_burst_produces_inferred_finding_with_evidence() {
        let mut b = empty_bundle(vec![
            event(EventKind::Error, Severity::Error, "boom", 1),
            event(EventKind::Error, Severity::Error, "boom", 2),
            event(EventKind::Error, Severity::Error, "boom", 3),
        ]);
        analyze_bundle(&mut b);
        let f = b.findings.iter().find(|f| f.rule_id == "ERR-001").unwrap();
        assert_eq!(f.trust_state, TrustState::Inferred);
        assert_eq!(f.evidence.len(), 3);
        assert_eq!(f.severity, Severity::Warning);
    }

    #[test]
    fn no_events_means_no_findings() {
        let mut b = empty_bundle(vec![]);
        analyze_bundle(&mut b);
        assert!(b.findings.is_empty());
    }

    #[test]
    fn kernel_panic_is_critical() {
        let mut b = empty_bundle(vec![event(
            EventKind::System,
            Severity::Error,
            "Kernel panic - not syncing",
            7,
        )]);
        analyze_bundle(&mut b);
        assert!(b
            .findings
            .iter()
            .any(|f| f.rule_id == "CRIT-001" && f.severity == Severity::Critical));
    }

    #[test]
    fn undated_events_are_flagged_not_dropped() {
        let mut b = empty_bundle(vec![event(EventKind::Info, Severity::Info, "hello", 1)]);
        analyze_bundle(&mut b);
        assert_eq!(b.events.len(), 1);
        assert!(b.findings.iter().any(|f| f.rule_id == "TZ-001"));
    }
}
