//! Bundled JSON Schemas (Draft 2020-12) and schema-version compatibility checks.

use diag_core::{
    DiagError, DiagResult, DiagnosticBundle, DiagnosticEvent, DiagnosticFinding, SCHEMA_VERSION,
};
use jsonschema::Validator;
use serde_json::Value;
use std::sync::OnceLock;

pub const BUNDLE_SCHEMA: &str = include_str!("../../../schemas/diagnostic-bundle.schema.json");
pub const EVENT_SCHEMA: &str = include_str!("../../../schemas/diagnostic-event.schema.json");
pub const FINDING_SCHEMA: &str = include_str!("../../../schemas/diagnostic-finding.schema.json");
pub const MANIFEST_SCHEMA: &str = include_str!("../../../schemas/manifest.schema.json");
pub const COLLECTION_SCHEMA: &str = include_str!("../../../schemas/collection.schema.json");

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SchemaKind {
    Bundle,
    Event,
    Finding,
    Manifest,
    Collection,
}

impl SchemaKind {
    /// Every bundled schema, in documentation order.
    pub fn all() -> [SchemaKind; 5] {
        [
            SchemaKind::Bundle,
            SchemaKind::Event,
            SchemaKind::Finding,
            SchemaKind::Manifest,
            SchemaKind::Collection,
        ]
    }

    /// Parse a schema name (short or file-stem form).
    pub fn parse(name: &str) -> Option<SchemaKind> {
        match name {
            "bundle" | "diagnostic-bundle" => Some(SchemaKind::Bundle),
            "event" | "diagnostic-event" => Some(SchemaKind::Event),
            "finding" | "diagnostic-finding" => Some(SchemaKind::Finding),
            "manifest" => Some(SchemaKind::Manifest),
            "collection" => Some(SchemaKind::Collection),
            _ => None,
        }
    }

    pub fn raw(&self) -> &'static str {
        match self {
            Self::Bundle => BUNDLE_SCHEMA,
            Self::Event => EVENT_SCHEMA,
            Self::Finding => FINDING_SCHEMA,
            Self::Manifest => MANIFEST_SCHEMA,
            Self::Collection => COLLECTION_SCHEMA,
        }
    }

    pub fn name(&self) -> &'static str {
        match self {
            Self::Bundle => "diagnostic-bundle",
            Self::Event => "diagnostic-event",
            Self::Finding => "diagnostic-finding",
            Self::Manifest => "manifest",
            Self::Collection => "collection",
        }
    }
}

static BUNDLE_VALIDATOR: OnceLock<Validator> = OnceLock::new();
static EVENT_VALIDATOR: OnceLock<Validator> = OnceLock::new();
static FINDING_VALIDATOR: OnceLock<Validator> = OnceLock::new();
static MANIFEST_VALIDATOR: OnceLock<Validator> = OnceLock::new();
static COLLECTION_VALIDATOR: OnceLock<Validator> = OnceLock::new();

fn compile(kind: SchemaKind) -> DiagResult<&'static Validator> {
    let cell = match kind {
        SchemaKind::Bundle => &BUNDLE_VALIDATOR,
        SchemaKind::Event => &EVENT_VALIDATOR,
        SchemaKind::Finding => &FINDING_VALIDATOR,
        SchemaKind::Manifest => &MANIFEST_VALIDATOR,
        SchemaKind::Collection => &COLLECTION_VALIDATOR,
    };
    if let Some(v) = cell.get() {
        return Ok(v);
    }
    let schema: Value = serde_json::from_str(kind.raw()).map_err(|e| {
        DiagError::Schema(format!(
            "bundled {} schema is invalid JSON: {e}",
            kind.name()
        ))
    })?;
    let validator = jsonschema::validator_for(&schema).map_err(|e| {
        DiagError::Schema(format!(
            "bundled {} schema failed to compile: {e}",
            kind.name()
        ))
    })?;
    let _ = cell.set(validator);
    Ok(cell.get().expect("validator was just set"))
}

/// Validate any JSON value against a bundled schema, returning all violations.
pub fn validate_value(kind: SchemaKind, value: &Value) -> DiagResult<()> {
    let validator = compile(kind)?;
    let errors: Vec<String> = validator
        .iter_errors(value)
        .map(|e| {
            let raw_path = e.instance_path.as_str();
            let path = if raw_path.is_empty() { "/" } else { raw_path }.to_string();
            format!("{path}: {e}")
        })
        .collect();
    if errors.is_empty() {
        Ok(())
    } else {
        Err(DiagError::Schema(format!(
            "{} schema validation failed: {}",
            kind.name(),
            errors.join("; ")
        )))
    }
}

/// Outcome of checking a bundle's `schema_version` against this build.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SchemaCompatibility {
    /// Same major/minor line. Patch differences are accepted.
    Compatible,
    /// The document declares an older supported minor version.
    OlderSupported { found: String, supported: String },
}

/// Parse a semantic version into `(major, minor, patch)`.
pub fn parse_version(version: &str) -> DiagResult<(u64, u64, u64)> {
    let core = version.split(['-', '+']).next().unwrap_or(version);
    let mut parts = core.split('.');
    let parse = |s: Option<&str>, label: &str| -> DiagResult<u64> {
        s.ok_or_else(|| DiagError::Schema(format!("schema version missing {label}: {version}")))?
            .parse::<u64>()
            .map_err(|_| DiagError::Schema(format!("invalid schema version: {version}")))
    };
    Ok((
        parse(parts.next(), "major")?,
        parse(parts.next(), "minor")?,
        parse(parts.next(), "patch")?,
    ))
}

/// Check compatibility. The major version is a hard compatibility boundary; a
/// document from a newer minor line is rejected rather than silently dropping
/// fields this build does not understand.
pub fn check_schema_version(version: &str) -> DiagResult<SchemaCompatibility> {
    let (major, minor, _) = parse_version(version)?;
    let (sup_major, sup_minor, _) = parse_version(SCHEMA_VERSION)?;
    if major != sup_major {
        return Err(DiagError::Schema(format!(
            "unsupported schema major version {major} (this build supports {sup_major}.x, document declares {version})"
        )));
    }
    if minor > sup_minor {
        return Err(DiagError::Schema(format!(
            "schema version {version} is newer than supported {SCHEMA_VERSION}"
        )));
    }
    if minor < sup_minor {
        Ok(SchemaCompatibility::OlderSupported {
            found: version.to_string(),
            supported: SCHEMA_VERSION.to_string(),
        })
    } else {
        Ok(SchemaCompatibility::Compatible)
    }
}

/// Validate a serialized bundle, including schema-version compatibility.
pub fn validate_bundle_value(value: &Value) -> DiagResult<()> {
    let version = value
        .get("schema_version")
        .and_then(Value::as_str)
        .ok_or_else(|| DiagError::Schema("bundle is missing string field schema_version".into()))?;
    check_schema_version(version)?;
    validate_value(SchemaKind::Bundle, value)
}

pub fn validate_bundle(bundle: &DiagnosticBundle) -> DiagResult<()> {
    let value = serde_json::to_value(bundle)
        .map_err(|e| DiagError::Schema(format!("unable to serialize bundle: {e}")))?;
    validate_bundle_value(&value)
}

pub fn validate_event(event: &DiagnosticEvent) -> DiagResult<()> {
    let value = serde_json::to_value(event)
        .map_err(|e| DiagError::Schema(format!("unable to serialize event: {e}")))?;
    validate_value(SchemaKind::Event, &value)
}

pub fn validate_finding(finding: &DiagnosticFinding) -> DiagResult<()> {
    let value = serde_json::to_value(finding)
        .map_err(|e| DiagError::Schema(format!("unable to serialize finding: {e}")))?;
    validate_value(SchemaKind::Finding, &value)
}

pub fn validate_manifest_value(value: &Value) -> DiagResult<()> {
    validate_value(SchemaKind::Manifest, value)
}

/// Validate a `collection.json` document against the bundled collection schema.
pub fn validate_collection_value(value: &Value) -> DiagResult<()> {
    validate_value(SchemaKind::Collection, value)
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;
    use diag_core::*;

    fn minimal_bundle() -> DiagnosticBundle {
        let now = Utc::now();
        DiagnosticBundle {
            schema_version: SCHEMA_VERSION.into(),
            metadata: BundleMetadata {
                bundle_id: "b-1".into(),
                title: "fixture".into(),
                collected_at: None,
                imported_at: now,
                parsed_at: now,
                adapter_id: "generic".into(),
                adapter_name: "Generic Archive".into(),
                adapter_version: "0.1.0".into(),
                schema_version: SCHEMA_VERSION.into(),
                format: "zip".into(),
                parse_status: ParseStatus::Parsed,
                trust_state: TrustState::Observed,
                source_file_name: "fixture.zip".into(),
                source_sha256: None,
                entry_count: 1,
                total_uncompressed_bytes: 5,
                warnings: vec![],
                limitations: vec![],
            },
            source: SourceInfo {
                kind: "generic".into(),
                archive_format: "zip".into(),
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
            events: vec![],
            findings: vec![],
            evidence: vec![],
        }
    }

    #[test]
    fn bundled_schemas_compile() {
        for kind in [
            SchemaKind::Bundle,
            SchemaKind::Event,
            SchemaKind::Finding,
            SchemaKind::Manifest,
            SchemaKind::Collection,
        ] {
            compile(kind).unwrap();
        }
    }

    #[test]
    fn minimal_bundle_validates() {
        validate_bundle(&minimal_bundle()).unwrap();
    }

    #[test]
    fn fact_unknown_is_valid_and_has_no_value() {
        let b = minimal_bundle();
        let v = serde_json::to_value(&b).unwrap();
        assert_eq!(v["host"]["hostname"]["state"], "unknown");
        assert!(v["host"]["hostname"].get("value").is_none());
        validate_bundle_value(&v).unwrap();
    }

    #[test]
    fn major_version_mismatch_is_rejected() {
        let mut v = serde_json::to_value(minimal_bundle()).unwrap();
        v["schema_version"] = Value::String("2.0.0".into());
        assert!(validate_bundle_value(&v).is_err());
    }

    #[test]
    fn newer_minor_version_is_rejected() {
        assert!(check_schema_version("1.9.0").is_err());
        assert_eq!(
            check_schema_version("1.0.7").unwrap(),
            SchemaCompatibility::Compatible
        );
    }

    #[test]
    fn finding_cannot_claim_observed_trust() {
        let mut finding = DiagnosticFinding {
            id: "f1".into(),
            rule_id: "R".into(),
            title: "t".into(),
            description: "d".into(),
            severity: Severity::Warning,
            category: "logs".into(),
            trust_state: TrustState::Inferred,
            evidence: vec![],
            recommendation: None,
        };
        validate_finding(&finding).unwrap();
        finding.trust_state = TrustState::Observed;
        assert!(validate_finding(&finding).is_err());
    }

    #[test]
    fn event_without_utc_timestamp_is_valid() {
        let event = DiagnosticEvent {
            id: "e1".into(),
            timestamp_utc: None,
            timestamp_raw: Some("Jan  1 12:00:00".into()),
            timezone: TimezoneStatus::Unspecified,
            tz_offset_minutes: None,
            timestamp_precision: TimestampPrecision::Seconds,
            kind: EventKind::Info,
            severity: Severity::Info,
            message: "started".into(),
            component: None,
            fields: Default::default(),
            evidence: EvidenceRef::line("var/log/messages", 1),
            trust_state: TrustState::Observed,
        };
        validate_event(&event).unwrap();
    }
}
