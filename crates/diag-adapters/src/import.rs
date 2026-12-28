//! Import orchestration shared by the CLI and desktop backend.

use crate::common::{DEFAULT_MAX_EVENTS_PER_LOG, DEFAULT_MAX_LOG_BYTES, DEFAULT_MAX_TOTAL_EVENTS};
use crate::{AdapterRegistry, DetectionResult};
use diag_archive::{open_with_options, ArchiveOptions};
use diag_core::{analysis::analyze_bundle, DiagError, DiagResult, DiagnosticBundle};
use diag_schema::validate_bundle;
use std::path::Path;
use std::sync::atomic::Ordering;

#[derive(Debug, Clone)]
pub struct ImportOptions {
    pub archive: ArchiveOptions,
    pub max_log_bytes: u64,
    pub max_events_per_log: usize,
    pub max_total_events: usize,
    pub validate_schema: bool,
    pub analyze: bool,
}

impl Default for ImportOptions {
    fn default() -> Self {
        Self {
            archive: ArchiveOptions::default(),
            max_log_bytes: DEFAULT_MAX_LOG_BYTES,
            max_events_per_log: DEFAULT_MAX_EVENTS_PER_LOG,
            max_total_events: DEFAULT_MAX_TOTAL_EVENTS,
            validate_schema: true,
            analyze: true,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImportStage {
    Opening,
    Detecting,
    Parsing,
    Analyzing,
    Validating,
    Completed,
}

impl ImportStage {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Opening => "opening",
            Self::Detecting => "detecting",
            Self::Parsing => "parsing",
            Self::Analyzing => "analyzing",
            Self::Validating => "validating",
            Self::Completed => "completed",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportProgress {
    pub stage: ImportStage,
    pub percent: u8,
    pub message: String,
}

fn cancelled(options: &ImportOptions) -> bool {
    options
        .archive
        .cancel
        .as_ref()
        .map(|c| c.load(Ordering::Relaxed))
        .unwrap_or(false)
}

fn emit<F: Fn(ImportProgress)>(
    progress: &F,
    stage: ImportStage,
    percent: u8,
    message: impl Into<String>,
) {
    progress(ImportProgress {
        stage,
        percent,
        message: message.into(),
    });
}

/// Open, detect, parse, analyze and schema-validate a bundle using the built-in
/// adapter registry.
///
/// The returned bundle is always schema-valid when `validate_schema` is enabled.
/// Cancellation is cooperative and checked between stages; archive indexing and
/// long-running scans also check the same flag.
pub fn import_bundle<F: Fn(ImportProgress)>(
    path: impl AsRef<Path>,
    options: &ImportOptions,
    progress: F,
) -> DiagResult<DiagnosticBundle> {
    let registry = AdapterRegistry::new();
    import_bundle_with_registry(path, options, &registry, progress)
}

/// Like [`import_bundle`], but detects and parses with a caller-supplied
/// registry (for example one extended with third-party or WASM adapters).
pub fn import_bundle_with_registry<F: Fn(ImportProgress)>(
    path: impl AsRef<Path>,
    options: &ImportOptions,
    registry: &AdapterRegistry,
    progress: F,
) -> DiagResult<DiagnosticBundle> {
    let path = path.as_ref();
    emit(
        &progress,
        ImportStage::Opening,
        5,
        "Opening and indexing bundle",
    );
    let reader = open_with_options(path, &options.archive)?;
    if cancelled(options) {
        return Err(DiagError::Cancelled);
    }

    emit(
        &progress,
        ImportStage::Detecting,
        30,
        format!(
            "Indexed {} entries; detecting format",
            reader.entries().len()
        ),
    );
    let detection: DetectionResult = registry.detect_best(&*reader);
    if !detection.supported {
        return Err(DiagError::UnsupportedFormat(format!(
            "{} detected{} but is not supported by this build: {}",
            detection.adapter_name,
            detection
                .detected_version
                .as_ref()
                .map(|v| format!(" (version {v})"))
                .unwrap_or_default(),
            detection.reasons.join("; ")
        )));
    }
    let adapter = registry.get(&detection.adapter_id).ok_or_else(|| {
        DiagError::Adapter(format!(
            "adapter '{}' is not registered",
            detection.adapter_id
        ))
    })?;

    emit(
        &progress,
        ImportStage::Parsing,
        45,
        format!("Parsing with {} ({})", adapter.name(), detection.adapter_id),
    );
    let mut bundle = adapter.parse(&*reader)?;
    if cancelled(options) {
        return Err(DiagError::Cancelled);
    }
    if bundle.metadata.adapter_id != detection.adapter_id {
        return Err(DiagError::Adapter(format!(
            "adapter '{}' produced bundle labeled '{}'",
            detection.adapter_id, bundle.metadata.adapter_id
        )));
    }
    if bundle.source.detected_version.is_none() {
        bundle.source.detected_version = detection.detected_version.clone();
    }

    if options.analyze {
        emit(
            &progress,
            ImportStage::Analyzing,
            80,
            "Running deterministic finding rules",
        );
        analyze_bundle(&mut bundle);
    }
    if cancelled(options) {
        return Err(DiagError::Cancelled);
    }

    if options.validate_schema {
        emit(
            &progress,
            ImportStage::Validating,
            92,
            "Validating Unified IR against JSON Schema",
        );
        validate_bundle(&bundle).map_err(|e| {
            DiagError::Schema(format!(
                "adapter '{}' produced a bundle that violates the IR schema: {e}",
                bundle.metadata.adapter_id
            ))
        })?;
    }
    emit(&progress, ImportStage::Completed, 100, "Import complete");
    Ok(bundle)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::fs;
    use tempfile::tempdir;

    #[test]
    fn imports_generic_directory_with_progress_and_valid_ir() {
        let dir = tempdir().unwrap();
        fs::create_dir_all(dir.path().join("etc")).unwrap();
        fs::create_dir_all(dir.path().join("var/log")).unwrap();
        fs::write(
            dir.path().join("etc/os-release"),
            "NAME=Demo\nID=demo\nVERSION_ID=1\n",
        )
        .unwrap();
        fs::write(dir.path().join("var/log/app.log"), "2025-01-01T00:00:00Z ERROR x\n2025-01-01T00:00:01Z ERROR y\n2025-01-01T00:00:02Z ERROR z\n").unwrap();
        let seen = RefCell::new(Vec::new());
        let bundle = import_bundle(dir.path(), &ImportOptions::default(), |p| {
            seen.borrow_mut().push((p.stage, p.percent));
        })
        .unwrap();
        let seen = seen.into_inner();
        assert_eq!(seen.first().unwrap().0, ImportStage::Opening);
        assert_eq!(seen.last().unwrap(), &(ImportStage::Completed, 100));
        assert_eq!(bundle.metadata.adapter_id, "generic");
        assert!(bundle.findings.iter().any(|f| f.rule_id == "ERR-001"));
    }

    #[test]
    fn cancellation_before_work_returns_cancelled() {
        let dir = tempdir().unwrap();
        let flag = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
        let mut options = ImportOptions::default();
        options.archive.cancel = Some(flag);
        let err = import_bundle(dir.path(), &options, |_| {}).unwrap_err();
        assert!(matches!(err, DiagError::Cancelled));
    }
}
