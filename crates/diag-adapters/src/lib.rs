//! Format detection and adapter system.
//!
//! Adapters are independent: each one inspects structure, declares its own
//! confidence and supported versions, and converts source data into the Unified
//! Diagnostic IR. The generic adapter is always the final fallback.

pub mod collect;
pub mod common;
pub mod devdiag;
pub mod generic;
pub mod import;
pub mod replicated;
pub mod repropack;
pub mod sosreport;
pub mod supportconfig;

use diag_archive::ArchiveReader;
use diag_core::{DiagResult, DiagnosticBundle};
use serde::{Deserialize, Serialize};
use std::sync::Arc;

pub use import::{
    import_bundle, import_bundle_with_registry, ImportOptions, ImportProgress, ImportStage,
};

/// Maturity of an adapter implementation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AdapterStatus {
    /// Structure verified against upstream source or documentation and covered by
    /// synthetic fixtures.
    Stable,
    /// Implemented from upstream source but format may still evolve.
    Beta,
    /// Interface reserved; no trustworthy format specification or sample exists.
    Pending,
}

impl AdapterStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Stable => "stable",
            Self::Beta => "beta",
            Self::Pending => "pending",
        }
    }
}

/// Result of running one adapter's detector.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DetectionResult {
    pub adapter_id: String,
    pub adapter_name: String,
    pub matched: bool,
    /// 0.0..=1.0. The generic fallback uses a low confidence.
    pub confidence: f32,
    pub detected_version: Option<String>,
    /// False when the structure matched but the declared version is unsupported.
    pub supported: bool,
    pub status: AdapterStatus,
    pub reasons: Vec<String>,
    pub warnings: Vec<String>,
}

impl DetectionResult {
    pub fn no_match(
        adapter_id: &str,
        adapter_name: &str,
        status: AdapterStatus,
        reason: &str,
    ) -> Self {
        Self {
            adapter_id: adapter_id.to_string(),
            adapter_name: adapter_name.to_string(),
            matched: false,
            confidence: 0.0,
            detected_version: None,
            supported: true,
            status,
            reasons: vec![reason.to_string()],
            warnings: Vec::new(),
        }
    }
}

/// The adapter contract. Detection must be cheap and bounded; parsing must never
/// execute bundle content and must preserve provenance.
pub trait DiagnosticAdapter: Send + Sync {
    fn id(&self) -> &'static str;
    fn name(&self) -> &'static str;
    fn version(&self) -> &'static str {
        env!("CARGO_PKG_VERSION")
    }
    fn status(&self) -> AdapterStatus {
        AdapterStatus::Stable
    }
    fn detect(&self, source: &dyn ArchiveReader) -> DetectionResult;
    fn parse(&self, source: &dyn ArchiveReader) -> DiagResult<DiagnosticBundle>;
}

/// Metadata about a registered adapter for Settings / docs / UI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdapterInfo {
    pub id: String,
    pub name: String,
    pub version: String,
    pub status: AdapterStatus,
    pub supported_versions: Vec<String>,
    pub source_reference: String,
}

/// Ordered registry of adapters. Specific adapters come before the generic
/// fallback; the highest-confidence supported match wins.
pub struct AdapterRegistry {
    adapters: Vec<Arc<dyn DiagnosticAdapter>>,
}

impl Default for AdapterRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl AdapterRegistry {
    pub fn new() -> Self {
        Self {
            adapters: vec![
                Arc::new(sosreport::SosReportAdapter),
                Arc::new(supportconfig::SupportconfigAdapter),
                Arc::new(replicated::ReplicatedAdapter),
                Arc::new(devdiag::DevDiagAdapter),
                Arc::new(repropack::ReproPackAdapter),
                Arc::new(collect::CollectionAdapter),
                Arc::new(generic::GenericAdapter),
            ],
        }
    }

    pub fn adapters(&self) -> &[Arc<dyn DiagnosticAdapter>] {
        &self.adapters
    }

    /// Register an additional adapter (for embedders and third-party adapter
    /// crates). The adapter is inserted before the generic fallback so the
    /// fallback always stays last; an existing adapter with the same id is
    /// replaced. Registering an id of `"generic"` replaces the fallback.
    pub fn register(&mut self, adapter: Box<dyn DiagnosticAdapter>) {
        self.register_shared(Arc::from(adapter));
    }

    /// Register an adapter that is already shared (for example a plugin kept
    /// loaded across registries). Same replacement rules as [`Self::register`].
    pub fn register_shared(&mut self, adapter: Arc<dyn DiagnosticAdapter>) {
        let id = adapter.id();
        self.adapters.retain(|a| a.id() != id);
        match self.adapters.iter().position(|a| a.id() == "generic") {
            Some(pos) => self.adapters.insert(pos, adapter),
            None => self.adapters.push(adapter),
        }
    }

    pub fn get(&self, id: &str) -> Option<&dyn DiagnosticAdapter> {
        self.adapters
            .iter()
            .find(|a| a.id() == id)
            .map(|b| b.as_ref())
    }

    /// Run every detector and return all results in registry order.
    pub fn detect_all(&self, source: &dyn ArchiveReader) -> Vec<DetectionResult> {
        self.adapters.iter().map(|a| a.detect(source)).collect()
    }

    /// Select the best specific adapter match. Ties keep registry order. A
    /// structurally matched adapter with an unsupported version is returned as
    /// unsupported so callers can reject it explicitly instead of falling back to
    /// the generic adapter. The generic adapter is used only when no specific
    /// adapter matches.
    pub fn detect_best(&self, source: &dyn ArchiveReader) -> DetectionResult {
        let results = self.detect_all(source);
        let mut best: Option<DetectionResult> = None;
        for result in results {
            if result.adapter_id == "generic" || !result.matched {
                continue;
            }
            let better = match &best {
                None => true,
                Some(current) => {
                    if result.supported != current.supported {
                        result.supported
                    } else {
                        result.confidence > current.confidence + f32::EPSILON
                    }
                }
            };
            if better {
                best = Some(result);
            }
        }
        if let Some(result) = best {
            // Either supported, or a structural match with an unsupported version.
            return result;
        }
        self.get("generic")
            .map(|a| a.detect(source))
            .unwrap_or_else(|| {
                DetectionResult::no_match(
                    "generic",
                    "Generic Archive",
                    AdapterStatus::Stable,
                    "no adapter matched",
                )
            })
    }

    /// Detect and parse. Returns the bundle and the winning detection result.
    pub fn detect_and_parse(
        &self,
        source: &dyn ArchiveReader,
    ) -> DiagResult<(DiagnosticBundle, DetectionResult)> {
        let detection = self.detect_best(source);
        if !detection.supported {
            return Err(diag_core::DiagError::UnsupportedFormat(format!(
                "{} detected{} but is not supported: {}",
                detection.adapter_name,
                detection
                    .detected_version
                    .as_ref()
                    .map(|v| format!(" (version {v})"))
                    .unwrap_or_default(),
                detection.reasons.join("; ")
            )));
        }
        let adapter = self.get(&detection.adapter_id).ok_or_else(|| {
            diag_core::DiagError::Adapter(format!(
                "adapter '{}' is not registered",
                detection.adapter_id
            ))
        })?;
        let bundle = adapter.parse(source)?;
        Ok((bundle, detection))
    }
}
