//! Shared data model, trust semantics, hashing helpers and errors for DiagHarbor.
//!
//! Every adapter converts its source-specific data into the structures in [`model`].
//! The central rule of this crate is that observed facts, inferred conclusions and
//! unknown values are represented by different types or explicit [`TrustState`] values.

pub mod analysis;
pub mod error;
pub mod i18n;
pub mod model;

pub use error::{DiagError, DiagResult, SecurityViolation};
pub use model::*;

/// Version of the unified diagnostic IR and the bundled JSON Schemas.
pub const SCHEMA_VERSION: &str = "1.0.0";
/// Version of the DiagHarbor format specification (`docs/SPECIFICATION.md`).
pub const SPEC_VERSION: &str = "1.0";
/// Version of the adapter API contract.
pub const ADAPTER_API_VERSION: &str = "1";
/// Product name used in reports and manifests.
pub const APP_NAME: &str = "DiagHarbor";
/// Product version.
pub const APP_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Compute a lowercase SHA-256 digest.
pub fn sha256_hex(data: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(Sha256::digest(data))
}

/// Return the first 16 hex characters of a SHA-256 digest for stable, readable IDs.
pub fn short_id(prefix: &str, data: &[u8]) -> String {
    let digest = sha256_hex(data);
    format!("{prefix}-{}", &digest[..16])
}
