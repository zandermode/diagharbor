use serde::{Deserialize, Serialize};
use thiserror::Error;

pub type DiagResult<T> = Result<T, DiagError>;

/// Machine-readable security violations. These are never downgraded to warnings
/// unless an explicit policy allows it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Error)]
#[serde(tag = "kind", content = "detail", rename_all = "snake_case")]
pub enum SecurityViolation {
    #[error("path traversal is not allowed: {0}")]
    PathTraversal(String),
    #[error("absolute paths are not allowed: {0}")]
    AbsolutePath(String),
    #[error("invalid entry name: {0}")]
    InvalidName(String),
    #[error("duplicate entry path after normalization: {0}")]
    DuplicatePath(String),
    #[error("too many archive entries: {found} exceeds limit {limit}")]
    TooManyEntries { found: usize, limit: usize },
    #[error("entry is too large: {path} is {size} bytes, limit is {limit} bytes")]
    EntryTooLarge { path: String, size: u64, limit: u64 },
    #[error("total uncompressed size {size} bytes exceeds limit {limit} bytes")]
    TotalTooLarge { size: u64, limit: u64 },
    #[error("compression ratio {ratio:.1}:1 exceeds limit {limit:.1}:1 for {path}")]
    CompressionRatio {
        path: String,
        ratio: f64,
        limit: f64,
    },
    #[error("nested archive depth {depth} exceeds limit {limit}")]
    NestedDepth { depth: u8, limit: u8 },
    #[error("entry is not a regular file: {0}")]
    NotRegularFile(String),
    #[error("unable to verify declared size for {path}: {reason}")]
    SizeMismatch { path: String, reason: String },
}

/// Unified error type. Exit codes are stable for CLI automation.
#[derive(Debug, Error)]
pub enum DiagError {
    #[error("I/O error: {0}")]
    Io(String),
    #[error("invalid archive: {0}")]
    InvalidArchive(String),
    #[error("security policy violation: {0}")]
    Security(#[from] SecurityViolation),
    #[error("unsupported format: {0}")]
    UnsupportedFormat(String),
    #[error("entry not found: {0}")]
    EntryNotFound(String),
    #[error("limit exceeded: {0}")]
    LimitExceeded(String),
    #[error("operation cancelled")]
    Cancelled,
    #[error("parse error: {0}")]
    Parse(String),
    #[error("schema error: {0}")]
    Schema(String),
    #[error("adapter error: {0}")]
    Adapter(String),
    #[error("verification failed: {0}")]
    Verification(String),
    #[error("export error: {0}")]
    Export(String),
    #[error("storage error: {0}")]
    Database(String),
    #[error("not found: {0}")]
    NotFound(String),
    #[error("{0}")]
    Other(String),
}

impl DiagError {
    /// Stable machine-readable error code.
    pub fn code(&self) -> &'static str {
        match self {
            Self::Io(_) => "E_IO",
            Self::InvalidArchive(_) => "E_INVALID_ARCHIVE",
            Self::Security(_) => "E_SECURITY",
            Self::UnsupportedFormat(_) => "E_UNSUPPORTED_FORMAT",
            Self::EntryNotFound(_) => "E_ENTRY_NOT_FOUND",
            Self::LimitExceeded(_) => "E_LIMIT",
            Self::Cancelled => "E_CANCELLED",
            Self::Parse(_) => "E_PARSE",
            Self::Schema(_) => "E_SCHEMA",
            Self::Adapter(_) => "E_ADAPTER",
            Self::Verification(_) => "E_VERIFICATION",
            Self::Export(_) => "E_EXPORT",
            Self::Database(_) => "E_DATABASE",
            Self::NotFound(_) => "E_NOT_FOUND",
            Self::Other(_) => "E_OTHER",
        }
    }

    /// Stable process exit code.
    pub fn exit_code(&self) -> i32 {
        match self {
            Self::Cancelled => 130,
            Self::NotFound(_) | Self::EntryNotFound(_) | Self::Io(_) => 3,
            Self::InvalidArchive(_) | Self::Security(_) | Self::LimitExceeded(_) => 4,
            Self::UnsupportedFormat(_) | Self::Parse(_) | Self::Schema(_) | Self::Adapter(_) => 5,
            Self::Verification(_) => 6,
            Self::Export(_) => 7,
            Self::Database(_) => 8,
            Self::Other(_) => 10,
        }
    }
}

impl From<std::io::Error> for DiagError {
    fn from(value: std::io::Error) -> Self {
        Self::Io(value.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exit_codes_are_stable() {
        assert_eq!(DiagError::Cancelled.exit_code(), 130);
        assert_eq!(
            DiagError::Security(SecurityViolation::PathTraversal("../x".into())).exit_code(),
            4
        );
        assert_eq!(DiagError::Parse("bad".into()).exit_code(), 5);
        assert_eq!(DiagError::Verification("bad".into()).exit_code(), 6);
        assert_eq!(
            DiagError::Security(SecurityViolation::PathTraversal("x".into())).code(),
            "E_SECURITY"
        );
    }
}
