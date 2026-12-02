use std::io;
use std::path::Path;

use thiserror::Error;

/// Structured errors for GEM's core operations.
///
/// Parsing failures for individual binaries are deliberately *not* errors:
/// they are reported as diagnostics inside an [`crate::InspectionReport`] so
/// that hashing, string extraction, and partial metadata remain available.
#[derive(Debug, Error)]
pub enum GemError {
    #[error("failed to read {path}: {source}")]
    Read {
        path: String,
        #[source]
        source: io::Error,
    },

    #[error("{path} is not a regular file")]
    NotAFile { path: String },

    #[error("file {path} is {size} bytes, exceeding the configured limit of {limit} bytes")]
    FileTooLarge { path: String, size: u64, limit: u64 },

    #[error("invalid inspection options: {0}")]
    InvalidOptions(String),

    #[error("unsupported evidence schema version {found}; this build supports version {supported}")]
    UnsupportedEvidenceSchema { found: u64, supported: u32 },

    #[error("invalid evidence bundle: {0}")]
    InvalidEvidence(String),

    #[error("unsupported {tool} version {found}; supported versions: {supported}")]
    UnsupportedToolVersion {
        tool: String,
        found: String,
        supported: String,
    },

    #[error("invalid comparison request: {0}")]
    InvalidComparison(String),
}

impl GemError {
    pub(crate) fn read(path: &Path, source: io::Error) -> Self {
        Self::Read {
            path: path.display().to_string(),
            source,
        }
    }
}
