use std::io;
use std::path::Path;

use thiserror::Error;

/// Structured errors for registry and storage operations.
///
/// Malformed binaries are *not* storage errors: they are accepted as samples
/// and their inspection diagnostics remain part of the record. These variants
/// cover operational failures that prevent a safe, verifiable registration.
#[derive(Debug, Error)]
pub enum StoreError {
    #[error("failed to read {path}: {source}")]
    Read {
        path: String,
        #[source]
        source: io::Error,
    },

    #[error("failed to write {path}: {source}")]
    Write {
        path: String,
        #[source]
        source: io::Error,
    },

    #[error("refusing to import symbolic link {path}")]
    SymlinkSource { path: String },

    #[error("refusing to use symbolic link {path} as a storage directory")]
    SymlinkDirectory { path: String },

    #[error("{path} exists but is not a directory")]
    NotADirectory { path: String },

    #[error("{path} is not a regular file")]
    NotAFile { path: String },

    #[error("file {path} changed while it was being imported")]
    SourceChanged { path: String },

    #[error("file {path} is {size} bytes, exceeding the configured limit of {limit} bytes")]
    FileTooLarge { path: String, size: u64, limit: u64 },

    #[error("inspection failed: {0}")]
    Inspection(#[from] gem_core::GemError),

    #[error("invalid SHA-256 value {value:?}: {detail}")]
    InvalidSha256 { value: String, detail: String },

    #[error("invalid storage path {path:?}: {detail}")]
    InvalidStoragePath { path: String, detail: String },

    #[error("sample {sha256} is not registered")]
    NotFound { sha256: String },

    #[error("storage integrity failure for {sha256}: {detail}")]
    Integrity { sha256: String, detail: String },

    #[error("failed to open registry database {path}: {source}")]
    OpenDatabase {
        path: String,
        #[source]
        source: rusqlite::Error,
    },

    #[error("registry database error: {0}")]
    Database(#[from] rusqlite::Error),

    #[error(
        "registry schema version {found} is not supported; this build supports version {supported}"
    )]
    SchemaVersion { found: i64, supported: i64 },

    #[error(
        "analysis {analysis_id:?} already exists (recorded bundle {existing_bundle_sha256}, incoming bundle {incoming_bundle_sha256}); refusing to overwrite"
    )]
    DuplicateAnalysis {
        analysis_id: String,
        existing_bundle_sha256: String,
        incoming_bundle_sha256: String,
    },

    #[error("analysis {analysis_id:?} is not registered")]
    AnalysisNotFound { analysis_id: String },

    #[error("sample metadata mismatch for {sha256}: {detail}")]
    SampleMetadataMismatch { sha256: String, detail: String },

    #[error(
        "relationship references unknown observation {observation_id:?} in analysis {analysis_id:?}"
    )]
    UnknownObservationRef {
        analysis_id: String,
        observation_id: String,
    },

    #[error("invalid identifier {value:?}: {detail}")]
    InvalidIdentifier { value: String, detail: String },

    #[error("corrupt stored JSON in {context}: {detail}")]
    InvalidStoredJson { context: String, detail: String },
}

impl StoreError {
    pub(crate) fn read(path: &Path, source: io::Error) -> Self {
        Self::Read {
            path: path.display().to_string(),
            source,
        }
    }

    pub(crate) fn write(path: &Path, source: io::Error) -> Self {
        Self::Write {
            path: path.display().to_string(),
            source,
        }
    }
}
