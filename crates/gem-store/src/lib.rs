//! GEM sample registry and storage.
//!
//! Samples are identified by SHA-256, stored as content-addressed files outside
//! version control, and described by metadata in a local SQLite database. This
//! crate performs no execution, loading, or network access.

#![forbid(unsafe_code)]

pub mod error;
pub mod model;
pub mod paths;
mod registry;

pub use error::StoreError;
pub use model::{ImportOutcome, ImportStatus, REGISTRY_SCHEMA_VERSION, SampleRecord, Verification};
pub use paths::{
    SAMPLES_DIR, is_lower_hex_sha256, resolve_storage_path, storage_relative_path,
    storage_relative_string, validate_sha256,
};
pub use registry::{DATABASE_FILENAME, DB_SCHEMA_VERSION, Registry};
