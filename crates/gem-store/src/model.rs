//! Serializable registry records.
//!
//! Sample identity is the lowercase hexadecimal SHA-256 of the complete file.
//! Metadata lives in SQLite; binary content lives in the content-addressed
//! file store. Both are linked only by the digest-derived storage path.

use serde::{Deserialize, Serialize};

/// Version of the registry JSON output schema.
pub const REGISTRY_SCHEMA_VERSION: u32 = 1;

/// Metadata recorded for one registered sample.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SampleRecord {
    /// Lowercase hexadecimal SHA-256; the sample's identity.
    pub sha256: String,
    pub size_bytes: u64,
    /// Identified format: `pe`, `elf`, or `unknown`.
    pub format: String,
    /// Canonical architecture name when the parser could determine it.
    pub architecture: Option<String>,
    pub bits: Option<u8>,
    /// `little` or `big`, when known.
    pub endianness: Option<String>,
    /// Path relative to the data root, derived only from the digest.
    pub storage_path: String,
    /// Source path as supplied at import time, for provenance.
    pub original_path: Option<String>,
    /// Import time in Unix seconds.
    pub imported_at_unix: i64,
}

impl SampleRecord {
    /// Human-readable architecture label, e.g. `x86_64 (64-bit, little-endian)`.
    pub fn architecture_label(&self) -> String {
        let Some(name) = &self.architecture else {
            return "unknown".to_string();
        };
        let mut details = Vec::new();
        if let Some(bits) = self.bits {
            details.push(format!("{bits}-bit"));
        }
        if let Some(endianness) = &self.endianness {
            details.push(format!("{endianness}-endian"));
        }
        if details.is_empty() {
            name.clone()
        } else {
            format!("{name} ({})", details.join(", "))
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ImportStatus {
    /// The sample was not registered before and is now stored.
    Imported,
    /// The sample was already registered; the stored copy was verified.
    Duplicate,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportOutcome {
    pub status: ImportStatus,
    pub sample: SampleRecord,
}

/// Result of comparing stored content with recorded metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Verification {
    pub sample: SampleRecord,
    /// Whether a filesystem entry exists at the recorded storage path.
    pub present: bool,
    pub actual_size_bytes: Option<u64>,
    pub actual_sha256: Option<String>,
    /// True only when the file exists, is a regular file, and matches the
    /// recorded size and digest.
    pub intact: bool,
    /// Concrete reasons for a failed verification, in deterministic order.
    pub problems: Vec<String>,
}
