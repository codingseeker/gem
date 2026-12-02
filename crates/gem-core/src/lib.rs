//! GEM core: offline binary inspection and structured feature extraction.
//!
//! This crate intentionally performs no execution, loading, or network access.
//! It parses bytes, preserves file offsets, and returns deterministic,
//! serializable reports.

#![forbid(unsafe_code)]

pub mod elf;
pub mod error;
pub mod evidence;
pub mod hash;
pub mod identify;
pub mod inspect;
pub mod model;
pub mod pe;
pub mod strings;

pub use error::GemError;
pub use evidence::{
    AnalysisEntity, ArtifactEntity, ArtifactKind, Confidence, EVIDENCE_SCHEMA_VERSION,
    EvidenceBundle, MatchPrecision, ObservationEntity, ObservationProvenance, ObservationRef,
    ObservationType, RelationshipEntity, RelationshipType, SampleEntity, SampleMetadataHint,
    SourceKind, SourceLocation, SourceProvenance, VerificationStatus, evidence_from_inspection,
    is_valid_evidence_id, is_valid_sha256_hex, parse_evidence_json,
};
pub use hash::{sha256_file, sha256_hex, sha256_reader};
pub use identify::{Identification, identify};
pub use inspect::{inspect_bytes, inspect_file};
pub use model::*;
pub use strings::{StringScanOptions, extract_strings};
