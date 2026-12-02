//! GEM core: offline binary inspection and structured feature extraction.
//!
//! This crate intentionally performs no execution, loading, or network access.
//! It parses bytes, preserves file offsets, and returns deterministic,
//! serializable reports.

#![forbid(unsafe_code)]

pub mod adapters;
pub mod compare;
pub mod elf;
pub mod error;
pub mod evidence;
pub mod function_compare;
pub mod hash;
pub mod identify;
pub mod inspect;
pub mod model;
pub mod normalize;
pub mod pe;
pub mod pe_layout;
pub mod runtime;
pub mod strings;

pub use adapters::{ADAPTER_SCHEMA_VERSION, AdapterKind, AdapterOptions, adapt_tool_report};
pub use compare::{
    COMPARISON_SCHEMA_VERSION, ComparableObservation, ComparedSampleSummary,
    ComparisonMethodDescription, ComparisonOptions, ComparisonReport, ComparisonScope,
    ComparisonSummary, DEFAULT_MAX_SUPPORTING_PER_MATCH, DuplicateBinaryGroup,
    MAX_COMPARISON_SAMPLES, MissingEvidenceItem, SampleEvidenceInput, SharedFeatureMatch,
    StructuralComparisonSummary, StructuralDifference, StructuralFacetMatch,
    SupportingEvidenceLink, UniqueFeatureEntry, compare_reports, compare_samples,
    sample_input_from_bundle, sample_input_from_report,
};
pub use error::GemError;
pub use evidence::{
    AnalysisEntity, ArtifactEntity, ArtifactKind, Confidence, EVIDENCE_SCHEMA_VERSION,
    EvidenceBundle, MatchPrecision, ObservationEntity, ObservationProvenance, ObservationRef,
    ObservationType, RelationshipEntity, RelationshipType, SampleEntity, SampleMetadataHint,
    SourceKind, SourceLocation, SourceProvenance, VerificationStatus, evidence_from_inspection,
    is_valid_evidence_id, is_valid_sha256_hex, parse_evidence_json,
};
pub use function_compare::{
    FUNCTION_COMPARISON_SCHEMA_VERSION, FunctionComparisonOptions, FunctionComparisonReport,
    compare_functions,
};
pub use hash::{sha256_file, sha256_hex, sha256_reader};
pub use identify::{Identification, identify};
pub use inspect::{inspect_bytes, inspect_file};
pub use model::*;
pub use normalize::{
    FeatureKind, NormalizedFeature, normalize_import, normalize_library, normalize_observation,
    normalize_parts, normalize_query_value, normalize_string, normalize_symbol,
};
pub use pe_layout::{
    PE_LAYOUT_METHOD, PE_LAYOUT_SCHEMA_VERSION, PeLayoutAuditReport, audit_pe_layout,
};
pub use runtime::{
    GDB_RUNTIME_SCHEMA_VERSION, RUNTIME_CORRELATION_SCHEMA_VERSION, RuntimeCorrelationReport,
    RuntimeImportOptions, adapt_gdb_report, correlate_runtime_evidence,
};
pub use strings::{StringScanOptions, extract_strings};
