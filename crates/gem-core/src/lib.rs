//! GEM core: offline binary inspection and structured feature extraction.
//!
//! This crate intentionally performs no execution, loading, or network access.
//! It parses bytes, preserves file offsets, and returns deterministic,
//! serializable reports.

#![forbid(unsafe_code)]

pub mod adapters;
pub mod archive;
pub mod compare;
pub mod corpus;
pub mod elf;
pub mod elf_triage;
pub mod error;
pub mod evidence;
pub mod function_compare;
pub mod hash;
pub mod identify;
pub mod indicators;
pub mod inspect;
pub mod iocs;
pub mod model;
pub mod normalize;
pub mod pe;
pub mod pe_layout;
mod pe_ordinals;
pub mod pe_triage;
pub mod runtime;
pub mod strings;
pub mod tlsh;
pub mod vxug;

pub use adapters::{ADAPTER_SCHEMA_VERSION, AdapterKind, AdapterOptions, adapt_tool_report};
pub use archive::{
    ArchiveBudget, ArchiveDiagnostic, ArchiveKind, ArchiveMember, ArchiveOptions, ArchivePasswords,
    COMPRESSION_RATIO_THRESHOLD_BYTES, DEFAULT_MAX_ARCHIVE_DEPTH, DEFAULT_MAX_COMPRESSION_RATIO,
    DEFAULT_MAX_ENTRIES, DEFAULT_MAX_ENTRY_SIZE, DEFAULT_MAX_TOTAL_UNCOMPRESSED,
    VXUG_DEFAULT_PASSWORD, read_archive, sanitize_member_path,
};
pub use compare::{
    COMPARISON_SCHEMA_VERSION, ComparableObservation, ComparedSampleSummary,
    ComparisonMethodDescription, ComparisonOptions, ComparisonReport, ComparisonScope,
    ComparisonSummary, DEFAULT_MAX_SUPPORTING_PER_MATCH, DuplicateBinaryGroup,
    MAX_COMPARISON_SAMPLES, MissingEvidenceItem, SampleEvidenceInput, SharedFeatureMatch,
    StructuralComparisonSummary, StructuralDifference, StructuralFacetMatch,
    SupportingEvidenceLink, UniqueFeatureEntry, compare_reports, compare_samples,
    sample_input_from_bundle, sample_input_from_report,
};
pub use corpus::{ElfPivots, PePivots, compute_elf_pivots, compute_pe_pivots};
pub use elf_triage::ElfTriage;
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
pub use indicators::{Indicator, detect_indicators};
pub use inspect::{inspect_bytes, inspect_file};
pub use iocs::{
    DEFAULT_MAX_IOCS, IOC_SCHEMA_VERSION, IocEntry, IocReport, extract_iocs,
    extract_iocs_from_strings,
};
pub use model::*;
pub use normalize::{
    FeatureKind, NormalizedFeature, normalize_import, normalize_library, normalize_observation,
    normalize_parts, normalize_query_value, normalize_string, normalize_symbol,
};
pub use pe_layout::{
    PE_LAYOUT_METHOD, PE_LAYOUT_SCHEMA_VERSION, PeLayoutAuditReport, audit_pe_layout,
};
pub use pe_triage::{
    MAX_DEBUG_ENTRIES, MAX_PDB_PATH_BYTES, PeAnomaly, PeCertificateEntry, PeCodeView,
    PeDebugDirectory, PeDebugEntry, PeDelayImportDescriptor, PeDelayImportSymbol, PeDelayImports,
    PeEntropy, PeOverlay, PeResourceLeaf, PeResourcePathElement, PeResourceSummary, PeRichEntry,
    PeRichHeader, PeSectionEntropy, PeSecurityDirectory, PeTlsCallbacks, PeTriage,
    PeTriageDiagnostic, triage_pe, triage_pe_bytes,
};
pub use runtime::{
    GDB_RUNTIME_SCHEMA_VERSION, RUNTIME_CORRELATION_SCHEMA_VERSION, RuntimeCorrelationReport,
    RuntimeImportOptions, adapt_gdb_report, correlate_runtime_evidence,
};
pub use strings::{StringScanOptions, extract_strings};
pub use tlsh::{
    DEFAULT_TLSH_MAX_DISTANCE, ParsedTlsh, TLSH_MIN_DATA_LENGTH, TlshError, parse_tlsh,
    tlsh_distance, tlsh_hash,
};
pub use vxug::{
    ArchiveChainEntry, CompanionReport, CorpusProvenance, VXUG_ORIGIN, VXUG_SOURCE,
    VXUG_SOURCE_URL, VXUG_VERIFICATION_STATUS, VxugLocation, classify_vxug_path,
    classify_vxug_relative, select_companion_reports,
};
