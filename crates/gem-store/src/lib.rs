//! GEM sample registry and storage.
//!
//! Samples are identified by SHA-256, stored as content-addressed files outside
//! version control, and described by metadata in a local SQLite database. This
//! crate performs no execution, loading, or network access.

#![forbid(unsafe_code)]

mod compare;
mod corpus;
pub mod error;
mod evidence;
pub mod model;
pub mod paths;
mod registry;
mod workspace;

pub use error::StoreError;
pub use model::{
    CORPUS_SCHEMA_VERSION, ClusterProvenanceRef, ClusterSample, ConfidenceCount, CorpusCluster,
    CorpusClusterQuery, CorpusClusterReport, CorpusCollectionStats, CorpusLead, CorpusPivotKind,
    CorpusSampleRecord, CorpusStats, CorpusTlshCluster, CorpusTlshLabel,
    DEFAULT_MAX_EVIDENCE_FILE_SIZE, DEFAULT_MAX_TLSH_SAMPLES, EvidenceImportOutcome,
    EvidenceVerificationSummary, ExportedAnalysis, FeatureMatchMode, FeatureSampleMatch,
    FeatureSearchQuery, FeatureSearchReport, ImportOutcome, ImportStatus, ObservationFilter,
    ObservationSearchHit, ObservationSearchQuery, ProvenanceLinkOutcome, REGISTRY_SCHEMA_VERSION,
    SampleRecord, SharedSamplePeer, SharedWithSampleReport, StatusCount, StoredAnalysis,
    StoredArtifact, StoredCorpusProvenance, StoredObservation, StoredRelationship, TlshNeighbor,
    TlshPairwiseDistance, ValueMatchMode, Verification,
};
pub use paths::{
    SAMPLES_DIR, is_lower_hex_sha256, resolve_storage_path, storage_relative_path,
    storage_relative_string, validate_sha256,
};
pub use registry::{DATABASE_FILENAME, DB_SCHEMA_VERSION, Registry, read_analysis_result};
pub use workspace::{
    CaseRecord, GcReport, NoteRecord, RemoveSampleResult, SampleWorkspaceSummary, TagRecord,
};
