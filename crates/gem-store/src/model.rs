//! Serializable registry records.
//!
//! Sample identity is the lowercase hexadecimal SHA-256 of the complete file.
//! Metadata lives in SQLite; binary content lives in the content-addressed
//! file store. Both are linked only by the digest-derived storage path.

use gem_core::{
    ArchiveChainEntry, ArtifactEntity, CompanionReport, Confidence, EvidenceBundle, FeatureKind,
    MatchPrecision, MissingEvidenceItem, NormalizedFeature, ObservationEntity, ObservationType,
    PePivots, RelationshipEntity, SharedFeatureMatch, SourceProvenance, SupportingEvidenceLink,
    VerificationStatus,
};
use serde::{Deserialize, Serialize};

pub const REGISTRY_SCHEMA_VERSION: u32 = 1;
pub const CORPUS_SCHEMA_VERSION: u32 = 1;
pub const DEFAULT_MAX_EVIDENCE_FILE_SIZE: u64 = 64 * 1024 * 1024;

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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredAnalysis {
    pub analysis_id: String,
    pub sample_sha256: String,
    pub schema_version: u32,
    pub source: SourceProvenance,
    pub bundle_sha256: String,
    pub bundle_size_bytes: u64,
    pub bundle_original_path: Option<String>,
    pub created_at_unix: Option<i64>,
    pub imported_at_unix: i64,
    pub notes: Option<String>,
    pub artifact_count: u64,
    pub observation_count: u64,
    pub relationship_count: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceImportOutcome {
    pub analysis: StoredAnalysis,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredArtifact {
    pub analysis_id: String,
    pub sample_sha256: String,
    pub artifact: ArtifactEntity,
    pub source: SourceProvenance,
    pub bundle_sha256: String,
    pub imported_at_unix: i64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ObservationFilter {
    pub observation_type: Option<ObservationType>,
    pub verification_status: Option<VerificationStatus>,
    pub confidence: Option<Confidence>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredObservation {
    pub analysis_id: String,
    pub sample_sha256: String,
    pub observation: ObservationEntity,
    pub source: SourceProvenance,
    pub bundle_sha256: String,
    pub imported_at_unix: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredRelationship {
    pub analysis_id: String,
    pub relationship: RelationshipEntity,
    pub source: SourceProvenance,
    pub bundle_sha256: String,
    pub imported_at_unix: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportedAnalysis {
    pub analysis: StoredAnalysis,
    pub bundle: EvidenceBundle,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatusCount {
    pub status: VerificationStatus,
    pub count: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfidenceCount {
    pub confidence: Confidence,
    pub count: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceVerificationSummary {
    pub sample_sha256: Option<String>,
    pub analysis_id: Option<String>,
    pub total_observations: u64,
    pub total_relationships: u64,
    pub observations_by_status: Vec<StatusCount>,
    pub observations_by_confidence: Vec<ConfidenceCount>,
    pub relationships_by_status: Vec<StatusCount>,
    pub relationships_by_confidence: Vec<ConfidenceCount>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ValueMatchMode {
    Exact,
    Normalized,
    #[default]
    Contains,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FeatureMatchMode {
    Exact,
    Normalized,
    #[default]
    Both,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ObservationSearchQuery {
    pub sample_sha256: Option<String>,
    pub analysis_id: Option<String>,
    pub observation_type: Option<ObservationType>,
    pub value_query: Option<String>,
    pub match_mode: ValueMatchMode,
    pub verification_status: Option<VerificationStatus>,
    pub confidence: Option<Confidence>,
    pub limit: Option<usize>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObservationSearchHit {
    pub stored: StoredObservation,
    pub normalized: Option<NormalizedFeature>,
    pub match_precision: Option<MatchPrecision>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FeatureSearchQuery {
    pub feature_kind: FeatureKind,
    pub value: String,
    pub match_mode: FeatureMatchMode,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FeatureSampleMatch {
    pub sample: SampleRecord,
    pub match_precision: MatchPrecision,
    pub raw_values: Vec<String>,
    pub supporting_observations: Vec<SupportingEvidenceLink>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FeatureSearchReport {
    pub feature_kind: FeatureKind,
    pub raw_query: String,
    pub normalized_query: String,
    pub normalization_rule: String,
    pub match_mode: FeatureMatchMode,
    pub matching_samples: Vec<FeatureSampleMatch>,
    pub non_conclusions: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SharedSamplePeer {
    pub sample: SampleRecord,
    pub shared_feature_count: usize,
    pub exact_match_count: usize,
    pub normalized_match_count: usize,
    pub shared_features: Vec<SharedFeatureMatch>,
    pub missing_evidence: Vec<MissingEvidenceItem>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SharedWithSampleReport {
    pub target_sample: SampleRecord,
    pub compared_sample_count: usize,
    pub peers: Vec<SharedSamplePeer>,
    pub target_missing_evidence: Vec<MissingEvidenceItem>,
    pub non_conclusions: Vec<String>,
}

/// Provenance row for one sample occurrence in a local VX-Underground corpus.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredCorpusProvenance {
    pub provenance_id: i64,
    pub sample_sha256: String,
    pub source: String,
    pub source_url: String,
    pub origin: String,
    pub collection: String,
    pub folder_label: String,
    pub verification_status: String,
    pub archive_chain: Vec<ArchiveChainEntry>,
    pub companion_reports: Vec<CompanionReport>,
    pub ingested_at_unix: i64,
}

/// Outcome of linking one provenance record to a deduplicated sample.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProvenanceLinkOutcome {
    pub created: bool,
    pub record: StoredCorpusProvenance,
    pub total_links_for_sample: u64,
    pub distinct_collections_for_sample: u64,
    pub distinct_folder_labels_for_sample: u64,
}

/// A stored sample together with its corpus provenance links.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CorpusSampleRecord {
    pub sample: SampleRecord,
    pub provenance: Vec<StoredCorpusProvenance>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CorpusCollectionStats {
    pub collection: String,
    pub provenance_records: u64,
    pub unique_samples: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CorpusStats {
    pub schema_version: u32,
    pub source_filter: Option<String>,
    pub collection_filter: Option<String>,
    pub provenance_records: u64,
    pub unique_samples: u64,
    pub pe_samples: u64,
    pub elf_samples: u64,
    pub companion_report_references: u64,
    pub cross_collection_samples: u64,
    pub cross_label_samples: u64,
    pub collections: Vec<CorpusCollectionStats>,
    pub folder_labels: Vec<String>,
}

/// Exact pivot families supported by corpus clustering, plus TLSH fuzzy
/// clustering.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CorpusPivotKind {
    Imphash,
    RichHash,
    SectionSha256,
    OverlaySha256,
    ResourceSha256,
    NormalizedImports,
    ElfBuildId,
    ElfImportHash,
    Tlsh,
}

impl CorpusPivotKind {
    pub const ALL: [Self; 9] = [
        Self::Imphash,
        Self::RichHash,
        Self::SectionSha256,
        Self::OverlaySha256,
        Self::ResourceSha256,
        Self::NormalizedImports,
        Self::ElfBuildId,
        Self::ElfImportHash,
        Self::Tlsh,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Imphash => "imphash",
            Self::RichHash => "rich_hash",
            Self::SectionSha256 => "section_sha256",
            Self::OverlaySha256 => "overlay_sha256",
            Self::ResourceSha256 => "resource_sha256",
            Self::NormalizedImports => "normalized_imports",
            Self::ElfBuildId => "elf_build_id",
            Self::ElfImportHash => "elf_import_hash",
            Self::Tlsh => "tlsh",
        }
    }
}

pub const DEFAULT_MAX_TLSH_SAMPLES: usize = 2000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CorpusClusterQuery {
    pub source: Option<String>,
    pub collection: Option<String>,
    pub pivots: Vec<CorpusPivotKind>,
    pub min_size: usize,
    pub max_tlsh_distance: u32,
    pub max_tlsh_samples: usize,
}

impl Default for CorpusClusterQuery {
    fn default() -> Self {
        Self {
            source: None,
            collection: None,
            pivots: Vec::new(),
            min_size: 2,
            max_tlsh_distance: gem_core::DEFAULT_TLSH_MAX_DISTANCE,
            max_tlsh_samples: DEFAULT_MAX_TLSH_SAMPLES,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClusterProvenanceRef {
    pub source: String,
    pub source_url: String,
    pub origin: String,
    pub collection: String,
    pub folder_label: String,
    pub verification_status: String,
    pub archive_chain: Vec<ArchiveChainEntry>,
    pub companion_reports: Vec<CompanionReport>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClusterSample {
    pub sha256: String,
    pub size_bytes: u64,
    pub format: String,
    pub provenance: Vec<ClusterProvenanceRef>,
    pub collections: Vec<String>,
    pub folder_labels: Vec<String>,
    pub companion_reports: Vec<CompanionReport>,
    pub evidence: PePivots,
    #[serde(default)]
    pub elf_evidence: gem_core::ElfPivots,
    pub file_tlsh: Option<String>,
}

/// One stored sample whose full-file TLSH digest is within a requested
/// distance threshold.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TlshNeighbor {
    pub sha256: String,
    pub distance: u32,
    pub tlsh: String,
}

/// Exact TLSH distance between two samples in one connected component.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TlshPairwiseDistance {
    pub sample_sha256_a: String,
    pub sample_sha256_b: String,
    pub distance: u32,
}

/// Explicit external-label marker carried on TLSH clusters.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CorpusTlshLabel {
    pub collection: String,
    pub folder_label: String,
    pub verification_status: String,
}

/// One deterministic TLSH connected component.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CorpusTlshCluster {
    pub pivot: String,
    pub evidence_count: u64,
    pub sample_sha256s: Vec<String>,
    pub samples: Vec<ClusterSample>,
    pub pairwise_distances: Vec<TlshPairwiseDistance>,
    pub min_distance: u32,
    pub max_distance: u32,
    pub max_distance_threshold: u32,
    pub collections: Vec<String>,
    pub folder_labels: Vec<String>,
    pub unverified_external_labels: Vec<CorpusTlshLabel>,
    pub companion_reports: Vec<CompanionReport>,
    pub cross_label_collision: bool,
    pub cross_collection_overlap: bool,
    pub lead: bool,
    pub gaps: Vec<String>,
    pub non_conclusions: Vec<String>,
}

/// One exact-pivot sample cluster.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CorpusCluster {
    pub pivot: String,
    pub value: String,
    pub evidence_count: u64,
    pub samples: Vec<ClusterSample>,
    pub collections: Vec<String>,
    pub folder_labels: Vec<String>,
    pub companion_reports: Vec<CompanionReport>,
    pub cross_label_collision: bool,
    pub cross_collection_overlap: bool,
    pub lead: bool,
    pub gaps: Vec<String>,
    pub non_conclusions: Vec<String>,
}

/// Investigative lead surfaced by a cross-label or identical-SHA overlap.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CorpusLead {
    pub kind: String,
    pub pivot: Option<String>,
    pub value: Option<String>,
    pub sha256: Option<String>,
    pub evidence_count: u64,
    pub sample_sha256s: Vec<String>,
    pub collections: Vec<String>,
    pub folder_labels: Vec<String>,
    pub companion_reports: Vec<CompanionReport>,
    pub lead: bool,
    pub gaps: Vec<String>,
    pub non_conclusions: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CorpusClusterReport {
    pub schema_version: u32,
    pub by: Vec<String>,
    pub min_size: usize,
    pub max_tlsh_distance: u32,
    pub source_filter: Option<String>,
    pub collection_filter: Option<String>,
    pub clusters: Vec<CorpusCluster>,
    pub tlsh_clusters: Vec<CorpusTlshCluster>,
    pub cross_label_collisions: Vec<CorpusLead>,
    pub identical_sha_overlaps: Vec<CorpusLead>,
    pub non_conclusions: Vec<String>,
}
