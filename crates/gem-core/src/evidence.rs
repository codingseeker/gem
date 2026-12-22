use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::error::GemError;
use crate::model::{DiagnosticLevel, Endianness, FileFormat, InspectionReport};

pub const EVIDENCE_SCHEMA_VERSION: u32 = 1;
pub const MAX_EVIDENCE_ID_LENGTH: usize = 128;
pub const MAX_EVIDENCE_ARTIFACTS: usize = 10_000;
pub const MAX_EVIDENCE_OBSERVATIONS: usize = 250_000;
pub const MAX_EVIDENCE_RELATIONSHIPS: usize = 100_000;
pub const MAX_EVIDENCE_LOCATIONS_PER_OBSERVATION: usize = 1_000;
pub const MAX_EVIDENCE_SUPPORTING_REFS: usize = 1_000;

pub fn is_valid_sha256_hex(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

pub fn is_valid_evidence_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_EVIDENCE_ID_LENGTH
        && value != "."
        && value != ".."
        && value
            .bytes()
            .all(|byte| matches!(byte, b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b':' | b'-'))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SampleEntity {
    pub sha256: String,
    #[serde(default)]
    pub size_bytes: Option<u64>,
    #[serde(default)]
    pub format: Option<FileFormat>,
    #[serde(default)]
    pub architecture: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SampleMetadataHint {
    #[serde(default)]
    pub size_bytes: Option<u64>,
    #[serde(default)]
    pub format: Option<FileFormat>,
    #[serde(default)]
    pub architecture: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceKind {
    Builtin,
    Tool,
    Analyst,
    Script,
}

impl SourceKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Builtin => "builtin",
            Self::Tool => "tool",
            Self::Analyst => "analyst",
            Self::Script => "script",
        }
    }
}

impl fmt::Display for SourceKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for SourceKind {
    type Err = GemError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "builtin" => Ok(Self::Builtin),
            "tool" => Ok(Self::Tool),
            "analyst" => Ok(Self::Analyst),
            "script" => Ok(Self::Script),
            _ => Err(GemError::InvalidEvidence(format!(
                "unknown source kind {s:?}"
            ))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArtifactKind {
    RawInspection,
    ToolReport,
    RuleSet,
    ExportFile,
    CarvedBytes,
    Log,
    Other,
}

impl ArtifactKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::RawInspection => "raw_inspection",
            Self::ToolReport => "tool_report",
            Self::RuleSet => "rule_set",
            Self::ExportFile => "export_file",
            Self::CarvedBytes => "carved_bytes",
            Self::Log => "log",
            Self::Other => "other",
        }
    }
}

impl fmt::Display for ArtifactKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for ArtifactKind {
    type Err = GemError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "raw_inspection" => Ok(Self::RawInspection),
            "tool_report" => Ok(Self::ToolReport),
            "rule_set" => Ok(Self::RuleSet),
            "export_file" => Ok(Self::ExportFile),
            "carved_bytes" => Ok(Self::CarvedBytes),
            "log" => Ok(Self::Log),
            "other" => Ok(Self::Other),
            _ => Err(GemError::InvalidEvidence(format!(
                "unknown artifact kind {s:?}"
            ))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ObservationType {
    FormatMetadata,
    Section,
    Segment,
    EntryPoint,
    Library,
    Import,
    Export,
    Symbol,
    String,
    Function,
    Capability,
    RuleMatch,
    Diagnostic,
    RuntimeEvent,
    AnalystNote,
    Custom,
}

impl ObservationType {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::FormatMetadata => "format_metadata",
            Self::Section => "section",
            Self::Segment => "segment",
            Self::EntryPoint => "entry_point",
            Self::Library => "library",
            Self::Import => "import",
            Self::Export => "export",
            Self::Symbol => "symbol",
            Self::String => "string",
            Self::Function => "function",
            Self::Capability => "capability",
            Self::RuleMatch => "rule_match",
            Self::Diagnostic => "diagnostic",
            Self::RuntimeEvent => "runtime_event",
            Self::AnalystNote => "analyst_note",
            Self::Custom => "custom",
        }
    }
}

impl fmt::Display for ObservationType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for ObservationType {
    type Err = GemError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "format_metadata" => Ok(Self::FormatMetadata),
            "section" => Ok(Self::Section),
            "segment" => Ok(Self::Segment),
            "entry_point" => Ok(Self::EntryPoint),
            "library" => Ok(Self::Library),
            "import" => Ok(Self::Import),
            "export" => Ok(Self::Export),
            "symbol" => Ok(Self::Symbol),
            "string" => Ok(Self::String),
            "function" => Ok(Self::Function),
            "capability" => Ok(Self::Capability),
            "rule_match" => Ok(Self::RuleMatch),
            "diagnostic" => Ok(Self::Diagnostic),
            "runtime_event" => Ok(Self::RuntimeEvent),
            "analyst_note" => Ok(Self::AnalystNote),
            "custom" => Ok(Self::Custom),
            _ => Err(GemError::InvalidEvidence(format!(
                "unknown observation type {s:?}"
            ))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Confidence {
    Verified,
    High,
    Medium,
    Low,
    Uncertain,
}

impl Confidence {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Verified => "verified",
            Self::High => "high",
            Self::Medium => "medium",
            Self::Low => "low",
            Self::Uncertain => "uncertain",
        }
    }
}

impl fmt::Display for Confidence {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Confidence {
    type Err = GemError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "verified" => Ok(Self::Verified),
            "high" => Ok(Self::High),
            "medium" => Ok(Self::Medium),
            "low" => Ok(Self::Low),
            "uncertain" => Ok(Self::Uncertain),
            _ => Err(GemError::InvalidEvidence(format!(
                "unknown confidence level {s:?}"
            ))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VerificationStatus {
    Verified,
    Observed,
    Inferred,
    Disputed,
    Refuted,
    Unverified,
}

impl VerificationStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Verified => "verified",
            Self::Observed => "observed",
            Self::Inferred => "inferred",
            Self::Disputed => "disputed",
            Self::Refuted => "refuted",
            Self::Unverified => "unverified",
        }
    }
}

impl fmt::Display for VerificationStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for VerificationStatus {
    type Err = GemError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "verified" => Ok(Self::Verified),
            "observed" => Ok(Self::Observed),
            "inferred" => Ok(Self::Inferred),
            "disputed" => Ok(Self::Disputed),
            "refuted" => Ok(Self::Refuted),
            "unverified" => Ok(Self::Unverified),
            _ => Err(GemError::InvalidEvidence(format!(
                "unknown verification status {s:?}"
            ))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RelationshipType {
    SharedFeature,
    DerivedFrom,
    Corroborates,
    Contradicts,
    VariantCandidate,
    ContainsArtifact,
    Calls,
    References,
    Custom,
}

impl RelationshipType {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::SharedFeature => "shared_feature",
            Self::DerivedFrom => "derived_from",
            Self::Corroborates => "corroborates",
            Self::Contradicts => "contradicts",
            Self::VariantCandidate => "variant_candidate",
            Self::ContainsArtifact => "contains_artifact",
            Self::Calls => "calls",
            Self::References => "references",
            Self::Custom => "custom",
        }
    }
}

impl fmt::Display for RelationshipType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for RelationshipType {
    type Err = GemError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "shared_feature" => Ok(Self::SharedFeature),
            "derived_from" => Ok(Self::DerivedFrom),
            "corroborates" => Ok(Self::Corroborates),
            "contradicts" => Ok(Self::Contradicts),
            "variant_candidate" => Ok(Self::VariantCandidate),
            "contains_artifact" => Ok(Self::ContainsArtifact),
            "calls" => Ok(Self::Calls),
            "references" => Ok(Self::References),
            "custom" => Ok(Self::Custom),
            _ => Err(GemError::InvalidEvidence(format!(
                "unknown relationship type {s:?}"
            ))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MatchPrecision {
    Exact,
    Normalized,
    Approximate,
    Structural,
    Manual,
}

impl MatchPrecision {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Exact => "exact",
            Self::Normalized => "normalized",
            Self::Approximate => "approximate",
            Self::Structural => "structural",
            Self::Manual => "manual",
        }
    }
}

impl fmt::Display for MatchPrecision {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for MatchPrecision {
    type Err = GemError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "exact" => Ok(Self::Exact),
            "normalized" => Ok(Self::Normalized),
            "approximate" => Ok(Self::Approximate),
            "structural" => Ok(Self::Structural),
            "manual" => Ok(Self::Manual),
            _ => Err(GemError::InvalidEvidence(format!(
                "unknown match precision {s:?}"
            ))),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceProvenance {
    pub kind: SourceKind,
    pub name: String,
    #[serde(default)]
    pub version: Option<String>,
    #[serde(default)]
    pub analyst: Option<String>,
    #[serde(default)]
    pub command_or_method: Option<String>,
    #[serde(default)]
    pub configuration: BTreeMap<String, Value>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnalysisEntity {
    pub analysis_id: String,
    pub sample_sha256: String,
    pub source: SourceProvenance,
    #[serde(default)]
    pub created_at_unix: Option<i64>,
    #[serde(default)]
    pub notes: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactEntity {
    pub artifact_id: String,
    #[serde(default)]
    pub sample_sha256: Option<String>,
    pub kind: ArtifactKind,
    pub label: String,
    pub sha256: String,
    pub size_bytes: u64,
    #[serde(default)]
    pub media_type: Option<String>,
    #[serde(default)]
    pub original_path: Option<String>,
    #[serde(default)]
    pub notes: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceLocation {
    #[serde(default)]
    pub file_offset: Option<u64>,
    #[serde(default)]
    pub virtual_address: Option<u64>,
    #[serde(default)]
    pub rva: Option<u64>,
    #[serde(default)]
    pub size: Option<u64>,
    #[serde(default)]
    pub section: Option<String>,
    #[serde(default)]
    pub function: Option<String>,
    #[serde(default)]
    pub artifact_sha256: Option<String>,
    #[serde(default)]
    pub detail: Option<String>,
}

impl SourceLocation {
    pub fn is_empty(&self) -> bool {
        self.file_offset.is_none()
            && self.virtual_address.is_none()
            && self.rva.is_none()
            && self.size.is_none()
            && self.section.is_none()
            && self.function.is_none()
            && self.artifact_sha256.is_none()
            && self.detail.is_none()
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObservationProvenance {
    #[serde(default)]
    pub rule_id: Option<String>,
    #[serde(default)]
    pub rule_name: Option<String>,
    #[serde(default)]
    pub raw_source_ref: Option<String>,
    #[serde(default)]
    pub note: Option<String>,
}

impl ObservationProvenance {
    pub fn is_empty(&self) -> bool {
        self.rule_id.is_none()
            && self.rule_name.is_none()
            && self.raw_source_ref.is_none()
            && self.note.is_none()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObservationEntity {
    pub observation_id: String,
    #[serde(default)]
    pub sample_sha256: Option<String>,
    pub observation_type: ObservationType,
    #[serde(default)]
    pub custom_type: Option<String>,
    pub value: String,
    #[serde(default)]
    pub raw_value: Option<String>,
    #[serde(default)]
    pub normalized_value: Option<String>,
    #[serde(default)]
    pub attributes: BTreeMap<String, Value>,
    #[serde(default)]
    pub locations: Vec<SourceLocation>,
    pub confidence: Confidence,
    pub verification_status: VerificationStatus,
    #[serde(default)]
    pub limitations: Vec<String>,
    #[serde(default)]
    pub provenance: Option<ObservationProvenance>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ObservationRef {
    #[serde(default)]
    pub analysis_id: Option<String>,
    pub observation_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelationshipEntity {
    pub relationship_id: String,
    pub relationship_type: RelationshipType,
    #[serde(default)]
    pub custom_type: Option<String>,
    pub source_sample_sha256: String,
    #[serde(default)]
    pub target_sample_sha256: Option<String>,
    pub method: String,
    pub match_precision: MatchPrecision,
    pub supporting_observations: Vec<ObservationRef>,
    #[serde(default)]
    pub missing_evidence: Vec<String>,
    #[serde(default)]
    pub non_conclusions: Vec<String>,
    pub confidence: Confidence,
    pub verification_status: VerificationStatus,
    #[serde(default)]
    pub notes: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceBundle {
    pub schema_version: u32,
    pub analysis: AnalysisEntity,
    #[serde(default)]
    pub sample: Option<SampleMetadataHint>,
    #[serde(default)]
    pub artifacts: Vec<ArtifactEntity>,
    #[serde(default)]
    pub observations: Vec<ObservationEntity>,
    #[serde(default)]
    pub relationships: Vec<RelationshipEntity>,
}

impl EvidenceBundle {
    pub fn validate(&self) -> Result<(), GemError> {
        if self.schema_version != EVIDENCE_SCHEMA_VERSION {
            return Err(GemError::UnsupportedEvidenceSchema {
                found: u64::from(self.schema_version),
                supported: EVIDENCE_SCHEMA_VERSION,
            });
        }
        if !is_valid_evidence_id(&self.analysis.analysis_id) {
            return Err(GemError::InvalidEvidence(format!(
                "invalid analysis_id {:?}",
                self.analysis.analysis_id
            )));
        }
        if !is_valid_sha256_hex(&self.analysis.sample_sha256) {
            return Err(GemError::InvalidEvidence(format!(
                "invalid analysis sample_sha256 {:?}",
                self.analysis.sample_sha256
            )));
        }
        if self.analysis.source.name.trim().is_empty() {
            return Err(GemError::InvalidEvidence(
                "analysis.source.name must not be empty".to_string(),
            ));
        }
        if let Some(created_at) = self.analysis.created_at_unix
            && created_at < 0
        {
            return Err(GemError::InvalidEvidence(format!(
                "analysis.created_at_unix must be non-negative, found {created_at}"
            )));
        }
        if let Some(sample) = &self.sample
            && let Some(architecture) = &sample.architecture
            && architecture.trim().is_empty()
        {
            return Err(GemError::InvalidEvidence(
                "sample.architecture must not be empty when provided".to_string(),
            ));
        }
        if self.artifacts.len() > MAX_EVIDENCE_ARTIFACTS {
            return Err(GemError::InvalidEvidence(format!(
                "artifact count {} exceeds maximum {MAX_EVIDENCE_ARTIFACTS}",
                self.artifacts.len()
            )));
        }
        if self.observations.len() > MAX_EVIDENCE_OBSERVATIONS {
            return Err(GemError::InvalidEvidence(format!(
                "observation count {} exceeds maximum {MAX_EVIDENCE_OBSERVATIONS}",
                self.observations.len()
            )));
        }
        if self.relationships.len() > MAX_EVIDENCE_RELATIONSHIPS {
            return Err(GemError::InvalidEvidence(format!(
                "relationship count {} exceeds maximum {MAX_EVIDENCE_RELATIONSHIPS}",
                self.relationships.len()
            )));
        }

        let mut artifact_ids = BTreeSet::new();
        for artifact in &self.artifacts {
            if !is_valid_evidence_id(&artifact.artifact_id) {
                return Err(GemError::InvalidEvidence(format!(
                    "invalid artifact_id {:?}",
                    artifact.artifact_id
                )));
            }
            if !artifact_ids.insert(artifact.artifact_id.as_str()) {
                return Err(GemError::InvalidEvidence(format!(
                    "duplicate artifact_id {:?}",
                    artifact.artifact_id
                )));
            }
            if let Some(sample_sha256) = &artifact.sample_sha256
                && !is_valid_sha256_hex(sample_sha256)
            {
                return Err(GemError::InvalidEvidence(format!(
                    "invalid sample_sha256 {:?} on artifact {:?}",
                    sample_sha256, artifact.artifact_id
                )));
            }
            if artifact.label.trim().is_empty() {
                return Err(GemError::InvalidEvidence(format!(
                    "artifact {:?} label must not be empty",
                    artifact.artifact_id
                )));
            }
            if !is_valid_sha256_hex(&artifact.sha256) {
                return Err(GemError::InvalidEvidence(format!(
                    "artifact {:?} has invalid sha256 {:?}",
                    artifact.artifact_id, artifact.sha256
                )));
            }
        }

        let mut observation_ids = BTreeSet::new();
        for observation in &self.observations {
            if !is_valid_evidence_id(&observation.observation_id) {
                return Err(GemError::InvalidEvidence(format!(
                    "invalid observation_id {:?}",
                    observation.observation_id
                )));
            }
            if !observation_ids.insert(observation.observation_id.as_str()) {
                return Err(GemError::InvalidEvidence(format!(
                    "duplicate observation_id {:?}",
                    observation.observation_id
                )));
            }
            if let Some(sample_sha256) = &observation.sample_sha256
                && !is_valid_sha256_hex(sample_sha256)
            {
                return Err(GemError::InvalidEvidence(format!(
                    "invalid sample_sha256 {:?} on observation {:?}",
                    sample_sha256, observation.observation_id
                )));
            }
            validate_custom_type(
                observation.observation_type == ObservationType::Custom,
                observation.custom_type.as_deref(),
                "observation",
                &observation.observation_id,
            )?;
            if observation.value.trim().is_empty() {
                return Err(GemError::InvalidEvidence(format!(
                    "observation {:?} value must not be empty",
                    observation.observation_id
                )));
            }
            if observation.locations.len() > MAX_EVIDENCE_LOCATIONS_PER_OBSERVATION {
                return Err(GemError::InvalidEvidence(format!(
                    "observation {:?} has {} locations, exceeding maximum {MAX_EVIDENCE_LOCATIONS_PER_OBSERVATION}",
                    observation.observation_id,
                    observation.locations.len()
                )));
            }
            for location in &observation.locations {
                validate_location(location, &observation.observation_id)?;
            }
            if let Some(provenance) = &observation.provenance
                && provenance.is_empty()
            {
                return Err(GemError::InvalidEvidence(format!(
                    "observation {:?} provenance object must not be empty when present",
                    observation.observation_id
                )));
            }
        }

        let mut relationship_ids = BTreeSet::new();
        for relationship in &self.relationships {
            if !is_valid_evidence_id(&relationship.relationship_id) {
                return Err(GemError::InvalidEvidence(format!(
                    "invalid relationship_id {:?}",
                    relationship.relationship_id
                )));
            }
            if !relationship_ids.insert(relationship.relationship_id.as_str()) {
                return Err(GemError::InvalidEvidence(format!(
                    "duplicate relationship_id {:?}",
                    relationship.relationship_id
                )));
            }
            validate_custom_type(
                relationship.relationship_type == RelationshipType::Custom,
                relationship.custom_type.as_deref(),
                "relationship",
                &relationship.relationship_id,
            )?;
            if !is_valid_sha256_hex(&relationship.source_sample_sha256) {
                return Err(GemError::InvalidEvidence(format!(
                    "relationship {:?} has invalid source_sample_sha256 {:?}",
                    relationship.relationship_id, relationship.source_sample_sha256
                )));
            }
            if let Some(target) = &relationship.target_sample_sha256
                && !is_valid_sha256_hex(target)
            {
                return Err(GemError::InvalidEvidence(format!(
                    "relationship {:?} has invalid target_sample_sha256 {:?}",
                    relationship.relationship_id, target
                )));
            }
            if relationship.method.trim().is_empty() {
                return Err(GemError::InvalidEvidence(format!(
                    "relationship {:?} method must not be empty",
                    relationship.relationship_id
                )));
            }
            if relationship.supporting_observations.is_empty() {
                return Err(GemError::InvalidEvidence(format!(
                    "relationship {:?} must reference at least one supporting observation",
                    relationship.relationship_id
                )));
            }
            if relationship.supporting_observations.len() > MAX_EVIDENCE_SUPPORTING_REFS {
                return Err(GemError::InvalidEvidence(format!(
                    "relationship {:?} has {} supporting observations, exceeding maximum {MAX_EVIDENCE_SUPPORTING_REFS}",
                    relationship.relationship_id,
                    relationship.supporting_observations.len()
                )));
            }
            for reference in &relationship.supporting_observations {
                if !is_valid_evidence_id(&reference.observation_id) {
                    return Err(GemError::InvalidEvidence(format!(
                        "relationship {:?} references invalid observation_id {:?}",
                        relationship.relationship_id, reference.observation_id
                    )));
                }
                if let Some(target_analysis) = &reference.analysis_id
                    && !is_valid_evidence_id(target_analysis)
                {
                    return Err(GemError::InvalidEvidence(format!(
                        "relationship {:?} references invalid analysis_id {:?}",
                        relationship.relationship_id, target_analysis
                    )));
                }
                let points_to_current = reference
                    .analysis_id
                    .as_deref()
                    .is_none_or(|id| id == self.analysis.analysis_id);
                if points_to_current && !observation_ids.contains(reference.observation_id.as_str())
                {
                    return Err(GemError::InvalidEvidence(format!(
                        "relationship {:?} references unknown observation {:?} in analysis {:?}",
                        relationship.relationship_id,
                        reference.observation_id,
                        self.analysis.analysis_id
                    )));
                }
            }
        }

        Ok(())
    }
}

pub fn parse_evidence_json(bytes: &[u8]) -> Result<EvidenceBundle, GemError> {
    let raw: Value = serde_json::from_slice(bytes)
        .map_err(|error| GemError::InvalidEvidence(format!("invalid JSON syntax: {error}")))?;
    let object = raw.as_object().ok_or_else(|| {
        GemError::InvalidEvidence("evidence root must be a JSON object".to_string())
    })?;
    let version_value = object.get("schema_version").ok_or_else(|| {
        GemError::InvalidEvidence("missing required field \"schema_version\"".to_string())
    })?;
    let schema_version = version_value.as_u64().ok_or_else(|| {
        GemError::InvalidEvidence("field \"schema_version\" must be a positive integer".to_string())
    })?;
    if schema_version != u64::from(EVIDENCE_SCHEMA_VERSION) {
        return Err(GemError::UnsupportedEvidenceSchema {
            found: schema_version,
            supported: EVIDENCE_SCHEMA_VERSION,
        });
    }

    let bundle: EvidenceBundle = serde_json::from_value(raw)
        .map_err(|error| GemError::InvalidEvidence(format!("schema mismatch: {error}")))?;
    bundle.validate()?;
    Ok(bundle)
}

pub fn evidence_from_inspection(
    report: &InspectionReport,
    analysis_id: &str,
    inspection_artifact: Option<ArtifactEntity>,
) -> Result<EvidenceBundle, GemError> {
    let mut configuration = BTreeMap::new();
    configuration.insert(
        "inspection_schema_version".to_string(),
        json!(report.schema_version),
    );
    if let Some(strings) = &report.strings {
        configuration.insert("include_strings".to_string(), json!(true));
        configuration.insert("min_string_length".to_string(), json!(strings.min_length));
        configuration.insert("max_string_length".to_string(), json!(strings.max_length));
        configuration.insert("encodings".to_string(), json!(strings.encodings));
    } else {
        configuration.insert("include_strings".to_string(), json!(false));
    }

    let mut observations = Vec::new();

    let mut format_attrs = BTreeMap::new();
    format_attrs.insert("size_bytes".to_string(), json!(report.size_bytes));
    if let Some(architecture) = &report.architecture {
        format_attrs.insert("architecture".to_string(), json!(architecture.name));
        format_attrs.insert("bits".to_string(), json!(architecture.bits));
        format_attrs.insert(
            "endianness".to_string(),
            json!(architecture.endianness.map(|value| match value {
                Endianness::Little => "little",
                Endianness::Big => "big",
            })),
        );
    }
    observations.push(ObservationEntity {
        observation_id: "obs-format-0".to_string(),
        sample_sha256: Some(report.sha256.clone()),
        observation_type: ObservationType::FormatMetadata,
        custom_type: None,
        value: report.format.as_str().to_string(),
        raw_value: Some(report.format.as_str().to_string()),
        normalized_value: Some(report.format.as_str().to_string()),
        attributes: format_attrs,
        locations: Vec::new(),
        confidence: Confidence::Verified,
        verification_status: VerificationStatus::Verified,
        limitations: Vec::new(),
        provenance: None,
    });

    if let Some(pe) = &report.pe {
        if pe.entry_point.rva.is_some() || pe.entry_point.virtual_address.is_some() {
            let mut attrs = BTreeMap::new();
            attrs.insert("is_64_bit".to_string(), json!(pe.is_64_bit));
            attrs.insert("is_dll".to_string(), json!(pe.is_dll));
            attrs.insert("image_base".to_string(), json!(pe.image_base));
            observations.push(ObservationEntity {
                observation_id: "obs-pe-entry-0".to_string(),
                sample_sha256: Some(report.sha256.clone()),
                observation_type: ObservationType::EntryPoint,
                custom_type: None,
                value: format!(
                    "rva={}",
                    pe.entry_point
                        .rva
                        .map_or_else(|| "none".to_string(), |v| format!("{v:#x}"))
                ),
                raw_value: pe.entry_point.rva.map(|v| v.to_string()),
                normalized_value: pe.entry_point.rva.map(|v| format!("{v:#x}")),
                attributes: attrs,
                locations: vec![SourceLocation {
                    file_offset: pe.entry_point.file_offset,
                    virtual_address: pe.entry_point.virtual_address,
                    rva: pe.entry_point.rva,
                    section: pe.entry_point.section.clone(),
                    detail: Some("PE entry point".to_string()),
                    ..SourceLocation::default()
                }],
                confidence: Confidence::Verified,
                verification_status: VerificationStatus::Verified,
                limitations: Vec::new(),
                provenance: None,
            });
        }

        for (index, section) in pe.sections.iter().enumerate() {
            let mut attrs = BTreeMap::new();
            attrs.insert(
                "virtual_address".to_string(),
                json!(section.virtual_address),
            );
            attrs.insert("virtual_size".to_string(), json!(section.virtual_size));
            attrs.insert("raw_offset".to_string(), json!(section.raw_offset));
            attrs.insert("raw_size".to_string(), json!(section.raw_size));
            attrs.insert(
                "characteristics_raw".to_string(),
                json!(section.characteristics_raw),
            );
            attrs.insert("flags".to_string(), json!(section.flags));
            observations.push(ObservationEntity {
                observation_id: format!("obs-pe-section-{index}"),
                sample_sha256: Some(report.sha256.clone()),
                observation_type: ObservationType::Section,
                custom_type: None,
                value: section.name.clone(),
                raw_value: Some(section.name.clone()),
                normalized_value: Some(section.name.to_ascii_lowercase()),
                attributes: attrs,
                locations: vec![SourceLocation {
                    file_offset: Some(section.raw_offset),
                    rva: Some(section.virtual_address),
                    size: Some(section.raw_size),
                    section: Some(section.name.clone()),
                    detail: Some("PE section".to_string()),
                    ..SourceLocation::default()
                }],
                confidence: Confidence::Verified,
                verification_status: VerificationStatus::Verified,
                limitations: Vec::new(),
                provenance: None,
            });
        }

        for (index, section) in pe.sections.iter().enumerate() {
            if let Some(triage) = &report.pe_triage
                && let Some(section_entropy) = triage
                    .entropy
                    .sections
                    .iter()
                    .find(|entry| entry.index == index)
                && let Some(sha256) = &section_entropy.sha256
            {
                let mut attrs = BTreeMap::new();
                attrs.insert("section_index".to_string(), json!(index));
                attrs.insert("section_name".to_string(), json!(section.name));
                attrs.insert("raw_offset".to_string(), json!(section.raw_offset));
                attrs.insert("raw_size".to_string(), json!(section.raw_size));
                observations.push(ObservationEntity {
                    observation_id: format!("obs-pe-section-sha256-{index}"),
                    sample_sha256: Some(report.sha256.clone()),
                    observation_type: ObservationType::Custom,
                    custom_type: Some("pe.section_sha256".to_string()),
                    value: sha256.clone(),
                    raw_value: Some(sha256.clone()),
                    normalized_value: Some(sha256.to_ascii_lowercase()),
                    attributes: attrs,
                    locations: vec![SourceLocation {
                        file_offset: Some(section.raw_offset),
                        rva: Some(section.virtual_address),
                        size: Some(section.raw_size),
                        section: Some(section.name.clone()),
                        detail: Some("PE section raw-byte SHA-256".to_string()),
                        ..SourceLocation::default()
                    }],
                    confidence: Confidence::Verified,
                    verification_status: VerificationStatus::Verified,
                    limitations: Vec::new(),
                    provenance: None,
                });
            }
        }

        if let Some(triage) = &report.pe_triage {
            if let Some(imphash) = &triage.imphash {
                observations.push(ObservationEntity {
                    observation_id: "obs-pe-imphash-0".to_string(),
                    sample_sha256: Some(report.sha256.clone()),
                    observation_type: ObservationType::Custom,
                    custom_type: Some("pe.imphash".to_string()),
                    value: imphash.clone(),
                    raw_value: Some(imphash.clone()),
                    normalized_value: Some(imphash.to_ascii_lowercase()),
                    attributes: BTreeMap::new(),
                    locations: Vec::new(),
                    confidence: Confidence::Verified,
                    verification_status: VerificationStatus::Verified,
                    limitations: Vec::new(),
                    provenance: None,
                });
            }
            if let Some(rich) = &triage.rich_header {
                let mut attrs = BTreeMap::new();
                attrs.insert("checksum".to_string(), json!(rich.checksum));
                attrs.insert("checksum_valid".to_string(), json!(rich.checksum_valid));
                observations.push(ObservationEntity {
                    observation_id: "obs-pe-rich-hash-0".to_string(),
                    sample_sha256: Some(report.sha256.clone()),
                    observation_type: ObservationType::Custom,
                    custom_type: Some("pe.rich_hash".to_string()),
                    value: rich.rich_hash_md5.clone(),
                    raw_value: Some(rich.rich_hash_md5.clone()),
                    normalized_value: Some(rich.rich_hash_md5.to_ascii_lowercase()),
                    attributes: attrs,
                    locations: Vec::new(),
                    confidence: Confidence::Verified,
                    verification_status: VerificationStatus::Verified,
                    limitations: Vec::new(),
                    provenance: None,
                });
            }
            if let Some(debug) = &triage.debug {
                let mut pdb_emitted = false;
                let mut guid_emitted = false;
                for entry in &debug.entries {
                    let Some(code_view) = &entry.code_view else {
                        continue;
                    };
                    let location = SourceLocation {
                        file_offset: entry.payload_file_offset,
                        detail: Some(format!("CodeView {} record", code_view.signature)),
                        ..SourceLocation::default()
                    };
                    if !pdb_emitted && let Some(path) = &code_view.pdb_path {
                        let normalized = path.replace('\\', "/").to_ascii_lowercase();
                        let mut attrs = BTreeMap::new();
                        attrs.insert("signature".to_string(), json!(code_view.signature));
                        observations.push(ObservationEntity {
                            observation_id: "obs-pe-pdb-path-0".to_string(),
                            sample_sha256: Some(report.sha256.clone()),
                            observation_type: ObservationType::Custom,
                            custom_type: Some("pe.pdb_path".to_string()),
                            value: path.clone(),
                            raw_value: Some(path.clone()),
                            normalized_value: Some(normalized),
                            attributes: attrs,
                            locations: vec![location.clone()],
                            confidence: Confidence::Verified,
                            verification_status: VerificationStatus::Verified,
                            limitations: Vec::new(),
                            provenance: None,
                        });
                        pdb_emitted = true;
                    }
                    if !guid_emitted && let Some(guid) = &code_view.guid {
                        let mut attrs = BTreeMap::new();
                        attrs.insert("signature".to_string(), json!(code_view.signature));
                        attrs.insert("age".to_string(), json!(code_view.age));
                        observations.push(ObservationEntity {
                            observation_id: "obs-pe-pdb-guid-0".to_string(),
                            sample_sha256: Some(report.sha256.clone()),
                            observation_type: ObservationType::Custom,
                            custom_type: Some("pe.pdb_guid".to_string()),
                            value: guid.clone(),
                            raw_value: Some(guid.clone()),
                            normalized_value: Some(guid.to_ascii_lowercase()),
                            attributes: attrs,
                            locations: vec![location],
                            confidence: Confidence::Verified,
                            verification_status: VerificationStatus::Verified,
                            limitations: Vec::new(),
                            provenance: None,
                        });
                        guid_emitted = true;
                    }
                }
            }
        }

        if let Some(elf_triage) = &report.elf_triage {
            if let Some(build_id) = &elf_triage.build_id {
                let mut attrs = BTreeMap::new();
                attrs.insert("source".to_string(), json!(build_id.source));
                observations.push(ObservationEntity {
                    observation_id: "obs-elf-build-id-0".to_string(),
                    sample_sha256: Some(report.sha256.clone()),
                    observation_type: ObservationType::Custom,
                    custom_type: Some("elf.build_id".to_string()),
                    value: build_id.value.clone(),
                    raw_value: Some(build_id.value.clone()),
                    normalized_value: Some(build_id.value.to_ascii_lowercase()),
                    attributes: attrs,
                    locations: Vec::new(),
                    confidence: Confidence::Verified,
                    verification_status: VerificationStatus::Verified,
                    limitations: Vec::new(),
                    provenance: None,
                });
            }
            if let Some(import_hash) = &elf_triage.import_hash_sha256 {
                let mut attrs = BTreeMap::new();
                attrs.insert("import_count".to_string(), json!(elf_triage.import_count));
                observations.push(ObservationEntity {
                    observation_id: "obs-elf-import-hash-0".to_string(),
                    sample_sha256: Some(report.sha256.clone()),
                    observation_type: ObservationType::Custom,
                    custom_type: Some("elf.import_hash".to_string()),
                    value: import_hash.clone(),
                    raw_value: Some(import_hash.clone()),
                    normalized_value: Some(import_hash.to_ascii_lowercase()),
                    attributes: attrs,
                    locations: Vec::new(),
                    confidence: Confidence::Verified,
                    verification_status: VerificationStatus::Verified,
                    limitations: Vec::new(),
                    provenance: None,
                });
            }
            for section in &elf_triage.entropy.sections {
                let Some(sha256) = &section.sha256 else {
                    continue;
                };
                let mut attrs = BTreeMap::new();
                attrs.insert("section_index".to_string(), json!(section.index));
                attrs.insert("section_name".to_string(), json!(section.name));
                attrs.insert("offset".to_string(), json!(section.offset));
                attrs.insert("size".to_string(), json!(section.size));
                observations.push(ObservationEntity {
                    observation_id: format!("obs-elf-section-sha256-{}", section.index),
                    sample_sha256: Some(report.sha256.clone()),
                    observation_type: ObservationType::Custom,
                    custom_type: Some("elf.section_sha256".to_string()),
                    value: sha256.clone(),
                    raw_value: Some(sha256.clone()),
                    normalized_value: Some(sha256.to_ascii_lowercase()),
                    attributes: attrs,
                    locations: vec![SourceLocation {
                        file_offset: Some(section.offset),
                        size: Some(section.size),
                        section: if section.name.is_empty() {
                            None
                        } else {
                            Some(section.name.clone())
                        },
                        detail: Some("ELF section raw-byte SHA-256".to_string()),
                        ..SourceLocation::default()
                    }],
                    confidence: Confidence::Verified,
                    verification_status: VerificationStatus::Verified,
                    limitations: Vec::new(),
                    provenance: None,
                });
            }
            for (idx, anomaly) in elf_triage.anomalies.iter().enumerate() {
                let mut attrs = BTreeMap::new();
                attrs.insert("code".to_string(), json!(anomaly.code));
                if let Some(name) = &anomaly.section_name {
                    attrs.insert("section_name".to_string(), json!(name));
                }
                observations.push(ObservationEntity {
                    observation_id: format!("obs-elf-anomaly-{idx}"),
                    sample_sha256: Some(report.sha256.clone()),
                    observation_type: ObservationType::Custom,
                    custom_type: Some("elf.anomaly".to_string()),
                    value: anomaly.code.clone(),
                    raw_value: Some(anomaly.message.clone()),
                    normalized_value: Some(anomaly.code.to_ascii_lowercase()),
                    attributes: attrs,
                    locations: Vec::new(),
                    confidence: Confidence::High,
                    verification_status: VerificationStatus::Observed,
                    limitations: vec!["ELF anomaly is an evidence-backed structural observation, not a maliciousness verdict.".to_string()],
                    provenance: None,
                });
            }
        }
        for (index, library) in pe.libraries.iter().enumerate() {
            observations.push(ObservationEntity {
                observation_id: format!("obs-pe-library-{index}"),
                sample_sha256: Some(report.sha256.clone()),
                observation_type: ObservationType::Library,
                custom_type: None,
                value: library.clone(),
                raw_value: Some(library.clone()),
                normalized_value: Some(library.to_ascii_lowercase()),
                attributes: BTreeMap::new(),
                locations: Vec::new(),
                confidence: Confidence::Verified,
                verification_status: VerificationStatus::Verified,
                limitations: Vec::new(),
                provenance: None,
            });
        }

        for (index, import) in pe.imports.iter().enumerate() {
            let mut attrs = BTreeMap::new();
            attrs.insert("library".to_string(), json!(import.library));
            attrs.insert("ordinal".to_string(), json!(import.ordinal));
            attrs.insert("by_ordinal".to_string(), json!(import.by_ordinal));
            attrs.insert("iat_rva".to_string(), json!(import.iat_rva));
            let combined = format!("{}!{}", import.library, import.name);
            observations.push(ObservationEntity {
                observation_id: format!("obs-pe-import-{index}"),
                sample_sha256: Some(report.sha256.clone()),
                observation_type: ObservationType::Import,
                custom_type: None,
                value: combined.clone(),
                raw_value: Some(import.name.clone()),
                normalized_value: Some(combined.to_ascii_lowercase()),
                attributes: attrs,
                locations: vec![SourceLocation {
                    file_offset: import.iat_file_offset,
                    rva: Some(import.iat_rva),
                    detail: Some("PE IAT slot".to_string()),
                    ..SourceLocation::default()
                }],
                confidence: Confidence::Verified,
                verification_status: VerificationStatus::Verified,
                limitations: Vec::new(),
                provenance: None,
            });
        }

        for (index, export) in pe.exports.iter().enumerate() {
            let mut attrs = BTreeMap::new();
            attrs.insert("rva".to_string(), json!(export.rva));
            attrs.insert("size".to_string(), json!(export.size));
            attrs.insert("forwarder".to_string(), json!(export.forwarder));
            let display = export
                .name
                .clone()
                .unwrap_or_else(|| format!("rva:{:#x}", export.rva));
            observations.push(ObservationEntity {
                observation_id: format!("obs-pe-export-{index}"),
                sample_sha256: Some(report.sha256.clone()),
                observation_type: ObservationType::Export,
                custom_type: None,
                value: display.clone(),
                raw_value: export.name.clone(),
                normalized_value: export.name.as_ref().map(|name| name.to_ascii_lowercase()),
                attributes: attrs,
                locations: vec![SourceLocation {
                    file_offset: export.file_offset,
                    rva: Some(export.rva),
                    size: Some(export.size),
                    detail: Some("PE export".to_string()),
                    ..SourceLocation::default()
                }],
                confidence: Confidence::Verified,
                verification_status: VerificationStatus::Verified,
                limitations: Vec::new(),
                provenance: None,
            });
        }

        for (index, symbol) in pe.symbols.iter().enumerate() {
            let mut attrs = BTreeMap::new();
            attrs.insert("value".to_string(), json!(symbol.value));
            attrs.insert("section_number".to_string(), json!(symbol.section_number));
            attrs.insert("symbol_type".to_string(), json!(symbol.symbol_type));
            attrs.insert("storage_class".to_string(), json!(symbol.storage_class));
            let locations = if symbol.section.is_some() {
                vec![SourceLocation {
                    section: symbol.section.clone(),
                    detail: Some("COFF symbol".to_string()),
                    ..SourceLocation::default()
                }]
            } else {
                Vec::new()
            };
            observations.push(ObservationEntity {
                observation_id: format!("obs-pe-symbol-{index}"),
                sample_sha256: Some(report.sha256.clone()),
                observation_type: ObservationType::Symbol,
                custom_type: None,
                value: symbol.name.clone(),
                raw_value: Some(symbol.name.clone()),
                normalized_value: None,
                attributes: attrs,
                locations,
                confidence: Confidence::Verified,
                verification_status: VerificationStatus::Verified,
                limitations: Vec::new(),
                provenance: None,
            });
        }
    }

    if let Some(elf) = &report.elf {
        if elf.entry_point.virtual_address.is_some() {
            let mut attrs = BTreeMap::new();
            attrs.insert("class".to_string(), json!(elf.class));
            attrs.insert("object_type".to_string(), json!(elf.object_type));
            attrs.insert("os_abi".to_string(), json!(elf.os_abi));
            observations.push(ObservationEntity {
                observation_id: "obs-elf-entry-0".to_string(),
                sample_sha256: Some(report.sha256.clone()),
                observation_type: ObservationType::EntryPoint,
                custom_type: None,
                value: format!(
                    "va={}",
                    elf.entry_point
                        .virtual_address
                        .map_or_else(|| "none".to_string(), |v| format!("{v:#x}"))
                ),
                raw_value: elf.entry_point.virtual_address.map(|v| v.to_string()),
                normalized_value: elf.entry_point.virtual_address.map(|v| format!("{v:#x}")),
                attributes: attrs,
                locations: vec![SourceLocation {
                    file_offset: elf.entry_point.file_offset,
                    virtual_address: elf.entry_point.virtual_address,
                    section: elf.entry_point.section.clone(),
                    detail: Some("ELF entry point".to_string()),
                    ..SourceLocation::default()
                }],
                confidence: Confidence::Verified,
                verification_status: VerificationStatus::Verified,
                limitations: Vec::new(),
                provenance: None,
            });
        }

        for (index, section) in elf.sections.iter().enumerate() {
            let label = if section.name.is_empty() {
                format!("section#{}", section.index)
            } else {
                section.name.clone()
            };
            let mut attrs = BTreeMap::new();
            attrs.insert("index".to_string(), json!(section.index));
            attrs.insert("section_type".to_string(), json!(section.section_type));
            attrs.insert(
                "section_type_raw".to_string(),
                json!(section.section_type_raw),
            );
            attrs.insert("flags_raw".to_string(), json!(section.flags_raw));
            attrs.insert("flags".to_string(), json!(section.flags));
            observations.push(ObservationEntity {
                observation_id: format!("obs-elf-section-{index}"),
                sample_sha256: Some(report.sha256.clone()),
                observation_type: ObservationType::Section,
                custom_type: None,
                value: label,
                raw_value: Some(section.name.clone()),
                normalized_value: Some(section.name.to_ascii_lowercase()),
                attributes: attrs,
                locations: vec![SourceLocation {
                    file_offset: Some(section.offset),
                    virtual_address: Some(section.address),
                    size: Some(section.size),
                    section: if section.name.is_empty() {
                        None
                    } else {
                        Some(section.name.clone())
                    },
                    detail: Some("ELF section".to_string()),
                    ..SourceLocation::default()
                }],
                confidence: Confidence::Verified,
                verification_status: VerificationStatus::Verified,
                limitations: Vec::new(),
                provenance: None,
            });
        }

        for (index, segment) in elf.segments.iter().enumerate() {
            let mut attrs = BTreeMap::new();
            attrs.insert("index".to_string(), json!(segment.index));
            attrs.insert("segment_type".to_string(), json!(segment.segment_type));
            attrs.insert(
                "segment_type_raw".to_string(),
                json!(segment.segment_type_raw),
            );
            attrs.insert("flags_raw".to_string(), json!(segment.flags_raw));
            attrs.insert("flags".to_string(), json!(segment.flags));
            attrs.insert("memory_size".to_string(), json!(segment.memory_size));
            observations.push(ObservationEntity {
                observation_id: format!("obs-elf-segment-{index}"),
                sample_sha256: Some(report.sha256.clone()),
                observation_type: ObservationType::Segment,
                custom_type: None,
                value: segment.segment_type.clone(),
                raw_value: Some(segment.segment_type_raw.to_string()),
                normalized_value: Some(segment.segment_type.clone()),
                attributes: attrs,
                locations: vec![SourceLocation {
                    file_offset: Some(segment.file_offset),
                    virtual_address: Some(segment.virtual_address),
                    size: Some(segment.file_size),
                    detail: Some("ELF program header".to_string()),
                    ..SourceLocation::default()
                }],
                confidence: Confidence::Verified,
                verification_status: VerificationStatus::Verified,
                limitations: Vec::new(),
                provenance: None,
            });
        }

        for (index, library) in elf.libraries.iter().enumerate() {
            observations.push(ObservationEntity {
                observation_id: format!("obs-elf-library-{index}"),
                sample_sha256: Some(report.sha256.clone()),
                observation_type: ObservationType::Library,
                custom_type: None,
                value: library.clone(),
                raw_value: Some(library.clone()),
                normalized_value: Some(library.to_ascii_lowercase()),
                attributes: BTreeMap::new(),
                locations: Vec::new(),
                confidence: Confidence::Verified,
                verification_status: VerificationStatus::Verified,
                limitations: Vec::new(),
                provenance: None,
            });
        }

        for (index, import) in elf.imports.iter().enumerate() {
            observations.push(elf_symbol_observation(
                format!("obs-elf-import-{index}"),
                &report.sha256,
                ObservationType::Import,
                import,
            ));
        }

        for (index, export) in elf.exports.iter().enumerate() {
            observations.push(elf_symbol_observation(
                format!("obs-elf-export-{index}"),
                &report.sha256,
                ObservationType::Export,
                export,
            ));
        }

        for (index, symbol) in elf.symbols.iter().enumerate() {
            observations.push(elf_symbol_observation(
                format!("obs-elf-symbol-{index}"),
                &report.sha256,
                ObservationType::Symbol,
                symbol,
            ));
        }
    }

    if let Some(file_tlsh) = &report.file_tlsh {
        let mut attrs = BTreeMap::new();
        attrs.insert("scope".to_string(), json!("file"));
        attrs.insert("size_bytes".to_string(), json!(report.size_bytes));
        observations.push(ObservationEntity {
            observation_id: "obs-file-tlsh-0".to_string(),
            sample_sha256: Some(report.sha256.clone()),
            observation_type: ObservationType::Custom,
            custom_type: Some("file.tlsh".to_string()),
            value: file_tlsh.clone(),
            raw_value: Some(file_tlsh.clone()),
            normalized_value: Some(file_tlsh.to_ascii_uppercase()),
            attributes: attrs,
            locations: vec![SourceLocation {
                file_offset: Some(0),
                size: Some(report.size_bytes),
                detail: Some("full-file TLSH digest".to_string()),
                ..SourceLocation::default()
            }],
            confidence: Confidence::Verified,
            verification_status: VerificationStatus::Verified,
            limitations: Vec::new(),
            provenance: None,
        });
    }

    for section in &report.section_tlsh {
        let Some(section_tlsh) = &section.tlsh else {
            continue;
        };
        let mut attrs = BTreeMap::new();
        attrs.insert("section_index".to_string(), json!(section.index));
        attrs.insert("section_name".to_string(), json!(section.name));
        attrs.insert("raw_offset".to_string(), json!(section.raw_offset));
        attrs.insert("raw_size".to_string(), json!(section.raw_size));
        attrs.insert("scope".to_string(), json!("section"));
        observations.push(ObservationEntity {
            observation_id: format!("obs-section-tlsh-{}", section.index),
            sample_sha256: Some(report.sha256.clone()),
            observation_type: ObservationType::Custom,
            custom_type: Some("section.tlsh".to_string()),
            value: section_tlsh.clone(),
            raw_value: Some(section_tlsh.clone()),
            normalized_value: Some(section_tlsh.to_ascii_uppercase()),
            attributes: attrs,
            locations: vec![SourceLocation {
                file_offset: Some(section.raw_offset),
                size: Some(section.raw_size),
                section: if section.name.is_empty() {
                    None
                } else {
                    Some(section.name.clone())
                },
                detail: Some("executable-section TLSH digest".to_string()),
                ..SourceLocation::default()
            }],
            confidence: Confidence::Verified,
            verification_status: VerificationStatus::Verified,
            limitations: Vec::new(),
            provenance: None,
        });
    }

    if let Some(strings) = &report.strings {
        for (index, entry) in strings.entries.iter().enumerate() {
            let mut attrs = BTreeMap::new();
            attrs.insert("encoding".to_string(), json!(entry.encoding.as_str()));
            attrs.insert("byte_length".to_string(), json!(entry.byte_length));
            attrs.insert("truncated".to_string(), json!(entry.truncated));
            let limitations = if entry.truncated {
                vec!["string value truncated at configured max_string_length".to_string()]
            } else {
                Vec::new()
            };
            observations.push(ObservationEntity {
                observation_id: format!("obs-string-{index}"),
                sample_sha256: Some(report.sha256.clone()),
                observation_type: ObservationType::String,
                custom_type: None,
                value: entry.value.clone(),
                raw_value: Some(entry.value.clone()),
                normalized_value: None,
                attributes: attrs,
                locations: vec![SourceLocation {
                    file_offset: Some(entry.offset),
                    size: Some(entry.byte_length),
                    detail: Some(entry.encoding.as_str().to_string()),
                    ..SourceLocation::default()
                }],
                confidence: Confidence::Verified,
                verification_status: VerificationStatus::Verified,
                limitations,
                provenance: None,
            });
        }
    }

    for (index, diagnostic) in report.diagnostics.iter().enumerate() {
        let level = match diagnostic.level {
            DiagnosticLevel::Info => "info",
            DiagnosticLevel::Warning => "warning",
            DiagnosticLevel::Error => "error",
        };
        let mut attrs = BTreeMap::new();
        attrs.insert("level".to_string(), json!(level));
        observations.push(ObservationEntity {
            observation_id: format!("obs-diagnostic-{index}"),
            sample_sha256: Some(report.sha256.clone()),
            observation_type: ObservationType::Diagnostic,
            custom_type: None,
            value: diagnostic.message.clone(),
            raw_value: Some(diagnostic.message.clone()),
            normalized_value: None,
            attributes: attrs,
            locations: Vec::new(),
            confidence: Confidence::High,
            verification_status: VerificationStatus::Observed,
            limitations: Vec::new(),
            provenance: None,
        });
    }

    for observation in &mut observations {
        if observation.normalized_value.is_none()
            && let Some(normalized) = crate::normalize::normalize_observation(observation)
        {
            observation.normalized_value = Some(normalized.normalized_value);
        }
    }

    let artifacts = match inspection_artifact {
        Some(artifact) => vec![artifact],
        None => Vec::new(),
    };

    let bundle = EvidenceBundle {
        schema_version: EVIDENCE_SCHEMA_VERSION,
        analysis: AnalysisEntity {
            analysis_id: analysis_id.to_string(),
            sample_sha256: report.sha256.clone(),
            source: SourceProvenance {
                kind: SourceKind::Builtin,
                name: "gem-core".to_string(),
                version: Some(env!("CARGO_PKG_VERSION").to_string()),
                analyst: None,
                command_or_method: Some("inspect_bytes".to_string()),
                configuration,
            },
            created_at_unix: None,
            notes: None,
        },
        sample: Some(SampleMetadataHint {
            size_bytes: Some(report.size_bytes),
            format: Some(report.format),
            architecture: report
                .architecture
                .as_ref()
                .map(|architecture| architecture.name.clone()),
        }),
        artifacts,
        observations,
        relationships: Vec::new(),
    };
    bundle.validate()?;
    Ok(bundle)
}

fn elf_symbol_observation(
    observation_id: String,
    sample_sha256: &str,
    observation_type: ObservationType,
    symbol: &crate::model::ElfSymbol,
) -> ObservationEntity {
    let mut attrs = BTreeMap::new();
    attrs.insert("symbol_type".to_string(), json!(symbol.symbol_type));
    attrs.insert("binding".to_string(), json!(symbol.binding));
    attrs.insert("visibility".to_string(), json!(symbol.visibility));
    attrs.insert("section_index".to_string(), json!(symbol.section_index));
    attrs.insert("table".to_string(), json!(symbol.table));
    let label = if symbol.name.is_empty() {
        format!("symbol#{}", symbol.section_index)
    } else {
        symbol.name.clone()
    };
    let locations = if symbol.value != 0 || symbol.size != 0 || symbol.section.is_some() {
        vec![SourceLocation {
            virtual_address: if symbol.value != 0 {
                Some(symbol.value)
            } else {
                None
            },
            size: if symbol.size != 0 {
                Some(symbol.size)
            } else {
                None
            },
            section: symbol.section.clone(),
            detail: Some("ELF symbol".to_string()),
            ..SourceLocation::default()
        }]
    } else {
        Vec::new()
    };
    ObservationEntity {
        observation_id,
        sample_sha256: Some(sample_sha256.to_string()),
        observation_type,
        custom_type: None,
        value: label,
        raw_value: if symbol.name.is_empty() {
            None
        } else {
            Some(symbol.name.clone())
        },
        normalized_value: None,
        attributes: attrs,
        locations,
        confidence: Confidence::Verified,
        verification_status: VerificationStatus::Verified,
        limitations: Vec::new(),
        provenance: None,
    }
}

fn validate_custom_type(
    is_custom: bool,
    custom_type: Option<&str>,
    entity_kind: &str,
    entity_id: &str,
) -> Result<(), GemError> {
    match (is_custom, custom_type) {
        (true, Some(value)) if !value.trim().is_empty() => Ok(()),
        (true, _) => Err(GemError::InvalidEvidence(format!(
            "{entity_kind} {entity_id:?} has type \"custom\" and must provide a non-empty custom_type"
        ))),
        (false, Some(_)) => Err(GemError::InvalidEvidence(format!(
            "{entity_kind} {entity_id:?} sets custom_type without type \"custom\""
        ))),
        (false, None) => Ok(()),
    }
}

fn validate_location(location: &SourceLocation, observation_id: &str) -> Result<(), GemError> {
    if location.is_empty() {
        return Err(GemError::InvalidEvidence(format!(
            "observation {observation_id:?} contains an empty source location"
        )));
    }
    if let Some(section) = &location.section
        && section.trim().is_empty()
    {
        return Err(GemError::InvalidEvidence(format!(
            "observation {observation_id:?} location has empty section name"
        )));
    }
    if let Some(function) = &location.function
        && function.trim().is_empty()
    {
        return Err(GemError::InvalidEvidence(format!(
            "observation {observation_id:?} location has empty function name"
        )));
    }
    if let Some(artifact_sha256) = &location.artifact_sha256
        && !is_valid_sha256_hex(artifact_sha256)
    {
        return Err(GemError::InvalidEvidence(format!(
            "observation {observation_id:?} location has invalid artifact_sha256 {artifact_sha256:?}"
        )));
    }
    if let Some(detail) = &location.detail
        && detail.trim().is_empty()
    {
        return Err(GemError::InvalidEvidence(format!(
            "observation {observation_id:?} location has empty detail"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::panic,
        clippy::unwrap_used
    )]
    use super::*;
    use crate::{InspectionOptions, inspect_bytes};

    const SAMPLE_SHA: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const ARTIFACT_SHA: &str = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";

    fn valid_bundle() -> EvidenceBundle {
        EvidenceBundle {
            schema_version: EVIDENCE_SCHEMA_VERSION,
            analysis: AnalysisEntity {
                analysis_id: "analysis-1".to_string(),
                sample_sha256: SAMPLE_SHA.to_string(),
                source: SourceProvenance {
                    kind: SourceKind::Tool,
                    name: "yara".to_string(),
                    version: Some("4.5.0".to_string()),
                    analyst: None,
                    command_or_method: Some("yara rules.yar sample".to_string()),
                    configuration: BTreeMap::new(),
                },
                created_at_unix: Some(1_700_000_000),
                notes: None,
            },
            sample: None,
            artifacts: vec![ArtifactEntity {
                artifact_id: "art-1".to_string(),
                sample_sha256: None,
                kind: ArtifactKind::ToolReport,
                label: "yara-matches.json".to_string(),
                sha256: ARTIFACT_SHA.to_string(),
                size_bytes: 128,
                media_type: Some("application/json".to_string()),
                original_path: Some("reports/yara.json".to_string()),
                notes: None,
            }],
            observations: vec![ObservationEntity {
                observation_id: "obs-1".to_string(),
                sample_sha256: None,
                observation_type: ObservationType::RuleMatch,
                custom_type: None,
                value: "RuleAlpha".to_string(),
                raw_value: Some("RuleAlpha".to_string()),
                normalized_value: Some("rulealpha".to_string()),
                attributes: BTreeMap::new(),
                locations: vec![SourceLocation {
                    file_offset: Some(64),
                    size: Some(12),
                    ..SourceLocation::default()
                }],
                confidence: Confidence::High,
                verification_status: VerificationStatus::Observed,
                limitations: Vec::new(),
                provenance: Some(ObservationProvenance {
                    rule_id: Some("R1".to_string()),
                    ..ObservationProvenance::default()
                }),
            }],
            relationships: vec![RelationshipEntity {
                relationship_id: "rel-1".to_string(),
                relationship_type: RelationshipType::Corroborates,
                custom_type: None,
                source_sample_sha256: SAMPLE_SHA.to_string(),
                target_sample_sha256: None,
                method: "rule_evidence_link".to_string(),
                match_precision: MatchPrecision::Exact,
                supporting_observations: vec![ObservationRef {
                    analysis_id: None,
                    observation_id: "obs-1".to_string(),
                }],
                missing_evidence: Vec::new(),
                non_conclusions: vec!["does not prove family attribution".to_string()],
                confidence: Confidence::High,
                verification_status: VerificationStatus::Observed,
                notes: None,
            }],
        }
    }

    #[test]
    fn accepts_valid_evidence_bundle_roundtrip() {
        let bundle = valid_bundle();
        let bytes = serde_json::to_vec_pretty(&bundle).expect("serialize bundle");
        let parsed = parse_evidence_json(&bytes).expect("parse bundle");
        assert_eq!(parsed, bundle);
    }

    #[test]
    fn rejects_unsupported_schema_version_before_deserialization() {
        let payload = br#"{"schema_version":99,"unexpected_future_field":true}"#;
        let error = parse_evidence_json(payload).expect_err("must reject schema v99");
        assert!(matches!(
            error,
            GemError::UnsupportedEvidenceSchema {
                found: 99,
                supported: 1
            }
        ));
    }

    #[test]
    fn rejects_relationship_without_supporting_observations() {
        let mut bundle = valid_bundle();
        bundle.relationships[0].supporting_observations.clear();
        let error = bundle
            .validate()
            .expect_err("relationship must require supporting observations");
        assert!(matches!(error, GemError::InvalidEvidence(_)));
    }

    #[test]
    fn rejects_dangling_intra_bundle_observation_reference() {
        let mut bundle = valid_bundle();
        bundle.relationships[0].supporting_observations[0].observation_id =
            "missing-obs".to_string();
        let error = bundle
            .validate()
            .expect_err("dangling observation reference must fail");
        assert!(matches!(error, GemError::InvalidEvidence(_)));
    }

    #[test]
    fn rejects_empty_source_location() {
        let mut bundle = valid_bundle();
        bundle.observations[0]
            .locations
            .push(SourceLocation::default());
        let error = bundle
            .validate()
            .expect_err("empty location must be rejected");
        assert!(matches!(error, GemError::InvalidEvidence(_)));
    }

    #[test]
    fn rejects_custom_type_mismatch() {
        let mut bundle = valid_bundle();
        bundle.observations[0].observation_type = ObservationType::Custom;
        assert!(bundle.validate().is_err());

        bundle.observations[0].observation_type = ObservationType::RuleMatch;
        bundle.observations[0].custom_type = Some("extra".to_string());
        assert!(bundle.validate().is_err());
    }

    #[test]
    fn converts_inspection_report_to_validated_evidence_bundle() {
        let bytes = std::fs::read(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../fixtures/binaries/pe_x86_64.exe"
        ))
        .expect("read fixture");
        let report = inspect_bytes(&bytes, "pe_x86_64.exe", &InspectionOptions::default())
            .expect("inspect fixture");
        let bundle =
            evidence_from_inspection(&report, "gem-pe-1", None).expect("build evidence bundle");
        assert_eq!(bundle.schema_version, EVIDENCE_SCHEMA_VERSION);
        assert_eq!(bundle.analysis.sample_sha256, report.sha256);
        assert!(
            bundle
                .observations
                .iter()
                .any(|obs| obs.observation_type == ObservationType::Import)
        );
        assert!(
            bundle
                .observations
                .iter()
                .any(|obs| obs.observation_type == ObservationType::String)
        );
    }
}
