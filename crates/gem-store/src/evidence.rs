use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::str::FromStr;

use gem_core::{
    AnalysisEntity, ArtifactEntity, ArtifactKind, Confidence, EvidenceBundle, InspectionOptions,
    MatchPrecision, ObservationEntity, ObservationProvenance, ObservationRef, ObservationType,
    RelationshipEntity, RelationshipType, SampleMetadataHint, SourceKind, SourceLocation,
    SourceProvenance, VerificationStatus, evidence_from_inspection, is_valid_evidence_id,
    parse_evidence_json, sha256_hex,
};
use rusqlite::{OptionalExtension, Row, Transaction, params};
use serde_json::Value;

use crate::error::StoreError;
use crate::model::{
    ConfidenceCount, EvidenceImportOutcome, EvidenceVerificationSummary, ExportedAnalysis,
    ObservationFilter, SampleRecord, StatusCount, StoredAnalysis, StoredArtifact,
    StoredObservation, StoredRelationship,
};
use crate::paths::{resolve_storage_path, validate_sha256};
use crate::registry::{Registry, now_unix, read_source};

pub(crate) const SCHEMA_V2: &str = "
CREATE TABLE analyses (
    analysis_id          TEXT PRIMARY KEY NOT NULL CHECK (length(analysis_id) > 0),
    sample_sha256        TEXT NOT NULL REFERENCES samples(sha256) ON DELETE RESTRICT,
    schema_version       INTEGER NOT NULL CHECK (schema_version >= 1),
    source_kind          TEXT NOT NULL CHECK (source_kind IN ('builtin', 'tool', 'analyst', 'script')),
    source_name          TEXT NOT NULL CHECK (length(source_name) > 0),
    source_version       TEXT,
    analyst              TEXT,
    command_or_method    TEXT,
    configuration_json   TEXT NOT NULL,
    bundle_sha256        TEXT NOT NULL CHECK (length(bundle_sha256) = 64),
    bundle_size_bytes    INTEGER NOT NULL CHECK (bundle_size_bytes >= 0),
    bundle_original_path TEXT,
    created_at_unix      INTEGER CHECK (created_at_unix IS NULL OR created_at_unix >= 0),
    imported_at_unix     INTEGER NOT NULL CHECK (imported_at_unix >= 0),
    notes                TEXT
) STRICT;

CREATE INDEX idx_analyses_sample ON analyses(sample_sha256, analysis_id);

CREATE TABLE artifacts (
    analysis_id    TEXT NOT NULL REFERENCES analyses(analysis_id) ON DELETE RESTRICT,
    artifact_id    TEXT NOT NULL CHECK (length(artifact_id) > 0),
    sample_sha256  TEXT NOT NULL REFERENCES samples(sha256) ON DELETE RESTRICT,
    kind           TEXT NOT NULL CHECK (kind IN ('raw_inspection', 'tool_report', 'rule_set', 'export_file', 'carved_bytes', 'log', 'other')),
    label          TEXT NOT NULL CHECK (length(label) > 0),
    sha256         TEXT NOT NULL CHECK (length(sha256) = 64),
    size_bytes     INTEGER NOT NULL CHECK (size_bytes >= 0),
    media_type     TEXT,
    original_path  TEXT,
    notes          TEXT,
    sequence_index INTEGER NOT NULL CHECK (sequence_index >= 0),
    PRIMARY KEY (analysis_id, artifact_id)
) STRICT;

CREATE INDEX idx_artifacts_sample ON artifacts(sample_sha256, analysis_id, sequence_index);
CREATE INDEX idx_artifacts_sha256 ON artifacts(sha256);

CREATE TABLE observations (
    analysis_id         TEXT NOT NULL REFERENCES analyses(analysis_id) ON DELETE RESTRICT,
    observation_id      TEXT NOT NULL CHECK (length(observation_id) > 0),
    sample_sha256       TEXT NOT NULL REFERENCES samples(sha256) ON DELETE RESTRICT,
    observation_type    TEXT NOT NULL CHECK (observation_type IN (
        'format_metadata', 'section', 'segment', 'entry_point', 'library',
        'import', 'export', 'symbol', 'string', 'function', 'capability',
        'rule_match', 'diagnostic', 'runtime_event', 'analyst_note', 'custom'
    )),
    custom_type         TEXT,
    value               TEXT NOT NULL CHECK (length(value) > 0),
    raw_value           TEXT,
    normalized_value    TEXT,
    attributes_json     TEXT NOT NULL,
    confidence          TEXT NOT NULL CHECK (confidence IN ('verified', 'high', 'medium', 'low', 'uncertain')),
    verification_status TEXT NOT NULL CHECK (verification_status IN ('verified', 'observed', 'inferred', 'disputed', 'refuted', 'unverified')),
    limitations_json    TEXT NOT NULL,
    provenance_json     TEXT,
    sequence_index      INTEGER NOT NULL CHECK (sequence_index >= 0),
    PRIMARY KEY (analysis_id, observation_id)
) STRICT;

CREATE INDEX idx_observations_sample ON observations(sample_sha256, analysis_id, sequence_index);
CREATE INDEX idx_observations_type ON observations(sample_sha256, observation_type);
CREATE INDEX idx_observations_status ON observations(verification_status);

CREATE TABLE observation_locations (
    analysis_id     TEXT NOT NULL,
    observation_id  TEXT NOT NULL,
    location_index  INTEGER NOT NULL CHECK (location_index >= 0),
    file_offset     TEXT CHECK (file_offset IS NULL OR length(file_offset) = 16),
    virtual_address TEXT CHECK (virtual_address IS NULL OR length(virtual_address) = 16),
    rva             TEXT CHECK (rva IS NULL OR length(rva) = 16),
    size_bytes      TEXT CHECK (size_bytes IS NULL OR length(size_bytes) = 16),
    section_name    TEXT,
    function_name   TEXT,
    artifact_sha256 TEXT CHECK (artifact_sha256 IS NULL OR length(artifact_sha256) = 64),
    detail          TEXT,
    PRIMARY KEY (analysis_id, observation_id, location_index),
    FOREIGN KEY (analysis_id, observation_id) REFERENCES observations(analysis_id, observation_id) ON DELETE RESTRICT
) STRICT;

CREATE TABLE relationships (
    analysis_id           TEXT NOT NULL REFERENCES analyses(analysis_id) ON DELETE RESTRICT,
    relationship_id       TEXT NOT NULL CHECK (length(relationship_id) > 0),
    relationship_type     TEXT NOT NULL CHECK (relationship_type IN (
        'shared_feature', 'derived_from', 'corroborates', 'contradicts',
        'variant_candidate', 'contains_artifact', 'calls', 'references', 'custom'
    )),
    custom_type           TEXT,
    source_sample_sha256  TEXT NOT NULL REFERENCES samples(sha256) ON DELETE RESTRICT,
    target_sample_sha256  TEXT REFERENCES samples(sha256) ON DELETE RESTRICT,
    method                TEXT NOT NULL CHECK (length(method) > 0),
    match_precision       TEXT NOT NULL CHECK (match_precision IN ('exact', 'normalized', 'approximate', 'structural', 'manual')),
    missing_evidence_json TEXT NOT NULL,
    non_conclusions_json  TEXT NOT NULL,
    confidence            TEXT NOT NULL CHECK (confidence IN ('verified', 'high', 'medium', 'low', 'uncertain')),
    verification_status   TEXT NOT NULL CHECK (verification_status IN ('verified', 'observed', 'inferred', 'disputed', 'refuted', 'unverified')),
    notes                 TEXT,
    sequence_index        INTEGER NOT NULL CHECK (sequence_index >= 0),
    PRIMARY KEY (analysis_id, relationship_id)
) STRICT;

CREATE INDEX idx_relationships_source ON relationships(source_sample_sha256, analysis_id, sequence_index);
CREATE INDEX idx_relationships_target ON relationships(target_sample_sha256, analysis_id, sequence_index);

CREATE TABLE relationship_evidence (
    analysis_id        TEXT NOT NULL,
    relationship_id    TEXT NOT NULL,
    target_analysis_id TEXT NOT NULL,
    observation_id     TEXT NOT NULL,
    PRIMARY KEY (analysis_id, relationship_id, target_analysis_id, observation_id),
    FOREIGN KEY (analysis_id, relationship_id) REFERENCES relationships(analysis_id, relationship_id) ON DELETE RESTRICT,
    FOREIGN KEY (target_analysis_id, observation_id) REFERENCES observations(analysis_id, observation_id) ON DELETE RESTRICT
) STRICT;
";

impl Registry {
    pub fn ingest_evidence_file(
        &mut self,
        source: &Path,
        max_file_size: u64,
    ) -> Result<EvidenceImportOutcome, StoreError> {
        let bytes = read_source(source, max_file_size)?;
        let original_path = source.display().to_string();
        self.ingest_evidence_bytes(&bytes, Some(&original_path))
    }

    pub fn ingest_evidence_bytes(
        &mut self,
        bytes: &[u8],
        original_path: Option<&str>,
    ) -> Result<EvidenceImportOutcome, StoreError> {
        let bundle = parse_evidence_json(bytes)?;
        let bundle_sha256 = sha256_hex(bytes);
        let bundle_size_bytes = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        self.ingest_evidence_bundle(&bundle, &bundle_sha256, bundle_size_bytes, original_path)
    }

    pub fn ingest_evidence_bundle(
        &mut self,
        bundle: &EvidenceBundle,
        bundle_sha256: &str,
        bundle_size_bytes: u64,
        original_path: Option<&str>,
    ) -> Result<EvidenceImportOutcome, StoreError> {
        bundle.validate()?;
        validate_sha256(bundle_sha256)?;

        let imported_at_unix = now_unix();
        let configuration_json = serde_json::to_string(&bundle.analysis.source.configuration)
            .map_err(|error| StoreError::InvalidStoredJson {
                context: "analysis.source.configuration".to_string(),
                detail: error.to_string(),
            })?;
        let bundle_size_i64 =
            i64::try_from(bundle_size_bytes).map_err(|_| StoreError::InvalidIdentifier {
                value: bundle_size_bytes.to_string(),
                detail: "bundle size exceeds SQLite signed 64-bit integer range".to_string(),
            })?;

        let transaction = self.connection.transaction()?;

        if let Some(existing_bundle_sha256) = transaction
            .query_row(
                "SELECT bundle_sha256 FROM analyses WHERE analysis_id = ?1",
                params![&bundle.analysis.analysis_id],
                |row| row.get::<_, String>(0),
            )
            .optional()?
        {
            drop(transaction);
            return Err(StoreError::DuplicateAnalysis {
                analysis_id: bundle.analysis.analysis_id.clone(),
                existing_bundle_sha256,
                incoming_bundle_sha256: bundle_sha256.to_string(),
            });
        }

        let primary_sample = load_sample_in_tx(&transaction, &bundle.analysis.sample_sha256)?;
        if let Some(hint) = &bundle.sample {
            verify_sample_hint(&primary_sample, hint)?;
        }

        let mut checked_samples = BTreeSet::new();
        checked_samples.insert(bundle.analysis.sample_sha256.as_str());

        for artifact in &bundle.artifacts {
            let target_sample = artifact
                .sample_sha256
                .as_deref()
                .unwrap_or(&bundle.analysis.sample_sha256);
            if checked_samples.insert(target_sample) {
                load_sample_in_tx(&transaction, target_sample)?;
            }
        }
        for observation in &bundle.observations {
            let target_sample = observation
                .sample_sha256
                .as_deref()
                .unwrap_or(&bundle.analysis.sample_sha256);
            if checked_samples.insert(target_sample) {
                load_sample_in_tx(&transaction, target_sample)?;
            }
        }
        for relationship in &bundle.relationships {
            if checked_samples.insert(relationship.source_sample_sha256.as_str()) {
                load_sample_in_tx(&transaction, &relationship.source_sample_sha256)?;
            }
            if let Some(target) = &relationship.target_sample_sha256
                && checked_samples.insert(target.as_str())
            {
                load_sample_in_tx(&transaction, target)?;
            }
        }

        transaction.execute(
            "INSERT INTO analyses (
                analysis_id, sample_sha256, schema_version, source_kind, source_name,
                source_version, analyst, command_or_method, configuration_json,
                bundle_sha256, bundle_size_bytes, bundle_original_path,
                created_at_unix, imported_at_unix, notes
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)",
            params![
                bundle.analysis.analysis_id,
                bundle.analysis.sample_sha256,
                i64::from(bundle.schema_version),
                bundle.analysis.source.kind.as_str(),
                bundle.analysis.source.name,
                bundle.analysis.source.version,
                bundle.analysis.source.analyst,
                bundle.analysis.source.command_or_method,
                configuration_json,
                bundle_sha256,
                bundle_size_i64,
                original_path,
                bundle.analysis.created_at_unix,
                imported_at_unix,
                bundle.analysis.notes,
            ],
        )?;

        for (index, artifact) in bundle.artifacts.iter().enumerate() {
            let target_sample = artifact
                .sample_sha256
                .as_deref()
                .unwrap_or(&bundle.analysis.sample_sha256);
            let artifact_size_i64 =
                i64::try_from(artifact.size_bytes).map_err(|_| StoreError::InvalidIdentifier {
                    value: artifact.size_bytes.to_string(),
                    detail: "artifact size exceeds SQLite signed 64-bit integer range".to_string(),
                })?;
            let seq = i64::try_from(index).unwrap_or(i64::MAX);
            transaction.execute(
                "INSERT INTO artifacts (
                    analysis_id, artifact_id, sample_sha256, kind, label, sha256,
                    size_bytes, media_type, original_path, notes, sequence_index
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
                params![
                    bundle.analysis.analysis_id,
                    artifact.artifact_id,
                    target_sample,
                    artifact.kind.as_str(),
                    artifact.label,
                    artifact.sha256,
                    artifact_size_i64,
                    artifact.media_type,
                    artifact.original_path,
                    artifact.notes,
                    seq,
                ],
            )?;
        }

        for (index, observation) in bundle.observations.iter().enumerate() {
            let target_sample = observation
                .sample_sha256
                .as_deref()
                .unwrap_or(&bundle.analysis.sample_sha256);
            let attributes_json = serde_json::to_string(&observation.attributes).map_err(|e| {
                StoreError::InvalidStoredJson {
                    context: format!("observation {} attributes", observation.observation_id),
                    detail: e.to_string(),
                }
            })?;
            let limitations_json =
                serde_json::to_string(&observation.limitations).map_err(|e| {
                    StoreError::InvalidStoredJson {
                        context: format!("observation {} limitations", observation.observation_id),
                        detail: e.to_string(),
                    }
                })?;
            let provenance_json = observation
                .provenance
                .as_ref()
                .map(serde_json::to_string)
                .transpose()
                .map_err(|e| StoreError::InvalidStoredJson {
                    context: format!("observation {} provenance", observation.observation_id),
                    detail: e.to_string(),
                })?;
            let seq = i64::try_from(index).unwrap_or(i64::MAX);

            transaction.execute(
                "INSERT INTO observations (
                    analysis_id, observation_id, sample_sha256, observation_type, custom_type,
                    value, raw_value, normalized_value, attributes_json, confidence,
                    verification_status, limitations_json, provenance_json, sequence_index
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
                params![
                    bundle.analysis.analysis_id,
                    observation.observation_id,
                    target_sample,
                    observation.observation_type.as_str(),
                    observation.custom_type,
                    observation.value,
                    observation.raw_value,
                    observation.normalized_value,
                    attributes_json,
                    observation.confidence.as_str(),
                    observation.verification_status.as_str(),
                    limitations_json,
                    provenance_json,
                    seq,
                ],
            )?;

            for (loc_index, location) in observation.locations.iter().enumerate() {
                let loc_seq = i64::try_from(loc_index).unwrap_or(i64::MAX);
                transaction.execute(
                    "INSERT INTO observation_locations (
                        analysis_id, observation_id, location_index, file_offset,
                        virtual_address, rva, size_bytes, section_name, function_name,
                        artifact_sha256, detail
                     ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
                    params![
                        bundle.analysis.analysis_id,
                        observation.observation_id,
                        loc_seq,
                        location.file_offset.map(encode_u64_hex),
                        location.virtual_address.map(encode_u64_hex),
                        location.rva.map(encode_u64_hex),
                        location.size.map(encode_u64_hex),
                        location.section,
                        location.function,
                        location.artifact_sha256,
                        location.detail,
                    ],
                )?;
            }
        }

        for (index, relationship) in bundle.relationships.iter().enumerate() {
            let missing_evidence_json = serde_json::to_string(&relationship.missing_evidence)
                .map_err(|e| StoreError::InvalidStoredJson {
                    context: format!(
                        "relationship {} missing_evidence",
                        relationship.relationship_id
                    ),
                    detail: e.to_string(),
                })?;
            let non_conclusions_json = serde_json::to_string(&relationship.non_conclusions)
                .map_err(|e| StoreError::InvalidStoredJson {
                    context: format!(
                        "relationship {} non_conclusions",
                        relationship.relationship_id
                    ),
                    detail: e.to_string(),
                })?;
            let seq = i64::try_from(index).unwrap_or(i64::MAX);

            transaction.execute(
                "INSERT INTO relationships (
                    analysis_id, relationship_id, relationship_type, custom_type,
                    source_sample_sha256, target_sample_sha256, method, match_precision,
                    missing_evidence_json, non_conclusions_json, confidence,
                    verification_status, notes, sequence_index
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
                params![
                    bundle.analysis.analysis_id,
                    relationship.relationship_id,
                    relationship.relationship_type.as_str(),
                    relationship.custom_type,
                    relationship.source_sample_sha256,
                    relationship.target_sample_sha256,
                    relationship.method,
                    relationship.match_precision.as_str(),
                    missing_evidence_json,
                    non_conclusions_json,
                    relationship.confidence.as_str(),
                    relationship.verification_status.as_str(),
                    relationship.notes,
                    seq,
                ],
            )?;

            let mut seen_refs = BTreeSet::new();
            for reference in &relationship.supporting_observations {
                let target_analysis_id = reference
                    .analysis_id
                    .as_deref()
                    .unwrap_or(&bundle.analysis.analysis_id);
                if !seen_refs.insert((target_analysis_id, reference.observation_id.as_str())) {
                    continue;
                }
                if target_analysis_id != bundle.analysis.analysis_id {
                    let exists = transaction
                        .query_row(
                            "SELECT 1 FROM observations WHERE analysis_id = ?1 AND observation_id = ?2",
                            params![target_analysis_id, reference.observation_id],
                            |row| row.get::<_, i64>(0),
                        )
                        .optional()?;
                    if exists.is_none() {
                        drop(transaction);
                        return Err(StoreError::UnknownObservationRef {
                            analysis_id: target_analysis_id.to_string(),
                            observation_id: reference.observation_id.clone(),
                        });
                    }
                }
                transaction.execute(
                    "INSERT INTO relationship_evidence (
                        analysis_id, relationship_id, target_analysis_id, observation_id
                     ) VALUES (?1, ?2, ?3, ?4)",
                    params![
                        bundle.analysis.analysis_id,
                        relationship.relationship_id,
                        target_analysis_id,
                        reference.observation_id,
                    ],
                )?;
            }
        }

        transaction.commit()?;

        let analysis = self
            .get_analysis(&bundle.analysis.analysis_id)?
            .ok_or_else(|| StoreError::AnalysisNotFound {
                analysis_id: bundle.analysis.analysis_id.clone(),
            })?;
        Ok(EvidenceImportOutcome { analysis })
    }

    pub fn inspect_and_record_sample(
        &mut self,
        sha256: &str,
        analysis_id: &str,
        options: &InspectionOptions,
    ) -> Result<EvidenceImportOutcome, StoreError> {
        validate_sha256(sha256)?;
        validate_evidence_id(analysis_id)?;
        options.validate()?;

        let sample = self.find(sha256)?.ok_or_else(|| StoreError::NotFound {
            sha256: sha256.to_string(),
        })?;
        let verification = self.verify_record(&sample)?;
        if !verification.intact {
            return Err(StoreError::Integrity {
                sha256: sample.sha256.clone(),
                detail: verification.problems.join("; "),
            });
        }

        let stored_path = resolve_storage_path(&self.root, &sample.storage_path)?;
        let bytes = read_source(&stored_path, options.max_file_size)?;
        let actual_sha256 = sha256_hex(&bytes);
        if actual_sha256 != sample.sha256 {
            return Err(StoreError::Integrity {
                sha256: sample.sha256.clone(),
                detail: format!(
                    "sha256 mismatch while reading stored sample: recorded {}, found {actual_sha256}",
                    sample.sha256
                ),
            });
        }

        let report = gem_core::inspect_bytes(&bytes, &sample.storage_path, options)?;
        let report_json =
            serde_json::to_vec_pretty(&report).map_err(|e| StoreError::InvalidStoredJson {
                context: "inspection report".to_string(),
                detail: e.to_string(),
            })?;
        let report_sha256 = sha256_hex(&report_json);
        let report_artifact = ArtifactEntity {
            artifact_id: format!("{analysis_id}-inspection-report"),
            sample_sha256: Some(sample.sha256.clone()),
            kind: ArtifactKind::RawInspection,
            label: format!("gem-core inspection report ({})", sample.sha256),
            sha256: report_sha256,
            size_bytes: u64::try_from(report_json.len()).unwrap_or(u64::MAX),
            media_type: Some("application/json".to_string()),
            original_path: sample.original_path.clone(),
            notes: None,
        };

        let bundle = evidence_from_inspection(&report, analysis_id, Some(report_artifact))?;
        let bundle_json =
            serde_json::to_vec_pretty(&bundle).map_err(|e| StoreError::InvalidStoredJson {
                context: "generated evidence bundle".to_string(),
                detail: e.to_string(),
            })?;
        let bundle_sha256 = sha256_hex(&bundle_json);
        let bundle_size_bytes = u64::try_from(bundle_json.len()).unwrap_or(u64::MAX);

        self.ingest_evidence_bundle(&bundle, &bundle_sha256, bundle_size_bytes, None)
    }

    pub fn list_analyses(
        &self,
        sample_sha256: Option<&str>,
    ) -> Result<Vec<StoredAnalysis>, StoreError> {
        if let Some(sha) = sample_sha256 {
            self.require_sample(sha)?;
            let mut stmt = self.connection.prepare(
                "SELECT a.analysis_id, a.sample_sha256, a.schema_version, a.source_kind,
                        a.source_name, a.source_version, a.analyst, a.command_or_method,
                        a.configuration_json, a.bundle_sha256, a.bundle_size_bytes,
                        a.bundle_original_path, a.created_at_unix, a.imported_at_unix, a.notes,
                        (SELECT COUNT(*) FROM artifacts art WHERE art.analysis_id = a.analysis_id),
                        (SELECT COUNT(*) FROM observations obs WHERE obs.analysis_id = a.analysis_id),
                        (SELECT COUNT(*) FROM relationships rel WHERE rel.analysis_id = a.analysis_id)
                 FROM analyses a
                 WHERE a.sample_sha256 = ?1
                 ORDER BY a.analysis_id ASC",
            )?;
            let rows = stmt.query_map(params![sha], map_stored_analysis)?;
            collect_analysis_rows(rows)
        } else {
            let mut stmt = self.connection.prepare(
                "SELECT a.analysis_id, a.sample_sha256, a.schema_version, a.source_kind,
                        a.source_name, a.source_version, a.analyst, a.command_or_method,
                        a.configuration_json, a.bundle_sha256, a.bundle_size_bytes,
                        a.bundle_original_path, a.created_at_unix, a.imported_at_unix, a.notes,
                        (SELECT COUNT(*) FROM artifacts art WHERE art.analysis_id = a.analysis_id),
                        (SELECT COUNT(*) FROM observations obs WHERE obs.analysis_id = a.analysis_id),
                        (SELECT COUNT(*) FROM relationships rel WHERE rel.analysis_id = a.analysis_id)
                 FROM analyses a
                 ORDER BY a.analysis_id ASC",
            )?;
            let rows = stmt.query_map([], map_stored_analysis)?;
            collect_analysis_rows(rows)
        }
    }

    pub fn get_analysis(&self, analysis_id: &str) -> Result<Option<StoredAnalysis>, StoreError> {
        validate_evidence_id(analysis_id)?;
        let mut stmt = self.connection.prepare(
            "SELECT a.analysis_id, a.sample_sha256, a.schema_version, a.source_kind,
                    a.source_name, a.source_version, a.analyst, a.command_or_method,
                    a.configuration_json, a.bundle_sha256, a.bundle_size_bytes,
                    a.bundle_original_path, a.created_at_unix, a.imported_at_unix, a.notes,
                    (SELECT COUNT(*) FROM artifacts art WHERE art.analysis_id = a.analysis_id),
                    (SELECT COUNT(*) FROM observations obs WHERE obs.analysis_id = a.analysis_id),
                    (SELECT COUNT(*) FROM relationships rel WHERE rel.analysis_id = a.analysis_id)
             FROM analyses a
             WHERE a.analysis_id = ?1",
        )?;
        stmt.query_row(params![analysis_id], map_stored_analysis)
            .optional()?
            .transpose()
    }

    pub fn observations_by_sample(
        &self,
        sample_sha256: &str,
        filter: &ObservationFilter,
    ) -> Result<Vec<StoredObservation>, StoreError> {
        self.require_sample(sample_sha256)?;
        self.query_observations(Some(sample_sha256), None, filter)
    }

    pub fn observations_by_analysis(
        &self,
        analysis_id: &str,
        filter: &ObservationFilter,
    ) -> Result<Vec<StoredObservation>, StoreError> {
        self.require_analysis(analysis_id)?;
        self.query_observations(None, Some(analysis_id), filter)
    }

    pub fn artifacts_by_sample(
        &self,
        sample_sha256: &str,
    ) -> Result<Vec<StoredArtifact>, StoreError> {
        self.require_sample(sample_sha256)?;
        self.query_artifacts(Some(sample_sha256), None)
    }

    pub fn artifacts_by_analysis(
        &self,
        analysis_id: &str,
    ) -> Result<Vec<StoredArtifact>, StoreError> {
        self.require_analysis(analysis_id)?;
        self.query_artifacts(None, Some(analysis_id))
    }

    pub fn relationships_by_sample(
        &self,
        sample_sha256: &str,
    ) -> Result<Vec<StoredRelationship>, StoreError> {
        self.require_sample(sample_sha256)?;
        self.query_relationships(Some(sample_sha256), None)
    }

    pub fn relationships_by_analysis(
        &self,
        analysis_id: &str,
    ) -> Result<Vec<StoredRelationship>, StoreError> {
        self.require_analysis(analysis_id)?;
        self.query_relationships(None, Some(analysis_id))
    }

    pub fn export_analysis(&self, analysis_id: &str) -> Result<ExportedAnalysis, StoreError> {
        let analysis = self.require_analysis(analysis_id)?;
        let artifacts = self
            .query_artifacts(None, Some(analysis_id))?
            .into_iter()
            .map(|entry| entry.artifact)
            .collect();
        let observations = self
            .query_observations(None, Some(analysis_id), &ObservationFilter::default())?
            .into_iter()
            .map(|entry| entry.observation)
            .collect();
        let relationships = self
            .query_relationships(None, Some(analysis_id))?
            .into_iter()
            .map(|entry| entry.relationship)
            .collect();

        let bundle = EvidenceBundle {
            schema_version: analysis.schema_version,
            analysis: AnalysisEntity {
                analysis_id: analysis.analysis_id.clone(),
                sample_sha256: analysis.sample_sha256.clone(),
                source: analysis.source.clone(),
                created_at_unix: analysis.created_at_unix,
                notes: analysis.notes.clone(),
            },
            sample: None,
            artifacts,
            observations,
            relationships,
        };
        bundle.validate()?;

        Ok(ExportedAnalysis { analysis, bundle })
    }

    pub fn verification_summary(
        &self,
        sample_sha256: Option<&str>,
        analysis_id: Option<&str>,
    ) -> Result<EvidenceVerificationSummary, StoreError> {
        if let Some(sha) = sample_sha256 {
            self.require_sample(sha)?;
        }
        if let Some(id) = analysis_id {
            self.require_analysis(id)?;
        }

        let obs_filter = ObservationFilter::default();
        let observations = self.query_observations(sample_sha256, analysis_id, &obs_filter)?;
        let relationships = self.query_relationships(sample_sha256, analysis_id)?;

        let mut obs_status_counts: BTreeMap<VerificationStatus, u64> = BTreeMap::new();
        let mut obs_conf_counts: BTreeMap<Confidence, u64> = BTreeMap::new();
        for item in &observations {
            *obs_status_counts
                .entry(item.observation.verification_status)
                .or_insert(0) += 1;
            *obs_conf_counts
                .entry(item.observation.confidence)
                .or_insert(0) += 1;
        }

        let mut rel_status_counts: BTreeMap<VerificationStatus, u64> = BTreeMap::new();
        let mut rel_conf_counts: BTreeMap<Confidence, u64> = BTreeMap::new();
        for item in &relationships {
            *rel_status_counts
                .entry(item.relationship.verification_status)
                .or_insert(0) += 1;
            *rel_conf_counts
                .entry(item.relationship.confidence)
                .or_insert(0) += 1;
        }

        Ok(EvidenceVerificationSummary {
            sample_sha256: sample_sha256.map(str::to_string),
            analysis_id: analysis_id.map(str::to_string),
            total_observations: u64::try_from(observations.len()).unwrap_or(u64::MAX),
            total_relationships: u64::try_from(relationships.len()).unwrap_or(u64::MAX),
            observations_by_status: obs_status_counts
                .into_iter()
                .map(|(status, count)| StatusCount { status, count })
                .collect(),
            observations_by_confidence: obs_conf_counts
                .into_iter()
                .map(|(confidence, count)| ConfidenceCount { confidence, count })
                .collect(),
            relationships_by_status: rel_status_counts
                .into_iter()
                .map(|(status, count)| StatusCount { status, count })
                .collect(),
            relationships_by_confidence: rel_conf_counts
                .into_iter()
                .map(|(confidence, count)| ConfidenceCount { confidence, count })
                .collect(),
        })
    }

    pub(crate) fn require_sample(&self, sha256: &str) -> Result<SampleRecord, StoreError> {
        self.find(sha256)?.ok_or_else(|| StoreError::NotFound {
            sha256: sha256.to_string(),
        })
    }

    pub(crate) fn require_analysis(&self, analysis_id: &str) -> Result<StoredAnalysis, StoreError> {
        self.get_analysis(analysis_id)?
            .ok_or_else(|| StoreError::AnalysisNotFound {
                analysis_id: analysis_id.to_string(),
            })
    }

    pub(crate) fn query_observations(
        &self,
        sample_sha256: Option<&str>,
        analysis_id: Option<&str>,
        filter: &ObservationFilter,
    ) -> Result<Vec<StoredObservation>, StoreError> {
        let obs_type = filter.observation_type.map(|t| t.as_str().to_string());
        let status = filter.verification_status.map(|s| s.as_str().to_string());
        let confidence = filter.confidence.map(|c| c.as_str().to_string());

        let mut locations_stmt = self.connection.prepare(
            "SELECT l.analysis_id, l.observation_id, l.file_offset, l.virtual_address, l.rva,
                    l.size_bytes, l.section_name, l.function_name, l.artifact_sha256, l.detail
             FROM observation_locations l
             INNER JOIN observations o
                ON o.analysis_id = l.analysis_id AND o.observation_id = l.observation_id
             WHERE (?1 IS NULL OR o.sample_sha256 = ?1)
               AND (?2 IS NULL OR o.analysis_id = ?2)
               AND (?3 IS NULL OR o.observation_type = ?3)
               AND (?4 IS NULL OR o.verification_status = ?4)
               AND (?5 IS NULL OR o.confidence = ?5)
             ORDER BY l.analysis_id ASC, l.observation_id ASC, l.location_index ASC",
        )?;
        let loc_rows = locations_stmt.query_map(
            params![sample_sha256, analysis_id, obs_type, status, confidence],
            |row| {
                let a_id: String = row.get(0)?;
                let o_id: String = row.get(1)?;
                let file_offset = decode_opt_u64_hex(row.get(2)?, 2)?;
                let virtual_address = decode_opt_u64_hex(row.get(3)?, 3)?;
                let rva = decode_opt_u64_hex(row.get(4)?, 4)?;
                let size = decode_opt_u64_hex(row.get(5)?, 5)?;
                Ok((
                    (a_id, o_id),
                    SourceLocation {
                        file_offset,
                        virtual_address,
                        rva,
                        size,
                        section: row.get(6)?,
                        function: row.get(7)?,
                        artifact_sha256: row.get(8)?,
                        detail: row.get(9)?,
                    },
                ))
            },
        )?;
        let mut locations_map: BTreeMap<(String, String), Vec<SourceLocation>> = BTreeMap::new();
        for item in loc_rows {
            let (key, location) = item?;
            locations_map.entry(key).or_default().push(location);
        }

        let mut stmt = self.connection.prepare(
            "SELECT o.analysis_id, o.observation_id, o.sample_sha256, o.observation_type,
                    o.custom_type, o.value, o.raw_value, o.normalized_value,
                    o.attributes_json, o.confidence, o.verification_status,
                    o.limitations_json, o.provenance_json,
                    a.source_kind, a.source_name, a.source_version, a.analyst,
                    a.command_or_method, a.configuration_json,
                    a.bundle_sha256, a.imported_at_unix
             FROM observations o
             INNER JOIN analyses a ON a.analysis_id = o.analysis_id
             WHERE (?1 IS NULL OR o.sample_sha256 = ?1)
               AND (?2 IS NULL OR o.analysis_id = ?2)
               AND (?3 IS NULL OR o.observation_type = ?3)
               AND (?4 IS NULL OR o.verification_status = ?4)
               AND (?5 IS NULL OR o.confidence = ?5)
             ORDER BY o.analysis_id ASC, o.sequence_index ASC, o.observation_id ASC",
        )?;

        let rows = stmt.query_map(
            params![sample_sha256, analysis_id, obs_type, status, confidence],
            |row| {
                let analysis_id: String = row.get(0)?;
                let observation_id: String = row.get(1)?;
                let sample_sha256: String = row.get(2)?;
                let observation_type_raw: String = row.get(3)?;
                let custom_type: Option<String> = row.get(4)?;
                let value: String = row.get(5)?;
                let raw_value: Option<String> = row.get(6)?;
                let normalized_value: Option<String> = row.get(7)?;
                let attributes_json: String = row.get(8)?;
                let confidence_raw: String = row.get(9)?;
                let status_raw: String = row.get(10)?;
                let limitations_json: String = row.get(11)?;
                let provenance_json: Option<String> = row.get(12)?;
                let source_kind_raw: String = row.get(13)?;
                let source_name: String = row.get(14)?;
                let source_version: Option<String> = row.get(15)?;
                let analyst: Option<String> = row.get(16)?;
                let command_or_method: Option<String> = row.get(17)?;
                let configuration_json: String = row.get(18)?;
                let bundle_sha256: String = row.get(19)?;
                let imported_at_unix: i64 = row.get(20)?;

                Ok((
                    analysis_id,
                    observation_id,
                    sample_sha256,
                    observation_type_raw,
                    custom_type,
                    value,
                    raw_value,
                    normalized_value,
                    attributes_json,
                    confidence_raw,
                    status_raw,
                    limitations_json,
                    provenance_json,
                    source_kind_raw,
                    source_name,
                    source_version,
                    analyst,
                    command_or_method,
                    configuration_json,
                    bundle_sha256,
                    imported_at_unix,
                ))
            },
        )?;

        let mut results = Vec::new();
        for row_result in rows {
            let (
                a_id,
                obs_id,
                s_sha,
                obs_type_raw,
                custom_type,
                value,
                raw_value,
                normalized_value,
                attributes_json,
                confidence_raw,
                status_raw,
                limitations_json,
                provenance_json,
                source_kind_raw,
                source_name,
                source_version,
                analyst,
                command_or_method,
                configuration_json,
                bundle_sha256,
                imported_at_unix,
            ) = row_result?;

            let observation_type = ObservationType::from_str(&obs_type_raw)?;
            let confidence = Confidence::from_str(&confidence_raw)?;
            let verification_status = VerificationStatus::from_str(&status_raw)?;
            let attributes: BTreeMap<String, Value> =
                parse_json_str(&attributes_json, "observations.attributes_json")?;
            let limitations: Vec<String> =
                parse_json_str(&limitations_json, "observations.limitations_json")?;
            let provenance: Option<ObservationProvenance> = provenance_json
                .as_deref()
                .map(|raw| parse_json_str(raw, "observations.provenance_json"))
                .transpose()?;
            let source = build_source_provenance(
                &source_kind_raw,
                source_name,
                source_version,
                analyst,
                command_or_method,
                &configuration_json,
            )?;

            let locations = locations_map
                .remove(&(a_id.clone(), obs_id.clone()))
                .unwrap_or_default();

            results.push(StoredObservation {
                analysis_id: a_id,
                sample_sha256: s_sha,
                observation: ObservationEntity {
                    observation_id: obs_id,
                    sample_sha256: None,
                    observation_type,
                    custom_type,
                    value,
                    raw_value,
                    normalized_value,
                    attributes,
                    locations,
                    confidence,
                    verification_status,
                    limitations,
                    provenance,
                },
                source,
                bundle_sha256,
                imported_at_unix,
            });
        }

        Ok(results)
    }

    fn query_artifacts(
        &self,
        sample_sha256: Option<&str>,
        analysis_id: Option<&str>,
    ) -> Result<Vec<StoredArtifact>, StoreError> {
        let mut stmt = self.connection.prepare(
            "SELECT art.analysis_id, art.artifact_id, art.sample_sha256, art.kind, art.label,
                    art.sha256, art.size_bytes, art.media_type, art.original_path, art.notes,
                    a.source_kind, a.source_name, a.source_version, a.analyst,
                    a.command_or_method, a.configuration_json,
                    a.bundle_sha256, a.imported_at_unix
             FROM artifacts art
             INNER JOIN analyses a ON a.analysis_id = art.analysis_id
             WHERE (?1 IS NULL OR art.sample_sha256 = ?1)
               AND (?2 IS NULL OR art.analysis_id = ?2)
             ORDER BY art.analysis_id ASC, art.sequence_index ASC, art.artifact_id ASC",
        )?;

        let rows = stmt.query_map(params![sample_sha256, analysis_id], |row| {
            let size_bytes_i64: i64 = row.get(6)?;
            let size_bytes = u64::try_from(size_bytes_i64)
                .map_err(|_| rusqlite::Error::IntegralValueOutOfRange(6, size_bytes_i64))?;
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, String>(4)?,
                row.get::<_, String>(5)?,
                size_bytes,
                row.get::<_, Option<String>>(7)?,
                row.get::<_, Option<String>>(8)?,
                row.get::<_, Option<String>>(9)?,
                row.get::<_, String>(10)?,
                row.get::<_, String>(11)?,
                row.get::<_, Option<String>>(12)?,
                row.get::<_, Option<String>>(13)?,
                row.get::<_, Option<String>>(14)?,
                row.get::<_, String>(15)?,
                row.get::<_, String>(16)?,
                row.get::<_, i64>(17)?,
            ))
        })?;

        let mut results = Vec::new();
        for row_result in rows {
            let (
                a_id,
                artifact_id,
                s_sha,
                kind_raw,
                label,
                sha256,
                size_bytes,
                media_type,
                original_path,
                notes,
                source_kind_raw,
                source_name,
                source_version,
                analyst,
                command_or_method,
                configuration_json,
                bundle_sha256,
                imported_at_unix,
            ) = row_result?;
            let kind = ArtifactKind::from_str(&kind_raw)?;
            let source = build_source_provenance(
                &source_kind_raw,
                source_name,
                source_version,
                analyst,
                command_or_method,
                &configuration_json,
            )?;
            results.push(StoredArtifact {
                analysis_id: a_id,
                sample_sha256: s_sha.clone(),
                artifact: ArtifactEntity {
                    artifact_id,
                    sample_sha256: Some(s_sha),
                    kind,
                    label,
                    sha256,
                    size_bytes,
                    media_type,
                    original_path,
                    notes,
                },
                source,
                bundle_sha256,
                imported_at_unix,
            });
        }

        Ok(results)
    }

    fn query_relationships(
        &self,
        sample_sha256: Option<&str>,
        analysis_id: Option<&str>,
    ) -> Result<Vec<StoredRelationship>, StoreError> {
        let mut ev_stmt = self.connection.prepare(
            "SELECT re.analysis_id, re.relationship_id, re.target_analysis_id, re.observation_id
             FROM relationship_evidence re
             INNER JOIN relationships r
                ON r.analysis_id = re.analysis_id AND r.relationship_id = re.relationship_id
             WHERE (?1 IS NULL OR r.source_sample_sha256 = ?1 OR r.target_sample_sha256 = ?1)
               AND (?2 IS NULL OR r.analysis_id = ?2)
             ORDER BY re.analysis_id ASC, re.relationship_id ASC,
                      re.target_analysis_id ASC, re.observation_id ASC",
        )?;
        let ev_rows = ev_stmt.query_map(params![sample_sha256, analysis_id], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                ObservationRef {
                    analysis_id: Some(row.get::<_, String>(2)?),
                    observation_id: row.get::<_, String>(3)?,
                },
            ))
        })?;
        let mut evidence_map: BTreeMap<(String, String), Vec<ObservationRef>> = BTreeMap::new();
        for item in ev_rows {
            let (a_id, rel_id, reference) = item?;
            evidence_map
                .entry((a_id, rel_id))
                .or_default()
                .push(reference);
        }

        let mut stmt = self.connection.prepare(
            "SELECT r.analysis_id, r.relationship_id, r.relationship_type, r.custom_type,
                    r.source_sample_sha256, r.target_sample_sha256, r.method, r.match_precision,
                    r.missing_evidence_json, r.non_conclusions_json, r.confidence,
                    r.verification_status, r.notes,
                    a.source_kind, a.source_name, a.source_version, a.analyst,
                    a.command_or_method, a.configuration_json,
                    a.bundle_sha256, a.imported_at_unix
             FROM relationships r
             INNER JOIN analyses a ON a.analysis_id = r.analysis_id
             WHERE (?1 IS NULL OR r.source_sample_sha256 = ?1 OR r.target_sample_sha256 = ?1)
               AND (?2 IS NULL OR r.analysis_id = ?2)
             ORDER BY r.analysis_id ASC, r.sequence_index ASC, r.relationship_id ASC",
        )?;

        let rows = stmt.query_map(params![sample_sha256, analysis_id], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, Option<String>>(3)?,
                row.get::<_, String>(4)?,
                row.get::<_, Option<String>>(5)?,
                row.get::<_, String>(6)?,
                row.get::<_, String>(7)?,
                row.get::<_, String>(8)?,
                row.get::<_, String>(9)?,
                row.get::<_, String>(10)?,
                row.get::<_, String>(11)?,
                row.get::<_, Option<String>>(12)?,
                row.get::<_, String>(13)?,
                row.get::<_, String>(14)?,
                row.get::<_, Option<String>>(15)?,
                row.get::<_, Option<String>>(16)?,
                row.get::<_, Option<String>>(17)?,
                row.get::<_, String>(18)?,
                row.get::<_, String>(19)?,
                row.get::<_, i64>(20)?,
            ))
        })?;

        let mut results = Vec::new();
        for row_result in rows {
            let (
                a_id,
                relationship_id,
                rel_type_raw,
                custom_type,
                source_sample_sha256,
                target_sample_sha256,
                method,
                precision_raw,
                missing_evidence_json,
                non_conclusions_json,
                confidence_raw,
                status_raw,
                notes,
                source_kind_raw,
                source_name,
                source_version,
                analyst,
                command_or_method,
                configuration_json,
                bundle_sha256,
                imported_at_unix,
            ) = row_result?;
            let relationship_type = RelationshipType::from_str(&rel_type_raw)?;
            let match_precision = MatchPrecision::from_str(&precision_raw)?;
            let confidence = Confidence::from_str(&confidence_raw)?;
            let verification_status = VerificationStatus::from_str(&status_raw)?;
            let missing_evidence: Vec<String> = parse_json_str(
                &missing_evidence_json,
                "relationships.missing_evidence_json",
            )?;
            let non_conclusions: Vec<String> =
                parse_json_str(&non_conclusions_json, "relationships.non_conclusions_json")?;
            let source = build_source_provenance(
                &source_kind_raw,
                source_name,
                source_version,
                analyst,
                command_or_method,
                &configuration_json,
            )?;
            let supporting_observations = evidence_map
                .remove(&(a_id.clone(), relationship_id.clone()))
                .unwrap_or_default();

            results.push(StoredRelationship {
                analysis_id: a_id,
                relationship: RelationshipEntity {
                    relationship_id,
                    relationship_type,
                    custom_type,
                    source_sample_sha256,
                    target_sample_sha256,
                    method,
                    match_precision,
                    supporting_observations,
                    missing_evidence,
                    non_conclusions,
                    confidence,
                    verification_status,
                    notes,
                },
                source,
                bundle_sha256,
                imported_at_unix,
            });
        }

        Ok(results)
    }
}

fn validate_evidence_id(value: &str) -> Result<(), StoreError> {
    if is_valid_evidence_id(value) {
        Ok(())
    } else {
        Err(StoreError::InvalidIdentifier {
            value: value.to_string(),
            detail: "expected 1..=128 ASCII identifier characters [A-Za-z0-9._:-]".to_string(),
        })
    }
}

fn load_sample_in_tx(
    transaction: &Transaction<'_>,
    sha256: &str,
) -> Result<SampleRecord, StoreError> {
    transaction
        .query_row(
            "SELECT sha256, size_bytes, format, architecture, bits, endianness,
                    storage_path, original_path, imported_at_unix
             FROM samples
             WHERE sha256 = ?1",
            params![sha256],
            crate::registry::map_sample,
        )
        .optional()?
        .ok_or_else(|| StoreError::NotFound {
            sha256: sha256.to_string(),
        })
}

fn verify_sample_hint(sample: &SampleRecord, hint: &SampleMetadataHint) -> Result<(), StoreError> {
    if let Some(expected_size) = hint.size_bytes
        && expected_size != sample.size_bytes
    {
        return Err(StoreError::SampleMetadataMismatch {
            sha256: sample.sha256.clone(),
            detail: format!(
                "size_bytes mismatch: bundle specifies {expected_size}, registry records {}",
                sample.size_bytes
            ),
        });
    }
    if let Some(expected_format) = hint.format
        && expected_format.as_str() != sample.format
    {
        return Err(StoreError::SampleMetadataMismatch {
            sha256: sample.sha256.clone(),
            detail: format!(
                "format mismatch: bundle specifies {}, registry records {}",
                expected_format.as_str(),
                sample.format
            ),
        });
    }
    if let Some(expected_arch) = &hint.architecture
        && sample.architecture.as_deref() != Some(expected_arch.as_str())
    {
        return Err(StoreError::SampleMetadataMismatch {
            sha256: sample.sha256.clone(),
            detail: format!(
                "architecture mismatch: bundle specifies {:?}, registry records {:?}",
                expected_arch, sample.architecture
            ),
        });
    }
    Ok(())
}

fn map_stored_analysis(row: &Row<'_>) -> rusqlite::Result<Result<StoredAnalysis, StoreError>> {
    let schema_version_i64: i64 = row.get(2)?;
    let schema_version = u32::try_from(schema_version_i64)
        .map_err(|_| rusqlite::Error::IntegralValueOutOfRange(2, schema_version_i64))?;
    let source_kind_raw: String = row.get(3)?;
    let source_name: String = row.get(4)?;
    let source_version: Option<String> = row.get(5)?;
    let analyst: Option<String> = row.get(6)?;
    let command_or_method: Option<String> = row.get(7)?;
    let configuration_json: String = row.get(8)?;
    let bundle_size_i64: i64 = row.get(10)?;
    let bundle_size_bytes = u64::try_from(bundle_size_i64)
        .map_err(|_| rusqlite::Error::IntegralValueOutOfRange(10, bundle_size_i64))?;
    let artifact_count_i64: i64 = row.get(15)?;
    let observation_count_i64: i64 = row.get(16)?;
    let relationship_count_i64: i64 = row.get(17)?;

    let analysis_id: String = row.get(0)?;
    let sample_sha256: String = row.get(1)?;
    let bundle_sha256: String = row.get(9)?;
    let bundle_original_path: Option<String> = row.get(11)?;
    let created_at_unix: Option<i64> = row.get(12)?;
    let imported_at_unix: i64 = row.get(13)?;
    let notes: Option<String> = row.get(14)?;

    Ok((|| {
        let source = build_source_provenance(
            &source_kind_raw,
            source_name,
            source_version,
            analyst,
            command_or_method,
            &configuration_json,
        )?;
        Ok(StoredAnalysis {
            analysis_id,
            sample_sha256,
            schema_version,
            source,
            bundle_sha256,
            bundle_size_bytes,
            bundle_original_path,
            created_at_unix,
            imported_at_unix,
            notes,
            artifact_count: u64::try_from(artifact_count_i64).unwrap_or(0),
            observation_count: u64::try_from(observation_count_i64).unwrap_or(0),
            relationship_count: u64::try_from(relationship_count_i64).unwrap_or(0),
        })
    })())
}

fn collect_analysis_rows<F>(
    rows: rusqlite::MappedRows<'_, F>,
) -> Result<Vec<StoredAnalysis>, StoreError>
where
    F: FnMut(&Row<'_>) -> rusqlite::Result<Result<StoredAnalysis, StoreError>>,
{
    let mut results = Vec::new();
    for row in rows {
        results.push(row??);
    }
    Ok(results)
}

fn build_source_provenance(
    source_kind_raw: &str,
    name: String,
    version: Option<String>,
    analyst: Option<String>,
    command_or_method: Option<String>,
    configuration_json: &str,
) -> Result<SourceProvenance, StoreError> {
    let kind = SourceKind::from_str(source_kind_raw)?;
    let configuration: BTreeMap<String, Value> =
        parse_json_str(configuration_json, "analyses.configuration_json")?;
    Ok(SourceProvenance {
        kind,
        name,
        version,
        analyst,
        command_or_method,
        configuration,
    })
}

fn parse_json_str<T: serde::de::DeserializeOwned>(
    raw: &str,
    context: &str,
) -> Result<T, StoreError> {
    serde_json::from_str(raw).map_err(|error| StoreError::InvalidStoredJson {
        context: context.to_string(),
        detail: error.to_string(),
    })
}

fn encode_u64_hex(value: u64) -> String {
    format!("{value:016x}")
}

fn decode_opt_u64_hex(raw: Option<String>, column: usize) -> rusqlite::Result<Option<u64>> {
    match raw {
        Some(hex) => u64::from_str_radix(&hex, 16).map(Some).map_err(|error| {
            rusqlite::Error::FromSqlConversionFailure(
                column,
                rusqlite::types::Type::Text,
                Box::new(error),
            )
        }),
        None => Ok(None),
    }
}
