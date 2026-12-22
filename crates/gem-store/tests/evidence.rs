#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use gem_core::{
    Confidence, EVIDENCE_SCHEMA_VERSION, GemError, InspectionOptions, ObservationType,
    VerificationStatus,
};
use gem_store::{
    DATABASE_FILENAME, DB_SCHEMA_VERSION, DEFAULT_MAX_EVIDENCE_FILE_SIZE, ObservationFilter,
    Registry, StoreError,
};
use rusqlite::Connection;
use serde_json::json;

static COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(label: &str) -> Self {
        let counter = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "gem-store-ev-{label}-{}-{counter}",
            std::process::id()
        ));
        fs::create_dir_all(&path).expect("create temporary directory");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures/binaries")
        .join(name)
}

fn options() -> InspectionOptions {
    InspectionOptions {
        include_strings: false,
        ..InspectionOptions::default()
    }
}

fn open() -> (TempDir, Registry) {
    let directory = TempDir::new("evidence");
    let registry = Registry::open(directory.path()).expect("open registry");
    (directory, registry)
}

#[test]
fn ingests_retrieves_and_exports_evidence_deterministically() {
    let (directory, mut registry) = open();
    let pe = registry
        .import_file(&fixture("pe_x86_64.exe"), &options())
        .expect("import pe")
        .sample;
    let elf = registry
        .import_file(&fixture("elf_x86_64_executable"), &options())
        .expect("import elf")
        .sample;

    let artifact_sha = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let payload = json!({
        "schema_version": EVIDENCE_SCHEMA_VERSION,
        "analysis": {
            "analysis_id": "yara-scan-01",
            "sample_sha256": pe.sha256,
            "source": {
                "kind": "tool",
                "name": "yara",
                "version": "4.5.0",
                "analyst": "researcher-1",
                "command_or_method": "yara -s rules.yar sample",
                "configuration": {
                    "fast_scan": false,
                    "ruleset": "baseline.yar"
                }
            },
            "created_at_unix": 1796192000,
            "notes": "initial static scan"
        },
        "sample": {
            "size_bytes": pe.size_bytes,
            "format": "pe",
            "architecture": "x86_64"
        },
        "artifacts": [
            {
                "artifact_id": "yara-raw-json",
                "kind": "tool_report",
                "label": "yara-output.json",
                "sha256": artifact_sha,
                "size_bytes": 512,
                "media_type": "application/json",
                "original_path": "/scans/yara-output.json"
            }
        ],
        "observations": [
            {
                "observation_id": "obs-rule-1",
                "observation_type": "rule_match",
                "value": "FixtureMarker",
                "raw_value": "FixtureMarker",
                "normalized_value": "fixturemarker",
                "attributes": {
                    "namespace": "test",
                    "tags": ["harmless"]
                },
                "locations": [
                    {
                        "file_offset": 1024,
                        "virtual_address": 18446603336221196288_u64,
                        "size": 16,
                        "section": ".rdata",
                        "artifact_sha256": artifact_sha,
                        "detail": "matched ASCII marker"
                    }
                ],
                "confidence": "high",
                "verification_status": "observed",
                "limitations": ["rule matches string only"],
                "provenance": {
                    "rule_id": "GEM-TEST-001",
                    "rule_name": "FixtureMarker"
                }
            },
            {
                "observation_id": "obs-note-1",
                "observation_type": "analyst_note",
                "value": "Marker also seen in ELF fixture",
                "confidence": "medium",
                "verification_status": "inferred"
            }
        ],
        "relationships": [
            {
                "relationship_id": "rel-shared-marker",
                "relationship_type": "shared_feature",
                "source_sample_sha256": pe.sha256,
                "target_sample_sha256": elf.sha256,
                "method": "exact_marker_comparison",
                "match_precision": "exact",
                "supporting_observations": [
                    { "observation_id": "obs-rule-1" }
                ],
                "missing_evidence": ["no code-flow comparison performed"],
                "non_conclusions": ["shared marker string does not prove common authorship"],
                "confidence": "medium",
                "verification_status": "inferred",
                "notes": "investigative lead only"
            }
        ]
    });

    let evidence_path = directory.path().join("evidence.json");
    let raw_bytes = serde_json::to_vec_pretty(&payload).expect("serialize payload");
    let expected_bundle_sha = gem_core::sha256_hex(&raw_bytes);
    fs::write(&evidence_path, &raw_bytes).expect("write evidence file");

    let outcome = registry
        .ingest_evidence_file(&evidence_path, DEFAULT_MAX_EVIDENCE_FILE_SIZE)
        .expect("ingest evidence");
    assert_eq!(outcome.analysis.analysis_id, "yara-scan-01");
    assert_eq!(outcome.analysis.bundle_sha256, expected_bundle_sha);
    assert_eq!(
        outcome.analysis.bundle_size_bytes,
        u64::try_from(raw_bytes.len()).expect("len")
    );
    assert_eq!(outcome.analysis.artifact_count, 1);
    assert_eq!(outcome.analysis.observation_count, 2);
    assert_eq!(outcome.analysis.relationship_count, 1);
    assert_eq!(outcome.analysis.source.name, "yara");
    assert_eq!(
        outcome.analysis.source.analyst.as_deref(),
        Some("researcher-1")
    );

    let by_sample = registry
        .observations_by_sample(&pe.sha256, &ObservationFilter::default())
        .expect("observations by sample");
    assert_eq!(by_sample.len(), 2);
    assert_eq!(
        by_sample[0].observation.locations[0].virtual_address,
        Some(18446603336221196288_u64)
    );
    assert_eq!(by_sample[0].source.name, "yara");
    assert_eq!(by_sample[0].bundle_sha256, expected_bundle_sha);

    let filtered = registry
        .observations_by_analysis(
            "yara-scan-01",
            &ObservationFilter {
                observation_type: Some(ObservationType::RuleMatch),
                verification_status: Some(VerificationStatus::Observed),
                confidence: Some(Confidence::High),
            },
        )
        .expect("filtered observations");
    assert_eq!(filtered.len(), 1);
    assert_eq!(filtered[0].observation.observation_id, "obs-rule-1");

    let artifacts = registry
        .artifacts_by_sample(&pe.sha256)
        .expect("artifacts by sample");
    assert_eq!(artifacts.len(), 1);
    assert_eq!(artifacts[0].artifact.sha256, artifact_sha);

    let relationships = registry
        .relationships_by_sample(&elf.sha256)
        .expect("relationships by target sample");
    assert_eq!(relationships.len(), 1);
    assert_eq!(
        relationships[0].relationship.supporting_observations[0]
            .analysis_id
            .as_deref(),
        Some("yara-scan-01")
    );

    let summary = registry
        .verification_summary(Some(&pe.sha256), None)
        .expect("verification summary");
    assert_eq!(summary.total_observations, 2);
    assert_eq!(summary.total_relationships, 1);

    let first_export = serde_json::to_string_pretty(
        &registry
            .export_analysis("yara-scan-01")
            .expect("export 1")
            .bundle,
    )
    .expect("json 1");
    let second_export = serde_json::to_string_pretty(
        &registry
            .export_analysis("yara-scan-01")
            .expect("export 2")
            .bundle,
    )
    .expect("json 2");
    assert_eq!(first_export, second_export);
}

#[test]
fn rejects_unsupported_schema_unknown_sample_and_duplicate_analysis() {
    let (_directory, mut registry) = open();
    let pe = registry
        .import_file(&fixture("pe_x86_64.exe"), &options())
        .expect("import pe")
        .sample;

    let future = br#"{"schema_version":42,"analysis":{}}"#;
    let err = registry
        .ingest_evidence_bytes(future, None)
        .expect_err("must reject schema 42");
    assert!(matches!(
        err,
        StoreError::Inspection(GemError::UnsupportedEvidenceSchema {
            found: 42,
            supported: 1
        })
    ));

    let unknown_sha = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    let unknown_sample_payload = serde_json::to_vec(&json!({
        "schema_version": 1,
        "analysis": {
            "analysis_id": "a-unknown",
            "sample_sha256": unknown_sha,
            "source": { "kind": "tool", "name": "test" }
        }
    }))
    .expect("json");
    let err = registry
        .ingest_evidence_bytes(&unknown_sample_payload, None)
        .expect_err("must reject unknown sample");
    assert!(matches!(err, StoreError::NotFound { .. }));

    let mismatch_payload = serde_json::to_vec(&json!({
        "schema_version": 1,
        "analysis": {
            "analysis_id": "a-mismatch",
            "sample_sha256": pe.sha256,
            "source": { "kind": "tool", "name": "test" }
        },
        "sample": {
            "size_bytes": 999999
        }
    }))
    .expect("json");
    let err = registry
        .ingest_evidence_bytes(&mismatch_payload, None)
        .expect_err("must reject mismatched sample hint");
    assert!(matches!(err, StoreError::SampleMetadataMismatch { .. }));

    let valid_payload = serde_json::to_vec(&json!({
        "schema_version": 1,
        "analysis": {
            "analysis_id": "a-once",
            "sample_sha256": pe.sha256,
            "source": { "kind": "tool", "name": "test" }
        },
        "observations": [
            {
                "observation_id": "o1",
                "observation_type": "string",
                "value": "hello",
                "confidence": "high",
                "verification_status": "observed"
            }
        ]
    }))
    .expect("json");
    registry
        .ingest_evidence_bytes(&valid_payload, None)
        .expect("first import succeeds");

    let modified_payload = serde_json::to_vec(&json!({
        "schema_version": 1,
        "analysis": {
            "analysis_id": "a-once",
            "sample_sha256": pe.sha256,
            "source": { "kind": "tool", "name": "test-modified" }
        }
    }))
    .expect("json");
    let err = registry
        .ingest_evidence_bytes(&modified_payload, None)
        .expect_err("duplicate analysis must never overwrite");
    assert!(matches!(err, StoreError::DuplicateAnalysis { .. }));

    let obs = registry
        .observations_by_analysis("a-once", &ObservationFilter::default())
        .expect("original observations intact");
    assert_eq!(obs.len(), 1);
    assert_eq!(obs[0].source.name, "test");
}

#[test]
fn rolls_back_transaction_when_cross_analysis_observation_ref_is_missing() {
    let (_directory, mut registry) = open();
    let pe = registry
        .import_file(&fixture("pe_x86_64.exe"), &options())
        .expect("import pe")
        .sample;

    let payload = serde_json::to_vec(&json!({
        "schema_version": 1,
        "analysis": {
            "analysis_id": "a-broken-ref",
            "sample_sha256": pe.sha256,
            "source": { "kind": "analyst", "name": "manual" }
        },
        "observations": [
            {
                "observation_id": "obs-local",
                "observation_type": "analyst_note",
                "value": "local note",
                "confidence": "medium",
                "verification_status": "observed"
            }
        ],
        "relationships": [
            {
                "relationship_id": "rel-bad",
                "relationship_type": "corroborates",
                "source_sample_sha256": pe.sha256,
                "method": "manual_link",
                "match_precision": "manual",
                "supporting_observations": [
                    { "analysis_id": "nonexistent-analysis", "observation_id": "obs-missing" }
                ],
                "confidence": "low",
                "verification_status": "inferred"
            }
        ]
    }))
    .expect("json");

    let err = registry
        .ingest_evidence_bytes(&payload, None)
        .expect_err("broken cross-analysis ref must fail");
    assert!(matches!(err, StoreError::UnknownObservationRef { .. }));
    assert!(
        registry
            .get_analysis("a-broken-ref")
            .expect("query")
            .is_none(),
        "analysis row must be rolled back"
    );
    assert!(
        registry
            .observations_by_sample(&pe.sha256, &ObservationFilter::default())
            .expect("query")
            .is_empty(),
        "observation rows must be rolled back"
    );
}

#[test]
fn inspects_and_records_registered_sample_and_detects_tampering() {
    let (_directory, mut registry) = open();
    let pe = registry
        .import_file(&fixture("pe_x86_64.exe"), &options())
        .expect("import pe")
        .sample;

    let outcome = registry
        .inspect_and_record_sample(&pe.sha256, "gem-pe-native-1", &InspectionOptions::default())
        .expect("inspect and record");
    assert_eq!(outcome.analysis.source.kind.as_str(), "builtin");
    assert_eq!(outcome.analysis.source.name, "gem-core");
    assert_eq!(outcome.analysis.artifact_count, 1);
    assert!(outcome.analysis.observation_count > 0);

    let imports = registry
        .observations_by_analysis(
            "gem-pe-native-1",
            &ObservationFilter {
                observation_type: Some(ObservationType::Import),
                ..ObservationFilter::default()
            },
        )
        .expect("query imports");
    assert!(!imports.is_empty());
    assert!(imports[0].observation.locations[0].file_offset.is_some());

    let stored_path = registry.root().join(&pe.storage_path);
    fs::write(&stored_path, b"corrupted").expect("corrupt stored file");
    let err = registry
        .inspect_and_record_sample(&pe.sha256, "gem-pe-native-2", &InspectionOptions::default())
        .expect_err("must refuse to inspect tampered sample");
    assert!(matches!(err, StoreError::Integrity { .. }));
}

#[test]
fn native_inspection_persists_file_and_section_tlsh_observations() {
    let (_directory, mut registry) = open();
    let sample = registry
        .import_file(&fixture("pe_tlsh_similar_a.exe"), &options())
        .expect("import tlsh fixture")
        .sample;
    registry
        .inspect_and_record_sample(
            &sample.sha256,
            "gem-tlsh-native-1",
            &InspectionOptions::default(),
        )
        .expect("inspect and record");

    let observations = registry
        .observations_by_sample(&sample.sha256, &ObservationFilter::default())
        .expect("observations");
    let file_tlsh = observations
        .iter()
        .find(|entry| entry.observation.custom_type.as_deref() == Some("file.tlsh"))
        .expect("file.tlsh observation");
    assert_eq!(
        file_tlsh.observation.value,
        "T196B14A39DC456BB4E0B90037B592E2E861845EA40EF45760EF6CBA72F58C6036C3F508"
    );
    assert_eq!(
        file_tlsh.observation.normalized_value.as_deref(),
        Some(file_tlsh.observation.value.as_str())
    );
    let section_tlsh = observations
        .iter()
        .find(|entry| entry.observation.custom_type.as_deref() == Some("section.tlsh"))
        .expect("section.tlsh observation");
    assert_eq!(
        section_tlsh.observation.value,
        "T1E4816C39DC456FA4E4B60027B591E2F960885EA50EB46774EF6CFA72F18C5136C2F108"
    );
    assert_eq!(
        section_tlsh.observation.locations[0].section.as_deref(),
        Some(".text")
    );
}

#[test]
fn migrates_v3_database_to_v4_preserving_data() {
    let directory = TempDir::new("migrate-v3");
    let (sample_sha, database) = {
        let mut registry = Registry::open(directory.path()).expect("open registry");
        let sample = registry
            .import_file(&fixture("pe_x86_64.exe"), &options())
            .expect("import")
            .sample;
        registry
            .inspect_and_record_sample(
                &sample.sha256,
                "gem-v3-native",
                &InspectionOptions::default(),
            )
            .expect("record evidence");
        (
            sample.sha256.clone(),
            registry.root().join(DATABASE_FILENAME),
        )
    };
    {
        let connection = Connection::open(&database).expect("open raw database");
        connection
            .execute_batch(
                "DROP INDEX IF EXISTS idx_observations_sample_custom_type;
                 DROP INDEX IF EXISTS idx_observations_analysis_custom_type;
                 DROP INDEX IF EXISTS idx_observations_type_normalized;
                 DROP INDEX IF EXISTS idx_observations_custom_normalized;
                 DROP INDEX IF EXISTS idx_corpus_provenance_collection_label;
                 DROP INDEX IF EXISTS idx_sample_tags_tag;
                 DROP INDEX IF EXISTS idx_sample_notes_sample;
                 DROP INDEX IF EXISTS idx_case_samples_sample;
                 DROP TABLE IF EXISTS case_samples;
                 DROP TABLE IF EXISTS cases;
                 DROP TABLE IF EXISTS sample_notes;
                 DROP TABLE IF EXISTS sample_tags;
                 PRAGMA user_version = 3;",
            )
            .expect("simulate v3 database");
    }

    let registry = Registry::open(directory.path()).expect("migrate v3 to v4");
    assert!(registry.find(&sample_sha).expect("find").is_some());
    assert!(
        !registry
            .observations_by_sample(&sample_sha, &ObservationFilter::default())
            .expect("observations")
            .is_empty()
    );
    let connection = Connection::open(&database).expect("reopen database");
    let version: i64 = connection
        .pragma_query_value(None, "user_version", |row| row.get(0))
        .expect("read user_version");
    assert_eq!(version, DB_SCHEMA_VERSION);
    let index_count: i64 = connection
        .query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type = 'index' AND name IN \
             ('idx_observations_sample_custom_type', 'idx_observations_analysis_custom_type')",
            [],
            |row| row.get(0),
        )
        .expect("count indexes");
    assert_eq!(index_count, 2);
    let v6_tables: i64 = connection
        .query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name IN ('sample_tags','sample_notes','cases','case_samples')",
            [],
            |row| row.get(0),
        )
        .expect("count v6 tables");
    assert_eq!(v6_tables, 4);
}

#[test]
fn migrates_v5_database_to_v6_adds_workspace_tables() {
    let dir = TempDir::new("migrate-v5-v6");
    let database = dir.path().join("registry.sqlite3");
    {
        let connection = Connection::open(&database).expect("create database");
        connection
            .execute_batch(
                "PRAGMA foreign_keys = ON;
                 CREATE TABLE samples (
                     sha256 TEXT PRIMARY KEY,
                     size_bytes INTEGER NOT NULL,
                     first_seen_at INTEGER NOT NULL,
                     storage_path TEXT NOT NULL,
                     original_name TEXT,
                     source_path TEXT
                 ) STRICT;
                 CREATE TABLE corpus_provenance (
                     provenance_id INTEGER PRIMARY KEY,
                     sample_sha256 TEXT NOT NULL REFERENCES samples(sha256) ON DELETE RESTRICT,
                     source TEXT NOT NULL,
                     source_url TEXT NOT NULL,
                     origin TEXT NOT NULL,
                     collection TEXT NOT NULL,
                     folder_label TEXT NOT NULL,
                     relative_path TEXT NOT NULL,
                     archive_member TEXT,
                     archive_sha256 TEXT,
                     recorded_at_unix INTEGER NOT NULL,
                     verification_status TEXT NOT NULL
                 ) STRICT;
                 CREATE TABLE analyses (
                     analysis_id TEXT PRIMARY KEY,
                     sample_sha256 TEXT NOT NULL REFERENCES samples(sha256) ON DELETE RESTRICT,
                     tool_name TEXT NOT NULL,
                     tool_version TEXT,
                     schema_version INTEGER NOT NULL,
                     created_at_unix INTEGER NOT NULL,
                     method TEXT NOT NULL,
                     configuration_json TEXT NOT NULL
                 ) STRICT;
                 CREATE TABLE artifacts (
                     artifact_id TEXT PRIMARY KEY,
                     sample_sha256 TEXT NOT NULL REFERENCES samples(sha256) ON DELETE RESTRICT,
                     analysis_id TEXT NOT NULL REFERENCES analyses(analysis_id) ON DELETE CASCADE,
                     artifact_type TEXT NOT NULL,
                     value TEXT NOT NULL,
                     normalized_value TEXT,
                     attributes_json TEXT NOT NULL
                 ) STRICT;
                 CREATE TABLE observations (
                     observation_id TEXT PRIMARY KEY,
                     sample_sha256 TEXT REFERENCES samples(sha256) ON DELETE RESTRICT,
                     analysis_id TEXT NOT NULL REFERENCES analyses(analysis_id) ON DELETE CASCADE,
                     observation_type TEXT NOT NULL,
                     custom_type TEXT,
                     value TEXT NOT NULL,
                     raw_value TEXT,
                     normalized_value TEXT,
                     attributes_json TEXT NOT NULL,
                     confidence TEXT NOT NULL,
                     verification_status TEXT NOT NULL,
                     limitations_json TEXT NOT NULL,
                     provenance_rule_id TEXT,
                     provenance_rule_name TEXT,
                     provenance_source_ref TEXT,
                     provenance_note TEXT
                 ) STRICT;
                 CREATE TABLE observation_locations (
                     observation_id TEXT NOT NULL REFERENCES observations(observation_id) ON DELETE CASCADE,
                     ordinal INTEGER NOT NULL,
                     file_offset INTEGER,
                     virtual_address INTEGER,
                     section_name TEXT,
                     symbol_name TEXT,
                     size INTEGER,
                     detail TEXT,
                     PRIMARY KEY (observation_id, ordinal)
                 ) STRICT;
                 CREATE TABLE relationships (
                     relationship_id TEXT PRIMARY KEY,
                     source_sample_sha256 TEXT NOT NULL REFERENCES samples(sha256) ON DELETE RESTRICT,
                     target_sample_sha256 TEXT NOT NULL REFERENCES samples(sha256) ON DELETE RESTRICT,
                     relationship_type TEXT NOT NULL,
                     confidence TEXT NOT NULL,
                     rationale TEXT NOT NULL,
                     created_by TEXT NOT NULL,
                     created_at_unix INTEGER NOT NULL
                 ) STRICT;
                 CREATE TABLE relationship_evidence (
                     relationship_id TEXT NOT NULL REFERENCES relationships(relationship_id) ON DELETE CASCADE,
                     ordinal INTEGER NOT NULL,
                     observation_id TEXT REFERENCES observations(observation_id) ON DELETE RESTRICT,
                     artifact_id TEXT REFERENCES artifacts(artifact_id) ON DELETE RESTRICT,
                     note TEXT,
                     PRIMARY KEY (relationship_id, ordinal)
                 ) STRICT;
                 CREATE INDEX idx_observations_sample_custom_type ON observations(sample_sha256, custom_type);
                 CREATE INDEX idx_observations_analysis_custom_type ON observations(analysis_id, custom_type);
                 CREATE INDEX idx_observations_type_normalized ON observations(observation_type, normalized_value);
                 CREATE INDEX idx_observations_custom_normalized ON observations(custom_type, normalized_value);
                 CREATE INDEX idx_corpus_provenance_collection_label ON corpus_provenance(collection, folder_label);
                 PRAGMA user_version = 5;",
            )
            .expect("simulate v5 database");
    }
    let _registry = Registry::open(dir.path()).expect("migrate v5 to v6");
    let connection = Connection::open(&database).expect("reopen");
    let version: i64 = connection
        .pragma_query_value(None, "user_version", |row| row.get(0))
        .expect("ver");
    assert_eq!(version, DB_SCHEMA_VERSION);
    let tables: i64 = connection.query_row(
        "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name IN ('sample_tags','sample_notes','cases','case_samples')",
        [],
        |row| row.get(0),
    ).expect("count");
    assert_eq!(tables, 4);
}

#[test]
fn migrates_v1_database_to_v2_preserving_samples() {
    let directory = TempDir::new("migrate-v1");
    let db_path = directory.path().join(DATABASE_FILENAME);
    let sample_sha = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
    let storage_path = format!("samples/cc/{sample_sha}");

    {
        let conn = Connection::open(&db_path).expect("open v1 db");
        conn.execute_batch(
            "CREATE TABLE samples (
                sha256           TEXT PRIMARY KEY NOT NULL CHECK (length(sha256) = 64),
                size_bytes       INTEGER NOT NULL CHECK (size_bytes >= 0),
                format           TEXT NOT NULL CHECK (format IN ('pe', 'elf', 'unknown')),
                architecture     TEXT,
                bits             INTEGER CHECK (bits IS NULL OR (bits BETWEEN 1 AND 128)),
                endianness       TEXT CHECK (endianness IS NULL OR endianness IN ('little', 'big')),
                storage_path     TEXT NOT NULL UNIQUE,
                original_path    TEXT,
                imported_at_unix INTEGER NOT NULL CHECK (imported_at_unix >= 0)
            ) STRICT;
            PRAGMA user_version = 1;",
        )
        .expect("create v1 schema");
        conn.execute(
            "INSERT INTO samples (sha256, size_bytes, format, architecture, bits, endianness, storage_path, original_path, imported_at_unix)
             VALUES (?1, 128, 'elf', 'x86_64', 64, 'little', ?2, 'v1.bin', 1700000000)",
            rusqlite::params![sample_sha, storage_path],
        )
        .expect("insert v1 sample");
    }

    let mut registry = Registry::open(directory.path()).expect("migrate v1 to v2");
    let samples = registry.list().expect("list samples");
    assert_eq!(samples.len(), 1);
    assert_eq!(samples[0].sha256, sample_sha);

    let conn = Connection::open(&db_path).expect("reopen db");
    let version: i64 = conn
        .pragma_query_value(None, "user_version", |row| row.get(0))
        .expect("read user_version");
    assert_eq!(version, DB_SCHEMA_VERSION);
    drop(conn);

    let payload = serde_json::to_vec(&json!({
        "schema_version": 1,
        "analysis": {
            "analysis_id": "migrated-analysis",
            "sample_sha256": sample_sha,
            "source": { "kind": "analyst", "name": "post-migration" }
        }
    }))
    .expect("json");
    let outcome = registry
        .ingest_evidence_bytes(&payload, None)
        .expect("ingest after migration");
    assert_eq!(outcome.analysis.analysis_id, "migrated-analysis");
}
