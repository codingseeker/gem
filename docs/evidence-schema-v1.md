# Evidence & Provenance JSON Schema — Version 1

This document specifies the Milestone 3 domain model, validation rules, and
versioned JSON format (`EVIDENCE_SCHEMA_VERSION = 1`) for GEM's Evidence &
Provenance Engine.

Source of truth:

- `crates/gem-core/src/evidence.rs` — domain entities, enums, validation, and
  `InspectionReport` conversion (`evidence_from_inspection`)
- `crates/gem-store/src/evidence.rs` — SQLite evidence persistence (introduced
  by schema v2 and present in current schema v3), ingestion checks, and
  deterministic retrieval/export

## 1. Conventions

- `schema_version` at the top level must equal `1`. Unsupported versions are
  rejected before full struct deserialization so consumers and importers receive
  `GemError::UnsupportedEvidenceSchema`.
- Sample digests (`sha256`, `sample_sha256`, `source_sample_sha256`,
  `target_sample_sha256`, `artifact_sha256`) are 64 lowercase hexadecimal
  characters (`[0-9a-f]`).
- Entity identifiers (`analysis_id`, `artifact_id`, `observation_id`,
  `relationship_id`) are 1..=128 ASCII characters from `[A-Za-z0-9._:-]`,
  excluding `.` and `..`.
- Numeric offsets, virtual addresses, RVAs, and sizes in JSON are unsigned
  64-bit JSON integers.
- Map fields (`configuration`, `attributes`) use `BTreeMap` in Rust so key order
  is deterministic.
- Array order preserves source/insertion order (`artifacts`, `observations`,
  `locations`, `relationships`).
- Serialized output emits all struct fields deterministically; ingestion
  accepts omitted optional or empty collection fields via `#[serde(default)]`.

## 2. Domain Model Entities

### 2.1 Sample (`SampleEntity` / `SampleMetadataHint`)

In the evidence domain model (`gem-core::evidence`):

- `SampleEntity`: `{ sha256, size_bytes, format, architecture }`
- `SampleMetadataHint` (optional `"sample"` block on `EvidenceBundle`):

| Field | Type | Meaning |
|---|---|---|
| `size_bytes` | number or null | Expected exact sample byte length |
| `format` | `"pe" \| "elf" \| "unknown" \| null` | Expected format |
| `architecture` | string or null | Expected canonical architecture name |

During ingestion, any populated hint field is verified against the registered
row in `samples`. A mismatch fails with `StoreError::SampleMetadataMismatch`.

### 2.2 Analysis (`AnalysisEntity`)

Represents a single analysis run, tool import, or native inspection pass.

| Field | Type | Required | Meaning |
|---|---|---|---|
| `analysis_id` | string | yes | Globally unique analysis identifier |
| `sample_sha256` | string | yes | Primary registered sample SHA-256 |
| `source` | `SourceProvenance` | yes | Tool, extractor, or analyst provenance |
| `created_at_unix` | number or null | no | External analysis timestamp (`>= 0`) |
| `notes` | string or null | no | Free-form analyst/import notes |

`SourceProvenance`:

| Field | Type | Required | Meaning |
|---|---|---|---|
| `kind` | `SourceKind` | yes | `"builtin" \| "tool" \| "analyst" \| "script"` |
| `name` | string | yes | Non-empty source name (e.g. `"gem-core"`, `"yara"`, `"capa"`) |
| `version` | string or null | no | Source tool or extractor version |
| `analyst` | string or null | no | Analyst identifier when applicable |
| `command_or_method` | string or null | no | Invocation command or extraction method |
| `configuration` | object | no | Deterministic key-value configuration metadata |

At ingestion time, `gem-store` additionally records:

- `bundle_sha256`: SHA-256 of the exact ingested JSON bytes (or canonical
  generated bundle JSON for `gem evidence inspect`)
- `bundle_size_bytes`: byte length of the ingested bundle
- `bundle_original_path`: source file path when ingested from disk (provenance
  only)
- `imported_at_unix`: ingestion timestamp in Unix seconds

### 2.3 Artifact (`ArtifactEntity`)

Preserves references and hashes of supporting artifacts (raw reports, rule sets,
exports, carved byte blobs, logs).

| Field | Type | Required | Meaning |
|---|---|---|---|
| `artifact_id` | string | yes | Unique identifier within the analysis |
| `sample_sha256` | string or null | no | Defaults to `analysis.sample_sha256` |
| `kind` | `ArtifactKind` | yes | `"raw_inspection" \| "tool_report" \| "rule_set" \| "export_file" \| "carved_bytes" \| "log" \| "other"` |
| `label` | string | yes | Non-empty human-readable artifact label |
| `sha256` | string | yes | Lowercase 64-hex SHA-256 of the original artifact |
| `size_bytes` | number | yes | Exact artifact byte length |
| `media_type` | string or null | no | Optional MIME/media type |
| `original_path` | string or null | no | Provenance path only |
| `notes` | string or null | no | Optional notes |

### 2.4 Observation (`ObservationEntity`)

Represents an individual observed fact, parsed structure, capability, rule
match, runtime event, diagnostic, or analyst note.

| Field | Type | Required | Meaning |
|---|---|---|---|
| `observation_id` | string | yes | Unique identifier within the analysis |
| `sample_sha256` | string or null | no | Defaults to `analysis.sample_sha256` |
| `observation_type` | `ObservationType` | yes | See Observation Types below |
| `custom_type` | string or null | conditional | Required non-empty iff `observation_type == "custom"` |
| `value` | string | yes | Non-empty primary observation value |
| `raw_value` | string or null | no | Raw unnormalized value preserved alongside `value` |
| `normalized_value` | string or null | no | Canonical/normalized form when applicable |
| `attributes` | object | no | Deterministic `BTreeMap<String, Value>` metadata |
| `locations` | `SourceLocation[]` | no | File/virtual/section/function locations |
| `confidence` | `Confidence` | yes | `"verified" \| "high" \| "medium" \| "low" \| "uncertain"` |
| `verification_status` | `VerificationStatus` | yes | `"verified" \| "observed" \| "inferred" \| "disputed" \| "refuted" \| "unverified"` |
| `limitations` | string[] | no | Explicit limitations or extraction caveats |
| `provenance` | `ObservationProvenance` or null | no | Per-observation rule/source reference |

`ObservationType` values:

`format_metadata`, `section`, `segment`, `entry_point`, `library`, `import`,
`export`, `symbol`, `string`, `function`, `capability`, `rule_match`,
`diagnostic`, `runtime_event`, `analyst_note`, `custom`.

`ObservationProvenance` fields (if present, at least one must be populated):
`rule_id`, `rule_name`, `raw_source_ref`, `note`.

### 2.5 Source Location (`SourceLocation`)

Represents where an observation appears in a sample or artifact. Every
`SourceLocation` object must populate at least one field; empty `{}` objects are
rejected.

| Field | Type | Meaning |
|---|---|---|
| `file_offset` | number or null | Byte offset in the sample or artifact |
| `virtual_address` | number or null | Full 64-bit virtual address |
| `rva` | number or null | Relative virtual address |
| `size` | number or null | Byte span length |
| `section` | string or null | Non-empty containing section name |
| `function` | string or null | Non-empty containing function name or address label |
| `artifact_sha256` | string or null | SHA-256 if located inside a derived artifact |
| `detail` | string or null | Non-empty locator context (e.g. `"PE IAT slot"`) |

### 2.6 Relationship (`RelationshipEntity`)

Represents a traceable link between samples, observations, or artifacts. Every
relationship must cite at least one supporting observation so conclusions
never exist without traceable evidence.

| Field | Type | Required | Meaning |
|---|---|---|---|
| `relationship_id` | string | yes | Unique identifier within the analysis |
| `relationship_type` | `RelationshipType` | yes | `"shared_feature" \| "derived_from" \| "corroborates" \| "contradicts" \| "variant_candidate" \| "contains_artifact" \| "calls" \| "references" \| "custom"` |
| `custom_type` | string or null | conditional | Required non-empty iff `relationship_type == "custom"` |
| `source_sample_sha256` | string | yes | Registered source sample SHA-256 |
| `target_sample_sha256` | string or null | no | Registered target sample SHA-256 (when cross-sample) |
| `method` | string | yes | Non-empty comparison or linking method |
| `match_precision` | `MatchPrecision` | yes | `"exact" \| "normalized" \| "approximate" \| "structural" \| "manual"` |
| `supporting_observations` | `ObservationRef[]` | yes | Non-empty list of `{ analysis_id, observation_id }` |
| `missing_evidence` | string[] | no | Explicit gaps or unverified evidence |
| `non_conclusions` | string[] | no | Explicit statements of what cannot be concluded |
| `confidence` | `Confidence` | yes | Confidence state |
| `verification_status` | `VerificationStatus` | yes | Verification state |
| `notes` | string or null | no | Optional notes |

In `ObservationRef`, `analysis_id` is optional on input (`null` resolves to the
enclosing bundle's `analysis.analysis_id`) and is emitted explicitly on export.

## 3. Validation Rules and Bounds

1. `schema_version` must equal `1`.
2. `analysis_id`, `artifact_id`, `observation_id`, and `relationship_id` must
   pass `is_valid_evidence_id` and be unique within their scope (`analysis_id`
   globally unique in the registry; child IDs unique within the bundle).
3. All SHA-256 digests must be 64 lowercase hexadecimal characters.
4. `custom_type` is required and non-empty if and only if the corresponding type
   is `"custom"`.
5. Every `SourceLocation` must contain at least one populated field; string
   fields in locations must be non-empty when present.
6. Every `RelationshipEntity` must have at least one `ObservationRef`. Any
   intra-bundle reference must match an observation in `observations`; any
   cross-analysis reference is verified against `observations` in SQLite during
   ingestion.
7. Bounds enforced by `EvidenceBundle::validate`:
   - `MAX_EVIDENCE_ARTIFACTS = 10_000`
   - `MAX_EVIDENCE_OBSERVATIONS = 250_000`
   - `MAX_EVIDENCE_RELATIONSHIPS = 100_000`
   - `MAX_EVIDENCE_LOCATIONS_PER_OBSERVATION = 1_000`
   - `MAX_EVIDENCE_SUPPORTING_REFS = 1_000`
   - `DEFAULT_MAX_EVIDENCE_FILE_SIZE = 64 MiB` (file ingestion limit)

## 4. Ingestion Guarantees

- **No unknown sample references:** All sample SHA-256 digests referenced in
  `analysis`, `artifacts`, `observations`, and `relationships` must already exist
  in `samples` (verified explicitly and enforced via SQLite foreign keys).
- **No silent overwrites:** Re-ingesting an `analysis_id` that already exists is
  always rejected with `StoreError::DuplicateAnalysis`, reporting both the
  recorded `bundle_sha256` and the incoming `bundle_sha256`.
- **Transactional atomicity:** Validation, foreign-key checks, sample hint
  verification, and all inserts run inside one SQLite transaction. Any error
  rolls back the entire bundle.
- **Symlink & race safety:** `gem-store` reuses `read_source` for evidence file
  imports (rejecting symlinks and non-regular files, checking `(dev, inode)` on
  Unix, and bounding reads).

## 5. Schema Evolution Policy

- `EVIDENCE_SCHEMA_VERSION` (`1`) increments whenever a breaking change is made
  to `EvidenceBundle` (field removal, rename, type change, or semantic change).
- Additive optional fields (`Option<T>` / `Vec<T>` with `#[serde(default)]`) may
  be introduced within version `1` only when existing consumers tolerate them.
- Breaking changes require a new schema document (`evidence-schema-v2.md`),
  explicit version handling in `parse_evidence_json`, SQLite migration if stored
  columns change, and accompanying tests.
