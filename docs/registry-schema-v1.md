# Sample Registry and Storage — Version 1

This document describes the on-disk SQLite schema (currently version 6) and
the JSON emitted by `gem sample ...`, `gem evidence ...`, corpus commands, and
analyst workspace commands (`tag`/`note`/`case`).

Source of truth:

- `crates/gem-store/src/registry.rs` — core database open, v1 schema, migrations
- `crates/gem-store/src/evidence.rs` — v2 evidence schema, ingestion, retrieval
- `crates/gem-store/src/corpus.rs` — v3 corpus provenance schema and queries
- `crates/gem-store/src/model.rs` — serialized record types
- `crates/gem-store/src/paths.rs` — storage layout and path safety

Registry JSON uses `schema_version: 1` (`REGISTRY_SCHEMA_VERSION = 1`).
Evidence interchange bundles use `schema_version: 1`
([`evidence-schema-v1.md`](evidence-schema-v1.md)). The inspection JSON contract
is separate; see [`inspection-schema-v1.md`](inspection-schema-v1.md).

Object keys in registry JSON are emitted in alphabetical order because the
output is assembled with `serde_json::Value`. Arrays preserve the documented
order. Examples below reflect that key order.

## Data root

The data root is resolved by the CLI in this order:

1. `--data-dir <path>`
2. `GEM_DATA_DIR`
3. `$XDG_DATA_HOME/gem`
4. `$HOME/.local/share/gem`
5. `./data`

The directory is created on first use and canonicalized. It must not be a
symbolic link. The default location is outside the Git working tree.

```text
<data-root>/
├── registry.sqlite3
└── samples/
    └── <first two hex characters>/
        └── <64-character lowercase sha256>
```

## Storage layout

- Sample identity is the lowercase hexadecimal SHA-256 of the complete file.
- Binary content is stored at `samples/<sha256[0..2]>/<sha256>`.
- The relative path is stored in the database so verification does not depend on
  re-deriving it.
- The original source path is recorded only as provenance. No component of it is
  used to build a storage path.
- Storage paths must be relative and may contain only normal components. Paths
  containing `.`, `..`, a root, or a Windows prefix are rejected.

`format`, `architecture`, `bits`, and `endianness` are captured from one
`gem_core::inspect_bytes` pass over the exact bytes that are stored.
Milestone 3 adds evidence persistence (`analyses`, `artifacts`, `observations`,
`observation_locations`, `relationships`, `relationship_evidence`) keyed to
registered samples via foreign keys.

### Import invariants

1. The source must be a regular file and not a symbolic link. On Unix, the
   opened file's device and inode are compared with the pre-open metadata.
2. The whole file is read once, bounded by the configured file-size limit. The
   same buffer is inspected, hashed, and stored.
3. Content is written to a unique temporary file in the destination directory,
   flushed and `fsync`ed, then hard-linked to the digest path. The hard link
   fails rather than overwriting an existing file.
4. If the digest is already registered, the stored file is hashed and compared.
   A match reports `duplicate`; a mismatch is an integrity error.
5. If an unregistered file already exists at the digest path, it is verified
   before adoption. A mismatch is an integrity error.
6. `Registry::import_bytes` follows the same direct-to-CAS storage path for
   already-buffered corpus archive members; no archive-supplied path is used on
   disk. `read_sample_bytes` supports verified stored-byte reads for clustering.
7. Metadata is inserted in a transaction. A uniqueness race is resolved by
   verifying the winning row's stored bytes and reporting `duplicate`.
8. Failure paths remove newly created content when no row references it.

## SQLite schema (version 6)

Schema version is stored in `PRAGMA user_version` (`DB_SCHEMA_VERSION = 6`).

### Version 1 table (`samples`)

```sql
CREATE TABLE samples (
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
```

| Column | Meaning |
|---|---|
| `sha256` | Primary key and sample identity |
| `size_bytes` | Exact stored length |
| `format` | `pe`, `elf`, or `unknown` from magic-based identification |
| `architecture` | Canonical name, e.g. `x86_64`; null when unknown |
| `bits` | 32/64/etc. when known |
| `endianness` | `little` or `big` when known |
| `storage_path` | Relative content path under the data root |
| `original_path` | Source path supplied at import time |
| `imported_at_unix` | Observed import time in Unix seconds |

### Version 2 tables (Milestone 3 evidence and provenance)

- `analyses`: primary key `analysis_id`, foreign key `sample_sha256 -> samples(sha256)`,
  source provenance (`source_kind`, `source_name`, `source_version`, `analyst`,
  `command_or_method`, `configuration_json`), ingestion provenance (`bundle_sha256`,
  `bundle_size_bytes`, `bundle_original_path`, `imported_at_unix`), `created_at_unix`,
  and `notes`.
- `artifacts`: composite primary key `(analysis_id, artifact_id)`, foreign keys to
  `analyses` and `samples`, `kind`, `label`, original artifact `sha256` and
  `size_bytes`, `media_type`, `original_path`, `notes`, `sequence_index`.
- `observations`: composite primary key `(analysis_id, observation_id)`, foreign keys
  to `analyses` and `samples`, `observation_type`, `custom_type`, `value`, `raw_value`,
  `normalized_value`, `attributes_json`, `confidence`, `verification_status`,
  `limitations_json`, `provenance_json`, `sequence_index`.
- `observation_locations`: composite primary key `(analysis_id, observation_id, location_index)`,
  foreign key to `observations`, 16-hex-digit `u64` columns (`file_offset`,
  `virtual_address`, `rva`, `size_bytes`), `section_name`, `function_name`,
  `artifact_sha256`, `detail`.
- `relationships`: composite primary key `(analysis_id, relationship_id)`, foreign keys
  to `analyses` and `samples` (`source_sample_sha256`, optional `target_sample_sha256`),
  `relationship_type`, `custom_type`, `method`, `match_precision`, `missing_evidence_json`,
  `non_conclusions_json`, `confidence`, `verification_status`, `notes`, `sequence_index`.
- `relationship_evidence`: composite primary key `(analysis_id, relationship_id, target_analysis_id, observation_id)`,
  enforcing foreign keys to both `relationships` and `observations`.

### Version 3 table (`corpus_provenance`)

Added for local VX-Underground corpus ingestion.
Each row links one local corpus occurrence to a registered sample; identical
links are idempotent, while distinct collections, folder labels, archive chains,
or companion sets create multiple rows for the same sample digest.

```sql
CREATE TABLE corpus_provenance (
    provenance_id          INTEGER PRIMARY KEY,
    sample_sha256          TEXT NOT NULL REFERENCES samples(sha256) ON DELETE RESTRICT,
    source                 TEXT NOT NULL CHECK (length(source) > 0),
    source_url             TEXT NOT NULL CHECK (length(source_url) > 0),
    origin                 TEXT NOT NULL CHECK (origin = 'vx-underground-local-corpus'),
    collection             TEXT NOT NULL CHECK (length(collection) > 0),
    folder_label           TEXT NOT NULL CHECK (length(folder_label) > 0),
    verification_status    TEXT NOT NULL CHECK (verification_status = 'unverified_external_label'),
    archive_chain_json     TEXT NOT NULL,
    companion_reports_json TEXT NOT NULL,
    ingested_at_unix       INTEGER NOT NULL CHECK (ingested_at_unix >= 0),
    UNIQUE (sample_sha256, source, collection, folder_label, archive_chain_json, companion_reports_json)
) STRICT;

CREATE INDEX idx_corpus_provenance_sample ON corpus_provenance(sample_sha256, provenance_id);
CREATE INDEX idx_corpus_provenance_source_collection ON corpus_provenance(source, collection);
```

`archive_chain_json` and `companion_reports_json` store deterministic JSON arrays
of archive-chain entries (`archive_sha256`, `archive_name`, `member_path`) and
companion-report hashes (`filename`, `sha256`, `size_bytes`). Provenance strings
are local, unverified external labels and cannot be stored as confirmed
attribution: `origin` and `verification_status` are constrained to the
non-attribution marker values above.

Schema notes:

- `STRICT` tables reject type mismatches; SQLite 3.45.3 is bundled and supports
  this (introduced in 3.37).
- `PRAGMA foreign_keys = ON` is set on every connection and enforced across all
  version 2 evidence tables and version 3 corpus provenance (`ON DELETE RESTRICT`).
- `journal_mode = WAL`, `synchronous = FULL`, and a 5000 ms busy timeout are set
  at open time.
- Numeric location fields (`file_offset`, `virtual_address`, `rva`, `size_bytes`)
  are stored as zero-padded 16-character lowercase hex `TEXT` so full 64-bit
  unsigned addresses (including high-half addresses) are preserved losslessly
  and sort identically to unsigned integers.

### Version 4/5 indexes (corpus/observation lookups)

Version 4 adds observation indexes used by evidence/corpus lookups:

- `idx_observations_sample_custom_type (sample_sha256, custom_type)`
- `idx_observations_analysis_custom_type (analysis_id, custom_type)`

Version 5 adds correlation indexes:

- `idx_observations_type_normalized (observation_type, normalized_value)`
- `idx_observations_custom_normalized (custom_type, normalized_value)`
- `idx_corpus_provenance_collection_label (collection, folder_label)`

### Version 6 tables (analyst workspace)

Version 6 adds local analyst workspace tables (all `STRICT`, FK-enforced):

- `sample_tags(sample_sha256 TEXT FK samples.sha256 ON DELETE CASCADE, tag TEXT, created_at_unix INTEGER, PRIMARY KEY(sample_sha256, tag))`
- `sample_notes(note_id INTEGER PK AUTOINCREMENT, sample_sha256 TEXT FK samples.sha256 ON DELETE CASCADE, body TEXT, created_at_unix INTEGER)`
- `cases(case_id TEXT PK, title TEXT, created_at_unix INTEGER)`
- `case_samples(case_id TEXT FK cases.case_id ON DELETE CASCADE, sample_sha256 TEXT FK samples.sha256 ON DELETE CASCADE, added_at_unix INTEGER, PRIMARY KEY(case_id, sample_sha256))`

Indexes: `idx_sample_tags_tag(tag, sample_sha256)`, `idx_sample_notes_sample(sample_sha256, note_id)`, `idx_case_samples_sample(sample_sha256, case_id)`.

## Migration policy

- A database with `user_version = 0` receives versions 1–6 in one transaction and `user_version` is set to `6`.
- A database with `user_version = 1` receives versions 2–6 in one transaction (preserving existing `samples` rows).
- A database with `user_version = 2` receives versions 3–6 in one transaction (preserving samples/evidence).
- A database with `user_version = 3` receives versions 4–6 in one transaction.
- A database with `user_version = 4` receives versions 5–6 in one transaction.
- A database with `user_version = 5` receives version 6 in one transaction.
- A database with `user_version = 6` is used as-is.
- A database with a higher version is refused with
  `registry schema version N is not supported; this build supports version 6`.
- Schema changes bump `DB_SCHEMA_VERSION`, add an explicit migration path, and
  update this document. Registry JSON changes bump `REGISTRY_SCHEMA_VERSION`.

## JSON: `sample import`

```json
{
  "data_root": "/data/gem-registry",
  "sample": {
    "architecture": "x86_64",
    "bits": 64,
    "endianness": "little",
    "format": "pe",
    "imported_at_unix": 1796191474,
    "original_path": "fixtures/binaries/pe_x86_64.exe",
    "sha256": "124502fce993694e2cd4b90bd19993ff3fbdba8a59f1f7677fd96c6f7facdb0c",
    "size_bytes": 2070,
    "storage_path": "samples/12/124502fce993694e2cd4b90bd19993ff3fbdba8a59f1f7677fd96c6f7facdb0c"
  },
  "schema_version": 1,
  "status": "imported"
}
```

`status` is `imported` for a new registration and `duplicate` when the digest
was already present and the stored copy verified.

## JSON: `sample list`

```json
{
  "data_root": "/data/gem-registry",
  "samples": [
    {
      "architecture": "x86_64",
      "bits": 64,
      "endianness": "little",
      "format": "pe",
      "imported_at_unix": 1796191474,
      "original_path": "fixtures/binaries/pe_x86_64.exe",
      "sha256": "124502fce993694e2cd4b90bd19993ff3fbdba8a59f1f7677fd96c6f7facdb0c",
      "size_bytes": 2070,
      "storage_path": "samples/12/124502fce993694e2cd4b90bd19993ff3fbdba8a59f1f7677fd96c6f7facdb0c"
    }
  ],
  "schema_version": 1
}
```

Samples are ordered by `sha256` ascending. An empty registry emits `"samples": []`.

## JSON: `sample show`

```json
{
  "data_root": "/data/gem-registry",
  "sample": { "...": "as above" },
  "schema_version": 1
}
```

An unknown digest fails with exit 1 and an error. A digest that is not exactly
64 lowercase hexadecimal characters is rejected before the lookup.

## JSON: `sample verify`

```json
{
  "all_intact": false,
  "data_root": "/data/gem-registry",
  "results": [
    {
      "actual_sha256": "5a8d212ee99553c84672839b5afded1d2b7a0dd3a4693b753b6dea2a6314c23c",
      "actual_size_bytes": 2070,
      "intact": false,
      "present": true,
      "problems": [
        "sha256 mismatch: recorded 124502fce993694e2cd4b90bd19993ff3fbdba8a59f1f7677fd96c6f7facdb0c, found 5a8d212ee99553c84672839b5afded1d2b7a0dd3a4693b753b6dea2a6314c23c"
      ],
      "sample": { "...": "as above" }
    }
  ],
  "schema_version": 1
}
```

Verification rules:

- `present` means an entry exists at the storage path.
- A symbolic link or non-regular file is reported as a problem and is not read.
- `actual_size_bytes` and `actual_sha256` are null when the file is missing or
  cannot be read as a regular file.
- `intact` is true only when the entry exists, is a regular file, and matches
  both recorded size and SHA-256.
- `problems` lists concrete reasons in deterministic order.
- `all_intact` is the conjunction of every result; with no registered samples it
  is `true` (vacuously).
- Exit code is 1 when any result is not intact, even though JSON is still
  emitted. Operational failures use the normal `error: ...` path.

Omitting the digest verifies every sample, ordered by `sha256`. Supplying a
digest verifies exactly that sample; an unknown digest is exit 1.

## Corpus JSON contracts

All corpus commands emit JSON schema version 1 (`CORPUS_SCHEMA_VERSION = 1`
for stored queries and `IMPORT_SUMMARY_SCHEMA_VERSION = 1` for import), with
sorted/stable arrays and explicit non-conclusions.

- `gem corpus import vxug ... --json`: import summary with `schema_version`,
  `source`, `data_root`, `input_path`, `dry_run`, counters (`scanned_files`,
  `archives_opened`, `archive_entries_seen`, `samples_imported`,
  `pe_imported`, `elf_imported`, `pe_samples_seen`, `elf_samples_seen`,
  `duplicate_cas_hits`, `provenance_links_created`,
  `duplicate_provenance_links`, `cross_collection_provenance_links`,
  `companion_hashes`, `skipped_non_binaries`, `skipped_format_filtered`,
  `skipped_oversize`), `diagnostics` (redacted structured archive/file
  problems), and, when `--inspect` is set, `inspections` entries with
  `sha256`, `path`, `size_bytes`, `format`, and `pe_pivots` (`imphash`,
  `rich_hash`, `section_sha256`, `overlay_sha256`, `resource_sha256`,
  `normalized_imports`).
- `gem corpus stats --json`: `schema_version`, optional `source_filter` /
  `collection_filter`, `data_root`, provenance/sample counts, collection and
  folder-label summaries, and companion/cross-label/cross-collection counts.
- `gem corpus cluster --json`: `schema_version`, selected `by` pivots,
  `min_size`, optional filters, `data_root`, `clusters` (each with pivot value,
  samples, provenance labels, companion reports, evidence/gaps/lead flags and
  non-conclusions), `cross_label_collisions`, `identical_sha_overlaps`, and
  `non_conclusions`. Clusters are exact-pivot investigative leads only; no
  attribution claim is made.
- `gem corpus provenance <sha256> --json`: `schema_version`, `data_root`,
  `sample` record, and ordered `provenance` records including archive chain,
  companion reports, `origin`, `verification_status`, and
  `ingested_at_unix` (observed wall-clock provenance, like the sample
  `imported_at_unix`).
- `--dry-run` performs no database open and writes neither samples nor
  provenance records. Archive passwords are never persisted in any table or
  JSON field.

## Determinism and provenance

- `data_root` is the canonicalized absolute root used for this invocation.
- `storage_path` is relative and stable across machines with the same layout.
- `original_path` is recorded verbatim from the caller.
- `imported_at_unix` is observed wall-clock provenance and is not reproducible.
  Every other field is a deterministic function of stored content and metadata.
- Listings and verification results are ordered by digest.
- No wall-clock or random value is included beyond `imported_at_unix`.

## Versioning policy

- `schema_version` changes when a consumer-visible field is removed, renamed,
  retyped, or its meaning changes.
- Additive fields may be introduced within version 1 when consumers can ignore
  them; this document and tests are updated in the same change.
- SQLite schema changes use `DB_SCHEMA_VERSION` and an explicit migration.
