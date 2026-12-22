# GEM Architecture and Conventions

Status: updated for the current working tree (2026-12-22), including offline
VX-Underground corpus ingestion, ELF triage parity, analyst workspace/lifecycle
commands, and schema v6. This document records the decisions used to implement
GEM and the boundaries future changes should respect.

## 1. Scope and principles

The architecture follows these principles:

- Evidence before conclusions: preserve offsets, raw values, and provenance.
- Offline and deterministic: no runtime network dependency; stable ordering.
- Reuse established components: `goblin` for PE/ELF, SQLite for persistence.
- Research before infrastructure: no plugin system or service layer until a
  milestone needs one.
- No sample execution, loading, or automatic download.

## 2. Workspace and dependency direction

```text
Cargo workspace
├── crates/gem-core        library: parsing, normalization, hashing, strings
├── crates/gem-store       library: SQLite registry and sample storage
└── crates/gem-cli         binary `gem`: argument parsing and presentation
```

Dependency direction is `gem-cli → gem-store → gem-core` and
`gem-cli → gem-core`. `gem-core` has no persistence or terminal knowledge.
`gem-store` depends on core domain types (`InspectionOptions`, hashing,
inspection) but not on the CLI. Future comparison and evidence crates should
depend on core/store domain types, not on the CLI.

### Module boundaries (`gem-core`)

| Module | Responsibility |
|---|---|
| `model` | Versioned report types, options, limits, format/architecture enums |
| `error` | Structured operational errors (`GemError`) |
| `hash` | In-memory and streaming SHA-256 |
| `identify` | Conservative magic-based format identification |
| `pe` | PE parsing and normalization through `goblin` |
| `elf` | ELF parsing and normalization through `goblin` |
| `strings` | Bounded ASCII/UTF-16LE extraction |
| `inspect` | Bounded reads and orchestration into `InspectionReport` |
| `evidence` | Versioned evidence domain model, validation, and report conversion |
| `normalize` | Deterministic derived feature keys while retaining raw observations |
| `compare` | Pair and collection reports, evidence links, missing evidence, and limits |
| `adapters` | Version-gated tool JSON conversion into validated evidence bundles |
| `function_compare` | Function-level cross-sample matches with bounded supporting evidence |
| `pe_layout` | Experimental PE raw file-range audit and evidence bundle generation |
| `runtime` | GDB event import validation and static/runtime evidence correlation |
| `archive` | Bounded ZIP/7z reading, password redaction, member path sanitization, symlink/special-entry rejection |
| `corpus` | Exact PE pivots (imphash, Rich hash, section/overlay/resource hashes, normalized imports) |
| `vxug` | Local VX-Underground path classification and non-attribution provenance records |

### Module boundaries (`gem-store`)

| Module | Responsibility |
|---|---|
| `model` | Sample, analysis, artifact, observation, relationship, and verification records |
| `error` | Structured storage and evidence ingestion errors (`StoreError`) |
| `paths` | Digest-based layout, path traversal checks, directory safety |
| `registry` | SQLite schema/migrations, sample import, lookup, listing, verification |
| `evidence` | SQLite schema v2 evidence tables, transactional ingestion, and deterministic retrieval |
| `compare` | Registry-backed feature/function/runtime comparisons and evidence queries |
| `corpus` | SQLite v3 corpus provenance persistence, stats, exact-pivot clustering, and overlap leads |

### Module boundaries (`gem-cli`)

| Module | Responsibility |
|---|---|
| `cli` | Clap definitions and option shapes |
| `output` | Human-readable inspection formatting |
| `sample` | Registry command handlers and human/JSON output |
| `evidence` | Evidence ingestion, inspection recording, query, and export handlers |
| `compare` | File, evidence, and function comparison commands and report rendering |
| `query` | Observation, feature, and shared-sample query commands |
| `analysis` | Bounded YARA, capa, and Ghidra result import dispatch |
| `native` | Focused native research commands, currently PE file-layout audit |
| `runtime` | Manual GDB event import and explicit static/runtime correlation |
| `corpus` | Offline VX-Underground tree/archive ingestion, stats, clustering, and provenance commands |
| `main` | Dispatch, writer setup, exit codes, broken-pipe handling |

## 3. Data flow

### Tool evidence and function comparisons

```text
YARA Python result envelope ─┐
capa static JSON ────────────┼─► version-gated gem-core adapters ─► evidence bundle
Ghidra Evidence v1 export ───┘                                      │
                                                                     ▼
                                                       transactional registry
                                                                     │
gem compare functions <digests> ─► function evidence inputs ─► deterministic report
```

Function comparison uses only stored evidence. Names, exact metadata tuples,
normalized imported-call target sets, and exact Ghidra basic-block graph
fingerprints are reported independently with source analysis and observation
links. It does not generate a combined score or attribution conclusion. See
[`function-comparison-v1.md`](function-comparison-v1.md).

### Local VX-Underground corpus ingestion

```text
local directory or archive
  │  symlink/special-entry checks, content-based ZIP/7z detection
  ▼
bounded archive traversal ──► sanitized member bytes ──► Registry::import_bytes (CAS)
  │                                  │
  │                                  ├─► VXUG path classification + archive chain
  │                                  └─► companion PDF/TXT/MD hashes (never parsed)
  ▼
registry.import_bytes + link_corpus_provenance (one sample, many label links)
  │
  └─► corpus stats / provenance / cluster (recompute exact PE pivots from stored bytes)
```

Corpus ingestion is strictly offline. Archive member names are display labels
only, passwords are explicit and never persisted, and decompressed bytes go
directly into the content-addressed store. Clustering uses exact local pivots
and reports gaps plus non-conclusions; unverified folder/report labels are not
attribution. See [`../README.md`](../README.md) and
[`registry-schema-v1.md`](registry-schema-v1.md).

### Native audit and manually collected runtime evidence

```text
PE bytes ─► goblin parse ─► bounded raw file-range audit ─► PE layout Evidence v1
                                                                  │
                                                      optional registry ingest

user-controlled GDB session ─► researcher-authored event JSON ─► validation/import
                                                               │
static prediction IDs ──────────────────────────────────────────┴─► explicit correlation report
```

The PE audit classifies parsed raw ranges without assigning meaning to
unclaimed bytes. Runtime import requires an explicitly user-initiated session
and preserves GDB source/session information; the CLI contains no GDB launch or
target execution command. See [`pe-layout-research-v1.md`](pe-layout-research-v1.md)
and [`runtime-evidence-v1.md`](runtime-evidence-v1.md).

### Inspection

```text
path
  │  fs::metadata (regular file, size limit)
  ▼
bounded read ──► SHA-256 ─────────────────────────────┐
  │                                                   │
  ├─► identify (ELF magic / MZ + PE signature)         │
  │        │                                          │
  │        ├─ PE  ─► goblin PE  ─► normalized PeInfo   │
  │        ├─ ELF ─► goblin ELF ─► normalized ElfInfo  │
  │        └─ unknown ───────────► diagnostic         │
  │                                                   │
  └─► string scan ─► sorted ExtractedString entries ───┤
                                                      ▼
                                         InspectionReport (JSON v1)
```

Parse failures become `Diagnostic { level: error }`. They do not discard the
hash, size, format identification, or strings. Unrecognized files produce an
informational diagnostic and still receive a hash and strings.

### Registration

```text
source path
  │  symlink_metadata (regular, not a symlink, size limit)
  │  open + (dev, inode) re-check
  ▼
bounded read ──► inspect_bytes(no strings) ──► digest, size, format, arch
  │
  ├─ digest already in SQLite ──► verify stored bytes ──► duplicate
  │
  └─ write temp (create_new, fsync)
       └─ hard_link to samples/ab/<digest> (no clobber)
            └─ INSERT in transaction
                 ├─ success ──► imported
                 ├─ UNIQUE race ──► verify winner ──► duplicate
                 └─ other error ──► remove newly created file ──► error
```

Content lives at `<data-root>/samples/<first-two-hex>/<sha256>`. Metadata lives
in `<data-root>/registry.sqlite3`. The source file name is recorded only as
provenance and is never used to build a path.

## 4. Decisions

### ADR-001: Rust workspace with core/CLI split

- **Status:** accepted.
- **Context:** Milestone 1.1 requires module boundaries and a CLI entry point;
  later milestones add storage, comparison, and adapters.
- **Decision:** start with `gem-core` and `gem-cli`; add `gem-store` when
  Milestone 2 introduces persistence.
- **Consequence:** storage and comparison reuse the core without pulling in
  clap. Splitting further before use cases exist is avoided.

### ADR-002: `goblin` for PE and ELF parsing

- **Status:** accepted.
- **Decision:** use `goblin` 0.10.7 (MIT) for both formats.
- **Rationale:** mature maintained parser, exposes headers, sections, segments,
  PE imports/exports, and ELF symbol tables with one dependency. Avoids a
  general-purpose parser implementation.
- **Consequence:** parser behavior and errors are external. Future cross-parser
  research may intentionally add another parser, but not to duplicate baseline
  functionality silently.

### ADR-003: Versioned JSON report model

- **Status:** accepted.
- **Decision:** `InspectionReport` with `schema_version: 1`, stable field order,
  serde serialization, and a documented contract in
  [`inspection-schema-v1.md`](inspection-schema-v1.md).
- **Consequence:** breaking changes bump the schema version and update tests and
  documentation together. Additive optional fields may be introduced within a
  version only when consumers tolerate them; provenance fields should not churn.

### ADR-004: Operational errors vs. inspection diagnostics

- **Status:** accepted.
- **Decision:** missing files, directories, oversized inputs, I/O failures, and
  invalid options return `GemError` (exit 1). Malformed or unsupported binary
  content returns a successful report with diagnostics.
- **Rationale:** a researcher still benefits from hash, size, and strings when a
  parser rejects a sample; the failure must remain visible, not fatal or hidden.
- **Consequence:** exit 0 does not imply a clean parse. Consumers must inspect
  `diagnostics` and the presence of `pe`/`elf`.

### ADR-005: Explicit bounds and truncation

- **Status:** accepted.
- **Decision:** default maximum input 512 MiB; at most 100000 sections,
  segments, imports, exports, or symbols per category; at most 100000 strings;
  at most 4096 characters per string. Every truncation sets a flag or emits a
  diagnostic.
- **Rationale:** untrusted binaries control counts and lengths. Bounds prevent
  accidental memory exhaustion and make output predictable.
- **Consequence:** limits are documented and configurable where meaningful.
  Truncation is evidence, never silent.

### ADR-006: Harmless, reproducible fixtures

- **Status:** accepted.
- **Decision:** ELF fixtures are compiled from a tiny C source; PE32/PE32+ are
  generated byte by byte by a Python script. Generated binaries are kept small
  and checked in so tests do not require a compiler.
- **Consequence:** fixtures are obviously benign, contain no third-party
  binaries, and can be regenerated with `./fixtures/build.sh`. Changes to
  fixtures require a deliberate reason.

### ADR-007: Preserve raw values beside decoded values

- **Status:** accepted.
- **Decision:** report raw numeric fields (machine, characteristics, flags,
  section types, subsystem, OS ABI) alongside decoded lists/names, plus file
  offsets and virtual addresses.
- **Rationale:** normalized labels are interpretations; raw values let an
  analyst validate them and compare with other tools.

### ADR-008: No `unsafe`, no execution, no network

- **Status:** accepted.
- **Decision:** `#![forbid(unsafe_code)]` in core and store, no sample execution
  paths, no network clients.
- **Consequence:** any future native module (Milestone 7) must isolate and
  justify unsafe code in its own crate/module with tests, rather than weakening
  the core.

### ADR-009: SQLite through bundled `rusqlite`

- **Status:** accepted (Milestone 2).
- **Context:** the system has the SQLite runtime library but no development
  headers or linker-name symlink, so linking against the system copy is not
  reproducible.
- **Decision:** `rusqlite` 0.32.1 with the `bundled` feature, which compiles
  `libsqlite3-sys` 0.30.1 and SQLite 3.45.3 from source using the available C
  compiler. SQLite is MIT-licensed; `rusqlite` is MIT.
- **Consequence:** builds require a C compiler but not system SQLite packages.
  The bundled version is pinned by `Cargo.lock`, so on-disk behavior does not
  drift with the host.

### ADR-010: Content-addressed storage with SQLite metadata

- **Status:** accepted (Milestone 2).
- **Decision:** identify samples by SHA-256; store bytes at
  `samples/<first-two-hex>/<sha256>` under a data root; store metadata in a
  `samples` table keyed by the same digest. The digest-derived path is also
  stored in the row so verification never depends on re-deriving it.
- **Rationale:** identical content is deduplicated naturally; the database stays
  small; metadata and binary content can be backed up, moved, or verified
  independently; no user-controlled name reaches the filesystem.
- **Consequence:** re-importing known content verifies the stored copy instead of
  overwriting it. A corrupt or missing file is an integrity error, not a silent
  replacement.

### ADR-011: Import safety and atomicity

- **Status:** accepted (Milestone 2).
- **Decision:** reject source symlinks, re-check `(device, inode)` after opening,
  bound the read, write a unique temporary file, `fsync`, then `hard_link` into
  place (which cannot overwrite), and insert the metadata row in a transaction.
  Data directories are rejected if they are symlinks or non-directories.
- **Rationale:** the sample must be the exact bytes that were hashed, and a
  failed or racing import must not destroy existing evidence.
- **Consequence:** a crash can leave an orphaned content file, but never a
  truncated file at a digest path. The next import verifies and adopts a matching
  orphan. Non-matching content at a digest path is reported as an integrity
  failure.

### ADR-012: Registry schema versioning and JSON contract

- **Status:** accepted (Milestone 2).
- **Decision:** SQLite uses `PRAGMA user_version` with an explicit migration
  step; a database newer than the binary is refused. JSON output uses
  `schema_version: 1` and is documented in
  [`registry-schema-v1.md`](registry-schema-v1.md).
- **Consequence:** schema changes bump the relevant version and update the
  document and tests in the same change.

### ADR-013: Versioned evidence model and `gem-core` ownership

- **Status:** accepted (Milestone 3).
- **Decision:** place the Evidence & Provenance domain model (`EvidenceBundle`,
  `AnalysisEntity`, `ArtifactEntity`, `ObservationEntity`, `SourceLocation`,
  `RelationshipEntity`, `Confidence`, `VerificationStatus`), JSON validation, and
  `evidence_from_inspection` in `gem-core::evidence` with schema version `1`
  documented in [`evidence-schema-v1.md`](evidence-schema-v1.md).
- **Rationale:** future comparison (Milestone 4) and static analysis adapters
  (Milestone 5) need shared evidence types and validation without depending on
  SQLite or the CLI.

### ADR-014: SQLite v2 evidence persistence and non-overwrite policy

- **Status:** accepted (Milestone 3).
- **Decision:** bump `DB_SCHEMA_VERSION` to `2`, adding `analyses`, `artifacts`,
  `observations`, `observation_locations`, `relationships`, and
  `relationship_evidence` with `PRAGMA foreign_keys = ON` and `ON DELETE RESTRICT`.
  Evidence ingestion hashes the raw payload (`bundle_sha256`), validates all
  sample and observation references inside one transaction, and rejects any
  duplicate `analysis_id` with `StoreError::DuplicateAnalysis`.
- **Rationale:** silent overwrites or dangling references corrupt research
  traceability. Every relationship must cite at least one supporting observation,
  and every analysis preserves original artifact hashes and source metadata.

### ADR-015: Deterministic comparison in `gem-core`

- **Status:** accepted (Milestone 4).
- **Decision:** keep feature normalization and comparison report construction in
  `gem-core`, with registry access in `gem-store` and presentation in `gem-cli`.
  Version comparison reports independently at schema version 1.
- **Rationale:** comparisons must remain testable without SQLite and must link
  every match to evidence without adding storage or CLI dependencies to the core.
- **Consequence:** canonical values are derived alongside raw values; exact and
  normalized matches remain distinct, capped evidence links report truncation,
  missing data remains explicit, and no composite attribution score is used.

### ADR-016: Comparison query boundaries

- **Status:** accepted (Milestone 4).
- **Decision:** expose registry comparison and observation/feature queries
  through `gem-store`, while file comparisons inspect bytes through the existing
  core inspection API. JSON report output is a CLI responsibility.
- **Rationale:** researchers need reproducible local comparisons without a
  network service or duplicate parsing and normalization implementations.
- **Consequence:** registry comparisons depend on recorded evidence, so reports
  identify missing analyses and observations rather than treating unavailable
  evidence as absent.

### ADR-017: Version-gated static-analysis adapters

- **Status:** accepted (Milestone 5).
- **Decision:** convert bounded YARA structured match JSON and capa static JSON
  reports in `gem-core::adapters`; import Ghidra Evidence v1 bundles produced by
  a Python/Jython Ghidra script. Persist results through the existing evidence
  ingestion API.
- **Rationale:** adapters should preserve rule metadata, tool versions, source
  locations, and the original report hash without adding tool dependencies to
  the Rust build or invoking tools from GEM.
- **Consequence:** YARA input is a documented `yara-python`-shaped envelope,
  capa input is version-gated native static JSON, Ghidra output is an Evidence
  v1 bundle, and unsupported shapes or versions fail visibly.

### ADR-018: Function comparison is evidence-only

- **Status:** accepted (Milestone 6).
- **Decision:** scope function identity by sample and entry address (falling
  back to analysis/observation IDs), require at least two distinct registered
  samples, and report normalized names, exact metadata tuples, imported-call
  target sets, and exact Ghidra basic-block graph fingerprints separately.
- **Rationale:** function-level leads should retain analysis and observation
  provenance rather than collapsing into a similarity score.
- **Consequence:** graph fingerprints are reported only when exported graph
  data is present; call patterns can be incomplete; no code equivalence or
  attribution is inferred. See [`function-comparison-v1.md`](function-comparison-v1.md).

### ADR-019: The native PE experiment audits file-backed ranges

- **Status:** accepted (Milestone 7).
- **Decision:** reuse `goblin` for parsing and add deterministic file-offset
  accounting for headers, raw sections, COFF symbols/strings, certificate table,
  unclaimed internal ranges, and trailing overlay candidates, emitting a
  versioned report and Evidence v1 bundle with optional registry ingest.
- **Rationale:** answer a focused raw-file coverage question without duplicating
  a general PE parser or assigning semantic meaning to unclaimed bytes.
- **Consequence:** malformed ranges remain visible as diagnostics/errors;
  Authenticode validation, entropy, and semantic interpretation of unclaimed
  bytes are out of scope. See [`pe-layout-research-v1.md`](pe-layout-research-v1.md).

### ADR-020: Runtime evidence is imported, never launched

- **Status:** accepted (Milestone 8).
- **Decision:** accept bounded structured GDB event JSON that asserts a
  user-initiated session, bind it to a registered sample digest and debugger
  version, and correlate explicit prediction IDs across selected static/runtime
  analyses.
- **Rationale:** preserve manual researcher evidence without giving GEM any
  debugger-launch or target-execution path.
- **Consequence:** missing trace events are not evaluated; supplied outcomes
  retain confidence and verification states; `user_initiated` remains a report
  assertion. See [`runtime-evidence-v1.md`](runtime-evidence-v1.md).

### ADR-021: Offline corpus ingestion uses bounded readers and exact-pivot leads

- **Status:** accepted (corpus hardening, current working tree).
- **Decision:** read local VX-Underground directory trees and ZIP/7z archives
  with explicit depth/entry/size/uncompressed/ratio bounds and explicit password
  candidates; sanitize member names as display labels; send decompressed bytes
  directly to the CAS; persist multiple non-attribution provenance links in
  schema v3 `corpus_provenance`; recompute exact PE pivots from stored bytes for
  deterministic clustering and overlap leads.
- **Rationale:** local corpora are large, untrusted, and often mislabeled;
  research value comes from reproducible pivots and traceable local provenance,
  not from downloads, extraction to disk, or attribution inference.
- **Consequence:** no network client is used; archive passwords are redacted and
  never persisted; clustering covers exact `imphash`, `rich_hash`,
  `section_sha256`, `overlay_sha256`, `resource_sha256`, and
  `normalized_imports` only (no fuzzy hashing); folder/collection/report labels
  remain `unverified_external_label`. See [`../README.md`](../README.md) and
  [`registry-schema-v1.md`](registry-schema-v1.md).

## 5. Determinism rules

- Arrays preserve parser or on-disk order (sections, segments, imports, exports,
  symbols).
- Strings are sorted by `(offset, encoding)` with ASCII before UTF-16LE at the
  same offset.
- Sample listings are ordered by SHA-256.
- No hash-map iteration is serialized.
- Fields are emitted in struct declaration order by serde; pretty JSON is used.
- Inspection generates no timestamps; PE timestamps come from the file.
- Registration records the observed import time (`imported_at_unix`). This is
  provenance, not a reproducible property of the sample; every other registry
  field is deterministic for the same content and data root.
- Tests compare repeated inspection and listing output byte for byte.

## 6. Error and limit policy

Inspection:

- `GemError::Read` includes the path and source I/O error.
- `GemError::NotAFile` rejects directories and other non-regular files.
- `GemError::FileTooLarge` is checked from metadata and again after a capped
  read, guarding against files that grow concurrently.
- `GemError::InvalidOptions` covers impossible string limits.

Storage:

- `StoreError::SymlinkSource`, `SymlinkDirectory`, `NotADirectory`,
  `SourceChanged`, and `FileTooLarge` reject unsafe or unstable inputs.
- `StoreError::InvalidSha256` and `InvalidStoragePath` reject malformed digests
  and traversal attempts.
- `StoreError::Integrity` means recorded metadata and stored bytes disagree; the
  tool does not overwrite either side automatically.
- `StoreError::SchemaVersion` refuses databases created by a newer build.
- `StoreError::NotFound` is used for unknown digests during `show`/`verify`.

Corpus and archive bounds:

- Loose corpus symlinks/special entries and archive symlink/reparse/special
  entries are rejected with diagnostics; member paths reject absolute paths,
  drive/colon components, and `..` traversal.
- Default archive bounds: depth 2, 10,000 entries, 64 MiB per loose file and
  archive member, 2 GiB total uncompressed bytes per run, and 100:1 compression
  ratio above 1 MiB. Archive failures are structured diagnostics without
  password values.
- `--dry-run` opens no registry and writes nothing. Schema version 3 is refused
  below the current migration path only by explicit migration and refused above
  `DB_SCHEMA_VERSION` with `StoreError::SchemaVersion`.

Exit codes: clap usage errors exit 2; operational errors print `error: ...` and
exit 1; `sample verify` exits 1 when any sample fails verification even though
the report itself was produced; malformed binaries reported with diagnostics
exit 0; broken pipes after successful output exit 0.

## 7. Testing conventions

- Unit tests for pure logic (hash vectors, identification edges, string offsets,
  option validation, storage path checks).
- Integration tests in `crates/gem-core/tests/inspection.rs` against harmless
  fixtures, including malformed/truncated inputs.
- Registry tests in `crates/gem-store/tests/registry.rs` cover import, duplicate
  detection, tampering, missing files, symlink rejection, size limits, schema
  versioning, and path safety.
- CLI tests in `crates/gem-cli/tests/` use the compiled binary and parse JSON,
  covering errors, limits, determinism, registry flows, and environment-based
  data-root selection.
- New parser paths require positive fixture coverage and malformed-input
  coverage. New storage behavior requires failure-path coverage.
- Before advancing a milestone: `cargo fmt --all --check`, clippy with
  `--all-targets --all-features`, and `cargo test`.

## 8. Deferred decisions

- Sample deletion, garbage collection, and registry compaction (not scheduled).
- Multi-process/locking stress testing beyond SQLite's own locking (not yet
  performed; see current limitations in [`../README.md`](../README.md)).
- Built-in fuzzy hashing (for example TLSH/ssdeep) and dynamic unpacking or
  emulation (not implemented; corpus clustering remains exact-pivot only).
- Cross-parser disagreement analysis and additional PE normalization fields
  (delay-load/bound imports, resources/certificate contents, Rich headers in the
  normal inspection report) are future work.
- Automated Python `pefile` parity and opt-in Corkami PE corpus checks are not
  present in this checkout.

These decisions are deliberately deferred until a concrete research workflow
requires them.
