# GEM — Goop Exploring Machine

GEM is an offline-first research engine for inspecting PE and ELF binaries and
connecting evidence across samples. It complements specialist tools instead of
replacing them, and it never executes a sample.

**Status:** Milestones 0–8 are implemented. GEM can identify, hash, inspect, and
extract strings from harmless PE32, PE32+, and ELF fixtures; register samples in
a local SQLite-backed, content-addressed store; verify stored bytes against
recorded digests; and ingest, persist, query, and deterministically export
versioned evidence and provenance bundles. It can import YARA, capa, and Ghidra
static-analysis evidence, compare binaries and stored evidence across samples,
run an experimental PE raw-range audit, and import researcher-collected GDB
events for static/runtime correlation. Reports expose evidence gaps and
limitations; GEM does not launch debuggers or infer authorship from similarity.

See [`context.md`](context.md) for product principles and [`todo.md`](todo.md)
for the full milestone plan. The complete documentation index is
[`docs/README.md`](docs/README.md).

The adapter and function-report contracts are documented in
[`docs/analysis-adapters-v1.md`](docs/analysis-adapters-v1.md) and
[`docs/function-comparison-v1.md`](docs/function-comparison-v1.md).
Milestone 7 and 8 workflows are documented in
[`docs/pe-layout-research-v1.md`](docs/pe-layout-research-v1.md) and
[`docs/runtime-evidence-v1.md`](docs/runtime-evidence-v1.md).

## Safety

- Files are parsed as bytes only. Nothing is loaded, executed, or emulated.
- The network is not used at runtime.
- Input size, report entry counts, and extracted string lengths are bounded.
- Samples are stored by SHA-256; source file names never become path components.
- Imports reject symlinks, verify the opened file's identity, write atomically
  with no-clobber semantics, and verify duplicates instead of overwriting them.
- Malformed binaries do not abort inspection: GEM reports what it could hash and
  parses format metadata only when the parser succeeds, with diagnostics.

## Build

Requirements:

- Rust 1.85 or newer with Cargo (edition 2024).
- A C compiler for the bundled SQLite build (GCC or Clang).

```bash
cargo build --release
./target/release/gem --help
```

SQLite is compiled from the `libsqlite3-sys` bundle (SQLite 3.45.3); no system
SQLite development package is required.

## Usage

### Inspection

```bash
# Full structured inspection (human-readable)
gem inspect fixtures/binaries/pe_x86_64.exe

# Deterministic JSON for downstream processing
gem inspect fixtures/binaries/elf_x86_64_shared.so --json

# Identify format/architecture and compute SHA-256
gem identify fixtures/binaries/elf_x86_64_stripped

# Extract ASCII and UTF-16LE strings with file offsets
gem strings fixtures/binaries/elf_x86_64_executable --min-string-length 8

# Hash a large file without loading it all into memory
gem hash /path/to/sample
```

### Sample registry

```bash
# Register a file; prints the digest and content-addressed storage path
gem sample import fixtures/binaries/pe_x86_64.exe

# Importing identical content again verifies the stored copy and reports it
gem sample import fixtures/binaries/pe_x86_64.exe

# Deterministic listing ordered by SHA-256
gem sample list

# Metadata for one sample
gem sample show 124502fce993694e2cd4b90bd19993ff3fbdba8a59f1f7677fd96c6f7facdb0c

# Verify every registered sample (omit the digest) or one sample
gem sample verify
gem sample verify <sha256> --json
```

### Evidence & provenance

```bash
# Run native inspection on a verified stored sample and persist as an analysis
gem evidence inspect <sha256> --analysis-id pe-native-1

# Ingest an external versioned Evidence JSON v1 bundle
gem evidence import evidence.json --json

# List analyses and inspect provenance + artifacts
gem evidence analyses --sample <sha256>
gem evidence show pe-native-1

# Query observations and relationships with provenance
gem evidence observations --sample <sha256> --type import --status verified --json
gem evidence relationships --analysis <analysis_id> --json

# Retrieve verification status counts and export deterministic Evidence JSON v1
gem evidence status --sample <sha256> --json
gem evidence export pe-native-1
```

### Cross-sample comparison and queries

```bash
# Compare files without executing them
gem compare files fixtures/binaries/pe_x86_64.exe fixtures/binaries/pe_x86_32.exe --json

# Compare registered samples after recording evidence
gem compare samples <sha256-a> <sha256-b> --json --output comparison.json
gem compare samples --all --type import --normalized-only

# Search stored observations and feature evidence
gem query observations --sample <sha256> --type import --value Sleep --match contains --json
gem query feature --type import --value 'KERNEL32.dll!Sleep' --match both --json
gem query shared <sha256> --json
```

Comparison and query fields, normalization rules, ordering, limits, and
non-conclusions are documented in
[`docs/comparison-schema-v1.md`](docs/comparison-schema-v1.md). Similarity is
an investigative lead, not an attribution result.

### Static analysis imports

```bash
gem analysis import yara yara-results.json --sample <sha256> --analysis-id yara-2026-01
gem analysis import capa capa-results.json --sample <sha256> --analysis-id capa-2026-01
gem analysis import ghidra ghidra-evidence.json --sample <sha256> --analysis-id ghidra-2026-01
```

YARA imports use a documented `yara-python` structured JSON envelope; capa
imports accept supported native static JSON result documents. The
[`adapters/ghidra_export.py`](adapters/ghidra_export.py) Ghidra script exports
function, symbol, reference, and optional decompiler evidence. GEM imports
result files only and does not launch these tools. Format, version support, and
limitations are specified in [`docs/analysis-adapters-v1.md`](docs/analysis-adapters-v1.md).

Registry commands accept `--data-dir <path>` (global to `gem sample`). The data
root is resolved in this order:

1. `--data-dir`
2. `GEM_DATA_DIR`
3. `$XDG_DATA_HOME/gem`
4. `$HOME/.local/share/gem`
5. `./data`

The default therefore lives outside the Git working tree. Each registry contains
`registry.sqlite3` and a `samples/` subtree:

```text
<data-root>/
├── registry.sqlite3
└── samples/
    └── 12/
        └── 124502fce993694e2cd4b90bd19993ff3fbdba8a59f1f7677fd96c6f7facdb0c
```

Inspection options:

| Option | Applies to | Meaning |
|---|---|---|
| `--json` | all commands | Emit deterministic JSON |
| `--no-strings` | `inspect` | Skip string extraction |
| `--min-string-length N` | `inspect`, `strings` | Minimum characters per string (default 4) |
| `--max-string-length N` | `inspect`, `strings` | Maximum characters retained per run (default 4096) |
| `--max-strings N` | `inspect`, `strings` | Total extraction cap (default 100000) |
| `--string-encoding ascii\|utf16le\|all` | `inspect`, `strings` | Encodings to scan |
| `--max-file-size BYTES` | `inspect`, `identify`, `strings`, `sample import` | Refuse larger inputs (default 512 MiB) |

Exit codes: `0` for a completed inspection or a clean verification, `1` for
operational errors and failed verification, and clap's usage code for invalid
command lines. A malformed binary reported with diagnostics is still exit `0`.

## What is extracted

- SHA-256, file size, format, architecture, bitness, and endianness.
- PE: COFF/optional header metadata, entry point with RVA/VA/file offset,
  sections with characteristics, imports with IAT RVAs and file offsets,
  exports with forwarders, and COFF symbols.
- ELF: header metadata, sections, segments, interpreter, soname, DT_NEEDED
  libraries, dynamic imports/exports, and static symbols. Every entry keeps its
  virtual address and file offset where applicable.
- ASCII (`0x20`–`0x7e`) and UTF-16LE strings with byte offsets, configured
  minimum length, maximum length, and truncation markers.

JSON contracts:

- Inspection: [`docs/inspection-schema-v1.md`](docs/inspection-schema-v1.md)
- Registry and storage: [`docs/registry-schema-v1.md`](docs/registry-schema-v1.md)
- Evidence and provenance: [`docs/evidence-schema-v1.md`](docs/evidence-schema-v1.md)
- Comparison and query reports: [`docs/comparison-schema-v1.md`](docs/comparison-schema-v1.md)
- Static analysis adapters: [`docs/analysis-adapters-v1.md`](docs/analysis-adapters-v1.md)
- Milestone 3 verification: [`docs/phase3-report.md`](docs/phase3-report.md)
- Milestone 4 verification: [`docs/phase4-report.md`](docs/phase4-report.md)

## Repository layout

```text
crates/gem-core/       Parsing, normalization, hashing, string extraction, evidence model
  src/model.rs         Versioned serializable report model
  src/evidence.rs      Evidence & provenance domain model, validation, report conversion
  src/inspect.rs       Orchestration and bounded file reading
  src/identify.rs      Magic-based format identification
  src/pe.rs            PE normalization with goblin
  src/elf.rs           ELF normalization with goblin
  src/strings.rs       Bounded string extraction
  src/hash.rs          Streaming and in-memory SHA-256
  src/error.rs         Structured operational errors
crates/gem-store/      SQLite registry, evidence persistence, content-addressed storage
  src/model.rs         Sample, analysis, artifact, observation, relationship records
  src/paths.rs         Digest layout and path-safety checks
  src/registry.rs      Schema v1, migrations, import, lookup, verification
  src/evidence.rs      Schema v2 evidence tables, ingestion, retrieval
  src/error.rs         Structured storage and evidence errors
crates/gem-cli/        `gem` binary
docs/                  Environment, architecture, schema, and phase reports
fixtures/              Harmless PE/ELF fixtures and their generators
```

## Testing

```bash
cargo fmt --all --check
cargo clippy --all-targets --all-features
cargo test
```

The suite covers PE32 and PE32+ headers/imports/exports/symbols, ELF
executables, shared objects, relocatable objects, stripped binaries, malformed
inputs, deterministic JSON, string offsets and limits, CLI error paths,
broken-pipe behavior, registry import/duplicate/verification flows, tampering and
missing-file detection, symlink and traversal rejection, schema versioning, and
data-root resolution.

## Fixtures

All fixtures are harmless and generated locally:

```bash
./fixtures/build.sh
```

ELF fixtures are compiled from `fixtures/src/elf_fixture.c` with the host GCC.
PE fixtures are assembled byte by byte by
`fixtures/generate_pe_fixture.py`, so no Windows cross-compiler is required. GEM
never runs these binaries. See [`fixtures/README.md`](fixtures/README.md).

## Current limitations

- PE delay-load imports, bound imports, resources, certificates, and Rich
  headers are not normalized yet.
- PE import hints are not exposed separately from ordinals by the parser output.
- ELF import provenance is symbol-level; relocations are not yet associated with
  imports.
- Strings are printable ASCII only (no Latin-1 or arbitrary UTF-8 detection) and
  are not decoded from compressed or packed data.
- The registry stores samples and evidence/provenance records. Cross-sample
  feature normalization and comparison are described in
  [`docs/comparison-schema-v1.md`](docs/comparison-schema-v1.md).
- Sample deletion, garbage collection, and multi-process stress testing are not
  implemented. SQLite enforces uniqueness and uses a busy timeout, but
  concurrent imports have not been load-tested.
- `sample verify` detects corruption and missing files but never repairs them
  automatically; re-importing matching content is the only adoption path.
- One parser (goblin) is used per format; cross-parser disagreement analysis is
  future research.
- No external tool integrations yet (YARA, capa, Ghidra).

Milestone 0–3 findings and baselines are in
[`docs/phase0-environment.md`](docs/phase0-environment.md),
[`docs/architecture.md`](docs/architecture.md),
[`docs/phase1-report.md`](docs/phase1-report.md),
[`docs/phase2-report.md`](docs/phase2-report.md), and
[`docs/phase3-report.md`](docs/phase3-report.md).
