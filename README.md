# GEM — Goop Exploring Machine

GEM is an offline-first PE/ELF binary research and cross-sample correlation tool for local corpora such as VX-Underground.
It parses bytes only, never executes or emulates samples, makes no runtime network calls, and does not scrape or download samples.
Similarity results and external corpus labels are investigative leads, never attribution.

[![CI](https://github.com/codingseeker/gem/actions/workflows/ci.yml/badge.svg)](https://github.com/codingseeker/gem/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

## Current capabilities (implemented)

- **Static triage (PE/ELF):** `gem inspect|triage|iocs|report|yara draft` with deterministic JSON/Markdown, SHA-256 identity, strings/IOCs, PE triage (imphash, Rich header + `rich_hash_md5`, entropy, overlay, TLS/delay/security/resources, anomalies, toolchain/packer indicators), and ELF triage parity (file/section entropy, GNU Build-ID, PT_INTERP/RPATH/RUNPATH/SONAME, NX/PIE/RELRO/stack-canary evidence, deterministic `elf_import_hash_sha256`, structural anomalies).
- **Local corpus & correlation:** offline VX-Underground ingestion (`zip`/`7z`, password policy, provenance/companion reports), SQLite/CAS registry, exact pivots (`imphash`, `rich_hash`, section/overlay/resource/import hashes, ELF build-id/import-hash), bounded TLSH fuzzy similarity (`--max-tlsh-samples`, fail-closed), `gem corpus stats/cluster/report/provenance`.
- **Analyst workspace:** `gem tag/note/case` for local tags, notes, and case workspaces (surfaced in triage/report), `gem sample export` (password-protected ZIP or explicit raw `--i-understand-risks`) with CAS verification + no-clobber/symlink refusal, `gem sample remove --purge-blob`, and `gem gc --dry-run`.
- **Evidence & adapters (import-only):** Evidence v1 bundles, normalized feature comparison (`gem compare`/`gem query`), and adapters for `yara-python` JSON envelope, native `yara-x` JSON, `yara -s -m` text, capa JSON, Ghidra export bundle, Mandiant FLOSS JSON, and manual GDB runtime evidence.
- **Ergonomics & release:** `gem completions bash|zsh|fish`, prebuilt release binaries workflow, deterministic scale benchmark (`crates/gem-cli/tests/scale_benchmark.rs`, ignored), and opt-in adversarial/corpus harnesses (`GEM_CORKAMI_DIR`, `GEM_ELF_CORPUS_DIR`).

## Worked example: synthetic VX-Underground-layout tree

The setup below builds a harmless synthetic corpus from the checked-in PE/ELF fixtures. It uses `zip` and `7z` only to create local test archives; GEM itself performs no network access and never runs anything in the tree.

```bash
DEMO=/tmp/gem-vxug-demo
rm -rf "$DEMO"
mkdir -p \
  "$DEMO/corpus/APTs/2024/2024.05.01 MockCampaignA/Samples" \
  "$DEMO/corpus/APTs/2024/2024.05.01 MockCampaignA/Papers" \
  "$DEMO/corpus/APTs/2025/2025.02.10 MockCampaignB/Samples" \
  "$DEMO/corpus/Samples/OpenSourceMalware" \
  "$DEMO/build"

cp fixtures/binaries/pe_x86_64.exe "$DEMO/build/sample_a.exe"
python3 - "$DEMO/build/sample_a.exe" "$DEMO/build/pe_b.exe" <<'PY'
import sys
from pathlib import Path
data = bytearray(Path(sys.argv[1]).read_bytes())
data[0x88:0x8c] = bytes([0x11, 0x22, 0x33, 0x44])
Path(sys.argv[2]).write_bytes(data)
PY
printf '%%PDF-1.4\nsynthetic harmless report\n' > \
  "$DEMO/corpus/APTs/2024/2024.05.01 MockCampaignA/Papers/MockCampaignA_Report.pdf"
printf 'harmless clutter\n' > "$DEMO/corpus/Samples/OpenSourceMalware/README.txt"
cp fixtures/binaries/elf_x86_64_stripped "$DEMO/corpus/Samples/OpenSourceMalware/elf_sample"
( cd "$DEMO/build" && zip -q -P infected -j \
  "$DEMO/corpus/APTs/2024/2024.05.01 MockCampaignA/Samples/sample_a.zip" sample_a.exe )
( cd "$DEMO/build" && 7z a -bd -y \
  "$DEMO/corpus/APTs/2025/2025.02.10 MockCampaignB/Samples/nested.7z" pe_b.exe sample_a.exe >/dev/null )

export GEM_DATA_DIR="$DEMO/data"
```

Run the five commands from the repository root:

```bash
gem corpus import vxug "$DEMO/corpus" --vxug-default-password --inspect
gem inspect fixtures/binaries/pe_x86_64.exe --json
gem corpus provenance 124502fce993694e2cd4b90bd19993ff3fbdba8a59f1f7677fd96c6f7facdb0c
gem corpus cluster --by imphash --json
gem query shared 124502fce993694e2cd4b90bd19993ff3fbdba8a59f1f7677fd96c6f7facdb0c
```

Verified output (release build, `/tmp/gem-vxug-demo`, abbreviated only where marked):

```text
$ gem corpus import vxug "$DEMO/corpus" --vxug-default-password --inspect
corpus import (vx-underground) dry_run=false data=/tmp/gem-vxug-demo/data
input: /tmp/gem-vxug-demo/corpus
scanned_files=5 archives_opened=2 archive_entries_seen=3
samples_imported=3 pe_imported=2 elf_imported=1 duplicate_cas_hits=1
pe_samples_seen=3 elf_samples_seen=1 skipped_non_binaries=1 skipped_format_filtered=0 skipped_oversize=0
provenance_links_created=4 duplicate_provenance_links=0 cross_collection_provenance_links=1
companion_hashes=1
inspections (3):
  124502fce993694e2cd4b90bd19993ff3fbdba8a59f1f7677fd96c6f7facdb0c APTs/2024/2024.05.01 MockCampaignA/Samples/sample_a.zip!/sample_a.exe 2070 bytes format=pe imphash=0fbf8822bc0d6f9905c87f1296c3b22f rich_hash=- sections=1 overlay=e70b800d7cf5fb5f592682fa55589ca810a49fd4c82efbf4bee0aef97aa83b45 resource=-
  f168064d13c03ffc6494316881a37e1cac07c18bdbc2d074524b7eb07ac575a6 APTs/2025/2025.02.10 MockCampaignB/Samples/nested.7z!/pe_b.exe 2070 bytes format=pe imphash=0fbf8822bc0d6f9905c87f1296c3b22f rich_hash=- sections=1 overlay=e70b800d7cf5fb5f592682fa55589ca810a49fd4c82efbf4bee0aef97aa83b45 resource=-
  dc26c0e30d0d144f1efd58057dd4cb88fbe084f1da57ec4a10cec33557314265 Samples/OpenSourceMalware/elf_sample 10848 bytes format=elf imphash=- rich_hash=- sections=0 overlay=- resource=-
```

```text
$ gem inspect fixtures/binaries/pe_x86_64.exe --json
// Selected fields from the emitted schema-v1 JSON; strings entries omitted and pe_triage shown in full.
{
  "schema_version": 1,
  "path": "fixtures/binaries/pe_x86_64.exe",
  "size_bytes": 2070,
  "sha256": "124502fce993694e2cd4b90bd19993ff3fbdba8a59f1f7677fd96c6f7facdb0c",
  "format": "pe",
  "architecture": {
    "name": "x86_64",
    "bits": 64,
    "endianness": "little"
  },
  "pe": {
    "machine": "x86_64",
    "is_64_bit": true,
    "timestamp": 1694498816,
    "subsystem": "windows_cui",
    "entry_point": {
      "rva": 4096,
      "virtual_address": 5368713216,
      "file_offset": 1024,
      "section": ".text"
    },
    "sections": [
      {
        "name": ".text",
        "virtual_address": 4096,
        "virtual_size": 512,
        "raw_offset": 1024,
        "raw_size": 1024,
        "characteristics_raw": 1610612768,
        "flags": ["code", "execute", "read"]
      }
    ],
    "libraries": ["KERNEL32.dll"],
    "imports": [
      {
        "library": "KERNEL32.dll",
        "name": "Sleep",
        "ordinal": 0,
        "by_ordinal": false,
        "iat_rva": 4320,
        "iat_file_offset": 1248
      },
      {
        "library": "KERNEL32.dll",
        "name": "GetTickCount",
        "ordinal": 0,
        "by_ordinal": false,
        "iat_rva": 4328,
        "iat_file_offset": 1256
      }
    ]
  },
  "pe_triage": {
    "imphash": "0fbf8822bc0d6f9905c87f1296c3b22f",
    "rich_header": null,
    "entropy": {
      "full_file": 0.7784,
      "sections": [
        {
          "index": 0,
          "name": ".text",
          "raw_offset": 1024,
          "raw_size": 1024,
          "hashed_size": 1024,
          "entropy": 0.845,
          "clamped_to_eof": false
        }
      ],
      "overlay": 3.0717
    },
    "overlay": {
      "offset": 2048,
      "size": 22,
      "sha256": "e70b800d7cf5fb5f592682fa55589ca810a49fd4c82efbf4bee0aef97aa83b45",
      "entropy": 3.0717,
      "overlaps_security_directory": false,
      "accounted_by_security_directory": false,
      "classification": "unaccounted"
    },
    "anomalies": [
      {
        "code": "entrypoint_in_last_section",
        "message": "entry point RVA 0x1000 lies in the last section table entry 0 (\".text\")",
        "file_offset": 168,
        "section_index": 0,
        "section_name": ".text",
        "value": "0x1000"
      }
    ],
    "tls_callbacks": null,
    "delay_imports": null,
    "security_directory": null,
    "resources": null,
    "diagnostics": []
  },
  "elf": null,
  "strings": {
    "min_length": 4,
    "max_length": 4096,
    "encodings": ["ascii", "utf16le"],
    "truncated": false
  },
  "diagnostics": []
}
```

`gem inspect --json` emits raw-byte PE triage under `pe_triage` for identifiable PE inputs, including partial results with diagnostics when the full parser rejects a malformed image (`pe` is then `null`). Triage covers Mandiant/`pefile`-compatible `imphash`, decoded Rich header metadata and `rich_hash_md5`, deterministic Shannon entropy for the full file/sections/overlay, overlay classification, evidence-backed structural anomalies (never verdicts), and bounded cycle-safe TLS callback, delay-load, security-directory metadata, and resource leaf summaries. The same shared raw-byte layer feeds `gem corpus import vxug ... --inspect`, whose machine-readable `inspections[]` entries include both `pe_triage` and the clustering-oriented `pe_pivots`:

```json
{
  "format": "pe",
  "path": "APTs/2024/2024.05.01 MockCampaignA/Samples/sample_a.zip!/sample_a.exe",
  "pe_pivots": {
    "imphash": "0fbf8822bc0d6f9905c87f1296c3b22f",
    "normalized_imports": ["kernel32!gettickcount", "kernel32!sleep"],
    "overlay_sha256": "e70b800d7cf5fb5f592682fa55589ca810a49fd4c82efbf4bee0aef97aa83b45",
    "resource_sha256": null,
    "rich_hash": null,
    "section_sha256": ["ed66170b27490439285ad9c3f9f285ce7c21fbf74654130db743d7edb484d7fd"]
  },
  "sha256": "124502fce993694e2cd4b90bd19993ff3fbdba8a59f1f7677fd96c6f7facdb0c",
  "size_bytes": 2070
}
```

`rich_hash` is `null` here because the synthetic fixture has no Rich header; when present it is derived from the Rich-header hash also exposed as `pe_triage.rich_header.rich_hash_md5`. `pe_pivots` remains the exact clustering contract; per-section/full-file entropy, overlay classification, structural anomalies, and bounded structure summaries are in `pe_triage`. For a file-range audit view, use `gem native pe-layout` (see below).

```text
$ gem corpus provenance 124502fce993694e2cd4b90bd19993ff3fbdba8a59f1f7677fd96c6f7facdb0c
data: /tmp/gem-vxug-demo/data
sha256: 124502fce993694e2cd4b90bd19993ff3fbdba8a59f1f7677fd96c6f7facdb0c
size_bytes: 2070
format: pe
provenance_records: 2
  record 1 source=vx-underground collection=APTs folder_label=2024.05.01 MockCampaignA verification_status=unverified_external_label origin=vx-underground-local-corpus
    source_url: https://vx-underground.org/
    archive_chain: sample_a.zip sha256=047b36b6eefd713380ea5854c5ffd0e4700467baccff6b83e1303f688c54b8dd member=sample_a.exe
    companion_report: MockCampaignA_Report.pdf 35 bytes sha256=c7d144540bfe746347cdaaa81d11425fb851630eab611818e02ab7afb076476a
  record 3 source=vx-underground collection=APTs folder_label=2025.02.10 MockCampaignB verification_status=unverified_external_label origin=vx-underground-local-corpus
    source_url: https://vx-underground.org/
    archive_chain: nested.7z sha256=e64554eab22828d7cfb5c15fb37c61e9ab404302a0437be05becd6393725e813 member=sample_a.exe
```

Archive container hashes depend on the archive writer/run; sample digests, counters, pivots, and labels are deterministic for the same synthetic inputs.

```text
$ gem corpus cluster --by imphash --json
// Selected fields reformatted for brevity; values are verbatim from schema-v1 JSON.
{
  "schema_version": 1,
  "by": ["imphash"],
  "min_size": 2,
  "clusters": [
    {
      "pivot": "imphash",
      "value": "0fbf8822bc0d6f9905c87f1296c3b22f",
      "evidence_count": 2,
      "collections": ["APTs"],
      "folder_labels": [
        "2024.05.01 MockCampaignA",
        "2025.02.10 MockCampaignB"
      ],
      "cross_label_collision": true,
      "cross_collection_overlap": false,
      "lead": true
    }
  ],
  "cross_label_collisions": [
    {
      "kind": "cross_label_pivot_collision",
      "pivot": "imphash",
      "evidence_count": 2,
      "folder_labels": [
        "2024.05.01 MockCampaignA",
        "2025.02.10 MockCampaignB"
      ]
    }
  ],
  "identical_sha_overlaps": [
    {
      "kind": "cross_label_identical_sha_overlap",
      "sha256": "124502fce993694e2cd4b90bd19993ff3fbdba8a59f1f7677fd96c6f7facdb0c",
      "collections": ["APTs"],
      "folder_labels": [
        "2024.05.01 MockCampaignA",
        "2025.02.10 MockCampaignB"
      ]
    }
  ],
  "non_conclusions": [
    "Clusters and overlaps are investigative leads only; they do not establish attribution, common authorship, or campaign linkage.",
    "VX-Underground folder, collection, and report labels are local, unverified external labels."
  ]
}
```

```text
$ gem query shared 124502fce993694e2cd4b90bd19993ff3fbdba8a59f1f7677fd96c6f7facdb0c
data: /tmp/gem-vxug-demo/data
target sample: 124502fce993694e2cd4b90bd19993ff3fbdba8a59f1f7677fd96c6f7facdb0c  compared_peers=2  matching_peers=0
target missing evidence:
  analysis: No analyses are recorded for sample 124502fce993694e2cd4b90bd19993ff3fbdba8a59f1f7677fd96c6f7facdb0c; run `gem evidence inspect` or import analysis evidence first. (no_analyses)
non-conclusion: Shared features identify candidate investigative leads only; inspect supporting observations, missing evidence, and raw locations before drawing conclusions.
```

`gem query shared` uses recorded **evidence observations**, not corpus pivots. To get shared-feature peers after corpus import, record evidence for samples (for example `gem evidence inspect <sha256> --analysis-id <id> --json` on at least two samples) and run the query again.

## Security, parser safety, and lab boundary

- **Bytes only.** Parsing, inspection, archive reading, evidence adaptation, and comparison never load, execute, or emulate a sample. No runtime command starts a debugger, analyzer, or sample process.
- **No network.** The workspace has no network client dependency and no download/scrape path. The VX-Underground source URL is stored as provenance text and is never fetched. A corpus integration test checks dependency manifests for network clients.
- **Explicit bounds.**
  - File inspection defaults to 512 MiB (`--max-file-size`), at most 100,000 strings, 4–4096 characters per string, and bounded structural collections/diagnostics.
  - `corpus import vxug` defaults to loose-file limit 64 MiB, archive member limit 64 MiB (`--max-entry-size` overrides), nested archive depth 2, 10,000 archive entries, 2 GiB total uncompressed bytes per run, and compression ratio 100:1 for entries over 1 MiB. Every limit is configurable where exposed by the CLI.
  - Evidence/analysis/runtime JSON imports default to 64 MiB (`--max-file-size`).
- **Archive and path safety.** Loose corpus scans reject symbolic links and special filesystem entries. ZIP/7z members are read into bounded buffers; archive member names are sanitized display/provenance labels and are never written to filesystem paths. Absolute paths, drive/colon components, `..` traversal, symlinks, reparse points, and special entries are rejected with structured diagnostics. Encrypted archives use only explicitly supplied password candidates; the conventional VX-Underground default is tried only with `--vxug-default-password`. Password values are redacted from diagnostics, errors, debug output, and storage.
- **Direct-to-CAS ingestion.** Decompressed archive members and loose sample bytes are passed directly to `Registry::import_bytes`, which inspects, hashes, and stores the same buffer. No archive member is extracted to a temporary tree.
- **Symlink/TOCTOU and atomic writes.** Sample import rejects symlink sources, rechecks the opened file identity (device/inode on Unix), writes a unique temp file with `create_new`, flushes/fsyncs it, and publishes with a no-clobber hard link at `samples/<ab>/<sha256>`. Duplicate imports verify stored bytes instead of overwriting; an existing orphan is verified before adoption. Data-root and `samples/` directories are checked for symlinks.
- **SQLite durability and schema validation.** Connections set `foreign_keys = ON`, `journal_mode = WAL`, `synchronous = FULL`, and a 5000 ms busy timeout. Tables are `STRICT`, foreign keys use `ON DELETE RESTRICT`, and `PRAGMA user_version` migration refuses databases newer than the supported schema (`DB_SCHEMA_VERSION = 6`; current schema v6 includes `corpus_provenance`, TLSH/correlation indexes, and analyst workspace tables: `sample_tags`, `sample_notes`, `cases`, `case_samples`). Evidence bundles are validated before insertion in a transaction.
- **Graceful partial triage.** Malformed or truncated binaries still report SHA-256, size, identification, and diagnostics and exit `0`; corpus scans continue past per-file/archive diagnostics and report them in the import summary. Operational failures (unreadable input, invalid options, integrity errors) exit `1`.

**Safe handling boundary for live corpora.** Treat real malware corpora as untrusted input even though GEM is static-only. Run imports and analysis inside an isolated, snapshotable VM with no network path to production systems; keep live samples outside the Git working tree and never commit them to the repository. GEM provides parser bounds and path-safety checks, not a general-purpose malware sandbox or host-isolation boundary.

## Capabilities

| Capability | Verified current behavior | Boundaries |
|---|---|---|
| **Native PE Triage** | `inspect`/`identify`/`strings`/`hash` report PE32/PE32+ headers, sections, entry-point file offsets, imports, exports, symbols, and strings. Raw-byte `pe_triage` adds Mandiant/`pefile`-compatible `imphash`, decoded Rich headers, full-file/section/overlay entropy, overlay classification, evidence-backed anomalies, and bounded cycle-safe TLS/delay-load/security-directory/resource summaries, including partial triage when full parsing fails. `native pe-layout` audits file-backed PE ranges and emits Evidence v1 with optional `--ingest`. | Static parsing only. Bound imports are not normalized; security/certificate and resource summaries are metadata only and are never trust or reputation verdicts. Anomalies are structural observations, not maliciousness scores. Corpus pivots separately retain clustering fields (`rich_hash`, `resource_sha256`, section hashes, `overlay_sha256`, `normalized_imports`). |
| **Native ELF Inspection** | Header metadata, sections, segments, interpreter, soname, `DT_NEEDED`, dynamic imports/exports, static symbols, and strings, all with addresses/offsets where available. | Imports are symbol-level; relocations are not tied to imports. Static analysis only. |
| **Offline Corpus & Provenance (`vx-underground`)** | `corpus import vxug`, `stats`, `cluster`, and `provenance`; local directory or archive input; bounded nested ZIP/7z traversal; VXUG layout classification for APTs, `Samples/<collection>`, and `Samples/Families/<family>`; deduplicated CAS samples with multiple provenance links; companion PDF/TXT/MD hashes; exact pivots and non-attribution leads. | No scraping/downloading, no network, no live execution. Passive folder/collection/report labels are marked `unverified_external_label`; clustering uses exact pivots only and never proves attribution or common authorship. |
| **External Static Adapters (YARA, capa, Ghidra)** | `analysis import` converts bounded YARA structured JSON envelopes, capa native static JSON, and Ghidra Evidence v1 exports (via `adapters/ghidra_export.py`); `runtime import/correlate` handles manually collected GDB JSON and explicit prediction IDs. | GEM imports result files only; it does not launch YARA, capa, Ghidra, or GDB, parse terminal output, or promote tool findings to attribution. |
| **Cross-Sample Store/Query** | SQLite registry and content-addressed store; evidence v1 import/inspect/query/export; `compare files|samples|functions`; `query observations|feature|shared`; deterministic reports with explicit missing evidence and non-conclusions. | Local single-host SQLite use; shared/function queries depend on recorded evidence, not `inspect` metadata alone. No composite similarity/attribution score. |

## Quickstart

Requirements: Rust 1.85+ (edition 2024), Cargo, and a C compiler for bundled SQLite (SQLite 3.45.3 via `rusqlite` 0.32.1). No system SQLite development package is required.

```bash
cargo build --release
./target/release/gem --help
./target/release/gem --version
```

All commands that read or write the registry resolve the data root in this order:

1. `--data-dir <path>`
2. `GEM_DATA_DIR`
3. `$XDG_DATA_HOME/gem`
4. `$HOME/.local/share/gem`
5. `./data`

The default is outside the Git working tree. The root contains `registry.sqlite3` and `samples/<first-two-hex>/<sha256>`. The registry refuses symlinked data roots/subdirectories and refuses databases created by a newer schema.

## CLI reference

### Inspection: `inspect`, `identify`, `strings`, `hash`

```text
gem inspect <PATH> [--json] [--no-strings]
  [--min-string-length N] [--max-string-length N] [--max-strings N]
  [--string-encoding ascii|utf16le|all] [--max-file-size BYTES]
gem identify <PATH> [--json] [--max-file-size BYTES]
gem strings <PATH> [--json] [--min-string-length N] [--max-string-length N]
  [--max-strings N] [--string-encoding ascii|utf16le|all] [--max-file-size BYTES]
gem hash <PATH> [--json]
```

- `inspect` emits the full Inspection Report schema v1; `--no-strings` omits string extraction. Defaults: min length 4, max length 4096, max strings 100000, encoding `all`, file limit 512 MiB.
- `identify` reports format, architecture, size, and SHA-256 (the JSON output uses the inspection report shape with strings disabled).
- `strings` emits `{schema_version, path, strings}` JSON when `--json` is set.
- `hash` streams SHA-256 without loading the whole file; no file-size limit is applied.

### Samples: `sample`

```text
gem sample [--data-dir PATH] import <PATH> [--json] [--max-file-size BYTES]
gem sample [--data-dir PATH] list [--json]
gem sample [--data-dir PATH] show <SHA256> [--json]
gem sample [--data-dir PATH] verify [SHA256] [--json]
```

- `import` stores one regular file in the CAS and returns `status: "imported"` or `"duplicate"` (duplicates verify the existing copy; mismatches are integrity errors).
- `list` is ordered by SHA-256. `show` requires a 64-character lowercase hex digest.
- `verify` checks recorded size and SHA-256 for one or all samples, detects missing files, symlinks, and tampering, and never repairs them. It exits `1` if any sample is not intact, even though the report is printed.

### Corpus: `corpus`

```text
gem corpus [--data-dir PATH] import vxug <PATH> [options]
gem corpus [--data-dir PATH] stats [--source S] [--collection C] [--json]
gem corpus [--data-dir PATH] cluster [--by imphash|rich_hash|section_sha256|
  overlay_sha256|resource_sha256|normalized_imports|all]
  [--min-size N] [--source S] [--collection C] [--json]
gem corpus [--data-dir PATH] provenance <SHA256> [--json]
```

`corpus import vxug` options:

| Option | Meaning / default |
|---|---|
| `--formats pe,elf` | Comma-separated binary formats to import (default `pe,elf`) |
| `--inspect` | Compute raw-byte PE triage (`inspections[].pe_triage`) and PE pivots (`imphash`, `rich_hash`, `section_sha256`, `overlay_sha256`, `resource_sha256`, `normalized_imports`) per unique sample |
| `--archive-password-env VAR` | Read one explicit archive password from an environment variable |
| `--archive-password VALUE` | Explicit archive password (never logged or persisted) |
| `--vxug-default-password` | Explicitly allow trying the conventional VX-Underground archive password |
| `--max-archive-depth N` | Nested archive depth, top-level archive is depth 1 (default 2) |
| `--max-entries N` | Archive entries inspected across one run (default 10000) |
| `--max-file-size BYTES` | Loose file limit (default 64 MiB) |
| `--max-entry-size BYTES` | Archive member limit (default 64 MiB) |
| `--max-total-uncompressed BYTES` | Total uncompressed budget per run (default 2 GiB) |
| `--max-compression-ratio N` | Maximum uncompressed/compressed ratio for entries over 1 MiB (default 100) |
| `--dry-run` | Scan and report without writing samples or provenance |
| `--source NAME` | Corpus layout name; currently only `vx-underground` is accepted |
| `--json` | Emit import summary JSON (`schema_version: 1`) |

Behavior:

- Local directory trees or single archive files are scanned recursively; ZIP and 7z archives are recognized by content. Archive member bytes are sanitized and sent straight to the CAS.
- VXUG layout classification is path-based: `.../APTs/<year>/<campaign>/Samples/...`, `.../Samples/<collection>/...`, and `.../Samples/Families/<family>/...`, with an `unclassified` fallback. Folder, collection, and companion-report labels are preserved as unverified external labels.
- Companion PDF/TXT/MD documents in an item's `Papers`/collection scope are hashed and linked when readable; they are not parsed or executed.
- `stats` summarizes provenance records, unique and PE/ELF samples, collections, folder labels, companion report references, and cross-collection/cross-label samples; JSON schema version 1.
- `cluster` recomputes exact PE pivots from stored bytes (non-PE/unparseable files have no PE pivots), groups by selected pivot values with `--min-size` (default 2), and reports clusters, cross-label/cross-collection collisions, identical-SHA overlaps, evidence gaps, and explicit non-conclusions. JSON schema version 1.
- `provenance` shows deterministic provenance records for one digest, including collection, folder label, archive chain, companion reports, and verification status. JSON schema version 1.

### Evidence: `evidence`

```text
gem evidence [--data-dir PATH] import <PATH> [--json] [--max-file-size BYTES]
gem evidence [--data-dir PATH] inspect <SHA256> [--analysis-id ID] [--no-strings]
  [string options] [--max-file-size BYTES] [--json]
gem evidence [--data-dir PATH] analyses [--sample SHA] [--json]
gem evidence [--data-dir PATH] show <ANALYSIS_ID> [--json]
gem evidence [--data-dir PATH] observations <--sample SHA|--analysis ID>
  [--type T] [--status S] [--confidence C] [--json]
gem evidence [--data-dir PATH] relationships <--sample SHA|--analysis ID> [--json]
gem evidence [--data-dir PATH] export <ANALYSIS_ID> [--json]
gem evidence [--data-dir PATH] status [--sample SHA] [--analysis ID] [--json]
```

- `evidence import` validates and persists an Evidence JSON v1 bundle in one transaction; original bundle bytes are hashed as provenance, and duplicate analysis IDs are rejected.
- `evidence inspect` reads a registered stored sample, runs native inspection, and records an analysis (optional `--analysis-id`; otherwise generated). It requires stored bytes to match the sample digest.
- `observations` targets required one of `--sample` or `--analysis`; types include `format-metadata`, `section`, `segment`, `entry-point`, `library`, `import`, `export`, `symbol`, `string`, `function`, `capability`, `rule-match`, `diagnostic`, `runtime-event`, `analyst-note`, `custom`. Statuses: `verified`, `observed`, `inferred`, `disputed`, `refuted`, `unverified`; confidence: `verified`, `high`, `medium`, `low`, `uncertain`.
- `export` emits the deterministic Evidence v1 bundle for an analysis. Contracts: [`docs/evidence-schema-v1.md`](docs/evidence-schema-v1.md).

### Comparison: `compare`

```text
gem compare files <PATH>... [--no-strings] [string options] [--max-file-size BYTES]
  [--type KIND]... [--exact-only|--normalized-only] [--no-unique] [--no-structural]
  [--max-supporting N] [--output PATH] [--json]
gem compare samples [SHA256...] [--all] [--data-dir PATH] [filters]
  [--output PATH] [--json]
gem compare functions <SHA256> <SHA256>... [--data-dir PATH]
  [--max-supporting N] [--output PATH] [--json]
```

- Comparisons require 2–500 input occurrences. `compare samples` and `compare functions` use recorded evidence; `compare functions` requires at least two distinct registered sample digests and imports function observations only.
- Feature kinds: `format-metadata`, `section`, `segment`, `entry-point`, `library`, `import`, `export`, `symbol`, `string`, `capability`, `rule-match`.
- `--exact-only` and `--normalized-only` cannot be combined; `--max-supporting` must be positive.
- `--output` refuses symlink paths/directories/symlinked parents and requires an existing parent directory.
- Reports retain exact vs normalized precision separately, missing evidence, supporting observation links, and non-conclusions; no composite similarity score is produced. Contracts: [`docs/comparison-schema-v1.md`](docs/comparison-schema-v1.md) and [`docs/function-comparison-v1.md`](docs/function-comparison-v1.md).

### Queries: `query`

```text
gem query [--data-dir PATH] observations [--sample SHA] [--analysis ID]
  [--type T] [--value V] [--match exact|normalized|contains]
  [--status S] [--confidence C] [--limit N] [--json]
gem query [--data-dir PATH] feature --type KIND --value V
  [--match exact|normalized|both] [--json]
gem query [--data-dir PATH] shared <SHA256> [--type KIND]...
  [--exact-only] [--normalized-only] [--output PATH] [--json]
```

- `observations` filters stored observations; `--match` defaults to `contains`; limit zero is rejected.
- `feature` finds samples with a selected feature kind; `--match` defaults to `both`.
- `shared` compares one registered sample against peers using recorded evidence; a zero-result or missing-analysis response remains explicit. It does not cluster corpus PE pivots.

### External analysis import and research commands

```text
gem analysis [--data-dir PATH] import <yara|capa|ghidra> <PATH>
  --sample <SHA256> --analysis-id <ID> [--analyst ID] [--tool-version VER]
  [--max-file-size BYTES] [--json]
gem native [--data-dir PATH] pe-layout <PATH> --analysis-id <ID>
  [--ingest] [--json] [--max-file-size BYTES]
gem runtime [--data-dir PATH] import <PATH> --sample <SHA256>
  --analysis-id <ID> [--analyst ID] [--max-file-size BYTES] [--json]
gem runtime [--data-dir PATH] correlate <SHA256>
  --static-analysis-id <ID> --runtime-analysis-id <ID>
  [--output PATH] [--json]
```

- `analysis import` reads a bounded regular result file (rejecting symlinks), converts it through version-gated adapters, and persists an Evidence v1 analysis; it never starts the external tool. See [`docs/analysis-adapters-v1.md`](docs/analysis-adapters-v1.md) and [`adapters/ghidra_export.py`](adapters/ghidra_export.py).
- `native pe-layout` audits PE file-backed ranges (headers, raw sections, COFF symbol/string tables, certificate table, unclaimed internal ranges, trailing overlay candidate) and emits structural diagnostics; `--ingest` records the Evidence v1 bundle for a registered sample whose bytes match. See [`docs/pe-layout-research-v1.md`](docs/pe-layout-research-v1.md).
- `runtime import/correlate` handles manually collected GDB JSON and explicit prediction IDs; GEM never launches GDB. See [`docs/runtime-evidence-v1.md`](docs/runtime-evidence-v1.md).

### Exit codes

| Code | Meaning |
|---|---|
| `0` | Command completed; clean `sample verify`; malformed binary reported with diagnostics |
| `1` | Operational error, invalid input/options detected by the command, failed verification, or integrity/schema error |
| `2` | Clap command-line usage error |
| `0` after broken pipe | A consumer closed stdout after successful report output |

## Repository layout

```text
Cargo.toml, Cargo.lock, rustfmt.toml, .gitignore, LICENSE, README.md
.github/workflows/ci.yml
crates/
  gem-core/
    src/          model.rs error.rs hash.rs identify.rs pe.rs elf.rs strings.rs
                  inspect.rs evidence.rs normalize.rs compare.rs adapters.rs
                  function_compare.rs pe_layout.rs runtime.rs
                  pe_triage.rs pe_ordinals.rs archive.rs corpus.rs vxug.rs lib.rs
    tests/        inspection.rs adapters.rs pe_layout.rs pe_triage.rs
  gem-store/
    src/          model.rs error.rs paths.rs registry.rs evidence.rs compare.rs
                  corpus.rs lib.rs
    tests/        registry.rs evidence.rs corpus.rs
  gem-cli/
    src/          main.rs cli.rs output.rs sample.rs evidence.rs compare.rs query.rs
                  analysis.rs native.rs runtime.rs corpus.rs
    tests/        cli.rs sample.rs evidence.rs comparison.rs function_comparison.rs
                  analysis_adapters.rs native_pe_layout.rs runtime_correlation.rs
                  corpus.rs corkami_harness.rs
adapters/
  ghidra_export.py  Ghidra Python/Jython Evidence v1 exporter
fixtures/
  binaries/       pe_*.exe (x86_32/x86_64 plus synthetic triage edge fixtures)
                  elf_x86_64_{executable,shared.so,object.o,stripped}
  src/elf_fixture.c generate_pe_fixture.py build.sh README.md
  adapters/       yara-python-v1.json capa-v1.json ghidra-evidence-v1.json
  runtime/        gdb-events-v1.json static-predictions-v1.json
tests/            verify_pe_parity.py
docs/             architecture.md, schema/contract docs, phase7/8 reports, README.md
```

`tests/verify_pe_parity.py` is an optional Python parity check requiring `pefile`; `crates/gem-cli/tests/corkami_harness.rs` is an ignored opt-in harness for a local Corkami PE corpus. Neither runs during ordinary `cargo test --workspace`.

## Prebuilt releases

- **Build from source (default):** `cargo build --release -p gem-cli` (binary at `target/release/gem`).
- **Prebuilt binaries:** download the `gem-<tag>-<target>` archive from GitHub Releases (`x86_64-unknown-linux-gnu`, `x86_64-pc-windows-msvc`), verify `SHA256SUMS.txt`, then place `gem`/`gem.exe` on your `PATH`.

## Verification and testing

From the repository root:

```bash
cargo fmt --all --check
cargo clippy --workspace --all-targets --all-features -- -D warnings -W clippy::unwrap_used -W clippy::expect_used -W clippy::panic -W clippy::indexing_slicing
fixture_dir="$(mktemp -d)" && ./fixtures/build.sh "$fixture_dir" && rm -rf "$fixture_dir"
cargo test --workspace
python3 -m venv .venv && .venv/bin/pip install pefile && .venv/bin/python tests/verify_pe_parity.py
```

- `./fixtures/build.sh [output_dir]` regenerates harmless checked-in PE/ELF fixtures and requires GCC, `strip`, and Python 3. With an output dir, CI can verify generation without clobbering committed fixtures. PE fixtures (including Rich-header, entropy/zero-raw-size, overlay, TLS/delay-load, W+X/resource, security-directory, ordinal-import, and cyclic/truncated edge cases) are deterministic; ELF hashes can vary with host GCC/libc. Tests use the checked-in fixtures and do not require a compiler.
- `cargo test --workspace` covers the compiled CLI, PE/ELF parser and malformed input handling, raw-byte PE triage (imphash/ordinal parity, Rich headers, entropy, overlay/security classification, anomalies, TLS/delay-load/resource summaries, truncated/cyclic bounds, deterministic JSON), strings/limits, registry import/duplicate/verify/tamper/symlink/schema paths, evidence validation and persistence, adapters with synthetic fixtures, comparison/function/runtime workflows, PE layout range audit, corpus ingestion (traversal/symlink/ZIP-7z password rejection, dry-run, deterministic clusters, password redaction, and no-network-dependency check), and deterministic adversarial ELF cases.
- The PE layout test compares section offsets with `llvm-readobj` only when `llvm-readobj` is available; otherwise that check returns without failing.
- `python3 tests/verify_pe_parity.py` runs the built `gem inspect --json` (built by `cargo test`/`cargo build -p gem-cli`, or set `GEM_BIN`) across every generated `fixtures/binaries/pe_*.exe` and asserts exact equality with Python `pefile` for `imphash`, `rich_hash_md5`, overlay start offset, and overlay size. If `pefile` is missing, the script exits with pip install/run instructions.
- Scale & adversarial verification (opt-in/ignored where external corpora are needed): `cargo test --release -p gem-cli --test scale_benchmark -- --ignored --nocapture` (deterministic 1,000-sample PE/ELF benchmark); `GEM_CORKAMI_DIR=/path/to/corkami cargo test -p gem-cli --test corkami_harness -- --ignored --nocapture`; `GEM_ELF_CORPUS_DIR=/path/to/elf-corpus cargo test -p gem-cli --test adversarial_elf_harness -- --ignored --nocapture`.
- The opt-in Corkami/ELF harnesses read a local corpus directory (no download or execution), run bounded per-file commands (strict timeout), assert no panics/crashes, and check byte-identical `inspect --json` output across consecutive runs:

```bash
GEM_CORKAMI_DIR=/path/to/corkami \
  cargo test -p gem-cli --test corkami_harness -- --ignored --nocapture
```

  If `GEM_CORKAMI_DIR` is unset, the ignored test fails with local setup instructions. CI (`.github/workflows/ci.yml`) runs formatting, strict Clippy, fixture regeneration, workspace tests, and the `pefile` parity check on Ubuntu.

## Current limitations

- **Static only.** GEM does not execute, emulate, dynamically unpack, or trace samples. Decompression is limited to bounded local ZIP/7z parsing; packed/encrypted payload contents are not unpacked.
- **Fuzzy hashing is TLSH-only and bounded.** Corpus clustering supports exact pivots (`imphash`, `rich_hash` when present, `section_sha256`, `overlay_sha256`, `resource_sha256`, `normalized_imports`, plus ELF `build_id` / `import_hash` pivots) and local TLSH fuzzy similarity (`gem corpus cluster --by tlsh --max-distance ...`). TLSH clustering is fail-closed by `--max-tlsh-samples` (default 2000) to avoid accidental O(N^2) blowups; use `--collection` or raise the limit deliberately. Similarity remains an investigative lead, not attribution.
- **PE/ELF normalization gaps.** Bound imports are not normalized, and PE import hints are not exposed separately from the parser's ordinal field in `pe` (delay-load summaries include hints). Rich headers, resources, certificates metadata, and delay-load/TLS summaries are triage metadata only: malformed or tampered values are reported with evidence and diagnostics, not trusted. ELF triage is static and evidence-backed (entropy, GNU Build-ID, PT_INTERP/RPATH/RUNPATH/SONAME, NX/PIE/RELRO/stack-canary signals, deterministic `elf_import_hash_sha256`, and structural anomalies), but relocations are not linked to imports and dynamic-loader behavior is not executed.
- **Certificate metadata is not a trust result.** `pe_triage.security_directory` reports the raw security-directory file offset and bounded `WIN_CERTIFICATE` headers with PKCS#7 SHA-256 metadata marked `parsed_metadata_only`; `native pe-layout` accounts for the certificate table as a file range. Neither validates Authenticode signatures or certificate contents, checks revocation, or verifies an OS trust chain.
- **Structural anomalies are not scores.** `pe_triage.anomalies` reports evidence-backed structural flags (W+X sections, entry-point placement, timestamp/checksum conditions, overlapping raw section ranges, empty/non-ASCII section names) with offsets and values; it does not compute maliciousness scores or verdicts.
- **Local single-host store.** SQLite is bundled and local; there is no server/multi-user mode. `gem sample remove` and `gem gc` provide local lifecycle management (transactional DB removal + optional CAS purge; orphan/temp GC with dry-run), but automatic repair and multi-process stress testing are not implemented. `sample verify` detects corruption/missing files but does not repair them. Concurrent imports are protected by SQLite uniqueness/locking and a busy timeout but are not load-tested.
- **Evidence required for semantic cross-sample queries.** `gem query shared` and `gem compare samples|functions` use recorded evidence analyses; `inspect` and corpus import alone do not populate the evidence tables. Corpus import creates samples and provenance links plus optional pivot details, not evidence analyses.
- **Adapters are importers only.** YARA, capa, Ghidra, and FLOSS imports accept previously produced result files; GEM does not launch tools or execute samples. YARA import auto-detects the existing yara-python JSON envelope, native yara-x JSON, and standard `yara -s -m` text (bounded parsing with diagnostics). Unsupported/malformed shapes fail visibly. GDB evidence is manually collected; `user_initiated` is a report assertion, not something GEM can attest.

## Documentation

- Documentation index and milestone history: [`docs/README.md`](docs/README.md)
- Architecture and conventions: [`docs/architecture.md`](docs/architecture.md)
- JSON contracts: [`docs/inspection-schema-v1.md`](docs/inspection-schema-v1.md), [`docs/registry-schema-v1.md`](docs/registry-schema-v1.md), [`docs/evidence-schema-v1.md`](docs/evidence-schema-v1.md), [`docs/comparison-schema-v1.md`](docs/comparison-schema-v1.md)
- Research workflows: [`docs/analysis-adapters-v1.md`](docs/analysis-adapters-v1.md), [`docs/function-comparison-v1.md`](docs/function-comparison-v1.md), [`docs/pe-layout-research-v1.md`](docs/pe-layout-research-v1.md), [`docs/runtime-evidence-v1.md`](docs/runtime-evidence-v1.md)
- Fixture notes: [`fixtures/README.md`](fixtures/README.md)
