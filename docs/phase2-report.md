# Milestone 2 — Sample Registry & Storage: Verification Report

Date: 2026-12-02
Status: Complete. All Milestone 2 acceptance items are implemented and verified
against harmless fixtures. No sample was executed or loaded.

## Phase 2.1 — Sample identity

- [x] Identity is the lowercase hexadecimal SHA-256 of the complete file.
- [x] `samples.sha256` is the SQLite primary key; `storage_path` is unique.
- [x] Duplicate detection checks the digest before writing and relies on the
      database uniqueness constraint for races. A duplicate import verifies the
      stored bytes and reports `duplicate` instead of overwriting.
- [x] Metadata (SQLite row) is separate from binary content (content-addressed
      file).
- [x] Storage layout is defined as `<data-root>/registry.sqlite3` plus
      `<data-root>/samples/<first-two-hex>/<sha256>`.

## Phase 2.2 — Controlled sample storage

- [x] Safe import: bounded read, single buffer used for inspection/hash/storage,
      temporary file, `fsync`, hard-link with no-clobber semantics, transactional
      metadata insert.
- [x] Path traversal prevention: storage paths are derived only from a validated
      digest; resolved paths reject `.`, `..`, roots, and prefixes. The original
      source name is provenance only.
- [x] Unintended overwrites prevented: `hard_link` fails if the digest path
      exists; an existing unregistered file is verified before adoption; a
      mismatched existing file is an integrity error.
- [x] Symlinks handled safely: source symlinks are rejected; on Unix the opened
      file's device/inode are compared with pre-open metadata; data root and
      `samples/` directories must not be symlinks.
- [x] Samples stay outside version control: the default data root is
      `$XDG_DATA_HOME/gem` or `$HOME/.local/share/gem`, never the Git working
      tree. An explicit `./data` remains untracked via `.gitignore`.
- [x] Stored content is verified against the recorded size and SHA-256 on every
      duplicate import, on `sample verify`, and when adopting an orphan.

## Phase 2.3 — Research database

- [x] SQLite integrated through `rusqlite` 0.32.1 with `bundled`
      `libsqlite3-sys` 0.30.1 / SQLite 3.45.3 (MIT).
- [x] Initial schema: `samples(sha256, size_bytes, format, architecture, bits,
      endianness, storage_path, original_path, imported_at_unix)` as a `STRICT`
      table with check constraints.
- [x] Schema versioning: `PRAGMA user_version = 1`; version 0 migrates in a
      transaction; newer versions are refused.
- [x] Foreign-key enforcement is enabled on every connection. Version 1 has no
      foreign keys; the setting is ready for Milestone 3.
- [x] Transactional operations: schema migration and sample insertion run in
      transactions.
- [x] Database integrity tests: schema version read/refuse-newer, duplicate
      inserts, tampered bytes, missing files, invalid digests, path traversal,
      and symlink rejection.

## Phase 2.4 — Registry CLI

- [x] `gem sample import <path>` registers a sample and reports `imported` or
      `duplicate`.
- [x] `gem sample list` lists samples ordered by SHA-256.
- [x] `gem sample show <sha256>` prints one record.
- [x] `gem sample verify [sha256]` verifies one or all samples and exits 1 when
      any sample is not intact.
- [x] JSON output for import, list, show, and verify, with
      `schema_version: 1` and `data_root`.
- [x] Duplicate-import behavior is idempotent and verifies the existing copy.
- [x] Data root selection: `--data-dir`, `GEM_DATA_DIR`, `$XDG_DATA_HOME/gem`,
      `$HOME/.local/share/gem`, then `./data`.

## Verification commands and results

```text
$ cargo fmt --all --check
    clean

$ cargo clippy --all-targets --all-features
    Finished ... (no warnings)

$ cargo test
    gem-cli unit tests:        0 passed
    gem-cli CLI integration:  14 passed
    gem-cli sample CLI:       10 passed
    gem-core unit tests:      18 passed
    gem-core integration:     13 passed
    gem-store unit tests:      3 passed
    gem-store integration:    16 passed
    doc tests:                 0 passed
    total:                    74 passed, 0 failed
```

End-to-end smoke check against a temporary data root:

```text
$ gem sample import fixtures/binaries/pe_x86_64.exe --data-dir /tmp/gem-smoke
imported 124502fc...db0c  2070 bytes  pe  x86_64 (64-bit, little-endian)  samples/12/124502fc...db0c

$ gem sample import fixtures/binaries/pe_x86_64.exe --data-dir /tmp/gem-smoke
duplicate 124502fc...db0c  2070 bytes  pe  x86_64 (64-bit, little-endian)  samples/12/124502fc...db0c

$ gem sample verify --data-dir /tmp/gem-smoke
data: /tmp/gem-smoke
124502fc...db0c  ok  samples/12/124502fc...db0c
```

Tampering one stored byte produced a `sha256 mismatch` problem, exit code 1, and
`"all_intact": false`. Re-importing the original file then failed with a storage
integrity error, proving the corrupt copy was not silently replaced.

## Exit criteria

> Samples can be safely registered, stored, identified, retrieved, and verified.

Satisfied by fixture-based import/duplicate/list/show/verify tests, tamper and
missing-file detection, path-traversal and symlink rejection tests, schema
versioning tests, and deterministic listing output. The implementation reads
bytes, writes content-addressed files, and uses bundled SQLite; no execution,
loading, emulation, or network path exists.

## Limitations carried forward

- No sample deletion, garbage collection, or registry compaction. Corrupt content
  must be investigated manually; imports never overwrite it.
- Concurrent imports are protected by a unique constraint, WAL, and a busy
  timeout, but have not been load-tested with many processes.
- `sample verify` reports corruption but does not repair it.
- `imported_at_unix` is observed wall-clock provenance and is not reproducible.
  All other registry fields are deterministic for the same content and metadata.
- The registry stores basic sample metadata only. Observations, analyses, and
  relationships belong to Milestone 3. Inspection diagnostics and strings are
  not persisted in registry v1; they can be regenerated from stored bytes.
- The default data root depends on `$XDG_DATA_HOME`/`$HOME`; use `--data-dir` or
  `GEM_DATA_DIR` for explicit, portable locations.
- No Git repository was initialized and no commit was made.
