# Sample Registry and Storage — Version 1

This document describes the on-disk SQLite schema and the JSON emitted by
`gem sample import`, `gem sample list`, `gem sample show`, and
`gem sample verify`.

Source of truth:

- `crates/gem-store/src/registry.rs` — schema, migrations, import, verification
- `crates/gem-store/src/model.rs` — serialized record types
- `crates/gem-store/src/paths.rs` — storage layout and path safety

Registry JSON uses `schema_version: 1`. The inspection JSON contract is
separate; see [`inspection-schema-v1.md`](inspection-schema-v1.md).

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
`gem_core::inspect_bytes` pass over the exact bytes that are stored. Registry
version 1 does not persist inspection diagnostics or extracted strings; those
are recomputable from the stored bytes and belong to the Milestone 3 evidence
model.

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
6. Metadata is inserted in a transaction. A uniqueness race is resolved by
   verifying the winning row's stored bytes and reporting `duplicate`.
7. Failure paths remove newly created content when no row references it.

## SQLite schema (version 1)

Schema version is stored in `PRAGMA user_version` and is currently `1`.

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

Schema notes:

- `STRICT` tables reject type mismatches; SQLite 3.45.3 is bundled and supports
  this (introduced in 3.37).
- `PRAGMA foreign_keys = ON` is set on every connection. Version 1 has no
  foreign keys; the setting is ready for Milestone 3.
- `journal_mode = WAL`, `synchronous = FULL`, and a 5000 ms busy timeout are set
  at open time.
- There is no redundant index on `sha256`; the primary key already provides one.
- `size_bytes` is read back through a checked `i64` → `u64` conversion, and
  `bits` through a checked `i64` → `u8` conversion.

## Migration policy

- A database with `user_version = 0` receives the version 1 schema in a
  transaction, and the pragma is set to `1`.
- A database with `user_version = 1` is used as-is.
- A database with a higher version is refused with
  `registry schema version N is not supported; this build supports version 1`.
- Schema changes bump `DB_SCHEMA_VERSION`, add an explicit migration path, and
  update this document. Registry JSON changes bump `REGISTRY_SCHEMA_VERSION`.

## JSON: `sample import`

```json
{
  "data_root": "/home/researcher/.local/share/gem",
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
  "data_root": "/home/researcher/.local/share/gem",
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
  "data_root": "/home/researcher/.local/share/gem",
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
  "data_root": "/home/researcher/.local/share/gem",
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
