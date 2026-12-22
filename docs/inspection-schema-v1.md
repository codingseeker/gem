# Inspection Report JSON Schema — Version 1

This document describes the JSON emitted by `gem inspect`, `gem identify`, and
`gem strings`. The source of truth is `crates/gem-core/src/model.rs`;
`schema_version` is currently `1`.

## Conventions

- Integers are JSON numbers. Addresses, offsets, and sizes are unsigned 64-bit
  values unless a narrower raw field is documented.
- Hexadecimal is only used in human-readable output. JSON contains numbers.
- `null` means unavailable or not applicable. Empty arrays mean the parser found
  none.
- `path` is recorded exactly as supplied by the caller.
- Arrays preserve source order except extracted strings, which are sorted.
- No wall-clock timestamps are generated. The PE `timestamp` is file metadata.
- Every field is present in the serialized struct (no `skip_serializing_if`), so
  the shape is stable across inputs.

## Top-level `InspectionReport`

| Field | Type | Meaning |
|---|---|---|
| `schema_version` | number | Report schema version; `1` |
| `path` | string | Caller-supplied path or label |
| `size_bytes` | number | Exact input length |
| `sha256` | string | Lowercase hexadecimal SHA-256 of the complete file |
| `format` | `"pe" \| "elf" \| "unknown"` | Magic-based identification |
| `architecture` | object or null | Canonical machine, bitness, endianness |
| `pe` | object or null | PE metadata when parsing succeeded |
| `pe_triage` | object or null | Raw-byte PE triage when the input is an identifiable PE; may be present when `pe` is null |
| `elf` | object or null | ELF metadata when parsing succeeded |
| `elf_triage` | object or null | Raw-byte ELF triage when the input is an identifiable ELF; may be present when `elf` is null |
| `strings` | object or null | String extraction result; null when disabled |
| `diagnostics` | array | Info/warning/error observations about inspection |

`format` can be `"pe"` while `pe` is `null` if the signature is valid but
parsing failed. Inspect `diagnostics`. When the MZ header and PE signature are
identifiable, `pe_triage` is still populated with partial results and triage
diagnostics even if the full `goblin` parser rejects the image.

`format` can be `"elf"` while `elf` is `null` if ELF magic is present but full
parsing fails. When ELF magic is identifiable, `elf_triage` is still populated
with partial raw-byte triage and diagnostics.

### `Architecture`

```json
{ "name": "x86_64", "bits": 64, "endianness": "little" }
```

`name` is a canonical lowercase name when known (`x86`, `x86_64`, `arm`,
`arm64`, `riscv32`, `riscv64`, `ppc`, `ppc64`, `mips`, `s390`, ...); `unknown`
when the machine is unrecognized. `bits` and `endianness` are null when not
derivable. Endianness is `"little"` or `"big"`.

### `Diagnostic`

```json
{ "level": "error", "message": "PE parse failed: ..." }
```

`level` is `"info"`, `"warning"`, or `"error"`. Parser failures are `error`
diagnostics in an otherwise successful report. Truncation is reported as a
`warning`. Unrecognized formats produce an `info` diagnostic when no more
specific note applies. Raw-byte triage diagnostics are also appended to this
top-level array as `warning` entries prefixed `PE triage [<code>]: <message>`,
in addition to remaining in `pe_triage.diagnostics`.

### `EntryPoint`

| Field | Meaning |
|---|---|
| `rva` | Relative virtual address; PE only |
| `virtual_address` | PE image-base-relative VA or ELF `e_entry`; null if unknown |
| `file_offset` | Byte offset mapped from the address, when possible |
| `section` | Containing section name, when resolvable |

For ELF shared objects or relocatable objects, `virtual_address` may be `0` and
`file_offset`/`section` may be null. No mapping is guessed.

## ELF triage (`elf_triage`)

`elf_triage` is a raw-byte, evidence-backed ELF view (independent of full
`goblin` parse success). It includes:

- `entropy.full_file` and `entropy.sections[]` (deterministic Shannon entropy, 4 decimal places; section SHA-256 when bytes are available; `SHT_NOBITS`/truncated ranges handled with diagnostics)
- `build_id` (`.note.gnu.build-id` / `PT_NOTE`, `NT_GNU_BUILD_ID=3`, lowercase hex)
- `dynamic` metadata (`interpreter`/`PT_INTERP`, `soname`, `rpath`, `runpath`, `bind_now`, flags)
- `security`: `nx` (`PT_GNU_STACK` non-exec), `pie` (ET_DYN + `DF_1_PIE` or `PT_INTERP` distinction), `relro` (`none`/`partial`/`full`), `stack_canary` (`__stack_chk_fail` / `__stack_chk_guard` symbol presence)
- `import_hash_sha256` (SHA-256 of sorted, deduplicated normalized undefined dynamic import symbols; named to avoid confusion with PE MD5 imphash) and `import_count`
- `anomalies[]` (evidence-backed, never verdicts): e.g. `rwx_segment`, `rwx_section`, `missing_section_header_table`, `entrypoint_outside_executable_segment`, `high_entropy_stripped_binary`
- `diagnostics[]` (bounded parse/coverage notes)

## PE object

| Field | Type | Meaning |
|---|---|---|
| `machine` | string | Canonical machine name |
| `machine_raw` | number | COFF machine value |
| `is_64_bit` | boolean | PE32+ (`true`) vs PE32 |
| `is_dll` | boolean | COFF DLL characteristic |
| `characteristics_raw` | number | COFF characteristics |
| `characteristics` | string[] | Decoded flags, e.g. `executable_image` |
| `timestamp` | number | COFF TimeDateStamp (not decoded to a date) |
| `subsystem` | string | Decoded subsystem, e.g. `windows_cui` |
| `subsystem_raw` | number | Optional-header subsystem |
| `dll_characteristics_raw` | number | Optional-header DLL characteristics |
| `dll_characteristics` | string[] | Decoded flags, e.g. `nx_compat` |
| `image_base` | number | Preferred image base |
| `size_of_image` | number | Optional-header SizeOfImage |
| `export_name` | string or null | Export directory DLL name |
| `entry_point` | EntryPoint | AddressOfEntryPoint plus mapping |
| `libraries` | string[] | Imported DLL names, sorted/deduplicated by parser |
| `sections` | PeSection[] | Section table order |
| `imports` | PeImport[] | Import order |
| `exports` | PeExport[] | Export order |
| `symbols` | PeSymbol[] | COFF symbol table entries with names |

### `PeSection`

`name`, `virtual_address`, `virtual_size`, `raw_offset`, `raw_size`,
`characteristics_raw`, and decoded `flags` (for example `code`, `execute`,
`read`, `write`, `initialized_data`). `raw_offset` is the file offset of the
section's raw data.

### `PeImport`

| Field | Meaning |
|---|---|
| `library` | Importing DLL name |
| `name` | Import name, or `ORDINAL n` for ordinal imports |
| `ordinal` | Hint/ordinal value as reported by the parser |
| `by_ordinal` | True for ordinal-based imports |
| `iat_rva` | RVA of the IAT slot |
| `iat_file_offset` | File offset of the IAT slot, when mapped |

Import hints are not separately exposed by the current parser accessor.

### `PeExport`

`name` (null for ordinal-only), `rva`, `file_offset` (null when unmapped),
`size` as reported by the parser, and `forwarder` (null unless re-exported, e.g.
`NTDLL.RtlAllocateHeap`).

### `PeSymbol`

`name`, `value`, `section_number`, `symbol_type`, `storage_class`, and resolved
`section`. COFF symbol values are recorded as-is. Long names are resolved
through the COFF string table when present.

## PE triage object

`pe_triage` is computed by the shared raw-byte layer used by `gem inspect` and
`gem corpus import --inspect`. It is `null` for non-PE inputs, and present for
identifiable PE inputs (including malformed/truncated images) regardless of
whether `pe` parsed. Parsing is bytes-only, bounded, deterministic, and never
executes or loads the sample. Sections/entries preserve the orders documented
below; no wall-clock time is generated.

| Field | Type | Meaning |
|---|---|---|
| `imphash` | string or null | Mandiant/`pefile`-compatible import hash; null when no imports were parsed |
| `rich_header` | object or null | Decoded Rich header metadata |
| `entropy` | object | Full-file, per-section, and overlay Shannon entropy |
| `overlay` | object or null | Trailing bytes after accounted PE data |
| `anomalies` | array | Evidence-backed structural flags; never malicious verdicts or scores |
| `tls_callbacks` | object or null | TLS callback summary from `DataDirectory[9]` |
| `delay_imports` | object or null | Delay-load import summary from `DataDirectory[13]` |
| `security_directory` | object or null | Authenticode security directory metadata from `DataDirectory[4]` |
| `resources` | object or null | Resource directory leaf summary from `DataDirectory[2]` |
| `diagnostics` | array | `{ "code": string, "message": string }` bounded triage diagnostics |

### `imphash`

Implemented to match Mandiant/`pefile` semantics:

- Imports are emitted in descriptor/thunk order without sorting or deduplication.
- Each library name is lowercased; only a suffix after the last `.` equal to
  `dll`, `ocx`, or `sys` is stripped.
- Named imports are lowercased. Ordinal imports resolve through static tables
  for `oleaut32.dll`, `ws2_32.dll`, and `wsock32.dll` (using the full lowercased
  DLL name); unresolved ordinals use the fallback `ord<N>`.
- The hash is the lowercase MD5 of comma-joined `library.function` entries. If
  no imports are parsed, `imphash` is `null` (for example when the import
  directory is absent or truncated).

### `rich_header`

| Field | Meaning |
|---|---|
| `checksum` | Footer key dword following `Rich` |
| `checksum_valid` | True when the `DanS` marker, three repeated key dwords, and footer key pattern validate |
| `entries` | Decoded `{ "product_id": number, "build_id": number, "count": number }` entries, capped at 1024 |
| `truncated` | True when the 1024-entry cap was reached |
| `rich_hash_md5` | Lowercase MD5 of clear (XOR-decoded) bytes from `DanS` (`0x80`) up to the `Rich` marker |

Each component dword decodes as `(product_id << 16) | build_id` and is paired
with `count`. A tampered footer key sets `checksum_valid: false`; the decoded
metadata and hash are still reported as observations, not trust signals.

### `entropy`

```json
{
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
}
```

All entropy values are deterministic Shannon entropy rounded to four decimal
places (`0.0` for empty ranges). `full_file` covers the complete input;
`sections` follows section-table order and hashes each section's raw file range
(`raw_offset`/`raw_size`). `SizeOfRawData == 0` yields `hashed_size: 0` and
`entropy: 0.0`. A declared raw range extending past EOF is clamped to EOF with
`clamped_to_eof: true` and a `pe_section_raw_range_clamped` diagnostic; the
clamped range length is `hashed_size`. `overlay` repeats the overlay entropy
or is `null` when no overlay exists.

### `overlay`

Overlay start uses `pefile`-compatible accounting: the latest in-file end among
the optional header, each section raw range, and every data directory except
`IMAGE_DIRECTORY_ENTRY_SECURITY` (mapped to file offsets), returned only when
trailing bytes remain.

| Field | Meaning |
|---|---|
| `offset` | Raw file offset where trailing bytes begin |
| `size` | Number of trailing bytes |
| `sha256` | Lowercase SHA-256 of the trailing bytes |
| `entropy` | Shannon entropy of the trailing bytes |
| `overlaps_security_directory` | True when the trailing range overlaps a non-empty security directory range |
| `accounted_by_security_directory` | True when the security directory covers the trailing range through EOF |
| `classification` | `"security_directory"`, `"security_directory_overlap"`, or `"unaccounted"` |

The security directory is excluded from overlay-start accounting because it
uses a raw file offset; `security_directory` and these booleans distinguish
certificate-table bytes from unaccounted trailing data.

### `anomalies`

Each anomaly is `{ "code", "message", "file_offset", "section_index",
"section_name", "value" }` with nullable evidence fields where not applicable.
Messages and values report evidence and never assign maliciousness:

| Code | Evidence |
|---|---|
| `wx_section` | Section has both write and execute characteristics; includes section characteristics |
| `entrypoint_outside_executable_section` | Entry-point RVA is not inside any execute-capable section (reported when at least one section parsed) |
| `entrypoint_in_last_section` | Entry-point RVA lies inside the last section-table entry |
| `timestamp_zero_or_future` | COFF `TimeDateStamp` is zero or later than the fixed cutoff `2524608000` (2050-01-01T00:00:00Z) |
| `optional_checksum_mismatch` | Non-zero stored optional-header checksum differs from the PE checksum computed while skipping the checksum field |
| `overlapping_section_raw_ranges` | Two non-empty section raw ranges overlap; includes both ranges, capped at 64 pairs with a diagnostic |
| `section_name_non_ascii_or_empty` | Section name bytes are empty or contain bytes `>= 0x80`; includes raw name bytes |

### `tls_callbacks`

Summary from `DataDirectory[9]`: `directory_rva`, `directory_size`,
`callback_table_virtual_address`, `callback_table_rva`,
`callback_table_file_offset`, `callbacks` (callback VAs in table order), and
`truncated`. Traversal is cycle-safe and capped at 256 callbacks; malformed or
unmapped directories return a summary with diagnostics where representable.

### `delay_imports`

Summary from `DataDirectory[13]`: `directory_rva`, `directory_size`,
`descriptors`, `total_imports`, and `truncated`. Each descriptor contains
`dll_name`, `attributes`, `module_handle_rva`, `import_address_table_rva`,
`import_name_table_rva`, `bound_import_address_table_rva`,
`unload_information_table_rva`, `timestamp`, `imports`, and
`imports_truncated`. Each import symbol is `{ "name", "ordinal", "by_ordinal",
"hint" }`. Traversal supports RVA-based (`attributes & 1`) and legacy VA-based
fields, detects descriptor/thunk cycles, and bounds descriptors (256) and total
imports (4096).

### `security_directory`

Metadata only; `parsed_metadata_only` is always `true`. Fields are
`file_offset` (raw file offset, not an RVA), `size`, `in_file`, `certificates`,
and `truncated`. Each certificate entry is `{ "offset", "length", "revision",
"certificate_type", "pkcs7_sha256", "truncated" }`: `pkcs7_sha256` is the
SHA-256 of the payload after the 8-byte `WIN_CERTIFICATE` header for type 2
(`WIN_CERT_TYPE_PKCS_SIGNED_DATA`), else `null`. The directory does not validate
Authenticode signatures, parse certificate contents, check revocation, or
verify an OS trust chain.

### `resources`

Summary from `DataDirectory[2]`: `directory_rva`, `directory_size`, `leaves`,
`visited_offsets`, `cycle_offsets`, `truncated`, and `entries_visited`. Each
leaf is `{ "path", "data_rva", "data_file_offset", "size", "code_page",
"sha256", "hashed" }`; path elements are `{ "name": string|null, "id":
number|null }` in root-to-leaf order. `visited_offsets` is the sorted set of
resource-relative directory offsets visited; `cycle_offsets` is the sorted set
revisited during traversal (cycle evidence). Traversal is bounded (depth 32,
4096 entries, 1024 leaves, 8 MiB hashed payload bytes) and cycle-safe;
incomplete/cyclic/truncated trees set `truncated` where applicable and emit
`pe_resource_*` diagnostics. Unmapped or out-of-file leaves have `sha256: null`
and `hashed: false`.

### `diagnostics`

Each diagnostic is `{ "code": string, "message": string }` in deterministic
diagnostic order. Triage diagnostics cover truncated headers/section tables,
clamped section ranges, import/delay-load/TLS/resource cycles, resource
truncation, and bounded-list caps. They also appear in top-level `diagnostics`.

## ELF object

| Field | Type | Meaning |
|---|---|---|
| `class` | `"elf32" \| "elf64"` | ELF class |
| `endianness` | `"little" \| "big"` | EI_DATA |
| `os_abi` | string | Decoded EI_OSABI (`system_v`, `linux`, ...) |
| `os_abi_raw` | number | EI_OSABI byte |
| `abi_version` | number | EI_ABIVERSION |
| `object_type` | string | `relocatable`, `executable`, `shared_object`, `core`, ... |
| `object_type_raw` | number | `e_type` |
| `machine` | string | Canonical machine |
| `machine_raw` | number | `e_machine` |
| `flags_raw` | number | `e_flags` |
| `entry_point` | EntryPoint | `e_entry` and mapping |
| `interpreter` | string or null | PT_INTERP interpreter |
| `soname` | string or null | DT_SONAME |
| `libraries` | string[] | DT_NEEDED names |
| `sections` | ElfSection[] | Section-header order |
| `segments` | ElfSegment[] | Program-header order |
| `imports` | ElfSymbol[] | Dynamic symbols that are imports |
| `exports` | ElfSymbol[] | Dynamic symbols that are exports |
| `symbols` | ElfSymbol[] | Static `.symtab` symbols |

`imports`, `exports`, and `symbols` are disjoint by table: imports/exports come
from `.dynsym`; `symbols` comes from `.symtab`. A stripped binary can therefore
have dynamic imports/exports and an empty `symbols` array, as expected.

### `ElfSection`

`index`, `name`, `section_type` and `section_type_raw`, `flags_raw` and decoded
`flags` (`write`, `alloc`, `execute`, ...), `address`, `offset`, `size`,
`entry_size`, `link`, `info`, and `alignment`. Index 0 is the null section.

### `ElfSegment`

`index`, `segment_type` and `segment_type_raw`, `flags_raw` and decoded `flags`
(`read`, `write`, `execute`), `file_offset`, `file_size`, `virtual_address`,
`physical_address`, `memory_size`, and `alignment`.

### `ElfSymbol`

| Field | Meaning |
|---|---|
| `name` | Symbol name (dynamic names are unversioned in `.dynsym`) |
| `value` | `st_value` |
| `size` | `st_size` |
| `symbol_type` | `notype`, `object`, `function`, `section`, `file`, `common`, `tls`, `ifunc`, ... |
| `binding` | `local`, `global`, `weak`, `unique`, ... |
| `visibility` | `default`, `internal`, `hidden`, `protected`, ... |
| `section_index` | `st_shndx` |
| `section` | Section name when `st_shndx` resolves |
| `table` | `"dynamic"` or `"static"` |
| `is_import` | Undefined global/weak symbol (`.dynsym` only) |
| `is_export` | Defined global/weak, default/protected visibility (`.dynsym` only) |

## String extraction

```json
{
  "min_length": 4,
  "max_length": 4096,
  "encodings": ["ascii", "utf16le"],
  "truncated": false,
  "entries": [
    {
      "offset": 4528,
      "encoding": "ascii",
      "byte_length": 24,
      "truncated": false,
      "value": "GEM_ASCII_FIXTURE_STRING"
    }
  ]
}
```

- ASCII runs use printable bytes `0x20`–`0x7e` inclusive. Tab, CR, LF, and other
  control bytes terminate a run.
- UTF-16LE runs require a printable low byte and a `0x00` high byte for each
  character. Scanning starts at every byte offset, so odd-aligned runs are
  found.
- `offset` is the byte offset of the first character.
- `byte_length` covers the entire detected run, even when `value` is truncated
  at `max_length` characters.
- `truncated` on an entry means its value was cut at the configured maximum.
  `truncated` on the extraction means the total entry cap was reached; scanning
  stopped.
- Entries are sorted by `(offset, encoding)`; ASCII precedes UTF-16LE at the same
  offset.
- A standalone `gem strings --json` wraps this object under `strings` with the
  top-level `schema_version` and `path`.

## Versioning policy

- `schema_version` is an integer that changes when a consumer-visible field is
  removed, renamed, retyped, or its meaning changes.
- Additive fields may be added within version 1 if existing consumers can
  ignore them; the schema document and tests must be updated in the same change.
- Collection ordering and null semantics are part of the contract.
