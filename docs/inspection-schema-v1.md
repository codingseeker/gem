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
| `elf` | object or null | ELF metadata when parsing succeeded |
| `strings` | object or null | String extraction result; null when disabled |
| `diagnostics` | array | Info/warning/error observations about inspection |

`format` can be `"pe"` while `pe` is `null` if the signature is valid but
parsing failed. Inspect `diagnostics`.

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
specific note applies.

### `EntryPoint`

| Field | Meaning |
|---|---|
| `rva` | Relative virtual address; PE only |
| `virtual_address` | PE image-base-relative VA or ELF `e_entry`; null if unknown |
| `file_offset` | Byte offset mapped from the address, when possible |
| `section` | Containing section name, when resolvable |

For ELF shared objects or relocatable objects, `virtual_address` may be `0` and
`file_offset`/`section` may be null. No mapping is guessed.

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
