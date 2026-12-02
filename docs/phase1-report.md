# Milestone 1 — Binary Foundation: Verification Report

Date: 2026-12-02
Status: Complete. All Milestone 1 acceptance items are implemented and verified
against harmless fixtures. No sample was executed.

## Phase 1.1 — Core project

- [x] Rust workspace initialized with `crates/gem-core` (library) and
  `crates/gem-cli` (binary `gem`), resolver 2, edition 2024, MSRV 1.85.
- [x] Module boundaries documented in `docs/architecture.md`; core has no
  dependency on the CLI.
- [x] Formatting (`rustfmt.toml`), linting (`[workspace.lints]`), and testing
  configured.
- [x] CLI entry point with `inspect`, `identify`, `strings`, and `hash`
  subcommands, `--help`, `--version`, JSON output, and bounded-read options.
- [x] Structured error handling: `GemError` with path-aware I/O, non-regular
  file, size-limit, and invalid-option variants. Parse failures are diagnostics
  instead of process errors.
- [x] Broken-pipe handling so `gem inspect ... | head` exits 0 without a panic.

## Phase 1.2 — Binary identification

- [x] SHA-256 in memory and streaming (`hash.rs`), with known test vectors.
- [x] File-type detection using ELF magic and `MZ` + `PE\0\0` at `e_lfanew`.
- [x] PE identification, including rejection of MZ-only files and out-of-bounds
  `e_lfanew`.
- [x] ELF identification.
- [x] Unknown, empty, truncated, and malformed inputs handled without panic;
  they still receive size, SHA-256, and strings.
- [x] File size, architecture, bitness, and endianness recorded. PE32, PE32+,
  and ELF64 x86-64 are fixture-tested; the normalization is format-generic.

## Phase 1.3 — PE inspection

Verified by `inspects_pe_header_sections_imports_exports_and_symbols` and
`inspects_32_bit_pe`:

- [x] Headers: machine and raw value, characteristics and decoded flags,
  timestamp, subsystem and raw value, DLL characteristics, image base, size of
  image, PE32 vs PE32+.
- [x] Sections: name, RVA, virtual size, raw offset/size, raw characteristics and
  decoded flags.
- [x] Imports: library, name/ordinal, ordinal value, IAT RVA, IAT file offset.
- [x] Exports: name, RVA, file offset, size, forwarder.
- [x] COFF symbols: name (including long-name resolution), value, section number,
  resolved section, type, storage class.
- [x] Entry point: RVA, virtual address, mapped file offset, section name.
- [x] File offsets preserved for entry point, sections, IAT slots, and exports.

## Phase 1.4 — ELF inspection

Verified by the ELF executable, shared-object, relocatable-object, and stripped
tests:

- [x] Headers: class, endianness, OS ABI and raw value, ABI version, object type
  and raw value, machine and raw value, flags, entry point.
- [x] Sections: index, name, type and raw type, flags and raw flags, address,
  offset, size, entry size, link, info, alignment.
- [x] Segments: index, type and raw type, flags, file offset/size, virtual and
  physical addresses, memory size, alignment.
- [x] Dynamic imports and exports from `.dynsym`, with section resolution.
- [x] Static symbols from `.symtab`; stripped binaries correctly have none.
- [x] Libraries (DT_NEEDED), interpreter, and soname.
- [x] Entry point virtual address, file offset, and section mapped through
  program headers (with section fallback).

## Phase 1.5 — String extraction

- [x] Bounded ASCII extraction over printable bytes `0x20`–`0x7e`.
- [x] Bounded UTF-16LE extraction, including odd-aligned runs.
- [x] File byte offsets for every entry.
- [x] Configurable minimum and maximum length and total count
  (`--min-string-length`, `--max-string-length`, `--max-strings`, library
  options).
- [x] Encoding selection (`--string-encoding ascii|utf16le|all`).
- [x] Truncation flags at the entry and extraction level.
- [x] Tests for arbitrary bytes, a 4 MiB run, total-count limits, and malformed
  binaries.

## Verification commands and results

```text
$ cargo fmt --all --check          # clean
$ cargo clippy --all-targets --all-features
    Finished ... (no warnings)
$ cargo test
    gem-cli unit tests:        0 passed
    gem-cli CLI integration:  14 passed
    gem-core unit tests:      18 passed
    gem-core integration:     13 passed
    doc tests:                 0 passed
    total:                    45 passed, 0 failed
```

Spot checks against the generated fixtures:

```text
$ gem inspect fixtures/binaries/pe_x86_64.exe
format: pe
architecture: x86_64 (64-bit, little-endian)
entry point: rva=0x1000 va=0x140001000 file=0x400 section=.text
imports: KERNEL32.dll!Sleep iat=0x10e0 (file 0x4e0), ...
exports: gem_fixture_export rva=0x1000 file=0x400
symbols: gem_code value=0x1000 section=.text
```

```text
$ gem inspect fixtures/binaries/elf_x86_64_shared.so --json
format: elf
object_type: shared_object
exports include gem_fixture_export (function, section .text)
imports include puts (undefined, function, global)
sections include .text, .dynsym, .symtab
```

```text
$ gem strings fixtures/binaries/elf_x86_64_executable --min-string-length 12
0x000011a0  ascii    GEM_ASCII_FIXTURE_STRING
0x000011c0  utf16le  GEM_UTF16_FIXTURE
```

The PE and ELF hashes produced by `gem hash` matched `sha256sum` for the tested
fixtures, and repeated JSON inspection runs were byte-identical.

## Exit criteria

> GEM can inspect harmless PE and ELF fixtures and produce structured,
> reproducible feature output without executing them.

Satisfied by fixture-based PE32, PE32+, ELF executable/shared/relocatable/
stripped tests, deterministic JSON tests, and the fact that the implementation
only reads bytes with `std::fs` and `goblin`. No execution, loading, emulation,
or network path exists.

## Limitations carried forward

- PE delay imports, bound imports, resources, certificates, and Rich headers are
  not normalized.
- PE import hint values are not separately available in the current normalized
  output.
- ELF relocation-to-import association is not implemented.
- No ELF32, big-endian, ARM, or RISC-V fixtures were produced (no cross
  toolchains); architecture decoding is generic but not fixture-proven for
  those targets.
- String detection is intentionally limited to printable ASCII and UTF-16LE;
  arbitrary UTF-8/Latin-1 and packed/compressed content are out of scope.
- No Git repository was initialized and no commit was made.
