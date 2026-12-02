# Milestone 7 — Native Binary Research: Verification Report

Date: 2026-12-02  
Status: Complete for the focused PE raw-range audit.

## Research question and result

The experiment asks which file bytes are claimed by PE headers, raw sections,
COFF symbols and strings, and the certificate directory, and whether those
ranges overlap, exceed the file, or leave unclaimed trailing bytes. The custom
Rust module reuses `goblin` for parsing and adds deterministic file-offset
accounting. It emits a versioned report and Evidence v1 observations with sample
SHA-256, analysis ID, offsets, sizes, method provenance, and limitations. The
CLI can optionally ingest the result into the existing registry.

On the checked-in PE32+ fixture, the section name, raw offset, and raw size
matched `llvm-readobj --sections`. Appending three harmless bytes produced a
trailing `overlay_candidate`. Malformed PE input and a certificate directory
that `goblin` rejects remain visible as errors. The native code does not replace
the parser or assert that unclaimed bytes contain a payload.

See [`pe-layout-research-v1.md`](pe-layout-research-v1.md) for assumptions,
output details, and limitations.

## Verification

```text
cargo fmt --all --check                 clean
cargo clippy --all-targets --all-features clean, no warnings
cargo test --workspace                  114 passed, 0 failed
llvm-readobj section comparison         passed on harmless PE fixture
```

Tests parse checked-in harmless PE fixtures and do not execute or emulate them.
