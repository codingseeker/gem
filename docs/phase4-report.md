# Milestone 4 — Cross-Sample Comparison Engine: Verification Report

Date: 2026-12-02
Status: Complete. The implementation and acceptance checks passed.

## Delivered behavior

- `gem-core` normalizes imports, libraries, strings, symbols, exports, format
  metadata, sections, segments, entry points, capabilities, and rule matches.
  Raw values remain available next to derived canonical values and named rules.
- Pair and collection comparisons detect duplicate binaries by complete-file
  SHA-256, exact and normalized shared features, per-sample unique features,
  structural matches and differences, and evidence gaps.
- Every shared feature includes sample digests and supporting analysis and
  observation references with provenance, verification status, confidence, and
  source locations. Support lists are explicitly marked when truncated.
- The registry exposes sample comparison, comparison of all registered samples,
  observation search, normalized feature search, and per-sample peer search.
- The CLI exposes file and registry comparisons, JSON report export, and the
  three research query paths.
- The comparison contract is documented in
  [`comparison-schema-v1.md`](comparison-schema-v1.md).

## Safety and interpretation

File comparison inspects bounded bytes without loading or executing samples.
Registry comparison uses stored evidence only. Missing analyses or observations
are reported as missing evidence. No composite similarity or attribution score
is produced, and reports state that shared features do not establish common
authorship, source reuse, infrastructure, family membership, or malicious
intent.

## Verification

```text
cargo fmt --all --check                 clean
cargo test                              96 passed, 0 failed
cargo clippy --all-targets --all-features clean, no warnings
```

The CLI integration tests exercise PE fixture comparisons and evidence queries;
the core tests exercise normalization, exact and normalized matches, duplicate
detection, structural comparisons, and missing-evidence reporting. Tests use
harmless fixtures and synthetic evidence; they do not execute sample files.
