# Milestone 3 — Evidence & Provenance Engine: Verification Report

Date: 2026-12-02
Status: Complete.

## Implemented

- `gem-core` defines version 1 sample, analysis, artifact, observation,
  relationship, source-location, confidence, and verification types. It validates
  versioned evidence JSON, preserves source order and raw values, and converts
  native inspection reports into evidence bundles.
- `gem-store` migrates registry databases from schema version 1 to version 2
  transactionally. It stores analyses, artifacts, observations, source
  locations, relationships, and supporting references with foreign-key checks.
- Evidence imports are bounded, reject symlinked or non-regular source files,
  preserve the exact input digest and size, validate sample and observation
  references transactionally, and reject duplicate analysis IDs instead of
  overwriting prior evidence.
- The CLI imports, records, lists, displays, queries, verifies, and exports
  evidence deterministically while retaining provenance and diagnostics.

## Verification evidence

The evidence JSON and SQLite persistence contract is documented in
[`evidence-schema-v1.md`](evidence-schema-v1.md). The current workspace test run
includes evidence validation, migration, atomic rollback, retrieval, export,
and CLI workflow coverage. No sample was executed, loaded, or emulated.

## Limitations

- Evidence is attached to registered samples; artifacts are referenced by hash
  and are not copied into the registry.
- Analysis adapters for YARA, capa, and Ghidra belong to Milestone 5.
- Evidence can identify that a parse diagnostic exists, but does not independently
  establish the cause of a parser disagreement.
