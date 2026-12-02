# Milestone 8 — Runtime Evidence Integration: Verification Report

Date: 2026-12-02  
Status: Complete for manual GDB evidence import and explicit correlation.

## Delivered workflow

- Added a versioned structured GDB event importer that requires a declared
  user-initiated session, debugger version, sample digest, session/process
  metadata, source-ordered events, bounded values, and valid addresses.
- Registry ingestion preserves the original report hash/path, GDB version,
  analyst and configuration, session metadata, event sequence, timestamp,
  thread, function/address, prediction ID, and event outcome.
- Added `gem runtime correlate` for selected static and GDB analyses on the same
  registered sample. Static evidence can carry `attributes.prediction_id`;
  runtime evidence links by the same explicit ID.
- Reports identify supported events, events not seen in the selected trace,
  explicit discrepancies, predictions not evaluated, and unmatched runtime
  events. Both sides retain analysis/observation IDs, locations, confidence,
  and verification status.
- Added harmless synthetic GDB/static evidence fixtures and end-to-end tests for
  all correlation states, wrong sample digests, and non-user-initiated imports.

## Limits

GEM does not launch GDB or execute samples. GDB is installed in the environment,
but no target was launched or debugged; the event input and registry workflow
were validated using synthetic evidence. The `user_initiated` field is a
provenance assertion supplied by the report author, not an attestation GEM can
independently verify. `not_supported_in_trace` and missing events describe only
the selected trace and do not prove behavior is impossible.

See [`runtime-evidence-v1.md`](runtime-evidence-v1.md) for the input contract
and safe manual workflow.

## Verification

```text
cargo fmt --all --check                 clean
cargo clippy --all-targets --all-features clean, no warnings
cargo test --workspace                  114 passed, 0 failed
```

Tests use synthetic runtime records and a checked-in harmless ELF fixture. They
do not invoke GDB or execute/emulate sample files.
