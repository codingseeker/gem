# Function Comparison Report v1

Status: implemented for Milestone 6. The report is produced from imported
function observations; GEM does not disassemble or execute samples during this
comparison.

## Command

```text
gem compare functions <sample-sha256> <sample-sha256> [more digests...] [--data-dir PATH] [--max-supporting N] [--json] [--output PATH]
```

At least two distinct registered sample digests are required. GEM loads their
stored evidence and creates a deterministic report. `--max-supporting` limits
supporting function records on each match; match sample lists and raw-name
maps remain complete, and `supporting_truncated` signals omitted records.

## Evidence interpretation

An observation with type `function` is treated as a definition unless its
`attributes.function_role` says otherwise. `reference` observations are counted
as references, while `decompiler` observations are excluded from function
identity. Function identity is sample digest plus entry address where known;
otherwise it uses analysis ID plus observation ID. Raw names, entry addresses,
sizes, signatures, calling conventions, source analysis and observation IDs,
confidence, verification status, and locations remain attached to support.

The report can include:

- normalized function-name matches, with exact versus normalized precision;
- exact metadata tuple matches requiring size, calling convention, and
  signature;
- normalized imported-call target sets, when the exporter provides them;
- exact Ghidra basic-block graph fingerprint matches, when graph data exists;
- per-sample functions lacking a shared normalized name and explicit missing
  function-analysis evidence.

Ghidra graph fingerprints encode block count and directed edges between blocks
sorted by start address. They do not encode instruction bytes or prove code
equivalence. Call patterns only contain identified targets and can be
incomplete. Name normalization is ASCII case folding and whitespace
normalization; it does not infer aliases. No fuzzy code similarity or
authorship score is produced.

Each match links to source analysis and observation IDs and preserves
observation locations and provenance. Matching names, metadata, calls, or graph
shapes are investigative leads only; they do not prove identical
implementation, shared source, common authorship, family membership, or intent.
