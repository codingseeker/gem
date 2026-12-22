# GEM Documentation

This directory contains the architecture decisions, versioned JSON contracts,
research workflow notes, and retained milestone verification reports for GEM.
For build, quickstart, CLI reference, the VX-Underground corpus workflow, and
current limitations, see the repository [`README.md`](../README.md).

## Architecture and contracts

- [`architecture.md`](architecture.md) — workspace boundaries, data flow,
  determinism rules, error policy, and accepted decisions, including the local
  corpus ingestion path.
- [`inspection-schema-v1.md`](inspection-schema-v1.md) — `gem inspect`,
  `gem identify`, `gem strings`, and `gem hash` JSON contracts.
- [`registry-schema-v1.md`](registry-schema-v1.md) — SQLite schema v6
  (`samples`, evidence tables, `corpus_provenance`, analyst workspace tables),
  content-addressed storage, migration policy, and registry JSON.
- [`evidence-schema-v1.md`](evidence-schema-v1.md) — Evidence & Provenance v1
  bundle contract and validation rules.
- [`comparison-schema-v1.md`](comparison-schema-v1.md) — cross-sample feature
  comparison and query report contract.
- [`function-comparison-v1.md`](function-comparison-v1.md) — function-level
  comparison report contract and non-conclusions.
- [`analysis-adapters-v1.md`](analysis-adapters-v1.md) — YARA (yara-python JSON,
  yara-x JSON, `yara -s -m` text), capa, Ghidra, and FLOSS import boundaries,
  version gates, and limitations.
- [`pe-layout-research-v1.md`](pe-layout-research-v1.md) — experimental PE
  file-backed range audit, output, and limitations.
- [`runtime-evidence-v1.md`](runtime-evidence-v1.md) — manual GDB event import
  and explicit static/runtime correlation workflow.

## Milestone history

Milestones 0–8 were delivered in the repository history and are retained here
as an engineering log rather than in the main README. Only reports that exist in
this checkout are linked; earlier phase reports are not present.

- **Milestones 0–2** — core workspace, byte-only PE/ELF inspection and string
  extraction, harmless fixtures, SQLite registry, and content-addressed sample
  storage.
- **Milestone 3** — Evidence & Provenance v1 model, validation, import/query/
  export commands, and schema v2 evidence tables. Contract:
  [`evidence-schema-v1.md`](evidence-schema-v1.md). No standalone phase 3
  report exists in this checkout.
- **Milestone 4** — feature normalization, cross-sample comparison, and
  observation/feature/shared queries. Contract:
  [`comparison-schema-v1.md`](comparison-schema-v1.md). No standalone phase 4
  report exists in this checkout.
- **Milestone 5** — version-gated YARA/capa/Ghidra static-analysis adapters and
  the Ghidra exporter. Contract:
  [`analysis-adapters-v1.md`](analysis-adapters-v1.md). No standalone phase 5
  report exists in this checkout.
- **Milestone 6** — evidence-only function-level comparison. Contract:
  [`function-comparison-v1.md`](function-comparison-v1.md). No standalone phase 6
  report exists in this checkout.
- **Milestone 7** — native PE file-layout range audit. Verification report:
  [`phase7-report.md`](phase7-report.md).
- **Milestone 8** — manually collected GDB runtime evidence import and explicit
  static/runtime correlation. Verification report:
  [`phase8-report.md`](phase8-report.md).
- **Current working tree (Phases 1–5 / schema v6)** — offline VX-Underground
  ingestion, bounded ZIP/7z reader, provenance, deterministic exact+TLSH
  clustering, ELF triage parity, analyst tags/notes/cases, safe sample
  export/remove/GC, shell completions, and YARA/FLOSS adapter ergonomics.
  Documented in [`../README.md`](../README.md) and
  [`registry-schema-v1.md`](registry-schema-v1.md); no separate phase report
  exists.

Milestone reports describe delivered behavior, limits, and checks observed at
the time of that milestone. Current commands, bounds, and limitations in the
root README and contract documents take precedence where later work changed
behavior.

## External references

- Workspace root: [`../README.md`](../README.md)
- Fixture notes: [`../fixtures/README.md`](../fixtures/README.md)
- Ghidra exporter script: [`../adapters/ghidra_export.py`](../adapters/ghidra_export.py)

External tool format links in [`analysis-adapters-v1.md`](analysis-adapters-v1.md)
are upstream documentation references; GEM itself performs no runtime network
access.
