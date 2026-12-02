# GEM Documentation

This directory contains the adopted architecture, versioned data contracts,
and milestone evidence reports. Product principles and the full milestone
checklist are maintained in the repository-root `context.md` and `todo.md`.

## Architecture and contracts

- [`architecture.md`](architecture.md) — package boundaries, data flow,
  conventions, and accepted decisions.
- [`inspection-schema-v1.md`](inspection-schema-v1.md) — inspection JSON
  contract.
- [`registry-schema-v1.md`](registry-schema-v1.md) — registry and storage
  contract.
- [`evidence-schema-v1.md`](evidence-schema-v1.md) — evidence bundle contract.
- [`comparison-schema-v1.md`](comparison-schema-v1.md) — feature comparison
  report contract.
- [`analysis-adapters-v1.md`](analysis-adapters-v1.md) — supported YARA, capa,
  and Ghidra import boundaries and limitations.
- [`function-comparison-v1.md`](function-comparison-v1.md) — function-level
  comparison report contract.
- [`pe-layout-research-v1.md`](pe-layout-research-v1.md) — experimental PE
  file-backed range audit, output, and limitations.
- [`runtime-evidence-v1.md`](runtime-evidence-v1.md) — manual GDB event import
  and explicit static/runtime correlation workflow.

## Milestone reports

- [`phase3-report.md`](phase3-report.md) — evidence and provenance engine.
- [`phase4-report.md`](phase4-report.md) — cross-sample comparison engine.
- [`phase5-report.md`](phase5-report.md) — static analysis integrations.
- [`phase6-report.md`](phase6-report.md) — function-level research.
- [`phase7-report.md`](phase7-report.md) — native PE layout research.
- [`phase8-report.md`](phase8-report.md) — runtime evidence integration.

Milestone reports record delivered behavior, limitations, and checks actually
run. Tool-specific runtime validation is stated separately from fixture-backed
import validation.

