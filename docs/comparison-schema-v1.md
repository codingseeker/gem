# Cross-Sample Comparison Report — Version 1

This document describes the deterministic comparison model implemented by
`gem-core` and exposed by `gem compare` and `gem query`. Comparison reports use
`COMPARISON_SCHEMA_VERSION = 1`. Query envelopes use
`REGISTRY_SCHEMA_VERSION = 1` because they describe persisted registry data.

## Commands

```text
gem compare files <path> <path>... [options]
gem compare samples <sha256> <sha256>... [--data-dir <path>] [options]
gem compare samples --all [--data-dir <path>] [options]
gem query observations [filters] [--data-dir <path>]
gem query feature --type <kind> --value <value> [--data-dir <path>]
gem query shared <sha256> [filters] [--data-dir <path>]
```

`compare files` inspects file bytes locally and does not execute or load them.
`compare samples` uses stored metadata and recorded evidence; run
`gem evidence inspect` or import evidence first to populate observations.
Comparisons accept at most 500 input occurrences, require at least two, and
return JSON with `--json`. `--output <path>` writes the JSON report. The CLI
refuses to write through a symbolic link, to a directory, or under a symbolic
link, and requires the output parent directory to exist.

Common comparison options:

| Option | Effect |
|---|---|
| `--type <kind>` | Restrict comparison to one or more feature kinds |
| `--exact-only` | Omit canonicalized matches |
| `--normalized-only` | Omit exact-key matches |
| `--no-unique` | Omit features unique to one sample |
| `--no-structural` | Omit structural facets and differences |
| `--max-supporting <n>` | Cap supporting observations retained per result; must be positive |

`--exact-only` and `--normalized-only` cannot be combined. Feature kinds are
`format-metadata`, `section`, `segment`, `entry-point`, `library`, `import`,
`export`, `symbol`, `string`, `capability`, and `rule-match`.

## Report contract

A comparison report contains:

- `schema_version`, `comparison_scope`, and one summary per distinct sample.
- `duplicate_binaries`, grouped by complete-file SHA-256. Repeated inputs with
  the same digest count as duplicate occurrences; this proves identical bytes
  only.
- `methods_used`, including method identifier, match precision, description,
  and normalization rules applied.
- `shared_features`, each with feature kind, exact or normalized precision,
  canonical value, method, sample digests, original raw values by sample, and
  supporting links to analysis and observation IDs, source provenance,
  confidence, verification status, and source locations.
- `structural_comparison`, with shared formats, architectures, sections and
  segments plus explicit format, architecture, section-count, and symbol-table
  differences when available.
- `unique_features_by_sample`, `missing_evidence`, explicit `non_conclusions`,
  and aggregate counts.

Maps use ordered maps; arrays are sorted by stable keys. If supporting evidence
exceeds the requested cap, `supporting_truncated` is true. Raw values and
provenance remain attached to retained links. A reported match never implies
that unreported features are absent.

## Normalization rules

Normalization preserves each source observation's `value`, `raw_value`,
attributes, locations, analysis ID, and provenance. The comparison layer adds a
derived normalized value and names the rule used.

| Feature | Canonicalization |
|---|---|
| PE import | Lowercase library and symbol; remove `.dll`; normalize ordinal and `@N` decorations |
| ELF import | Lowercase and remove `@VERSION` / `@@VERSION` suffix |
| Library | Trim and lowercase; remove a terminal `.dll` |
| Symbol / export | Trim, lowercase, remove ELF symbol version suffix |
| String | Collapse whitespace and lowercase; keep encoding as structural metadata |
| Section | Trim and lowercase name; preserve sorted flags and section type as structural metadata |
| Segment | Lowercase type and include sorted flags |
| Entry point | Lowercase value; preserve section and format-specific attributes |
| Format metadata | Lowercase format, architecture, and endianness; preserve bitness |
| Capability / rule match | Collapse whitespace and lowercase |

Exact matching uses a feature's exact key. Normalized matching uses its
canonical value and is reported separately when raw representations differ.
These transformations aid comparison; they do not establish semantic identity.

## Missing evidence and non-conclusions

Reports identify absent analyses, unavailable strings, symbols or imports,
parser errors, and unverified or disputed observations where the stored data
supports those determinations. They state that shared imports, strings,
symbols, and structure alone do not establish authorship, source-code reuse,
infrastructure, family membership, or malicious intent. GEM computes no
composite similarity or attribution score.

## Query behavior

- `query observations` filters persisted observations by sample or analysis,
  type, value, verification state, confidence, and result limit. Value matching
  supports exact, normalized, or contains modes.
- `query feature` finds samples with a selected feature kind and exact,
  normalized, or either match. Results include supporting observations and
  provenance.
- `query shared` compares one registered sample against the rest of the
  registry and reports peers with shared feature evidence.

Results are deterministic. A zero observation limit and empty feature query are
rejected.

## Versioning

Breaking report changes require a new comparison schema version and document.
Additive fields may remain in v1 only when existing consumers can ignore them;
update this contract and fixture tests with every change. Registry query
envelopes retain registry schema version 1 unless their shape changes
incompatibly.
