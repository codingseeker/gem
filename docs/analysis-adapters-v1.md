# Static Analysis Adapters — Version 1

This document specifies the import boundary for YARA, capa, Ghidra, and FLOSS
outputs. Adapters convert tool results into the existing Evidence JSON v1 domain
model; they do not change the evidence or registry schema versions.

## Import command

```text
gem analysis import <yara|capa|ghidra|floss> <result-file>
  --sample <registered-sha256>
  --analysis-id <unique-id>
  [--analyst <id>]
  [--tool-version <version>]
  [--max-file-size <bytes>]
  [--data-dir <path>]
  [--json]
```

The result file is read as a bounded regular file; symlinks and files larger
than the configured limit are rejected. Its exact SHA-256 and byte count are
recorded as analysis bundle provenance. The sample must already be registered.
The imported `analysis_id` is globally unique and duplicate IDs are rejected.
Imports never start a tool, open a sample in an analysis environment, or execute
sample bytes.

## Adapter boundary

`gem_core::adapters::adapt_tool_report` is the conversion entry point. Its
`AdapterKind`, `AdapterOptions`, version gates, and normalized `EvidenceBundle`
form the adapter interface. Each generated analysis records tool name, exact
tool version, optional analyst, adapter method, schema marker, and tool
configuration. Every observation retains a deterministic ID, raw tool value,
rule/source metadata, confidence and verification status, and source locations.
Adapters validate the Evidence v1 bundle before returning it; persistence then
uses the same transactional validation and foreign-key checks as other evidence.

## YARA

YARA import is auto-detected:

1. **yara-python structured JSON envelope** (existing GEM adapter schema v1, `tool: "yara"`).
2. **Native yara-x / generic YARA JSON** containing a `matches` array (rule/namespace/tags/meta/strings instances when present).
3. **Standard `yara -s -m` text output** (bounded line parsing; malformed lines recorded as diagnostics; no execution).

The GEM adapter envelope example is
[`../fixtures/adapters/yara-python-v1.json`](../fixtures/adapters/yara-python-v1.json):

```json
{
  "schema_version": 1,
  "tool": "yara",
  "tool_version": "4.5.2",
  "sample_sha256": "<optional digest checked against --sample>",
  "matches": [
    {
      "rule": "RuleName",
      "namespace": "default",
      "tags": ["tag"],
      "meta": {"description": "rule metadata"},
      "strings": [
        {"identifier": "$marker", "instances": [{"offset": 128, "length": 5, "xor_key": 0}]}
      ]
    }
  ]
}
```

This envelope follows structured fields exposed by `yara-python` Match/StringMatch/StringMatchInstance.
For the versioned envelope, the adapter supports YARA 4.3.x through 4.x and requires adapter `schema_version: 1`.
It retains namespace, rule tags, typed rule metadata, string identifiers, file offsets, match lengths, and XOR keys.
When offsets are absent, the rule match remains observable with an explicit location detail.
For `yara -s -m` text, parsed rule/string offsets are imported as observations with bounded diagnostics for unparsed lines.

## capa

capa imports native static JSON result documents with the `meta` and `rules`
fields. The adapter supports capa 7.x through 10.x, as identified by
`meta.version`, and rejects dynamic (`meta.flavor != "static"`) documents.
`meta.sample.sha256`, when present, must match `--sample`. Each rule becomes a
capability observation with the rule identifier, metadata, source-text hash,
match record, and locations. Static absolute addresses are retained as virtual
addresses; file and relative addresses retain their corresponding location
fields. The tool version and full capa report metadata are attached to source
configuration.

See the harmless native-shape example in
[`../fixtures/adapters/capa-v1.json`](../fixtures/adapters/capa-v1.json).

## Ghidra

`adapters/ghidra_export.py` is a Ghidra Python/Jython script. It exports a GEM
Evidence v1 bundle containing the input file SHA-256, tool version, function
entry/name/size/signature metadata, symbols, and function references. The
optional `--include-decompiler` flag adds bounded decompiler text with a digest;
failed decompilation is retained as a diagnostic observation. Function and
symbol addresses are virtual addresses; the script does not claim file offsets
that Ghidra has not mapped.

Run the script inside a Ghidra project after Ghidra has imported and analyzed the
program:

```text
<analysis-id> <output.json> [--include-decompiler]
```

Import that generated bundle with `gem analysis import ghidra output.json
--sample <sha256> --analysis-id <same-id>`. The importer requires source name
`ghidra`, a non-empty source version, and the marker
`source.configuration.adapter = "gem-ghidra-export-v1"`. It verifies the bundle
sample and analysis IDs against the command arguments.

## FLOSS

FLOSS import accepts Mandiant FLOSS JSON (`strings.static_strings`,
`stack_strings`, `tight_strings`, `decoded_strings`). Each string is imported as
an evidence `string` observation with extraction-method provenance
(`static`/`stack`/`tight`/`decoded`), bounded counts, and offsets/encoding when
present. Tool identifier is recorded as `floss`.

## Limits and interpretation

- Tool result files default to the evidence import limit of 64 MiB.
- Evidence v1 limits still apply, including 250,000 observations and 1,000
  locations per observation.
- Tool matches/strings are observations from the recorded tool output and
  settings. They are not promoted to verified facts or attribution claims.
- Capability/rule/string metadata is retained as JSON attributes; raw reports are
  referenced by their exact bundle hash and original path.
- Unsupported versions/shapes fail with an explicit error. Schema changes
  require an adapter version update and synthetic fixture tests.

## Upstream format references

- [YARA Python API: Match and string instance fields](https://yara.readthedocs.io/en/stable/yarapython.html)
- [capa JSON and result document usage](https://github.com/mandiant/capa/blob/master/doc/usage.md)
- [capa result document model](https://github.com/mandiant/capa/blob/master/capa/render/result_document.py)
- [Ghidra CodeBlockModel API](https://ghidra.re/ghidra_docs/api/ghidra/program/model/block/CodeBlockModel.html)
