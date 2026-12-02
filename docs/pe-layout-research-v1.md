# PE File Layout Research Report v1

Status: Milestone 7 research capability. The implementation audits file-backed
PE ranges using the existing `goblin` parser; it does not replace PE parsing.

## Question

Which bytes in a PE file are accounted for by the parsed headers, raw section
data, COFF symbol/string tables, and certificate table, and where are claimed
ranges malformed or overlapping?

This adds an independent raw-file coverage view that the normal inspection
report does not currently provide. It helps locate unclaimed trailing bytes and
compare parser interpretations without assigning meaning to those bytes.

## Command and output

```text
gem native [--data-dir PATH] pe-layout <path> --analysis-id <id> [--ingest] [--json] [--max-file-size BYTES]
```

The report includes the full input SHA-256 and size, the native method and
parser versions, file-offset ranges, declared and bounded range ends, overlap
and malformed-range diagnostics, and an Evidence v1 bundle. `--ingest` stores
that evidence for a sample that is already registered and whose bytes match
the report hash.

Regions include PE headers, raw sections, recognized COFF symbol/string data,
the security certificate table, unclaimed internal ranges, and a trailing
`overlay_candidate`. An overlay candidate means only that no recognized
file-backed range accounts for those bytes. It is not proof that the bytes are
an overlay payload or that they have any particular meaning.

## Method and limits

Headers use `SizeOfHeaders`; sections use their raw file pointer and raw size;
the certificate directory is interpreted as a file offset; and the COFF symbol
table extent uses its symbol count plus the declared string-table length when
available. Ranges are clipped to the available file for reporting while the
declared end remains available for bounds diagnostics. Overlaps are reported
without resolving which structure is correct.

`goblin` performs structural parsing before the custom range audit. If it
rejects malformed content, the command returns a visible parse error and does
not invent a partial layout. This module does not validate Authenticode,
interpret certificate contents, inspect section entropy, map arbitrary RVAs, or
claim that every unclaimed byte is suspicious. Tests compare section names,
raw offsets, and sizes on harmless PE fixtures against `llvm-readobj` when it is
available.

Every range is also a `pe_file_region` observation with the sample digest,
analysis ID, file offset, byte span, native method, and a limitation. Diagnostics
are evidence observations too. No sample is executed or emulated.
