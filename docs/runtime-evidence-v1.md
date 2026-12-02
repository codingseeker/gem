# Runtime Evidence and Correlation v1

Status: Milestone 8 workflow. GEM imports manually collected GDB event records
and correlates them with static evidence. GEM does not start GDB, launch a
process, continue a process, or execute a sample.

## User-controlled GDB workflow

1. The researcher starts and controls a debugging session in their chosen
   authorized environment. The executable should be a deliberately selected
   lab target; GEM has no debugger-launch command.
2. The researcher records only the required process/session metadata and
   selected events in the structured JSON format below. Keep secrets,
   credentials, unrelated environment variables, and unnecessary command-line
   arguments out of the report.
3. Import the collected report with `gem runtime import`. GEM checks that the
   report marks the session as user initiated, the GDB version is present, and
   any executable digest matches the registered sample.
4. Select a static analysis containing `attributes.prediction_id`, then run
   `gem runtime correlate` with that static analysis and the imported GDB
   analysis. Prediction IDs are explicit analyst-authored links; GEM does not
   infer that a runtime event supports a static finding from similar wording.

## GDB event input schema

The importer accepts an object with `schema_version: 1`, debugger metadata,
session/process metadata, and source-ordered events:

```json
{
  "schema_version": 1,
  "debugger": {
    "name": "gdb", "version": "15.1", "command": "redacted command summary",
    "configuration": {"architecture": "x86_64"}
  },
  "session": {
    "session_id": "session-1", "user_initiated": true,
    "started_at_unix": 1764000000,
    "process": {
      "pid": 1234, "executable_sha256": "<sample sha256>",
      "target": "x86_64-linux-gnu", "architecture": "x86_64"
    }
  },
  "events": [{
    "event_id": "event-1", "sequence": 1, "timestamp_ms": 25,
    "thread_id": "1", "event_type": "function_call",
    "value": "open called for configuration path", "address": "0x401020",
    "function": "open_config", "prediction_id": "pred-open-config",
    "outcome": "observed"
  }]
}
```

Event IDs must be unique evidence identifiers and sequence numbers must
strictly increase in input order. `outcome`, when correlated to a prediction,
is one of `observed`, `not_observed`, or `contradicts`. Addresses accept decimal
or `0x` hexadecimal values. Each event retains its original sequence, value,
type, thread/timestamp, address, function, prediction ID, and GDB provenance.
The raw address string is retained in attributes alongside its parsed numeric
virtual-address field.
The report is bounded by the standard evidence-file limit and 100,000 events.

## Import and correlation commands

```text
gem runtime [--data-dir PATH] import <events.json> --sample <sha256> --analysis-id <id> [--analyst <id>] [--json]

gem runtime [--data-dir PATH] correlate <sha256> \
  --static-analysis-id <id> --runtime-analysis-id <id> [--json] [--output PATH]
```

The static observation must carry a non-runtime type and
`attributes.prediction_id`. Each runtime event with the same prediction ID is
reported with both analysis/observation references, locations, confidence, and
verification states. Events without a matching prediction remain visible as
uncorrelated evidence.

Correlation statuses:

- `supported`: the linked runtime event outcome is `observed`.
- `not_supported_in_trace`: the event outcome is `not_observed`.
- `discrepant`: the event outcome is `contradicts`.
- `not_evaluated`: there is no linked runtime event for the static prediction.

`not_supported_in_trace` means the selected trace did not capture the predicted
behavior; it does not prove the behavior cannot occur. A discrepancy records
the supplied event outcome and requires analyst review. GDB output is imported
as observed tool evidence, while static predictions retain their original
confidence and verification state. GEM does not upgrade either state based on
correlation.
