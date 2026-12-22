# Sanitized Case Study Template (Offline / VM Workflow)

This workflow produces a **sanitized, evidence-only** Markdown draft from a local GEM corpus. It is designed for an isolated, snapshotable VM.

## Safety rules

- Run only in an isolated VM/snapshot. GEM never executes samples, but real malware corpora must still be handled as hazardous files.
- No network calls. Do not upload binaries, raw reports with local paths, or unsanitized notes.
- Publish only SHA-256 hashes, aggregate stats, cluster evidence, companion-report hashes, and evidence gaps.
- Do not publish local absolute paths, usernames, raw bytes, or attribution/maliciousness claims.

## Workflow

1. Prepare an isolated VM snapshot and copy the local corpus + GEM binary/data dir into it.
2. Import/index locally (example):
   - `gem corpus import vxug /path/to/vxug --data-dir ./data --inspect --json > /tmp/import.json`
3. Generate a sanitized draft (no local paths/usernames/raw binaries):
   - `scripts/sanitized_case_study.sh --data-dir ./data --out ./case-study-draft.md`
   - Optional collection scope: `--collection "APTs"`
4. Review the draft manually. Keep only:
   - SHA-256 hashes
   - corpus stats / collection counts
   - top exact clusters (`imphash`/`rich_hash`/section/resource/overlay/import pivots)
   - top TLSH clusters (distance threshold stated)
   - companion report hashes
   - evidence gaps / non-attribution statement
5. Add analyst notes separately, grounded in observed evidence. Do not add family/malware verdicts without independent validation.

## What the helper redacts

`scripts/sanitized_case_study.sh` reads local GEM JSON output and removes absolute path-like strings and the local username. It does not read or emit sample bytes.
