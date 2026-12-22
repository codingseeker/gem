#!/usr/bin/env bash
# Generate a sanitized Markdown case-study draft from an existing local GEM data dir.
# Strictly local: no network calls, no binary reads emitted, no absolute paths/usernames.
set -euo pipefail

usage() {
  cat >&2 <<'EOF'
usage: scripts/sanitized_case_study.sh --data-dir <gem-data-dir> [--collection <name>] [--out <file>]

Runs local GEM corpus commands against an existing data dir and writes a sanitized
Markdown draft containing only SHA-256 hashes, corpus stats, top exact/TLSH clusters,
companion report hashes, and evidence gaps. Local absolute paths/usernames are redacted.
EOF
  exit 2
}

DATA_DIR=""
COLLECTION=""
OUT=""

while [ $# -gt 0 ]; do
  case "$1" in
    --data-dir) DATA_DIR="${2:-}"; shift 2 ;;
    --collection) COLLECTION="${2:-}"; shift 2 ;;
    --out) OUT="${2:-}"; shift 2 ;;
    -h|--help) usage ;;
    *) echo "unknown argument: $1" >&2; usage ;;
  esac
done

[ -n "$DATA_DIR" ] || usage

GEM_BIN="${GEM_BIN:-gem}"
if ! command -v "$GEM_BIN" >/dev/null 2>&1; then
  if [ -x "./target/release/gem" ]; then GEM_BIN="./target/release/gem";
  elif [ -x "./target/debug/gem" ]; then GEM_BIN="./target/debug/gem";
  else echo "gem binary not found (set GEM_BIN or build gem-cli)" >&2; exit 2; fi
fi

TMP="$(mktemp -d "${TMPDIR:-/tmp}/gem-case-study.XXXXXX")"
trap 'rm -rf "$TMP"' EXIT

sanitize() {
  # Remove absolute paths/usernames/home dirs; keep hashes and relative labels.
  sed -E \
    -e "s#/home/[^[:space:]\"]+#<redacted-path>#g" \
    -e "s#/Users/[^[:space:]\"]+#<redacted-path>#g" \
    -e "s#C:\\\\Users\\\\[^[:space:]\"]+#<redacted-path>#g" \
    -e "s#([A-Za-z]:)?/[^[:space:]\"]*/([^[:space:]\"]+)#\2#g" \
    -e "s#\\b$(id -un)\\b#<redacted-user>#g"
}

run_json() {
  local name="$1"; shift
  "$GEM_BIN" "$@" --data-dir "$DATA_DIR" --json >"$TMP/$name.json"
}

if [ -n "$COLLECTION" ]; then
  run_json stats corpus stats --collection "$COLLECTION"
  run_json clusters corpus cluster --by all --collection "$COLLECTION" --max-tlsh-samples 2000
else
  run_json stats corpus stats
  run_json clusters corpus cluster --by all --max-tlsh-samples 2000
fi

python3 - "$TMP/stats.json" "$TMP/clusters.json" "$COLLECTION" <<'PY' | sanitize >"$TMP/report.md"
import json, sys
stats = json.load(open(sys.argv[1]))
clusters = json.load(open(sys.argv[2]))
collection = sys.argv[3]

def h(value):
    return f"`{value}`" if isinstance(value, str) and value else "(none)"

print("# Sanitized GEM Case Study (Draft)")
print()
print("> Generated locally from GEM corpus evidence. Contains hashes/stats/clusters only; no raw binaries, no local paths, no usernames.")
print()
print("## Scope")
print()
print(f"- Collection filter: {h(collection) if collection else '(all)'}")
print(f"- Unique samples: {stats.get('unique_samples', 0)}")
print(f"- PE samples: {stats.get('pe_samples', 0)}")
print(f"- ELF samples: {stats.get('elf_samples', 0)}")
print(f"- Provenance records: {stats.get('provenance_records', 0)}")
print(f"- Companion report references: {stats.get('companion_report_references', 0)}")
print()
print("## Corpus Stats (sanitized)")
print()
for key in ["schema_version","source_filter","collection_filter","provenance_records","unique_samples","pe_samples","elf_samples","companion_report_references","cross_collection_samples","cross_label_samples"]:
    if key in stats:
        print(f"- {key}: {h(stats[key]) if isinstance(stats[key], str) else stats[key]}")
collections = stats.get('collections', [])
if collections:
    print("- collections:")
    for c in collections[:20]:
        print(f"  - {c.get('collection','?')}: provenance_records={c.get('provenance_records',0)}, unique_samples={c.get('unique_samples',0)}")

print()
print("## Top Exact Clusters")
print()
exact = clusters.get('clusters', [])
for c in exact[:10]:
    print(f"- pivot={c.get('pivot')} value={h(c.get('value'))} evidence_count={c.get('evidence_count')}")
    for s in c.get('samples', [])[:10]:
        print(f"  - sample: {h(s.get('sha256'))}")
    gaps = c.get('gaps', [])
    if gaps:
        print("  - evidence_gaps:")
        for g in gaps[:5]:
            print(f"    - {g}")

print()
print("## Top TLSH Clusters")
print()
for c in clusters.get('tlsh_clusters', [])[:10]:
    print(f"- pivot=tlsh evidence_count={c.get('evidence_count')} min_distance={c.get('min_distance')} max_distance={c.get('max_distance')}")
    for sha in c.get('sample_sha256s', [])[:10]:
        print(f"  - sample: {h(sha)}")
    gaps = c.get('gaps', [])
    if gaps:
        print("  - evidence_gaps:")
        for g in gaps[:5]:
            print(f"    - {g}")

print()
print("## Companion Report Hashes")
print()
seen = set()
for c in exact + clusters.get('tlsh_clusters', []):
    for r in c.get('companion_reports', []):
        sha = r.get('sha256')
        if not sha or sha in seen:
            continue
        seen.add(sha)
        print(f"- {h(sha)} ({r.get('filename','')})")
if not seen:
    print("- (none)")

print()
print("## Evidence Gaps / Non-Attribution")
print()
print("- This draft is evidence-only. No maliciousness verdict, no attribution, no family claim.")
print("- TLSH/exact pivots are investigative leads; validate with additional reverse engineering in an isolated VM.")
print("- Companion reports are hash-referenced only; raw report contents and local paths are intentionally omitted.")
PY

if [ -n "$OUT" ]; then
  mkdir -p "$(dirname "$OUT")"
  cp "$TMP/report.md" "$OUT"
  echo "wrote sanitized case study draft: $OUT" >&2
else
  cat "$TMP/report.md"
fi
