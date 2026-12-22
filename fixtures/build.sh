#!/usr/bin/env bash
# Regenerate the harmless, compiler-produced ELF fixtures and the synthetic PE
# fixtures. GEM never executes these binaries.
#
# Usage: ./fixtures/build.sh [output_dir]
# When output_dir is provided, fixtures are generated there instead of the
# committed fixtures/binaries/ directory. This lets CI verify the build works
# without clobbering committed fixtures (host-compiled ELF bytes vary by GCC).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
OUT_DIR="${1:-$SCRIPT_DIR/binaries}"

mkdir -p "$OUT_DIR"

# Explicit flags keep ELF layout stable across distros (Ubuntu GCC defaults to
# PIE; build-id varies by toolchain). Tests assert structural properties, not
# host-specific hashes, but deterministic flags reduce drift.
gcc -O0 -g -fno-pie -no-pie -Wl,--build-id=none \
  -o "$OUT_DIR/elf_x86_64_executable" "$SCRIPT_DIR/src/elf_fixture.c"
gcc -O0 -g -shared -fPIC -Wl,--build-id=none \
  -o "$OUT_DIR/elf_x86_64_shared.so" "$SCRIPT_DIR/src/elf_fixture.c"
gcc -O0 -g -c \
  -o "$OUT_DIR/elf_x86_64_object.o" "$SCRIPT_DIR/src/elf_fixture.c"
cp "$OUT_DIR/elf_x86_64_executable" "$OUT_DIR/elf_x86_64_stripped"
strip --strip-all "$OUT_DIR/elf_x86_64_stripped"

# Generate PE fixtures into the target directory. The generator writes to its
# own OUT_DIR constant by default; run it from a temp staging area when
# building to a custom output dir so committed fixtures are untouched.
if [ "$OUT_DIR" = "$SCRIPT_DIR/binaries" ]; then
  rm -f "$OUT_DIR"/pe_*.exe
  python3 "$SCRIPT_DIR/generate_pe_fixture.py"
else
  STAGE="$(mktemp -d "${TMPDIR:-/tmp}/gem-fixtures.XXXXXX")"
  trap 'rm -rf "$STAGE"' EXIT
  mkdir -p "$STAGE/binaries" "$STAGE/src"
  cp "$SCRIPT_DIR/generate_pe_fixture.py" "$STAGE/"
  # The generator resolves OUT_DIR relative to itself.
  python3 "$STAGE/generate_pe_fixture.py"
  cp "$STAGE"/binaries/pe_*.exe "$OUT_DIR/"
  rm -rf "$STAGE"
  trap - EXIT
fi

printf 'fixtures generated in %s\n' "$OUT_DIR"
