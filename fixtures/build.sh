#!/usr/bin/env bash
# Regenerate the harmless, compiler-produced ELF fixtures and the synthetic PE
# fixture. GEM never executes these binaries.
set -euo pipefail
cd "$(dirname "$0")"

mkdir -p binaries

gcc -O0 -g -fno-pie -no-pie -o binaries/elf_x86_64_executable src/elf_fixture.c
gcc -O0 -g -shared -fPIC -o binaries/elf_x86_64_shared.so src/elf_fixture.c
gcc -O0 -g -c -o binaries/elf_x86_64_object.o src/elf_fixture.c
cp binaries/elf_x86_64_executable binaries/elf_x86_64_stripped
strip --strip-all binaries/elf_x86_64_stripped

rm -f binaries/pe_*.exe
python3 generate_pe_fixture.py

printf 'fixtures generated in %s/binaries\n' "$PWD"
