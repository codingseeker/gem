# Test Fixtures

Every file here is harmless and exists only to exercise GEM's parsers. GEM
never executes these binaries; tests only read their bytes. Do not add real
malware, third-party sample binaries, or samples of unknown origin.

## Contents

| File | Origin | Purpose |
|---|---|---|
| `binaries/elf_x86_64_executable` | GCC from `src/elf_fixture.c` | ELF executable header, sections, segments, imports, static symbols |
| `binaries/elf_x86_64_shared.so` | GCC `-shared -fPIC` | Dynamic exports, imports, shared-object entry point |
| `binaries/elf_x86_64_object.o` | GCC `-c` | Relocatable ELF, zero entry point |
| `binaries/elf_x86_64_stripped` | `strip --strip-all` of the executable | Missing static symbols while dynamic imports remain |
| `binaries/pe_x86_64.exe` | `generate_pe_fixture.py` | PE32+ sections, imports, exports, COFF symbol, entry mapping |
| `binaries/pe_x86_32.exe` | `generate_pe_fixture.py` | PE32 equivalent, including 32-bit thunk tables |

The C fixture contains printable ASCII and UTF-16LE markers, an exported
function, and calls to `printf`/`puts`. It is compiled at `-O0` with debug and
symbol tables where applicable.

The synthetic PE fixtures contain one executable `.text` section, one export
(`gem_fixture_export`), imports of `Sleep` and `GetTickCount` from
`KERNEL32.dll`, and one COFF symbol (`gem_code`). The only code bytes are
`mov eax, 0; ret`. Import and export tables, data directories, and file offsets
are assembled explicitly so the fixtures are self-contained and do not require
a Windows cross-compiler.

## Regenerating

```bash
./fixtures/build.sh
```

This requires GCC, `strip`, and Python 3. PE fixtures are byte-for-byte
deterministic. ELF fixtures depend on the host GCC/libc, so their hashes can
change across toolchains; regenerate only when a deliberate parser case is
being added or the fixture source changes.

The generated binaries are small and are intended to be checked in so the test
suite does not require a compiler. Validation during creation used `file` and
`llvm-objdump -p`/`readelf` equivalents for spot checks.
