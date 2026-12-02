# Milestone 0 — Repository and Environment Reconnaissance

Date: 2026-12-02
Status: Complete. The baseline below was adopted for Milestone 1.

## 1. Repository inspection

At the start of this work, the repository contained only:

```text
context.md   Product context, principles, and logical architecture
todo.md      10-milestone development plan with acceptance criteria
```

Findings:

- No source code, build files, fixtures, or tests existed.
- There was no Git repository (`git status` reported "not a git repository"),
  so there was no history, branch state, or existing work to preserve or
  overwrite.
- The repository instructions are `context.md` and `todo.md`; an `AGENTS.md`
  was added so future agents are routed to them.
- No prior architectural decisions existed beyond the documents. The logical
  architecture, language responsibilities, and milestone order were preserved.

## 2. Toolchain inspection

Commands used included `command -v`, version flags, `cargo metadata`, and
`python3 -c 'import sqlite3'`. Platform: Fedora Linux 43 (Xfce), x86_64,
kernel 7.2.11, 12 logical CPUs, 15 GiB RAM, approximately 54 GiB free on the
project filesystem.

### Available

| Tool | Version | Notes |
|---|---|---|
| rustc | 1.100.0 (Fedora 1.100.0-1.fc43) | Edition 2024 supported |
| cargo | 1.100.0 | `rustup` is not installed; distro toolchain |
| rustfmt | 1.11.0 | `cargo fmt` works |
| clippy | 0.1.100 | `cargo clippy` works |
| gcc | 15.3.1 (Red Hat 15.3.1-1) | Used to build ELF fixtures |
| clang | present | Not currently used |
| gdb | 17.2 | Not needed until Milestone 8 |
| python3 | 3.14.8 | Used for the synthetic PE generator |
| Python sqlite3 module | SQLite 3.50.2 | Runtime library is available |
| go | 1.26.9 | Not used; Go is optional in the architecture |
| git | present | Repository is not initialized |
| llvm-objdump / file | present | Used only to validate fixtures |

### Absent

| Tool | Consequence |
|---|---|
| `sqlite3` CLI | Not required for phase 1. Milestone 2 can use the SQLite library through Rust. |
| SQLite development headers / `sqlite3.pc` | `pkg-config` cannot find SQLite and `libsqlite3.so` (unversioned) is absent. Milestone 2 therefore uses `rusqlite` with the `bundled` feature; GCC compiles the bundled SQLite sources. |
| Ghidra | Milestone 5.4 is blocked until installed. |
| YARA | Milestone 5.2 is blocked until installed or a library binding is selected. |
| capa | Milestone 5.3 is blocked until installed. |
| `x86_64-w64-mingw32-gcc`, `lld-link`, Zig, Wine | No native Windows cross-compilation or execution path. PE fixtures are synthesized instead. |

The runtime `libsqlite3.so.0` is present, but without headers or a linker-name
symlink linking against it is not reproducible. No SQLite integration was
attempted in phase 1. Milestone 2 adopted `rusqlite` 0.32.1 with the `bundled`
feature, which compiles `libsqlite3-sys` 0.30.1 and SQLite 3.45.3 from source;
this needs a C compiler but no system SQLite development package.

## 3. Network and dependency availability

- The crates.io sparse index and crate downloads were reachable during setup.
- Runtime research workflows are offline by design. Tests require no network
  once dependencies have been fetched.
- `Cargo.lock` records exact dependency versions for reproducibility.
- Offline rebuilds from a cold cache would require vendoring; this is deferred
  until release preparation (Milestone 10).

## 4. Dependency decisions

| Crate | Resolved version | License | Purpose |
|---|---|---|---|
| `goblin` | 0.10.7 | MIT | PE and ELF parsing, including PE imports/exports |
| `sha2` | 0.10.9 | MIT OR Apache-2.0 | SHA-256 |
| `serde` | 1.0.229 | MIT OR Apache-2.0 | Report serialization |
| `serde_json` | 1.0.154 | MIT OR Apache-2.0 | CLI JSON output |
| `clap` | 4.6.10 | MIT OR Apache-2.0 | CLI parsing |
| `thiserror` | 2.0.21 | MIT OR Apache-2.0 | Core error definitions |
| `rusqlite` | 0.32.1 | MIT | SQLite bindings (Milestone 2) |
| `libsqlite3-sys` | 0.30.1 | MIT | Bundled SQLite 3.45.3 C sources (Milestone 2) |

Rationale:

- `goblin` exposes unified PE and ELF metadata, imports, exports, symbols,
  sections, and segments without writing a general-purpose parser from scratch,
  matching the project's reuse principle. It is MIT licensed and actively
  maintained.
- `clap`, `serde`, `sha2`, and `thiserror` are mature, widely used foundational
  crates with permissive licenses and no runtime services.
- `rusqlite` with the `bundled` feature is the only reproducible SQLite path in
  this environment because development headers are absent. It is mature and
  MIT-licensed; the bundled C sources compile with the available GCC.
- `object` (0.41.0) was checked and is available, but `goblin` directly provides
  the PE import/export structures required by Milestone 1.3.
- No database, async runtime, logging framework, or plugin system was added in
  phase 1.

Project licensing is not yet decided; manifests intentionally omit a license
field rather than asserting one.

## 5. Platform constraints and risks

- Only Linux x86_64 fixtures are compiled natively. PE32 and PE32+ fixtures are
  synthesized; they are structurally valid and were independently checked with
  `file` and `llvm-objdump`.
- Big-endian ELF and non-x86 architectures are handled generically by `goblin`
  and the normalization code but are not fixture-tested in phase 1.
- Malformed-input handling is strict: parse failure is reported but does not
  abort hashing or string extraction.
- Distro Rust means no `rust-toolchain.toml` pinning; the workspace declares
  `rust-version = "1.85"` and was verified with 1.100.0.
- Ghidra/YARA/capa absence does not affect phase 1 but must be resolved before
  Milestone 5 acceptance.

## 6. Adopted technical baseline

- Rust workspace with a library crate (`gem-core`) and a binary crate
  (`gem-cli`); dependency direction is CLI → core.
- `goblin` for PE/ELF parsing, `sha2` for hashing, `serde`/`serde_json` for the
  versioned report model, `clap` for the CLI, `thiserror` for structured errors.
- JSON inspection schema version 1 with deterministic ordering.
- Bounded reads and bounded report/string sizes; truncation is explicit.
- Compiler-produced ELF fixtures plus synthetic PE32/PE32+ fixtures. No sample
  execution.
- Milestone 2 extends the baseline with SQLite via bundled `rusqlite`,
  content-addressed sample storage, and a versioned registry schema.
- `cargo fmt`, clippy with the workspace lint set, and fixture-based tests are
  required before advancing milestones.

Detailed decisions and package boundaries are recorded in
[`architecture.md`](architecture.md).
