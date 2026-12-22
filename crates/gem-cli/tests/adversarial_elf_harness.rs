#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::Value;

static COUNTER: AtomicU64 = AtomicU64::new(0);
const TIMEOUT: Duration = Duration::from_secs(5);

struct TempDir {
    path: PathBuf,
}
impl TempDir {
    fn new(label: &str) -> Self {
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("gem-elf-adv-{label}-{}-{n}", std::process::id()));
        fs::create_dir_all(&path).expect("mkdir");
        Self { path }
    }
    fn path(&self) -> &Path {
        &self.path
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn gem() -> Command {
    Command::new(env!("CARGO_BIN_EXE_gem"))
}

fn run_json(path: &Path) -> (std::process::ExitStatus, Vec<u8>, Vec<u8>, Duration) {
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp = std::env::temp_dir().join(format!("gem-elf-adv-out-{}-{n}", std::process::id()));
    let out_path = tmp.with_extension("out");
    let err_path = tmp.with_extension("err");
    let out_f = fs::File::create(&out_path).expect("out");
    let err_f = fs::File::create(&err_path).expect("err");
    let start = Instant::now();
    let mut child = gem()
        .args(["inspect", path.to_str().expect("utf8"), "--json"])
        .stdin(Stdio::null())
        .stdout(Stdio::from(out_f))
        .stderr(Stdio::from(err_f))
        .spawn()
        .expect("spawn");
    let deadline = start + TIMEOUT;
    let status = loop {
        match child.try_wait().expect("wait") {
            Some(s) => break s,
            None if Instant::now() >= deadline => {
                let _ = child.kill();
                let _ = child.wait();
                panic!("inspect timed out on {}", path.display());
            }
            None => thread::sleep(Duration::from_millis(10)),
        }
    };
    let elapsed = start.elapsed();
    let stdout = fs::read(&out_path).unwrap_or_default();
    let stderr = fs::read(&err_path).unwrap_or_default();
    let _ = fs::remove_file(out_path);
    let _ = fs::remove_file(err_path);
    (status, stdout, stderr, elapsed)
}

fn assert_safe_case(name: &str, bytes: &[u8]) {
    let dir = TempDir::new("case");
    let path = dir.path().join(name);
    fs::write(&path, bytes).expect("write");
    let (status, stdout, stderr, elapsed) = run_json(&path);
    let err = String::from_utf8_lossy(&stderr);
    assert!(!err.contains("panicked at"), "panic on {name}: {err}");
    assert!(
        status.success(),
        "non-zero exit on {name}: {status} stderr={err}"
    );
    assert!(
        elapsed <= TIMEOUT,
        "timeout budget exceeded on {name}: {:?}",
        elapsed
    );
    let v: Value = serde_json::from_slice(&stdout).unwrap_or_else(|e| {
        panic!(
            "invalid JSON for {name}: {e}\nstdout={}",
            String::from_utf8_lossy(&stdout)
        )
    });
    assert!(
        v["schema_version"].is_number(),
        "missing schema_version for {name}"
    );
    assert!(v["sha256"].is_string(), "missing sha256 for {name}");
    // Determinism
    let (status2, stdout2, stderr2, _) = run_json(&path);
    let err2 = String::from_utf8_lossy(&stderr2);
    assert!(status2.success(), "second run failed on {name}: {err2}");
    assert_eq!(stdout, stdout2, "non-deterministic JSON for {name}");

    // Structured diagnostics: on malformed cases we expect diagnostics/errors to be visible (or at least valid JSON).
    if name != "valid_minimal_like_padding.elf" {
        let diags = v["diagnostics"].as_array();
        // either diagnostics present or parser returned structured format/triage; never panic.
        assert!(
            diags.is_some(),
            "diagnostics missing (not structured) for {name}"
        );
    }
}

fn elf64_header() -> Vec<u8> {
    let mut b = vec![0u8; 64];
    b[0..4].copy_from_slice(&[0x7f, b'E', b'L', b'F']);
    b[4] = 2; // 64-bit
    b[5] = 1; // little
    b[6] = 1; // version
    b[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
    b[18..20].copy_from_slice(&62u16.to_le_bytes()); // x86_64
    b[20..24].copy_from_slice(&1u32.to_le_bytes()); // version
    b[52..54].copy_from_slice(&64u16.to_le_bytes()); // ehsize
    b[54..56].copy_from_slice(&56u16.to_le_bytes()); // phentsize
    b[58..60].copy_from_slice(&64u16.to_le_bytes()); // shentsize
    b
}

fn elf32_header() -> Vec<u8> {
    let mut b = vec![0u8; 52];
    b[0..4].copy_from_slice(&[0x7f, b'E', b'L', b'F']);
    b[4] = 1; // 32-bit
    b[5] = 1; // little
    b[6] = 1;
    b[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
    b[18..20].copy_from_slice(&3u16.to_le_bytes()); // x86
    b[20..24].copy_from_slice(&1u32.to_le_bytes());
    b[40..42].copy_from_slice(&52u16.to_le_bytes()); // ehsize
    b[42..44].copy_from_slice(&32u16.to_le_bytes()); // phentsize
    b[46..48].copy_from_slice(&40u16.to_le_bytes()); // shentsize
    b
}

#[test]
fn adversarial_elf_inputs_are_safe_and_deterministic() {
    // Truncated ELF headers
    assert_safe_case(
        "truncated_elf_ident.elf",
        &[0x7f, b'E', b'L', b'F', 2, 1, 1],
    );
    let mut trunc = elf64_header();
    trunc.truncate(40);
    assert_safe_case("truncated_elf64_header.elf", &trunc);
    let mut trunc32 = elf32_header();
    trunc32.truncate(20);
    assert_safe_case("truncated_elf32_header.elf", &trunc32);

    // Missing section header table (e_shoff points beyond file) and zero e_shnum
    let mut missing_sht = elf64_header();
    missing_sht[40..48].copy_from_slice(&0xFFFF_FFFFu64.to_le_bytes()); // e_shoff
    missing_sht[60..62].copy_from_slice(&0u16.to_le_bytes()); // e_shnum
    missing_sht[62..64].copy_from_slice(&0u16.to_le_bytes()); // e_shstrndx
    assert_safe_case("missing_sht_zero_shnum.elf", &missing_sht);

    // Overlapping / out-of-bounds program headers
    let mut bad_ph = elf64_header();
    bad_ph[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
    bad_ph[56..58].copy_from_slice(&4u16.to_le_bytes()); // e_phnum
    bad_ph[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
    // but file is only header size - truncated phdr table
    assert_safe_case("oob_program_headers.elf", &bad_ph);

    // Giant sh_size overflow values
    let mut giant = elf64_header();
    giant[40..48].copy_from_slice(&64u64.to_le_bytes()); // e_shoff right after header
    giant[60..62].copy_from_slice(&1u16.to_le_bytes()); // e_shnum
    // section header
    let mut sh = vec![0u8; 64];
    sh[4..8].copy_from_slice(&1u32.to_le_bytes()); // SHT_PROGBITS
    sh[24..32].copy_from_slice(&0xFFFF_FFFF_FFFF_F000u64.to_le_bytes()); // sh_offset (huge)
    sh[32..40].copy_from_slice(&0x7FFF_FFFF_FFFF_FFFFu64.to_le_bytes()); // sh_size (huge)
    giant.extend_from_slice(&sh);
    assert_safe_case("giant_sh_size_overflow.elf", &giant);

    // Malformed PT_NOTE / DT_STRTAB-ish dynamic nonsense (program header points to bogus note)
    let mut bad_note = elf64_header();
    bad_note[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
    bad_note[56..58].copy_from_slice(&2u16.to_le_bytes()); // e_phnum
    // PT_NOTE
    let mut ph_note = vec![0u8; 56];
    ph_note[0..4].copy_from_slice(&4u32.to_le_bytes()); // PT_NOTE
    ph_note[8..16].copy_from_slice(&200u64.to_le_bytes()); // p_offset out of bounds
    ph_note[16..24].copy_from_slice(&0u64.to_le_bytes()); // p_vaddr
    ph_note[32..40].copy_from_slice(&0xFFFFu64.to_le_bytes()); // p_filesz
    ph_note[40..48].copy_from_slice(&0xFFFFu64.to_le_bytes()); // p_memsz
    bad_note.extend_from_slice(&ph_note);
    // PT_DYNAMIC with bogus content
    let mut ph_dyn = vec![0u8; 56];
    ph_dyn[0..4].copy_from_slice(&2u32.to_le_bytes()); // PT_DYNAMIC
    ph_dyn[8..16].copy_from_slice(&64u64.to_le_bytes()); // p_offset overlaps header
    ph_dyn[32..40].copy_from_slice(&1024u64.to_le_bytes()); // p_filesz
    ph_dyn[40..48].copy_from_slice(&1024u64.to_le_bytes()); // p_memsz
    bad_note.extend_from_slice(&ph_dyn);
    assert_safe_case("malformed_pt_note_dynamic.elf", &bad_note);

    // Stripped high-entropy binary (still ELF-shaped)
    let mut high_entropy = elf64_header();
    high_entropy[16..18].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN
    // no section headers (stripped)
    high_entropy[60..62].copy_from_slice(&0u16.to_le_bytes());
    let mut payload = vec![0u8; 4096];
    let mut x: u32 = 0xA5A5_1234;
    for b in &mut payload {
        x = x.wrapping_mul(1664525).wrapping_add(1013904223);
        *b = (x >> 24) as u8;
    }
    high_entropy.extend_from_slice(&payload);
    assert_safe_case("stripped_high_entropy.elf", &high_entropy);
}

fn collect_files(root: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let mut entries: Vec<PathBuf> = fs::read_dir(&dir)
            .expect("read dir")
            .map(|e| e.expect("entry").path())
            .collect();
        entries.sort();
        for path in entries {
            let meta = fs::symlink_metadata(&path).expect("stat");
            if meta.file_type().is_dir() {
                stack.push(path);
            } else if meta.file_type().is_file() {
                out.push(path);
            }
        }
    }
    out.sort();
    out
}

#[test]
#[ignore = "requires a local ELF corpus via GEM_ELF_CORPUS_DIR"]
fn elf_corpus_commands_do_not_panic_and_json_is_deterministic() {
    let Some(root) = std::env::var_os("GEM_ELF_CORPUS_DIR") else {
        panic!(
            "GEM_ELF_CORPUS_DIR is not set. Point it at a local ELF corpus directory, then run: GEM_ELF_CORPUS_DIR=/path cargo test -p gem-cli --test adversarial_elf_harness -- --ignored --nocapture"
        );
    };
    let root = PathBuf::from(root);
    assert!(
        root.is_dir(),
        "GEM_ELF_CORPUS_DIR is not a directory: {}",
        root.display()
    );
    let files = collect_files(&root);
    assert!(!files.is_empty(), "no files in {}", root.display());
    let mut full = 0usize;
    let mut partial = 0usize;
    let mut deterministic = 0usize;
    for path in &files {
        let (status, stdout, stderr, elapsed) = run_json(path);
        let err = String::from_utf8_lossy(&stderr);
        assert!(
            !err.contains("panicked at"),
            "panic on {}: {err}",
            path.display()
        );
        assert!(
            status.success(),
            "failed on {}: {status} {err}",
            path.display()
        );
        assert!(
            elapsed <= TIMEOUT,
            "timeout >5s on {}: {:?}",
            path.display(),
            elapsed
        );
        let v: Value = serde_json::from_slice(&stdout)
            .unwrap_or_else(|e| panic!("bad json {}: {e}", path.display()));
        if v.get("elf").is_some_and(|x| !x.is_null()) {
            full += 1;
        } else {
            partial += 1;
        }
        let (status2, stdout2, _, _) = run_json(path);
        assert!(status2.success());
        assert_eq!(
            stdout,
            stdout2,
            "non-deterministic json for {}",
            path.display()
        );
        deterministic += 1;
    }
    eprintln!("ELF_HARNESS_SUMMARY");
    eprintln!("  root: {}", root.display());
    eprintln!("  total_files_scanned: {}", files.len());
    eprintln!("  goblin_full_parse_count: {full}");
    eprintln!("  partial_raw_byte_triage_fallback_count: {partial}");
    eprintln!("  zero_panic_verification: ok");
    eprintln!("  deterministic_json_checks: {deterministic}");
}
