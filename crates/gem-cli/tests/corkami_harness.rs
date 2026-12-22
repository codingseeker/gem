#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]
//! Opt-in harness for a local Corkami PE corpus.
//!
//! This test is ignored by default because it requires an externally obtained
//! corpus and runs the CLI over every file. Enable it with:
//!
//! ```text
//! GEM_CORKAMI_DIR=/path/to/corkami-pocs \
//!   cargo test -p gem-cli --test corkami_harness -- --ignored --nocapture
//! ```
//!
//! The harness never downloads or executes samples. Each command is bounded by
//! a strict per-file timeout, and every `inspect --json` run must be
//! byte-identical across two consecutive invocations.

use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

static OUTPUT_COUNTER: AtomicU64 = AtomicU64::new(0);
const PER_FILE_TIMEOUT: Duration = Duration::from_secs(5);

struct TempOutputDir {
    path: PathBuf,
}

impl TempOutputDir {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "gem-corkami-harness-{}-{}",
            std::process::id(),
            OUTPUT_COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&path).expect("create harness temporary directory");
        Self { path }
    }
}

impl Drop for TempOutputDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

struct CommandOutput {
    status: ExitStatus,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
    elapsed: Duration,
}

fn collect_files(root: &Path) -> Vec<PathBuf> {
    let mut files = Vec::new();
    let mut pending = vec![root.to_path_buf()];
    while let Some(directory) = pending.pop() {
        let mut entries: Vec<PathBuf> = fs::read_dir(&directory)
            .unwrap_or_else(|error| {
                panic!("read {}: {error}", directory.display());
            })
            .map(|entry| entry.expect("read directory entry").path())
            .collect();
        entries.sort();
        for path in entries {
            let metadata = fs::symlink_metadata(&path)
                .unwrap_or_else(|error| panic!("stat {}: {error}", path.display()));
            let file_type = metadata.file_type();
            if file_type.is_dir() {
                pending.push(path);
            } else if file_type.is_file() {
                files.push(path);
            }
        }
    }
    files.sort();
    files
}

fn run_bounded(temp: &TempOutputDir, args: &[&str], label: &str) -> CommandOutput {
    let number = OUTPUT_COUNTER.fetch_add(1, Ordering::Relaxed);
    let stdout_path = temp.path.join(format!("{number}.stdout"));
    let stderr_path = temp.path.join(format!("{number}.stderr"));
    let stdout_file = File::create(&stdout_path).expect("create stdout capture file");
    let stderr_file = File::create(&stderr_path).expect("create stderr capture file");
    let start = Instant::now();
    let mut child = Command::new(env!("CARGO_BIN_EXE_gem"))
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::from(stdout_file))
        .stderr(Stdio::from(stderr_file))
        .spawn()
        .unwrap_or_else(|error| panic!("spawn gem {label}: {error}"));
    let deadline = start + PER_FILE_TIMEOUT;
    let status = loop {
        match child.try_wait().unwrap_or_else(|error| {
            panic!("wait for gem {label}: {error}");
        }) {
            Some(status) => break status,
            None => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    panic!(
                        "gem {label} exceeded strict per-file timeout of {}s (algorithmic hang/slow-path)",
                        PER_FILE_TIMEOUT.as_secs()
                    );
                }
                thread::sleep(Duration::from_millis(20));
            }
        }
    };
    let elapsed = start.elapsed();
    let stdout = fs::read(&stdout_path).expect("read captured stdout");
    let stderr = fs::read(&stderr_path).expect("read captured stderr");
    let _ = fs::remove_file(&stdout_path);
    let _ = fs::remove_file(&stderr_path);
    CommandOutput {
        status,
        stdout,
        stderr,
        elapsed,
    }
}

fn assert_no_crash(output: &CommandOutput, label: &str, path: &Path) {
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !stderr.contains("panicked at") && !stderr.contains("thread 'main' panicked"),
        "gem {label} panicked on {}:\n{stderr}",
        path.display()
    );
    assert!(
        output.status.success(),
        "gem {label} failed on {} with {}:\n{stderr}",
        path.display(),
        output.status
    );
    assert!(
        output.elapsed <= PER_FILE_TIMEOUT,
        "gem {label} exceeded strict per-file timeout budget on {}: {:?}",
        path.display(),
        output.elapsed
    );
}

#[test]
#[ignore = "requires a local Corkami PE corpus via GEM_CORKAMI_DIR"]
fn corkami_corpus_commands_do_not_panic_and_json_is_deterministic() {
    let Some(root) = std::env::var_os("GEM_CORKAMI_DIR") else {
        panic!(
            "GEM_CORKAMI_DIR is not set. Obtain the Corkami PE corpus locally \
             (for example from https://github.com/corkami/pocs), point \
             GEM_CORKAMI_DIR at that local directory, then run:\n  \
             GEM_CORKAMI_DIR=/path/to/corkami cargo test -p gem-cli \
             --test corkami_harness -- --ignored --nocapture"
        );
    };
    let root = PathBuf::from(root);
    let metadata = fs::metadata(&root)
        .unwrap_or_else(|error| panic!("GEM_CORKAMI_DIR {}: {error}", root.display()));
    assert!(
        metadata.is_dir(),
        "GEM_CORKAMI_DIR {} is not a directory",
        root.display()
    );
    let files = collect_files(&root);
    assert!(
        !files.is_empty(),
        "GEM_CORKAMI_DIR {} contains no regular files",
        root.display()
    );
    let temp = TempOutputDir::new();
    let mut goblin_full_parse = 0usize;
    let mut partial_triage_fallback = 0usize;
    let mut deterministic_json_ok = 0usize;

    for path in &files {
        let path_text = path.to_str().unwrap_or_else(|| {
            panic!("non-UTF-8 path in Corkami corpus: {}", path.display());
        });
        let display = path.display();

        let identify = run_bounded(&temp, &["identify", path_text], "identify");
        assert_no_crash(&identify, "identify", path);

        let first = run_bounded(&temp, &["inspect", path_text, "--json"], "inspect");
        assert_no_crash(&first, "inspect", path);
        let first_json: serde_json::Value =
            serde_json::from_slice(&first.stdout).unwrap_or_else(|error| {
                panic!("gem inspect --json emitted invalid JSON for {display}: {error}");
            });
        if first_json.get("pe").is_some_and(|v| !v.is_null()) {
            goblin_full_parse += 1;
        } else if first_json.get("pe_triage").is_some_and(|v| !v.is_null()) {
            partial_triage_fallback += 1;
        }

        let second = run_bounded(&temp, &["inspect", path_text, "--json"], "inspect");
        assert_no_crash(&second, "inspect", path);
        assert_eq!(
            first.stdout, second.stdout,
            "gem inspect --json was not byte-identical across consecutive runs for {display}"
        );
        deterministic_json_ok += 1;

        let strings = run_bounded(&temp, &["strings", path_text], "strings");
        assert_no_crash(&strings, "strings", path);
    }

    eprintln!("CORKAMI_HARNESS_SUMMARY");
    eprintln!("  root: {}", root.display());
    eprintln!("  total_files_scanned: {}", files.len());
    eprintln!("  goblin_full_parse_count: {goblin_full_parse}");
    eprintln!("  partial_raw_byte_triage_fallback_count: {partial_triage_fallback}");
    eprintln!("  zero_panic_verification: ok");
    eprintln!("  deterministic_json_checks: {deterministic_json_ok}");
    assert_eq!(deterministic_json_ok, files.len());
}
