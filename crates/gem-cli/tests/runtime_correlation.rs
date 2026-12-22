#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

use serde_json::Value;

static COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        let number = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("gem-runtime-{}-{number}", std::process::id()));
        fs::create_dir_all(&path).expect("create temporary directory");
        Self(path)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn fixture(path: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures")
        .join(path)
}

fn gem(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_gem"))
        .args(args)
        .output()
        .expect("run gem")
}

fn parse_success(output: &Output) -> Value {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).expect("JSON output")
}

#[test]
fn imports_manual_gdb_events_and_correlates_static_predictions() {
    let data = TempDir::new();
    let data_dir = data.0.to_str().expect("data directory");
    let sample = parse_success(&gem(&[
        "sample",
        "--data-dir",
        data_dir,
        "import",
        fixture("binaries/elf_x86_64_executable")
            .to_str()
            .expect("PE fixture"),
        "--json",
    ]));
    let sha = sample["sample"]["sha256"].as_str().expect("sample SHA");
    let static_path = fixture("runtime/static-predictions-v1.json");
    parse_success(&gem(&[
        "evidence",
        "--data-dir",
        data_dir,
        "import",
        static_path.to_str().expect("static fixture path"),
        "--json",
    ]));
    let runtime_path = fixture("runtime/gdb-events-v1.json");
    let runtime = parse_success(&gem(&[
        "runtime",
        "--data-dir",
        data_dir,
        "import",
        runtime_path.to_str().expect("GDB fixture path"),
        "--sample",
        sha,
        "--analysis-id",
        "gdb-runtime-fixture",
        "--analyst",
        "fixture-analyst",
        "--json",
    ]));
    assert_eq!(runtime["analysis"]["source"]["name"], "gdb");
    assert_eq!(runtime["analysis"]["source"]["version"], "15.1");
    assert_eq!(runtime["analysis"]["observation_count"], 4);

    let correlation = parse_success(&gem(&[
        "runtime",
        "--data-dir",
        data_dir,
        "correlate",
        sha,
        "--static-analysis-id",
        "static-predictions-fixture",
        "--runtime-analysis-id",
        "gdb-runtime-fixture",
        "--json",
    ]));
    assert_eq!(correlation["summary"]["prediction_count"], 3);
    assert_eq!(correlation["summary"]["supported_count"], 1);
    assert_eq!(correlation["summary"]["not_supported_in_trace_count"], 1);
    assert_eq!(correlation["summary"]["discrepancy_count"], 1);
    assert_eq!(
        correlation["summary"]["uncorrelated_runtime_event_count"],
        1
    );
    assert!(
        correlation["links"]
            .as_array()
            .expect("links")
            .iter()
            .any(|link| {
                link["status"] == "discrepant"
                    && link["runtime_observation_id"] == "gdb-event-000002"
            })
    );
    let supported = correlation["links"]
        .as_array()
        .expect("links")
        .iter()
        .find(|link| link["status"] == "supported")
        .expect("supported link");
    assert_eq!(supported["static_verification_status"], "inferred");
    assert_eq!(supported["runtime_verification_status"], "observed");
}

#[test]
fn refuses_runtime_import_without_user_initiated_session_or_matching_sample() {
    let data = TempDir::new();
    let data_dir = data.0.to_str().expect("data directory");
    let sample = parse_success(&gem(&[
        "sample",
        "--data-dir",
        data_dir,
        "import",
        fixture("binaries/elf_x86_64_executable")
            .to_str()
            .expect("PE fixture"),
        "--json",
    ]));
    let sha = sample["sample"]["sha256"].as_str().expect("sample SHA");
    let bytes = fs::read(fixture("runtime/gdb-events-v1.json")).expect("runtime fixture");
    let report: Value = serde_json::from_slice(&bytes).expect("runtime JSON");
    let non_user = data.0.join("not-user.json");
    let mut non_user_report = report.clone();
    non_user_report["session"]["user_initiated"] = Value::Bool(false);
    fs::write(
        &non_user,
        serde_json::to_vec(&non_user_report).expect("serialize"),
    )
    .expect("write test report");
    let rejected = gem(&[
        "runtime",
        "--data-dir",
        data_dir,
        "import",
        non_user.to_str().expect("path"),
        "--sample",
        sha,
        "--analysis-id",
        "gdb-non-user",
        "--json",
    ]);
    assert!(!rejected.status.success());
    assert!(String::from_utf8_lossy(&rejected.stderr).contains("user-initiated"));

    let mismatch = data.0.join("mismatch.json");
    let mut mismatched_report = report;
    mismatched_report["session"]["process"]["executable_sha256"] = Value::String("0".repeat(64));
    fs::write(
        &mismatch,
        serde_json::to_vec(&mismatched_report).expect("serialize"),
    )
    .expect("write test report");
    let rejected = gem(&[
        "runtime",
        "--data-dir",
        data_dir,
        "import",
        mismatch.to_str().expect("path"),
        "--sample",
        sha,
        "--analysis-id",
        "gdb-wrong-sample",
        "--json",
    ]);
    assert!(!rejected.status.success());
    assert!(String::from_utf8_lossy(&rejected.stderr).contains("does not match --sample"));
}
