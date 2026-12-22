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

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new() -> Self {
        let counter = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "gem-cli-comparison-{}-{counter}",
            std::process::id()
        ));
        fs::create_dir_all(&path).expect("create temporary directory");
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

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures/binaries")
        .join(name)
}

fn gem(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_gem"))
        .args(args)
        .output()
        .expect("run gem")
}

fn json_output(output: &Output) -> Value {
    assert!(
        output.status.success(),
        "gem failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).expect("valid JSON")
}

#[test]
fn compares_files_and_searches_recorded_observations() {
    let pe64 = fixture("pe_x86_64.exe");
    let pe32 = fixture("pe_x86_32.exe");
    let pe64_path = pe64.to_str().expect("fixture path");
    let pe32_path = pe32.to_str().expect("fixture path");

    let compared = json_output(&gem(&["compare", "files", pe64_path, pe32_path, "--json"]));
    assert_eq!(compared["schema_version"], 1);
    assert_eq!(compared["comparison_scope"], "pair");
    assert_eq!(compared["samples"].as_array().expect("samples").len(), 2);
    assert!(
        !compared["methods_used"]
            .as_array()
            .expect("methods")
            .is_empty()
    );

    let collection = json_output(&gem(&[
        "compare", "files", pe64_path, pe32_path, pe64_path, "--json",
    ]));
    assert_eq!(collection["comparison_scope"], "collection");
    assert_eq!(collection["summary"]["total_samples"], 3);
    assert_eq!(
        collection["duplicate_binaries"]
            .as_array()
            .expect("duplicates")
            .len(),
        1
    );

    let data = TempDir::new();
    let data_dir = data.path().to_str().expect("data directory");
    let imported = json_output(&gem(&[
        "sample",
        "--data-dir",
        data_dir,
        "import",
        pe64_path,
        "--json",
    ]));
    let sha = imported["sample"]["sha256"]
        .as_str()
        .expect("sample digest");

    json_output(&gem(&[
        "evidence",
        "--data-dir",
        data_dir,
        "inspect",
        sha,
        "--analysis-id",
        "native-pe-1",
        "--json",
    ]));

    let imported_32 = json_output(&gem(&[
        "sample",
        "--data-dir",
        data_dir,
        "import",
        pe32_path,
        "--json",
    ]));
    let sha32 = imported_32["sample"]["sha256"]
        .as_str()
        .expect("32-bit sample digest");
    json_output(&gem(&[
        "evidence",
        "--data-dir",
        data_dir,
        "inspect",
        sha32,
        "--analysis-id",
        "native-pe32-1",
        "--json",
    ]));

    let observations = json_output(&gem(&[
        "query",
        "--data-dir",
        data_dir,
        "observations",
        "--sample",
        sha,
        "--type",
        "import",
        "--json",
    ]));
    assert!(
        !observations["observations"]
            .as_array()
            .expect("observations")
            .is_empty()
    );

    let feature = json_output(&gem(&[
        "query",
        "--data-dir",
        data_dir,
        "feature",
        "--type",
        "import",
        "--value",
        "KERNEL32.dll!Sleep",
        "--match",
        "both",
        "--json",
    ]));
    assert!(
        feature["result"]["matching_samples"]
            .as_array()
            .expect("matching samples")
            .iter()
            .any(|entry| entry["sample"]["sha256"] == sha)
    );

    let shared = json_output(&gem(&[
        "query",
        "--data-dir",
        data_dir,
        "shared",
        sha,
        "--json",
    ]));
    assert!(
        shared["result"]["peers"]
            .as_array()
            .expect("shared peers")
            .iter()
            .any(|peer| peer["sample"]["sha256"] == sha32
                && !peer["shared_features"]
                    .as_array()
                    .expect("shared features")
                    .is_empty())
    );
}

#[test]
fn stored_comparison_reports_duplicate_inputs_and_evidence_gaps() {
    let data = TempDir::new();
    let data_dir = data.path().to_str().expect("data directory");
    let pe = fixture("pe_x86_64.exe");
    let pe_path = pe.to_str().expect("fixture path");
    let imported = json_output(&gem(&[
        "sample",
        "--data-dir",
        data_dir,
        "import",
        pe_path,
        "--json",
    ]));
    let sha = imported["sample"]["sha256"]
        .as_str()
        .expect("sample digest");

    let report = json_output(&gem(&[
        "compare",
        "--data-dir",
        data_dir,
        "samples",
        sha,
        sha,
        "--json",
    ]));
    assert_eq!(report["duplicate_binaries"][0]["sha256"], sha);
    assert!(
        report["summary"]["missing_evidence_count"]
            .as_u64()
            .unwrap_or(0)
            > 0
    );
    assert!(
        !report["non_conclusions"]
            .as_array()
            .expect("caveats")
            .is_empty()
    );
}
