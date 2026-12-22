#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

use serde_json::Value;

static COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        let number = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!("gem-native-{}-{number}", std::process::id()));
        std::fs::create_dir_all(&path).expect("create temporary directory");
        Self(path)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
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

fn json_output(output: &Output) -> Value {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).expect("JSON output")
}

#[test]
fn emits_pe_layout_evidence_and_can_ingest_it_for_registered_sample() {
    let data = TempDir::new();
    let data_dir = data.0.to_str().expect("data directory");
    let sample_path = fixture("binaries/pe_x86_64.exe");
    let imported = json_output(&gem(&[
        "sample",
        "--data-dir",
        data_dir,
        "import",
        sample_path.to_str().expect("fixture"),
        "--json",
    ]));
    let sha = imported["sample"]["sha256"].as_str().expect("sample hash");
    let report = json_output(&gem(&[
        "native",
        "--data-dir",
        data_dir,
        "pe-layout",
        sample_path.to_str().expect("fixture"),
        "--analysis-id",
        "pe-layout-native-fixture",
        "--ingest",
        "--json",
    ]));
    assert_eq!(report["report"]["sample_sha256"], sha);
    assert_eq!(
        report["report"]["analysis"]["source"]["command_or_method"],
        "gem-pe-file-layout-audit-v1"
    );
    assert_eq!(
        report["ingestion"]["analysis"]["analysis_id"],
        "pe-layout-native-fixture"
    );
    assert!(
        report["report"]["regions"]
            .as_array()
            .expect("regions")
            .iter()
            .any(|region| region["kind"] == "section")
    );
}
