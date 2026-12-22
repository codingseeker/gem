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
        let path =
            std::env::temp_dir().join(format!("gem-cli-adapters-{}-{counter}", std::process::id()));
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
        "gem failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).expect("valid JSON")
}

#[test]
fn imports_yara_capa_and_ghidra_evidence_with_provenance() {
    let data = TempDir::new();
    let data_dir = data.path().to_str().expect("data path");
    let sample_path = fixture("binaries/pe_x86_64.exe");
    let sample_path = sample_path.to_str().expect("sample path");
    let imported = json_output(&gem(&[
        "sample",
        "--data-dir",
        data_dir,
        "import",
        sample_path,
        "--json",
    ]));
    let sample = imported["sample"]["sha256"].as_str().expect("sample hash");

    let yara_path = fixture("adapters/yara-python-v1.json");
    let capa_path = fixture("adapters/capa-v1.json");
    let ghidra_path = fixture("adapters/ghidra-evidence-v1.json");
    let yara_path = yara_path.to_str().expect("YARA result path");
    let capa_path = capa_path.to_str().expect("capa result path");
    let ghidra_path = ghidra_path.to_str().expect("Ghidra result path");

    let yara = json_output(&gem(&[
        "analysis",
        "--data-dir",
        data_dir,
        "import",
        "yara",
        yara_path,
        "--sample",
        sample,
        "--analysis-id",
        "yara-fixture-1",
        "--json",
    ]));
    assert_eq!(yara["adapter"], "yara");
    assert_eq!(yara["analysis"]["source"]["version"], "4.5.2");
    assert_eq!(yara["analysis"]["observation_count"], 1);
    assert_eq!(yara["analysis"]["bundle_original_path"], yara_path);

    let capa = json_output(&gem(&[
        "analysis",
        "--data-dir",
        data_dir,
        "import",
        "capa",
        capa_path,
        "--sample",
        sample,
        "--analysis-id",
        "capa-fixture-1",
        "--json",
    ]));
    assert_eq!(capa["analysis"]["source"]["name"], "capa");
    assert_eq!(capa["analysis"]["observation_count"], 1);

    let ghidra = json_output(&gem(&[
        "analysis",
        "--data-dir",
        data_dir,
        "import",
        "ghidra",
        ghidra_path,
        "--sample",
        sample,
        "--analysis-id",
        "ghidra-fixture-1",
        "--json",
    ]));
    assert_eq!(ghidra["analysis"]["source"]["name"], "ghidra");
    assert_eq!(ghidra["analysis"]["source"]["version"], "11.0.3");

    let observations = json_output(&gem(&[
        "evidence",
        "--data-dir",
        data_dir,
        "observations",
        "--sample",
        sample,
        "--json",
    ]));
    let list = observations["observations"]
        .as_array()
        .expect("observations");
    assert!(list.iter().any(|item| item["source"]["name"] == "yara"));
    assert!(list.iter().any(|item| item["source"]["name"] == "capa"));
    assert!(list.iter().any(|item| item["source"]["name"] == "ghidra"));

    let duplicate = gem(&[
        "analysis",
        "--data-dir",
        data_dir,
        "import",
        "yara",
        yara_path,
        "--sample",
        sample,
        "--analysis-id",
        "yara-fixture-1",
        "--json",
    ]);
    assert!(!duplicate.status.success());
    assert!(String::from_utf8_lossy(&duplicate.stderr).contains("already exists"));
}
