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

use serde_json::{Value, json};

static COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!("gem-function-{}-{id}", std::process::id()));
        fs::create_dir_all(&path).expect("create temp directory");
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

fn successful_json(output: &Output) -> Value {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).expect("JSON output")
}

#[test]
fn compares_function_names_metadata_calls_and_control_flow_with_provenance() {
    let data = TempDir::new();
    let data_dir = data.0.to_str().expect("data root");
    let sample_a = successful_json(&gem(&[
        "sample",
        "--data-dir",
        data_dir,
        "import",
        fixture("binaries/pe_x86_64.exe")
            .to_str()
            .expect("PE64 path"),
        "--json",
    ]));
    let sample_b = successful_json(&gem(&[
        "sample",
        "--data-dir",
        data_dir,
        "import",
        fixture("binaries/pe_x86_32.exe")
            .to_str()
            .expect("PE32 path"),
        "--json",
    ]));
    let sha_a = sample_a["sample"]["sha256"].as_str().expect("PE64 hash");
    let sha_b = sample_b["sample"]["sha256"].as_str().expect("PE32 hash");

    let fixture_bytes =
        fs::read(fixture("adapters/ghidra-evidence-v1.json")).expect("Ghidra fixture");
    for (sha, id, name, target, address) in [
        (
            sha_a,
            "ghidra-function-a",
            "decode_config",
            "kernel32!CreateFileW",
            "0x401000",
        ),
        (
            sha_b,
            "ghidra-function-b",
            "Decode_Config",
            "KERNEL32.dll!CreateFileW",
            "0x402000",
        ),
    ] {
        let mut bundle: Value = serde_json::from_slice(&fixture_bytes).expect("fixture JSON");
        bundle["analysis"]["analysis_id"] = json!(id);
        bundle["analysis"]["sample_sha256"] = json!(sha);
        let observation = &mut bundle["observations"][0];
        observation["sample_sha256"] = json!(sha);
        observation["value"] = json!(name);
        observation["raw_value"] = json!(name);
        observation["attributes"]["entry_address"] = json!(address);
        observation["attributes"]["size_bytes"] = json!(32);
        observation["attributes"]["signature"] = json!("void decode_config(void)");
        observation["attributes"]["call_targets"] = json!([target]);
        let report_path = data.0.join(format!("{id}.json"));
        fs::write(
            &report_path,
            serde_json::to_vec_pretty(&bundle).expect("serialize bundle"),
        )
        .expect("write synthetic evidence");
        let report_path = report_path.to_str().expect("report path");
        successful_json(&gem(&[
            "analysis",
            "--data-dir",
            data_dir,
            "import",
            "ghidra",
            report_path,
            "--sample",
            sha,
            "--analysis-id",
            id,
            "--json",
        ]));
    }

    let output = successful_json(&gem(&[
        "compare",
        "--data-dir",
        data_dir,
        "functions",
        sha_a,
        sha_b,
        "--json",
    ]));
    assert_eq!(output["summary"]["shared_name_match_count"], 1);
    assert_eq!(output["summary"]["shared_metadata_match_count"], 1);
    assert_eq!(output["summary"]["shared_call_pattern_count"], 1);
    assert_eq!(output["summary"]["shared_control_flow_count"], 1);
    assert_eq!(
        output["shared_name_matches"][0]["supporting_functions"][0]["source_name"],
        "ghidra"
    );
    assert_eq!(
        output["shared_name_matches"][0]["supporting_functions"][0]["analysis_id"],
        "ghidra-function-a"
    );
}
