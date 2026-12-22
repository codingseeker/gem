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
    fn new(label: &str) -> Self {
        let counter = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "gem-triage-{label}-{}-{counter}",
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
        .expect("failed to run gem")
}

fn stdout_json(output: &Output) -> Value {
    assert!(
        output.status.success(),
        "gem failed: {}\nstdout: {}\nstderr: {}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).expect("valid JSON output")
}

#[test]
fn triage_json_reports_identity_pivots_iocs_and_sections() {
    let fixture_path = fixture("pe_debug_iocs_upx.exe");
    let path = fixture_path.to_str().expect("utf-8 path");
    let output = gem(&["triage", path, "--json"]);
    let json = stdout_json(&output);

    assert_eq!(json["schema_version"], 1);
    assert_eq!(json["format"], "pe");
    assert_eq!(
        json["sha256"],
        "98556c480cb04495db5f7d9c177f1339545418186d2ff14fd9db0e1390f138d8"
    );
    assert_eq!(json["size_bytes"], 3584);
    assert_eq!(json["pivots"]["pdb_path"], "C:\\build\\gem_fixture.pdb");
    assert_eq!(
        json["pivots"]["pdb_guid"],
        "11223344-5566-7788-99aa-bbccddeeff00"
    );
    assert!(
        json["file_tlsh"]
            .as_str()
            .is_some_and(|digest| digest.starts_with("T1"))
    );
    assert_eq!(json["sections"][2]["entropy"], serde_json::json!(8.0));
    assert_eq!(json["sections"][2]["executable"], true);
    assert_eq!(json["iocs"]["counts"]["url"], serde_json::json!(1));
    assert!(
        json["indicators"]
            .as_array()
            .expect("indicators")
            .iter()
            .any(|indicator| indicator["name"] == "UPX")
    );
    assert!(
        json["iocs"]["top_entries"]
            .as_array()
            .expect("top entries")
            .iter()
            .any(|entry| entry["value"] == "http://example.invalid/c2")
    );
}

#[test]
fn triage_without_store_does_not_create_registry() {
    let data = TempDir::new("readonly");
    let data_dir = data.path().join("missing-data-root");
    let fixture_path = fixture("pe_debug_iocs_upx.exe");
    let path = fixture_path.to_str().expect("utf-8 path");
    let data_dir_str = data_dir.to_str().expect("utf-8 path");
    let output = gem(&["triage", path, "--data-dir", data_dir_str, "--json"]);
    let json = stdout_json(&output);

    assert_eq!(json["stored"], Value::Null);
    assert_eq!(json["correlation"]["available"], false);
    assert_eq!(json["correlation"]["exact_sha256_hit"], false);
    assert!(
        !data_dir.exists(),
        "triage without --store must not create the data directory or database"
    );
}

#[test]
fn triage_store_persists_evidence_and_correlates_read_only() {
    let data = TempDir::new("store");
    let data_dir = data.path().to_str().expect("utf-8 path");
    let fixture_path = fixture("pe_debug_iocs_upx.exe");
    let path = fixture_path.to_str().expect("utf-8 path");

    let first = stdout_json(&gem(&[
        "triage",
        path,
        "--store",
        "--data-dir",
        data_dir,
        "--json",
    ]));
    assert_eq!(first["stored"]["status"], "imported");
    assert_eq!(first["stored"]["evidence_recorded"], true);
    assert_eq!(first["correlation"]["available"], true);
    assert_eq!(first["correlation"]["exact_sha256_hit"], true);
    assert_eq!(
        first["correlation"]["record"]["sha256"],
        "98556c480cb04495db5f7d9c177f1339545418186d2ff14fd9db0e1390f138d8"
    );

    // The native inspection evidence must include normalized PDB observations.
    let observations = stdout_json(&gem(&[
        "evidence",
        "observations",
        "--sample",
        "98556c480cb04495db5f7d9c177f1339545418186d2ff14fd9db0e1390f138d8",
        "--data-dir",
        data_dir,
        "--json",
    ]));
    let records = observations["observations"]
        .as_array()
        .expect("observations");
    assert!(records.iter().any(|entry| {
        entry["observation"]["custom_type"] == "pe.pdb_path"
            && entry["observation"]["normalized_value"] == "c:/build/gem_fixture.pdb"
    }));
    assert!(records.iter().any(|entry| {
        entry["observation"]["custom_type"] == "pe.pdb_guid"
            && entry["observation"]["value"] == "11223344-5566-7788-99aa-bbccddeeff00"
    }));

    // Re-running with --store is idempotent: duplicate import, existing evidence kept.
    let second = stdout_json(&gem(&[
        "triage",
        path,
        "--store",
        "--data-dir",
        data_dir,
        "--json",
    ]));
    assert_eq!(second["stored"]["status"], "duplicate");
    assert_eq!(second["stored"]["evidence_recorded"], false);
    assert_eq!(second["correlation"]["exact_sha256_hit"], true);

    // Without --store, the existing registry is read without creating/modifying it.
    let read_only = stdout_json(&gem(&["triage", path, "--data-dir", data_dir, "--json"]));
    assert_eq!(read_only["stored"], Value::Null);
    assert_eq!(read_only["correlation"]["available"], true);
    assert_eq!(read_only["correlation"]["exact_sha256_hit"], true);

    // Shared imphash correlation against a separately stored fixture.
    let base = fixture("pe_x86_64.exe");
    let base_path = base.to_str().expect("utf-8 path");
    let _ = stdout_json(&gem(&[
        "triage",
        base_path,
        "--store",
        "--data-dir",
        data_dir,
        "--json",
    ]));
    let overlay = fixture("pe_overlay.exe");
    let overlay_path = overlay.to_str().expect("utf-8 path");
    let overlay_json = stdout_json(&gem(&[
        "triage",
        overlay_path,
        "--data-dir",
        data_dir,
        "--json",
    ]));
    let matches = overlay_json["correlation"]["pivot_matches"]
        .as_array()
        .expect("pivot matches");
    let imphash_match = matches
        .iter()
        .find(|entry| entry["pivot"] == "pe.imphash")
        .expect("shared imphash match");
    assert!(
        imphash_match["sample_sha256s"]
            .as_array()
            .expect("matching samples")
            .iter()
            .any(|value| {
                value == "124502fce993694e2cd4b90bd19993ff3fbdba8a59f1f7677fd96c6f7facdb0c"
            })
    );

    // TLSH neighbor correlation uses the default distance threshold of 30.
    let similar_a = fixture("pe_tlsh_similar_a.exe");
    let similar_a_path = similar_a.to_str().expect("utf-8 path");
    let similar_a_json = stdout_json(&gem(&[
        "triage",
        similar_a_path,
        "--store",
        "--data-dir",
        data_dir,
        "--json",
    ]));
    let sha_a = similar_a_json["sha256"]
        .as_str()
        .expect("sha A")
        .to_string();
    let similar_b = fixture("pe_tlsh_similar_b.exe");
    let similar_b_path = similar_b.to_str().expect("utf-8 path");
    let similar_b_json = stdout_json(&gem(&[
        "triage",
        similar_b_path,
        "--data-dir",
        data_dir,
        "--json",
    ]));
    assert_eq!(similar_b_json["correlation"]["tlsh_max_distance"], 30);
    let neighbors = similar_b_json["correlation"]["tlsh_neighbors"]
        .as_array()
        .expect("tlsh neighbors");
    let neighbor = neighbors
        .iter()
        .find(|entry| entry["sha256"] == sha_a)
        .expect("similar sample neighbor");
    assert_eq!(neighbor["distance"], 5);
}

#[test]
fn iocs_command_extracts_dummy_iocs_and_honors_max_iocs() {
    let fixture_path = fixture("pe_debug_iocs_upx.exe");
    let path = fixture_path.to_str().expect("utf-8 path");
    let json = stdout_json(&gem(&["iocs", path, "--json"]));
    assert_eq!(
        json["sha256"],
        "98556c480cb04495db5f7d9c177f1339545418186d2ff14fd9db0e1390f138d8"
    );
    let entries = json["iocs"]["entries"].as_array().expect("entries");
    assert!(entries.iter().any(|entry| {
        entry["category"] == "url" && entry["value"] == "http://example.invalid/c2"
    }));
    assert!(entries.iter().any(|entry| {
        entry["category"] == "registry_key" && entry["value"] == "HKLM\\Software\\TestKey"
    }));
    assert!(
        entries
            .iter()
            .any(|entry| { entry["category"] == "ipv4" && entry["value"] == "198.51.100.42" })
    );
    assert!(entries.iter().all(|entry| entry["offsets"].is_array()));

    let limited = stdout_json(&gem(&["iocs", path, "--json", "--max-iocs", "1"]));
    assert_eq!(limited["iocs"]["truncated"], true);
    assert_eq!(
        limited["iocs"]["entries"]
            .as_array()
            .expect("entries")
            .len(),
        1
    );

    let terminal = gem(&["iocs", path]);
    assert!(terminal.status.success());
    let text = String::from_utf8_lossy(&terminal.stdout);
    assert!(text.contains("http://example.invalid/c2"));
    assert!(text.contains("198.51.100.42"));
}
