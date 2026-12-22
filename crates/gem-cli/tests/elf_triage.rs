#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::path::PathBuf;
use std::process::Command;

fn gem() -> Command {
    Command::new(env!("CARGO_BIN_EXE_gem"))
}
fn fixture(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures/binaries")
        .join(name)
}

#[test]
fn triage_and_report_show_elf_triage() {
    let out = gem()
        .args(["triage"])
        .arg(fixture("elf_x86_64_executable"))
        .arg("--json")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert!(v["elf_triage"]["build_id"]["value"].is_string());
    assert!(v["elf_triage"]["import_hash_sha256"].is_string());
    assert!(v["elf_triage"]["security"]["nx"].is_boolean());

    // store + report by sha
    let dir = std::env::temp_dir().join(format!("gem-elf-triage-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let imp = gem()
        .args(["sample", "--data-dir"])
        .arg(&dir)
        .args(["import"])
        .arg(fixture("elf_x86_64_executable"))
        .arg("--json")
        .output()
        .unwrap();
    assert!(
        imp.status.success(),
        "{}",
        String::from_utf8_lossy(&imp.stderr)
    );
    let iv: serde_json::Value = serde_json::from_slice(&imp.stdout).unwrap();
    let sha = iv["sample"]["sha256"].as_str().unwrap();

    let report = gem()
        .args(["report", "--data-dir"])
        .arg(&dir)
        .arg(sha)
        .output()
        .unwrap();
    assert!(
        report.status.success(),
        "{}",
        String::from_utf8_lossy(&report.stderr)
    );
    let text = String::from_utf8_lossy(&report.stdout);
    assert!(text.contains("ELF Triage (raw-byte)"));
    assert!(text.contains("Build-ID"));
    assert!(text.contains("Import hash (SHA-256)"));
    let _ = std::fs::remove_dir_all(&dir);
}
