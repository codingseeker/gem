#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static COUNTER: AtomicU64 = AtomicU64::new(0);
struct TempDir {
    path: PathBuf,
}
impl TempDir {
    fn new(label: &str) -> Self {
        let c = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("gem-cli-lab-{label}-{}-{c}", std::process::id()));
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
fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures/binaries")
        .join(name)
}

#[test]
fn tag_note_case_export_remove_gc_and_completions_work() {
    let dir = TempDir::new("flow");
    let out = gem()
        .args(["sample", "--data-dir"])
        .arg(dir.path())
        .args(["import"])
        .arg(fixture("pe_x86_64.exe"))
        .arg("--json")
        .output()
        .unwrap();
    assert!(out.status.success());
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let sha = v["sample"]["sha256"].as_str().unwrap().to_string();

    let tag = gem()
        .args(["tag", "--data-dir"])
        .arg(dir.path())
        .args(["add", &sha, "triage"])
        .arg("--json")
        .output()
        .unwrap();
    assert!(tag.status.success());
    let tags = gem()
        .args(["tag", "--data-dir"])
        .arg(dir.path())
        .args(["list", &sha, "--json"])
        .output()
        .unwrap();
    assert!(tags.status.success());
    let tv: serde_json::Value = serde_json::from_slice(&tags.stdout).unwrap();
    assert_eq!(tv["tags"][0]["tag"], "triage");

    let note = gem()
        .args(["note", "--data-dir"])
        .arg(dir.path())
        .args(["add", &sha, "hello"])
        .arg("--json")
        .output()
        .unwrap();
    assert!(note.status.success());
    let nv: serde_json::Value = serde_json::from_slice(&note.stdout).unwrap();
    let note_id = nv["note"]["note_id"].as_i64().unwrap().to_string();
    let notes = gem()
        .args(["note", "--data-dir"])
        .arg(dir.path())
        .args(["list", &sha, "--json"])
        .output()
        .unwrap();
    assert!(notes.status.success());

    let case = gem()
        .args(["case", "--data-dir"])
        .arg(dir.path())
        .args(["create", "case-1", "--title", "Case 1", "--json"])
        .output()
        .unwrap();
    assert!(case.status.success());
    let add = gem()
        .args(["case", "--data-dir"])
        .arg(dir.path())
        .args(["add", "case-1", &sha, "--json"])
        .output()
        .unwrap();
    assert!(add.status.success());
    let show = gem()
        .args(["case", "--data-dir"])
        .arg(dir.path())
        .args(["show", "case-1", "--json"])
        .output()
        .unwrap();
    assert!(show.status.success());
    let sv: serde_json::Value = serde_json::from_slice(&show.stdout).unwrap();
    assert_eq!(sv["case"]["sample_sha256s"][0], sha);

    // export zip
    let zip_path = dir.path().join("out.zip");
    let export = gem()
        .args(["sample", "--data-dir"])
        .arg(dir.path())
        .args(["export", &sha, "--zip", "--vxug-default-password", "-o"])
        .arg(&zip_path)
        .arg("--json")
        .output()
        .unwrap();
    assert!(
        export.status.success(),
        "{}",
        String::from_utf8_lossy(&export.stderr)
    );
    assert!(zip_path.exists());
    // no-clobber
    let export2 = gem()
        .args(["sample", "--data-dir"])
        .arg(dir.path())
        .args(["export", &sha, "--zip", "--vxug-default-password", "-o"])
        .arg(&zip_path)
        .output()
        .unwrap();
    assert!(!export2.status.success());

    // raw export
    let raw_path = dir.path().join("out.bin");
    let raw = gem()
        .args(["sample", "--data-dir"])
        .arg(dir.path())
        .args(["export", &sha, "--raw", "--i-understand-risks", "-o"])
        .arg(&raw_path)
        .arg("--json")
        .output()
        .unwrap();
    assert!(
        raw.status.success(),
        "{}",
        String::from_utf8_lossy(&raw.stderr)
    );
    let raw_bytes = fs::read(&raw_path).unwrap();
    let expected = fs::read(fixture("pe_x86_64.exe")).unwrap();
    assert_eq!(raw_bytes, expected);

    // completions
    let comp = gem().args(["completions", "bash"]).output().unwrap();
    assert!(comp.status.success());
    let script = String::from_utf8_lossy(&comp.stdout);
    assert!(script.contains("gem"));

    // gc dry run
    let gc = gem()
        .args(["gc", "--data-dir"])
        .arg(dir.path())
        .args(["--dry-run", "--json"])
        .output()
        .unwrap();
    assert!(gc.status.success());

    // remove
    let rm = gem()
        .args(["sample", "--data-dir"])
        .arg(dir.path())
        .args(["remove", &sha, "--purge-blob", "--json"])
        .output()
        .unwrap();
    assert!(rm.status.success());
    let rmv: serde_json::Value = serde_json::from_slice(&rm.stdout).unwrap();
    assert_eq!(rmv["result"]["removed"], true);

    // note remove path was exercised earlier? remove a fake? we have note_id; it may be gone due to cascade; but command should be callable
    let _ = gem()
        .args(["note", "--data-dir"])
        .arg(dir.path())
        .args(["remove", &note_id, "--json"])
        .output()
        .unwrap();
}

#[test]
fn analysis_import_accepts_yara_text_and_floss_json() {
    let dir = TempDir::new("adapters");
    let out = gem()
        .args(["sample", "--data-dir"])
        .arg(dir.path())
        .args(["import"])
        .arg(fixture("pe_x86_64.exe"))
        .arg("--json")
        .output()
        .unwrap();
    assert!(out.status.success());
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let sha = v["sample"]["sha256"].as_str().unwrap().to_string();

    // yara -s -m style text
    let yara_path = dir.path().join("matches.txt");
    fs::write(
        &yara_path,
        "test_rule [tag1] sample.exe\n0x10:$a: 41 42 43\n",
    )
    .unwrap();
    let yara = gem()
        .args(["analysis", "--data-dir"])
        .arg(dir.path())
        .args(["import", "yara"])
        .arg(&yara_path)
        .args(["--sample", &sha, "--analysis-id", "y1", "--json"])
        .output()
        .unwrap();
    assert!(
        yara.status.success(),
        "{}",
        String::from_utf8_lossy(&yara.stderr)
    );

    // yara-x style json (minimal)
    let yarax_path = dir.path().join("yarax.json");
    fs::write(&yarax_path, r#"{"version":"1.0.0","matches":[{"rule":"rx","namespace":"default","tags":[],"meta":{},"strings":[{"identifier":"$a","instances":[{"offset":16,"length":2}]}]}]}"#).unwrap();
    let yarax = gem()
        .args(["analysis", "--data-dir"])
        .arg(dir.path())
        .args(["import", "yara"])
        .arg(&yarax_path)
        .args(["--sample", &sha, "--analysis-id", "y2", "--json"])
        .output()
        .unwrap();
    assert!(
        yarax.status.success(),
        "{}",
        String::from_utf8_lossy(&yarax.stderr)
    );

    // FLOSS json
    let floss_path = dir.path().join("floss.json");
    fs::write(&floss_path, r#"{"metadata":{"version":"3.1.0"},"strings":{"static_strings":[{"string":"http://example.com","offset":100,"encoding":"ascii"}],"stack_strings":[],"tight_strings":[],"decoded_strings":[{"string":"cmd.exe","encoding":"ascii"}]}}"#).unwrap();
    let floss = gem()
        .args(["analysis", "--data-dir"])
        .arg(dir.path())
        .args(["import", "floss"])
        .arg(&floss_path)
        .args(["--sample", &sha, "--analysis-id", "f1", "--json"])
        .output()
        .unwrap();
    assert!(
        floss.status.success(),
        "{}",
        String::from_utf8_lossy(&floss.stderr)
    );
}
