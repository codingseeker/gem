#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use gem_core::InspectionOptions;
use gem_store::Registry;

static COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempDir {
    path: PathBuf,
}
impl TempDir {
    fn new(label: &str) -> Self {
        let c = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("gem-store-ws-{label}-{}-{c}", std::process::id()));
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

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures/binaries")
        .join(name)
}
fn options() -> InspectionOptions {
    InspectionOptions {
        include_strings: false,
        max_file_size: 2 * 1024 * 1024,
        ..InspectionOptions::default()
    }
}

#[test]
fn tags_notes_cases_round_trip() {
    let dir = TempDir::new("roundtrip");
    let mut reg = Registry::open(dir.path()).unwrap();
    let out = reg
        .import_file(&fixture("pe_x86_64.exe"), &options())
        .unwrap();
    let sha = out.sample.sha256.clone();

    let tag = reg.add_tag(&sha, "  apt  ").unwrap();
    assert_eq!(tag.tag, "apt");
    assert_eq!(reg.list_tags(Some(&sha)).unwrap().len(), 1);
    assert!(reg.remove_tag(&sha, "apt").unwrap());
    assert!(reg.list_tags(Some(&sha)).unwrap().is_empty());

    let note = reg.add_note(&sha, "investigate").unwrap();
    assert_eq!(reg.list_notes(&sha).unwrap().len(), 1);
    assert!(reg.remove_note(note.note_id).unwrap());
    assert!(reg.list_notes(&sha).unwrap().is_empty());

    let case = reg.create_case("case-1", Some("Incident 1")).unwrap();
    assert_eq!(case.case_id, "case-1");
    assert!(reg.add_case_sample("case-1", &sha).unwrap());
    let shown = reg.show_case("case-1").unwrap();
    assert_eq!(shown.sample_sha256s, vec![sha.clone()]);
    let cases = reg.list_cases().unwrap();
    assert_eq!(cases.len(), 1);
    let summary = reg.sample_workspace_summary(&sha).unwrap();
    assert_eq!(summary.case_ids, vec!["case-1".to_string()]);
    assert!(reg.remove_case_sample("case-1", &sha).unwrap());
    assert!(reg.show_case("case-1").unwrap().sample_sha256s.is_empty());
}

#[test]
fn remove_and_gc_work() {
    let dir = TempDir::new("remove-gc");
    let mut reg = Registry::open(dir.path()).unwrap();
    let out = reg
        .import_file(&fixture("pe_x86_64.exe"), &options())
        .unwrap();
    let sha = out.sample.sha256.clone();
    reg.add_tag(&sha, "t").unwrap();
    reg.add_note(&sha, "n").unwrap();
    reg.create_case("c", None).unwrap();
    reg.add_case_sample("c", &sha).unwrap();

    // create orphan blob + dangling temp
    let samples = dir.path().join("samples").join("aa");
    fs::create_dir_all(&samples).unwrap();
    let orphan = samples.join("b".repeat(64));
    fs::write(&orphan, b"orphan").unwrap();
    let tmp = samples.join(".tmp-deadbeef");
    fs::write(&tmp, b"tmp").unwrap();

    let dry = reg.gc(true).unwrap();
    assert!(dry.dry_run);
    assert_eq!(dry.orphaned_blob_count, 1);
    assert_eq!(dry.dangling_temp_count, 1);
    assert!(orphan.exists());
    assert!(tmp.exists());

    let real = reg.gc(false).unwrap();
    assert!(!real.dry_run);
    assert!(!orphan.exists());
    assert!(!tmp.exists());

    let removed = reg.remove_sample(&sha, true).unwrap();
    assert!(removed.removed);
    assert!(removed.blob_removed);
    assert!(reg.find(&sha).unwrap().is_none());
    // case remains but sample link gone
    let case = reg.show_case("c").unwrap();
    assert!(case.sample_sha256s.is_empty());
}
