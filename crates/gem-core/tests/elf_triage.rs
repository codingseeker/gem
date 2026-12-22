#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::fs;
use std::path::PathBuf;

use gem_core::InspectionOptions;
use gem_core::inspect_bytes;

fn fixture(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures/binaries")
        .join(name)
}
fn opts() -> InspectionOptions {
    InspectionOptions {
        include_strings: false,
        max_file_size: 10 * 1024 * 1024,
        ..InspectionOptions::default()
    }
}

#[test]
fn elf_executable_has_triage() {
    let bytes = fs::read(fixture("elf_x86_64_executable")).unwrap();
    let report = inspect_bytes(&bytes, "elf", &opts()).unwrap();
    let t = report.elf_triage.as_ref().unwrap();
    assert!(!t.entropy.full_file.is_nan());
    assert!(t.entropy.sections.iter().any(|s| s.entropy.is_some()));
    assert!(t.build_id.is_some());
    assert!(t.import_hash_sha256.as_ref().map(|s| s.len()) == Some(64));
    assert!(t.import_count > 0);
    assert!(t.security.nx.is_some());
    assert!(t.security.pie.is_some());
    assert!(matches!(
        t.security.relro.as_str(),
        "none" | "partial" | "full"
    ));
}

#[test]
fn elf_shared_object_triage() {
    let bytes = fs::read(fixture("elf_x86_64_shared.so")).unwrap();
    let report = inspect_bytes(&bytes, "so", &opts()).unwrap();
    let t = report.elf_triage.as_ref().unwrap();
    // shared object: no PT_INTERP and no PIE flag expected in this fixture
    assert_eq!(t.security.pie, Some(false));
}

#[test]
fn elf_stripped_triage() {
    let bytes = fs::read(fixture("elf_x86_64_stripped")).unwrap();
    let report = inspect_bytes(&bytes, "stripped", &opts()).unwrap();
    let t = report.elf_triage.as_ref().unwrap();
    // should still compute entropy and security
    assert!(t.entropy.full_file > 0.0);
    assert!(t.security.nx.is_some());
}

#[test]
fn malformed_and_truncated_elfs_do_not_panic() {
    let mut truncated = fs::read(fixture("elf_x86_64_executable")).unwrap();
    truncated.truncate(64);
    let report = inspect_bytes(&truncated, "trunc", &opts()).unwrap();
    // triage should still exist and be deterministic
    let t = report.elf_triage.as_ref().unwrap();
    assert!(t.entropy.full_file >= 0.0);
    let report2 = inspect_bytes(&truncated, "trunc", &opts()).unwrap();
    assert_eq!(report.elf_triage, report2.elf_triage);

    // malformed: bad section offset
    let mut bad = fs::read(fixture("elf_x86_64_executable")).unwrap();
    if bad.len() > 50 {
        bad[40] = 0xff;
        bad[41] = 0xff;
        bad[42] = 0xff;
        bad[43] = 0xff;
    }
    let report3 = inspect_bytes(&bad, "bad", &opts()).unwrap();
    assert!(report3.elf_triage.is_some());
}
