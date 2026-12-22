#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]
use std::fs;
use std::path::{Path, PathBuf};

use gem_core::{
    FileFormat, InspectionOptions, TlshError, inspect_bytes, parse_tlsh, tlsh_distance, tlsh_hash,
};

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures/binaries")
        .join(name)
}

#[test]
fn matches_reference_vectors_and_legacy_parse() {
    let sequence: Vec<u8> = (0_u8..=255).collect();
    let digest = tlsh_hash(&sequence).expect("sequence hash");
    assert_eq!(
        digest,
        "T1DBD09524A6514D7D1F175ADC504E44DF554FCDE301C5002517F146D1C510194440ED1D"
    );
    let legacy = digest.strip_prefix("T1").expect("T1 prefix");
    assert_eq!(
        parse_tlsh(&digest).expect("parse T1"),
        parse_tlsh(legacy).expect("parse legacy")
    );
}

#[test]
fn hashes_fixtures_and_computes_reference_distance() {
    let bytes_a = fs::read(fixture("pe_tlsh_similar_a.exe")).expect("read fixture A");
    let bytes_b = fs::read(fixture("pe_tlsh_similar_b.exe")).expect("read fixture B");
    assert_ne!(bytes_a, bytes_b);

    let hash_a = tlsh_hash(&bytes_a).expect("hash A");
    let hash_b = tlsh_hash(&bytes_b).expect("hash B");
    assert_eq!(
        hash_a,
        "T196B14A39DC456BB4E0B90037B592E2E861845EA40EF45760EF6CBA72F58C6036C3F508"
    );
    assert_eq!(
        hash_b,
        "T103B14A39DC856BB4E0A90037B592E2E860845EA40EF45770EF6CBA72F58C6036C3F508"
    );
    let distance = tlsh_distance(&hash_a, &hash_b).expect("distance");
    assert_eq!(distance, 5);
    assert_eq!(tlsh_distance(&hash_a, &hash_a).expect("self distance"), 0);
}

#[test]
fn reports_small_and_constant_inputs_as_structured_unavailable() {
    let report =
        inspect_bytes(b"short", "memory", &InspectionOptions::default()).expect("inspect short");
    assert_eq!(report.file_tlsh, None);
    assert!(
        report
            .tlsh_unavailable
            .iter()
            .any(|entry| entry.scope == "file" && entry.reason == "input_too_small")
    );

    let constant = vec![0_u8; 256];
    let report = inspect_bytes(&constant, "memory", &InspectionOptions::default())
        .expect("inspect constant");
    assert_eq!(report.file_tlsh, None);
    assert!(
        report
            .tlsh_unavailable
            .iter()
            .any(|entry| entry.scope == "file" && entry.reason == "insufficient_variance")
    );
    assert!(matches!(
        tlsh_hash(&constant),
        Err(TlshError::InsufficientVariance { .. })
    ));
}

#[test]
fn inspection_exposes_file_and_executable_section_tlsh() {
    let bytes = fs::read(fixture("pe_tlsh_similar_a.exe")).expect("read fixture A");
    let report = inspect_bytes(
        &bytes,
        "pe_tlsh_similar_a.exe",
        &InspectionOptions::default(),
    )
    .expect("inspect");
    assert_eq!(report.format, FileFormat::Pe);
    assert_eq!(
        report.file_tlsh.as_deref(),
        Some("T196B14A39DC456BB4E0B90037B592E2E861845EA40EF45760EF6CBA72F58C6036C3F508")
    );
    assert_eq!(report.section_tlsh.len(), 1);
    let section = &report.section_tlsh[0];
    assert_eq!(section.name, ".text");
    assert_eq!(
        section.tlsh.as_deref(),
        Some("T1E4816C39DC456FA4E4B60027B591E2F960885EA50EB46774EF6CFA72F18C5136C2F108")
    );
    assert!(report.tlsh_unavailable.is_empty());

    let small =
        inspect_bytes(&[0_u8; 48], "small", &InspectionOptions::default()).expect("inspect small");
    assert!(small.file_tlsh.is_none());
    assert!(small.section_tlsh.is_empty());
    assert!(!small.tlsh_unavailable.is_empty());
}
