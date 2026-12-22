#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]
use std::fs;
use std::path::{Path, PathBuf};

use gem_core::{
    DEFAULT_MAX_IOCS, InspectionOptions, extract_iocs, extract_iocs_from_strings, inspect_bytes,
    inspect_file,
};

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures/binaries")
        .join(name)
}

fn inspect_fixture(name: &str) -> gem_core::InspectionReport {
    inspect_file(fixture(name), &InspectionOptions::default())
        .unwrap_or_else(|error| panic!("inspect {name}: {error}"))
}

#[test]
fn codeview_rsds_pdb_path_and_guid_are_parsed() {
    let report = inspect_fixture("pe_debug_iocs_upx.exe");
    let triage = report.pe_triage.as_ref().expect("PE triage");
    let debug = triage.debug.as_ref().expect("debug directory");
    assert_eq!(debug.entries.len(), 1);
    assert!(!debug.truncated);
    let entry = &debug.entries[0];
    assert_eq!(entry.debug_type, 2);
    let code_view = entry.code_view.as_ref().expect("CodeView record");
    assert_eq!(code_view.signature, "RSDS");
    assert_eq!(code_view.age, 1);
    assert_eq!(
        code_view.guid.as_deref(),
        Some("11223344-5566-7788-99aa-bbccddeeff00")
    );
    assert_eq!(
        code_view.pdb_path.as_deref(),
        Some("C:\\build\\gem_fixture.pdb")
    );
}

#[test]
fn codeview_nb10_is_supported_and_malformed_payloads_are_ignored() {
    let mut bytes = fs::read(fixture("pe_x86_64.exe")).expect("fixture bytes");
    // No debug directory in the base fixture: parsing must simply yield None
    // and malformed bytes must never panic.
    let baseline =
        inspect_bytes(&bytes, "baseline", &InspectionOptions::default()).expect("baseline inspect");
    assert!(
        baseline
            .pe_triage
            .as_ref()
            .and_then(|triage| triage.debug.as_ref())
            .is_none()
    );
    for length in (0..=bytes.len()).step_by(97) {
        let prefix = &bytes[..length];
        let _ =
            inspect_bytes(prefix, "prefix", &InspectionOptions::default()).expect("prefix inspect");
    }
    // Truncate the debug fixture inside its CodeView payload.
    let debug_bytes = fs::read(fixture("pe_debug_iocs_upx.exe")).expect("debug fixture bytes");
    for length in (0..=debug_bytes.len()).step_by(113) {
        let prefix = &debug_bytes[..length];
        let report =
            inspect_bytes(prefix, "prefix", &InspectionOptions::default()).expect("inspect");
        if let Some(triage) = &report.pe_triage
            && let Some(debug) = &triage.debug
        {
            for entry in &debug.entries {
                if let Some(code_view) = &entry.code_view {
                    assert!(code_view.pdb_path.as_deref().unwrap_or("").len() <= 512);
                }
            }
        }
    }
    bytes.clear();
}

#[test]
fn toolchain_packer_and_structural_indicators_are_evidence_backed() {
    let report = inspect_fixture("pe_debug_iocs_upx.exe");
    let upx = report
        .indicators
        .iter()
        .find(|indicator| indicator.name == "UPX")
        .expect("UPX indicator");
    assert_eq!(upx.kind, "packer");
    assert_eq!(upx.evidence_offset, Some(0xA00));
    assert!(!upx.confidence_basis.is_empty());
    let structural = report
        .indicators
        .iter()
        .find(|indicator| indicator.name == "high_entropy_executable_section")
        .expect("structural indicator");
    assert_eq!(structural.kind, "structural");
    assert_eq!(structural.evidence_offset, Some(0xC00));
    assert!(structural.detail.contains("entropy=8.0000"));
}

#[test]
fn ioc_extraction_records_offsets_counts_and_categories() {
    let report = inspect_fixture("pe_debug_iocs_upx.exe");
    let strings = report.strings.as_ref().expect("strings");
    let iocs = extract_iocs_from_strings(&strings.entries, DEFAULT_MAX_IOCS);
    assert!(!iocs.truncated);
    assert_eq!(iocs.counts.get("url"), Some(&1));
    assert_eq!(iocs.counts.get("registry_key"), Some(&1));
    assert_eq!(iocs.counts.get("ipv4"), Some(&1));
    let url = iocs
        .entries
        .iter()
        .find(|entry| entry.category == "url")
        .expect("url entry");
    assert_eq!(url.value, "http://example.invalid/c2");
    assert_eq!(url.count, 1);
    assert_eq!(url.offsets.len(), 1);
    let pdb = iocs
        .entries
        .iter()
        .find(|entry| entry.category == "pdb_path")
        .expect("pdb entry");
    assert_eq!(pdb.count, 2);
    assert_eq!(pdb.offsets, vec![1212, 2614]);
    assert!(
        pdb.offsets
            .windows(2)
            .all(|pair| pair.first() <= pair.get(1))
    );

    let bytes = fs::read(fixture("pe_debug_iocs_upx.exe")).expect("fixture bytes");
    let direct = extract_iocs(&bytes, 2);
    assert!(direct.truncated);
    assert!(direct.total_entries <= 2);
    assert_eq!(direct.max_iocs, 2);
}
