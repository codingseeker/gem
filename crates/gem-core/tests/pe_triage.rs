#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]
use std::fs;
use std::path::{Path, PathBuf};

use gem_core::{
    DiagnosticLevel, InspectionOptions, PeTriage, inspect_bytes, inspect_file, sha256_hex,
    triage_pe_bytes,
};

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures/binaries")
        .join(name)
}

fn read_fixture(name: &str) -> Vec<u8> {
    fs::read(fixture(name)).unwrap_or_else(|error| panic!("read {name}: {error}"))
}

fn inspect_triage(name: &str) -> (gem_core::InspectionReport, PeTriage) {
    let report = inspect_file(fixture(name), &InspectionOptions::default())
        .unwrap_or_else(|error| panic!("inspect {name}: {error}"));
    let triage = report
        .pe_triage
        .clone()
        .unwrap_or_else(|| panic!("{name} did not produce triage"));
    (report, triage)
}

fn anomaly_codes(triage: &PeTriage) -> Vec<&str> {
    triage
        .anomalies
        .iter()
        .map(|anomaly| anomaly.code.as_str())
        .collect()
}

#[test]
fn inspect_populates_triage_for_both_pe_builds() {
    for name in ["pe_x86_64.exe", "pe_x86_32.exe"] {
        let report = inspect_file(fixture(name), &InspectionOptions::default())
            .unwrap_or_else(|error| panic!("inspect {name}: {error}"));
        let triage = report.pe_triage.as_ref().expect("PE triage");
        assert_eq!(
            triage.imphash.as_deref(),
            Some("0fbf8822bc0d6f9905c87f1296c3b22f")
        );
        assert!(triage.rich_header.is_none());
        assert_eq!(triage.entropy.sections.len(), 1);
        assert_eq!(triage.entropy.sections[0].name, ".text");
        assert_eq!(triage.entropy.sections[0].raw_size, 0x400);
        assert_eq!(triage.entropy.sections[0].hashed_size, 0x400);
        assert!(!triage.entropy.sections[0].clamped_to_eof);
        let overlay = triage.overlay.as_ref().expect("overlay");
        assert_eq!(overlay.offset, 2048);
        assert_eq!(overlay.size, 22);
        assert_eq!(overlay.classification, "unaccounted");
        assert!(!overlay.overlaps_security_directory);
        assert_eq!(triage.entropy.overlay, Some(overlay.entropy));
        assert_eq!(
            overlay.sha256,
            "e70b800d7cf5fb5f592682fa55589ca810a49fd4c82efbf4bee0aef97aa83b45"
        );
        assert!(anomaly_codes(triage).contains(&"entrypoint_in_last_section"));
        assert!(triage.diagnostics.is_empty());
    }
}

#[test]
fn ordinal_imphash_matches_mandiant_resolution_and_fallback() {
    let (_, triage) = inspect_triage("pe_ordinal_imports.exe");
    assert_eq!(
        triage.imphash.as_deref(),
        Some("aae8d512b39e75c0437ba37ee05d951c")
    );
}

#[test]
fn rich_header_valid_and_tampered_checksum() {
    let (_, valid) = inspect_triage("pe_rich_valid.exe");
    let rich = valid.rich_header.as_ref().expect("valid Rich header");
    assert!(rich.checksum_valid);
    assert_eq!(rich.checksum, 0x1A2B3C4D);
    assert_eq!(rich.entries.len(), 2);
    assert_eq!(rich.entries[0].product_id, 0x0100);
    assert_eq!(rich.entries[0].build_id, 40219);
    assert_eq!(rich.entries[0].count, 7);
    assert_eq!(rich.entries[1].product_id, 0x00FF);
    assert_eq!(rich.entries[1].build_id, 40219);
    assert_eq!(rich.entries[1].count, 3);
    assert_eq!(rich.rich_hash_md5.len(), 32);
    assert!(!rich.truncated);

    let (tampered_report, tampered) = inspect_triage("pe_rich_tampered.exe");
    let tampered_rich = tampered
        .rich_header
        .as_ref()
        .expect("tampered Rich header still parsed for triage");
    assert!(!tampered_rich.checksum_valid);
    assert_ne!(tampered_rich.rich_hash_md5, rich.rich_hash_md5);
    // The full goblin parser may reject a tampered header; raw triage remains.
    assert!(tampered_report.pe.is_none());
    assert!(tampered_report.diagnostics.iter().any(|diagnostic| {
        diagnostic.level == DiagnosticLevel::Error && diagnostic.message.contains("PE parse failed")
    }));
}

#[test]
fn section_entropy_handles_high_entropy_zero_size_and_truncation() {
    let (_, edge) = inspect_triage("pe_sections_edge.exe");
    let high = edge
        .entropy
        .sections
        .iter()
        .find(|section| section.name == ".high")
        .expect(".high section");
    assert_eq!(high.hashed_size, 0x200);
    assert_eq!(high.entropy, Some(8.0));
    let zero = edge
        .entropy
        .sections
        .iter()
        .find(|section| section.name == ".zero")
        .expect(".zero section");
    assert_eq!(zero.raw_size, 0);
    assert_eq!(zero.hashed_size, 0);
    assert_eq!(zero.entropy, Some(0.0));
    assert!(!zero.clamped_to_eof);
    assert_eq!(edge.overlay, None);

    let (_, cyclic) = inspect_triage("pe_cyclic_truncated.exe");
    let rsrc = cyclic
        .entropy
        .sections
        .iter()
        .find(|section| section.name == ".rsrc")
        .expect(".rsrc section");
    assert_eq!(rsrc.raw_offset, 0x600);
    assert_eq!(rsrc.raw_size, 0x400);
    assert_eq!(rsrc.hashed_size, 0x100);
    assert!(rsrc.clamped_to_eof);
    assert!(
        cyclic
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.code == "pe_section_raw_range_clamped")
    );
    let full = cyclic.entropy.full_file;
    assert!((0.0..=8.0).contains(&full));
}

#[test]
fn overlay_and_security_directory_metadata_are_distinguished() {
    let (_, restored) = inspect_triage("pe_security_directory.exe");
    let security = restored.security_directory.as_ref().expect("security dir");
    assert!(security.parsed_metadata_only);
    assert!(security.in_file);
    assert_eq!(security.file_offset, 0x800);
    assert_eq!(security.certificates.len(), 1);
    let cert = &security.certificates[0];
    assert_eq!(cert.revision, 0x0200);
    assert_eq!(cert.certificate_type, 2);
    assert_eq!(
        cert.pkcs7_sha256.as_deref(),
        Some(sha256_hex(b"GEM_SYNTHETIC_PKCS7_METADATA_ONLY_000000").as_str())
    );
    let overlay = restored.overlay.as_ref().expect("trailing cert bytes");
    assert_eq!(overlay.offset, 0x800);
    assert_eq!(overlay.size, security.size);
    assert!(overlay.accounted_by_security_directory);
    assert!(overlay.overlaps_security_directory);
    assert_eq!(overlay.classification, "security_directory");

    let (_, mixed) = inspect_triage("pe_security_overlay.exe");
    let overlay = mixed.overlay.as_ref().expect("mixed overlay");
    assert!(overlay.overlaps_security_directory);
    assert!(!overlay.accounted_by_security_directory);
    assert_eq!(overlay.classification, "security_directory_overlap");

    let (_, plain) = inspect_triage("pe_overlay.exe");
    let overlay = plain.overlay.as_ref().expect("plain overlay");
    assert_eq!(overlay.offset, 0x800);
    assert_eq!(overlay.size, 35);
    assert!(!overlay.overlaps_security_directory);
    assert!(!overlay.accounted_by_security_directory);
    assert_eq!(overlay.classification, "unaccounted");
    assert_eq!(
        overlay.sha256,
        sha256_hex(b"GEM_UNADJUDICATED_OVERLAY_BYTES_V1\n")
    );
    assert_eq!(plain.entropy.overlay, Some(overlay.entropy));
}

#[test]
fn anomalies_are_evidence_backed_and_never_verdicts() {
    let (_, triage) = inspect_triage("pe_anomalies_resource.exe");
    let codes = anomaly_codes(&triage);
    for expected in [
        "wx_section",
        "timestamp_zero_or_future",
        "optional_checksum_mismatch",
        "section_name_non_ascii_or_empty",
    ] {
        assert!(codes.contains(&expected), "missing {expected}: {codes:?}");
    }
    let wx = triage
        .anomalies
        .iter()
        .find(|anomaly| anomaly.code == "wx_section")
        .expect("wx anomaly");
    assert_eq!(wx.section_name.as_deref(), Some(".wx"));
    assert!(wx.file_offset.is_some());
    assert_eq!(wx.value.as_deref(), Some("0xe0000020"));
    let checksum = triage
        .anomalies
        .iter()
        .find(|anomaly| anomaly.code == "optional_checksum_mismatch")
        .expect("checksum anomaly");
    assert!(checksum.message.contains("stored"));
    assert!(
        triage
            .anomalies
            .iter()
            .all(|anomaly| !anomaly.message.to_lowercase().contains("malware"))
    );

    // Mutate the entry point to the non-executable last section and move the
    // last section raw pointer so it overlaps .text.
    let mut bytes = read_fixture("pe_sections_edge.exe");
    let entry_offset = 0x98 + 16;
    bytes[entry_offset..entry_offset + 4].copy_from_slice(&0x4000_u32.to_le_bytes());
    assert_eq!(&bytes[0x80..0x84], b"PE\0\0");
    let section_table = 0x80 + 24 + 0xF0;
    let last_section = section_table + 3 * 40;
    let raw_pointer = last_section + 20;
    bytes[raw_pointer..raw_pointer + 4].copy_from_slice(&0x400_u32.to_le_bytes());
    let report = inspect_bytes(&bytes, "mutated", &InspectionOptions::default())
        .expect("inspection should succeed");
    let triage = report.pe_triage.expect("triage");
    let codes = anomaly_codes(&triage);
    assert!(codes.contains(&"entrypoint_outside_executable_section"));
    assert!(codes.contains(&"entrypoint_in_last_section"));
    assert!(codes.contains(&"overlapping_section_raw_ranges"));
}

#[test]
fn tls_callbacks_and_delay_load_imports_are_summarized() {
    let (_, triage) = inspect_triage("pe_tls_delay.exe");
    let tls = triage.tls_callbacks.as_ref().expect("TLS summary");
    assert_eq!(tls.callbacks, vec![0x1_4000_1040, 0x1_4000_1050]);
    assert!(!tls.truncated);
    assert!(tls.callback_table_rva.is_some());
    assert!(tls.callback_table_file_offset.is_some());

    let delay = triage.delay_imports.as_ref().expect("delay-load summary");
    assert_eq!(delay.descriptors.len(), 1);
    let descriptor = &delay.descriptors[0];
    assert_eq!(descriptor.dll_name, "WS2_32.dll");
    assert_eq!(descriptor.timestamp, 0x0102_0304);
    assert_eq!(descriptor.imports.len(), 2);
    assert_eq!(descriptor.imports[0].name.as_deref(), Some("WSAStartup"));
    assert!(!descriptor.imports[0].by_ordinal);
    assert_eq!(descriptor.imports[0].hint, Some(0));
    assert!(descriptor.imports[1].by_ordinal);
    assert_eq!(descriptor.imports[1].ordinal, Some(115));
    assert_eq!(delay.total_imports, 2);
    assert!(!delay.truncated);
}

#[test]
fn resource_tree_leaves_and_cycle_offsets_are_summarized() {
    let (_, triage) = inspect_triage("pe_anomalies_resource.exe");
    let resources = triage.resources.as_ref().expect("resource summary");
    assert_eq!(resources.leaves.len(), 1);
    let leaf = &resources.leaves[0];
    assert_eq!(leaf.path.len(), 3);
    assert_eq!(leaf.path[0].id, Some(10));
    assert_eq!(leaf.path[1].id, Some(7));
    assert_eq!(leaf.path[2].id, Some(1033));
    assert_eq!(leaf.size, 22);
    assert_eq!(leaf.code_page, 0);
    assert!(leaf.hashed);
    assert_eq!(
        leaf.sha256.as_deref(),
        Some(sha256_hex(b"GEM_RESOURCE_LEAF_DATA").as_str())
    );
    assert!(!resources.truncated);
    assert_eq!(resources.cycle_offsets, Vec::<u64>::new());

    let (_, cyclic) = inspect_triage("pe_cyclic_truncated.exe");
    let resources = cyclic.resources.as_ref().expect("cyclic resource summary");
    assert_eq!(resources.cycle_offsets, vec![0]);
    assert!(resources.visited_offsets.contains(&0));
    assert!(resources.leaves.is_empty());
    assert!(
        cyclic
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.code == "pe_resource_cycle")
    );
}

#[test]
fn truncated_and_malformed_pe_inputs_yield_bounded_partial_triage() {
    let bytes = read_fixture("pe_x86_64.exe");
    let truncated = &bytes[..0x100];
    let report = inspect_bytes(truncated, "truncated-pe", &InspectionOptions::default())
        .expect("inspection should succeed");
    assert!(report.pe.is_none());
    let triage = report.pe_triage.as_ref().expect("partial triage");
    assert_eq!(triage.imphash, None);
    assert!(triage.overlay.is_none());
    assert_eq!(triage.entropy.full_file, {
        let value = triage.entropy.full_file;
        assert!((0.0..=8.0).contains(&value));
        value
    });
    assert!(
        triage
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.code == "pe_section_table_truncated")
    );
    assert!(
        report
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.level == DiagnosticLevel::Warning
                && diagnostic.message.contains("PE triage"))
    );

    // Every prefix of a real fixture must terminate without panic or unwrap.
    let fixture_bytes = read_fixture("pe_anomalies_resource.exe");
    let options = InspectionOptions {
        include_strings: false,
        ..InspectionOptions::default()
    };
    for length in (0..=fixture_bytes.len()).step_by(37) {
        let prefix = &fixture_bytes[..length];
        let _ = inspect_bytes(prefix, "prefix", &options).expect("inspection succeeds");
        let _ = triage_pe_bytes(prefix);
    }
    assert!(triage_pe_bytes(b"").is_none());
    assert!(triage_pe_bytes(b"not a pe").is_none());
}

#[test]
fn triage_json_is_deterministic() {
    let bytes = read_fixture("pe_tls_delay.exe");
    let first = inspect_bytes(&bytes, "deterministic", &InspectionOptions::default())
        .expect("inspect first");
    let second = inspect_bytes(&bytes, "deterministic", &InspectionOptions::default())
        .expect("inspect second");
    assert_eq!(
        serde_json::to_string(&first).expect("serialize first"),
        serde_json::to_string(&second).expect("serialize second")
    );
}
