#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]
use std::path::Path;
use std::process::Command;

use gem_core::{PE_LAYOUT_METHOD, audit_pe_layout};

fn fixture() -> Vec<u8> {
    std::fs::read(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/binaries/pe_x86_64.exe"),
    )
    .expect("PE fixture")
}

#[test]
fn audits_file_ranges_and_preserves_evidence_provenance() {
    let bytes = fixture();
    let report = audit_pe_layout(&bytes, "pe-layout-test").expect("PE layout report");
    assert_eq!(
        report.sample_sha256,
        "124502fce993694e2cd4b90bd19993ff3fbdba8a59f1f7677fd96c6f7facdb0c"
    );
    assert_eq!(
        report.analysis.source.command_or_method.as_deref(),
        Some(PE_LAYOUT_METHOD)
    );
    assert!(report.regions.iter().any(|region| {
        region.kind == "section"
            && region.label.as_deref() == Some(".text")
            && region.start_offset == 0x400
            && region.end_offset_exclusive == 0x800
    }));
    assert!(report.evidence.observations.iter().all(|observation| {
        observation.sample_sha256.as_deref() == Some(report.sample_sha256.as_str())
    }));
}

#[test]
fn identifies_trailing_unclaimed_bytes_and_bad_certificate_ranges() {
    let mut with_overlay = fixture();
    let overlay_start = u64::try_from(with_overlay.len()).expect("original file size");
    with_overlay.extend_from_slice(b"XYZ");
    let overlay_end = u64::try_from(with_overlay.len()).expect("overlay end");
    let overlay_report =
        audit_pe_layout(&with_overlay, "pe-layout-overlay").expect("overlay report");
    assert!(overlay_report.regions.iter().any(|region| {
        region.kind == "overlay_candidate"
            && region.start_offset == overlay_start
            && region.end_offset_exclusive == overlay_end
    }));

    let mut bad_certificate = fixture();
    let pe_offset =
        u32::from_le_bytes(bad_certificate[0x3c..0x40].try_into().expect("e_lfanew")) as usize;
    let optional_header = pe_offset + 4 + 20;
    let certificate_entry = optional_header + 112 + 4 * 8;
    let declared_certificate_offset = u32::try_from(bad_certificate.len() + 8).expect("offset");
    bad_certificate[certificate_entry..certificate_entry + 4]
        .copy_from_slice(&declared_certificate_offset.to_le_bytes());
    bad_certificate[certificate_entry + 4..certificate_entry + 8]
        .copy_from_slice(&16_u32.to_le_bytes());
    let certificate_error = audit_pe_layout(&bad_certificate, "pe-layout-bad-cert")
        .expect_err("malformed certificate range must remain visible");
    assert!(certificate_error.to_string().contains("certificates table"));
}

#[test]
fn matches_section_offsets_reported_by_llvm_readobj_when_available() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/binaries/pe_x86_64.exe");
    let output = match Command::new("llvm-readobj")
        .arg("--sections")
        .arg(&path)
        .output()
    {
        Ok(output) => output,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return,
        Err(error) => panic!("failed to start llvm-readobj: {error}"),
    };
    assert!(
        output.status.success(),
        "llvm-readobj failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let text = String::from_utf8(output.stdout).expect("llvm-readobj UTF-8 output");
    let report = audit_pe_layout(
        &std::fs::read(path).expect("fixture"),
        "pe-layout-tool-compare",
    )
    .expect("PE layout report");
    for region in report
        .regions
        .iter()
        .filter(|region| region.kind == "section")
    {
        let label = region.label.as_deref().expect("section name");
        assert!(
            text.contains(&format!("Name: {label}")) || text.contains(&format!("Name: {label} ("))
        );
        assert!(text.contains(&format!("PointerToRawData: 0x{:X}", region.start_offset)));
        assert!(text.contains(&format!(
            "RawDataSize: {}",
            region.end_offset_exclusive - region.start_offset
        )));
    }
}

#[test]
fn malformed_and_unsupported_pe_inputs_fail_visibly() {
    assert!(audit_pe_layout(b"not a PE", "pe-layout-invalid").is_err());
    assert!(audit_pe_layout(&fixture(), "../bad-id").is_err());
}
