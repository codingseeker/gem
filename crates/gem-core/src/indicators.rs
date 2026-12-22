//! Evidence-backed toolchain, packer, and structural packing indicators.
//!
//! Indicators describe observable structure and byte signatures only. They are
//! never malicious/benign verdicts and carry their evidence basis and offset.

use serde::{Deserialize, Serialize};

use crate::model::FileFormat;
use crate::pe_triage::{PeTriage, raw_data_directory, raw_rva_offset, raw_rva_slice};

/// Search window at the end of a file for the PyInstaller cookie.
const PYINSTALLER_EOF_WINDOW: usize = 128 * 1024;
const HIGH_ENTROPY_THRESHOLD: f64 = 7.0;
const SPARSE_IMPORT_THRESHOLD: usize = 5;
const IMAGE_SCN_MEM_EXECUTE: u32 = 0x2000_0000;

/// One deterministic, evidence-backed toolchain or packing indicator.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Indicator {
    /// Coarse family: `toolchain`, `packer`, or `structural`.
    pub kind: String,
    /// Human-readable indicator name, e.g. `UPX` or `.NET CLR`.
    pub name: String,
    /// Description of the observable evidence basis (not a confidence score).
    pub confidence_basis: String,
    /// File offset where the evidence begins, when determinable.
    pub evidence_offset: Option<u64>,
    /// Bounded supporting detail for analyst review.
    pub detail: String,
}

fn find_marker(bytes: &[u8], needle: &[u8]) -> Option<u64> {
    if needle.is_empty() || needle.len() > bytes.len() {
        return None;
    }
    bytes
        .windows(needle.len())
        .position(|window| window == needle)
        .and_then(|offset| u64::try_from(offset).ok())
}

fn find_marker_in_slice(bytes: &[u8], start: usize, needle: &[u8]) -> Option<u64> {
    let slice = bytes.get(start..)?;
    find_marker(slice, needle).map(|offset| offset.saturating_add(start as u64))
}

fn detect_clr(bytes: &[u8]) -> Option<Indicator> {
    let (rva, size) = raw_data_directory(bytes, 14)?;
    if rva == 0 || size == 0 {
        return None;
    }
    let header = raw_rva_slice(bytes, rva, 72)?;
    if header.len() < 72 {
        return None;
    }
    let header_size = header
        .get(0..4)
        .and_then(|slice| <[u8; 4]>::try_from(slice).ok())
        .map(u32::from_le_bytes)?;
    if header_size < 72 {
        return None;
    }
    let file_offset = raw_rva_offset(bytes, rva);
    Some(Indicator {
        kind: "toolchain".to_string(),
        name: ".NET CLR".to_string(),
        confidence_basis: "PE data directory 14 is non-zero and maps a checked IMAGE_COR20_HEADER"
            .to_string(),
        evidence_offset: file_offset,
        detail: format!(
            "CLR directory rva={rva:#x} size={size:#x} cor20_header_size={header_size}"
        ),
    })
}

fn detect_go(bytes: &[u8], triage: Option<&PeTriage>) -> Vec<Indicator> {
    let mut results = Vec::new();
    if let Some(triage) = triage
        && let Some(section) = triage
            .entropy
            .sections
            .iter()
            .find(|section| section.name.eq_ignore_ascii_case(".gopclntab"))
    {
        results.push(Indicator {
            kind: "toolchain".to_string(),
            name: "Go".to_string(),
            confidence_basis: "PE section table contains a .gopclntab section".to_string(),
            evidence_offset: Some(section.raw_offset),
            detail: format!(
                "section {} raw_offset={:#x} raw_size={:#x}",
                section.name, section.raw_offset, section.raw_size
            ),
        });
    }
    if let Some(offset) = find_marker(bytes, b"\xffGo buildinf:")
        && results.is_empty()
    {
        results.push(Indicator {
            kind: "toolchain".to_string(),
            name: "Go".to_string(),
            confidence_basis: "build info magic byte sequence observed in file bytes".to_string(),
            evidence_offset: Some(offset),
            detail: "found Go build information marker".to_string(),
        });
    }
    results
}

fn detect_marker_indicator(
    bytes: &[u8],
    kind: &str,
    name: &str,
    basis: &str,
    needle: &[u8],
) -> Option<Indicator> {
    let offset = find_marker(bytes, needle)?;
    Some(Indicator {
        kind: kind.to_string(),
        name: name.to_string(),
        confidence_basis: basis.to_string(),
        evidence_offset: Some(offset),
        detail: format!("matched byte marker {:?}", String::from_utf8_lossy(needle)),
    })
}

/// Detect deterministic toolchain, packer, and structural packing indicators.
pub fn detect_indicators(
    bytes: &[u8],
    format: FileFormat,
    triage: Option<&PeTriage>,
    import_count: usize,
) -> Vec<Indicator> {
    let mut indicators = Vec::new();

    if format == FileFormat::Pe {
        if let Some(indicator) = detect_clr(bytes) {
            indicators.push(indicator);
        }
    }
    indicators.extend(detect_go(bytes, triage));

    if let Some(indicator) = detect_marker_indicator(
        bytes,
        "toolchain",
        "Rust",
        "rustc/.rustc byte marker observed in file bytes",
        b"rustc/",
    ) {
        indicators.push(indicator);
    } else if let Some(indicator) = detect_marker_indicator(
        bytes,
        "toolchain",
        "Rust",
        ".rustc byte marker observed in file bytes",
        b".rustc",
    ) {
        indicators.push(indicator);
    }

    if let Some(triage) = triage
        && let Some(section) = triage.entropy.sections.iter().find(|section| {
            section.name.eq_ignore_ascii_case("UPX0") || section.name.eq_ignore_ascii_case("UPX1")
        })
    {
        indicators.push(Indicator {
            kind: "packer".to_string(),
            name: "UPX".to_string(),
            confidence_basis: "PE section table contains a UPX0/UPX1 section".to_string(),
            evidence_offset: Some(section.raw_offset),
            detail: format!(
                "section {} at raw offset {:#x}",
                section.name, section.raw_offset
            ),
        });
    } else if let Some(indicator) = detect_marker_indicator(
        bytes,
        "packer",
        "UPX",
        "UPX! marker observed in file bytes",
        b"UPX!",
    ) {
        indicators.push(indicator);
    }

    let eof_window_start = bytes.len().saturating_sub(PYINSTALLER_EOF_WINDOW);
    if let Some(offset) = find_marker_in_slice(bytes, eof_window_start, b"MEI\x0c\x0b\x0a\x0b\x0e")
    {
        indicators.push(Indicator {
            kind: "packer".to_string(),
            name: "PyInstaller".to_string(),
            confidence_basis: "PyInstaller MEI cookie observed near end of file".to_string(),
            evidence_offset: Some(offset),
            detail: format!("cookie found within the trailing {PYINSTALLER_EOF_WINDOW} bytes"),
        });
    }

    if let Some(indicator) = detect_marker_indicator(
        bytes,
        "packer",
        "NSIS",
        "NullsoftInst marker observed in file bytes",
        b"NullsoftInst",
    ) {
        indicators.push(indicator);
    }
    if let Some(indicator) = detect_marker_indicator(
        bytes,
        "packer",
        "Inno Setup",
        "Inno Setup marker observed in file bytes",
        b"Inno Setup",
    ) {
        indicators.push(indicator);
    }

    if let Some(triage) = triage {
        let wx_present = triage
            .anomalies
            .iter()
            .any(|anomaly| anomaly.code == "wx_section");
        let sparse_imports = import_count <= SPARSE_IMPORT_THRESHOLD;
        if let Some(section) = triage.entropy.sections.iter().find(|section| {
            section.characteristics & IMAGE_SCN_MEM_EXECUTE != 0
                && section
                    .entropy
                    .is_some_and(|value| value >= HIGH_ENTROPY_THRESHOLD)
        }) {
            let entropy = section.entropy.unwrap_or(0.0);
            let structural = sparse_imports || wx_present;
            if structural {
                indicators.push(Indicator {
                    kind: "structural".to_string(),
                    name: "high_entropy_executable_section".to_string(),
                    confidence_basis: "executable section entropy >= 7.0 combined with sparse imports or a W+X section".to_string(),
                    evidence_offset: Some(section.raw_offset),
                    detail: format!(
                        "section {} entropy={entropy:.4} imported_functions={import_count} wx_section={wx_present} sparse_imports={sparse_imports}",
                        section.name
                    ),
                });
            }
        }
    }

    indicators.sort_by(|left, right| {
        left.kind
            .cmp(&right.kind)
            .then_with(|| left.name.cmp(&right.name))
            .then_with(|| left.evidence_offset.cmp(&right.evidence_offset))
            .then_with(|| left.detail.cmp(&right.detail))
    });
    indicators.dedup_by(|left, right| {
        left.kind == right.kind
            && left.name == right.name
            && left.evidence_offset == right.evidence_offset
            && left.detail == right.detail
    });
    indicators
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn marker_detectors_report_offsets_and_fixed_names() {
        let bytes = b"prefix rustc/abcd UPX! tail NullsoftInst Inno Setup";
        let indicators = detect_indicators(bytes, FileFormat::Unknown, None, 0);
        let names: Vec<&str> = indicators.iter().map(|entry| entry.name.as_str()).collect();
        assert!(names.contains(&"Rust"));
        assert!(names.contains(&"UPX"));
        assert!(names.contains(&"NSIS"));
        assert!(names.contains(&"Inno Setup"));
        let rust = indicators
            .iter()
            .find(|entry| entry.name == "Rust")
            .and_then(|entry| entry.evidence_offset);
        assert_eq!(rust, Some(7));
    }

    #[test]
    fn pyinstaller_cookie_is_found_near_eof() {
        let mut bytes = vec![0_u8; PYINSTALLER_EOF_WINDOW + 64];
        let cookie = b"MEI\x0c\x0b\x0a\x0b\x0e";
        let start = bytes.len() - 10;
        if let Some(slot) = bytes.get_mut(start..start + cookie.len()) {
            slot.copy_from_slice(cookie);
        }
        let indicators = detect_indicators(&bytes, FileFormat::Unknown, None, 0);
        assert!(indicators.iter().any(|entry| entry.name == "PyInstaller"));
    }
}
