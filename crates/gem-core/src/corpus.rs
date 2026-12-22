//! Deterministic corpus correlation pivots computed from stored bytes.
//!
//! Pivots are exact, local, static-analysis artifacts used only as
//! investigative leads. They do not imply attribution or common authorship.

use serde::{Deserialize, Serialize};

use crate::hash::sha256_hex;
use crate::pe_triage::{analyze_pe_bytes, normalized_imports_from};

/// Exact PE-derived pivots used for corpus clustering.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PePivots {
    pub imphash: Option<String>,
    pub rich_hash: Option<String>,
    pub section_sha256: Vec<String>,
    pub overlay_sha256: Option<String>,
    pub resource_sha256: Option<String>,
    pub normalized_imports: Vec<String>,
}

/// Exact ELF-derived pivots used for corpus clustering.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ElfPivots {
    pub build_id: Option<String>,
    pub import_hash: Option<String>,
    pub section_sha256: Vec<String>,
}

/// Compute exact PE pivots from bytes. Non-PE or unparseable input yields defaults.
pub fn compute_pe_pivots(bytes: &[u8]) -> PePivots {
    let Some(analysis) = analyze_pe_bytes(bytes) else {
        return PePivots::default();
    };
    let triage = &analysis.triage;
    let imphash = triage.imphash.clone();
    let rich_hash = triage
        .rich_header
        .as_ref()
        .map(|header| header.rich_hash_md5.clone());
    let normalized_imports = normalized_imports_from(&analysis.imports);

    let mut section_sha256 = Vec::new();
    let file_len = bytes.len() as u64;
    for &(raw_offset, raw_size) in &analysis.section_raw_ranges {
        if raw_size == 0 {
            continue;
        }
        if let Some(end) = raw_offset.checked_add(raw_size)
            && end <= file_len
            && let (Ok(start), Ok(end)) = (usize::try_from(raw_offset), usize::try_from(end))
            && let Some(raw) = bytes.get(start..end)
        {
            section_sha256.push(sha256_hex(raw));
        }
    }
    section_sha256.sort();
    section_sha256.dedup();

    PePivots {
        imphash,
        rich_hash,
        section_sha256,
        overlay_sha256: analysis.legacy_overlay_sha256,
        resource_sha256: analysis.legacy_resource_sha256,
        normalized_imports,
    }
}

/// Compute exact ELF pivots from bytes. Non-ELF or unparseable input yields defaults.
pub fn compute_elf_pivots(bytes: &[u8]) -> ElfPivots {
    let Some(triage) = crate::elf_triage::triage_elf_bytes(bytes) else {
        return ElfPivots::default();
    };
    let mut section_sha256 = triage
        .entropy
        .sections
        .iter()
        .filter_map(|s| s.sha256.clone())
        .collect::<Vec<_>>();
    section_sha256.sort();
    section_sha256.dedup();
    ElfPivots {
        build_id: triage.build_id.map(|b| b.value.to_ascii_lowercase()),
        import_hash: triage.import_hash_sha256.map(|v| v.to_ascii_lowercase()),
        section_sha256,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn non_pe_bytes_have_no_pivots() {
        assert_eq!(compute_pe_pivots(b"not a pe"), PePivots::default());
    }
}
