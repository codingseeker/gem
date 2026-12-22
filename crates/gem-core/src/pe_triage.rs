//! Raw-byte PE triage shared by `gem inspect` and corpus pivots.
//!
//! The parser uses checked slicing only and is intentionally independent of
//! `goblin`: when a malformed image is rejected by the full parser, this layer
//! still emits partial, evidence-backed triage. Every loop and collection is
//! bounded, and no byte is ever executed or loaded.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use md5::{Digest as Md5Digest, Md5};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::hash::sha256_hex;
use crate::normalize::normalize_import;
use crate::pe_ordinals::lookup_ordinal;

/// Maximum number of section table entries parsed by triage.
pub const MAX_PE_TRIAGE_SECTIONS: usize = 1024;
/// Maximum number of Rich header entries retained.
pub const MAX_RICH_ENTRIES: usize = 1024;
/// Maximum number of TLS callback entries retained.
pub const MAX_TLS_CALLBACKS: usize = 256;
/// Maximum number of delay-load descriptors retained.
pub const MAX_DELAY_LOAD_DESCRIPTORS: usize = 256;
/// Maximum number of delay-load imports retained across all descriptors.
pub const MAX_DELAY_LOAD_IMPORTS: usize = 4096;
/// Maximum number of Authenticode certificate table entries retained.
pub const MAX_SECURITY_CERTIFICATES: usize = 128;
/// Maximum number of resource directory tree levels.
pub const MAX_RESOURCE_DEPTH: usize = 32;
/// Maximum number of resource directory entries parsed across the tree.
pub const MAX_RESOURCE_ENTRIES: usize = 4096;
/// Maximum number of resource leaves retained.
pub const MAX_RESOURCE_LEAVES: usize = 1024;
/// Maximum number of bytes hashed across resource leaf payloads.
const MAX_RESOURCE_HASH_BYTES: u64 = 8 * 1024 * 1024;
/// Maximum number of PE debug directory entries parsed.
pub const MAX_DEBUG_ENTRIES: usize = 64;
/// Maximum payload bytes inspected for a CodeView record.
const MAX_DEBUG_PAYLOAD_BYTES: usize = 4096;
/// Maximum PDB path bytes retained from a CodeView record.
pub const MAX_PDB_PATH_BYTES: usize = 512;
/// Maximum output bytes retained for bounded names and strings.
const MAX_TRIAGE_STRING_BYTES: usize = 512;
/// Fixed future cutoff (2050-01-01T00:00:00Z) for the timestamp diagnostic.
pub const PE_FUTURE_TIMESTAMP_CUTOFF: u32 = 2_524_608_000;
const MAX_IMPORT_DESCRIPTORS: usize = 512;
const MAX_IMPORT_THUNKS: usize = 8192;
const RICH_DANS: u32 = u32::from_le_bytes(*b"DanS");
const RICH_MARKER: u32 = u32::from_le_bytes(*b"Rich");

/// A single bounded triage diagnostic, kept inside triage as well as the
/// top-level inspection diagnostics so corpus `--inspect` output retains it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeTriageDiagnostic {
    pub code: String,
    pub message: String,
}

/// Deterministic Shannon entropy values rounded to four decimal places.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PeEntropy {
    pub full_file: f64,
    pub sections: Vec<PeSectionEntropy>,
    pub overlay: Option<f64>,
}

/// Entropy of one section's raw file range.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PeSectionEntropy {
    pub index: usize,
    pub name: String,
    pub virtual_size: u64,
    pub raw_offset: u64,
    pub raw_size: u64,
    pub characteristics: u32,
    pub hashed_size: u64,
    pub sha256: Option<String>,
    pub entropy: Option<f64>,
    pub clamped_to_eof: bool,
}

/// One decoded Rich header `(product_id, build_id, count)` record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeRichEntry {
    pub product_id: u16,
    pub build_id: u16,
    pub count: u32,
}

/// Decoded Rich header metadata. `checksum_valid` checks both the `DanS`
/// header pattern and the checksum following the `Rich` footer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeRichHeader {
    pub checksum: u32,
    pub checksum_valid: bool,
    pub entries: Vec<PeRichEntry>,
    pub truncated: bool,
    pub rich_hash_md5: String,
}

/// Overlay/trailing-byte classification.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PeOverlay {
    pub offset: u64,
    pub size: u64,
    pub sha256: String,
    pub entropy: f64,
    pub overlaps_security_directory: bool,
    pub accounted_by_security_directory: bool,
    /// `"security_directory"`, `"security_directory_overlap"`, or `"unaccounted"`.
    pub classification: String,
}

/// Evidence-backed structural observation. These are never malicious verdicts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeAnomaly {
    pub code: String,
    pub message: String,
    pub file_offset: Option<u64>,
    pub section_index: Option<usize>,
    pub section_name: Option<String>,
    pub value: Option<String>,
}

/// TLS callback table summary from `DataDirectory[9]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeTlsCallbacks {
    pub directory_rva: u64,
    pub directory_size: u64,
    pub callback_table_virtual_address: Option<u64>,
    pub callback_table_rva: Option<u64>,
    pub callback_table_file_offset: Option<u64>,
    /// Callback virtual addresses in table order, capped at 256.
    pub callbacks: Vec<u64>,
    pub truncated: bool,
}

/// One delay-load symbol.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeDelayImportSymbol {
    pub name: Option<String>,
    pub ordinal: Option<u16>,
    pub by_ordinal: bool,
    pub hint: Option<u16>,
}

/// One delay-load descriptor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeDelayImportDescriptor {
    pub dll_name: String,
    pub attributes: u32,
    pub module_handle_rva: u64,
    pub import_address_table_rva: u64,
    pub import_name_table_rva: u64,
    pub bound_import_address_table_rva: u64,
    pub unload_information_table_rva: u64,
    pub timestamp: u32,
    pub imports: Vec<PeDelayImportSymbol>,
    pub imports_truncated: bool,
}

/// Delay-load import summary from `DataDirectory[13]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeDelayImports {
    pub directory_rva: u64,
    pub directory_size: u64,
    pub descriptors: Vec<PeDelayImportDescriptor>,
    pub total_imports: usize,
    pub truncated: bool,
}

/// One `WIN_CERTIFICATE` entry in the security directory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeCertificateEntry {
    pub offset: u64,
    pub length: u32,
    pub revision: u16,
    pub certificate_type: u16,
    /// SHA-256 of the PKCS#7 payload (after the 8-byte header) for type 2.
    pub pkcs7_sha256: Option<String>,
    pub truncated: bool,
}

/// Authenticode security directory metadata (`DataDirectory[4]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeSecurityDirectory {
    /// Raw file offset; the security directory uses `VirtualAddress` as a file
    /// offset rather than an RVA.
    pub file_offset: u64,
    pub size: u64,
    pub in_file: bool,
    pub certificates: Vec<PeCertificateEntry>,
    pub truncated: bool,
    pub parsed_metadata_only: bool,
}

/// One resource path component.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeResourcePathElement {
    pub name: Option<String>,
    pub id: Option<u32>,
}

/// One resource data leaf.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeResourceLeaf {
    pub path: Vec<PeResourcePathElement>,
    pub data_rva: u64,
    pub data_file_offset: Option<u64>,
    pub size: u64,
    pub code_page: u32,
    pub sha256: Option<String>,
    pub hashed: bool,
}

/// Resource directory leaf summary from `DataDirectory[2]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeResourceSummary {
    pub directory_rva: u64,
    pub directory_size: u64,
    pub leaves: Vec<PeResourceLeaf>,
    /// Directory offsets visited during traversal, sorted for deterministic output.
    pub visited_offsets: Vec<u64>,
    /// Directory offsets encountered again after being visited (cycle evidence).
    pub cycle_offsets: Vec<u64>,
    pub truncated: bool,
    pub entries_visited: usize,
}

/// Decoded CodeView debug record (`RSDS` or `NB10`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeCodeView {
    pub signature: String,
    pub guid: Option<String>,
    pub age: u32,
    pub pdb_path: Option<String>,
}

/// One `IMAGE_DEBUG_DIRECTORY` entry with bounded CodeView metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeDebugEntry {
    pub index: usize,
    pub entry_file_offset: u64,
    pub characteristics: u32,
    pub timestamp: u32,
    pub major_version: u16,
    pub minor_version: u16,
    pub debug_type: u32,
    pub size_of_data: u32,
    pub address_of_raw_data: u32,
    pub pointer_to_raw_data: u32,
    pub payload_file_offset: Option<u64>,
    pub code_view: Option<PeCodeView>,
    pub truncated: bool,
}

/// Summary of `DataDirectory[6]` (`IMAGE_DIRECTORY_ENTRY_DEBUG`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeDebugDirectory {
    pub directory_rva: u64,
    pub directory_size: u64,
    pub entries: Vec<PeDebugEntry>,
    pub truncated: bool,
}

/// Shared raw-byte PE triage output.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PeTriage {
    pub imphash: Option<String>,
    pub rich_header: Option<PeRichHeader>,
    pub entropy: PeEntropy,
    pub overlay: Option<PeOverlay>,
    pub anomalies: Vec<PeAnomaly>,
    pub tls_callbacks: Option<PeTlsCallbacks>,
    pub delay_imports: Option<PeDelayImports>,
    pub security_directory: Option<PeSecurityDirectory>,
    pub resources: Option<PeResourceSummary>,
    pub debug: Option<PeDebugDirectory>,
    pub diagnostics: Vec<PeTriageDiagnostic>,
}

#[derive(Debug, Clone, Copy)]
struct DataDirectory {
    virtual_address: u32,
    size: u32,
}

#[derive(Debug, Clone)]
struct RawSection {
    index: usize,
    header_offset: usize,
    name_raw: [u8; 8],
    name: String,
    virtual_size: u32,
    virtual_address: u32,
    raw_size: u32,
    raw_offset: u32,
    characteristics: u32,
}

impl RawSection {
    fn name_present_bytes(&self) -> &[u8] {
        let end = self
            .name_raw
            .iter()
            .position(|byte| *byte == 0)
            .unwrap_or(self.name_raw.len());
        self.name_raw
            .as_slice()
            .get(..end)
            .unwrap_or(self.name_raw.as_slice())
    }

    fn is_executable(&self) -> bool {
        self.characteristics & 0x2000_0000 != 0
    }

    fn is_writable(&self) -> bool {
        self.characteristics & 0x8000_0000 != 0
    }
}

#[derive(Debug)]
struct RawPe<'a> {
    bytes: &'a [u8],
    pe_offset: usize,
    optional_offset: usize,
    optional_header_present: bool,
    optional_size: usize,
    timestamp: u32,
    is_64: bool,
    entry_rva: u32,
    image_base: u64,
    section_alignment: u32,
    file_alignment: u32,
    checksum: u32,
    checksum_offset: Option<usize>,
    directories: [Option<DataDirectory>; 16],
    sections: Vec<RawSection>,
    diagnostics: Vec<PeTriageDiagnostic>,
}

impl<'a> RawPe<'a> {
    fn new(bytes: &'a [u8]) -> Option<Self> {
        if bytes.len() < 0x40 || bytes.get(0..2) != Some(b"MZ".as_slice()) {
            return None;
        }
        let pe_offset = usize::try_from(read_u32(bytes, 0x3c)?).ok()?;
        if bytes.get(pe_offset..pe_offset.checked_add(4)?) != Some(b"PE\0\0".as_slice()) {
            return None;
        }

        let mut diagnostics = Vec::new();
        let coff_offset = pe_offset.checked_add(4)?;
        let optional_offset = pe_offset.checked_add(24).unwrap_or(pe_offset);
        let section_count = read_u16(bytes, coff_offset + 2).unwrap_or(0);
        let timestamp = read_u32(bytes, coff_offset + 4).unwrap_or(0);
        let optional_size = usize::from(read_u16(bytes, coff_offset + 16).unwrap_or(0));

        if bytes
            .get(coff_offset..coff_offset.saturating_add(20))
            .is_none()
        {
            diagnostics.push(PeTriageDiagnostic {
                code: "pe_coff_header_truncated".to_string(),
                message: format!("PE COFF header at file offset {coff_offset:#x} is truncated"),
            });
        }

        let optional_header_present = optional_offset < bytes.len();
        if !optional_header_present {
            diagnostics.push(PeTriageDiagnostic {
                code: "pe_optional_header_truncated".to_string(),
                message: format!(
                    "PE optional header at file offset {optional_offset:#x} is truncated"
                ),
            });
        }

        let magic = read_u16(bytes, optional_offset).unwrap_or(0);
        let is_64 = magic == 0x20b;
        let entry_rva = read_u32(bytes, optional_offset.saturating_add(16)).unwrap_or(0);
        let image_base = if is_64 {
            read_u64(bytes, optional_offset.saturating_add(24)).unwrap_or(0)
        } else {
            u64::from(read_u32(bytes, optional_offset.saturating_add(28)).unwrap_or(0))
        };
        let section_alignment = read_u32(bytes, optional_offset.saturating_add(32)).unwrap_or(0);
        let file_alignment = read_u32(bytes, optional_offset.saturating_add(36)).unwrap_or(0);
        let checksum = read_u32(bytes, optional_offset.saturating_add(64)).unwrap_or(0);
        let checksum_offset = optional_offset
            .checked_add(64)
            .filter(|offset| offset.checked_add(4).is_some_and(|end| end <= bytes.len()));
        let (count_offset, directories_offset) = if is_64 { (108, 112) } else { (92, 96) };
        let data_directory_count =
            read_u32(bytes, optional_offset.saturating_add(count_offset)).unwrap_or(0);
        let mut directories = [None; 16];
        let directory_slots = usize::try_from(data_directory_count).unwrap_or(16).min(16);
        for (index, slot) in directories.iter_mut().enumerate().take(directory_slots) {
            let entry_offset = optional_offset
                .saturating_add(directories_offset)
                .saturating_add(index * 8);
            if let (Some(virtual_address), Some(size)) = (
                read_u32(bytes, entry_offset),
                read_u32(bytes, entry_offset.saturating_add(4)),
            ) {
                *slot = Some(DataDirectory {
                    virtual_address,
                    size,
                });
            }
        }

        let section_table_offset = optional_offset.saturating_add(optional_size);
        let mut sections = Vec::new();
        let requested_sections = usize::from(section_count);
        let parsed_limit = requested_sections.min(MAX_PE_TRIAGE_SECTIONS);
        if requested_sections > MAX_PE_TRIAGE_SECTIONS {
            diagnostics.push(PeTriageDiagnostic {
                code: "pe_sections_truncated".to_string(),
                message: format!(
                    "PE section table capped at {MAX_PE_TRIAGE_SECTIONS} entries ({requested_sections} declared)"
                ),
            });
        }
        let mut section_table_parsed = requested_sections == 0;
        for index in 0..parsed_limit {
            let header_offset = section_table_offset.saturating_add(index * 40);
            let Some(header) = bytes.get(header_offset..header_offset.saturating_add(40)) else {
                diagnostics.push(PeTriageDiagnostic {
                    code: "pe_section_table_truncated".to_string(),
                    message: format!(
                        "PE section header {index} at file offset {header_offset:#x} is truncated"
                    ),
                });
                break;
            };
            let Some(name_bytes) = header
                .get(0..8)
                .and_then(|slice| <[u8; 8]>::try_from(slice).ok())
            else {
                diagnostics.push(PeTriageDiagnostic {
                    code: "pe_section_table_truncated".to_string(),
                    message: format!(
                        "PE section header {index} at file offset {header_offset:#x} is truncated"
                    ),
                });
                break;
            };
            let name_raw = name_bytes;
            let name_end = name_raw
                .iter()
                .position(|byte| *byte == 0)
                .unwrap_or(name_raw.len());
            let name_bytes = name_raw
                .as_slice()
                .get(..name_end)
                .unwrap_or(name_raw.as_slice());
            let name = String::from_utf8_lossy(name_bytes).into_owned();
            sections.push(RawSection {
                index,
                header_offset,
                name_raw,
                name,
                virtual_size: read_u32(header, 8).unwrap_or(0),
                virtual_address: read_u32(header, 12).unwrap_or(0),
                raw_size: read_u32(header, 16).unwrap_or(0),
                raw_offset: read_u32(header, 20).unwrap_or(0),
                characteristics: read_u32(header, 36).unwrap_or(0),
            });
            if index + 1 == parsed_limit {
                section_table_parsed = true;
            }
        }
        if parsed_limit == 0 {
            section_table_parsed = true;
        }
        if !section_table_parsed && !sections.is_empty() {
            diagnostics.push(PeTriageDiagnostic {
                code: "pe_section_table_incomplete".to_string(),
                message: format!(
                    "parsed {} of {requested_sections} declared PE sections",
                    sections.len()
                ),
            });
        }

        Some(Self {
            bytes,
            pe_offset,
            optional_offset,
            optional_header_present,
            optional_size,
            timestamp,
            is_64,
            entry_rva,
            image_base,
            section_alignment,
            file_alignment,
            checksum,
            checksum_offset,
            directories,
            sections,
            diagnostics,
        })
    }

    fn directory(&self, index: usize) -> Option<DataDirectory> {
        self.directories.get(index).copied().flatten()
    }

    fn adjust_pointer_to_raw_data(&self, value: u32) -> u64 {
        u64::from(value) & !0x1ff_u64
    }

    fn adjust_section_alignment(&self, value: u32) -> u64 {
        let mut alignment = self.section_alignment;
        if alignment < 0x1000 {
            alignment = self.file_alignment;
        }
        if alignment != 0 && value % alignment != 0 {
            u64::from(alignment) * u64::from(value / alignment)
        } else {
            u64::from(value)
        }
    }

    fn section_adjusted_raw_offset(&self, section: &RawSection) -> u64 {
        if self.section_alignment < 0x1000 && section.raw_offset == section.virtual_address {
            u64::from(section.raw_offset)
        } else {
            self.adjust_pointer_to_raw_data(section.raw_offset)
        }
    }

    /// Mirrors `pefile` section selection, including its alignment adjustments
    /// and next-section trimming, so imphash and overlay parity hold on odd
    /// but parseable images.
    fn section_for_rva(&self, rva: u64) -> Option<&RawSection> {
        let mut ordered: Vec<&RawSection> = self.sections.iter().collect();
        ordered.sort_by_key(|section| section.virtual_address);
        let file_len = self.bytes.len() as u64;
        for (position, section) in ordered.iter().enumerate() {
            let adjusted_va = self.adjust_section_alignment(section.virtual_address);
            let raw_size = u64::from(section.raw_size);
            let virtual_size = u64::from(section.virtual_size);
            let raw_available = file_len.saturating_sub(self.section_adjusted_raw_offset(section));
            let mut size = if raw_available < raw_size {
                virtual_size
            } else {
                raw_size.max(virtual_size)
            };
            if let Some(next) = ordered.get(position + 1)
                && next.virtual_address > section.virtual_address
            {
                let next_va = u64::from(next.virtual_address);
                if adjusted_va.saturating_add(size) > next_va {
                    size = next_va.saturating_sub(adjusted_va);
                }
            }
            if rva >= adjusted_va && rva < adjusted_va.saturating_add(size) {
                return Some(section);
            }
        }
        None
    }

    fn offset_from_rva(&self, rva: u64) -> Option<u64> {
        if let Some(section) = self.section_for_rva(rva) {
            let adjusted_va = self.adjust_section_alignment(section.virtual_address);
            let adjusted_raw = self.section_adjusted_raw_offset(section);
            return Some(rva.saturating_sub(adjusted_va).saturating_add(adjusted_raw));
        }
        if rva < self.bytes.len() as u64 {
            return Some(rva);
        }
        None
    }

    fn data_at_rva(&self, rva: u64, length: usize) -> Option<&'a [u8]> {
        if let Some(section) = self.section_for_rva(rva) {
            let adjusted_va = self.adjust_section_alignment(section.virtual_address);
            let adjusted_raw = self.section_adjusted_raw_offset(section);
            let raw_start = u64::from(section.raw_offset);
            let raw_end = raw_start.saturating_add(u64::from(section.raw_size));
            let start = rva.saturating_sub(adjusted_va).saturating_add(adjusted_raw);
            let mut end = start.saturating_add(length as u64);
            if end > raw_end {
                end = raw_end;
            }
            if start >= raw_end {
                return Some(&[]);
            }
            let start = usize::try_from(start).ok()?;
            let end = usize::try_from(end).ok()?.min(self.bytes.len());
            if start > end {
                return Some(&[]);
            }
            return self.bytes.get(start..end);
        }
        if rva < self.bytes.len() as u64 {
            let start = usize::try_from(rva).ok()?;
            let end = start.saturating_add(length).min(self.bytes.len());
            return self.bytes.get(start..end);
        }
        None
    }

    fn string_at_rva(&self, rva: u64, max_length: usize) -> Option<String> {
        let data = self.data_at_rva(rva, max_length)?;
        let capped = data.get(..data.len().min(max_length)).unwrap_or(data);
        let end = capped
            .iter()
            .position(|byte| *byte == 0)
            .unwrap_or(capped.len());
        let end_slice = capped.get(..end).unwrap_or(capped);
        Some(String::from_utf8_lossy(end_slice).into_owned())
    }
}

fn read_u16(bytes: &[u8], offset: usize) -> Option<u16> {
    let end = offset.checked_add(2)?;
    let slice: [u8; 2] = bytes.get(offset..end)?.try_into().ok()?;
    Some(u16::from_le_bytes(slice))
}

fn read_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    let end = offset.checked_add(4)?;
    let slice: [u8; 4] = bytes.get(offset..end)?.try_into().ok()?;
    Some(u32::from_le_bytes(slice))
}

fn read_u64(bytes: &[u8], offset: usize) -> Option<u64> {
    let end = offset.checked_add(8)?;
    let slice: [u8; 8] = bytes.get(offset..end)?.try_into().ok()?;
    Some(u64::from_le_bytes(slice))
}

fn md5_hex(data: &[u8]) -> String {
    let digest = Md5::digest(data);
    let mut output = String::with_capacity(digest.len() * 2);
    for byte in digest {
        let _ = write!(output, "{byte:02x}");
    }
    output
}

fn round_entropy(value: f64) -> f64 {
    if !value.is_finite() || value <= 0.0 {
        return 0.0;
    }
    let rounded = (value * 10_000.0).round() / 10_000.0;
    if rounded == 0.0 { 0.0 } else { rounded }
}

fn shannon_entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0_u64; 256];
    for byte in data {
        if let Some(count) = counts.get_mut(usize::from(*byte)) {
            *count = count.saturating_add(1);
        }
    }
    let total = data.len() as f64;
    let mut entropy = 0.0_f64;
    for count in counts {
        if count > 0 {
            let probability = count as f64 / total;
            entropy -= probability * probability.log2();
        }
    }
    round_entropy(entropy)
}

fn parse_rich_header(pe: &RawPe<'_>) -> Option<PeRichHeader> {
    let bytes = pe.bytes;
    let search_start = 0x80_usize;
    let search_end = pe.optional_offset.min(bytes.len());
    let stub = bytes.get(search_start..search_end)?;
    let rich_relative = stub.windows(4).position(|window| window == b"Rich")?;
    let rich_index = search_start.checked_add(rich_relative)?;
    if (rich_index - search_start) % 4 != 0 {
        return None;
    }
    let rich_data_end = rich_index.checked_add(8)?.min(bytes.len());
    let rich_data = bytes.get(search_start..rich_data_end)?;
    let aligned_len = rich_data.len() - (rich_data.len() % 4);
    let rich_data = rich_data.get(..aligned_len)?;
    let rich_position = rich_data.windows(4).position(|window| window == b"Rich")?;
    let dword_count = rich_data.len() / 4;
    let mut dwords = Vec::with_capacity(dword_count);
    for index in 0..dword_count {
        dwords.push(read_u32(rich_data, index * 4)?);
    }
    let rich_dword_index = rich_position / 4;
    let key = *dwords.get(rich_dword_index.checked_add(1)?)?;
    let key_bytes = key.to_le_bytes();
    let raw_data = rich_data.get(..rich_position)?;
    let mut clear_data = Vec::with_capacity(raw_data.len());
    for (index, byte) in raw_data.iter().enumerate() {
        let key_byte = key_bytes.get(index % 4).copied().unwrap_or(0);
        clear_data.push(*byte ^ key_byte);
    }
    if clear_data.is_empty() {
        return None;
    }

    let header_ok = matches!(
        dwords.get(0..4),
        Some([first, second, third, fourth])
            if *first ^ key == RICH_DANS
                && *second == key
                && *third == key
                && *fourth == key
    );

    let mut entries = Vec::new();
    let mut truncated = false;
    let mut raw_index = 4_usize;
    while raw_index.saturating_add(1) < dwords.len() {
        let Some(&first) = dwords.get(raw_index) else {
            break;
        };
        if first == RICH_MARKER {
            break;
        }
        let Some(&second) = dwords.get(raw_index.saturating_add(1)) else {
            break;
        };
        if entries.len() >= MAX_RICH_ENTRIES {
            truncated = true;
            break;
        }
        let component = first ^ key;
        let count = second ^ key;
        entries.push(PeRichEntry {
            product_id: (component >> 16) as u16,
            build_id: (component & 0xffff) as u16,
            count,
        });
        raw_index += 2;
    }

    Some(PeRichHeader {
        checksum: key,
        checksum_valid: header_ok,
        entries,
        truncated,
        rich_hash_md5: md5_hex(&clear_data),
    })
}

fn generate_pe_checksum(bytes: &[u8], checksum_offset: Option<usize>) -> Option<u32> {
    let checksum_offset = checksum_offset?;
    let remainder = bytes.len() % 4;
    let data_len = if remainder == 0 {
        bytes.len()
    } else {
        bytes.len().checked_add(4 - remainder)?
    };
    let checksum_dword = checksum_offset / 4;
    let mut checksum = 0_u64;
    for index in 0..(data_len / 4) {
        if index == checksum_dword {
            continue;
        }
        let offset = index.checked_mul(4)?;
        let dword = if offset + 4 <= bytes.len() {
            u64::from(read_u32(bytes, offset)?)
        } else {
            let mut padded = [0_u8; 4];
            let available = bytes.get(offset..)?;
            let copy_len = available.len().min(4);
            if let Some(destination) = padded.get_mut(..copy_len) {
                destination.copy_from_slice(available.get(..copy_len)?);
            }
            u64::from(u32::from_le_bytes(padded))
        };
        checksum += dword;
        if checksum >= (1_u64 << 32) {
            checksum = (checksum & 0xffff_ffff) + (checksum >> 32);
        }
    }
    let mut folded = (checksum & 0xffff) + (checksum >> 16);
    folded += folded >> 16;
    folded &= 0xffff;
    let result = folded + bytes.len() as u64;
    u32::try_from(result).ok()
}

#[derive(Debug, Clone)]
pub(crate) struct TriageImport {
    pub library: String,
    pub symbol: String,
    pub imphash_symbol: String,
    pub by_ordinal: bool,
}

fn parse_imports(pe: &RawPe<'_>, diagnostics: &mut Vec<PeTriageDiagnostic>) -> Vec<TriageImport> {
    let Some(directory) = pe.directory(1) else {
        return Vec::new();
    };
    if directory.virtual_address == 0 {
        return Vec::new();
    }
    let mut imports = Vec::new();
    let mut descriptor_rva = u64::from(directory.virtual_address);
    let mut visited_descriptors = BTreeSet::new();
    let thunk_width = if pe.is_64 { 8 } else { 4 };
    let ordinal_flag = if pe.is_64 {
        0x8000_0000_0000_0000_u64
    } else {
        0x8000_0000_u64
    };
    let address_mask = if pe.is_64 {
        0x7fff_ffff_ffff_ffff_u64
    } else {
        0x7fff_ffff_u64
    };

    for _ in 0..MAX_IMPORT_DESCRIPTORS {
        if !visited_descriptors.insert(descriptor_rva) {
            diagnostics.push(PeTriageDiagnostic {
                code: "pe_import_descriptor_cycle".to_string(),
                message: format!("import descriptor traversal revisited RVA {descriptor_rva:#x}"),
            });
            break;
        }
        let Some(descriptor) = pe.data_at_rva(descriptor_rva, 20) else {
            break;
        };
        if descriptor.len() < 20 {
            diagnostics.push(PeTriageDiagnostic {
                code: "pe_import_descriptor_truncated".to_string(),
                message: format!("import descriptor at RVA {descriptor_rva:#x} is truncated"),
            });
            break;
        }
        let original_first_thunk = read_u32(descriptor, 0).unwrap_or(0);
        let name_rva = read_u32(descriptor, 12).unwrap_or(0);
        let first_thunk = read_u32(descriptor, 16).unwrap_or(0);
        if original_first_thunk == 0
            && read_u32(descriptor, 4).unwrap_or(0) == 0
            && read_u32(descriptor, 8).unwrap_or(0) == 0
            && name_rva == 0
            && first_thunk == 0
        {
            break;
        }

        let table_rva = if original_first_thunk != 0 {
            original_first_thunk
        } else {
            first_thunk
        };
        if name_rva != 0 && table_rva != 0 {
            let library = pe
                .string_at_rva(u64::from(name_rva), MAX_TRIAGE_STRING_BYTES)
                .unwrap_or_default();
            if !library.is_empty() {
                let full_library_lower = library.to_lowercase();
                let mut thunk_rva = u64::from(table_rva);
                let mut visited_thunks = BTreeSet::new();
                for _ in 0..MAX_IMPORT_THUNKS {
                    if !visited_thunks.insert(thunk_rva) {
                        diagnostics.push(PeTriageDiagnostic {
                            code: "pe_import_thunk_cycle".to_string(),
                            message: format!("import thunk traversal revisited RVA {thunk_rva:#x}"),
                        });
                        break;
                    }
                    let Some(raw_thunk) = pe.data_at_rva(thunk_rva, thunk_width) else {
                        break;
                    };
                    if raw_thunk.len() < thunk_width {
                        break;
                    }
                    let value = if thunk_width == 8 {
                        read_u64(raw_thunk, 0).unwrap_or(0)
                    } else {
                        u64::from(read_u32(raw_thunk, 0).unwrap_or(0))
                    };
                    if value == 0 {
                        break;
                    }
                    if value & ordinal_flag != 0 {
                        let ordinal = (value & 0xffff) as u16;
                        let resolved = lookup_ordinal(&full_library_lower, ordinal)
                            .map_or_else(|| format!("ord{ordinal}"), str::to_lowercase);
                        imports.push(TriageImport {
                            library: library.clone(),
                            symbol: format!("ORDINAL {ordinal}"),
                            imphash_symbol: resolved,
                            by_ordinal: true,
                        });
                    } else {
                        let hint_name_rva = value & address_mask;
                        if let Some(name_rva) = hint_name_rva.checked_add(2)
                            && let Some(name) = pe.string_at_rva(name_rva, MAX_TRIAGE_STRING_BYTES)
                            && !name.is_empty()
                        {
                            imports.push(TriageImport {
                                library: library.clone(),
                                symbol: name.clone(),
                                imphash_symbol: name.to_lowercase(),
                                by_ordinal: false,
                            });
                        }
                    }
                    thunk_rva = thunk_rva.saturating_add(thunk_width as u64);
                }
            }
        }
        descriptor_rva = descriptor_rva.saturating_add(20);
    }
    imports
}

fn strip_import_library_extension(library: &str) -> String {
    let lower = library.to_lowercase();
    if let Some((prefix, extension)) = lower.rsplit_once('.') {
        if matches!(extension, "ocx" | "sys" | "dll") {
            return prefix.to_string();
        }
    }
    lower
}

fn compute_imphash(imports: &[TriageImport]) -> Option<String> {
    if imports.is_empty() {
        return None;
    }
    let entries: Vec<String> = imports
        .iter()
        .map(|import| {
            format!(
                "{}.{}",
                strip_import_library_extension(&import.library),
                import.imphash_symbol
            )
        })
        .collect();
    Some(md5_hex(entries.join(",").as_bytes()))
}

fn normalize_imports(imports: &[TriageImport]) -> Vec<String> {
    let mut normalized = Vec::new();
    for import in imports {
        let mut attributes = BTreeMap::new();
        attributes.insert("library".to_string(), Value::String(import.library.clone()));
        attributes.insert("by_ordinal".to_string(), Value::Bool(import.by_ordinal));
        let raw = format!("{}!{}", import.library, import.symbol);
        let normalized_value = normalize_import(&raw, &attributes).normalized_value;
        if !normalized_value.is_empty() {
            normalized.push(normalized_value);
        }
    }
    normalized.sort();
    normalized.dedup();
    normalized
}

fn overlay_data_start(pe: &RawPe<'_>) -> Option<u64> {
    let file_len = pe.bytes.len() as u64;
    let mut largest = (0_u64, 0_u64);
    let mut update = |offset: u64, size: u64| {
        let candidate_sum = offset.saturating_add(size);
        let largest_sum = largest.0.saturating_add(largest.1);
        if largest_sum < candidate_sum && candidate_sum <= file_len {
            largest = (offset, size);
        }
    };
    if pe.optional_header_present {
        update(pe.optional_offset as u64, pe.optional_size as u64);
    }
    for section in &pe.sections {
        update(u64::from(section.raw_offset), u64::from(section.raw_size));
    }
    for index in 0..16 {
        if index == 4 {
            continue;
        }
        let Some(directory) = pe.directory(index) else {
            continue;
        };
        if let Some(offset) = pe.offset_from_rva(u64::from(directory.virtual_address)) {
            update(offset, u64::from(directory.size));
        }
    }
    let total = largest.0.saturating_add(largest.1);
    (total > 0 && file_len > total).then_some(total)
}

fn summarize_tls_callbacks(
    pe: &RawPe<'_>,
    diagnostics: &mut Vec<PeTriageDiagnostic>,
) -> Option<PeTlsCallbacks> {
    let directory = pe.directory(9)?;
    if directory.virtual_address == 0 {
        return None;
    }
    let directory_rva = u64::from(directory.virtual_address);
    let directory_size = u64::from(directory.size);
    let mut summary = PeTlsCallbacks {
        directory_rva,
        directory_size,
        callback_table_virtual_address: None,
        callback_table_rva: None,
        callback_table_file_offset: None,
        callbacks: Vec::new(),
        truncated: false,
    };
    let pointer_width = if pe.is_64 { 8 } else { 4 };
    let callback_field_offset = if pe.is_64 { 24 } else { 12 };
    let struct_size = callback_field_offset + pointer_width;
    let Some(data) = pe.data_at_rva(directory_rva, struct_size) else {
        diagnostics.push(PeTriageDiagnostic {
            code: "pe_tls_directory_unmapped".to_string(),
            message: format!("TLS directory at RVA {directory_rva:#x} could not be mapped"),
        });
        return Some(summary);
    };
    if data.len() < struct_size {
        diagnostics.push(PeTriageDiagnostic {
            code: "pe_tls_directory_truncated".to_string(),
            message: format!("TLS directory at RVA {directory_rva:#x} is truncated"),
        });
        return Some(summary);
    }
    let callbacks_va = if pe.is_64 {
        read_u64(data, callback_field_offset).unwrap_or(0)
    } else {
        u64::from(read_u32(data, callback_field_offset).unwrap_or(0))
    };
    if callbacks_va == 0 {
        return Some(summary);
    }
    summary.callback_table_virtual_address = Some(callbacks_va);
    let callbacks_rva = if pe.image_base != 0 && callbacks_va >= pe.image_base {
        callbacks_va - pe.image_base
    } else {
        callbacks_va
    };
    summary.callback_table_rva = Some(callbacks_rva);
    summary.callback_table_file_offset = pe.offset_from_rva(callbacks_rva);
    let mut rva = callbacks_rva;
    let mut visited = BTreeSet::new();
    for _ in 0..=MAX_TLS_CALLBACKS {
        if !visited.insert(rva) {
            break;
        }
        let Some(raw) = pe.data_at_rva(rva, pointer_width) else {
            break;
        };
        if raw.len() < pointer_width {
            break;
        }
        let value = if pe.is_64 {
            read_u64(raw, 0).unwrap_or(0)
        } else {
            u64::from(read_u32(raw, 0).unwrap_or(0))
        };
        if value == 0 {
            break;
        }
        if summary.callbacks.len() < MAX_TLS_CALLBACKS {
            summary.callbacks.push(value);
        } else {
            summary.truncated = true;
            diagnostics.push(PeTriageDiagnostic {
                code: "pe_tls_callbacks_truncated".to_string(),
                message: format!("TLS callback list capped at {MAX_TLS_CALLBACKS} entries"),
            });
            break;
        }
        let Some(next) = rva.checked_add(pointer_width as u64) else {
            break;
        };
        rva = next;
    }
    Some(summary)
}

fn delay_value_to_rva(value: u32, attributes: u32, image_base: u64) -> u64 {
    if value == 0 {
        return 0;
    }
    if attributes & 1 != 0 {
        return u64::from(value);
    }
    let value = u64::from(value);
    if image_base != 0 && value >= image_base {
        value - image_base
    } else {
        value
    }
}

fn summarize_delay_imports(
    pe: &RawPe<'_>,
    diagnostics: &mut Vec<PeTriageDiagnostic>,
) -> Option<PeDelayImports> {
    let directory = pe.directory(13)?;
    if directory.virtual_address == 0 {
        return None;
    }
    let directory_rva = u64::from(directory.virtual_address);
    let mut summary = PeDelayImports {
        directory_rva,
        directory_size: u64::from(directory.size),
        descriptors: Vec::new(),
        total_imports: 0,
        truncated: false,
    };
    let thunk_width = if pe.is_64 { 8 } else { 4 };
    let ordinal_flag = if pe.is_64 {
        0x8000_0000_0000_0000_u64
    } else {
        0x8000_0000_u64
    };
    let address_mask = if pe.is_64 {
        0x7fff_ffff_ffff_ffff_u64
    } else {
        0x7fff_ffff_u64
    };
    let mut descriptor_rva = directory_rva;
    let mut visited = BTreeSet::new();
    for _ in 0..MAX_DELAY_LOAD_DESCRIPTORS {
        if !visited.insert(descriptor_rva) {
            diagnostics.push(PeTriageDiagnostic {
                code: "pe_delay_import_descriptor_cycle".to_string(),
                message: format!(
                    "delay-load descriptor traversal revisited RVA {descriptor_rva:#x}"
                ),
            });
            summary.truncated = true;
            break;
        }
        let Some(descriptor) = pe.data_at_rva(descriptor_rva, 32) else {
            break;
        };
        if descriptor.len() < 32 {
            diagnostics.push(PeTriageDiagnostic {
                code: "pe_delay_import_descriptor_truncated".to_string(),
                message: format!("delay-load descriptor at RVA {descriptor_rva:#x} is truncated"),
            });
            summary.truncated = true;
            break;
        }
        let attributes = read_u32(descriptor, 0).unwrap_or(0);
        let name_field = read_u32(descriptor, 4).unwrap_or(0);
        let module_handle = read_u32(descriptor, 8).unwrap_or(0);
        let iat = read_u32(descriptor, 12).unwrap_or(0);
        let int = read_u32(descriptor, 16).unwrap_or(0);
        let bound_iat = read_u32(descriptor, 20).unwrap_or(0);
        let unload_iat = read_u32(descriptor, 24).unwrap_or(0);
        let timestamp = read_u32(descriptor, 28).unwrap_or(0);
        if attributes == 0
            && name_field == 0
            && module_handle == 0
            && iat == 0
            && int == 0
            && bound_iat == 0
            && unload_iat == 0
            && timestamp == 0
        {
            break;
        }
        let dll_name_rva = delay_value_to_rva(name_field, attributes, pe.image_base);
        let dll_name = pe
            .string_at_rva(dll_name_rva, MAX_TRIAGE_STRING_BYTES)
            .unwrap_or_default();
        let import_name_table_rva = delay_value_to_rva(int, attributes, pe.image_base);
        let import_address_table_rva = delay_value_to_rva(iat, attributes, pe.image_base);
        let table_rva = if import_name_table_rva != 0 {
            import_name_table_rva
        } else {
            import_address_table_rva
        };
        let mut imports = Vec::new();
        let mut imports_truncated = false;
        if table_rva != 0 && !dll_name.is_empty() {
            let mut thunk_rva = table_rva;
            let mut visited_thunks = BTreeSet::new();
            for _ in 0..MAX_DELAY_LOAD_IMPORTS {
                if summary.total_imports >= MAX_DELAY_LOAD_IMPORTS {
                    imports_truncated = true;
                    summary.truncated = true;
                    break;
                }
                if !visited_thunks.insert(thunk_rva) {
                    diagnostics.push(PeTriageDiagnostic {
                        code: "pe_delay_import_thunk_cycle".to_string(),
                        message: format!("delay-load thunk traversal revisited RVA {thunk_rva:#x}"),
                    });
                    summary.truncated = true;
                    break;
                }
                let Some(raw_thunk) = pe.data_at_rva(thunk_rva, thunk_width) else {
                    break;
                };
                if raw_thunk.len() < thunk_width {
                    break;
                }
                let value = if thunk_width == 8 {
                    read_u64(raw_thunk, 0).unwrap_or(0)
                } else {
                    u64::from(read_u32(raw_thunk, 0).unwrap_or(0))
                };
                if value == 0 {
                    break;
                }
                if value & ordinal_flag != 0 {
                    let ordinal = (value & 0xffff) as u16;
                    imports.push(PeDelayImportSymbol {
                        name: None,
                        ordinal: Some(ordinal),
                        by_ordinal: true,
                        hint: None,
                    });
                } else {
                    let adjusted = if attributes & 1 != 0 {
                        value & address_mask
                    } else if value >= pe.image_base && pe.image_base != 0 {
                        value - pe.image_base
                    } else {
                        value
                    };
                    let Some(name_rva) = adjusted.checked_add(2) else {
                        break;
                    };
                    let Some(name) = pe.string_at_rva(name_rva, MAX_TRIAGE_STRING_BYTES) else {
                        break;
                    };
                    let hint = pe
                        .data_at_rva(adjusted, 2)
                        .and_then(|prefix| read_u16(prefix, 0));
                    if name.is_empty() {
                        break;
                    }
                    imports.push(PeDelayImportSymbol {
                        name: Some(name),
                        ordinal: None,
                        by_ordinal: false,
                        hint,
                    });
                }
                summary.total_imports = summary.total_imports.saturating_add(1);
                let Some(next) = thunk_rva.checked_add(thunk_width as u64) else {
                    break;
                };
                thunk_rva = next;
            }
        }
        summary.descriptors.push(PeDelayImportDescriptor {
            dll_name,
            attributes,
            module_handle_rva: delay_value_to_rva(module_handle, attributes, pe.image_base),
            import_address_table_rva,
            import_name_table_rva,
            bound_import_address_table_rva: delay_value_to_rva(
                bound_iat,
                attributes,
                pe.image_base,
            ),
            unload_information_table_rva: delay_value_to_rva(unload_iat, attributes, pe.image_base),
            timestamp,
            imports,
            imports_truncated,
        });
        descriptor_rva = descriptor_rva.saturating_add(32);
    }
    Some(summary)
}

fn summarize_security_directory(pe: &RawPe<'_>) -> Option<PeSecurityDirectory> {
    let directory = pe.directory(4)?;
    if directory.virtual_address == 0 && directory.size == 0 {
        return None;
    }
    let file_offset = u64::from(directory.virtual_address);
    let size = u64::from(directory.size);
    let file_len = pe.bytes.len() as u64;
    let in_file = file_offset < file_len && file_offset.saturating_add(size) <= file_len;
    let mut summary = PeSecurityDirectory {
        file_offset,
        size,
        in_file,
        certificates: Vec::new(),
        truncated: false,
        parsed_metadata_only: true,
    };
    let Ok(mut offset) = usize::try_from(file_offset) else {
        summary.truncated = true;
        return Some(summary);
    };
    let declared_end = usize::try_from(file_offset.saturating_add(size))
        .unwrap_or(usize::MAX)
        .min(pe.bytes.len());
    if offset >= declared_end {
        summary.truncated = size > 0;
        return Some(summary);
    }
    for _ in 0..MAX_SECURITY_CERTIFICATES {
        if offset >= declared_end {
            break;
        }
        let Some(header) = pe.bytes.get(offset..offset.saturating_add(8)) else {
            summary.truncated = true;
            break;
        };
        if header.len() < 8 {
            summary.truncated = true;
            break;
        }
        let length = read_u32(header, 0).unwrap_or(0);
        let revision = read_u16(header, 4).unwrap_or(0);
        let certificate_type = read_u16(header, 6).unwrap_or(0);
        if length < 8 {
            summary.truncated = true;
            break;
        }
        let entry_end = offset.saturating_add(length as usize);
        let available_end = entry_end.min(declared_end);
        let truncated = entry_end > declared_end;
        let payload_start = offset.saturating_add(8);
        let payload = pe.bytes.get(payload_start..available_end).unwrap_or(&[]);
        let pkcs7_sha256 = (certificate_type == 2).then(|| sha256_hex(payload));
        summary.certificates.push(PeCertificateEntry {
            offset: offset as u64,
            length,
            revision,
            certificate_type,
            pkcs7_sha256,
            truncated,
        });
        if truncated {
            summary.truncated = true;
            break;
        }
        let aligned = (length as usize).saturating_add(7) & !7_usize;
        let aligned = aligned.max(8);
        let Some(next) = offset.checked_add(aligned) else {
            summary.truncated = true;
            break;
        };
        if next <= offset {
            summary.truncated = true;
            break;
        }
        offset = next;
    }
    if summary.certificates.len() >= MAX_SECURITY_CERTIFICATES && offset < declared_end {
        summary.truncated = true;
    }
    Some(summary)
}

struct ResourceWalkState {
    visited: BTreeSet<u64>,
    cycles: BTreeSet<u64>,
    leaves: Vec<PeResourceLeaf>,
    entries_visited: usize,
    hashed_bytes: u64,
    truncated: bool,
}

fn resource_unicode_name(
    pe: &RawPe<'_>,
    root_offset: usize,
    relative_offset: u32,
) -> Option<String> {
    let offset = root_offset.checked_add(usize::try_from(relative_offset).ok()?)?;
    let length = usize::from(read_u16(pe.bytes, offset)?);
    let bounded = length.min(256);
    let start = offset.checked_add(2)?;
    let end = start.checked_add(bounded.checked_mul(2)?)?;
    let raw = pe.bytes.get(start..end)?;
    let units: Vec<u16> = raw
        .chunks_exact(2)
        .filter_map(|chunk| <[u8; 2]>::try_from(chunk).ok().map(u16::from_le_bytes))
        .collect();
    Some(
        char::decode_utf16(units)
            .map(|unit| unit.unwrap_or(char::REPLACEMENT_CHARACTER))
            .collect(),
    )
}

fn walk_resource_directory(
    pe: &RawPe<'_>,
    root_offset: usize,
    directory_offset: u64,
    depth: usize,
    path: &mut Vec<PeResourcePathElement>,
    state: &mut ResourceWalkState,
) {
    if state.truncated {
        return;
    }
    if depth > MAX_RESOURCE_DEPTH {
        state.truncated = true;
        return;
    }
    if !state.visited.insert(directory_offset) {
        state.cycles.insert(directory_offset);
        return;
    }
    let Some(directory_start) =
        root_offset.checked_add(usize::try_from(directory_offset).unwrap_or(usize::MAX))
    else {
        state.truncated = true;
        return;
    };
    let Some(header) = pe
        .bytes
        .get(directory_start..directory_start.saturating_add(16))
    else {
        state.truncated = true;
        return;
    };
    if header.len() < 16 {
        state.truncated = true;
        return;
    }
    let named_entries = read_u16(header, 12).unwrap_or(0) as usize;
    let id_entries = read_u16(header, 14).unwrap_or(0) as usize;
    let declared = named_entries.saturating_add(id_entries);
    let remaining = MAX_RESOURCE_ENTRIES.saturating_sub(state.entries_visited);
    if declared > remaining {
        state.truncated = true;
    }
    let entry_count = declared.min(remaining);

    for index in 0..entry_count {
        if state.leaves.len() >= MAX_RESOURCE_LEAVES {
            state.truncated = true;
            return;
        }
        state.entries_visited = state.entries_visited.saturating_add(1);
        let entry_offset = directory_start
            .checked_add(16)
            .and_then(|offset| offset.checked_add(index.saturating_mul(8)));
        let Some(entry_offset) = entry_offset else {
            state.truncated = true;
            return;
        };
        let Some(entry) = pe.bytes.get(entry_offset..entry_offset.saturating_add(8)) else {
            state.truncated = true;
            return;
        };
        if entry.len() < 8 {
            state.truncated = true;
            return;
        }
        let name_or_id = read_u32(entry, 0).unwrap_or(0);
        let offset_to_data = read_u32(entry, 4).unwrap_or(0);
        let element = if name_or_id & 0x8000_0000 != 0 {
            let relative = name_or_id & 0x7fff_ffff;
            PeResourcePathElement {
                name: resource_unicode_name(pe, root_offset, relative),
                id: None,
            }
        } else {
            PeResourcePathElement {
                name: None,
                id: Some(name_or_id),
            }
        };

        if offset_to_data & 0x8000_0000 != 0 {
            let subdirectory = u64::from(offset_to_data & 0x7fff_ffff);
            path.push(element);
            walk_resource_directory(pe, root_offset, subdirectory, depth + 1, path, state);
            let _ = path.pop();
            if state.truncated {
                return;
            }
        } else {
            let data_entry_offset =
                root_offset.checked_add(usize::try_from(offset_to_data).unwrap_or(usize::MAX));
            let Some(data_entry_offset) = data_entry_offset else {
                state.truncated = true;
                continue;
            };
            let Some(data_header) = pe
                .bytes
                .get(data_entry_offset..data_entry_offset.saturating_add(16))
            else {
                state.truncated = true;
                continue;
            };
            if data_header.len() < 16 {
                state.truncated = true;
                continue;
            }
            let data_rva = u64::from(read_u32(data_header, 0).unwrap_or(0));
            let size = u64::from(read_u32(data_header, 4).unwrap_or(0));
            let code_page = read_u32(data_header, 8).unwrap_or(0);
            let data_file_offset = pe.offset_from_rva(data_rva);
            let mut sha256 = None;
            let mut hashed = false;
            if let Some(offset) = data_file_offset
                && let Ok(offset_usize) = usize::try_from(offset)
                && let Ok(size_usize) = usize::try_from(size)
                && state.hashed_bytes.saturating_add(size) <= MAX_RESOURCE_HASH_BYTES
                && let Some(end) = offset_usize.checked_add(size_usize)
                && end <= pe.bytes.len()
                && let Some(data) = pe.bytes.get(offset_usize..end)
            {
                sha256 = Some(sha256_hex(data));
                hashed = true;
                state.hashed_bytes = state.hashed_bytes.saturating_add(size);
            }
            let mut leaf_path = path.clone();
            leaf_path.push(element);
            state.leaves.push(PeResourceLeaf {
                path: leaf_path,
                data_rva,
                data_file_offset,
                size,
                code_page,
                sha256,
                hashed,
            });
        }
    }
}

fn summarize_resources(
    pe: &RawPe<'_>,
    diagnostics: &mut Vec<PeTriageDiagnostic>,
) -> Option<PeResourceSummary> {
    let directory = pe.directory(2)?;
    if directory.virtual_address == 0 {
        return None;
    }
    let directory_rva = u64::from(directory.virtual_address);
    let directory_size = u64::from(directory.size);
    let Some(root_offset) = pe
        .offset_from_rva(directory_rva)
        .and_then(|offset| usize::try_from(offset).ok())
    else {
        diagnostics.push(PeTriageDiagnostic {
            code: "pe_resource_directory_unmapped".to_string(),
            message: format!("resource directory at RVA {directory_rva:#x} could not be mapped"),
        });
        return Some(PeResourceSummary {
            directory_rva,
            directory_size,
            leaves: Vec::new(),
            visited_offsets: Vec::new(),
            cycle_offsets: Vec::new(),
            truncated: true,
            entries_visited: 0,
        });
    };
    let mut state = ResourceWalkState {
        visited: BTreeSet::new(),
        cycles: BTreeSet::new(),
        leaves: Vec::new(),
        entries_visited: 0,
        hashed_bytes: 0,
        truncated: false,
    };
    let mut path = Vec::new();
    walk_resource_directory(pe, root_offset, 0, 0, &mut path, &mut state);
    if state.truncated {
        diagnostics.push(PeTriageDiagnostic {
            code: "pe_resource_tree_truncated".to_string(),
            message: format!(
                "resource tree traversal stopped at {} entries and {} leaves",
                state.entries_visited,
                state.leaves.len()
            ),
        });
    }
    if !state.cycles.is_empty() {
        diagnostics.push(PeTriageDiagnostic {
            code: "pe_resource_cycle".to_string(),
            message: format!(
                "resource directory cycle detected at offset(s): {}",
                state
                    .cycles
                    .iter()
                    .map(|offset| format!("{offset:#x}"))
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        });
    }
    Some(PeResourceSummary {
        directory_rva,
        directory_size,
        leaves: state.leaves,
        visited_offsets: state.visited.into_iter().collect(),
        cycle_offsets: state.cycles.into_iter().collect(),
        truncated: state.truncated,
        entries_visited: state.entries_visited,
    })
}

fn section_entropy_values(
    pe: &RawPe<'_>,
    diagnostics: &mut Vec<PeTriageDiagnostic>,
) -> Vec<PeSectionEntropy> {
    let file_len = pe.bytes.len() as u64;
    let mut values = Vec::with_capacity(pe.sections.len());
    for section in &pe.sections {
        let raw_offset = u64::from(section.raw_offset);
        let raw_size = u64::from(section.raw_size);
        if raw_size == 0 {
            values.push(PeSectionEntropy {
                index: section.index,
                name: section.name.clone(),
                virtual_size: u64::from(section.virtual_size),
                raw_offset,
                raw_size,
                characteristics: section.characteristics,
                hashed_size: 0,
                sha256: None,
                entropy: Some(0.0),
                clamped_to_eof: false,
            });
            continue;
        }
        let declared_end = raw_offset.saturating_add(raw_size);
        let clamped = declared_end > file_len;
        if clamped {
            diagnostics.push(PeTriageDiagnostic {
                code: "pe_section_raw_range_clamped".to_string(),
                message: format!(
                    "section {} ({:?}) raw range {:#x}..{:#x} exceeds file length {:#x}; clamped to EOF",
                    section.index, section.name, raw_offset, declared_end, file_len
                ),
            });
        }
        let start = usize::try_from(raw_offset.min(file_len)).unwrap_or(usize::MAX);
        let end = usize::try_from(declared_end.min(file_len)).unwrap_or(usize::MAX);
        let data: &[u8] = if start <= end {
            pe.bytes.get(start..end).unwrap_or(&[])
        } else {
            &[]
        };
        values.push(PeSectionEntropy {
            index: section.index,
            name: section.name.clone(),
            virtual_size: u64::from(section.virtual_size),
            raw_offset,
            raw_size,
            characteristics: section.characteristics,
            hashed_size: data.len() as u64,
            sha256: (!data.is_empty()).then(|| sha256_hex(data)),
            entropy: Some(shannon_entropy(data)),
            clamped_to_eof: clamped,
        });
    }
    values
}

fn build_overlay(pe: &RawPe<'_>, security: Option<&PeSecurityDirectory>) -> Option<PeOverlay> {
    let start = overlay_data_start(pe)?;
    let start_usize = usize::try_from(start).ok()?;
    let data = pe.bytes.get(start_usize..)?;
    if data.is_empty() {
        return None;
    }
    let file_len = pe.bytes.len() as u64;
    let mut overlaps_security_directory = false;
    let mut accounted_by_security_directory = false;
    if let Some(security) = security
        && security.size > 0
        && security.file_offset < file_len
    {
        let security_end = security.file_offset.saturating_add(security.size);
        overlaps_security_directory = start < security_end && security.file_offset < file_len;
        accounted_by_security_directory = security.file_offset <= start && security_end >= file_len;
    }
    let classification = if accounted_by_security_directory {
        "security_directory"
    } else if overlaps_security_directory {
        "security_directory_overlap"
    } else {
        "unaccounted"
    };
    Some(PeOverlay {
        offset: start,
        size: data.len() as u64,
        sha256: sha256_hex(data),
        entropy: shannon_entropy(data),
        overlaps_security_directory,
        accounted_by_security_directory,
        classification: classification.to_string(),
    })
}

fn section_contains_rva(section: &RawSection, rva: u64) -> bool {
    let start = u64::from(section.virtual_address);
    let span = u64::from(section.virtual_size.max(section.raw_size));
    rva >= start && rva < start.saturating_add(span)
}

fn collect_anomalies(pe: &RawPe<'_>, diagnostics: &mut Vec<PeTriageDiagnostic>) -> Vec<PeAnomaly> {
    let mut anomalies = Vec::new();
    for section in &pe.sections {
        if section.is_writable() && section.is_executable() {
            anomalies.push(PeAnomaly {
                code: "wx_section".to_string(),
                message: format!(
                    "section {} ({:?}) has both IMAGE_SCN_MEM_WRITE and IMAGE_SCN_MEM_EXECUTE",
                    section.index, section.name
                ),
                file_offset: Some(section.header_offset as u64),
                section_index: Some(section.index),
                section_name: Some(section.name.clone()),
                value: Some(format!("{:#010x}", section.characteristics)),
            });
        }
    }

    if !pe.sections.is_empty() {
        let entry_rva = u64::from(pe.entry_rva);
        let in_executable = pe
            .sections
            .iter()
            .any(|section| section.is_executable() && section_contains_rva(section, entry_rva));
        if !in_executable {
            anomalies.push(PeAnomaly {
                code: "entrypoint_outside_executable_section".to_string(),
                message: format!(
                    "entry point RVA {entry_rva:#x} is not inside any executable section"
                ),
                file_offset: Some((pe.optional_offset + 16) as u64),
                section_index: None,
                section_name: None,
                value: Some(format!("{entry_rva:#x}")),
            });
        }
        if let Some(last) = pe.sections.last()
            && section_contains_rva(last, entry_rva)
        {
            anomalies.push(PeAnomaly {
                code: "entrypoint_in_last_section".to_string(),
                message: format!(
                    "entry point RVA {entry_rva:#x} lies in the last section table entry {} ({:?})",
                    last.index, last.name
                ),
                file_offset: Some((pe.optional_offset + 16) as u64),
                section_index: Some(last.index),
                section_name: Some(last.name.clone()),
                value: Some(format!("{entry_rva:#x}")),
            });
        }
    }

    if pe.timestamp == 0 || pe.timestamp > PE_FUTURE_TIMESTAMP_CUTOFF {
        anomalies.push(PeAnomaly {
            code: "timestamp_zero_or_future".to_string(),
            message: format!(
                "COFF TimeDateStamp {:#010x} is zero or later than the fixed cutoff {PE_FUTURE_TIMESTAMP_CUTOFF:#010x}",
                pe.timestamp
            ),
            file_offset: Some((pe.pe_offset + 8) as u64),
            section_index: None,
            section_name: None,
            value: Some(pe.timestamp.to_string()),
        });
    }

    if pe.checksum != 0
        && let Some(computed) = generate_pe_checksum(pe.bytes, pe.checksum_offset)
        && computed != pe.checksum
    {
        anomalies.push(PeAnomaly {
            code: "optional_checksum_mismatch".to_string(),
            message: format!(
                "stored optional-header checksum {:#010x} differs from computed {:#010x}",
                pe.checksum, computed
            ),
            file_offset: pe.checksum_offset.map(|offset| offset as u64),
            section_index: None,
            section_name: None,
            value: Some(format!(
                "stored={} computed={}",
                pe_checksum_hex(pe.checksum),
                pe_checksum_hex(computed)
            )),
        });
    }

    let mut overlap_count = 0_usize;
    'outer: for (first_index, first) in pe.sections.iter().enumerate() {
        if first.raw_size == 0 {
            continue;
        }
        let first_start = u64::from(first.raw_offset);
        let first_end = first_start.saturating_add(u64::from(first.raw_size));
        for second in pe.sections.iter().skip(first_index + 1) {
            if second.raw_size == 0 {
                continue;
            }
            let second_start = u64::from(second.raw_offset);
            let second_end = second_start.saturating_add(u64::from(second.raw_size));
            if first_start < second_end && second_start < first_end {
                if overlap_count >= 64 {
                    diagnostics.push(PeTriageDiagnostic {
                        code: "pe_overlapping_sections_truncated".to_string(),
                        message: "overlapping section anomaly list capped at 64 pairs".to_string(),
                    });
                    break 'outer;
                }
                overlap_count += 1;
                anomalies.push(PeAnomaly {
                    code: "overlapping_section_raw_ranges".to_string(),
                    message: format!(
                        "section {} ({:?}) raw range {first_start:#x}..{first_end:#x} overlaps section {} ({:?}) raw range {second_start:#x}..{second_end:#x}",
                        first.index, first.name, second.index, second.name
                    ),
                    file_offset: Some(first_start.max(second_start)),
                    section_index: Some(first.index),
                    section_name: Some(first.name.clone()),
                    value: Some(format!(
                        "section {} [{first_start:#x},{first_end:#x}) overlaps section {} [{second_start:#x},{second_end:#x})",
                        first.index, second.index
                    )),
                });
            }
        }
    }

    for section in &pe.sections {
        let present = section.name_present_bytes();
        let empty = present.is_empty();
        let non_ascii = present.iter().any(|byte| *byte >= 0x80);
        if empty || non_ascii {
            anomalies.push(PeAnomaly {
                code: "section_name_non_ascii_or_empty".to_string(),
                message: if empty {
                    format!("section {} has an empty name", section.index)
                } else {
                    format!("section {} name contains non-ASCII bytes", section.index)
                },
                file_offset: Some(section.header_offset as u64),
                section_index: Some(section.index),
                section_name: Some(section.name.clone()),
                value: Some(
                    present
                        .iter()
                        .map(|byte| format!("{byte:02x}"))
                        .collect::<Vec<_>>()
                        .join(" "),
                ),
            });
        }
    }

    anomalies
}

fn format_codeview_guid(bytes: &[u8]) -> Option<String> {
    let data1 = read_u32(bytes, 0)?;
    let data2 = read_u16(bytes, 4)?;
    let data3 = read_u16(bytes, 6)?;
    let tail = bytes.get(8..16)?;
    let mut output = format!("{data1:08x}-{data2:04x}-{data3:04x}-");
    for (index, byte) in tail.iter().enumerate() {
        if index == 2 {
            output.push('-');
        }
        let _ = write!(output, "{byte:02x}");
    }
    Some(output)
}

fn parse_codeview(payload: &[u8]) -> Option<PeCodeView> {
    if payload.starts_with(b"RSDS") {
        if payload.len() < 24 {
            return None;
        }
        let guid = format_codeview_guid(payload.get(4..20)?);
        let age = read_u32(payload, 20)?;
        let path_data = payload.get(24..)?;
        let bounded = path_data
            .get(..path_data.len().min(MAX_PDB_PATH_BYTES))
            .unwrap_or(path_data);
        let end = bounded
            .iter()
            .position(|byte| *byte == 0)
            .unwrap_or(bounded.len());
        let path = String::from_utf8_lossy(bounded.get(..end)?).into_owned();
        return Some(PeCodeView {
            signature: "RSDS".to_string(),
            guid,
            age,
            pdb_path: (!path.is_empty()).then_some(path),
        });
    }
    if payload.starts_with(b"NB10") {
        if payload.len() < 16 {
            return None;
        }
        let age = read_u32(payload, 12)?;
        let path_data = payload.get(16..)?;
        let bounded = path_data
            .get(..path_data.len().min(MAX_PDB_PATH_BYTES))
            .unwrap_or(path_data);
        let end = bounded
            .iter()
            .position(|byte| *byte == 0)
            .unwrap_or(bounded.len());
        let path = String::from_utf8_lossy(bounded.get(..end)?).into_owned();
        return Some(PeCodeView {
            signature: "NB10".to_string(),
            guid: None,
            age,
            pdb_path: (!path.is_empty()).then_some(path),
        });
    }
    None
}

fn parse_debug_directory(
    pe: &RawPe<'_>,
    diagnostics: &mut Vec<PeTriageDiagnostic>,
) -> Option<PeDebugDirectory> {
    let directory = pe.directory(6)?;
    if directory.virtual_address == 0 {
        return None;
    }
    let directory_rva = u64::from(directory.virtual_address);
    let directory_size = u64::from(directory.size);
    let mut summary = PeDebugDirectory {
        directory_rva,
        directory_size,
        entries: Vec::new(),
        truncated: false,
    };
    let declared_entries = usize::try_from(directory_size / 28).unwrap_or(usize::MAX);
    if declared_entries > MAX_DEBUG_ENTRIES {
        summary.truncated = true;
        diagnostics.push(PeTriageDiagnostic {
            code: "pe_debug_entries_truncated".to_string(),
            message: format!(
                "debug directory declares {declared_entries} entries; capped at {MAX_DEBUG_ENTRIES}"
            ),
        });
    }
    let entry_limit = declared_entries.min(MAX_DEBUG_ENTRIES);
    if declared_entries == 0 && directory_size > 0 {
        summary.truncated = true;
    }
    for index in 0..entry_limit {
        let Some(entry_rva) = directory_rva.checked_add((index as u64).saturating_mul(28)) else {
            summary.truncated = true;
            break;
        };
        let Some(entry_data) = pe.data_at_rva(entry_rva, 28) else {
            summary.truncated = true;
            break;
        };
        if entry_data.len() < 28 {
            summary.truncated = true;
            diagnostics.push(PeTriageDiagnostic {
                code: "pe_debug_directory_truncated".to_string(),
                message: format!("debug directory entry {index} is truncated"),
            });
            break;
        }
        let characteristics = read_u32(entry_data, 0).unwrap_or(0);
        let timestamp = read_u32(entry_data, 4).unwrap_or(0);
        let major_version = read_u16(entry_data, 8).unwrap_or(0);
        let minor_version = read_u16(entry_data, 10).unwrap_or(0);
        let debug_type = read_u32(entry_data, 12).unwrap_or(0);
        let size_of_data = read_u32(entry_data, 16).unwrap_or(0);
        let address_of_raw_data = read_u32(entry_data, 20).unwrap_or(0);
        let pointer_to_raw_data = read_u32(entry_data, 24).unwrap_or(0);
        let entry_file_offset = pe.offset_from_rva(entry_rva).unwrap_or(0);
        let pointer_offset = u64::from(pointer_to_raw_data);
        let payload_file_offset =
            if pointer_to_raw_data != 0 && pointer_offset < pe.bytes.len() as u64 {
                Some(pointer_offset)
            } else {
                pe.offset_from_rva(u64::from(address_of_raw_data))
            };
        let mut truncated = false;
        let code_view = if size_of_data > 0 {
            let bounded_size = usize::try_from(size_of_data)
                .unwrap_or(usize::MAX)
                .min(MAX_DEBUG_PAYLOAD_BYTES);
            if let Some(offset) = payload_file_offset
                && let Ok(start) = usize::try_from(offset)
            {
                let declared_end = start.saturating_add(bounded_size);
                if declared_end > pe.bytes.len() {
                    truncated = true;
                }
                let payload = pe.bytes.get(start..declared_end.min(pe.bytes.len()));
                payload.and_then(parse_codeview)
            } else {
                truncated = true;
                None
            }
        } else {
            None
        };
        if truncated {
            summary.truncated = true;
        }
        summary.entries.push(PeDebugEntry {
            index,
            entry_file_offset,
            characteristics,
            timestamp,
            major_version,
            minor_version,
            debug_type,
            size_of_data,
            address_of_raw_data,
            pointer_to_raw_data,
            payload_file_offset,
            code_view,
            truncated,
        });
    }
    Some(summary)
}

/// Checked raw PE data-directory access for indicator detection.
pub(crate) fn raw_data_directory(bytes: &[u8], index: usize) -> Option<(u32, u32)> {
    let pe = RawPe::new(bytes)?;
    let directory = pe.directory(index)?;
    (directory.virtual_address != 0 || directory.size != 0)
        .then_some((directory.virtual_address, directory.size))
}

/// Checked RVA slice access for indicator detection.
pub(crate) fn raw_rva_slice(bytes: &[u8], rva: u32, length: usize) -> Option<&[u8]> {
    let pe = RawPe::new(bytes)?;
    pe.data_at_rva(u64::from(rva), length)
}

/// Checked RVA-to-file-offset mapping for indicator detection.
pub(crate) fn raw_rva_offset(bytes: &[u8], rva: u32) -> Option<u64> {
    let pe = RawPe::new(bytes)?;
    pe.offset_from_rva(u64::from(rva))
}

fn pe_checksum_hex(value: u32) -> String {
    format!("{value:#010x}")
}

fn legacy_section_offset(pe: &RawPe<'_>, rva: u64) -> Option<u64> {
    for section in &pe.sections {
        let start = u64::from(section.virtual_address);
        let span = u64::from(section.virtual_size.max(section.raw_size));
        if rva >= start && rva < start.saturating_add(span) {
            let delta = rva - start;
            if delta < u64::from(section.raw_size) {
                return Some(u64::from(section.raw_offset).saturating_add(delta));
            }
            return None;
        }
    }
    None
}

/// Additional internal values needed to preserve existing corpus pivot semantics.
#[derive(Debug, Clone)]
pub(crate) struct PeTriageAnalysis {
    pub triage: PeTriage,
    pub imports: Vec<TriageImport>,
    pub section_raw_ranges: Vec<(u64, u64)>,
    pub legacy_overlay_sha256: Option<String>,
    pub legacy_resource_sha256: Option<String>,
}

fn analyze_pe_bytes_internal(bytes: &[u8]) -> Option<PeTriageAnalysis> {
    let pe = RawPe::new(bytes)?;
    let mut diagnostics = pe.diagnostics.clone();
    let rich_header = parse_rich_header(&pe);
    let imports = parse_imports(&pe, &mut diagnostics);
    let imphash = compute_imphash(&imports);
    let section_entropy = section_entropy_values(&pe, &mut diagnostics);
    let tls_callbacks = summarize_tls_callbacks(&pe, &mut diagnostics);
    let delay_imports = summarize_delay_imports(&pe, &mut diagnostics);
    let security_directory = summarize_security_directory(&pe);
    let resources = summarize_resources(&pe, &mut diagnostics);
    let debug = parse_debug_directory(&pe, &mut diagnostics);
    let overlay = build_overlay(&pe, security_directory.as_ref());
    let anomalies = collect_anomalies(&pe, &mut diagnostics);
    let full_file = shannon_entropy(bytes);
    let overlay_entropy = overlay.as_ref().map(|value| value.entropy);
    let triage = PeTriage {
        imphash,
        rich_header,
        entropy: PeEntropy {
            full_file,
            sections: section_entropy,
            overlay: overlay_entropy,
        },
        overlay,
        anomalies,
        tls_callbacks,
        delay_imports,
        security_directory,
        resources,
        debug,
        diagnostics,
    };

    let section_raw_ranges: Vec<(u64, u64)> = pe
        .sections
        .iter()
        .map(|section| (u64::from(section.raw_offset), u64::from(section.raw_size)))
        .collect();
    let file_len = bytes.len() as u64;
    let mut overlay_end = 0_u64;
    for &(raw_offset, raw_size) in &section_raw_ranges {
        if raw_size > 0
            && let Some(end) = raw_offset.checked_add(raw_size)
            && end <= file_len
        {
            overlay_end = overlay_end.max(end);
        }
    }
    let legacy_overlay_sha256 = if overlay_end > 0 && overlay_end < file_len {
        let start = usize::try_from(overlay_end).ok()?;
        bytes
            .get(start..)
            .filter(|data| !data.is_empty())
            .map(sha256_hex)
    } else {
        None
    };
    let legacy_resource_sha256 = pe.directory(2).and_then(|directory| {
        if directory.virtual_address == 0 || directory.size == 0 {
            return None;
        }
        let offset = legacy_section_offset(&pe, u64::from(directory.virtual_address))?;
        let start = usize::try_from(offset).ok()?;
        let size = usize::try_from(directory.size).ok()?;
        let end = start.checked_add(size)?;
        bytes.get(start..end).map(sha256_hex)
    });

    Some(PeTriageAnalysis {
        triage,
        imports,
        section_raw_ranges,
        legacy_overlay_sha256,
        legacy_resource_sha256,
    })
}

/// Run raw-byte PE triage. Returns `None` only when the input does not carry a
/// valid MZ header and PE signature; malformed but identifiable PEs still yield
/// partial triage.
pub fn triage_pe_bytes(bytes: &[u8]) -> Option<PeTriage> {
    analyze_pe_bytes_internal(bytes).map(|analysis| analysis.triage)
}

/// Alias for [`triage_pe_bytes`].
pub fn triage_pe(bytes: &[u8]) -> Option<PeTriage> {
    triage_pe_bytes(bytes)
}

pub(crate) fn analyze_pe_bytes(bytes: &[u8]) -> Option<PeTriageAnalysis> {
    analyze_pe_bytes_internal(bytes)
}

pub(crate) fn normalized_imports_from(imports: &[TriageImport]) -> Vec<String> {
    normalize_imports(imports)
}
