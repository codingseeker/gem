//! Versioned, serializable inspection data model.
//!
//! Field ordering is stable and arrays preserve on-disk or table ordering so
//! that JSON output is deterministic for a given input and option set.

use serde::{Deserialize, Serialize};

use crate::error::GemError;

/// Version of the inspection report JSON schema.
pub const INSPECTION_SCHEMA_VERSION: u32 = 1;

/// Default upper bound for a single inspection input (512 MiB).
pub const DEFAULT_MAX_FILE_SIZE: u64 = 512 * 1024 * 1024;

/// Default minimum extracted string length, in characters.
pub const DEFAULT_MIN_STRING_LENGTH: usize = 4;

/// Default maximum length of one extracted string, in characters.
pub const DEFAULT_MAX_STRING_LENGTH: usize = 4096;

/// Default maximum number of extracted strings across all encodings.
pub const DEFAULT_MAX_STRINGS: usize = 100_000;

/// Upper bound applied to sections, segments, imports, exports, and symbols in
/// one report. Exceeding it produces a truncation diagnostic.
pub const MAX_REPORT_ENTRIES: usize = 100_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FileFormat {
    Pe,
    Elf,
    Unknown,
}

impl FileFormat {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pe => "pe",
            Self::Elf => "elf",
            Self::Unknown => "unknown",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Endianness {
    Little,
    Big,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Architecture {
    /// Canonical lowercase architecture name, e.g. `x86_64`, `arm64`, `unknown`.
    pub name: String,
    pub bits: Option<u8>,
    pub endianness: Option<Endianness>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiagnosticLevel {
    Info,
    Warning,
    Error,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Diagnostic {
    pub level: DiagnosticLevel,
    pub message: String,
}

impl Diagnostic {
    pub(crate) fn info(message: impl Into<String>) -> Self {
        Self {
            level: DiagnosticLevel::Info,
            message: message.into(),
        }
    }

    pub(crate) fn warning(message: impl Into<String>) -> Self {
        Self {
            level: DiagnosticLevel::Warning,
            message: message.into(),
        }
    }

    pub(crate) fn error(message: impl Into<String>) -> Self {
        Self {
            level: DiagnosticLevel::Error,
            message: message.into(),
        }
    }
}

/// Location of a binary's entry point.
///
/// `rva` is populated for PE images; `virtual_address` is populated for both
/// formats. `file_offset` and `section` are present only when the address can
/// be mapped back into the file.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EntryPoint {
    pub rva: Option<u64>,
    pub virtual_address: Option<u64>,
    pub file_offset: Option<u64>,
    pub section: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeSection {
    pub name: String,
    pub virtual_address: u64,
    pub virtual_size: u64,
    pub raw_offset: u64,
    pub raw_size: u64,
    pub characteristics_raw: u32,
    pub flags: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeImport {
    pub library: String,
    pub name: String,
    pub ordinal: u16,
    /// True when the import is resolved by ordinal rather than by name.
    pub by_ordinal: bool,
    /// Relative virtual address of this entry in the import address table.
    pub iat_rva: u64,
    pub iat_file_offset: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeExport {
    pub name: Option<String>,
    pub rva: u64,
    pub file_offset: Option<u64>,
    pub size: u64,
    /// Forwarder target such as `NTDLL.RtlAllocateHeap`, when present.
    pub forwarder: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeSymbol {
    pub name: String,
    pub value: u32,
    pub section_number: i16,
    pub symbol_type: u16,
    pub storage_class: u8,
    /// Section name resolved from `section_number`, when possible.
    pub section: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeInfo {
    pub machine: String,
    pub machine_raw: u16,
    pub is_64_bit: bool,
    pub is_dll: bool,
    pub characteristics_raw: u16,
    pub characteristics: Vec<String>,
    pub timestamp: u32,
    pub subsystem: String,
    pub subsystem_raw: u16,
    pub dll_characteristics_raw: u16,
    pub dll_characteristics: Vec<String>,
    pub image_base: u64,
    pub size_of_image: u32,
    pub export_name: Option<String>,
    pub entry_point: EntryPoint,
    pub libraries: Vec<String>,
    pub sections: Vec<PeSection>,
    pub imports: Vec<PeImport>,
    pub exports: Vec<PeExport>,
    pub symbols: Vec<PeSymbol>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ElfSection {
    pub index: usize,
    pub name: String,
    pub section_type: String,
    pub section_type_raw: u32,
    pub flags_raw: u64,
    pub flags: Vec<String>,
    pub address: u64,
    pub offset: u64,
    pub size: u64,
    pub entry_size: u64,
    pub link: u32,
    pub info: u32,
    pub alignment: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ElfSegment {
    pub index: usize,
    pub segment_type: String,
    pub segment_type_raw: u32,
    pub flags_raw: u32,
    pub flags: Vec<String>,
    pub file_offset: u64,
    pub file_size: u64,
    pub virtual_address: u64,
    pub physical_address: u64,
    pub memory_size: u64,
    pub alignment: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SymbolTable {
    Dynamic,
    Static,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ElfSymbol {
    pub name: String,
    pub value: u64,
    pub size: u64,
    pub symbol_type: String,
    pub binding: String,
    pub visibility: String,
    pub section_index: usize,
    pub section: Option<String>,
    pub table: SymbolTable,
    pub is_import: bool,
    pub is_export: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ElfInfo {
    pub class: String,
    pub endianness: Endianness,
    pub os_abi: String,
    pub os_abi_raw: u8,
    pub abi_version: u8,
    pub object_type: String,
    pub object_type_raw: u16,
    pub machine: String,
    pub machine_raw: u16,
    pub flags_raw: u32,
    pub entry_point: EntryPoint,
    pub interpreter: Option<String>,
    pub soname: Option<String>,
    pub libraries: Vec<String>,
    pub sections: Vec<ElfSection>,
    pub segments: Vec<ElfSegment>,
    pub imports: Vec<ElfSymbol>,
    pub exports: Vec<ElfSymbol>,
    pub symbols: Vec<ElfSymbol>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum StringEncoding {
    #[serde(rename = "ascii")]
    Ascii,
    #[serde(rename = "utf16le")]
    Utf16Le,
}

impl StringEncoding {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ascii => "ascii",
            Self::Utf16Le => "utf16le",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtractedString {
    /// Byte offset of the first character in the file.
    pub offset: u64,
    pub encoding: StringEncoding,
    /// Number of bytes covered by the extracted run.
    pub byte_length: u64,
    /// True when the run was cut at the configured maximum length.
    pub truncated: bool,
    pub value: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StringExtraction {
    pub min_length: usize,
    pub max_length: usize,
    pub encodings: Vec<StringEncoding>,
    pub truncated: bool,
    pub entries: Vec<ExtractedString>,
}

/// One executable section's TLSH digest state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TlshSection {
    pub index: usize,
    pub name: String,
    pub raw_offset: u64,
    pub raw_size: u64,
    pub tlsh: Option<String>,
    pub unavailable_reason: Option<String>,
}

/// Structured reason a TLSH digest could not be produced.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TlshUnavailable {
    /// Either `file` or `section`.
    pub scope: String,
    /// Stable reason code such as `input_too_small`.
    pub reason: String,
    pub message: String,
    pub section_index: Option<usize>,
    pub section_name: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct InspectionReport {
    pub schema_version: u32,
    /// Path exactly as supplied by the caller.
    pub path: String,
    pub size_bytes: u64,
    /// Lowercase hexadecimal SHA-256 of the complete file.
    pub sha256: String,
    pub format: FileFormat,
    pub architecture: Option<Architecture>,
    pub pe: Option<PeInfo>,
    /// Raw-byte PE triage; populated for identifiable PE inputs even when the
    /// full parser rejects the image.
    pub pe_triage: Option<crate::pe_triage::PeTriage>,
    /// Evidence-backed toolchain/packer indicators (never verdicts).
    pub indicators: Vec<crate::indicators::Indicator>,
    pub elf: Option<ElfInfo>,
    /// Raw-byte ELF triage; populated for identifiable ELF inputs even when the
    /// full parser rejects the image.
    pub elf_triage: Option<crate::elf_triage::ElfTriage>,
    /// Standard T1 TLSH digest of the complete file, when available.
    pub file_tlsh: Option<String>,
    /// TLSH digests for executable raw sections (PE `IMAGE_SCN_MEM_EXECUTE`,
    /// ELF `SHF_EXECINSTR`).
    pub section_tlsh: Vec<TlshSection>,
    /// Structured reasons any requested TLSH digest was unavailable.
    pub tlsh_unavailable: Vec<TlshUnavailable>,
    pub strings: Option<StringExtraction>,
    pub diagnostics: Vec<Diagnostic>,
}

/// Controls inspection behavior. Use [`Default`] and override what is needed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InspectionOptions {
    pub include_strings: bool,
    pub min_string_length: usize,
    pub max_string_length: usize,
    pub max_strings: usize,
    pub scan_ascii: bool,
    pub scan_utf16le: bool,
    pub max_file_size: u64,
}

impl Default for InspectionOptions {
    fn default() -> Self {
        Self {
            include_strings: true,
            min_string_length: DEFAULT_MIN_STRING_LENGTH,
            max_string_length: DEFAULT_MAX_STRING_LENGTH,
            max_strings: DEFAULT_MAX_STRINGS,
            scan_ascii: true,
            scan_utf16le: true,
            max_file_size: DEFAULT_MAX_FILE_SIZE,
        }
    }
}

impl InspectionOptions {
    pub fn validate(&self) -> Result<(), GemError> {
        if self.min_string_length == 0 {
            return Err(GemError::InvalidOptions(
                "minimum string length must be at least 1".to_string(),
            ));
        }
        if self.max_string_length < self.min_string_length {
            return Err(GemError::InvalidOptions(format!(
                "maximum string length ({}) must be >= minimum string length ({})",
                self.max_string_length, self.min_string_length
            )));
        }
        if self.max_strings == 0 {
            return Err(GemError::InvalidOptions(
                "maximum string count must be at least 1".to_string(),
            ));
        }
        if !self.scan_ascii && !self.scan_utf16le {
            return Err(GemError::InvalidOptions(
                "at least one string encoding must be enabled".to_string(),
            ));
        }
        if self.max_file_size == 0 {
            return Err(GemError::InvalidOptions(
                "maximum file size must be at least 1 byte".to_string(),
            ));
        }
        Ok(())
    }
}
