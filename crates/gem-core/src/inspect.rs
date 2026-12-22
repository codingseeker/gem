//! Inspection orchestration: read, identify, hash, parse, and extract strings.

use std::fs;
use std::io::Read;
use std::path::Path;

use crate::elf;
use crate::elf_triage::triage_elf_bytes;
use crate::error::GemError;
use crate::hash::sha256_hex;
use crate::identify::identify;
use crate::indicators::detect_indicators;
use crate::model::{
    Diagnostic, ElfInfo, FileFormat, INSPECTION_SCHEMA_VERSION, InspectionOptions,
    InspectionReport, PeInfo, PeSection, TlshSection, TlshUnavailable,
};
use crate::pe;
use crate::pe_triage::{PeTriage, triage_pe_bytes};
use crate::strings::{StringScanOptions, extract_strings};
use crate::tlsh::{TlshError, tlsh_hash};

/// Inspect a file from disk.
///
/// The file is read into memory only after its metadata size passes the
/// configured limit. Reads are additionally capped so a file that grows during
/// the read cannot exceed the limit unnoticed.
pub fn inspect_file(
    path: impl AsRef<Path>,
    options: &InspectionOptions,
) -> Result<InspectionReport, GemError> {
    options.validate()?;

    let path = path.as_ref();
    let metadata = fs::metadata(path).map_err(|error| GemError::read(path, error))?;
    if !metadata.is_file() {
        return Err(GemError::NotAFile {
            path: path.display().to_string(),
        });
    }

    let file_size = metadata.len();
    if file_size > options.max_file_size {
        return Err(GemError::FileTooLarge {
            path: path.display().to_string(),
            size: file_size,
            limit: options.max_file_size,
        });
    }

    let file = fs::File::open(path).map_err(|error| GemError::read(path, error))?;
    let read_limit = options.max_file_size.saturating_add(1);
    let capacity = usize::try_from(file_size.min(read_limit).min(16 * 1024 * 1024)).unwrap_or(0);
    let mut bytes = Vec::with_capacity(capacity);
    file.take(read_limit)
        .read_to_end(&mut bytes)
        .map_err(|error| GemError::read(path, error))?;

    if bytes.len() as u64 > options.max_file_size {
        return Err(GemError::FileTooLarge {
            path: path.display().to_string(),
            size: bytes.len() as u64,
            limit: options.max_file_size,
        });
    }

    inspect_bytes(&bytes, &path.display().to_string(), options)
}

/// Inspect an in-memory buffer.
///
/// `display_path` is recorded verbatim in the report so callers can preserve
/// the name a sample was referenced by at intake.
pub fn inspect_bytes(
    bytes: &[u8],
    display_path: &str,
    options: &InspectionOptions,
) -> Result<InspectionReport, GemError> {
    options.validate()?;

    if bytes.len() as u64 > options.max_file_size {
        return Err(GemError::FileTooLarge {
            path: display_path.to_string(),
            size: bytes.len() as u64,
            limit: options.max_file_size,
        });
    }

    let mut diagnostics = Vec::new();
    let identification = identify(bytes);
    if let Some(ref note) = identification.note {
        diagnostics.push(Diagnostic::warning(note.clone()));
    }

    let mut pe_info = None;
    let mut pe_triage = None;
    let mut elf_info = None;
    let mut elf_triage = None;
    let mut architecture = None;

    match identification.format {
        FileFormat::Pe => {
            pe_triage = triage_pe_bytes(bytes);
            if let Some(triage) = &pe_triage {
                for diagnostic in &triage.diagnostics {
                    diagnostics.push(Diagnostic::warning(format!(
                        "PE triage [{}]: {}",
                        diagnostic.code, diagnostic.message
                    )));
                }
            }
            if let Some(inspection) = pe::inspect(bytes, &mut diagnostics) {
                architecture = Some(inspection.architecture);
                pe_info = Some(inspection.info);
            }
        }
        FileFormat::Elf => {
            elf_triage = triage_elf_bytes(bytes);
            if let Some(triage) = &elf_triage {
                for diagnostic in &triage.diagnostics {
                    diagnostics.push(Diagnostic::warning(format!(
                        "ELF triage [{}]: {}",
                        diagnostic.code, diagnostic.message
                    )));
                }
            }
            if let Some(inspection) = elf::inspect(bytes, &mut diagnostics) {
                architecture = Some(inspection.architecture);
                elf_info = Some(inspection.info);
            }
        }
        FileFormat::Unknown => {
            if identification.note.is_none() {
                diagnostics.push(Diagnostic::info(
                    "unrecognized file format; hash, size, and strings only",
                ));
            }
        }
    }

    let indicators = detect_indicators(
        bytes,
        identification.format,
        pe_triage.as_ref(),
        pe_info
            .as_ref()
            .map_or(0, |inspection| inspection.imports.len()),
    );
    let strings = if options.include_strings {
        let scan_options = StringScanOptions {
            min_length: options.min_string_length,
            max_length: options.max_string_length,
            max_count: options.max_strings,
            scan_ascii: options.scan_ascii,
            scan_utf16le: options.scan_utf16le,
        };
        Some(extract_strings(bytes, &scan_options).map_err(GemError::InvalidOptions)?)
    } else {
        None
    };

    let (file_tlsh, section_tlsh, tlsh_unavailable) = compute_tlsh_fields(
        bytes,
        identification.format,
        pe_triage.as_ref(),
        pe_info.as_ref(),
        elf_info.as_ref(),
    );

    Ok(InspectionReport {
        schema_version: INSPECTION_SCHEMA_VERSION,
        path: display_path.to_string(),
        size_bytes: bytes.len() as u64,
        sha256: sha256_hex(bytes),
        format: identification.format,
        architecture,
        pe: pe_info,
        pe_triage,
        indicators,
        elf: elf_info,
        elf_triage,
        file_tlsh,
        section_tlsh,
        tlsh_unavailable,
        strings,
        diagnostics,
    })
}

fn compute_tlsh_fields(
    bytes: &[u8],
    format: FileFormat,
    pe_triage: Option<&PeTriage>,
    pe_info: Option<&PeInfo>,
    elf_info: Option<&ElfInfo>,
) -> (Option<String>, Vec<TlshSection>, Vec<TlshUnavailable>) {
    let mut section_tlsh = Vec::new();
    let mut unavailable = Vec::new();

    let file_tlsh = match tlsh_hash(bytes) {
        Ok(digest) => Some(digest),
        Err(error) => {
            unavailable.push(unavailable_from_error("file", None, None, &error));
            None
        }
    };

    if format == FileFormat::Pe {
        if let Some(triage) = pe_triage {
            for section in &triage.entropy.sections {
                if section.characteristics & 0x2000_0000 == 0 {
                    continue;
                }
                let data = safe_range(bytes, section.raw_offset, section.raw_size);
                push_section_tlsh(
                    &mut section_tlsh,
                    &mut unavailable,
                    section.index,
                    &section.name,
                    section.raw_offset,
                    section.raw_size,
                    data,
                );
            }
        } else if let Some(pe) = pe_info {
            for (index, section) in pe.sections.iter().enumerate() {
                if !section_has_flag(section, "execute") {
                    continue;
                }
                let data = safe_range(bytes, section.raw_offset, section.raw_size);
                push_section_tlsh(
                    &mut section_tlsh,
                    &mut unavailable,
                    index,
                    &section.name,
                    section.raw_offset,
                    section.raw_size,
                    data,
                );
            }
        }
    } else if format == FileFormat::Elf
        && let Some(elf) = elf_info
    {
        for section in &elf.sections {
            // SHF_EXECINSTR
            if section.flags_raw & 0x4 == 0 {
                continue;
            }
            // SHT_NOBITS occupies no file bytes.
            let data = if section.section_type_raw == 8 {
                &[]
            } else {
                safe_range(bytes, section.offset, section.size)
            };
            push_section_tlsh(
                &mut section_tlsh,
                &mut unavailable,
                section.index,
                &section.name,
                section.offset,
                section.size,
                data,
            );
        }
    }

    (file_tlsh, section_tlsh, unavailable)
}

fn section_has_flag(section: &PeSection, flag: &str) -> bool {
    section.flags.iter().any(|value| value == flag)
}

fn push_section_tlsh(
    section_tlsh: &mut Vec<TlshSection>,
    unavailable: &mut Vec<TlshUnavailable>,
    index: usize,
    name: &str,
    raw_offset: u64,
    raw_size: u64,
    data: &[u8],
) {
    match tlsh_hash(data) {
        Ok(digest) => section_tlsh.push(TlshSection {
            index,
            name: name.to_string(),
            raw_offset,
            raw_size,
            tlsh: Some(digest),
            unavailable_reason: None,
        }),
        Err(error) => {
            let reason = error.reason_code().to_string();
            unavailable.push(unavailable_from_error(
                "section",
                Some(index),
                Some(name),
                &error,
            ));
            section_tlsh.push(TlshSection {
                index,
                name: name.to_string(),
                raw_offset,
                raw_size,
                tlsh: None,
                unavailable_reason: Some(reason),
            });
        }
    }
}

fn unavailable_from_error(
    scope: &str,
    section_index: Option<usize>,
    section_name: Option<&str>,
    error: &TlshError,
) -> TlshUnavailable {
    TlshUnavailable {
        scope: scope.to_string(),
        reason: error.reason_code().to_string(),
        message: error.to_string(),
        section_index,
        section_name: section_name.map(str::to_string),
    }
}

fn safe_range(bytes: &[u8], offset: u64, size: u64) -> &[u8] {
    let file_len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
    let start = offset.min(file_len);
    let end = offset.saturating_add(size).min(file_len);
    if start > end {
        return &[];
    }
    let Ok(start) = usize::try_from(start) else {
        return &[];
    };
    let Ok(end) = usize::try_from(end) else {
        return &[];
    };
    bytes.get(start..end).unwrap_or(&[])
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::panic,
        clippy::unwrap_used
    )]
    use super::*;

    #[test]
    fn unknown_input_still_hashes_and_extracts() {
        let report = inspect_bytes(
            b"harmless test bytes with MARKER",
            "memory",
            &InspectionOptions::default(),
        )
        .expect("inspection should succeed");
        assert_eq!(report.format, FileFormat::Unknown);
        assert_eq!(report.size_bytes, 31);
        assert_eq!(report.sha256.len(), 64);
        assert!(report.pe.is_none());
        assert!(report.elf.is_none());
        assert_eq!(report.strings.expect("strings enabled").entries.len(), 1);
        assert!(
            report
                .diagnostics
                .iter()
                .any(|diagnostic| { diagnostic.level == crate::model::DiagnosticLevel::Info })
        );
    }

    #[test]
    fn rejects_invalid_options() {
        let options = InspectionOptions {
            min_string_length: 0,
            ..InspectionOptions::default()
        };
        let result = inspect_bytes(b"test", "memory", &options);
        assert!(matches!(result, Err(GemError::InvalidOptions(_))));
    }

    #[test]
    fn enforces_memory_size_limit() {
        let options = InspectionOptions {
            max_file_size: 3,
            ..InspectionOptions::default()
        };
        let result = inspect_bytes(b"four", "memory", &options);
        assert!(matches!(result, Err(GemError::FileTooLarge { .. })));
    }
}
