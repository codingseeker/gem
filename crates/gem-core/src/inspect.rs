//! Inspection orchestration: read, identify, hash, parse, and extract strings.

use std::fs;
use std::io::Read;
use std::path::Path;

use crate::elf;
use crate::error::GemError;
use crate::hash::sha256_hex;
use crate::identify::identify;
use crate::model::{
    Diagnostic, FileFormat, INSPECTION_SCHEMA_VERSION, InspectionOptions, InspectionReport,
};
use crate::pe;
use crate::pe_triage::triage_pe_bytes;
use crate::strings::{StringScanOptions, extract_strings};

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

    Ok(InspectionReport {
        schema_version: INSPECTION_SCHEMA_VERSION,
        path: display_path.to_string(),
        size_bytes: bytes.len() as u64,
        sha256: sha256_hex(bytes),
        format: identification.format,
        architecture,
        pe: pe_info,
        pe_triage,
        elf: elf_info,
        strings,
        diagnostics,
    })
}

#[cfg(test)]
mod tests {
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
