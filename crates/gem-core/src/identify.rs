//! Conservative file-format identification based on documented magic values.
//!
//! Identification is intentionally separate from parsing. A file can be
//! identified as PE or ELF and still fail to parse; that distinction is
//! preserved in [`crate::InspectionReport`].

use crate::model::FileFormat;

const MZ_MAGIC: &[u8; 2] = b"MZ";
const PE_SIGNATURE: &[u8; 4] = b"PE\0\0";
const ELF_MAGIC: &[u8; 4] = b"\x7fELF";
const PE_POINTER_OFFSET: usize = 0x3c;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Identification {
    pub format: FileFormat,
    /// Human-readable explanation of unusual or ambiguous signatures.
    pub note: Option<String>,
}

impl Identification {
    fn new(format: FileFormat, note: Option<String>) -> Self {
        Self { format, note }
    }
}

/// Identify a file from its leading bytes without parsing it.
pub fn identify(bytes: &[u8]) -> Identification {
    if bytes.len() >= ELF_MAGIC.len() && bytes.starts_with(ELF_MAGIC) {
        return Identification::new(FileFormat::Elf, None);
    }

    if bytes.len() >= PE_POINTER_OFFSET + 4 && bytes.starts_with(MZ_MAGIC) {
        let pointer_bytes = bytes
            .get(PE_POINTER_OFFSET..PE_POINTER_OFFSET + 4)
            .and_then(|slice| <[u8; 4]>::try_from(slice).ok());
        let pe_pointer =
            pointer_bytes.map_or(usize::MAX, |value| u32::from_le_bytes(value) as usize);

        let signature_end = pe_pointer.checked_add(PE_SIGNATURE.len());
        if signature_end.is_some_and(|end| end <= bytes.len())
            && bytes
                .get(pe_pointer..pe_pointer.saturating_add(4))
                .is_some_and(|signature| signature == PE_SIGNATURE)
        {
            return Identification::new(FileFormat::Pe, None);
        }

        return Identification::new(
            FileFormat::Unknown,
            Some(format!(
                "MZ header present, but no PE signature at offset {pe_pointer:#x}"
            )),
        );
    }

    if bytes.is_empty() {
        return Identification::new(FileFormat::Unknown, Some("file is empty".to_string()));
    }

    Identification::new(FileFormat::Unknown, None)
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
    fn identifies_elf_magic() {
        let bytes = b"\x7fELF\x02\x01\x01";
        assert_eq!(identify(bytes).format, FileFormat::Elf);
    }

    #[test]
    fn identifies_minimal_pe_signature() {
        let mut bytes = vec![0_u8; 0x80];
        bytes[0..2].copy_from_slice(b"MZ");
        bytes[0x3c..0x40].copy_from_slice(&0x40_u32.to_le_bytes());
        bytes[0x40..0x44].copy_from_slice(b"PE\0\0");
        assert_eq!(identify(&bytes).format, FileFormat::Pe);
    }

    #[test]
    fn distinguishes_mz_only_from_pe() {
        let mut bytes = vec![0_u8; 0x80];
        bytes[0..2].copy_from_slice(b"MZ");
        bytes[0x3c..0x40].copy_from_slice(&0x40_u32.to_le_bytes());
        let identification = identify(&bytes);
        assert_eq!(identification.format, FileFormat::Unknown);
        assert!(identification.note.is_some());
    }

    #[test]
    fn rejects_out_of_bounds_pe_pointer() {
        let mut bytes = vec![0_u8; 0x80];
        bytes[0..2].copy_from_slice(b"MZ");
        bytes[0x3c..0x40].copy_from_slice(&u32::MAX.to_le_bytes());
        assert_eq!(identify(&bytes).format, FileFormat::Unknown);
    }

    #[test]
    fn unknown_bytes_are_not_guessed() {
        assert_eq!(identify(b"not an executable").format, FileFormat::Unknown);
    }
}
