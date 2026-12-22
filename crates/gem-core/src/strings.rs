//! Bounded ASCII and UTF-16LE string extraction with file offsets.
//!
//! Scanning never allocates a string longer than the configured maximum. When
//! a run is cut, the entry is marked `truncated` and `byte_length` still
//! records the full run length so an analyst can re-read the source bytes.

use crate::model::{
    DEFAULT_MAX_STRING_LENGTH, DEFAULT_MAX_STRINGS, DEFAULT_MIN_STRING_LENGTH, ExtractedString,
    StringEncoding, StringExtraction,
};

/// Options for standalone string extraction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StringScanOptions {
    pub min_length: usize,
    pub max_length: usize,
    pub max_count: usize,
    pub scan_ascii: bool,
    pub scan_utf16le: bool,
}

impl Default for StringScanOptions {
    fn default() -> Self {
        Self {
            min_length: DEFAULT_MIN_STRING_LENGTH,
            max_length: DEFAULT_MAX_STRING_LENGTH,
            max_count: DEFAULT_MAX_STRINGS,
            scan_ascii: true,
            scan_utf16le: true,
        }
    }
}

impl StringScanOptions {
    fn validate(&self) -> Result<(), String> {
        if self.min_length == 0 {
            return Err("minimum string length must be at least 1".to_string());
        }
        if self.max_length < self.min_length {
            return Err(format!(
                "maximum string length ({}) must be >= minimum string length ({})",
                self.max_length, self.min_length
            ));
        }
        if self.max_count == 0 {
            return Err("maximum string count must be at least 1".to_string());
        }
        if !self.scan_ascii && !self.scan_utf16le {
            return Err("at least one string encoding must be enabled".to_string());
        }
        Ok(())
    }
}

/// Extract printable ASCII and UTF-16LE runs from raw bytes.
///
/// Entries are ordered by byte offset, then by encoding (ASCII before UTF-16LE).
pub fn extract_strings(
    bytes: &[u8],
    options: &StringScanOptions,
) -> Result<StringExtraction, String> {
    options.validate()?;

    let mut entries = Vec::new();
    let mut truncated = false;
    let full = |entries: &Vec<ExtractedString>| entries.len() >= options.max_count;

    if options.scan_ascii {
        let mut index = 0_usize;
        while index < bytes.len() {
            let Some(byte) = bytes.get(index).copied() else {
                break;
            };
            if !is_ascii_printable(byte) {
                index = index.saturating_add(1);
                continue;
            }

            let start = index;
            while bytes.get(index).copied().is_some_and(is_ascii_printable) {
                index = index.saturating_add(1);
            }
            let run_length = index.saturating_sub(start);
            if run_length < options.min_length {
                continue;
            }

            if full(&entries) {
                truncated = true;
                break;
            }

            let kept = run_length.min(options.max_length);
            let value_bytes = bytes.get(start..start.saturating_add(kept)).unwrap_or(&[]);
            entries.push(ExtractedString {
                offset: start as u64,
                encoding: StringEncoding::Ascii,
                byte_length: run_length as u64,
                truncated: run_length > kept,
                value: String::from_utf8_lossy(value_bytes).into_owned(),
            });
        }
    }

    if options.scan_utf16le && !truncated {
        let mut index = 0_usize;
        while index.saturating_add(1) < bytes.len() {
            let first = bytes.get(index).copied();
            let second = bytes.get(index.saturating_add(1)).copied();
            if !(first.is_some_and(is_ascii_printable) && second == Some(0)) {
                index = index.saturating_add(1);
                continue;
            }

            let start = index;
            let mut characters = 0_usize;
            while index.saturating_add(1) < bytes.len()
                && bytes.get(index).copied().is_some_and(is_ascii_printable)
                && bytes.get(index.saturating_add(1)).copied() == Some(0)
            {
                characters = characters.saturating_add(1);
                index = index.saturating_add(2);
            }

            if characters < options.min_length {
                // Advance one byte so that odd-aligned runs are still found.
                index = start.saturating_add(1);
                continue;
            }

            if full(&entries) {
                truncated = true;
                break;
            }

            let kept = characters.min(options.max_length);
            let value_bytes = bytes
                .get(start..start.saturating_add(kept.saturating_mul(2)))
                .unwrap_or(&[]);
            let value: String = value_bytes
                .chunks_exact(2)
                .filter_map(|pair| pair.first().copied())
                .map(char::from)
                .collect();

            entries.push(ExtractedString {
                offset: start as u64,
                encoding: StringEncoding::Utf16Le,
                byte_length: (characters * 2) as u64,
                truncated: characters > kept,
                value,
            });
        }
    }

    entries.sort_by_key(|entry| {
        let encoding_rank = match entry.encoding {
            StringEncoding::Ascii => 0,
            StringEncoding::Utf16Le => 1,
        };
        (entry.offset, encoding_rank)
    });

    let mut encodings = Vec::new();
    if options.scan_ascii {
        encodings.push(StringEncoding::Ascii);
    }
    if options.scan_utf16le {
        encodings.push(StringEncoding::Utf16Le);
    }

    Ok(StringExtraction {
        min_length: options.min_length,
        max_length: options.max_length,
        encodings,
        truncated,
        entries,
    })
}

fn is_ascii_printable(byte: u8) -> bool {
    (0x20..=0x7e).contains(&byte)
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

    fn options() -> StringScanOptions {
        StringScanOptions {
            min_length: 4,
            ..StringScanOptions::default()
        }
    }

    #[test]
    fn extracts_ascii_with_offsets() {
        let bytes = b"\x00\x01GEM_ASCII\x00\x02test\x00";
        let result = extract_strings(bytes, &options()).expect("valid options");
        assert_eq!(result.entries.len(), 2);
        assert_eq!(result.entries[0].value, "GEM_ASCII");
        assert_eq!(result.entries[0].offset, 2);
        assert_eq!(result.entries[0].encoding, StringEncoding::Ascii);
        assert_eq!(result.entries[1].value, "test");
        assert_eq!(result.entries[1].offset, 13);
    }

    #[test]
    fn extracts_utf16le_with_offsets() {
        let mut bytes = vec![0_u8, 0xAA];
        for character in "GEM_UTF16".chars() {
            bytes.push(character as u8);
            bytes.push(0);
        }
        bytes.push(0);
        let result = extract_strings(&bytes, &options()).expect("valid options");
        assert_eq!(result.entries.len(), 1);
        assert_eq!(result.entries[0].value, "GEM_UTF16");
        assert_eq!(result.entries[0].encoding, StringEncoding::Utf16Le);
        assert_eq!(result.entries[0].offset, 2);
        assert_eq!(result.entries[0].byte_length, 18);
    }

    #[test]
    fn respects_minimum_length() {
        let bytes = b"abc\x00abcd\x00";
        let result = extract_strings(bytes, &options()).expect("valid options");
        assert_eq!(result.entries.len(), 1);
        assert_eq!(result.entries[0].value, "abcd");
    }

    #[test]
    fn truncates_long_runs_but_keeps_full_length() {
        let bytes = b"AAAAAA";
        let custom = StringScanOptions {
            min_length: 2,
            max_length: 3,
            ..StringScanOptions::default()
        };
        let result = extract_strings(bytes, &custom).expect("valid options");
        assert_eq!(result.entries.len(), 1);
        assert_eq!(result.entries[0].value, "AAA");
        assert!(result.entries[0].truncated);
        assert_eq!(result.entries[0].byte_length, 6);
    }

    #[test]
    fn bounds_total_entries() {
        let bytes = b"aaaa\x00bbbb\x00cccc\x00";
        let custom = StringScanOptions {
            min_length: 4,
            max_count: 2,
            ..StringScanOptions::default()
        };
        let result = extract_strings(bytes, &custom).expect("valid options");
        assert_eq!(result.entries.len(), 2);
        assert!(result.truncated);
    }

    #[test]
    fn handles_arbitrary_bytes_deterministically() {
        let bytes: Vec<u8> = (0..=255_u8).cycle().take(16 * 1024).collect();
        let first = extract_strings(&bytes, &options()).expect("valid options");
        let second = extract_strings(&bytes, &options()).expect("valid options");
        assert_eq!(first, second);
        assert!(first.entries.iter().all(|entry| entry.value.len() >= 4));
    }

    #[test]
    fn bounds_large_inputs() {
        let mut bytes = vec![b'A'; 4 * 1024 * 1024];
        bytes.push(0);
        let custom = StringScanOptions {
            min_length: 4,
            max_length: 64,
            max_count: 10,
            scan_ascii: true,
            scan_utf16le: false,
        };
        let result = extract_strings(&bytes, &custom).expect("valid options");
        assert_eq!(result.entries.len(), 1);
        assert_eq!(result.entries[0].value.len(), 64);
        assert_eq!(result.entries[0].byte_length, 4 * 1024 * 1024);
        assert!(result.entries[0].truncated);
        assert!(!result.truncated);
    }

    #[test]
    fn rejects_invalid_options() {
        let custom = StringScanOptions {
            min_length: 0,
            ..StringScanOptions::default()
        };
        assert!(extract_strings(b"test", &custom).is_err());
    }
}
