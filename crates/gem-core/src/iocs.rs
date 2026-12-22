//! Deterministic candidate IOC extraction from ASCII and UTF-16LE strings.
//!
//! Extracted values are candidate indicators only: they are not attributed to
//! any actor, campaign, or verdict. Duplicate values are consolidated with
//! sorted file offsets and bounded occurrence caps.

use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv6Addr;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::model::{ExtractedString, StringEncoding};
use crate::strings::{StringScanOptions, extract_strings};

/// Schema version for standalone IOC extraction reports.
pub const IOC_SCHEMA_VERSION: u32 = 1;
/// Default maximum number of unique IOC entries retained.
pub const DEFAULT_MAX_IOCS: usize = 1024;
/// Maximum byte length retained for any single IOC value.
pub const MAX_IOC_VALUE_BYTES: usize = 512;
/// Maximum offsets retained per unique IOC entry.
pub const MAX_IOC_OFFSETS_PER_ENTRY: usize = 256;

/// One consolidated candidate IOC with sorted occurrence offsets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IocEntry {
    pub category: String,
    pub value: String,
    pub count: usize,
    pub offsets: Vec<u64>,
    pub encodings: Vec<String>,
    pub offsets_truncated: bool,
}

/// Deterministic IOC extraction result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IocReport {
    pub schema_version: u32,
    pub max_iocs: usize,
    pub total_entries: usize,
    pub total_occurrences: usize,
    pub truncated: bool,
    pub counts: BTreeMap<String, usize>,
    pub entries: Vec<IocEntry>,
}

struct Accumulator {
    offsets: BTreeSet<u64>,
    encodings: BTreeSet<String>,
    count: usize,
    offsets_truncated: bool,
}

fn is_token_delimiter(byte: u8) -> bool {
    byte.is_ascii_whitespace()
        || !(0x21..0x7f).contains(&byte)
        || matches!(
            byte,
            b'"' | b'\''
                | b'<'
                | b'>'
                | b'('
                | b')'
                | b'['
                | b']'
                | b'{'
                | b'}'
                | b','
                | b';'
                | b'|'
        )
}

fn entry_file_offset(entry: &ExtractedString, byte_index: usize) -> Option<u64> {
    match entry.encoding {
        StringEncoding::Ascii => u64::try_from(byte_index)
            .ok()
            .and_then(|offset| entry.offset.checked_add(offset)),
        StringEncoding::Utf16Le => {
            let prefix = entry.value.get(..byte_index)?;
            let units: usize = prefix.chars().map(char::len_utf16).sum();
            u64::try_from(units)
                .ok()
                .and_then(|units| units.checked_mul(2))
                .and_then(|offset| entry.offset.checked_add(offset))
        }
    }
}

fn is_valid_ipv4(token: &str) -> bool {
    let mut parts = token.split('.');
    let mut count = 0;
    for part in &mut parts {
        count += 1;
        if count > 4 || part.is_empty() || part.len() > 3 {
            return false;
        }
        if part.len() > 1 && part.starts_with('0') {
            return false;
        }
        if !part.bytes().all(|byte| byte.is_ascii_digit()) {
            return false;
        }
        let Ok(value) = part.parse::<u16>() else {
            return false;
        };
        if value > 255 {
            return false;
        }
    }
    count == 4
}

fn parse_ipv6(token: &str) -> Option<String> {
    if token.matches(':').count() < 2
        || !token
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() || matches!(byte, b':' | b'.'))
    {
        return None;
    }
    Ipv6Addr::from_str(token)
        .ok()
        .map(|address| address.to_string())
}

fn is_domain(token: &str) -> Option<String> {
    if token.len() < 4 || token.len() > 253 || !token.contains('.') {
        return None;
    }
    let lowered = token.to_ascii_lowercase();
    let labels: Vec<&str> = lowered.split('.').collect();
    if labels.len() < 2 {
        return None;
    }
    for label in &labels {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        {
            return None;
        }
    }
    let tld = labels.last()?;
    if tld.len() < 2 || tld.len() > 24 || !tld.bytes().all(|byte| byte.is_ascii_alphabetic()) {
        return None;
    }
    if matches!(
        *tld,
        "dll"
            | "exe"
            | "sys"
            | "ocx"
            | "bin"
            | "dat"
            | "txt"
            | "json"
            | "xml"
            | "pdb"
            | "so"
            | "o"
            | "csv"
            | "log"
            | "ini"
            | "cfg"
            | "inf"
            | "htm"
            | "html"
            | "js"
            | "css"
            | "png"
            | "jpg"
            | "pdf"
            | "md"
            | "rs"
            | "py"
            | "c"
            | "h"
    ) {
        return None;
    }
    Some(lowered)
}

fn valid_registry_prefix(token: &str) -> bool {
    let upper = token.to_ascii_uppercase();
    for prefix in [
        "HKLM\\",
        "HKCU\\",
        "HKCR\\",
        "HKU\\",
        "HKCC\\",
        "HKEY_LOCAL_MACHINE\\",
        "HKEY_CURRENT_USER\\",
        "HKEY_CLASSES_ROOT\\",
        "HKEY_USERS\\",
        "HKEY_CURRENT_CONFIG\\",
    ] {
        if let Some(rest) = upper.strip_prefix(prefix) {
            return !rest.is_empty()
                && token.len() <= MAX_IOC_VALUE_BYTES
                && token
                    .bytes()
                    .all(|byte| byte.is_ascii_graphic() && !matches!(byte, b'<' | b'>' | b'"'));
        }
    }
    false
}

fn is_pdb_path(token: &str) -> bool {
    (token.contains('\\') || token.contains('/'))
        && token.len() <= MAX_IOC_VALUE_BYTES
        && token
            .get(token.len().saturating_sub(4)..)
            .is_some_and(|suffix| suffix.eq_ignore_ascii_case(".pdb"))
}

fn is_windows_path(token: &str) -> bool {
    if token.len() < 4 || token.len() > MAX_IOC_VALUE_BYTES {
        return false;
    }
    let bytes = token.as_bytes();
    let has_drive = bytes.len() >= 3
        && bytes.first().is_some_and(u8::is_ascii_alphabetic)
        && bytes.get(1) == Some(&b':')
        && matches!(bytes.get(2), Some(b'\\' | b'/'));
    let has_unc = token.starts_with("\\\\") && token.len() > 3;
    let has_env = token.starts_with('%')
        && token
            .get(1..)
            .and_then(|rest| rest.find('%').map(|end| (rest, end)))
            .is_some_and(|(rest, end)| {
                end > 0 && rest_has_separator(rest.get(end.saturating_add(1)..).unwrap_or(""))
            });
    has_drive || has_unc || has_env
}

fn rest_has_separator(rest: &str) -> bool {
    rest.starts_with('\\') || rest.starts_with('/')
}

fn is_unix_path(token: &str) -> bool {
    if token.len() < 4
        || token.len() > MAX_IOC_VALUE_BYTES
        || !token.starts_with('/')
        || token.starts_with("//")
        || token.ends_with('/')
    {
        return false;
    }
    let rest = token.get(1..).unwrap_or("");
    if rest.matches('/').count() < 1 {
        return false;
    }
    token.bytes().all(|byte| {
        byte.is_ascii_alphanumeric()
            || matches!(byte, b'/' | b'.' | b'_' | b'-' | b'~' | b'+' | b'@')
    })
}

fn is_url(token: &str) -> bool {
    let lower = token.to_ascii_lowercase();
    if !(lower.starts_with("http://") || lower.starts_with("https://")) {
        return false;
    }
    let Some((scheme, rest)) = token.split_once("://") else {
        return false;
    };
    if scheme.is_empty() || rest.is_empty() || token.len() > MAX_IOC_VALUE_BYTES {
        return false;
    }
    let host = rest
        .split(['/', '?', '#'])
        .next()
        .unwrap_or("")
        .split('@')
        .next_back()
        .unwrap_or("");
    if host.is_empty() {
        return false;
    }
    // Host may include a numeric port; strip it before domain/IP checks.
    let host_without_port = if host.starts_with('[') {
        host.split(']').next().unwrap_or("").trim_start_matches('[')
    } else {
        host.split(':').next().unwrap_or(host)
    };
    is_valid_ipv4(host_without_port)
        || parse_ipv6(host_without_port).is_some()
        || is_domain(host_without_port).is_some()
}

fn is_mutex_candidate(token: &str) -> bool {
    if token.len() < 5 || token.len() > MAX_IOC_VALUE_BYTES {
        return false;
    }
    let lower = token.to_ascii_lowercase();
    lower.starts_with("global\\")
        || lower.starts_with("local\\")
        || (lower.contains("mutex") && token.len() <= 256)
}

#[allow(clippy::too_many_arguments)]
fn add_occurrence(
    map: &mut BTreeMap<(String, String), Accumulator>,
    counts: &mut BTreeMap<String, usize>,
    max_iocs: usize,
    truncated: &mut bool,
    category: &str,
    value: &str,
    offset: Option<u64>,
    encoding: &str,
) {
    if value.is_empty() || value.len() > MAX_IOC_VALUE_BYTES {
        return;
    }
    let key = (category.to_string(), value.to_string());
    if !map.contains_key(&key) {
        if map.len() >= max_iocs {
            *truncated = true;
            return;
        }
        counts
            .entry(category.to_string())
            .and_modify(|count| *count = count.saturating_add(1))
            .or_insert(1);
    }
    let accumulator = map.entry(key).or_insert_with(|| Accumulator {
        offsets: BTreeSet::new(),
        encodings: BTreeSet::new(),
        count: 0,
        offsets_truncated: false,
    });
    accumulator.count = accumulator.count.saturating_add(1);
    accumulator.encodings.insert(encoding.to_string());
    if let Some(offset) = offset {
        if accumulator.offsets.len() >= MAX_IOC_OFFSETS_PER_ENTRY {
            if !accumulator.offsets.contains(&offset) {
                accumulator.offsets_truncated = true;
            }
        } else {
            accumulator.offsets.insert(offset);
        }
    }
}

fn classify_token(
    map: &mut BTreeMap<(String, String), Accumulator>,
    counts: &mut BTreeMap<String, usize>,
    max_iocs: usize,
    truncated: &mut bool,
    token: &str,
    offset: Option<u64>,
    encoding: &str,
) {
    let token = token.trim_matches('.');
    if token.len() < 3 {
        return;
    }

    if is_url(token) {
        add_occurrence(
            map, counts, max_iocs, truncated, "url", token, offset, encoding,
        );
        if let Some((_, rest)) = token.split_once("://") {
            let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
            let host = authority.split('@').next_back().unwrap_or("");
            let host_only = if host.starts_with('[') {
                host.split(']').next().unwrap_or("").trim_start_matches('[')
            } else {
                host.split(':').next().unwrap_or(host)
            };
            classify_host(
                map, counts, max_iocs, truncated, host_only, offset, encoding,
            );
        }
        return;
    }

    if is_pdb_path(token) {
        add_occurrence(
            map, counts, max_iocs, truncated, "pdb_path", token, offset, encoding,
        );
        return;
    }
    if valid_registry_prefix(token) {
        add_occurrence(
            map,
            counts,
            max_iocs,
            truncated,
            "registry_key",
            token,
            offset,
            encoding,
        );
        return;
    }
    if is_windows_path(token) {
        add_occurrence(
            map,
            counts,
            max_iocs,
            truncated,
            "windows_path",
            token,
            offset,
            encoding,
        );
        return;
    }
    if is_unix_path(token) {
        add_occurrence(
            map,
            counts,
            max_iocs,
            truncated,
            "unix_path",
            token,
            offset,
            encoding,
        );
        return;
    }
    if is_mutex_candidate(token) {
        add_occurrence(
            map,
            counts,
            max_iocs,
            truncated,
            "mutex_candidate",
            token,
            offset,
            encoding,
        );
    }
    classify_host(map, counts, max_iocs, truncated, token, offset, encoding);
}

fn classify_host(
    map: &mut BTreeMap<(String, String), Accumulator>,
    counts: &mut BTreeMap<String, usize>,
    max_iocs: usize,
    truncated: &mut bool,
    token: &str,
    offset: Option<u64>,
    encoding: &str,
) {
    if is_valid_ipv4(token) {
        add_occurrence(
            map, counts, max_iocs, truncated, "ipv4", token, offset, encoding,
        );
        return;
    }
    if let Some(address) = parse_ipv6(token) {
        add_occurrence(
            map, counts, max_iocs, truncated, "ipv6", &address, offset, encoding,
        );
        return;
    }
    if let Some(domain) = is_domain(token) {
        add_occurrence(
            map, counts, max_iocs, truncated, "domain", &domain, offset, encoding,
        );
    }
}

/// Extract candidate IOCs from already-extracted strings.
pub fn extract_iocs_from_strings(strings: &[ExtractedString], max_iocs: usize) -> IocReport {
    let cap = max_iocs.max(1);
    let mut map: BTreeMap<(String, String), Accumulator> = BTreeMap::new();
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut truncated = false;

    for entry in strings {
        let bytes = entry.value.as_bytes();
        let mut index = 0_usize;
        while index < bytes.len() {
            let Some(&byte) = bytes.get(index) else {
                break;
            };
            if is_token_delimiter(byte) {
                index = index.saturating_add(1);
                continue;
            }
            let start = index;
            while index < bytes.len()
                && bytes
                    .get(index)
                    .is_some_and(|byte| !is_token_delimiter(*byte))
            {
                index = index.saturating_add(1);
            }
            let Some(token) = entry.value.get(start..index) else {
                continue;
            };
            let offset = entry_file_offset(entry, start);
            classify_token(
                &mut map,
                &mut counts,
                cap,
                &mut truncated,
                token,
                offset,
                entry.encoding.as_str(),
            );
        }
    }

    let mut total_occurrences = 0_usize;
    let entries: Vec<IocEntry> = map
        .into_iter()
        .map(|((category, value), accumulator)| {
            total_occurrences = total_occurrences.saturating_add(accumulator.count);
            IocEntry {
                category,
                value,
                count: accumulator.count,
                offsets: accumulator.offsets.into_iter().collect(),
                encodings: accumulator.encodings.into_iter().collect(),
                offsets_truncated: accumulator.offsets_truncated,
            }
        })
        .collect();

    IocReport {
        schema_version: IOC_SCHEMA_VERSION,
        max_iocs: cap,
        total_entries: entries.len(),
        total_occurrences,
        truncated,
        counts,
        entries,
    }
}

/// Extract candidate IOCs directly from file bytes using bounded string scan.
pub fn extract_iocs(bytes: &[u8], max_iocs: usize) -> IocReport {
    let scan_options = StringScanOptions::default();
    match extract_strings(bytes, &scan_options) {
        Ok(strings) => extract_iocs_from_strings(&strings.entries, max_iocs),
        Err(_) => IocReport {
            schema_version: IOC_SCHEMA_VERSION,
            max_iocs: max_iocs.max(1),
            total_entries: 0,
            total_occurrences: 0,
            truncated: true,
            counts: BTreeMap::new(),
            entries: Vec::new(),
        },
    }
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

    fn string_at(offset: u64, value: &str, encoding: StringEncoding) -> ExtractedString {
        ExtractedString {
            offset,
            encoding,
            byte_length: value.len() as u64,
            truncated: false,
            value: value.to_string(),
        }
    }

    #[test]
    fn classifies_and_consolidates_candidate_iocs() {
        let strings = vec![
            string_at(
                0x100,
                "connect http://example.invalid/c2 to 198.51.100.42",
                StringEncoding::Ascii,
            ),
            string_at(
                0x200,
                "HKLM\\Software\\TestKey and C:\\work\\gem.pdb and /usr/bin/tool",
                StringEncoding::Ascii,
            ),
            string_at(0x300, "203.0.113.7", StringEncoding::Utf16Le),
            string_at(0x400, "again 203.0.113.7", StringEncoding::Ascii),
        ];
        let report = extract_iocs_from_strings(&strings, DEFAULT_MAX_IOCS);
        assert_eq!(report.entries.len(), 7);
        let url = report
            .entries
            .iter()
            .find(|entry| entry.category == "url")
            .and_then(|entry| entry.value.strip_prefix("http://"));
        assert_eq!(url, Some("example.invalid/c2"));
        assert!(
            report
                .entries
                .iter()
                .any(|entry| { entry.category == "domain" && entry.value == "example.invalid" })
        );
        assert!(
            report
                .entries
                .iter()
                .any(|entry| { entry.category == "ipv4" && entry.value == "198.51.100.42" })
        );
        assert!(report.entries.iter().any(|entry| {
            entry.category == "registry_key" && entry.value == "HKLM\\Software\\TestKey"
        }));
        assert!(
            report.entries.iter().any(|entry| {
                entry.category == "pdb_path" && entry.value == "C:\\work\\gem.pdb"
            })
        );
        assert!(
            report
                .entries
                .iter()
                .any(|entry| { entry.category == "unix_path" && entry.value == "/usr/bin/tool" })
        );
        let ipv4 = report
            .entries
            .iter()
            .find(|entry| entry.category == "ipv4" && entry.value == "203.0.113.7");
        let ipv4 = match ipv4 {
            Some(entry) => entry,
            None => panic!("expected ipv4 entry"),
        };
        assert_eq!(ipv4.count, 2);
        assert_eq!(ipv4.offsets, vec![0x300, 0x406]);
        assert_eq!(ipv4.encodings, vec!["ascii", "utf16le"]);
    }

    #[test]
    fn rejects_noise_and_invalid_octets() {
        let strings = vec![
            string_at(
                0,
                "version 10.0.19041 and 999.1.1.1 and kernel32.dll",
                StringEncoding::Ascii,
            ),
            string_at(0x40, "\\\\server\\share\\file.txt", StringEncoding::Ascii),
        ];
        let report = extract_iocs_from_strings(&strings, DEFAULT_MAX_IOCS);
        assert!(!report.entries.iter().any(|entry| entry.category == "ipv4"));
        assert!(
            report
                .entries
                .iter()
                .any(|entry| entry.category == "windows_path")
        );
    }
}
