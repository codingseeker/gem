//! Bounded, offline archive readers for local ZIP and 7z corpus intake.
//!
//! Archive members are streamed into bounded in-memory buffers and handed to a
//! visitor callback. Member names are treated strictly as display/provenance
//! labels: they are sanitized, never used as filesystem paths, and traversal or
//! special entries are rejected. No network access is performed.

use std::cell::RefCell;
use std::fmt;
use std::io::{Cursor, Read};

use serde::{Deserialize, Serialize};
use sevenz_rust2::{ArchiveEntry, ArchiveReader, Error as SevenZError, Password};
use zip::result::ZipError;
use zip::{ZipArchive, ZipReadOptions};

/// Default maximum nesting depth for archives (the top-level archive is depth 1).
pub const DEFAULT_MAX_ARCHIVE_DEPTH: u32 = 2;
/// Default maximum number of archive entries inspected across one import run.
pub const DEFAULT_MAX_ENTRIES: usize = 10_000;
/// Default maximum size of one archive member or loose corpus file (64 MiB).
pub const DEFAULT_MAX_ENTRY_SIZE: u64 = 64 * 1024 * 1024;
/// Default maximum total uncompressed bytes across one import run (2 GiB).
pub const DEFAULT_MAX_TOTAL_UNCOMPRESSED: u64 = 2 * 1024 * 1024 * 1024;
/// Default maximum uncompressed/compressed ratio for entries over 1 MiB.
pub const DEFAULT_MAX_COMPRESSION_RATIO: u64 = 100;
/// Compression ratio checks only apply to entries larger than this threshold.
pub const COMPRESSION_RATIO_THRESHOLD_BYTES: u64 = 1024 * 1024;
/// Conventional VX-Underground archive password, used only when explicitly enabled.
pub const VXUG_DEFAULT_PASSWORD: &str = "infected";

const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;

/// Supported archive containers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArchiveKind {
    Zip,
    SevenZ,
}

impl ArchiveKind {
    /// Detect a supported archive by magic bytes only.
    pub fn detect(bytes: &[u8]) -> Option<Self> {
        if bytes.starts_with(b"PK\x03\x04")
            || bytes.starts_with(b"PK\x05\x06")
            || bytes.starts_with(b"PK\x07\x08")
        {
            Some(Self::Zip)
        } else if bytes.starts_with(&[b'7', b'z', 0xBC, 0xAF, 0x27, 0x1C]) {
            Some(Self::SevenZ)
        } else {
            None
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Zip => "zip",
            Self::SevenZ => "7z",
        }
    }
}

/// Safety and resource bounds for archive traversal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArchiveOptions {
    pub max_archive_depth: u32,
    pub max_entries: usize,
    pub max_entry_size: u64,
    pub max_total_uncompressed: u64,
    pub max_compression_ratio: u64,
}

impl Default for ArchiveOptions {
    fn default() -> Self {
        Self {
            max_archive_depth: DEFAULT_MAX_ARCHIVE_DEPTH,
            max_entries: DEFAULT_MAX_ENTRIES,
            max_entry_size: DEFAULT_MAX_ENTRY_SIZE,
            max_total_uncompressed: DEFAULT_MAX_TOTAL_UNCOMPRESSED,
            max_compression_ratio: DEFAULT_MAX_COMPRESSION_RATIO,
        }
    }
}

impl ArchiveOptions {
    pub fn validate(&self) -> Result<(), String> {
        if self.max_archive_depth == 0 {
            return Err("maximum archive depth must be at least 1".to_string());
        }
        if self.max_entries == 0 {
            return Err("maximum archive entries must be at least 1".to_string());
        }
        if self.max_entry_size == 0 {
            return Err("maximum archive entry size must be at least 1 byte".to_string());
        }
        if self.max_total_uncompressed == 0 {
            return Err("maximum total uncompressed size must be at least 1 byte".to_string());
        }
        if self.max_compression_ratio == 0 {
            return Err("maximum compression ratio must be at least 1".to_string());
        }
        Ok(())
    }
}

/// Password candidates supplied explicitly by the operator.
///
/// Passwords are never printed in debug output, diagnostics, JSON, or errors.
#[derive(Clone, Default)]
pub struct ArchivePasswords {
    candidates: Vec<String>,
}

impl ArchivePasswords {
    /// Create a candidate list, preserving the first occurrence of each value.
    pub fn new(candidates: Vec<String>) -> Self {
        let mut deduplicated = Vec::new();
        for candidate in candidates {
            if !deduplicated.iter().any(|existing| existing == &candidate) {
                deduplicated.push(candidate);
            }
        }
        Self {
            candidates: deduplicated,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.candidates.is_empty()
    }

    pub fn len(&self) -> usize {
        self.candidates.len()
    }

    fn candidates(&self) -> &[String] {
        &self.candidates
    }
}

impl fmt::Debug for ArchivePasswords {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ArchivePasswords")
            .field("candidate_count", &self.candidates.len())
            .finish()
    }
}

/// Structured archive problem. Messages never include supplied passwords.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchiveDiagnostic {
    /// Display path of the archive being inspected.
    pub archive: String,
    /// Sanitized display member name, when the problem is member-specific.
    pub member: Option<String>,
    pub code: String,
    pub message: String,
}

impl ArchiveDiagnostic {
    fn new(archive: &str, member: Option<&str>, code: &str, message: impl Into<String>) -> Self {
        Self {
            archive: display_bounded(archive),
            member: member.map(display_bounded),
            code: code.to_string(),
            message: message.into(),
        }
    }
}

/// Shared traversal budget across nested archives in one import run.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ArchiveBudget {
    pub entries_seen: usize,
    pub total_uncompressed: u64,
}

/// One decompressed, safety-checked archive member.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArchiveMember {
    /// Sanitized slash-separated member path for display/provenance only.
    pub path: String,
    pub declared_size: u64,
    pub data: Vec<u8>,
}

/// Read one archive layer and invoke `emit` for each safe, bounded file member.
///
/// Returns `true` when the archive container was opened successfully (even if
/// individual entries were skipped with diagnostics). Nested archives are not
/// recursed here; the caller decides based on the member bytes and depth.
#[allow(clippy::too_many_arguments)]
pub fn read_archive(
    kind: ArchiveKind,
    archive_bytes: &[u8],
    archive_display: &str,
    options: &ArchiveOptions,
    passwords: &ArchivePasswords,
    budget: &RefCell<ArchiveBudget>,
    diagnostics: &mut Vec<ArchiveDiagnostic>,
    emit: &mut dyn FnMut(ArchiveMember),
) -> bool {
    match kind {
        ArchiveKind::Zip => read_zip(
            archive_bytes,
            archive_display,
            options,
            passwords,
            budget,
            diagnostics,
            emit,
        ),
        ArchiveKind::SevenZ => read_sevenz(
            archive_bytes,
            archive_display,
            options,
            passwords,
            budget,
            diagnostics,
            emit,
        ),
    }
}

fn read_zip(
    archive_bytes: &[u8],
    archive_display: &str,
    options: &ArchiveOptions,
    passwords: &ArchivePasswords,
    budget: &RefCell<ArchiveBudget>,
    diagnostics: &mut Vec<ArchiveDiagnostic>,
    emit: &mut dyn FnMut(ArchiveMember),
) -> bool {
    let mut archive = match ZipArchive::new(Cursor::new(archive_bytes)) {
        Ok(archive) => archive,
        Err(error) => {
            diagnostics.push(ArchiveDiagnostic::new(
                archive_display,
                None,
                "archive_open_failed",
                format!("could not open ZIP archive: {}", safe_error(&error)),
            ));
            return false;
        }
    };

    for index in 0..archive.len() {
        if budget.borrow().entries_seen >= options.max_entries {
            diagnostics.push(ArchiveDiagnostic::new(
                archive_display,
                None,
                "max_entries_exceeded",
                format!(
                    "archive entry limit {} reached; remaining entries were not inspected",
                    options.max_entries
                ),
            ));
            break;
        }
        {
            let mut guard = budget.borrow_mut();
            guard.entries_seen = guard.entries_seen.saturating_add(1);
        }

        let metadata = match archive.by_index_raw(index) {
            Ok(file) => EntryMetadata {
                raw_name: file.name().to_string(),
                is_directory: file.is_dir(),
                is_symlink: file.is_symlink(),
                unix_mode: file.unix_mode(),
                encrypted: file.encrypted(),
                size: file.size(),
                compressed_size: file.compressed_size(),
            },
            Err(error) => {
                diagnostics.push(ArchiveDiagnostic::new(
                    archive_display,
                    None,
                    "corrupt_entry",
                    format!("could not read ZIP entry metadata: {}", safe_error(&error)),
                ));
                continue;
            }
        };

        if metadata.is_directory {
            continue;
        }

        let path = match sanitize_member_path(&metadata.raw_name) {
            Ok(path) => path,
            Err(reason) => {
                diagnostics.push(ArchiveDiagnostic::new(
                    archive_display,
                    Some(&display_bounded(&metadata.raw_name)),
                    "unsafe_path",
                    format!("rejected archive member path: {reason}"),
                ));
                continue;
            }
        };

        if metadata.is_symlink || has_special_unix_mode(metadata.unix_mode) {
            diagnostics.push(ArchiveDiagnostic::new(
                archive_display,
                Some(&path),
                "symlink_or_special_entry",
                "rejected symbolic link or special archive entry",
            ));
            continue;
        }

        let entry_limit = check_entry_limits(&metadata, options, &budget.borrow());
        match entry_limit {
            EntryLimit::Ok => {}
            EntryLimit::Skip(code, message) => {
                diagnostics.push(ArchiveDiagnostic::new(
                    archive_display,
                    Some(&path),
                    code,
                    message,
                ));
                continue;
            }
            EntryLimit::StopArchive(code, message) => {
                diagnostics.push(ArchiveDiagnostic::new(
                    archive_display,
                    Some(&path),
                    code,
                    message,
                ));
                break;
            }
        }

        let remaining_total = options
            .max_total_uncompressed
            .saturating_sub(budget.borrow().total_uncompressed);
        let per_entry_limit = options.max_entry_size.min(remaining_total);
        let read_result = if metadata.encrypted {
            if passwords.is_empty() {
                diagnostics.push(ArchiveDiagnostic::new(
                    archive_display,
                    Some(&path),
                    "password_required",
                    "archive member is encrypted and no explicit password was supplied",
                ));
                continue;
            }
            read_encrypted_zip_member(&mut archive, index, passwords, per_entry_limit, &path)
        } else {
            match archive.by_index_with_options(index, ZipReadOptions::new()) {
                Ok(mut file) => {
                    read_bounded(&mut file, per_entry_limit).map_err(|failure| match failure {
                        BoundedReadError::TooLarge => ZipMemberFailure::TooLarge,
                        BoundedReadError::Io => ZipMemberFailure::ReadFailed,
                    })
                }
                Err(error) => Err(classify_zip_open_error(&error, metadata.encrypted)),
            }
        };

        let data = match read_result {
            Ok(data) => data,
            Err(failure) => {
                let (code, message) = failure.describe();
                diagnostics.push(ArchiveDiagnostic::new(
                    archive_display,
                    Some(&path),
                    code,
                    message,
                ));
                continue;
            }
        };

        let actual_limit = check_actual_limits(
            data.len(),
            metadata.compressed_size,
            options,
            &budget.borrow(),
        );
        if let Some((code, message)) = actual_limit {
            diagnostics.push(ArchiveDiagnostic::new(
                archive_display,
                Some(&path),
                code,
                message,
            ));
            if code == "max_total_uncompressed_exceeded" {
                break;
            }
            continue;
        }

        {
            let mut guard = budget.borrow_mut();
            guard.total_uncompressed = guard.total_uncompressed.saturating_add(data.len() as u64);
        }
        emit(ArchiveMember {
            path,
            declared_size: metadata.size,
            data,
        });
    }

    true
}

struct EntryMetadata {
    raw_name: String,
    is_directory: bool,
    is_symlink: bool,
    unix_mode: Option<u32>,
    encrypted: bool,
    size: u64,
    compressed_size: u64,
}

enum EntryLimit {
    Ok,
    Skip(&'static str, String),
    StopArchive(&'static str, String),
}

fn check_entry_limits(
    metadata: &EntryMetadata,
    options: &ArchiveOptions,
    budget: &ArchiveBudget,
) -> EntryLimit {
    if metadata.size > options.max_entry_size {
        return EntryLimit::Skip(
            "entry_too_large",
            format!(
                "archive member declares {} bytes, exceeding the per-entry limit of {} bytes",
                metadata.size, options.max_entry_size
            ),
        );
    }
    if exceeds_compression_ratio(
        metadata.size,
        metadata.compressed_size,
        options.max_compression_ratio,
    ) {
        return EntryLimit::Skip(
            "compression_ratio_exceeded",
            format!(
                "archive member declares {} bytes from {} compressed bytes, exceeding ratio limit {}:1",
                metadata.size, metadata.compressed_size, options.max_compression_ratio
            ),
        );
    }
    if budget.total_uncompressed.saturating_add(metadata.size) > options.max_total_uncompressed {
        return EntryLimit::StopArchive(
            "max_total_uncompressed_exceeded",
            format!(
                "archive member would exceed the total uncompressed limit of {} bytes",
                options.max_total_uncompressed
            ),
        );
    }
    EntryLimit::Ok
}

fn check_actual_limits(
    actual_size: usize,
    compressed_size: u64,
    options: &ArchiveOptions,
    budget: &ArchiveBudget,
) -> Option<(&'static str, String)> {
    let actual = actual_size as u64;
    if actual > options.max_entry_size {
        return Some((
            "entry_too_large",
            format!(
                "archive member expanded to {actual} bytes, exceeding the per-entry limit of {} bytes",
                options.max_entry_size
            ),
        ));
    }
    if exceeds_compression_ratio(actual, compressed_size, options.max_compression_ratio) {
        return Some((
            "compression_ratio_exceeded",
            format!(
                "archive member expanded to {actual} bytes from {compressed_size} compressed bytes, exceeding ratio limit {}:1",
                options.max_compression_ratio
            ),
        ));
    }
    if budget.total_uncompressed.saturating_add(actual) > options.max_total_uncompressed {
        return Some((
            "max_total_uncompressed_exceeded",
            format!(
                "archive member would exceed the total uncompressed limit of {} bytes",
                options.max_total_uncompressed
            ),
        ));
    }
    None
}

fn exceeds_compression_ratio(uncompressed: u64, compressed: u64, max_ratio: u64) -> bool {
    if uncompressed <= COMPRESSION_RATIO_THRESHOLD_BYTES {
        return false;
    }
    if compressed == 0 {
        return true;
    }
    uncompressed > compressed.saturating_mul(max_ratio)
}

fn has_special_unix_mode(mode: Option<u32>) -> bool {
    match mode {
        Some(mode) => {
            let file_type = mode & 0o170_000;
            file_type != 0 && file_type != 0o100_000
        }
        None => false,
    }
}

enum BoundedReadError {
    TooLarge,
    Io,
}

enum ZipMemberFailure {
    PasswordRequired,
    InvalidPassword,
    TooLarge,
    ReadFailed,
    Corrupt,
}

impl ZipMemberFailure {
    fn describe(&self) -> (&'static str, &'static str) {
        match self {
            Self::PasswordRequired => (
                "password_required",
                "archive member is encrypted and requires an explicit password",
            ),
            Self::InvalidPassword => (
                "invalid_password",
                "archive member could not be decrypted with the supplied password candidates",
            ),
            Self::TooLarge => (
                "entry_too_large",
                "archive member expanded beyond the per-entry size limit",
            ),
            Self::ReadFailed => (
                "corrupt_entry",
                "archive member could not be decompressed or failed its checksum",
            ),
            Self::Corrupt => ("corrupt_entry", "archive member metadata is invalid"),
        }
    }
}

fn read_encrypted_zip_member(
    archive: &mut ZipArchive<Cursor<&[u8]>>,
    index: usize,
    passwords: &ArchivePasswords,
    per_entry_limit: u64,
    _path: &str,
) -> Result<Vec<u8>, ZipMemberFailure> {
    let mut last_failure = ZipMemberFailure::InvalidPassword;
    for password in passwords.candidates() {
        match archive.by_index_decrypt(index, password.as_bytes()) {
            Ok(mut file) => match read_bounded(&mut file, per_entry_limit) {
                Ok(data) => return Ok(data),
                Err(BoundedReadError::TooLarge) => {
                    return Err(ZipMemberFailure::TooLarge);
                }
                Err(BoundedReadError::Io) => {
                    last_failure = ZipMemberFailure::InvalidPassword;
                }
            },
            Err(error) => {
                last_failure = classify_zip_open_error(&error, true);
                if matches!(last_failure, ZipMemberFailure::TooLarge) {
                    break;
                }
            }
        }
    }
    Err(last_failure)
}

fn classify_zip_open_error(error: &ZipError, encrypted: bool) -> ZipMemberFailure {
    match error {
        ZipError::UnsupportedArchive(message) if *message == ZipError::PASSWORD_REQUIRED => {
            ZipMemberFailure::PasswordRequired
        }
        ZipError::InvalidPassword => ZipMemberFailure::InvalidPassword,
        ZipError::Io(io_error)
            if encrypted && io_error.kind() == std::io::ErrorKind::InvalidInput =>
        {
            ZipMemberFailure::InvalidPassword
        }
        _ => ZipMemberFailure::Corrupt,
    }
}

fn read_bounded(reader: &mut dyn Read, limit: u64) -> Result<Vec<u8>, BoundedReadError> {
    let read_limit = limit.saturating_add(1);
    let capacity = usize::try_from(limit.min(16 * 1024)).unwrap_or(0);
    let mut data = Vec::with_capacity(capacity);
    reader
        .take(read_limit)
        .read_to_end(&mut data)
        .map_err(|_| BoundedReadError::Io)?;
    if data.len() as u64 > limit {
        return Err(BoundedReadError::TooLarge);
    }
    Ok(data)
}

fn read_sevenz(
    archive_bytes: &[u8],
    archive_display: &str,
    options: &ArchiveOptions,
    passwords: &ArchivePasswords,
    budget: &RefCell<ArchiveBudget>,
    diagnostics: &mut Vec<ArchiveDiagnostic>,
    emit: &mut dyn FnMut(ArchiveMember),
) -> bool {
    let candidates: Vec<Option<&str>> = if passwords.is_empty() {
        vec![None]
    } else {
        passwords
            .candidates()
            .iter()
            .map(|password| Some(password.as_str()))
            .collect()
    };

    let mut saw_password_failure = false;

    for (candidate_index, candidate) in candidates.iter().enumerate() {
        let has_more_candidates = candidate_index + 1 < candidates.len();
        let password = candidate
            .map(Password::from)
            .unwrap_or_else(Password::empty);
        let mut reader = match ArchiveReader::new(Cursor::new(archive_bytes), password) {
            Ok(reader) => reader,
            Err(error) => {
                if is_sevenz_password_error(&error) {
                    saw_password_failure = true;
                    if has_more_candidates {
                        continue;
                    }
                    break;
                }
                diagnostics.push(ArchiveDiagnostic::new(
                    archive_display,
                    None,
                    "archive_open_failed",
                    format!("could not open 7z archive: {}", safe_error(&error)),
                ));
                return false;
            }
        };

        let snapshot = {
            let guard = budget.borrow();
            (guard.entries_seen, guard.total_uncompressed)
        };
        let mut attempt_diagnostics = Vec::new();
        let mut state = SevenZState::default();
        let iteration = reader.for_each_entries(|entry, entry_reader| {
            process_sevenz_entry(
                entry,
                entry_reader,
                archive_display,
                options,
                budget,
                &mut attempt_diagnostics,
                emit,
                &mut state,
            )
        });

        match iteration {
            Ok(()) => {
                diagnostics.append(&mut attempt_diagnostics);
                return true;
            }
            Err(error) if is_sevenz_password_error(&error) => {
                saw_password_failure = true;
                if !state.emitted_any && has_more_candidates {
                    restore_budget(budget, snapshot);
                    continue;
                }
                diagnostics.append(&mut attempt_diagnostics);
                diagnostics.push(ArchiveDiagnostic::new(
                    archive_display,
                    None,
                    if passwords.is_empty() {
                        "password_required"
                    } else {
                        "invalid_password"
                    },
                    if passwords.is_empty() {
                        "7z archive is encrypted and no explicit password was supplied"
                    } else {
                        "7z archive content could not be decrypted with the supplied password candidates"
                    },
                ));
                return true;
            }
            Err(error) => {
                if attempt_diagnostics.is_empty() {
                    diagnostics.push(ArchiveDiagnostic::new(
                        archive_display,
                        state.current_member.as_deref(),
                        "corrupt_archive",
                        format!(
                            "7z archive could not be read safely: {}",
                            safe_error(&error)
                        ),
                    ));
                } else {
                    diagnostics.append(&mut attempt_diagnostics);
                }
                return true;
            }
        }
    }

    if saw_password_failure {
        diagnostics.push(ArchiveDiagnostic::new(
            archive_display,
            None,
            if passwords.is_empty() {
                "password_required"
            } else {
                "invalid_password"
            },
            if passwords.is_empty() {
                "7z archive is encrypted and no explicit password was supplied"
            } else {
                "7z archive could not be decrypted with the supplied password candidates"
            },
        ));
    }
    false
}

fn restore_budget(budget: &RefCell<ArchiveBudget>, snapshot: (usize, u64)) {
    let mut guard = budget.borrow_mut();
    guard.entries_seen = snapshot.0;
    guard.total_uncompressed = snapshot.1;
}

#[derive(Debug, Default)]
struct SevenZState {
    emitted_any: bool,
    stop: bool,
    current_member: Option<String>,
}

#[allow(clippy::too_many_arguments)]
fn process_sevenz_entry(
    entry: &ArchiveEntry,
    entry_reader: &mut dyn Read,
    archive_display: &str,
    options: &ArchiveOptions,
    budget: &RefCell<ArchiveBudget>,
    diagnostics: &mut Vec<ArchiveDiagnostic>,
    emit: &mut dyn FnMut(ArchiveMember),
    state: &mut SevenZState,
) -> Result<bool, SevenZError> {
    if state.stop {
        return Ok(false);
    }
    if budget.borrow().entries_seen >= options.max_entries {
        diagnostics.push(ArchiveDiagnostic::new(
            archive_display,
            None,
            "max_entries_exceeded",
            format!(
                "archive entry limit {} reached; remaining entries were not inspected",
                options.max_entries
            ),
        ));
        state.stop = true;
        return Ok(false);
    }
    {
        let mut guard = budget.borrow_mut();
        guard.entries_seen = guard.entries_seen.saturating_add(1);
    }

    if entry.is_directory {
        return Ok(true);
    }

    let has_payload = entry.has_stream && entry.size > 0;
    if entry.is_anti_item || is_special_sevenz_entry(entry) {
        diagnostics.push(ArchiveDiagnostic::new(
            archive_display,
            Some(&display_bounded(&entry.name)),
            "symlink_or_special_entry",
            "rejected symbolic link, reparse point, or special 7z entry",
        ));
        if has_payload {
            state.stop = true;
            return Ok(false);
        }
        return Ok(true);
    }

    let path = match sanitize_member_path(&entry.name) {
        Ok(path) => path,
        Err(reason) => {
            diagnostics.push(ArchiveDiagnostic::new(
                archive_display,
                Some(&display_bounded(&entry.name)),
                "unsafe_path",
                format!("rejected archive member path: {reason}"),
            ));
            if has_payload {
                state.stop = true;
                return Ok(false);
            }
            return Ok(true);
        }
    };
    state.current_member = Some(path.clone());

    if entry.size > options.max_entry_size {
        diagnostics.push(ArchiveDiagnostic::new(
            archive_display,
            Some(&path),
            "entry_too_large",
            format!(
                "archive member declares {} bytes, exceeding the per-entry limit of {} bytes",
                entry.size, options.max_entry_size
            ),
        ));
        if has_payload {
            state.stop = true;
            return Ok(false);
        }
        return Ok(true);
    }

    if exceeds_compression_ratio(
        entry.size,
        entry.compressed_size,
        options.max_compression_ratio,
    ) {
        diagnostics.push(ArchiveDiagnostic::new(
            archive_display,
            Some(&path),
            "compression_ratio_exceeded",
            format!(
                "archive member declares {} bytes from {} compressed bytes, exceeding ratio limit {}:1",
                entry.size, entry.compressed_size, options.max_compression_ratio
            ),
        ));
        if has_payload {
            state.stop = true;
            return Ok(false);
        }
        return Ok(true);
    }

    let remaining_total = options
        .max_total_uncompressed
        .saturating_sub(budget.borrow().total_uncompressed);
    if entry.size > remaining_total {
        diagnostics.push(ArchiveDiagnostic::new(
            archive_display,
            Some(&path),
            "max_total_uncompressed_exceeded",
            format!(
                "archive member would exceed the total uncompressed limit of {} bytes",
                options.max_total_uncompressed
            ),
        ));
        state.stop = true;
        return Ok(false);
    }

    let per_entry_limit = options.max_entry_size.min(remaining_total);
    let mut data = Vec::new();
    let limit = per_entry_limit.saturating_add(1);
    match entry_reader.take(limit).read_to_end(&mut data) {
        Ok(_) => {}
        Err(error) => {
            diagnostics.push(ArchiveDiagnostic::new(
                archive_display,
                Some(&path),
                "corrupt_entry",
                format!(
                    "archive member could not be decompressed or failed its checksum: {}",
                    safe_error(&error)
                ),
            ));
            state.stop = true;
            return Err(error.into());
        }
    }
    if data.len() as u64 > per_entry_limit {
        diagnostics.push(ArchiveDiagnostic::new(
            archive_display,
            Some(&path),
            "entry_too_large",
            "archive member expanded beyond the configured size limit",
        ));
        state.stop = true;
        return Ok(false);
    }

    let actual_limit =
        check_actual_limits(data.len(), entry.compressed_size, options, &budget.borrow());
    if let Some((code, message)) = actual_limit {
        diagnostics.push(ArchiveDiagnostic::new(
            archive_display,
            Some(&path),
            code,
            message,
        ));
        if code == "max_total_uncompressed_exceeded" {
            state.stop = true;
            return Ok(false);
        }
        return Ok(true);
    }

    {
        let mut guard = budget.borrow_mut();
        guard.total_uncompressed = guard.total_uncompressed.saturating_add(data.len() as u64);
    }
    emit(ArchiveMember {
        path,
        declared_size: entry.size,
        data,
    });
    state.emitted_any = true;
    Ok(true)
}

fn is_special_sevenz_entry(entry: &ArchiveEntry) -> bool {
    let attributes = entry.windows_attributes;
    if attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return true;
    }
    let unix_mode = (attributes >> 16) & 0o170_000;
    unix_mode != 0 && unix_mode != 0o100_000
}

fn is_sevenz_password_error(error: &SevenZError) -> bool {
    matches!(
        error,
        SevenZError::PasswordRequired | SevenZError::MaybeBadPassword(_)
    )
}

/// Validate and normalize an archive member path for display/provenance only.
///
/// Control characters are stripped, backslashes are normalized to `/`, and
/// absolute paths, drive/colon components, and `..` traversal are rejected.
pub fn sanitize_member_path(raw: &str) -> Result<String, &'static str> {
    let cleaned: String = raw
        .chars()
        .filter(|character| !character.is_control())
        .map(|character| if character == '\\' { '/' } else { character })
        .collect();
    if cleaned.is_empty() {
        return Err("path is empty");
    }
    if cleaned.starts_with('/') {
        return Err("absolute paths are not allowed");
    }
    let mut components = Vec::new();
    for component in cleaned.split('/') {
        if component.is_empty() || component == "." {
            continue;
        }
        if component == ".." {
            return Err("parent directory traversal is not allowed");
        }
        if component.contains(':') {
            return Err("drive letters and colon components are not allowed");
        }
        components.push(component);
    }
    if components.is_empty() {
        return Err("path has no usable components");
    }
    Ok(components.join("/"))
}

fn display_bounded(value: &str) -> String {
    let cleaned: String = value
        .chars()
        .filter(|character| !character.is_control())
        .collect();
    const MAX_CHARS: usize = 512;
    if cleaned.chars().count() <= MAX_CHARS {
        cleaned
    } else {
        let mut truncated: String = cleaned.chars().take(MAX_CHARS).collect();
        truncated.push_str("...");
        truncated
    }
}

fn safe_error(error: &dyn fmt::Display) -> String {
    let text = error.to_string();
    // Library errors do not contain supplied passwords, but keep messages
    // bounded and single-line for deterministic diagnostics.
    let single_line: String = text
        .chars()
        .map(|character| {
            if character.is_control() {
                ' '
            } else {
                character
            }
        })
        .collect();
    display_bounded(single_line.trim())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitizes_member_paths_and_rejects_traversal() {
        assert_eq!(
            sanitize_member_path("dir\\sub/\u{0007}file.exe").as_deref(),
            Ok("dir/sub/file.exe")
        );
        assert!(sanitize_member_path("../evil.exe").is_err());
        assert!(sanitize_member_path("dir/../../evil.exe").is_err());
        assert!(sanitize_member_path("/etc/passwd").is_err());
        assert!(sanitize_member_path("C:/Windows/evil.exe").is_err());
        assert!(sanitize_member_path(".").is_err());
    }

    #[test]
    fn detects_archive_magic() {
        assert_eq!(
            ArchiveKind::detect(b"PK\x03\x04rest"),
            Some(ArchiveKind::Zip)
        );
        assert_eq!(
            ArchiveKind::detect(&[b'7', b'z', 0xBC, 0xAF, 0x27, 0x1C, 0, 4]),
            Some(ArchiveKind::SevenZ)
        );
        assert_eq!(ArchiveKind::detect(b"MZrest"), None);
    }

    #[test]
    fn debug_output_never_contains_password_values() {
        let passwords = ArchivePasswords::new(vec!["infected".to_string()]);
        let debug = format!("{passwords:?}");
        assert!(!debug.contains("infected"));
        assert!(debug.contains("candidate_count"));
    }

    #[test]
    fn ratio_limit_applies_only_above_threshold() {
        assert!(!exceeds_compression_ratio(
            COMPRESSION_RATIO_THRESHOLD_BYTES,
            1,
            DEFAULT_MAX_COMPRESSION_RATIO
        ));
        assert!(exceeds_compression_ratio(
            COMPRESSION_RATIO_THRESHOLD_BYTES + 1,
            1,
            DEFAULT_MAX_COMPRESSION_RATIO
        ));
        assert!(!exceeds_compression_ratio(
            2 * 1024 * 1024,
            64 * 1024,
            DEFAULT_MAX_COMPRESSION_RATIO
        ));
    }
}
