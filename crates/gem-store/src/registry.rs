//! SQLite-backed sample registry with content-addressed file storage.
//!
//! Opening a registry creates the data directory, the `samples/` subtree, the
//! database, and applies the initial schema when needed. All SQL is
//! parameterized and all storage paths are derived from validated digests.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use gem_core::{Endianness, InspectionOptions};
use rusqlite::{Connection, OpenFlags, OptionalExtension, Row, params};

use crate::error::StoreError;
use crate::model::{ImportOutcome, ImportStatus, SampleRecord, Verification};
use crate::paths::{
    SAMPLES_DIR, check_directory, ensure_directory, resolve_storage_path, storage_relative_string,
    validate_sha256,
};

/// Database filename under the data root.
pub const DATABASE_FILENAME: &str = "registry.sqlite3";

/// Schema version stored in SQLite's `user_version` pragma.
pub const DB_SCHEMA_VERSION: i64 = 6;

const SCHEMA_V4: &str = "
CREATE INDEX idx_observations_sample_custom_type ON observations(sample_sha256, custom_type);
CREATE INDEX idx_observations_analysis_custom_type ON observations(analysis_id, custom_type);
";

const SCHEMA_V5: &str = "
CREATE INDEX idx_observations_type_normalized ON observations(observation_type, normalized_value);
CREATE INDEX idx_observations_custom_normalized ON observations(custom_type, normalized_value);
CREATE INDEX idx_corpus_provenance_collection_label ON corpus_provenance(collection, folder_label);
";

const SCHEMA_V6: &str = "
CREATE TABLE IF NOT EXISTS sample_tags (
    sample_sha256 TEXT NOT NULL REFERENCES samples(sha256) ON DELETE CASCADE,
    tag           TEXT NOT NULL CHECK (length(trim(tag)) > 0),
    created_at_unix INTEGER NOT NULL CHECK (created_at_unix >= 0),
    PRIMARY KEY (sample_sha256, tag)
) STRICT;

CREATE INDEX IF NOT EXISTS idx_sample_tags_tag ON sample_tags(tag, sample_sha256);

CREATE TABLE IF NOT EXISTS sample_notes (
    note_id       INTEGER PRIMARY KEY AUTOINCREMENT,
    sample_sha256 TEXT NOT NULL REFERENCES samples(sha256) ON DELETE CASCADE,
    body          TEXT NOT NULL CHECK (length(trim(body)) > 0),
    created_at_unix INTEGER NOT NULL CHECK (created_at_unix >= 0)
) STRICT;

CREATE INDEX IF NOT EXISTS idx_sample_notes_sample ON sample_notes(sample_sha256, note_id);

CREATE TABLE IF NOT EXISTS cases (
    case_id      TEXT PRIMARY KEY NOT NULL CHECK (length(trim(case_id)) > 0),
    title        TEXT NOT NULL CHECK (length(trim(title)) > 0),
    created_at_unix INTEGER NOT NULL CHECK (created_at_unix >= 0)
) STRICT;

CREATE TABLE IF NOT EXISTS case_samples (
    case_id      TEXT NOT NULL REFERENCES cases(case_id) ON DELETE CASCADE,
    sample_sha256 TEXT NOT NULL REFERENCES samples(sha256) ON DELETE CASCADE,
    added_at_unix INTEGER NOT NULL CHECK (added_at_unix >= 0),
    PRIMARY KEY (case_id, sample_sha256)
) STRICT;

CREATE INDEX IF NOT EXISTS idx_case_samples_sample ON case_samples(sample_sha256, case_id);
";

const SCHEMA_V1: &str = "
CREATE TABLE samples (
    sha256           TEXT PRIMARY KEY NOT NULL CHECK (length(sha256) = 64),
    size_bytes       INTEGER NOT NULL CHECK (size_bytes >= 0),
    format           TEXT NOT NULL CHECK (format IN ('pe', 'elf', 'unknown')),
    architecture     TEXT,
    bits             INTEGER CHECK (bits IS NULL OR (bits BETWEEN 1 AND 128)),
    endianness       TEXT CHECK (endianness IS NULL OR endianness IN ('little', 'big')),
    storage_path     TEXT NOT NULL UNIQUE,
    original_path    TEXT,
    imported_at_unix INTEGER NOT NULL CHECK (imported_at_unix >= 0)
) STRICT;
";

const SELECT_COLUMNS: &str = "SELECT sha256, size_bytes, format, architecture, bits, \
     endianness, storage_path, original_path, imported_at_unix FROM samples";

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// A local sample registry.
#[derive(Debug)]
pub struct Registry {
    pub(crate) root: PathBuf,
    pub(crate) connection: Connection,
}

impl Registry {
    /// Open or initialize a registry rooted at `root`.
    ///
    /// The directory is created when missing. Symbolic links are rejected for
    /// the data root and the `samples/` subtree so imports cannot be redirected
    /// outside the intended location.
    pub fn open(root: impl AsRef<Path>) -> Result<Self, StoreError> {
        let requested = root.as_ref();
        ensure_directory(requested)?;
        let root =
            fs::canonicalize(requested).map_err(|error| StoreError::read(requested, error))?;
        ensure_directory(&root.join(SAMPLES_DIR))?;

        let database_path = root.join(DATABASE_FILENAME);
        let mut connection =
            Connection::open(&database_path).map_err(|source| StoreError::OpenDatabase {
                path: database_path.display().to_string(),
                source,
            })?;

        connection.execute_batch(
            "PRAGMA foreign_keys = ON;
             PRAGMA journal_mode = WAL;
             PRAGMA synchronous = FULL;
             PRAGMA busy_timeout = 5000;",
        )?;
        migrate(&mut connection)?;

        Ok(Self { root, connection })
    }

    /// Open an existing registry without creating directories, database files,
    /// or modifying schema. Returns `Ok(None)` when the data root or database is
    /// absent so callers can perform optional read-only correlation.
    pub fn open_read_only(root: impl AsRef<Path>) -> Result<Option<Self>, StoreError> {
        let requested = root.as_ref();
        if !check_directory(requested)? {
            return Ok(None);
        }
        let root =
            fs::canonicalize(requested).map_err(|error| StoreError::read(requested, error))?;
        let database_path = root.join(DATABASE_FILENAME);
        match fs::symlink_metadata(&database_path) {
            Ok(metadata) => {
                if metadata.file_type().is_symlink() || !metadata.is_file() {
                    return Err(StoreError::InvalidStoragePath {
                        path: database_path.display().to_string(),
                        detail: "registry database must be a regular file".to_string(),
                    });
                }
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(StoreError::read(&database_path, error)),
        }
        let connection = Connection::open_with_flags(
            &database_path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .map_err(|source| StoreError::OpenDatabase {
            path: database_path.display().to_string(),
            source,
        })?;
        connection.execute_batch(
            "PRAGMA foreign_keys = ON;
             PRAGMA busy_timeout = 5000;",
        )?;
        let version: i64 = connection.pragma_query_value(None, "user_version", |row| row.get(0))?;
        if version > DB_SCHEMA_VERSION {
            return Err(StoreError::SchemaVersion {
                found: version,
                supported: DB_SCHEMA_VERSION,
            });
        }
        if version == 0 {
            return Ok(None);
        }
        Ok(Some(Self { root, connection }))
    }

    /// Absolute, canonical data root.
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Begin a batched write chunk. Callers must commit or roll back.
    ///
    /// This reduces per-sample autocommit overhead for bulk imports while
    /// keeping CAS blob writes on disk before the DB transaction commits.
    pub fn begin_chunk_transaction(&mut self) -> Result<(), StoreError> {
        self.connection.execute_batch("BEGIN IMMEDIATE;")?;
        Ok(())
    }

    /// Commit the active batched write chunk.
    pub fn commit_chunk_transaction(&mut self) -> Result<(), StoreError> {
        self.connection.execute_batch("COMMIT;")?;
        Ok(())
    }

    /// Roll back the active batched write chunk (best-effort).
    pub fn rollback_chunk_transaction(&mut self) {
        let _ = self.connection.execute_batch("ROLLBACK;");
    }

    pub(crate) fn in_external_transaction(&self) -> bool {
        !self.connection.is_autocommit()
    }

    /// Import a file, storing its bytes under the digest-derived path.
    ///
    /// The source is read once; the same buffer is used for inspection, hashing
    /// and storage, so the recorded metadata always describes the stored bytes.
    pub fn import_file(
        &mut self,
        source: &Path,
        options: &InspectionOptions,
    ) -> Result<ImportOutcome, StoreError> {
        options.validate()?;
        ensure_directory(&self.root)?;
        ensure_directory(&self.root.join(SAMPLES_DIR))?;
        let bytes = read_source(source, options.max_file_size)?;
        self.import_bytes(&bytes, Some(&source.display().to_string()), options)
    }

    /// Import already-buffered bytes directly into the content-addressed store.
    ///
    /// This is used for archive members without ever writing an archive-supplied
    /// filename to disk. The same bounded buffer is inspected, hashed, and
    /// stored so recorded metadata always describes the stored bytes.
    pub fn import_bytes(
        &mut self,
        bytes: &[u8],
        original_path: Option<&str>,
        options: &InspectionOptions,
    ) -> Result<ImportOutcome, StoreError> {
        options.validate()?;
        ensure_directory(&self.root)?;
        ensure_directory(&self.root.join(SAMPLES_DIR))?;
        let display_path = original_path.unwrap_or("<memory>");
        if bytes.len() as u64 > options.max_file_size {
            return Err(StoreError::FileTooLarge {
                path: display_path.to_string(),
                size: bytes.len() as u64,
                limit: options.max_file_size,
            });
        }
        let report = gem_core::inspect_bytes(bytes, display_path, options)?;

        let sha256 = report.sha256;
        let relative = storage_relative_string(&sha256)?;
        let destination = self.root.join(&relative);

        if let Some(existing) = self.find(&sha256)? {
            ensure_intact(self, &existing)?;
            return Ok(ImportOutcome {
                status: ImportStatus::Duplicate,
                sample: existing,
            });
        }

        let created = store_bytes(&self.root, &relative, bytes)?;
        if !created {
            // A file from an interrupted import may already exist without a row.
            verify_file(&destination, &sha256, bytes.len() as u64).map_err(|problems| {
                StoreError::Integrity {
                    sha256: sha256.clone(),
                    detail: problems.join("; "),
                }
            })?;
        }

        let sample = SampleRecord {
            sha256: sha256.clone(),
            size_bytes: report.size_bytes,
            format: report.format.as_str().to_string(),
            architecture: report
                .architecture
                .as_ref()
                .map(|architecture| architecture.name.clone()),
            bits: report
                .architecture
                .as_ref()
                .and_then(|architecture| architecture.bits),
            endianness: report.architecture.as_ref().and_then(|architecture| {
                architecture.endianness.map(|value| match value {
                    Endianness::Little => "little".to_string(),
                    Endianness::Big => "big".to_string(),
                })
            }),
            storage_path: relative,
            original_path: original_path.map(str::to_string),
            imported_at_unix: now_unix(),
        };

        let external_tx = self.in_external_transaction();
        let insert_sql = "INSERT INTO samples \
             (sha256, size_bytes, format, architecture, bits, endianness, storage_path, \
              original_path, imported_at_unix) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)";
        let insert_params = params![
            sample.sha256,
            sample.size_bytes,
            sample.format,
            sample.architecture,
            sample.bits.map(i64::from),
            sample.endianness,
            sample.storage_path,
            sample.original_path,
            sample.imported_at_unix,
        ];

        if external_tx {
            self.connection.execute_batch("SAVEPOINT gem_import;")?;
            let insert_result = self.connection.execute(insert_sql, insert_params);
            match insert_result {
                Ok(_) => {
                    self.connection
                        .execute_batch("RELEASE SAVEPOINT gem_import;")?;
                    return Ok(ImportOutcome {
                        status: ImportStatus::Imported,
                        sample,
                    });
                }
                Err(error) => {
                    let _ = self.connection.execute_batch(
                        "ROLLBACK TO SAVEPOINT gem_import; RELEASE SAVEPOINT gem_import;",
                    );
                    if is_unique_violation(&error) {
                        let existing = self
                            .find(&sha256)?
                            .ok_or_else(|| StoreError::Database(error))?;
                        ensure_intact(self, &existing)?;
                        return Ok(ImportOutcome {
                            status: ImportStatus::Duplicate,
                            sample: existing,
                        });
                    }
                    if created {
                        let _ = fs::remove_file(&destination);
                    }
                    return Err(error.into());
                }
            }
        }

        let transaction = self.connection.transaction()?;
        let insert_result = transaction.execute(insert_sql, insert_params);
        match insert_result {
            Ok(_) => {
                transaction.commit()?;
                Ok(ImportOutcome {
                    status: ImportStatus::Imported,
                    sample,
                })
            }
            Err(error) => {
                // Roll back before touching the connection again.
                drop(transaction);
                if is_unique_violation(&error) {
                    let existing = self
                        .find(&sha256)?
                        .ok_or_else(|| StoreError::Database(error))?;
                    ensure_intact(self, &existing)?;
                    Ok(ImportOutcome {
                        status: ImportStatus::Duplicate,
                        sample: existing,
                    })
                } else {
                    if created {
                        let _ = fs::remove_file(&destination);
                    }
                    Err(error.into())
                }
            }
        }
    }

    /// Read a registered sample's stored bytes after verifying its integrity.
    pub fn read_sample_bytes(
        &self,
        sha256: &str,
        max_file_size: u64,
    ) -> Result<Vec<u8>, StoreError> {
        validate_sha256(sha256)?;
        let sample = self.find(sha256)?.ok_or_else(|| StoreError::NotFound {
            sha256: sha256.to_string(),
        })?;
        let verification = self.verify_record(&sample)?;
        if !verification.intact {
            return Err(StoreError::Integrity {
                sha256: sample.sha256.clone(),
                detail: verification.problems.join("; "),
            });
        }
        let path = resolve_storage_path(&self.root, &sample.storage_path)?;
        read_source(&path, max_file_size)
    }

    /// Look up a sample by digest.
    pub fn find(&self, sha256: &str) -> Result<Option<SampleRecord>, StoreError> {
        validate_sha256(sha256)?;
        self.connection
            .query_row(
                &format!("{SELECT_COLUMNS} WHERE sha256 = ?1"),
                params![sha256],
                map_sample,
            )
            .optional()
            .map_err(Into::into)
    }

    /// List all samples ordered by digest for deterministic output.
    pub fn list(&self) -> Result<Vec<SampleRecord>, StoreError> {
        let mut statement = self
            .connection
            .prepare(&format!("{SELECT_COLUMNS} ORDER BY sha256 ASC"))?;
        let rows = statement.query_map([], map_sample)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(Into::into)
    }

    /// Verify one registered sample against its stored content.
    pub fn verify(&self, sha256: &str) -> Result<Verification, StoreError> {
        let sample = self.find(sha256)?.ok_or_else(|| StoreError::NotFound {
            sha256: sha256.to_string(),
        })?;
        self.verify_record(&sample)
    }

    /// Verify every registered sample, ordered by digest.
    pub fn verify_all(&self) -> Result<Vec<Verification>, StoreError> {
        self.list()?
            .iter()
            .map(|sample| self.verify_record(sample))
            .collect()
    }

    pub(crate) fn verify_record(&self, sample: &SampleRecord) -> Result<Verification, StoreError> {
        let absolute = resolve_storage_path(&self.root, &sample.storage_path)?;

        // Do not read through a storage directory that became a symlink after
        // the registry was opened. Missing directories are reported by the file
        // check below; verification never creates them.
        check_directory(&self.root)?;
        check_directory(&self.root.join(SAMPLES_DIR))?;
        if let Some(parent) = absolute.parent() {
            check_directory(parent)?;
        }

        let state = inspect_stored_file(&absolute, &sample.sha256, sample.size_bytes)?;
        Ok(Verification {
            sample: sample.clone(),
            present: state.present,
            actual_size_bytes: state.actual_size_bytes,
            actual_sha256: state.actual_sha256,
            intact: state.problems.is_empty(),
            problems: state.problems,
        })
    }
}

fn migrate(connection: &mut Connection) -> Result<(), StoreError> {
    let version: i64 = connection.pragma_query_value(None, "user_version", |row| row.get(0))?;
    if version > DB_SCHEMA_VERSION {
        return Err(StoreError::SchemaVersion {
            found: version,
            supported: DB_SCHEMA_VERSION,
        });
    }
    if version < DB_SCHEMA_VERSION {
        let transaction = connection.transaction()?;
        if version == 0 {
            transaction.execute_batch(SCHEMA_V1)?;
        }
        if version < 2 {
            transaction.execute_batch(crate::evidence::SCHEMA_V2)?;
        }
        if version < 3 {
            transaction.execute_batch(crate::corpus::SCHEMA_V3)?;
        }
        if version < 4 {
            transaction.execute_batch(SCHEMA_V4)?;
        }
        if version < 5 {
            transaction.execute_batch(SCHEMA_V5)?;
        }
        if version < 6 {
            transaction.execute_batch(SCHEMA_V6)?;
        }
        transaction.pragma_update(None, "user_version", DB_SCHEMA_VERSION)?;
        transaction.commit()?;
    }
    Ok(())
}

pub(crate) fn map_sample(row: &Row<'_>) -> rusqlite::Result<SampleRecord> {
    let size_bytes: i64 = row.get(1)?;
    let bits: Option<i64> = row.get(4)?;
    Ok(SampleRecord {
        sha256: row.get(0)?,
        size_bytes: u64::try_from(size_bytes)
            .map_err(|_| rusqlite::Error::IntegralValueOutOfRange(1, size_bytes))?,
        format: row.get(2)?,
        architecture: row.get(3)?,
        bits: match bits {
            Some(value) => Some(
                u8::try_from(value)
                    .map_err(|_| rusqlite::Error::IntegralValueOutOfRange(4, value))?,
            ),
            None => None,
        },
        endianness: row.get(5)?,
        storage_path: row.get(6)?,
        original_path: row.get(7)?,
        imported_at_unix: row.get(8)?,
    })
}

fn ensure_intact(registry: &Registry, sample: &SampleRecord) -> Result<(), StoreError> {
    let verification = registry.verify_record(sample)?;
    if verification.intact {
        Ok(())
    } else {
        Err(StoreError::Integrity {
            sha256: sample.sha256.clone(),
            detail: verification.problems.join("; "),
        })
    }
}

fn verify_file(destination: &Path, sha256: &str, size: u64) -> Result<(), Vec<String>> {
    match inspect_stored_file(destination, sha256, size) {
        Ok(state) if state.problems.is_empty() => Ok(()),
        Ok(state) => Err(state.problems),
        Err(error) => Err(vec![format!("could not inspect stored file: {error}")]),
    }
}

#[derive(Debug)]
struct StoredFileState {
    present: bool,
    actual_size_bytes: Option<u64>,
    actual_sha256: Option<String>,
    problems: Vec<String>,
}

fn inspect_stored_file(
    path: &Path,
    expected_sha256: &str,
    expected_size: u64,
) -> Result<StoredFileState, StoreError> {
    let mut state = StoredFileState {
        present: false,
        actual_size_bytes: None,
        actual_sha256: None,
        problems: Vec::new(),
    };

    let link_metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            state.problems.push("stored file is missing".to_string());
            return Ok(state);
        }
        Err(error) => return Err(StoreError::read(path, error)),
    };

    state.present = true;
    if link_metadata.file_type().is_symlink() {
        state
            .problems
            .push("stored path is a symbolic link".to_string());
        return Ok(state);
    }
    if !link_metadata.is_file() {
        state
            .problems
            .push("stored path is not a regular file".to_string());
        return Ok(state);
    }

    let file = match File::open(path) {
        Ok(file) => file,
        Err(error) => {
            state
                .problems
                .push(format!("could not open stored file: {error}"));
            return Ok(state);
        }
    };
    let opened_metadata = match file.metadata() {
        Ok(metadata) => metadata,
        Err(error) => {
            state
                .problems
                .push(format!("could not inspect stored file: {error}"));
            return Ok(state);
        }
    };
    if !same_file(&link_metadata, &opened_metadata) {
        state
            .problems
            .push("stored file changed during verification".to_string());
    }

    state.actual_size_bytes = Some(opened_metadata.len());
    if opened_metadata.len() != expected_size {
        state.problems.push(format!(
            "size mismatch: recorded {expected_size}, found {}",
            opened_metadata.len()
        ));
    }
    match gem_core::sha256_reader(file) {
        Ok(digest) => {
            if digest != expected_sha256 {
                state.problems.push(format!(
                    "sha256 mismatch: recorded {expected_sha256}, found {digest}"
                ));
            }
            state.actual_sha256 = Some(digest);
        }
        Err(error) => state
            .problems
            .push(format!("could not hash stored file: {error}")),
    }

    Ok(state)
}

pub(crate) fn read_source(source: &Path, max_file_size: u64) -> Result<Vec<u8>, StoreError> {
    let link_metadata =
        fs::symlink_metadata(source).map_err(|error| StoreError::read(source, error))?;
    if link_metadata.file_type().is_symlink() {
        return Err(StoreError::SymlinkSource {
            path: source.display().to_string(),
        });
    }
    if !link_metadata.is_file() {
        return Err(StoreError::NotAFile {
            path: source.display().to_string(),
        });
    }
    if link_metadata.len() > max_file_size {
        return Err(StoreError::FileTooLarge {
            path: source.display().to_string(),
            size: link_metadata.len(),
            limit: max_file_size,
        });
    }

    let file = File::open(source).map_err(|error| StoreError::read(source, error))?;
    let opened_metadata = file
        .metadata()
        .map_err(|error| StoreError::read(source, error))?;
    if !same_file(&link_metadata, &opened_metadata) {
        return Err(StoreError::SourceChanged {
            path: source.display().to_string(),
        });
    }

    let limit = max_file_size.saturating_add(1);
    let capacity = usize::try_from(link_metadata.len().min(16 * 1024 * 1024)).unwrap_or(0);
    let mut bytes = Vec::with_capacity(capacity);
    file.take(limit)
        .read_to_end(&mut bytes)
        .map_err(|error| StoreError::read(source, error))?;
    if bytes.len() as u64 > max_file_size {
        return Err(StoreError::FileTooLarge {
            path: source.display().to_string(),
            size: bytes.len() as u64,
            limit: max_file_size,
        });
    }
    Ok(bytes)
}

pub fn read_analysis_result(source: &Path, max_file_size: u64) -> Result<Vec<u8>, StoreError> {
    read_source(source, max_file_size)
}

#[cfg(unix)]
fn same_file(left: &fs::Metadata, right: &fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    left.dev() == right.dev() && left.ino() == right.ino()
}

#[cfg(not(unix))]
fn same_file(_left: &fs::Metadata, _right: &fs::Metadata) -> bool {
    true
}

fn store_bytes(root: &Path, relative: &str, bytes: &[u8]) -> Result<bool, StoreError> {
    let destination = root.join(relative);
    match fs::symlink_metadata(&destination) {
        Ok(_) => return Ok(false),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(StoreError::read(&destination, error)),
    }

    let parent = destination
        .parent()
        .ok_or_else(|| StoreError::InvalidStoragePath {
            path: relative.to_string(),
            detail: "storage path has no parent directory".to_string(),
        })?;
    ensure_directory(parent)?;

    let temp_path = create_temp_file(parent, bytes)?;
    let link_result = fs::hard_link(&temp_path, &destination);
    let _ = fs::remove_file(&temp_path);

    match link_result {
        Ok(()) => Ok(true),
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => Ok(false),
        Err(error) => Err(StoreError::write(&destination, error)),
    }
}

fn create_temp_file(parent: &Path, bytes: &[u8]) -> Result<PathBuf, StoreError> {
    for _ in 0..16 {
        let counter = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = parent.join(format!(".tmp-{}-{counter}", std::process::id()));
        match OpenOptions::new().write(true).create_new(true).open(&path) {
            Ok(mut file) => {
                let write_result = file.write_all(bytes).and_then(|()| file.sync_all());
                drop(file);
                if let Err(error) = write_result {
                    let _ = fs::remove_file(&path);
                    return Err(StoreError::write(&path, error));
                }
                return Ok(path);
            }
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(StoreError::write(&path, error)),
        }
    }
    Err(StoreError::write(
        parent,
        io::Error::new(
            io::ErrorKind::AlreadyExists,
            "could not allocate a unique temporary file name",
        ),
    ))
}

fn is_unique_violation(error: &rusqlite::Error) -> bool {
    matches!(
        error,
        rusqlite::Error::SqliteFailure(code, _)
            if code.code == rusqlite::ErrorCode::ConstraintViolation
    )
}

pub(crate) fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| {
            i64::try_from(elapsed.as_secs()).unwrap_or(i64::MAX)
        })
}
