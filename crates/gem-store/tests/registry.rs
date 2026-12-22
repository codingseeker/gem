#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]
use std::fs;
use std::io::{Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use gem_core::InspectionOptions;
use gem_store::{
    DATABASE_FILENAME, DB_SCHEMA_VERSION, ImportStatus, REGISTRY_SCHEMA_VERSION, Registry,
    StoreError, resolve_storage_path, storage_relative_string,
};
use rusqlite::Connection;

static COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(label: &str) -> Self {
        let counter = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "gem-store-{label}-{}-{counter}",
            std::process::id()
        ));
        fs::create_dir_all(&path).expect("create temporary directory");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures/binaries")
        .join(name)
}

fn options() -> InspectionOptions {
    InspectionOptions {
        include_strings: false,
        ..InspectionOptions::default()
    }
}

fn open() -> (TempDir, Registry) {
    let directory = TempDir::new("registry");
    let registry = Registry::open(directory.path()).expect("open registry");
    (directory, registry)
}

#[test]
fn imports_pe_and_detects_duplicate() {
    let (_directory, mut registry) = open();
    let source = fixture("pe_x86_64.exe");
    let expected_digest = gem_core::sha256_file(&source).expect("hash fixture");
    let expected_size = fs::metadata(&source).expect("fixture metadata").len();

    let outcome = registry
        .import_file(&source, &options())
        .expect("import fixture");
    assert_eq!(outcome.status, ImportStatus::Imported);
    assert_eq!(outcome.sample.sha256, expected_digest);
    assert_eq!(outcome.sample.size_bytes, expected_size);
    assert_eq!(outcome.sample.format, "pe");
    assert_eq!(outcome.sample.architecture.as_deref(), Some("x86_64"));
    assert_eq!(outcome.sample.bits, Some(64));
    assert_eq!(outcome.sample.endianness.as_deref(), Some("little"));
    assert_eq!(
        outcome.sample.storage_path,
        storage_relative_string(&expected_digest).expect("derive path")
    );

    let stored = registry.root().join(&outcome.sample.storage_path);
    assert_eq!(
        fs::read(&stored).expect("stored bytes"),
        fs::read(&source).expect("source")
    );

    let duplicate = registry
        .import_file(&source, &options())
        .expect("duplicate import");
    assert_eq!(duplicate.status, ImportStatus::Duplicate);
    assert_eq!(duplicate.sample, outcome.sample);
    assert_eq!(registry.list().expect("list").len(), 1);

    let verification = registry.verify(&expected_digest).expect("verify");
    assert!(verification.intact);
    assert!(verification.problems.is_empty());
    assert_eq!(
        verification.actual_sha256.as_deref(),
        Some(&*expected_digest)
    );
}

#[test]
fn imports_elf_metadata_and_orders_listing() {
    let (_directory, mut registry) = open();
    let pe = registry
        .import_file(&fixture("pe_x86_64.exe"), &options())
        .expect("import PE");
    let elf = registry
        .import_file(&fixture("elf_x86_64_shared.so"), &options())
        .expect("import ELF");

    assert_eq!(elf.sample.format, "elf");
    assert_eq!(elf.sample.architecture.as_deref(), Some("x86_64"));
    assert_eq!(elf.sample.bits, Some(64));
    assert_eq!(elf.sample.endianness.as_deref(), Some("little"));

    let listed = registry.list().expect("list");
    assert_eq!(listed.len(), 2);
    let mut digests: Vec<&str> = listed.iter().map(|sample| &*sample.sha256).collect();
    digests.sort_unstable();
    let listed_digests: Vec<&str> = listed.iter().map(|sample| &*sample.sha256).collect();
    assert_eq!(listed_digests, digests);
    assert!(
        listed
            .iter()
            .any(|sample| sample.sha256 == pe.sample.sha256)
    );
    assert!(
        listed
            .iter()
            .any(|sample| sample.sha256 == elf.sample.sha256)
    );
}

#[test]
fn imports_zero_length_unknown_file() {
    let (directory, mut registry) = open();
    let source = directory.path().join("empty.bin");
    fs::write(&source, b"").expect("write empty file");

    let outcome = registry
        .import_file(&source, &options())
        .expect("import empty file");
    assert_eq!(outcome.sample.size_bytes, 0);
    assert_eq!(outcome.sample.format, "unknown");
    assert!(outcome.sample.architecture.is_none());
    assert_eq!(
        outcome.sample.sha256,
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
}

#[test]
fn detects_tampered_stored_content() {
    let (_directory, mut registry) = open();
    let outcome = registry
        .import_file(&fixture("pe_x86_64.exe"), &options())
        .expect("import");
    let stored = registry.root().join(&outcome.sample.storage_path);

    let mut file = fs::OpenOptions::new()
        .write(true)
        .open(&stored)
        .expect("open stored file");
    file.seek(SeekFrom::Start(0)).expect("seek");
    file.write_all(&[0xff]).expect("tamper");
    file.sync_all().expect("sync");
    drop(file);

    let verification = registry
        .verify(&outcome.sample.sha256)
        .expect("verify tampered");
    assert!(!verification.intact);
    assert!(verification.present);
    assert_eq!(
        verification.actual_size_bytes,
        Some(outcome.sample.size_bytes)
    );
    assert!(
        verification
            .problems
            .iter()
            .any(|problem| problem.contains("sha256 mismatch"))
    );

    let reimport = registry.import_file(&fixture("pe_x86_64.exe"), &options());
    assert!(matches!(reimport, Err(StoreError::Integrity { .. })));
}

#[test]
fn detects_missing_stored_content() {
    let (_directory, mut registry) = open();
    let outcome = registry
        .import_file(&fixture("pe_x86_64.exe"), &options())
        .expect("import");
    fs::remove_file(registry.root().join(&outcome.sample.storage_path))
        .expect("remove stored file");

    let verification = registry.verify(&outcome.sample.sha256).expect("verify");
    assert!(!verification.intact);
    assert!(!verification.present);
    assert!(
        verification
            .problems
            .iter()
            .any(|problem| problem == "stored file is missing")
    );
}

#[test]
fn rejects_symlink_source() {
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;

        let (directory, mut registry) = open();
        let link = directory.path().join("link.exe");
        symlink(fixture("pe_x86_64.exe"), &link).expect("create symlink");

        let error = registry
            .import_file(&link, &options())
            .expect_err("symlink must be rejected");
        assert!(matches!(error, StoreError::SymlinkSource { .. }));
    }
}

#[test]
fn rejects_directory_source() {
    let (directory, mut registry) = open();
    let error = registry
        .import_file(directory.path(), &options())
        .expect_err("directory must be rejected");
    assert!(matches!(error, StoreError::NotAFile { .. }));
}

#[test]
fn rejects_data_root_symlink() {
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;

        let directory = TempDir::new("symlink-root");
        let target = directory.path().join("target");
        fs::create_dir(&target).expect("create target");
        let link = directory.path().join("link");
        symlink(&target, &link).expect("create symlink");

        let error = Registry::open(&link).expect_err("symlink root must be rejected");
        assert!(matches!(error, StoreError::SymlinkDirectory { .. }));
    }
}

#[test]
fn rejects_enforced_file_size_limit() {
    let (_directory, mut registry) = open();
    let mut limited = options();
    limited.max_file_size = 16;
    let error = registry
        .import_file(&fixture("pe_x86_64.exe"), &limited)
        .expect_err("oversized import must fail");
    assert!(matches!(error, StoreError::FileTooLarge { .. }));
}

#[test]
fn rejects_invalid_digest_lookups() {
    let (_directory, registry) = open();
    assert!(matches!(
        registry.verify("not-a-digest"),
        Err(StoreError::InvalidSha256 { .. })
    ));
    assert!(matches!(
        registry.find(&"A".repeat(64)),
        Err(StoreError::InvalidSha256 { .. })
    ));
}

#[test]
fn storage_path_never_uses_source_name() {
    let (directory, mut registry) = open();
    let nested = directory.path().join("nested");
    fs::create_dir(&nested).expect("create nested");
    let source = nested.join("original-name.exe");
    fs::copy(fixture("pe_x86_64.exe"), &source).expect("copy fixture");

    // Traverse up and back down to prove the source path is only recorded.
    let indirect = nested.join("..").join("nested").join("original-name.exe");
    let outcome = registry
        .import_file(&indirect, &options())
        .expect("import via indirect path");

    assert!(outcome.sample.storage_path.starts_with("samples/"));
    assert!(!outcome.sample.storage_path.contains(".."));
    assert!(!outcome.sample.storage_path.contains("original-name"));
    assert_eq!(
        outcome.sample.original_path.as_deref(),
        Some(indirect.to_str().expect("utf-8 path"))
    );
}

#[test]
fn rejects_traversal_storage_paths() {
    let root = Path::new("/tmp/gem-root");
    assert!(resolve_storage_path(root, "../escape").is_err());
    assert!(resolve_storage_path(root, "samples/../../escape").is_err());
    assert!(resolve_storage_path(root, "/absolute").is_err());
    assert!(resolve_storage_path(root, "samples/00/abc").is_ok());
}

#[test]
fn schema_version_is_recorded_and_newer_versions_are_rejected() {
    let directory = TempDir::new("schema");
    {
        let registry = Registry::open(directory.path()).expect("initialize registry");
        drop(registry);
    }

    let database = directory.path().join(DATABASE_FILENAME);
    let connection = Connection::open(&database).expect("open database");
    let version: i64 = connection
        .pragma_query_value(None, "user_version", |row| row.get(0))
        .expect("read user_version");
    assert_eq!(version, DB_SCHEMA_VERSION);
    connection
        .pragma_update(None, "user_version", 99_i64)
        .expect("bump version");
    drop(connection);

    let error = Registry::open(directory.path()).expect_err("newer schema must be rejected");
    assert!(matches!(error, StoreError::SchemaVersion { found: 99, .. }));
}

#[test]
fn verify_never_creates_missing_storage_directories() {
    let (_directory, mut registry) = open();
    let outcome = registry
        .import_file(&fixture("pe_x86_64.exe"), &options())
        .expect("import");
    let samples = registry.root().join("samples");
    fs::remove_dir_all(&samples).expect("remove samples tree");

    let verification = registry.verify(&outcome.sample.sha256).expect("verify");
    assert!(!verification.intact);
    assert!(!verification.present);
    assert!(
        !samples.exists(),
        "verification must not recreate directories"
    );
}

#[test]
fn rejects_symlinked_samples_directory_during_verify() {
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;

        let (_directory, mut registry) = open();
        let outcome = registry
            .import_file(&fixture("pe_x86_64.exe"), &options())
            .expect("import");
        let root = registry.root().to_path_buf();
        let samples = root.join("samples");
        let moved = root.join("samples-moved");
        fs::rename(&samples, &moved).expect("move samples tree");
        symlink(&moved, &samples).expect("replace with symlink");

        let error = registry
            .verify(&outcome.sample.sha256)
            .expect_err("symlinked storage directory must be rejected");
        assert!(matches!(error, StoreError::SymlinkDirectory { .. }));
    }
}

#[test]
fn registry_schema_constant_is_stable() {
    assert_eq!(REGISTRY_SCHEMA_VERSION, 1);
    assert_eq!(DB_SCHEMA_VERSION, 6);
}
