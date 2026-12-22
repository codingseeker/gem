//! Content-addressed layout helpers and path-safety checks.
//!
//! Storage paths are always derived from a validated digest. No part of a
//! caller-supplied file name is ever used as a path component.

use std::fs;
use std::io;
use std::path::{Component, Path, PathBuf};

use crate::error::StoreError;

/// Name of the directory that holds binary content under the data root.
pub const SAMPLES_DIR: &str = "samples";

/// True for exactly 64 lowercase hexadecimal characters.
pub fn is_lower_hex_sha256(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

/// Validate a digest before it is used in SQL or a path.
pub fn validate_sha256(value: &str) -> Result<(), StoreError> {
    if is_lower_hex_sha256(value) {
        Ok(())
    } else {
        Err(StoreError::InvalidSha256 {
            value: value.to_string(),
            detail: "expected 64 lowercase hexadecimal characters".to_string(),
        })
    }
}

/// Relative, slash-separated storage path for a digest: `samples/ab/<digest>`.
pub fn storage_relative_string(sha256: &str) -> Result<String, StoreError> {
    validate_sha256(sha256)?;
    Ok(format!("{SAMPLES_DIR}/{}/{}", &sha256[..2], sha256))
}

/// Relative storage path as a [`PathBuf`].
pub fn storage_relative_path(sha256: &str) -> Result<PathBuf, StoreError> {
    Ok(PathBuf::from(storage_relative_string(sha256)?))
}

/// Join a recorded relative path onto the data root after rejecting absolute,
/// parent, and prefix components.
pub fn resolve_storage_path(root: &Path, relative: &str) -> Result<PathBuf, StoreError> {
    let relative_path = Path::new(relative);
    for component in relative_path.components() {
        match component {
            Component::Normal(_) => {}
            Component::CurDir
            | Component::ParentDir
            | Component::RootDir
            | Component::Prefix(_) => {
                return Err(StoreError::InvalidStoragePath {
                    path: relative.to_string(),
                    detail: "expected a relative path without '.', '..', roots, or prefixes"
                        .to_string(),
                });
            }
        }
    }
    Ok(root.join(relative_path))
}

/// Create `path` if needed and refuse to operate through a symbolic link.
pub(crate) fn ensure_directory(path: &Path) -> Result<(), StoreError> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => validate_directory(path, &metadata),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            fs::create_dir_all(path).map_err(|error| StoreError::write(path, error))?;
            let metadata =
                fs::symlink_metadata(path).map_err(|error| StoreError::read(path, error))?;
            validate_directory(path, &metadata)
        }
        Err(error) => Err(StoreError::read(path, error)),
    }
}

/// Validate `path` if it exists without creating anything.
///
/// Returns `Ok(false)` when the path is absent. Symlinks and non-directories
/// are rejected.
pub(crate) fn check_directory(path: &Path) -> Result<bool, StoreError> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => {
            validate_directory(path, &metadata)?;
            Ok(true)
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(StoreError::read(path, error)),
    }
}

fn validate_directory(path: &Path, metadata: &fs::Metadata) -> Result<(), StoreError> {
    if metadata.file_type().is_symlink() {
        return Err(StoreError::SymlinkDirectory {
            path: path.display().to_string(),
        });
    }
    if !metadata.is_dir() {
        return Err(StoreError::NotADirectory {
            path: path.display().to_string(),
        });
    }
    Ok(())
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

    const DIGEST: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    #[test]
    fn accepts_lowercase_digest_only() {
        assert!(validate_sha256(DIGEST).is_ok());
        assert!(validate_sha256(&DIGEST.to_uppercase()).is_err());
        assert!(validate_sha256("abc").is_err());
        assert!(validate_sha256(&"g".repeat(64)).is_err());
    }

    #[test]
    fn derives_sharded_path() {
        assert_eq!(
            storage_relative_string(DIGEST).expect("valid digest"),
            format!("samples/01/{DIGEST}")
        );
    }

    #[test]
    fn rejects_traversal_components() {
        let root = Path::new("/tmp/gem-root");
        assert!(resolve_storage_path(root, "samples/../etc/passwd").is_err());
        assert!(resolve_storage_path(root, "/etc/passwd").is_err());
        assert!(resolve_storage_path(root, "./samples/x").is_err());
        assert!(resolve_storage_path(root, "samples/00/abc").is_ok());
    }
}
