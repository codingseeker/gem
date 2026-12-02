//! GEM core: offline binary inspection and structured feature extraction.
//!
//! This crate intentionally performs no execution, loading, or network access.
//! It parses bytes, preserves file offsets, and returns deterministic,
//! serializable reports.

#![forbid(unsafe_code)]

pub mod elf;
pub mod error;
pub mod hash;
pub mod identify;
pub mod inspect;
pub mod model;
pub mod pe;
pub mod strings;

pub use error::GemError;
pub use hash::{sha256_file, sha256_hex, sha256_reader};
pub use identify::{Identification, identify};
pub use inspect::{inspect_bytes, inspect_file};
pub use model::*;
pub use strings::{StringScanOptions, extract_strings};
