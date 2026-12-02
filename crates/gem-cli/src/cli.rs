//! Command-line argument definitions.

use std::path::PathBuf;

use clap::{Args, Parser, Subcommand, ValueEnum};
use gem_core::{
    DEFAULT_MAX_FILE_SIZE, DEFAULT_MAX_STRING_LENGTH, DEFAULT_MAX_STRINGS,
    DEFAULT_MIN_STRING_LENGTH,
};

#[derive(Debug, Parser)]
#[command(
    name = "gem",
    version,
    about = "Offline binary inspection for cross-sample malware research",
    long_about = "GEM inspects PE and ELF binaries without executing them. \
                  Reports include SHA-256, architecture, sections, imports, exports, \
                  symbols, entry-point file offsets, and bounded extracted strings."
)]
pub(crate) struct Cli {
    #[command(subcommand)]
    pub(crate) command: Command,
}

#[derive(Debug, Subcommand)]
pub(crate) enum Command {
    /// Inspect a binary and report metadata, structure, and strings.
    Inspect(InspectArgs),
    /// Report format, architecture, size, and SHA-256.
    Identify(IdentifyArgs),
    /// Extract ASCII and UTF-16LE strings with file offsets.
    Strings(StringsArgs),
    /// Compute a file's SHA-256, streaming without loading the whole file.
    Hash(HashArgs),
    /// Register, list, show, and verify stored samples.
    Sample(SampleArgs),
}

#[derive(Debug, Args)]
pub(crate) struct InspectArgs {
    /// Path to the file to inspect.
    pub(crate) path: PathBuf,

    /// Emit the full inspection report as JSON.
    #[arg(long)]
    pub(crate) json: bool,

    /// Skip string extraction (structure and hashes are still reported).
    #[arg(long)]
    pub(crate) no_strings: bool,

    #[command(flatten)]
    pub(crate) strings: StringOptions,

    #[command(flatten)]
    pub(crate) limits: LimitOptions,
}

#[derive(Debug, Args)]
pub(crate) struct IdentifyArgs {
    /// Path to the file to identify.
    pub(crate) path: PathBuf,

    /// Emit the report as JSON.
    #[arg(long)]
    pub(crate) json: bool,

    #[command(flatten)]
    pub(crate) limits: LimitOptions,
}

#[derive(Debug, Args)]
pub(crate) struct StringsArgs {
    /// Path to the file to scan.
    pub(crate) path: PathBuf,

    /// Emit extracted strings as JSON.
    #[arg(long)]
    pub(crate) json: bool,

    #[command(flatten)]
    pub(crate) strings: StringOptions,

    #[command(flatten)]
    pub(crate) limits: LimitOptions,
}

#[derive(Debug, Args)]
pub(crate) struct HashArgs {
    /// Path to the file to hash.
    pub(crate) path: PathBuf,

    /// Emit the digest as JSON.
    #[arg(long)]
    pub(crate) json: bool,
}

#[derive(Debug, Args)]
pub(crate) struct StringOptions {
    /// Minimum number of printable characters per string.
    #[arg(long, default_value_t = DEFAULT_MIN_STRING_LENGTH)]
    pub(crate) min_string_length: usize,

    /// Maximum characters retained from one string run.
    #[arg(long, default_value_t = DEFAULT_MAX_STRING_LENGTH)]
    pub(crate) max_string_length: usize,

    /// Stop after this many strings (across all encodings).
    #[arg(long, default_value_t = DEFAULT_MAX_STRINGS)]
    pub(crate) max_strings: usize,

    /// Which encodings to scan.
    #[arg(long, value_enum, default_value_t = EncodingArg::All)]
    pub(crate) string_encoding: EncodingArg,
}

#[derive(Debug, Args)]
pub(crate) struct LimitOptions {
    /// Refuse files larger than this many bytes.
    #[arg(long, default_value_t = DEFAULT_MAX_FILE_SIZE)]
    pub(crate) max_file_size: u64,
}

#[derive(Debug, Args)]
pub(crate) struct SampleArgs {
    /// Directory for the registry database and stored samples.
    ///
    /// Defaults to $GEM_DATA_DIR when set, then $XDG_DATA_HOME/gem, then
    /// $HOME/.local/share/gem, then ./data.
    #[arg(long, global = true)]
    pub(crate) data_dir: Option<PathBuf>,

    #[command(subcommand)]
    pub(crate) action: SampleCommand,
}

#[derive(Debug, Subcommand)]
pub(crate) enum SampleCommand {
    /// Copy a file into the content-addressed store and register it.
    Import(SampleImportArgs),
    /// List registered samples ordered by SHA-256.
    List(SampleListArgs),
    /// Show metadata for one sample by SHA-256.
    Show(SampleShowArgs),
    /// Verify stored bytes against recorded size and SHA-256.
    Verify(SampleVerifyArgs),
}

#[derive(Debug, Args)]
pub(crate) struct SampleImportArgs {
    /// Path to the file to register.
    pub(crate) path: PathBuf,

    /// Emit the outcome as JSON.
    #[arg(long)]
    pub(crate) json: bool,

    #[command(flatten)]
    pub(crate) limits: LimitOptions,
}

#[derive(Debug, Args)]
pub(crate) struct SampleListArgs {
    /// Emit the sample list as JSON.
    #[arg(long)]
    pub(crate) json: bool,
}

#[derive(Debug, Args)]
pub(crate) struct SampleShowArgs {
    /// Lowercase hexadecimal SHA-256 of the sample.
    pub(crate) sha256: String,

    /// Emit the sample record as JSON.
    #[arg(long)]
    pub(crate) json: bool,
}

#[derive(Debug, Args)]
pub(crate) struct SampleVerifyArgs {
    /// Verify only this SHA-256; omit to verify every registered sample.
    pub(crate) sha256: Option<String>,

    /// Emit verification results as JSON.
    #[arg(long)]
    pub(crate) json: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub(crate) enum EncodingArg {
    Ascii,
    Utf16le,
    All,
}

impl EncodingArg {
    pub(crate) fn scan_ascii(self) -> bool {
        matches!(self, Self::Ascii | Self::All)
    }

    pub(crate) fn scan_utf16le(self) -> bool {
        matches!(self, Self::Utf16le | Self::All)
    }
}
