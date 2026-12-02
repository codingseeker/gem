//! Command-line argument definitions.

use std::path::PathBuf;

use clap::{ArgGroup, Args, Parser, Subcommand, ValueEnum};
use gem_core::{
    Confidence, DEFAULT_MAX_FILE_SIZE, DEFAULT_MAX_STRING_LENGTH, DEFAULT_MAX_STRINGS,
    DEFAULT_MIN_STRING_LENGTH, FeatureKind, ObservationType, VerificationStatus,
};
use gem_store::{DEFAULT_MAX_EVIDENCE_FILE_SIZE, FeatureMatchMode, ValueMatchMode};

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
    /// Ingest, inspect, query, and export evidence and provenance.
    Evidence(EvidenceArgs),
    /// Import static-analysis results from YARA, capa, or Ghidra.
    Analysis(AnalysisArgs),
    /// Run focused native static research routines.
    Native(NativeArgs),
    /// Import manually collected GDB runtime evidence and correlate it.
    Runtime(RuntimeArgs),
    Compare(CompareArgs),
    Query(QueryArgs),
}

#[derive(Debug, Args)]
pub(crate) struct NativeArgs {
    #[arg(long, global = true)]
    pub(crate) data_dir: Option<PathBuf>,
    #[command(subcommand)]
    pub(crate) action: NativeCommand,
}

#[derive(Debug, Subcommand)]
pub(crate) enum NativeCommand {
    PeLayout(PeLayoutArgs),
}

#[derive(Debug, Args)]
pub(crate) struct PeLayoutArgs {
    pub(crate) path: PathBuf,
    #[arg(long)]
    pub(crate) analysis_id: String,
    #[arg(long)]
    pub(crate) ingest: bool,
    #[arg(long)]
    pub(crate) json: bool,
    #[arg(long, default_value_t = DEFAULT_MAX_FILE_SIZE)]
    pub(crate) max_file_size: u64,
}

#[derive(Debug, Args)]
pub(crate) struct RuntimeArgs {
    #[arg(long, global = true)]
    pub(crate) data_dir: Option<PathBuf>,
    #[command(subcommand)]
    pub(crate) action: RuntimeCommand,
}

#[derive(Debug, Subcommand)]
pub(crate) enum RuntimeCommand {
    Import(RuntimeImportArgs),
    Correlate(RuntimeCorrelateArgs),
}

#[derive(Debug, Args)]
pub(crate) struct RuntimeImportArgs {
    pub(crate) path: PathBuf,
    #[arg(long)]
    pub(crate) sample: String,
    #[arg(long)]
    pub(crate) analysis_id: String,
    #[arg(long)]
    pub(crate) analyst: Option<String>,
    #[arg(long, default_value_t = DEFAULT_MAX_EVIDENCE_FILE_SIZE)]
    pub(crate) max_file_size: u64,
    #[arg(long)]
    pub(crate) json: bool,
}

#[derive(Debug, Args)]
pub(crate) struct RuntimeCorrelateArgs {
    pub(crate) sample: String,
    #[arg(long)]
    pub(crate) static_analysis_id: String,
    #[arg(long)]
    pub(crate) runtime_analysis_id: String,
    #[arg(long)]
    pub(crate) output: Option<PathBuf>,
    #[arg(long)]
    pub(crate) json: bool,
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

#[derive(Debug, Args)]
pub(crate) struct EvidenceArgs {
    #[arg(long, global = true)]
    pub(crate) data_dir: Option<PathBuf>,

    #[command(subcommand)]
    pub(crate) action: EvidenceCommand,
}

#[derive(Debug, Subcommand)]
pub(crate) enum EvidenceCommand {
    Import(EvidenceImportArgs),
    Inspect(EvidenceInspectArgs),
    Analyses(EvidenceAnalysesArgs),
    Show(EvidenceShowArgs),
    Observations(EvidenceObservationsArgs),
    Relationships(EvidenceRelationshipsArgs),
    Export(EvidenceExportArgs),
    Status(EvidenceStatusArgs),
}

#[derive(Debug, Args)]
pub(crate) struct AnalysisArgs {
    #[arg(long, global = true)]
    pub(crate) data_dir: Option<PathBuf>,

    #[command(subcommand)]
    pub(crate) action: AnalysisCommand,
}

#[derive(Debug, Subcommand)]
pub(crate) enum AnalysisCommand {
    Import(AnalysisImportArgs),
}

#[derive(Debug, Args)]
pub(crate) struct AnalysisImportArgs {
    #[arg(value_enum)]
    pub(crate) tool: AnalysisToolArg,

    pub(crate) path: PathBuf,

    #[arg(long)]
    pub(crate) sample: String,

    #[arg(long)]
    pub(crate) analysis_id: String,

    #[arg(long)]
    pub(crate) analyst: Option<String>,

    #[arg(long)]
    pub(crate) tool_version: Option<String>,

    #[arg(long, default_value_t = DEFAULT_MAX_EVIDENCE_FILE_SIZE)]
    pub(crate) max_file_size: u64,

    #[arg(long)]
    pub(crate) json: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub(crate) enum AnalysisToolArg {
    Yara,
    Capa,
    Ghidra,
}

impl From<AnalysisToolArg> for gem_core::AdapterKind {
    fn from(value: AnalysisToolArg) -> Self {
        match value {
            AnalysisToolArg::Yara => Self::Yara,
            AnalysisToolArg::Capa => Self::Capa,
            AnalysisToolArg::Ghidra => Self::Ghidra,
        }
    }
}

#[derive(Debug, Args)]
pub(crate) struct EvidenceImportArgs {
    pub(crate) path: PathBuf,

    #[arg(long)]
    pub(crate) json: bool,

    #[arg(long, default_value_t = DEFAULT_MAX_EVIDENCE_FILE_SIZE)]
    pub(crate) max_file_size: u64,
}

#[derive(Debug, Args)]
pub(crate) struct EvidenceInspectArgs {
    pub(crate) sha256: String,

    #[arg(long)]
    pub(crate) analysis_id: Option<String>,

    #[arg(long)]
    pub(crate) no_strings: bool,

    #[arg(long)]
    pub(crate) json: bool,

    #[command(flatten)]
    pub(crate) strings: StringOptions,

    #[command(flatten)]
    pub(crate) limits: LimitOptions,
}

#[derive(Debug, Args)]
pub(crate) struct EvidenceAnalysesArgs {
    #[arg(long)]
    pub(crate) sample: Option<String>,

    #[arg(long)]
    pub(crate) json: bool,
}

#[derive(Debug, Args)]
pub(crate) struct EvidenceShowArgs {
    pub(crate) analysis_id: String,

    #[arg(long)]
    pub(crate) json: bool,
}

#[derive(Debug, Args)]
#[command(group(
    ArgGroup::new("target")
        .required(true)
        .args(["sample", "analysis"])
))]
pub(crate) struct EvidenceObservationsArgs {
    #[arg(long)]
    pub(crate) sample: Option<String>,

    #[arg(long)]
    pub(crate) analysis: Option<String>,

    #[arg(long = "type", value_enum)]
    pub(crate) observation_type: Option<ObservationTypeArg>,

    #[arg(long, value_enum)]
    pub(crate) status: Option<VerificationStatusArg>,

    #[arg(long, value_enum)]
    pub(crate) confidence: Option<ConfidenceArg>,

    #[arg(long)]
    pub(crate) json: bool,
}

#[derive(Debug, Args)]
#[command(group(
    ArgGroup::new("target")
        .required(true)
        .args(["sample", "analysis"])
))]
pub(crate) struct EvidenceRelationshipsArgs {
    #[arg(long)]
    pub(crate) sample: Option<String>,

    #[arg(long)]
    pub(crate) analysis: Option<String>,

    #[arg(long)]
    pub(crate) json: bool,
}

#[derive(Debug, Args)]
pub(crate) struct EvidenceExportArgs {
    pub(crate) analysis_id: String,

    #[arg(long)]
    pub(crate) json: bool,
}

#[derive(Debug, Args)]
pub(crate) struct EvidenceStatusArgs {
    #[arg(long)]
    pub(crate) sample: Option<String>,

    #[arg(long)]
    pub(crate) analysis: Option<String>,

    #[arg(long)]
    pub(crate) json: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub(crate) enum ObservationTypeArg {
    FormatMetadata,
    Section,
    Segment,
    EntryPoint,
    Library,
    Import,
    Export,
    Symbol,
    String,
    Function,
    Capability,
    RuleMatch,
    Diagnostic,
    RuntimeEvent,
    AnalystNote,
    Custom,
}

impl From<ObservationTypeArg> for ObservationType {
    fn from(value: ObservationTypeArg) -> Self {
        match value {
            ObservationTypeArg::FormatMetadata => Self::FormatMetadata,
            ObservationTypeArg::Section => Self::Section,
            ObservationTypeArg::Segment => Self::Segment,
            ObservationTypeArg::EntryPoint => Self::EntryPoint,
            ObservationTypeArg::Library => Self::Library,
            ObservationTypeArg::Import => Self::Import,
            ObservationTypeArg::Export => Self::Export,
            ObservationTypeArg::Symbol => Self::Symbol,
            ObservationTypeArg::String => Self::String,
            ObservationTypeArg::Function => Self::Function,
            ObservationTypeArg::Capability => Self::Capability,
            ObservationTypeArg::RuleMatch => Self::RuleMatch,
            ObservationTypeArg::Diagnostic => Self::Diagnostic,
            ObservationTypeArg::RuntimeEvent => Self::RuntimeEvent,
            ObservationTypeArg::AnalystNote => Self::AnalystNote,
            ObservationTypeArg::Custom => Self::Custom,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub(crate) enum VerificationStatusArg {
    Verified,
    Observed,
    Inferred,
    Disputed,
    Refuted,
    Unverified,
}

impl From<VerificationStatusArg> for VerificationStatus {
    fn from(value: VerificationStatusArg) -> Self {
        match value {
            VerificationStatusArg::Verified => Self::Verified,
            VerificationStatusArg::Observed => Self::Observed,
            VerificationStatusArg::Inferred => Self::Inferred,
            VerificationStatusArg::Disputed => Self::Disputed,
            VerificationStatusArg::Refuted => Self::Refuted,
            VerificationStatusArg::Unverified => Self::Unverified,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub(crate) enum ConfidenceArg {
    Verified,
    High,
    Medium,
    Low,
    Uncertain,
}

impl From<ConfidenceArg> for Confidence {
    fn from(value: ConfidenceArg) -> Self {
        match value {
            ConfidenceArg::Verified => Self::Verified,
            ConfidenceArg::High => Self::High,
            ConfidenceArg::Medium => Self::Medium,
            ConfidenceArg::Low => Self::Low,
            ConfidenceArg::Uncertain => Self::Uncertain,
        }
    }
}

#[derive(Debug, Args)]
pub(crate) struct CompareArgs {
    #[arg(long, global = true)]
    pub(crate) data_dir: Option<PathBuf>,

    #[command(subcommand)]
    pub(crate) action: CompareCommand,
}

#[derive(Debug, Subcommand)]
pub(crate) enum CompareCommand {
    Samples(CompareSamplesArgs),
    Files(CompareFilesArgs),
    Functions(CompareFunctionsArgs),
}

#[derive(Debug, Args)]
pub(crate) struct CompareFunctionsArgs {
    #[arg(required = true)]
    pub(crate) sha256s: Vec<String>,
    #[arg(long)]
    pub(crate) max_supporting: Option<usize>,
    #[arg(long)]
    pub(crate) output: Option<PathBuf>,
    #[arg(long)]
    pub(crate) json: bool,
}

#[derive(Debug, Args)]
pub(crate) struct CompareFilterOptions {
    #[arg(long = "type", value_enum)]
    pub(crate) feature_types: Vec<FeatureKindArg>,

    #[arg(long)]
    pub(crate) exact_only: bool,

    #[arg(long)]
    pub(crate) normalized_only: bool,

    #[arg(long)]
    pub(crate) no_unique: bool,

    #[arg(long)]
    pub(crate) no_structural: bool,

    #[arg(long)]
    pub(crate) max_supporting: Option<usize>,
}

#[derive(Debug, Args)]
pub(crate) struct CompareSamplesArgs {
    pub(crate) sha256s: Vec<String>,

    #[arg(long)]
    pub(crate) all: bool,

    #[command(flatten)]
    pub(crate) filters: CompareFilterOptions,

    #[arg(long)]
    pub(crate) output: Option<PathBuf>,

    #[arg(long)]
    pub(crate) json: bool,
}

#[derive(Debug, Args)]
pub(crate) struct CompareFilesArgs {
    #[arg(required = true)]
    pub(crate) paths: Vec<PathBuf>,

    #[arg(long)]
    pub(crate) no_strings: bool,

    #[command(flatten)]
    pub(crate) strings: StringOptions,

    #[command(flatten)]
    pub(crate) limits: LimitOptions,

    #[command(flatten)]
    pub(crate) filters: CompareFilterOptions,

    #[arg(long)]
    pub(crate) output: Option<PathBuf>,

    #[arg(long)]
    pub(crate) json: bool,
}

#[derive(Debug, Args)]
pub(crate) struct QueryArgs {
    #[arg(long, global = true)]
    pub(crate) data_dir: Option<PathBuf>,

    #[command(subcommand)]
    pub(crate) action: QueryCommand,
}

#[derive(Debug, Subcommand)]
pub(crate) enum QueryCommand {
    Observations(QueryObservationsArgs),
    Feature(QueryFeatureArgs),
    Shared(QuerySharedArgs),
}

#[derive(Debug, Args)]
pub(crate) struct QueryObservationsArgs {
    #[arg(long)]
    pub(crate) sample: Option<String>,

    #[arg(long)]
    pub(crate) analysis: Option<String>,

    #[arg(long = "type", value_enum)]
    pub(crate) observation_type: Option<ObservationTypeArg>,

    #[arg(long)]
    pub(crate) value: Option<String>,

    #[arg(long = "match", value_enum, default_value_t = ValueMatchModeArg::Contains)]
    pub(crate) match_mode: ValueMatchModeArg,

    #[arg(long, value_enum)]
    pub(crate) status: Option<VerificationStatusArg>,

    #[arg(long, value_enum)]
    pub(crate) confidence: Option<ConfidenceArg>,

    #[arg(long)]
    pub(crate) limit: Option<usize>,

    #[arg(long)]
    pub(crate) json: bool,
}

#[derive(Debug, Args)]
pub(crate) struct QueryFeatureArgs {
    #[arg(long = "type", value_enum)]
    pub(crate) feature_type: FeatureKindArg,

    #[arg(long)]
    pub(crate) value: String,

    #[arg(long = "match", value_enum, default_value_t = FeatureMatchModeArg::Both)]
    pub(crate) match_mode: FeatureMatchModeArg,

    #[arg(long)]
    pub(crate) json: bool,
}

#[derive(Debug, Args)]
pub(crate) struct QuerySharedArgs {
    pub(crate) sha256: String,

    #[arg(long = "type", value_enum)]
    pub(crate) feature_types: Vec<FeatureKindArg>,

    #[arg(long)]
    pub(crate) exact_only: bool,

    #[arg(long)]
    pub(crate) normalized_only: bool,

    #[arg(long)]
    pub(crate) output: Option<PathBuf>,

    #[arg(long)]
    pub(crate) json: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub(crate) enum FeatureKindArg {
    FormatMetadata,
    Section,
    Segment,
    EntryPoint,
    Library,
    Import,
    Export,
    Symbol,
    String,
    Capability,
    RuleMatch,
}

impl From<FeatureKindArg> for FeatureKind {
    fn from(value: FeatureKindArg) -> Self {
        match value {
            FeatureKindArg::FormatMetadata => Self::FormatMetadata,
            FeatureKindArg::Section => Self::Section,
            FeatureKindArg::Segment => Self::Segment,
            FeatureKindArg::EntryPoint => Self::EntryPoint,
            FeatureKindArg::Library => Self::Library,
            FeatureKindArg::Import => Self::Import,
            FeatureKindArg::Export => Self::Export,
            FeatureKindArg::Symbol => Self::Symbol,
            FeatureKindArg::String => Self::String,
            FeatureKindArg::Capability => Self::Capability,
            FeatureKindArg::RuleMatch => Self::RuleMatch,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub(crate) enum ValueMatchModeArg {
    Exact,
    Normalized,
    Contains,
}

impl From<ValueMatchModeArg> for ValueMatchMode {
    fn from(value: ValueMatchModeArg) -> Self {
        match value {
            ValueMatchModeArg::Exact => Self::Exact,
            ValueMatchModeArg::Normalized => Self::Normalized,
            ValueMatchModeArg::Contains => Self::Contains,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub(crate) enum FeatureMatchModeArg {
    Exact,
    Normalized,
    Both,
}

impl From<FeatureMatchModeArg> for FeatureMatchMode {
    fn from(value: FeatureMatchModeArg) -> Self {
        match value {
            FeatureMatchModeArg::Exact => Self::Exact,
            FeatureMatchModeArg::Normalized => Self::Normalized,
            FeatureMatchModeArg::Both => Self::Both,
        }
    }
}
