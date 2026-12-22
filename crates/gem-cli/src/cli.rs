//! Command-line argument definitions.

use std::path::PathBuf;

use clap::{ArgGroup, Args, Parser, Subcommand, ValueEnum};
use clap_complete::Shell;
use gem_core::{
    Confidence, DEFAULT_MAX_ARCHIVE_DEPTH, DEFAULT_MAX_COMPRESSION_RATIO, DEFAULT_MAX_ENTRIES,
    DEFAULT_MAX_ENTRY_SIZE, DEFAULT_MAX_FILE_SIZE, DEFAULT_MAX_IOCS, DEFAULT_MAX_STRING_LENGTH,
    DEFAULT_MAX_STRINGS, DEFAULT_MAX_TOTAL_UNCOMPRESSED, DEFAULT_MIN_STRING_LENGTH,
    DEFAULT_TLSH_MAX_DISTANCE, FeatureKind, ObservationType, VerificationStatus,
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
    /// Produce a one-command analyst dossier for one binary.
    Triage(TriageArgs),
    /// Render a deterministic Markdown dossier for one stored sample.
    Report(ReportArgs),
    /// Generate draft YARA rules from stored sample evidence.
    Yara(YaraArgs),
    /// Extract and categorize candidate IOCs from strings.
    Iocs(IocsArgs),
    /// Register, list, show, verify, export, and remove stored samples.
    Sample(SampleArgs),
    /// Add/list/remove analyst tags on stored samples.
    Tag(TagArgs),
    /// Add/list/remove analyst notes on stored samples.
    Note(NoteArgs),
    /// Manage case workspaces.
    Case(CaseArgs),
    /// Garbage-collect orphaned CAS blobs and temp files.
    Gc(GcArgs),
    /// Generate shell completion scripts.
    Completions(CompletionsArgs),
    /// Ingest, inspect, query, and export evidence and provenance.
    Evidence(EvidenceArgs),
    /// Import static-analysis results from YARA, capa, Ghidra, or FLOSS.
    Analysis(AnalysisArgs),
    /// Run focused native static research routines.
    Native(NativeArgs),
    /// Import manually collected GDB runtime evidence and correlate it.
    Runtime(RuntimeArgs),
    /// Ingest, query, and cluster local VX-Underground corpus archives.
    Corpus(CorpusArgs),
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
pub(crate) struct TriageArgs {
    /// Path to the file to triage.
    pub(crate) path: PathBuf,

    /// Import the sample into CAS and persist native inspection evidence first.
    #[arg(long)]
    pub(crate) store: bool,

    /// Directory for the registry database and stored samples.
    #[arg(long)]
    pub(crate) data_dir: Option<PathBuf>,

    /// Emit the dossier as deterministic JSON.
    #[arg(long)]
    pub(crate) json: bool,

    /// Refuse files larger than this many bytes.
    #[arg(long, default_value_t = DEFAULT_MAX_FILE_SIZE)]
    pub(crate) max_file_size: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub(crate) enum ReportFormatArg {
    Md,
}

#[derive(Debug, Args)]
pub(crate) struct ReportArgs {
    /// Stored sample SHA-256 to report on.
    pub(crate) sha256: String,

    /// Report format.
    #[arg(long, value_enum, default_value_t = ReportFormatArg::Md)]
    pub(crate) format: ReportFormatArg,

    /// Write the report to a file instead of stdout.
    #[arg(long)]
    pub(crate) output: Option<PathBuf>,

    /// Directory for the registry database and stored samples.
    #[arg(long)]
    pub(crate) data_dir: Option<PathBuf>,
}

#[derive(Debug, Args)]
pub(crate) struct YaraArgs {
    /// Directory for the registry database and stored samples.
    #[arg(long, global = true)]
    pub(crate) data_dir: Option<PathBuf>,

    #[command(subcommand)]
    pub(crate) action: YaraCommand,
}

#[derive(Debug, Subcommand)]
pub(crate) enum YaraCommand {
    /// Generate a clearly labeled unvalidated draft rule.
    Draft(YaraDraftArgs),
}

#[derive(Debug, Args)]
pub(crate) struct YaraDraftArgs {
    /// Stored sample SHA-256 used as the draft pivot.
    pub(crate) sha256: String,

    /// Also record local cluster sibling counts using this pivot.
    #[arg(long, value_enum)]
    pub(crate) cluster_by: Option<YaraClusterByArg>,

    /// Rule identifier (defaults to a deterministic SHA-256-derived name).
    #[arg(long)]
    pub(crate) rule_name: Option<String>,

    /// Write the draft to a file instead of stdout.
    #[arg(long)]
    pub(crate) output: Option<PathBuf>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub(crate) enum YaraClusterByArg {
    Imphash,
    #[value(name = "rich_hash", alias = "rich-hash")]
    RichHash,
    Tlsh,
}

#[derive(Debug, Args)]
pub(crate) struct IocsArgs {
    /// Path to the file to scan.
    pub(crate) path: PathBuf,

    /// Emit extracted candidate IOCs as JSON.
    #[arg(long)]
    pub(crate) json: bool,

    /// Maximum number of unique IOC entries retained.
    #[arg(long, default_value_t = DEFAULT_MAX_IOCS)]
    pub(crate) max_iocs: usize,

    /// Refuse files larger than this many bytes.
    #[arg(long, default_value_t = DEFAULT_MAX_FILE_SIZE)]
    pub(crate) max_file_size: u64,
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
    /// Export a stored sample (password-protected ZIP or explicit raw).
    Export(SampleExportArgs),
    /// Remove a stored sample record (optionally purge CAS blob).
    Remove(SampleRemoveArgs),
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

#[derive(Debug, Args)]
pub(crate) struct SampleExportArgs {
    pub(crate) sha256: String,
    #[arg(long)]
    pub(crate) zip: bool,
    #[arg(long)]
    pub(crate) raw: bool,
    #[arg(long = "i-understand-risks")]
    pub(crate) i_understand_risks: bool,
    #[arg(long)]
    pub(crate) password: Option<String>,
    #[arg(long)]
    pub(crate) password_env: Option<String>,
    #[arg(long)]
    pub(crate) vxug_default_password: bool,
    #[arg(short = 'o', long = "output")]
    pub(crate) output: PathBuf,
    #[arg(long)]
    pub(crate) force: bool,
    #[arg(long)]
    pub(crate) json: bool,
}

#[derive(Debug, Args)]
pub(crate) struct SampleRemoveArgs {
    pub(crate) sha256: String,
    #[arg(long)]
    pub(crate) purge_blob: bool,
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
    Floss,
}

impl From<AnalysisToolArg> for gem_core::AdapterKind {
    fn from(value: AnalysisToolArg) -> Self {
        match value {
            AnalysisToolArg::Yara => Self::Yara,
            AnalysisToolArg::Capa => Self::Capa,
            AnalysisToolArg::Ghidra => Self::Ghidra,
            AnalysisToolArg::Floss => Self::Floss,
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
pub(crate) struct CorpusArgs {
    #[arg(long, global = true)]
    pub(crate) data_dir: Option<PathBuf>,

    #[command(subcommand)]
    pub(crate) action: CorpusCommand,
}

#[derive(Debug, Subcommand)]
pub(crate) enum CorpusCommand {
    /// Import a local VX-Underground directory tree or archive.
    Import(CorpusImportArgs),
    /// Summarize stored corpus provenance.
    Stats(CorpusStatsArgs),
    /// Cluster corpus samples by exact PE pivots and TLSH.
    Cluster(CorpusClusterArgs),
    /// Render a deterministic Markdown overview of stored corpus evidence.
    Report(CorpusReportArgs),
    /// Show stored provenance for one sample SHA-256.
    Provenance(CorpusProvenanceArgs),
}

#[derive(Debug, Args)]
pub(crate) struct CorpusImportArgs {
    #[command(subcommand)]
    pub(crate) source: CorpusImportSource,
}

#[derive(Debug, Subcommand)]
pub(crate) enum CorpusImportSource {
    /// Import a local VX-Underground archive tree without network access.
    Vxug(CorpusImportVxugArgs),
}

#[derive(Debug, Args)]
pub(crate) struct CorpusImportVxugArgs {
    /// Local directory tree or archive file to scan.
    pub(crate) path: PathBuf,

    /// Read an explicit archive password from this environment variable.
    #[arg(long)]
    pub(crate) archive_password_env: Option<String>,

    /// Explicit archive password value (never logged or persisted).
    #[arg(long)]
    pub(crate) archive_password: Option<String>,

    /// Explicitly allow trying the conventional VX-Underground password.
    #[arg(long)]
    pub(crate) vxug_default_password: bool,

    /// Comma-separated binary formats to import (pe,elf).
    #[arg(long, default_value = "pe,elf")]
    pub(crate) formats: String,

    /// Compute and include PE pivot inspection details per sample.
    #[arg(long)]
    pub(crate) inspect: bool,

    /// Maximum nested archive depth (top-level archive is depth 1).
    #[arg(long, default_value_t = DEFAULT_MAX_ARCHIVE_DEPTH)]
    pub(crate) max_archive_depth: u32,

    /// Maximum number of archive entries inspected across one run.
    #[arg(long, default_value_t = DEFAULT_MAX_ENTRIES)]
    pub(crate) max_entries: usize,

    /// Maximum loose file size in bytes.
    #[arg(long, default_value_t = DEFAULT_MAX_ENTRY_SIZE)]
    pub(crate) max_file_size: u64,

    /// Maximum archive member size in bytes (defaults to --max-file-size).
    #[arg(long)]
    pub(crate) max_entry_size: Option<u64>,

    /// Maximum uncompressed bytes across one import run.
    #[arg(long, default_value_t = DEFAULT_MAX_TOTAL_UNCOMPRESSED)]
    pub(crate) max_total_uncompressed: u64,

    /// Maximum uncompressed/compressed ratio for entries over 1 MiB.
    #[arg(long, default_value_t = DEFAULT_MAX_COMPRESSION_RATIO)]
    pub(crate) max_compression_ratio: u64,

    /// Scan and report without writing samples or provenance.
    #[arg(long)]
    pub(crate) dry_run: bool,

    /// Corpus source layout name (currently vx-underground).
    #[arg(long, default_value = "vx-underground")]
    pub(crate) source: String,

    /// Emit the import summary as JSON.
    #[arg(long)]
    pub(crate) json: bool,
}

#[derive(Debug, Args)]
pub(crate) struct CorpusStatsArgs {
    #[arg(long)]
    pub(crate) source: Option<String>,

    #[arg(long)]
    pub(crate) collection: Option<String>,

    #[arg(long)]
    pub(crate) json: bool,
}

#[derive(Debug, Args)]
pub(crate) struct CorpusClusterArgs {
    #[arg(long, value_enum, default_value_t = CorpusByArg::All)]
    pub(crate) by: CorpusByArg,

    #[arg(long, default_value_t = 2)]
    pub(crate) min_size: usize,

    #[arg(long, default_value_t = DEFAULT_TLSH_MAX_DISTANCE)]
    pub(crate) max_distance: u32,

    /// Maximum samples with TLSH digests allowed for O(N^2) pairwise clustering.
    /// Fails closed with guidance when exceeded.
    #[arg(long, default_value_t = gem_store::DEFAULT_MAX_TLSH_SAMPLES)]
    pub(crate) max_tlsh_samples: usize,

    #[arg(long)]
    pub(crate) source: Option<String>,

    #[arg(long)]
    pub(crate) collection: Option<String>,

    #[arg(long)]
    pub(crate) json: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub(crate) enum CorpusByArg {
    Imphash,
    #[value(name = "rich_hash", alias = "rich-hash")]
    RichHash,
    #[value(name = "section_sha256", alias = "section-sha256")]
    SectionSha256,
    #[value(name = "overlay_sha256", alias = "overlay-sha256")]
    OverlaySha256,
    #[value(name = "resource_sha256", alias = "resource-sha256")]
    ResourceSha256,
    #[value(name = "normalized_imports", alias = "normalized-imports")]
    NormalizedImports,
    #[value(name = "elf_build_id", alias = "elf-build-id")]
    ElfBuildId,
    #[value(name = "elf_import_hash", alias = "elf-import-hash")]
    ElfImportHash,
    Tlsh,
    All,
}

#[derive(Debug, Args)]
pub(crate) struct CorpusReportArgs {
    /// Restrict the report to one corpus collection label.
    #[arg(long)]
    pub(crate) collection: Option<String>,

    /// Report format.
    #[arg(long, value_enum, default_value_t = ReportFormatArg::Md)]
    pub(crate) format: ReportFormatArg,

    /// Write the report to a file instead of stdout.
    #[arg(long)]
    pub(crate) output: Option<PathBuf>,
}

#[derive(Debug, Args)]
pub(crate) struct CorpusProvenanceArgs {
    pub(crate) sha256: String,

    #[arg(long)]
    pub(crate) json: bool,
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

#[derive(Debug, Args)]
pub(crate) struct TagArgs {
    #[arg(long, global = true)]
    pub(crate) data_dir: Option<PathBuf>,
    #[command(subcommand)]
    pub(crate) action: TagCommand,
}

#[derive(Debug, Subcommand)]
pub(crate) enum TagCommand {
    Add(TagAddArgs),
    Remove(TagRemoveArgs),
    List(TagListArgs),
}

#[derive(Debug, Args)]
pub(crate) struct TagAddArgs {
    pub(crate) sha256: String,
    pub(crate) tag: String,
    #[arg(long)]
    pub(crate) json: bool,
}

#[derive(Debug, Args)]
pub(crate) struct TagRemoveArgs {
    pub(crate) sha256: String,
    pub(crate) tag: String,
    #[arg(long)]
    pub(crate) json: bool,
}

#[derive(Debug, Args)]
pub(crate) struct TagListArgs {
    pub(crate) sha256: Option<String>,
    #[arg(long)]
    pub(crate) json: bool,
}

#[derive(Debug, Args)]
pub(crate) struct NoteArgs {
    #[arg(long, global = true)]
    pub(crate) data_dir: Option<PathBuf>,
    #[command(subcommand)]
    pub(crate) action: NoteCommand,
}

#[derive(Debug, Subcommand)]
pub(crate) enum NoteCommand {
    Add(NoteAddArgs),
    List(NoteListArgs),
    Remove(NoteRemoveArgs),
}

#[derive(Debug, Args)]
pub(crate) struct NoteAddArgs {
    pub(crate) sha256: String,
    pub(crate) text: String,
    #[arg(long)]
    pub(crate) json: bool,
}

#[derive(Debug, Args)]
pub(crate) struct NoteListArgs {
    pub(crate) sha256: String,
    #[arg(long)]
    pub(crate) json: bool,
}

#[derive(Debug, Args)]
pub(crate) struct NoteRemoveArgs {
    pub(crate) note_id: i64,
    #[arg(long)]
    pub(crate) json: bool,
}

#[derive(Debug, Args)]
pub(crate) struct CaseArgs {
    #[arg(long, global = true)]
    pub(crate) data_dir: Option<PathBuf>,
    #[command(subcommand)]
    pub(crate) action: CaseCommand,
}

#[derive(Debug, Subcommand)]
pub(crate) enum CaseCommand {
    Create(CaseCreateArgs),
    Add(CaseAddArgs),
    Remove(CaseRemoveArgs),
    Show(CaseShowArgs),
    List(CaseListArgs),
}

#[derive(Debug, Args)]
pub(crate) struct CaseCreateArgs {
    pub(crate) case_id: String,
    #[arg(long)]
    pub(crate) title: Option<String>,
    #[arg(long)]
    pub(crate) json: bool,
}

#[derive(Debug, Args)]
pub(crate) struct CaseAddArgs {
    pub(crate) case_id: String,
    pub(crate) sha256: String,
    #[arg(long)]
    pub(crate) json: bool,
}

#[derive(Debug, Args)]
pub(crate) struct CaseRemoveArgs {
    pub(crate) case_id: String,
    pub(crate) sha256: String,
    #[arg(long)]
    pub(crate) json: bool,
}

#[derive(Debug, Args)]
pub(crate) struct CaseShowArgs {
    pub(crate) case_id: String,
    #[arg(long)]
    pub(crate) json: bool,
}

#[derive(Debug, Args)]
pub(crate) struct CaseListArgs {
    #[arg(long)]
    pub(crate) json: bool,
}

#[derive(Debug, Args)]
pub(crate) struct GcArgs {
    #[arg(long)]
    pub(crate) data_dir: Option<PathBuf>,
    #[arg(long)]
    pub(crate) dry_run: bool,
    #[arg(long)]
    pub(crate) json: bool,
}

#[derive(Debug, Args)]
pub(crate) struct CompletionsArgs {
    pub(crate) shell: Shell,
}
