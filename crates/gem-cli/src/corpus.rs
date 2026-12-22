//! Local VX-Underground corpus ingestion and query command handlers.
//!
//! Ingestion is strictly offline: it reads local files only, treats archive
//! member names as display/provenance labels, and writes decompressed bytes
//! straight into the SHA-256 content-addressed store.

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fmt;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use gem_core::{
    ArchiveBudget, ArchiveChainEntry, ArchiveDiagnostic, ArchiveKind, ArchiveOptions,
    ArchivePasswords, CompanionReport, CorpusProvenance, DEFAULT_MAX_ENTRY_SIZE, FileFormat,
    InspectionOptions, PePivots, PeTriage, VXUG_DEFAULT_PASSWORD, VXUG_SOURCE, VxugLocation,
    classify_vxug_relative, compute_pe_pivots, identify, read_archive, select_companion_reports,
    sha256_file, sha256_hex, triage_pe_bytes,
};
use gem_store::{
    CORPUS_SCHEMA_VERSION, CorpusClusterQuery, CorpusPivotKind, CorpusStats, ImportStatus,
    ProvenanceLinkOutcome, Registry, SampleRecord, StoreError, StoredCorpusProvenance,
    validate_sha256,
};
use serde::Serialize;
use serde_json::{Value, json};

use crate::cli::{
    CorpusArgs, CorpusByArg, CorpusClusterArgs, CorpusCommand, CorpusImportSource,
    CorpusImportVxugArgs, CorpusProvenanceArgs, CorpusStatsArgs,
};
use crate::sample::resolve_data_root;

const IMPORT_SUMMARY_SCHEMA_VERSION: u32 = 1;
const IMPORT_CHUNK_SIZE: usize = 100;

pub(crate) fn run(args: CorpusArgs, out: &mut impl Write) -> Result<ExitCode, Box<dyn Error>> {
    let root = resolve_data_root(args.data_dir);
    match args.action {
        CorpusCommand::Import(import) => match import.source {
            CorpusImportSource::Vxug(vxug_args) => run_import_vxug(&root, vxug_args, out),
        },
        CorpusCommand::Stats(stats) => run_stats(&root, stats, out),
        CorpusCommand::Cluster(cluster) => run_cluster(&root, cluster, out),
        CorpusCommand::Report(report) => crate::report::run_corpus(&root, report, out),
        CorpusCommand::Provenance(provenance) => run_provenance(&root, provenance, out),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FormatFilter {
    pe: bool,
    elf: bool,
}

impl FormatFilter {
    fn parse(value: &str) -> Result<Self, Box<dyn Error>> {
        let mut filter = Self {
            pe: false,
            elf: false,
        };
        let mut saw_token = false;
        for raw in value.split(',') {
            let token = raw.trim().to_ascii_lowercase();
            if token.is_empty() {
                continue;
            }
            saw_token = true;
            match token.as_str() {
                "pe" => filter.pe = true,
                "elf" => filter.elf = true,
                other => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!(
                            "unsupported corpus format filter {other:?}; expected pe and/or elf"
                        ),
                    )
                    .into());
                }
            }
        }
        if !saw_token || (!filter.pe && !filter.elf) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "at least one corpus format filter (pe or elf) is required",
            )
            .into());
        }
        Ok(filter)
    }

    fn allows(self, format: FileFormat) -> bool {
        match format {
            FileFormat::Pe => self.pe,
            FileFormat::Elf => self.elf,
            FileFormat::Unknown => false,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
struct CorpusInspection {
    sha256: String,
    path: String,
    size_bytes: u64,
    format: String,
    pe_triage: Option<PeTriage>,
    pe_pivots: PePivots,
}

#[derive(Debug, Clone, Serialize)]
struct CorpusImportSummary {
    schema_version: u32,
    source: String,
    data_root: String,
    input_path: String,
    dry_run: bool,
    scanned_files: u64,
    archive_entries_seen: u64,
    archives_opened: u64,
    samples_imported: u64,
    pe_imported: u64,
    elf_imported: u64,
    pe_samples_seen: u64,
    elf_samples_seen: u64,
    duplicate_cas_hits: u64,
    provenance_links_created: u64,
    duplicate_provenance_links: u64,
    cross_collection_provenance_links: u64,
    companion_hashes: u64,
    skipped_non_binaries: u64,
    skipped_format_filtered: u64,
    skipped_oversize: u64,
    diagnostics: Vec<ArchiveDiagnostic>,
    inspections: Vec<CorpusInspection>,
}

impl CorpusImportSummary {
    fn new(source: String, input_path: String, data_root: String, dry_run: bool) -> Self {
        Self {
            schema_version: IMPORT_SUMMARY_SCHEMA_VERSION,
            source,
            data_root,
            input_path,
            dry_run,
            scanned_files: 0,
            archive_entries_seen: 0,
            archives_opened: 0,
            samples_imported: 0,
            pe_imported: 0,
            elf_imported: 0,
            pe_samples_seen: 0,
            elf_samples_seen: 0,
            duplicate_cas_hits: 0,
            provenance_links_created: 0,
            duplicate_provenance_links: 0,
            cross_collection_provenance_links: 0,
            companion_hashes: 0,
            skipped_non_binaries: 0,
            skipped_format_filtered: 0,
            skipped_oversize: 0,
            diagnostics: Vec::new(),
            inspections: Vec::new(),
        }
    }

    fn sort_deterministic(&mut self) {
        self.diagnostics.sort_by(|left, right| {
            left.archive
                .cmp(&right.archive)
                .then_with(|| left.member.cmp(&right.member))
                .then_with(|| left.code.cmp(&right.code))
                .then_with(|| left.message.cmp(&right.message))
        });
        self.inspections.sort_by(|left, right| {
            left.path
                .cmp(&right.path)
                .then_with(|| left.sha256.cmp(&right.sha256))
        });
    }
}

struct ImportConfig {
    archive_options: ArchiveOptions,
    formats: FormatFilter,
    inspect: bool,
    dry_run: bool,
    source: String,
    max_file_size: u64,
    passwords: ArchivePasswords,
    inspection_options: InspectionOptions,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct LooseFile {
    relative_path: String,
    display_archive_name: String,
    location_hint: String,
    path: PathBuf,
}

struct ImportSink {
    registry: Option<Registry>,
    summary: CorpusImportSummary,
    companion_documents: Vec<(String, CompanionReport)>,
    seen_sample_sha: BTreeSet<String>,
    dry_provenance_keys: BTreeSet<String>,
    inspected_sha: BTreeSet<String>,
    sample_labels_seen: BTreeMap<String, (BTreeSet<String>, BTreeSet<String>)>,
    chunk_pending: usize,
    chunk_open: bool,
}

impl ImportSink {
    fn new(registry: Option<Registry>, summary: CorpusImportSummary) -> Self {
        Self {
            registry,
            summary,
            companion_documents: Vec::new(),
            seen_sample_sha: BTreeSet::new(),
            dry_provenance_keys: BTreeSet::new(),
            inspected_sha: BTreeSet::new(),
            sample_labels_seen: BTreeMap::new(),
            chunk_pending: 0,
            chunk_open: false,
        }
    }

    fn begin_chunk(&mut self) -> Result<(), Box<dyn Error>> {
        let Some(registry) = self.registry.as_mut() else {
            return Ok(());
        };
        if !self.chunk_open {
            registry.begin_chunk_transaction()?;
            self.chunk_open = true;
            self.chunk_pending = 0;
        }
        Ok(())
    }

    fn commit_chunk(&mut self) -> Result<(), Box<dyn Error>> {
        let Some(registry) = self.registry.as_mut() else {
            return Ok(());
        };
        if self.chunk_open {
            registry.commit_chunk_transaction()?;
            self.chunk_open = false;
            self.chunk_pending = 0;
        }
        Ok(())
    }

    fn rollback_chunk(&mut self) {
        if let Some(registry) = self.registry.as_mut() {
            if self.chunk_open {
                registry.rollback_chunk_transaction();
                self.chunk_open = false;
                self.chunk_pending = 0;
            }
        }
    }

    fn note_chunk_write(&mut self, display_path: &str, member_path: Option<&str>) {
        if self.registry.is_none() {
            return;
        }
        self.chunk_pending = self.chunk_pending.saturating_add(1);
        if self.chunk_pending >= IMPORT_CHUNK_SIZE {
            if let Err(error) = self.commit_chunk() {
                self.push_diagnostic(
                    display_path,
                    member_path,
                    "transaction_commit_failed",
                    format!("chunk commit failed: {error}"),
                );
                self.rollback_chunk();
            }
            if let Err(error) = self.begin_chunk() {
                self.push_diagnostic(
                    display_path,
                    member_path,
                    "transaction_begin_failed",
                    format!("chunk begin failed: {error}"),
                );
            }
        }
    }

    fn add_companion_document(&mut self, relative_path: String, report: CompanionReport) {
        if let Some(existing) = self
            .companion_documents
            .iter()
            .find(|(path, _)| path == &relative_path)
        {
            if existing.1.sha256 == report.sha256 {
                return;
            }
        }
        self.companion_documents.push((relative_path, report));
        self.summary.companion_hashes = self.summary.companion_hashes.saturating_add(1);
    }

    fn process_payload(
        &mut self,
        bytes: &[u8],
        display_path: &str,
        member_path: Option<&str>,
        location: &VxugLocation,
        archive_chain: Vec<ArchiveChainEntry>,
        config: &ImportConfig,
    ) {
        if let Some(path) = member_path
            && is_companion_document_path(path, false)
        {
            if let Some(report) = archive_companion_report(path, bytes) {
                self.summary.companion_hashes = self.summary.companion_hashes.saturating_add(1);
                self.companion_documents
                    .push((format!("{display_path}!/{path}"), report));
            }
            return;
        }

        let format = identify(bytes).format;
        match format {
            FileFormat::Pe | FileFormat::Elf => {}
            FileFormat::Unknown => {
                self.summary.skipped_non_binaries =
                    self.summary.skipped_non_binaries.saturating_add(1);
                return;
            }
        }
        match format {
            FileFormat::Pe => {
                self.summary.pe_samples_seen = self.summary.pe_samples_seen.saturating_add(1);
            }
            FileFormat::Elf => {
                self.summary.elf_samples_seen = self.summary.elf_samples_seen.saturating_add(1);
            }
            FileFormat::Unknown => {}
        }
        if !config.formats.allows(format) {
            self.summary.skipped_format_filtered =
                self.summary.skipped_format_filtered.saturating_add(1);
            return;
        }

        let companions = select_companion_reports(location, &self.companion_documents);
        let provenance = CorpusProvenance::vxug(
            location.collection.clone(),
            location.folder_label.clone(),
            archive_chain,
            companions,
        );

        if config.dry_run {
            let sha256 = sha256_hex(bytes);
            if self.seen_sample_sha.insert(sha256.clone()) {
                self.summary.samples_imported = self.summary.samples_imported.saturating_add(1);
                if format == FileFormat::Pe {
                    self.summary.pe_imported = self.summary.pe_imported.saturating_add(1);
                } else {
                    self.summary.elf_imported = self.summary.elf_imported.saturating_add(1);
                }
            } else {
                self.summary.duplicate_cas_hits = self.summary.duplicate_cas_hits.saturating_add(1);
            }
            let key = dry_provenance_key(&sha256, &provenance);
            let new_link = self.dry_provenance_keys.insert(key);
            self.account_provenance_link(&sha256, location, new_link);
            self.record_inspection(&sha256, bytes, display_path, format, config.inspect);
            return;
        }

        let import_outcome = {
            let Some(registry) = self.registry.as_mut() else {
                self.push_diagnostic(
                    display_path,
                    member_path,
                    "internal_error",
                    "import registry was not initialized",
                );
                return;
            };
            registry.import_bytes(bytes, Some(display_path), &config.inspection_options)
        };
        let outcome = match import_outcome {
            Ok(outcome) => outcome,
            Err(error) => {
                self.push_diagnostic(
                    display_path,
                    member_path,
                    "import_failed",
                    format!("sample bytes could not be imported: {error}"),
                );
                return;
            }
        };
        let sample_sha256 = outcome.sample.sha256.clone();
        match outcome.status {
            ImportStatus::Imported => {
                self.summary.samples_imported = self.summary.samples_imported.saturating_add(1);
                if format == FileFormat::Pe {
                    self.summary.pe_imported = self.summary.pe_imported.saturating_add(1);
                } else {
                    self.summary.elf_imported = self.summary.elf_imported.saturating_add(1);
                }
            }
            ImportStatus::Duplicate => {
                self.summary.duplicate_cas_hits = self.summary.duplicate_cas_hits.saturating_add(1);
            }
        }
        self.seen_sample_sha.insert(sample_sha256.clone());

        let link_result = {
            let Some(registry) = self.registry.as_mut() else {
                return;
            };
            registry.link_corpus_provenance(&sample_sha256, &provenance)
        };
        match link_result {
            Ok(link_outcome) => {
                let created = link_outcome.created;
                if !created {
                    self.summary.duplicate_provenance_links =
                        self.summary.duplicate_provenance_links.saturating_add(1);
                }
                self.account_provenance_link_with_outcome(&sample_sha256, location, &link_outcome);
            }
            Err(error) => {
                self.push_diagnostic(
                    display_path,
                    member_path,
                    "provenance_link_failed",
                    format!("provenance could not be linked: {error}"),
                );
            }
        }
        self.note_chunk_write(display_path, member_path);
        self.record_inspection(&sample_sha256, bytes, display_path, format, config.inspect);
    }

    fn account_provenance_link(
        &mut self,
        sample_sha256: &str,
        location: &VxugLocation,
        created: bool,
    ) {
        if !created {
            self.summary.duplicate_provenance_links =
                self.summary.duplicate_provenance_links.saturating_add(1);
            return;
        }
        self.summary.provenance_links_created =
            self.summary.provenance_links_created.saturating_add(1);
        let labels = self
            .sample_labels_seen
            .entry(sample_sha256.to_string())
            .or_default();
        let had_labels = !labels.0.is_empty() || !labels.1.is_empty();
        let introduces_new =
            !labels.0.contains(&location.collection) || !labels.1.contains(&location.folder_label);
        if had_labels && introduces_new {
            self.summary.cross_collection_provenance_links = self
                .summary
                .cross_collection_provenance_links
                .saturating_add(1);
        }
        labels.0.insert(location.collection.clone());
        labels.1.insert(location.folder_label.clone());
    }

    fn account_provenance_link_with_outcome(
        &mut self,
        sample_sha256: &str,
        location: &VxugLocation,
        outcome: &ProvenanceLinkOutcome,
    ) {
        self.account_provenance_link(sample_sha256, location, outcome.created);
    }

    fn record_inspection(
        &mut self,
        sha256: &str,
        bytes: &[u8],
        display_path: &str,
        format: FileFormat,
        inspect: bool,
    ) {
        if !inspect || !self.inspected_sha.insert(sha256.to_string()) {
            return;
        }
        let (pe_triage, pe_pivots) = if format == FileFormat::Pe {
            (triage_pe_bytes(bytes), compute_pe_pivots(bytes))
        } else {
            (None, PePivots::default())
        };
        let format_name = if format == FileFormat::Pe {
            "pe"
        } else {
            "elf"
        };
        self.summary.inspections.push(CorpusInspection {
            sha256: sha256.to_string(),
            path: display_path.to_string(),
            size_bytes: bytes.len() as u64,
            format: format_name.to_string(),
            pe_triage,
            pe_pivots,
        });
    }

    fn push_diagnostic(
        &mut self,
        archive: &str,
        member: Option<&str>,
        code: &str,
        message: impl Into<String>,
    ) {
        self.summary.diagnostics.push(ArchiveDiagnostic {
            archive: display_bounded(archive),
            member: member.map(display_bounded),
            code: code.to_string(),
            message: message.into(),
        });
    }
}

fn dry_provenance_key(sha256: &str, provenance: &CorpusProvenance) -> String {
    let value = json!({
        "sha256": sha256,
        "collection": provenance.collection,
        "folder_label": provenance.folder_label,
        "archive_chain": provenance.archive_chain,
        "companion_reports": provenance.companion_reports,
    });
    serde_json::to_string(&value).unwrap_or_else(|_| {
        format!(
            "{}|{}|{}|{}",
            sha256,
            provenance.collection,
            provenance.folder_label,
            provenance.archive_chain.len()
        )
    })
}

fn build_passwords(args: &CorpusImportVxugArgs) -> Result<ArchivePasswords, Box<dyn Error>> {
    let mut candidates = Vec::new();
    if let Some(password) = &args.archive_password {
        candidates.push(password.clone());
    }
    if let Some(variable) = &args.archive_password_env {
        let value = std::env::var(variable).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("archive password environment variable {variable:?} is not set"),
            )
        })?;
        candidates.push(value);
    }
    if args.vxug_default_password {
        candidates.push(VXUG_DEFAULT_PASSWORD.to_string());
    }
    Ok(ArchivePasswords::new(candidates))
}

fn run_import_vxug(
    root: &Path,
    args: CorpusImportVxugArgs,
    out: &mut impl Write,
) -> Result<ExitCode, Box<dyn Error>> {
    if args.source != VXUG_SOURCE {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "unsupported corpus source {:?}; only {VXUG_SOURCE:?} is supported",
                args.source
            ),
        )
        .into());
    }
    if args.max_archive_depth == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "maximum archive depth must be at least 1",
        )
        .into());
    }
    if args.max_file_size == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "maximum loose file size must be at least 1 byte",
        )
        .into());
    }

    let formats = FormatFilter::parse(&args.formats)?;
    let max_entry_size = args.max_entry_size.unwrap_or(DEFAULT_MAX_ENTRY_SIZE);
    let archive_options = ArchiveOptions {
        max_archive_depth: args.max_archive_depth,
        max_entries: args.max_entries,
        max_entry_size,
        max_total_uncompressed: args.max_total_uncompressed,
        max_compression_ratio: args.max_compression_ratio,
    };
    archive_options
        .validate()
        .map_err(|message| io::Error::new(io::ErrorKind::InvalidInput, message))?;
    let passwords = build_passwords(&args)?;
    let inspection_max_size = args.max_file_size.max(max_entry_size);
    let inspection_options = InspectionOptions {
        include_strings: false,
        max_file_size: inspection_max_size,
        ..InspectionOptions::default()
    };
    inspection_options.validate()?;

    let config = ImportConfig {
        archive_options,
        formats,
        inspect: args.inspect,
        dry_run: args.dry_run,
        source: VXUG_SOURCE.to_string(),
        max_file_size: args.max_file_size,
        passwords,
        inspection_options,
    };

    let input_path = args.path.clone();
    let metadata = fs::symlink_metadata(&input_path)?;
    if metadata.file_type().is_symlink() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("refusing to scan symbolic link {}", input_path.display()),
        )
        .into());
    }
    if !metadata.is_dir() && !metadata.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "{} is neither a directory nor a regular file",
                input_path.display()
            ),
        )
        .into());
    }

    let data_root_display;
    let registry = if args.dry_run {
        data_root_display = root.display().to_string();
        None
    } else {
        let registry = Registry::open(root)?;
        data_root_display = registry.root().display().to_string();
        Some(registry)
    };
    let mut sink = ImportSink::new(
        registry,
        CorpusImportSummary::new(
            config.source.clone(),
            input_path.display().to_string(),
            data_root_display,
            args.dry_run,
        ),
    );

    let mut diagnostics = Vec::new();
    let mut files = Vec::new();
    let mut scanned_files = 0_u64;
    if metadata.is_dir() {
        collect_loose_files(
            &input_path,
            &input_path,
            "",
            &mut files,
            &mut diagnostics,
            &mut scanned_files,
        )?;
    } else {
        scanned_files = 1;
        let name = input_path
            .file_name()
            .map(|value| value.to_string_lossy().into_owned())
            .unwrap_or_else(|| "file".to_string());
        let relative = display_path(&name);
        files.push(LooseFile {
            relative_path: relative.clone(),
            display_archive_name: relative,
            location_hint: display_path(&input_path.to_string_lossy()),
            path: input_path.clone(),
        });
    }
    files.sort_by(|left, right| {
        left.relative_path
            .cmp(&right.relative_path)
            .then_with(|| left.display_archive_name.cmp(&right.display_archive_name))
    });
    sink.summary.scanned_files = sink.summary.scanned_files.saturating_add(scanned_files);

    let mut companion_paths = BTreeSet::new();
    for file in &files {
        if !is_companion_document_path(&file.relative_path, true) {
            continue;
        }
        companion_paths.insert(file.relative_path.clone());
        let report_result = companion_file_report(&file.path, &file.relative_path);
        match report_result {
            Ok(report) => sink.add_companion_document(file.relative_path.clone(), report),
            Err(error) => sink.push_diagnostic(
                &file.relative_path,
                None,
                "read_failed",
                format!("companion document could not be hashed: {error}"),
            ),
        }
    }

    let budget = std::cell::RefCell::new(ArchiveBudget::default());
    if let Err(error) = sink.begin_chunk() {
        sink.rollback_chunk();
        return Err(error);
    }
    for file in &files {
        if companion_paths.contains(&file.relative_path) {
            continue;
        }
        process_loose_file(file, &config, &mut sink, &budget, &mut diagnostics);
    }
    if let Err(error) = sink.commit_chunk() {
        sink.rollback_chunk();
        return Err(error);
    }

    sink.summary.archive_entries_seen = budget.borrow().entries_seen as u64;
    sink.summary.diagnostics.append(&mut diagnostics);
    sink.summary.sort_deterministic();

    let summary = &sink.summary;
    if args.json {
        write_json(out, &serde_json::to_value(summary)?)?;
    } else {
        print_import_summary(summary, out)?;
    }
    Ok(ExitCode::SUCCESS)
}

enum BoundedReadError {
    TooLarge,
    Io(io::Error),
}

impl fmt::Display for BoundedReadError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLarge => formatter.write_str("file exceeds the configured size limit"),
            Self::Io(error) => write!(formatter, "{error}"),
        }
    }
}

fn read_file_bounded(path: &Path, limit: u64) -> Result<Vec<u8>, BoundedReadError> {
    let file = File::open(path).map_err(BoundedReadError::Io)?;
    let mut data = Vec::new();
    file.take(limit.saturating_add(1))
        .read_to_end(&mut data)
        .map_err(BoundedReadError::Io)?;
    if data.len() as u64 > limit {
        return Err(BoundedReadError::TooLarge);
    }
    Ok(data)
}

fn read_file_prefix(path: &Path, length: usize) -> io::Result<Vec<u8>> {
    let file = File::open(path)?;
    let mut data = Vec::new();
    file.take(length as u64).read_to_end(&mut data)?;
    Ok(data)
}

fn collect_loose_files(
    root: &Path,
    directory: &Path,
    prefix: &str,
    files: &mut Vec<LooseFile>,
    diagnostics: &mut Vec<ArchiveDiagnostic>,
    scanned_files: &mut u64,
) -> Result<(), Box<dyn Error>> {
    let mut entries = fs::read_dir(directory)?.collect::<Result<Vec<_>, io::Error>>()?;
    entries.sort_by_key(|entry| entry.file_name());
    for entry in entries {
        let path = entry.path();
        let name = display_path(&entry.file_name().to_string_lossy());
        let relative = if prefix.is_empty() {
            name.clone()
        } else {
            format!("{prefix}/{name}")
        };
        let metadata = match fs::symlink_metadata(&path) {
            Ok(metadata) => metadata,
            Err(error) => {
                diagnostics.push(ArchiveDiagnostic {
                    archive: relative,
                    member: None,
                    code: "read_failed".to_string(),
                    message: format!("could not read filesystem metadata: {error}"),
                });
                continue;
            }
        };
        let file_type = metadata.file_type();
        if file_type.is_symlink() {
            diagnostics.push(ArchiveDiagnostic {
                archive: relative,
                member: None,
                code: "symlink_or_special_file".to_string(),
                message: "rejected symbolic link while scanning corpus tree".to_string(),
            });
            continue;
        }
        if file_type.is_dir() {
            collect_loose_files(root, &path, &relative, files, diagnostics, scanned_files)?;
            continue;
        }
        if !file_type.is_file() {
            diagnostics.push(ArchiveDiagnostic {
                archive: relative,
                member: None,
                code: "symlink_or_special_file".to_string(),
                message: "rejected special filesystem entry while scanning corpus tree".to_string(),
            });
            continue;
        }
        *scanned_files = scanned_files.saturating_add(1);
        files.push(LooseFile {
            relative_path: relative.clone(),
            display_archive_name: relative.clone(),
            location_hint: relative,
            path,
        });
    }
    let _ = root;
    Ok(())
}

fn process_loose_file(
    file: &LooseFile,
    config: &ImportConfig,
    sink: &mut ImportSink,
    budget: &std::cell::RefCell<ArchiveBudget>,
    diagnostics: &mut Vec<ArchiveDiagnostic>,
) {
    let prefix = match read_file_prefix(&file.path, 8) {
        Ok(prefix) => prefix,
        Err(error) => {
            diagnostics.push(ArchiveDiagnostic {
                archive: file.relative_path.clone(),
                member: None,
                code: "read_failed".to_string(),
                message: format!("could not read file: {error}"),
            });
            return;
        }
    };
    let location = resolve_location(file);
    if let Some(kind) = ArchiveKind::detect(&prefix) {
        let bytes =
            match read_file_bounded(&file.path, config.archive_options.max_total_uncompressed) {
                Ok(bytes) => bytes,
                Err(error) => {
                    if matches!(error, BoundedReadError::TooLarge) {
                        sink.summary.skipped_oversize =
                            sink.summary.skipped_oversize.saturating_add(1);
                    }
                    diagnostics.push(ArchiveDiagnostic {
                        archive: file.relative_path.clone(),
                        member: None,
                        code: if matches!(error, BoundedReadError::TooLarge) {
                            "archive_too_large"
                        } else {
                            "read_failed"
                        }
                        .to_string(),
                        message: format!("archive container could not be read safely: {error}"),
                    });
                    return;
                }
            };
        let opened = process_archive(
            kind,
            &bytes,
            &file.display_archive_name,
            1,
            Vec::new(),
            &location,
            config,
            sink,
            budget,
            diagnostics,
        );
        if opened {
            sink.summary.archives_opened = sink.summary.archives_opened.saturating_add(1);
        }
        return;
    }

    let bytes = match read_file_bounded(&file.path, config.max_file_size) {
        Ok(bytes) => bytes,
        Err(BoundedReadError::TooLarge) => {
            sink.summary.skipped_oversize = sink.summary.skipped_oversize.saturating_add(1);
            diagnostics.push(ArchiveDiagnostic {
                archive: file.relative_path.clone(),
                member: None,
                code: "file_too_large".to_string(),
                message: format!(
                    "file exceeds the configured maximum loose file size of {} bytes",
                    config.max_file_size
                ),
            });
            return;
        }
        Err(BoundedReadError::Io(error)) => {
            diagnostics.push(ArchiveDiagnostic {
                archive: file.relative_path.clone(),
                member: None,
                code: "read_failed".to_string(),
                message: format!("could not read file: {error}"),
            });
            return;
        }
    };
    sink.process_payload(
        &bytes,
        &file.relative_path,
        None,
        &location,
        Vec::new(),
        config,
    );
}

#[allow(clippy::too_many_arguments)]
fn process_archive(
    kind: ArchiveKind,
    archive_bytes: &[u8],
    archive_display_path: &str,
    depth: u32,
    chain_before: Vec<ArchiveChainEntry>,
    location: &VxugLocation,
    config: &ImportConfig,
    sink: &mut ImportSink,
    budget: &std::cell::RefCell<ArchiveBudget>,
    diagnostics: &mut Vec<ArchiveDiagnostic>,
) -> bool {
    let archive_sha256 = sha256_hex(archive_bytes);
    let mut archive_diagnostics = Vec::new();
    let options = &config.archive_options;
    let opened = read_archive(
        kind,
        archive_bytes,
        archive_display_path,
        options,
        &config.passwords,
        budget,
        &mut archive_diagnostics,
        &mut |member| {
            let mut member_chain = chain_before.clone();
            member_chain.push(ArchiveChainEntry {
                archive_sha256: archive_sha256.clone(),
                archive_name: archive_name_from_display(archive_display_path),
                member_path: member.path.clone(),
            });
            let member_display = format!("{archive_display_path}!/{}", member.path);
            if let Some(nested_kind) = ArchiveKind::detect(&member.data) {
                if depth >= options.max_archive_depth {
                    diagnostics.push(ArchiveDiagnostic {
                        archive: display_bounded(archive_display_path),
                        member: Some(display_bounded(&member.path)),
                        code: "max_archive_depth_exceeded".to_string(),
                        message: format!(
                            "nested archive exceeds the maximum archive depth of {}",
                            options.max_archive_depth
                        ),
                    });
                    return;
                }
                let nested_opened = process_archive(
                    nested_kind,
                    &member.data,
                    &member_display,
                    depth.saturating_add(1),
                    member_chain,
                    location,
                    config,
                    sink,
                    budget,
                    diagnostics,
                );
                if nested_opened {
                    sink.summary.archives_opened = sink.summary.archives_opened.saturating_add(1);
                }
            } else {
                sink.process_payload(
                    &member.data,
                    &member_display,
                    Some(&member.path),
                    location,
                    member_chain,
                    config,
                );
            }
        },
    );
    diagnostics.append(&mut archive_diagnostics);
    opened
}

fn resolve_location(file: &LooseFile) -> VxugLocation {
    let hinted = classify_vxug_relative(&file.location_hint);
    if hinted.collection != "unclassified" {
        return hinted;
    }
    classify_vxug_relative(&file.relative_path)
}

fn companion_file_report(
    path: &Path,
    relative_path: &str,
) -> Result<CompanionReport, Box<dyn Error>> {
    let metadata = fs::symlink_metadata(path)?;
    if metadata.file_type().is_symlink() || !metadata.file_type().is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "companion document is not a regular file",
        )
        .into());
    }
    let sha256 = sha256_file(path)?;
    Ok(CompanionReport {
        filename: file_name_component(relative_path).to_string(),
        sha256,
        size_bytes: metadata.len(),
    })
}

fn archive_companion_report(path: &str, bytes: &[u8]) -> Option<CompanionReport> {
    Some(CompanionReport {
        filename: file_name_component(path).to_string(),
        sha256: sha256_hex(bytes),
        size_bytes: bytes.len() as u64,
    })
}

fn file_name_component(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

fn extension_lower(path: &str) -> String {
    let file_name = file_name_component(path);
    file_name
        .rsplit_once('.')
        .map(|(_, extension)| extension.to_ascii_lowercase())
        .unwrap_or_default()
}

fn is_companion_document_path(path: &str, filter_clutter: bool) -> bool {
    let extension = extension_lower(path);
    if !matches!(extension.as_str(), "pdf" | "txt" | "md") {
        return false;
    }
    if !filter_clutter {
        return true;
    }
    let file_name = file_name_component(path).to_ascii_lowercase();
    !(file_name.starts_with("readme") || file_name.starts_with("license"))
}

fn display_path(value: &str) -> String {
    value
        .chars()
        .map(|character| if character == '\\' { '/' } else { character })
        .filter(|character| !character.is_control())
        .collect()
}

fn archive_name_from_display(value: &str) -> String {
    value.rsplit('/').next().unwrap_or(value).to_string()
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

fn print_import_summary(
    summary: &CorpusImportSummary,
    out: &mut impl Write,
) -> Result<(), Box<dyn Error>> {
    writeln!(
        out,
        "corpus import ({}) dry_run={} data={}",
        summary.source, summary.dry_run, summary.data_root
    )?;
    writeln!(out, "input: {}", summary.input_path)?;
    writeln!(
        out,
        "scanned_files={} archives_opened={} archive_entries_seen={}",
        summary.scanned_files, summary.archives_opened, summary.archive_entries_seen
    )?;
    writeln!(
        out,
        "samples_imported={} pe_imported={} elf_imported={} duplicate_cas_hits={}",
        summary.samples_imported,
        summary.pe_imported,
        summary.elf_imported,
        summary.duplicate_cas_hits
    )?;
    writeln!(
        out,
        "pe_samples_seen={} elf_samples_seen={} skipped_non_binaries={} skipped_format_filtered={} skipped_oversize={}",
        summary.pe_samples_seen,
        summary.elf_samples_seen,
        summary.skipped_non_binaries,
        summary.skipped_format_filtered,
        summary.skipped_oversize
    )?;
    writeln!(
        out,
        "provenance_links_created={} duplicate_provenance_links={} cross_collection_provenance_links={}",
        summary.provenance_links_created,
        summary.duplicate_provenance_links,
        summary.cross_collection_provenance_links
    )?;
    writeln!(out, "companion_hashes={}", summary.companion_hashes)?;
    if !summary.inspections.is_empty() {
        writeln!(out, "inspections ({}):", summary.inspections.len())?;
        for inspection in &summary.inspections {
            writeln!(
                out,
                "  {} {} {} bytes format={} imphash={} rich_hash={} sections={} overlay={} resource={}",
                inspection.sha256,
                inspection.path,
                inspection.size_bytes,
                inspection.format,
                inspection.pe_pivots.imphash.as_deref().unwrap_or("-"),
                inspection.pe_pivots.rich_hash.as_deref().unwrap_or("-"),
                inspection.pe_pivots.section_sha256.len(),
                inspection
                    .pe_pivots
                    .overlay_sha256
                    .as_deref()
                    .unwrap_or("-"),
                inspection
                    .pe_pivots
                    .resource_sha256
                    .as_deref()
                    .unwrap_or("-")
            )?;
        }
    }
    if !summary.diagnostics.is_empty() {
        writeln!(out, "diagnostics ({}):", summary.diagnostics.len())?;
        for diagnostic in &summary.diagnostics {
            let member = diagnostic
                .member
                .as_ref()
                .map(|value| format!(" member={value}"))
                .unwrap_or_default();
            writeln!(
                out,
                "  [{}] archive={}{} {}",
                diagnostic.code, diagnostic.archive, member, diagnostic.message
            )?;
        }
    }
    Ok(())
}

fn run_stats(
    root: &Path,
    args: CorpusStatsArgs,
    out: &mut impl Write,
) -> Result<ExitCode, Box<dyn Error>> {
    let registry = Registry::open(root)?;
    let stats = registry.corpus_stats(args.source.as_deref(), args.collection.as_deref())?;
    if args.json {
        let mut value = serde_json::to_value(&stats)?;
        if let Some(object) = value.as_object_mut() {
            object.insert(
                "data_root".to_string(),
                Value::String(registry.root().display().to_string()),
            );
        }
        write_json(out, &value)?;
    } else {
        print_stats(&registry, &stats, out)?;
    }
    Ok(ExitCode::SUCCESS)
}

fn print_stats(
    registry: &Registry,
    stats: &CorpusStats,
    out: &mut impl Write,
) -> Result<(), Box<dyn Error>> {
    writeln!(out, "data: {}", registry.root().display())?;
    writeln!(
        out,
        "provenance_records={} unique_samples={} pe_samples={} elf_samples={}",
        stats.provenance_records, stats.unique_samples, stats.pe_samples, stats.elf_samples
    )?;
    writeln!(
        out,
        "companion_report_references={} cross_collection_samples={} cross_label_samples={}",
        stats.companion_report_references,
        stats.cross_collection_samples,
        stats.cross_label_samples
    )?;
    if stats.collections.is_empty() {
        writeln!(out, "no corpus provenance records")?;
    } else {
        writeln!(out, "collections ({}):", stats.collections.len())?;
        for collection in &stats.collections {
            writeln!(
                out,
                "  {} provenance_records={} unique_samples={}",
                collection.collection, collection.provenance_records, collection.unique_samples
            )?;
        }
        writeln!(out, "folder_labels: {}", stats.folder_labels.join(", "))?;
    }
    Ok(())
}

fn run_cluster(
    root: &Path,
    args: CorpusClusterArgs,
    out: &mut impl Write,
) -> Result<ExitCode, Box<dyn Error>> {
    let registry = Registry::open(root)?;
    let pivots = cluster_pivots(args.by);
    let query = CorpusClusterQuery {
        source: args.source,
        collection: args.collection,
        pivots,
        min_size: args.min_size,
        max_tlsh_distance: args.max_distance,
        max_tlsh_samples: args.max_tlsh_samples,
    };
    let report = registry.cluster_corpus(&query)?;
    if args.json {
        let mut value = serde_json::to_value(&report)?;
        if let Some(object) = value.as_object_mut() {
            object.insert(
                "data_root".to_string(),
                Value::String(registry.root().display().to_string()),
            );
        }
        write_json(out, &value)?;
    } else {
        print_cluster_report(&registry, &report, out)?;
    }
    Ok(ExitCode::SUCCESS)
}

fn cluster_pivots(by: CorpusByArg) -> Vec<CorpusPivotKind> {
    match by {
        CorpusByArg::All => CorpusPivotKind::ALL.to_vec(),
        CorpusByArg::Imphash => vec![CorpusPivotKind::Imphash],
        CorpusByArg::RichHash => vec![CorpusPivotKind::RichHash],
        CorpusByArg::SectionSha256 => vec![CorpusPivotKind::SectionSha256],
        CorpusByArg::OverlaySha256 => vec![CorpusPivotKind::OverlaySha256],
        CorpusByArg::ResourceSha256 => vec![CorpusPivotKind::ResourceSha256],
        CorpusByArg::NormalizedImports => vec![CorpusPivotKind::NormalizedImports],
        CorpusByArg::ElfBuildId => vec![CorpusPivotKind::ElfBuildId],
        CorpusByArg::ElfImportHash => vec![CorpusPivotKind::ElfImportHash],
        CorpusByArg::Tlsh => vec![CorpusPivotKind::Tlsh],
    }
}

fn print_cluster_report(
    registry: &Registry,
    report: &gem_store::CorpusClusterReport,
    out: &mut impl Write,
) -> Result<(), Box<dyn Error>> {
    writeln!(out, "data: {}", registry.root().display())?;
    writeln!(
        out,
        "by={} min_size={} max_tlsh_distance={} clusters={} tlsh_clusters={} cross_label_collisions={} identical_sha_overlaps={}",
        report.by.join(","),
        report.min_size,
        report.max_tlsh_distance,
        report.clusters.len(),
        report.tlsh_clusters.len(),
        report.cross_label_collisions.len(),
        report.identical_sha_overlaps.len()
    )?;
    for cluster in &report.clusters {
        writeln!(
            out,
            "cluster pivot={} value={} evidence_count={} cross_label={} cross_collection={}",
            cluster.pivot,
            cluster.value,
            cluster.evidence_count,
            cluster.cross_label_collision,
            cluster.cross_collection_overlap
        )?;
        writeln!(
            out,
            "  collections={} folder_labels={}",
            cluster.collections.join(","),
            cluster.folder_labels.join(",")
        )?;
        for sample in &cluster.samples {
            writeln!(
                out,
                "  sample {} size={} format={} collections={} labels={}",
                sample.sha256,
                sample.size_bytes,
                sample.format,
                sample.collections.join(","),
                sample.folder_labels.join(",")
            )?;
            for report_ref in &sample.companion_reports {
                writeln!(
                    out,
                    "    companion {} {} bytes sha256={}",
                    report_ref.filename, report_ref.size_bytes, report_ref.sha256
                )?;
            }
        }
        for gap in &cluster.gaps {
            writeln!(out, "  gap: {gap}")?;
        }
    }
    if !report.tlsh_clusters.is_empty() {
        writeln!(out, "TLSH connected components:")?;
        for cluster in &report.tlsh_clusters {
            writeln!(
                out,
                "  pivot={} samples={} min_distance={} max_distance={} threshold={} cross_label={} cross_collection={}",
                cluster.pivot,
                cluster.evidence_count,
                cluster.min_distance,
                cluster.max_distance,
                cluster.max_distance_threshold,
                cluster.cross_label_collision,
                cluster.cross_collection_overlap
            )?;
            for sample in &cluster.samples {
                writeln!(
                    out,
                    "    sample {} tlsh={} collections={} labels={}",
                    sample.sha256,
                    sample.file_tlsh.as_deref().unwrap_or("n/a"),
                    sample.collections.join(","),
                    sample.folder_labels.join(",")
                )?;
            }
            for pair in &cluster.pairwise_distances {
                writeln!(
                    out,
                    "    distance {} <-> {} = {}",
                    pair.sample_sha256_a, pair.sample_sha256_b, pair.distance
                )?;
            }
            for label in &cluster.unverified_external_labels {
                writeln!(
                    out,
                    "    label collection={} folder_label={} verification_status={}",
                    label.collection, label.folder_label, label.verification_status
                )?;
            }
            for gap in &cluster.gaps {
                writeln!(out, "    gap: {gap}")?;
            }
        }
    }
    if !report.cross_label_collisions.is_empty() {
        writeln!(out, "cross-label collisions:")?;
        for lead in &report.cross_label_collisions {
            writeln!(
                out,
                "  kind={} pivot={} value={} evidence_count={} collections={} labels={}",
                lead.kind,
                lead.pivot.as_deref().unwrap_or("-"),
                lead.value.as_deref().unwrap_or("-"),
                lead.evidence_count,
                lead.collections.join(","),
                lead.folder_labels.join(",")
            )?;
        }
    }
    if !report.identical_sha_overlaps.is_empty() {
        writeln!(out, "identical-SHA overlaps:")?;
        for lead in &report.identical_sha_overlaps {
            writeln!(
                out,
                "  kind={} sha256={} evidence_count={} collections={} labels={}",
                lead.kind,
                lead.sha256.as_deref().unwrap_or("-"),
                lead.evidence_count,
                lead.collections.join(","),
                lead.folder_labels.join(",")
            )?;
        }
    }
    for non_conclusion in &report.non_conclusions {
        writeln!(out, "non-conclusion: {non_conclusion}")?;
    }
    Ok(())
}

fn run_provenance(
    root: &Path,
    args: CorpusProvenanceArgs,
    out: &mut impl Write,
) -> Result<ExitCode, Box<dyn Error>> {
    validate_sha256(&args.sha256)?;
    let registry = Registry::open(root)?;
    let sample = registry
        .find(&args.sha256)?
        .ok_or_else(|| StoreError::NotFound {
            sha256: args.sha256.clone(),
        })?;
    let provenance = registry.provenance_for_sample(&args.sha256)?;
    if args.json {
        write_json(
            out,
            &json!({
                "schema_version": CORPUS_SCHEMA_VERSION,
                "data_root": registry.root().display().to_string(),
                "sample": sample,
                "provenance": provenance,
            }),
        )?;
    } else {
        print_provenance(&registry, &sample, &provenance, out)?;
    }
    Ok(ExitCode::SUCCESS)
}

fn print_provenance(
    registry: &Registry,
    sample: &SampleRecord,
    provenance: &[StoredCorpusProvenance],
    out: &mut impl Write,
) -> Result<(), Box<dyn Error>> {
    writeln!(out, "data: {}", registry.root().display())?;
    writeln!(out, "sha256: {}", sample.sha256)?;
    writeln!(out, "size_bytes: {}", sample.size_bytes)?;
    writeln!(out, "format: {}", sample.format)?;
    writeln!(out, "provenance_records: {}", provenance.len())?;
    for record in provenance {
        writeln!(
            out,
            "  record {} source={} collection={} folder_label={} verification_status={} origin={}",
            record.provenance_id,
            record.source,
            record.collection,
            record.folder_label,
            record.verification_status,
            record.origin
        )?;
        writeln!(out, "    source_url: {}", record.source_url)?;
        if record.archive_chain.is_empty() {
            writeln!(out, "    archive_chain: loose")?;
        } else {
            for link in &record.archive_chain {
                writeln!(
                    out,
                    "    archive_chain: {} sha256={} member={}",
                    link.archive_name, link.archive_sha256, link.member_path
                )?;
            }
        }
        for report in &record.companion_reports {
            writeln!(
                out,
                "    companion_report: {} {} bytes sha256={}",
                report.filename, report.size_bytes, report.sha256
            )?;
        }
    }
    Ok(())
}

fn write_json(out: &mut impl Write, value: &Value) -> Result<(), Box<dyn Error>> {
    writeln!(out, "{}", serde_json::to_string_pretty(value)?)?;
    Ok(())
}
