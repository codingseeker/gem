//! Analyst triage dossier and IOC extraction commands.

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::io::{self, Write};
use std::process::ExitCode;

use gem_core::{
    CompanionReport, DEFAULT_MAX_IOCS, DEFAULT_TLSH_MAX_DISTANCE, Indicator, InspectionOptions,
    InspectionReport, IocEntry, IocReport, PeAnomaly, PeOverlay, PeTriage, TlshSection,
    TlshUnavailable, extract_iocs_from_strings, inspect_bytes, inspect_file,
};
use gem_store::{
    Registry, SampleRecord, SampleWorkspaceSummary, StoreError, StoredCorpusProvenance,
    TlshNeighbor,
};
use serde::Serialize;
use serde_json::json;

use crate::cli::{IocsArgs, TriageArgs};
use crate::sample::resolve_data_root;

const TRIAGE_SCHEMA_VERSION: u32 = 1;
const IOC_SUMMARY_TOP: usize = 20;
const NOTABLE_IMPORT_LIMIT: usize = 64;

const IMAGE_SCN_MEM_EXECUTE: u32 = 0x2000_0000;
const IMAGE_SCN_MEM_READ: u32 = 0x4000_0000;
const IMAGE_SCN_MEM_WRITE: u32 = 0x8000_0000;

const NOTABLE_APIS: &[&str] = &[
    "AdjustTokenPrivileges",
    "ConnectNamedPipe",
    "CreateFileA",
    "CreateFileW",
    "CreateProcessA",
    "CreateProcessW",
    "CreateRemoteThread",
    "CreateServiceA",
    "CreateServiceW",
    "CryptAcquireContextA",
    "CryptAcquireContextW",
    "CryptDecrypt",
    "CryptEncrypt",
    "DeleteFileA",
    "DeleteFileW",
    "DeviceIoControl",
    "EnumProcesses",
    "ExitProcess",
    "FindFirstFileA",
    "FindFirstFileW",
    "GetAsyncKeyState",
    "GetProcAddress",
    "GetTickCount",
    "InternetConnectA",
    "InternetConnectW",
    "InternetOpenA",
    "InternetOpenW",
    "InternetReadFile",
    "IsDebuggerPresent",
    "LoadLibraryA",
    "LoadLibraryExA",
    "LoadLibraryExW",
    "LoadLibraryW",
    "NtCreateFile",
    "NtQueryInformationProcess",
    "OpenProcess",
    "RegCreateKeyExA",
    "RegCreateKeyExW",
    "RegOpenKeyExA",
    "RegOpenKeyExW",
    "RegSetValueExA",
    "RegSetValueExW",
    "Send",
    "SetWindowsHookExA",
    "SetWindowsHookExW",
    "ShellExecuteA",
    "ShellExecuteW",
    "Sleep",
    "URLDownloadToFileA",
    "URLDownloadToFileW",
    "VirtualAlloc",
    "VirtualAllocEx",
    "VirtualProtect",
    "VirtualProtectEx",
    "WSAStartup",
    "WinExec",
    "WriteFile",
    "WriteProcessMemory",
    "accept",
    "bind",
    "connect",
    "recv",
    "send",
    "socket",
];

#[derive(Debug, Serialize)]
struct TriageSection {
    index: usize,
    name: String,
    virtual_size: u64,
    virtual_address: Option<u64>,
    raw_offset: u64,
    raw_size: u64,
    hashed_size: u64,
    sha256: Option<String>,
    entropy: Option<f64>,
    readable: bool,
    writable: bool,
    executable: bool,
    truncated: bool,
    tlsh: Option<String>,
    tlsh_unavailable_reason: Option<String>,
    anomaly_codes: Vec<String>,
}

#[derive(Debug, Serialize)]
struct TriagePivots {
    imphash: Option<String>,
    rich_hash_md5: Option<String>,
    rich_checksum: Option<u32>,
    rich_checksum_valid: Option<bool>,
    pdb_path: Option<String>,
    pdb_guid: Option<String>,
    pdb_signature: Option<String>,
    pdb_age: Option<u32>,
    overlay: Option<PeOverlay>,
    tls_callback_count: Option<usize>,
    tls_callbacks_truncated: Option<bool>,
    delay_import_descriptor_count: Option<usize>,
    delay_import_symbol_count: Option<usize>,
    delay_imports_truncated: Option<bool>,
}

#[derive(Debug, Serialize)]
struct NotableImports {
    total_imports: usize,
    notable: Vec<String>,
    notable_truncated: bool,
}

#[derive(Debug, Serialize)]
struct IocSummary {
    total_entries: usize,
    total_occurrences: usize,
    truncated: bool,
    counts: BTreeMap<String, usize>,
    top_entries: Vec<IocEntry>,
}

#[derive(Debug, Serialize)]
struct PivotMatch {
    pivot: String,
    value: String,
    sample_sha256s: Vec<String>,
}

#[derive(Debug, Serialize)]
struct StoreCorrelation {
    available: bool,
    data_root: Option<String>,
    exact_sha256_hit: bool,
    record: Option<SampleRecord>,
    vxug_provenance: Vec<StoredCorpusProvenance>,
    companion_reports: Vec<CompanionReport>,
    pivot_matches: Vec<PivotMatch>,
    tlsh_max_distance: u32,
    tlsh_neighbors: Vec<TlshNeighbor>,
}

#[derive(Debug, Serialize)]
struct TriageReport {
    schema_version: u32,
    path: String,
    sha256: String,
    size_bytes: u64,
    format: String,
    architecture: Option<String>,
    compile_timestamp_unix: Option<u64>,
    indicators: Vec<Indicator>,
    anomalies: Vec<PeAnomaly>,
    file_tlsh: Option<String>,
    section_tlsh: Vec<TlshSection>,
    tlsh_unavailable: Vec<TlshUnavailable>,
    sections: Vec<TriageSection>,
    elf_triage: Option<gem_core::elf_triage::ElfTriage>,
    pivots: TriagePivots,
    imports: NotableImports,
    iocs: IocSummary,
    correlation: StoreCorrelation,
    workspace: Option<SampleWorkspaceSummary>,
    diagnostics: Vec<String>,
    stored: Option<StoreImportInfo>,
    non_conclusions: Vec<String>,
}

#[derive(Debug, Serialize)]
struct StoreImportInfo {
    data_root: String,
    status: String,
    analysis_id: String,
    evidence_recorded: bool,
}

fn default_triage_options(max_file_size: u64) -> InspectionOptions {
    InspectionOptions {
        include_strings: true,
        max_file_size,
        ..InspectionOptions::default()
    }
}

fn io_error(message: impl Into<String>) -> Box<dyn Error> {
    Box::new(io::Error::new(io::ErrorKind::InvalidInput, message.into()))
}

fn build_sections(report: &InspectionReport) -> Vec<TriageSection> {
    let Some(triage) = &report.pe_triage else {
        return Vec::new();
    };
    let pe_sections = report.pe.as_ref().map(|pe| pe.sections.as_slice());
    let tlsh_by_index: BTreeMap<usize, &TlshSection> = report
        .section_tlsh
        .iter()
        .map(|section| (section.index, section))
        .collect();
    let mut sections: Vec<TriageSection> = triage
        .entropy
        .sections
        .iter()
        .map(|section| {
            let section_tlsh = tlsh_by_index.get(&section.index);
            let anomaly_codes: BTreeSet<String> = triage
                .anomalies
                .iter()
                .filter(|anomaly| anomaly.section_index == Some(section.index))
                .map(|anomaly| anomaly.code.clone())
                .collect();
            let overlap = anomaly_codes.contains("overlapping_section_raw_ranges");
            let truncated = section.clamped_to_eof
                || section.raw_size > 0 && section.hashed_size < section.raw_size
                || anomaly_codes.contains("pe_section_raw_range_clamped");
            let virtual_address = pe_sections
                .and_then(|list| list.get(section.index))
                .map(|entry| entry.virtual_address);
            TriageSection {
                index: section.index,
                name: section.name.clone(),
                virtual_size: section.virtual_size,
                virtual_address,
                raw_offset: section.raw_offset,
                raw_size: section.raw_size,
                hashed_size: section.hashed_size,
                sha256: section.sha256.clone(),
                entropy: section.entropy,
                readable: section.characteristics & IMAGE_SCN_MEM_READ != 0,
                writable: section.characteristics & IMAGE_SCN_MEM_WRITE != 0,
                executable: section.characteristics & IMAGE_SCN_MEM_EXECUTE != 0,
                truncated: truncated || overlap,
                tlsh: section_tlsh.and_then(|entry| entry.tlsh.clone()),
                tlsh_unavailable_reason: section_tlsh
                    .and_then(|entry| entry.unavailable_reason.clone()),
                anomaly_codes: anomaly_codes.into_iter().collect(),
            }
        })
        .collect();
    sections.sort_by_key(|section| section.index);
    sections
}

fn build_pivots(triage: Option<&PeTriage>) -> TriagePivots {
    let Some(triage) = triage else {
        return TriagePivots {
            imphash: None,
            rich_hash_md5: None,
            rich_checksum: None,
            rich_checksum_valid: None,
            pdb_path: None,
            pdb_guid: None,
            pdb_signature: None,
            pdb_age: None,
            overlay: None,
            tls_callback_count: None,
            tls_callbacks_truncated: None,
            delay_import_descriptor_count: None,
            delay_import_symbol_count: None,
            delay_imports_truncated: None,
        };
    };
    let rich = triage.rich_header.as_ref();
    let code_view = triage.debug.as_ref().and_then(|debug| {
        debug
            .entries
            .iter()
            .find_map(|entry| entry.code_view.as_ref())
    });
    let delay = triage.delay_imports.as_ref();
    TriagePivots {
        imphash: triage.imphash.clone(),
        rich_hash_md5: rich.map(|header| header.rich_hash_md5.clone()),
        rich_checksum: rich.map(|header| header.checksum),
        rich_checksum_valid: rich.map(|header| header.checksum_valid),
        pdb_path: code_view.and_then(|view| view.pdb_path.clone()),
        pdb_guid: code_view.and_then(|view| view.guid.clone()),
        pdb_signature: code_view.map(|view| view.signature.clone()),
        pdb_age: code_view.map(|view| view.age),
        overlay: triage.overlay.clone(),
        tls_callback_count: triage
            .tls_callbacks
            .as_ref()
            .map(|callbacks| callbacks.callbacks.len()),
        tls_callbacks_truncated: triage
            .tls_callbacks
            .as_ref()
            .map(|callbacks| callbacks.truncated),
        delay_import_descriptor_count: delay.map(|imports| imports.descriptors.len()),
        delay_import_symbol_count: delay.map(|imports| imports.total_imports),
        delay_imports_truncated: delay.map(|imports| imports.truncated),
    }
}

fn build_imports(report: &InspectionReport) -> NotableImports {
    let Some(pe) = &report.pe else {
        return NotableImports {
            total_imports: 0,
            notable: Vec::new(),
            notable_truncated: false,
        };
    };
    let notable_set: BTreeSet<&str> = NOTABLE_APIS.iter().copied().collect();
    let mut notable: Vec<String> = pe
        .imports
        .iter()
        .filter(|import| notable_set.contains(import.name.as_str()))
        .map(|import| format!("{}!{}", import.library, import.name))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let notable_truncated = notable.len() > NOTABLE_IMPORT_LIMIT;
    notable.truncate(NOTABLE_IMPORT_LIMIT);
    NotableImports {
        total_imports: pe.imports.len(),
        notable,
        notable_truncated,
    }
}

fn build_iocs(report: &InspectionReport) -> (IocReport, IocSummary) {
    let iocs = report
        .strings
        .as_ref()
        .map(|strings| extract_iocs_from_strings(&strings.entries, DEFAULT_MAX_IOCS))
        .unwrap_or_else(|| extract_iocs_from_strings(&[], DEFAULT_MAX_IOCS));
    let mut sorted = iocs.entries.clone();
    sorted.sort_by(|left, right| {
        right
            .count
            .cmp(&left.count)
            .then_with(|| left.category.cmp(&right.category))
            .then_with(|| left.value.cmp(&right.value))
    });
    sorted.truncate(IOC_SUMMARY_TOP);
    let summary = IocSummary {
        total_entries: iocs.total_entries,
        total_occurrences: iocs.total_occurrences,
        truncated: iocs.truncated,
        counts: iocs.counts.clone(),
        top_entries: sorted,
    };
    (iocs, summary)
}

fn normalize_path_pivot(value: &str) -> String {
    value.replace('\\', "/").to_ascii_lowercase()
}

fn current_pivot_values(report: &InspectionReport) -> BTreeMap<&'static str, BTreeSet<String>> {
    let mut values: BTreeMap<&'static str, BTreeSet<String>> = BTreeMap::new();
    let Some(triage) = &report.pe_triage else {
        return values;
    };
    if let Some(imphash) = &triage.imphash {
        values
            .entry("pe.imphash")
            .or_default()
            .insert(imphash.to_ascii_lowercase());
    }
    if let Some(rich) = &triage.rich_header {
        values
            .entry("pe.rich_hash")
            .or_default()
            .insert(rich.rich_hash_md5.to_ascii_lowercase());
    }
    if let Some(debug) = &triage.debug {
        for entry in &debug.entries {
            let Some(code_view) = &entry.code_view else {
                continue;
            };
            if let Some(path) = &code_view.pdb_path {
                values
                    .entry("pe.pdb_path")
                    .or_default()
                    .insert(normalize_path_pivot(path));
            }
        }
    }
    for section in &triage.entropy.sections {
        if let Some(sha256) = &section.sha256 {
            values
                .entry("pe.section_sha256")
                .or_default()
                .insert(sha256.to_ascii_lowercase());
        }
    }
    values
}

fn correlation_from_registry(
    registry: &Registry,
    report: &InspectionReport,
) -> Result<StoreCorrelation, StoreError> {
    let current = current_pivot_values(report);
    let record = registry.find(&report.sha256)?;
    let exact_sha256_hit = record.is_some();
    let vxug_provenance = if exact_sha256_hit {
        registry.provenance_for_sample(&report.sha256)?
    } else {
        Vec::new()
    };
    let mut companion_map: BTreeMap<(String, String), CompanionReport> = BTreeMap::new();
    for provenance in &vxug_provenance {
        for companion in &provenance.companion_reports {
            companion_map
                .entry((companion.filename.clone(), companion.sha256.clone()))
                .or_insert_with(|| companion.clone());
        }
    }

    let mut matches: BTreeMap<(&'static str, String), BTreeSet<String>> = BTreeMap::new();
    if !current.is_empty() {
        let stored_samples = registry.list()?;
        for sample in stored_samples {
            if sample.sha256 == report.sha256 {
                continue;
            }
            let observations =
                registry.observations_by_sample(&sample.sha256, &Default::default())?;
            for observation in observations {
                let Some(custom_type) = observation.observation.custom_type.as_deref() else {
                    continue;
                };
                let pivot = match custom_type {
                    "pe.imphash" => "pe.imphash",
                    "pe.rich_hash" => "pe.rich_hash",
                    "pe.pdb_path" => "pe.pdb_path",
                    "pe.section_sha256" => "pe.section_sha256",
                    _ => continue,
                };
                let Some(expected_values) = current.get(pivot) else {
                    continue;
                };
                let candidate = observation
                    .observation
                    .normalized_value
                    .as_deref()
                    .unwrap_or(&observation.observation.value);
                let candidate = if pivot == "pe.pdb_path" {
                    normalize_path_pivot(candidate)
                } else {
                    candidate.to_ascii_lowercase()
                };
                if expected_values.contains(&candidate) {
                    matches
                        .entry((pivot, candidate))
                        .or_default()
                        .insert(sample.sha256.clone());
                }
            }
        }
    }
    let pivot_matches = matches
        .into_iter()
        .map(|((pivot, value), sample_sha256s)| PivotMatch {
            pivot: pivot.to_string(),
            value,
            sample_sha256s: sample_sha256s.into_iter().collect(),
        })
        .collect();

    let tlsh_neighbors = match report.file_tlsh.as_deref() {
        Some(current_tlsh) => {
            registry.tlsh_neighbors(&report.sha256, current_tlsh, DEFAULT_TLSH_MAX_DISTANCE)?
        }
        None => Vec::new(),
    };

    Ok(StoreCorrelation {
        available: true,
        data_root: Some(registry.root().display().to_string()),
        exact_sha256_hit,
        record,
        vxug_provenance,
        companion_reports: companion_map.into_values().collect(),
        pivot_matches,
        tlsh_max_distance: DEFAULT_TLSH_MAX_DISTANCE,
        tlsh_neighbors,
    })
}

fn unavailable_correlation() -> StoreCorrelation {
    StoreCorrelation {
        available: false,
        data_root: None,
        exact_sha256_hit: false,
        record: None,
        vxug_provenance: Vec::new(),
        companion_reports: Vec::new(),
        pivot_matches: Vec::new(),
        tlsh_max_distance: DEFAULT_TLSH_MAX_DISTANCE,
        tlsh_neighbors: Vec::new(),
    }
}

pub(crate) fn run_triage(
    args: TriageArgs,
    out: &mut impl Write,
) -> Result<ExitCode, Box<dyn Error>> {
    let root = resolve_data_root(args.data_dir);
    let options = default_triage_options(args.max_file_size);
    let path_display = args.path.display().to_string();

    let mut stored_info: Option<StoreImportInfo> = None;
    let (report, correlation, workspace) = if args.store {
        let mut registry = Registry::open(&root)?;
        let outcome = registry.import_file(&args.path, &options)?;
        let stored_sha = outcome.sample.sha256.clone();
        let bytes = registry.read_sample_bytes(&stored_sha, args.max_file_size)?;
        let report = inspect_bytes(&bytes, &path_display, &options)?;
        if report.sha256 != stored_sha {
            return Err(io_error("stored sample digest changed during triage"));
        }
        let short_sha = report
            .sha256
            .get(..16.min(report.sha256.len()))
            .unwrap_or(report.sha256.as_str());
        let analysis_id = format!("gem-triage-{short_sha}");
        let evidence_recorded = if registry.get_analysis(&analysis_id)?.is_none() {
            registry.inspect_and_record_sample(&report.sha256, &analysis_id, &options)?;
            true
        } else {
            false
        };
        let correlation = correlation_from_registry(&registry, &report)?;
        let workspace = registry.sample_workspace_summary(&report.sha256).ok();
        let data_root = registry.root().display().to_string();
        stored_info = Some(StoreImportInfo {
            data_root,
            status: match outcome.status {
                gem_store::ImportStatus::Imported => "imported".to_string(),
                gem_store::ImportStatus::Duplicate => "duplicate".to_string(),
            },
            analysis_id,
            evidence_recorded,
        });
        (report, correlation, workspace)
    } else {
        let report = inspect_file(&args.path, &options)?;
        let (correlation, workspace) = match Registry::open_read_only(&root)? {
            Some(registry) => {
                let correlation = correlation_from_registry(&registry, &report)?;
                let workspace = registry.sample_workspace_summary(&report.sha256).ok();
                (correlation, workspace)
            }
            None => (unavailable_correlation(), None),
        };
        (report, correlation, workspace)
    };

    finish_triage(report, correlation, workspace, stored_info, args.json, out)
}

fn finish_triage(
    report: InspectionReport,
    correlation: StoreCorrelation,
    workspace: Option<SampleWorkspaceSummary>,
    stored: Option<StoreImportInfo>,
    json_output: bool,
    out: &mut impl Write,
) -> Result<ExitCode, Box<dyn Error>> {
    let (_iocs_full, ioc_summary) = build_iocs(&report);
    let triage_report = TriageReport {
        schema_version: TRIAGE_SCHEMA_VERSION,
        path: report.path.clone(),
        sha256: report.sha256.clone(),
        size_bytes: report.size_bytes,
        format: report.format.as_str().to_string(),
        architecture: report
            .architecture
            .as_ref()
            .map(|arch| format!("{}{}", arch.name, arch.bits.map_or_else(String::new, |bits| format!(" {bits}-bit")))),
        compile_timestamp_unix: report.pe.as_ref().map(|pe| u64::from(pe.timestamp)),
        indicators: report.indicators.clone(),
        anomalies: report
            .pe_triage
            .as_ref()
            .map(|triage| triage.anomalies.clone())
            .unwrap_or_default(),
        file_tlsh: report.file_tlsh.clone(),
        section_tlsh: report.section_tlsh.clone(),
        tlsh_unavailable: report.tlsh_unavailable.clone(),
        sections: build_sections(&report),
        elf_triage: report.elf_triage.clone(),
        pivots: build_pivots(report.pe_triage.as_ref()),
        imports: build_imports(&report),
        iocs: ioc_summary,
        correlation,
        workspace,
        diagnostics: report
            .diagnostics
            .iter()
            .map(|diagnostic| diagnostic.message.clone())
            .collect(),
        stored,
        non_conclusions: vec![
            "Indicators and findings are static evidence-backed observations, not malicious or benign verdicts."
                .to_string(),
            "Local store correlations are investigative leads only; VX-Underground provenance labels are unverified external labels."
                .to_string(),
        ],
    };

    if json_output {
        writeln!(out, "{}", serde_json::to_string_pretty(&triage_report)?)?;
    } else {
        print_triage(&triage_report, out)?;
    }
    Ok(ExitCode::SUCCESS)
}

fn print_triage(report: &TriageReport, out: &mut impl Write) -> io::Result<()> {
    writeln!(out, "TRIAGE {}", report.sha256)?;
    writeln!(out, "  path: {}", report.path)?;
    writeln!(
        out,
        "  identity: {} bytes, format {}, architecture {}, compile_timestamp_unix {}",
        report.size_bytes,
        report.format,
        report.architecture.as_deref().unwrap_or("unknown"),
        report
            .compile_timestamp_unix
            .map_or_else(|| "n/a".to_string(), |value| value.to_string())
    )?;
    if let Some(stored) = &report.stored {
        writeln!(
            out,
            "  stored: {} ({}), analysis {}, evidence_recorded={}",
            stored.status, stored.data_root, stored.analysis_id, stored.evidence_recorded
        )?;
    }

    writeln!(
        out,
        "  file_tlsh: {}",
        report.file_tlsh.as_deref().unwrap_or("n/a")
    )?;
    for section in &report.section_tlsh {
        writeln!(
            out,
            "  section_tlsh[{} {}]: {}",
            section.index,
            section.name,
            section
                .tlsh
                .as_deref()
                .unwrap_or_else(|| section.unavailable_reason.as_deref().unwrap_or("n/a"))
        )?;
    }
    for unavailable in &report.tlsh_unavailable {
        writeln!(
            out,
            "  tlsh_unavailable[{}]: {} — {}",
            unavailable.scope, unavailable.reason, unavailable.message
        )?;
    }

    writeln!(out, "  indicators ({}):", report.indicators.len())?;
    for indicator in &report.indicators {
        writeln!(
            out,
            "    [{}] {} offset={} — {} ({})",
            indicator.kind,
            indicator.name,
            indicator
                .evidence_offset
                .map_or_else(|| "n/a".to_string(), |offset| format!("{offset:#x}")),
            indicator.detail,
            indicator.confidence_basis
        )?;
    }
    if report.indicators.is_empty() {
        writeln!(out, "    none observed")?;
    }

    writeln!(out, "  anomalies ({}):", report.anomalies.len())?;
    for anomaly in &report.anomalies {
        writeln!(
            out,
            "    {} — {}{}",
            anomaly.code,
            anomaly.message,
            anomaly
                .section_name
                .as_ref()
                .map_or_else(String::new, |name| format!(" [section {name}]"))
        )?;
    }
    if report.anomalies.is_empty() {
        writeln!(out, "    none observed")?;
    }

    writeln!(out, "  sections ({}):", report.sections.len())?;
    if !report.sections.is_empty() {
        writeln!(
            out,
            "    {:>2}  {:<8} {:>10} {:>10} {:>8} {:>8}  {:<3} {:>7}  FLAGS",
            "#", "NAME", "VSIZE", "RAW", "RAW_OFF", "HASHED", "RWX", "ENTROPY"
        )?;
        for section in &report.sections {
            let rwx = format!(
                "{}{}{}",
                if section.readable { 'R' } else { '-' },
                if section.writable { 'W' } else { '-' },
                if section.executable { 'X' } else { '-' }
            );
            let entropy = section
                .entropy
                .map_or_else(|| "n/a".to_string(), |value| format!("{value:.4}"));
            let mut flags = Vec::new();
            if section.truncated {
                flags.push("truncated/overlap".to_string());
            }
            flags.extend(section.anomaly_codes.iter().cloned());
            writeln!(
                out,
                "    {:>2}  {:<8} {:>10x} {:>10x} {:>8x} {:>8x}  {:<3} {:>7}  {}",
                section.index,
                section.name,
                section.virtual_size,
                section.raw_size,
                section.raw_offset,
                section.hashed_size,
                rwx,
                entropy,
                flags.join(",")
            )?;
        }
    }

    let pivots = &report.pivots;
    writeln!(out, "  key pivots:")?;
    writeln!(
        out,
        "    imphash: {}",
        pivots.imphash.as_deref().unwrap_or("n/a")
    )?;
    writeln!(
        out,
        "    rich_hash_md5: {} (checksum_valid: {})",
        pivots.rich_hash_md5.as_deref().unwrap_or("n/a"),
        pivots
            .rich_checksum_valid
            .map_or_else(|| "n/a".to_string(), |value| value.to_string())
    )?;
    writeln!(
        out,
        "    pdb: {} (guid: {}, signature: {}, age: {})",
        pivots.pdb_path.as_deref().unwrap_or("n/a"),
        pivots.pdb_guid.as_deref().unwrap_or("n/a"),
        pivots.pdb_signature.as_deref().unwrap_or("n/a"),
        pivots
            .pdb_age
            .map_or_else(|| "n/a".to_string(), |value| value.to_string())
    )?;
    if let Some(overlay) = &pivots.overlay {
        writeln!(
            out,
            "    overlay: offset={:#x} size={} classification={}",
            overlay.offset, overlay.size, overlay.classification
        )?;
    } else {
        writeln!(out, "    overlay: none")?;
    }
    writeln!(
        out,
        "    tls_callbacks: {} (truncated: {})",
        pivots
            .tls_callback_count
            .map_or_else(|| "n/a".to_string(), |value| value.to_string()),
        pivots
            .tls_callbacks_truncated
            .map_or_else(|| "n/a".to_string(), |value| value.to_string())
    )?;
    writeln!(
        out,
        "    delay_imports: descriptors={} symbols={} truncated={}",
        pivots
            .delay_import_descriptor_count
            .map_or_else(|| "n/a".to_string(), |value| value.to_string()),
        pivots
            .delay_import_symbol_count
            .map_or_else(|| "n/a".to_string(), |value| value.to_string()),
        pivots
            .delay_imports_truncated
            .map_or_else(|| "n/a".to_string(), |value| value.to_string())
    )?;

    writeln!(
        out,
        "  notable imports ({} of {} total): {}",
        report.imports.notable.len(),
        report.imports.total_imports,
        if report.imports.notable.is_empty() {
            "none".to_string()
        } else {
            report.imports.notable.join(", ")
        }
    )?;

    writeln!(
        out,
        "  IOC summary: {} unique ({} occurrences, truncated={}) counts={}",
        report.iocs.total_entries,
        report.iocs.total_occurrences,
        report.iocs.truncated,
        if report.iocs.counts.is_empty() {
            "none".to_string()
        } else {
            report
                .iocs
                .counts
                .iter()
                .map(|(category, count)| format!("{category}={count}"))
                .collect::<Vec<_>>()
                .join(", ")
        }
    )?;
    for entry in &report.iocs.top_entries {
        writeln!(
            out,
            "    {:<16} {}  x{}",
            entry.category, entry.value, entry.count
        )?;
    }

    let correlation = &report.correlation;
    writeln!(out, "  local store correlation:")?;
    if !correlation.available {
        writeln!(
            out,
            "    unavailable (no existing registry at {})",
            correlation.data_root.as_deref().unwrap_or("<data-dir>")
        )?;
    } else {
        writeln!(
            out,
            "    data_root: {}",
            correlation.data_root.as_deref().unwrap_or("n/a")
        )?;
        writeln!(
            out,
            "    exact_sha256_hit: {}",
            correlation.exact_sha256_hit
        )?;
        if !correlation.vxug_provenance.is_empty() {
            writeln!(
                out,
                "    vxug_provenance: {} record(s), {} companion report(s)",
                correlation.vxug_provenance.len(),
                correlation.companion_reports.len()
            )?;
            for provenance in &correlation.vxug_provenance {
                writeln!(
                    out,
                    "      collection={} folder={} verification_status={}",
                    provenance.collection, provenance.folder_label, provenance.verification_status
                )?;
            }
            for report in &correlation.companion_reports {
                writeln!(
                    out,
                    "      companion: {} sha256={}",
                    report.filename, report.sha256
                )?;
            }
        }
        if correlation.pivot_matches.is_empty() {
            writeln!(out, "    shared pivots: none")?;
        } else {
            writeln!(
                out,
                "    shared pivots: {}",
                correlation.pivot_matches.len()
            )?;
            for entry in &correlation.pivot_matches {
                writeln!(
                    out,
                    "      {}={} -> {}",
                    entry.pivot,
                    entry.value,
                    entry.sample_sha256s.join(", ")
                )?;
            }
        }
        writeln!(
            out,
            "    tlsh_neighbors (threshold {}): {}",
            correlation.tlsh_max_distance,
            correlation.tlsh_neighbors.len()
        )?;
        for neighbor in &correlation.tlsh_neighbors {
            writeln!(
                out,
                "      distance={} sha256={} tlsh={}",
                neighbor.distance, neighbor.sha256, neighbor.tlsh
            )?;
        }
    }

    if let Some(elf) = &report.elf_triage {
        writeln!(out, "  elf_triage:")?;
        writeln!(
            out,
            "    build_id: {}",
            elf.build_id
                .as_ref()
                .map(|b| b.value.as_str())
                .unwrap_or("n/a")
        )?;
        writeln!(
            out,
            "    import_hash_sha256: {}",
            elf.import_hash_sha256.as_deref().unwrap_or("n/a")
        )?;
        writeln!(out, "    imports: {}", elf.import_count)?;
        writeln!(
            out,
            "    nx: {}",
            elf.security.nx.map_or("n/a".to_string(), |v| v.to_string())
        )?;
        writeln!(
            out,
            "    pie: {}",
            elf.security
                .pie
                .map_or("n/a".to_string(), |v| v.to_string())
        )?;
        writeln!(out, "    relro: {}", elf.security.relro)?;
        writeln!(
            out,
            "    stack_canary: {}",
            elf.security
                .stack_canary
                .map_or("n/a".to_string(), |v| v.to_string())
        )?;
        if let Some(interp) = &elf.dynamic.interpreter {
            writeln!(out, "    interpreter: {interp}")?;
        }
        if let Some(runpath) = &elf.dynamic.runpath {
            writeln!(out, "    runpath: {runpath}")?;
        } else if let Some(rpath) = &elf.dynamic.rpath {
            writeln!(out, "    rpath: {rpath}")?;
        }
        writeln!(out, "    anomalies: {}", elf.anomalies.len())?;
        for a in &elf.anomalies {
            writeln!(out, "      - {}: {}", a.code, a.message)?;
        }
    }
    writeln!(out, "  workspace:")?;
    match &report.workspace {
        Some(ws) => {
            if ws.tags.is_empty() {
                writeln!(out, "    tags: (none)")?;
            } else {
                writeln!(out, "    tags: {}", ws.tags.join(", "))?;
            }
            if ws.case_ids.is_empty() {
                writeln!(out, "    cases: (none)")?;
            } else {
                writeln!(out, "    cases: {}", ws.case_ids.join(", "))?;
            }
            if ws.notes.is_empty() {
                writeln!(out, "    notes: (none)")?;
            } else {
                writeln!(out, "    notes: {}", ws.notes.len())?;
                for n in &ws.notes {
                    writeln!(out, "      - [{}] {}", n.note_id, n.body.replace('\n', " "))?;
                }
            }
        }
        None => {
            writeln!(out, "    (unavailable)")?;
        }
    }

    writeln!(out, "  non-verdict notice:")?;
    for note in &report.non_conclusions {
        writeln!(out, "    - {note}")?;
    }
    Ok(())
}

pub(crate) fn run_iocs(args: IocsArgs, out: &mut impl Write) -> Result<ExitCode, Box<dyn Error>> {
    let options = default_triage_options(args.max_file_size);
    let report = inspect_file(&args.path, &options)?;
    let strings = report
        .strings
        .as_ref()
        .ok_or_else(|| io_error("internal error: string extraction was disabled"))?;
    let iocs = extract_iocs_from_strings(&strings.entries, args.max_iocs);

    if args.json {
        writeln!(
            out,
            "{}",
            serde_json::to_string_pretty(&json!({
                "schema_version": iocs.schema_version,
                "path": report.path,
                "sha256": report.sha256,
                "size_bytes": report.size_bytes,
                "iocs": iocs,
            }))?
        )?;
    } else {
        writeln!(out, "path: {}", report.path)?;
        writeln!(out, "sha256: {}", report.sha256)?;
        writeln!(
            out,
            "iocs: {} unique, {} occurrences (max_iocs={}, truncated={})",
            iocs.total_entries, iocs.total_occurrences, iocs.max_iocs, iocs.truncated
        )?;
        for entry in &iocs.entries {
            let offsets = entry
                .offsets
                .iter()
                .map(|offset| format!("{offset:#x}"))
                .collect::<Vec<_>>()
                .join(",");
            writeln!(
                out,
                "{:<16}  x{:<4}  {:<40}  offsets=[{}] encodings=[{}]{}",
                entry.category,
                entry.count,
                entry.value,
                offsets,
                entry.encodings.join(","),
                if entry.offsets_truncated {
                    " offsets_truncated"
                } else {
                    ""
                }
            )?;
        }
    }
    Ok(ExitCode::SUCCESS)
}
