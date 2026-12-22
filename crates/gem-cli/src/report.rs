//! Deterministic Markdown dossier and corpus report rendering.

use std::collections::BTreeMap;
use std::error::Error;
use std::fmt::Write as _;
use std::io::{self, Write};
use std::path::Path;
use std::process::ExitCode;

use gem_core::{
    DEFAULT_MAX_FILE_SIZE, DEFAULT_MAX_IOCS, DEFAULT_TLSH_MAX_DISTANCE, DiagnosticLevel,
    FileFormat, InspectionOptions, InspectionReport, PeTriage, extract_iocs_from_strings,
    inspect_bytes,
};
use gem_store::{
    CorpusClusterQuery, CorpusPivotKind, Registry, StoreError, StoredObservation, validate_sha256,
};

use crate::cli::{CorpusReportArgs, ReportArgs, ReportFormatArg};
use crate::output::write_report_file;
use crate::sample::resolve_data_root;

const MAX_EVIDENCE_OBSERVATION_LINES: usize = 25;
const MAX_PE_RICH_ENTRIES: usize = 16;
const MAX_ELF_IMPORTS: usize = 64;

pub(crate) fn run(args: ReportArgs, out: &mut impl Write) -> Result<ExitCode, Box<dyn Error>> {
    let ReportFormatArg::Md = args.format;
    validate_sha256(&args.sha256)?;
    let root = resolve_data_root(args.data_dir);
    let markdown = render_sample_report(&root, &args.sha256)?;
    if let Some(path) = &args.output {
        write_report_file(path, markdown.as_bytes())?;
        writeln!(out, "wrote report: {}", path.display())?;
    } else {
        write!(out, "{markdown}")?;
    }
    Ok(ExitCode::SUCCESS)
}

fn render_sample_report(root: &Path, sha256: &str) -> Result<String, Box<dyn Error>> {
    let registry = Registry::open_read_only(root)?.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::NotFound,
            format!("no existing registry at {}", root.display()),
        )
    })?;
    let record = registry.find(sha256)?.ok_or_else(|| StoreError::NotFound {
        sha256: sha256.to_string(),
    })?;
    let bytes = registry.read_sample_bytes(sha256, DEFAULT_MAX_FILE_SIZE)?;
    let report = inspect_bytes(
        &bytes,
        &record
            .original_path
            .clone()
            .unwrap_or_else(|| record.sha256.clone()),
        &InspectionOptions::default(),
    )?;
    let provenance = registry.provenance_for_sample(sha256)?;
    let analyses = registry.list_analyses(Some(sha256))?;

    let mut output = String::new();
    write_sample_header(&mut output, &record, &report, &provenance);
    write_indicators(&mut output, &report);
    write_sections(&mut output, &report);
    write_triage_summary(&mut output, &report);
    write_anomalies(&mut output, &report);
    write_iocs(&mut output, &report);
    write_provenance(&mut output, &provenance);
    write_external_evidence(&mut output, &registry, &analyses)?;
    write_cluster_neighbors(&mut output, &registry, &report)?;
    write_workspace(&mut output, &registry, sha256);
    write_evidence_gaps(&mut output, &report, &provenance, &analyses);
    Ok(output)
}

fn write_sample_header(
    output: &mut String,
    record: &gem_store::SampleRecord,
    report: &InspectionReport,
    provenance: &[gem_store::StoredCorpusProvenance],
) {
    let _ = writeln!(output, "# GEM Sample Dossier");
    let _ = writeln!(output);
    let _ = writeln!(
        output,
        "> Static, bytes-only analysis. GEM does not execute, load, emulate, or dynamically validate samples, and indicators or labels are evidence-backed leads rather than verdicts."
    );
    let _ = writeln!(output);
    let _ = writeln!(output, "## Identity & Hashes");
    let _ = writeln!(output);
    let _ = writeln!(output, "| Field | Value |");
    let _ = writeln!(output, "| --- | --- |");
    let _ = writeln!(output, "| SHA-256 | {} |", md_code(&record.sha256));
    let _ = writeln!(
        output,
        "| TLSH | {} |",
        report
            .file_tlsh
            .as_deref()
            .map(md_code)
            .unwrap_or_else(|| "unavailable".to_string())
    );
    let _ = writeln!(output, "| Size (bytes) | {} |", record.size_bytes);
    let _ = writeln!(output, "| Format | {} |", md_cell(&record.format));
    let _ = writeln!(
        output,
        "| Architecture | {} |",
        md_cell(&record.architecture_label())
    );
    let _ = writeln!(
        output,
        "| Stored CAS path | {} |",
        md_code(&record.storage_path)
    );
    if let Some(original_path) = &record.original_path {
        let _ = writeln!(
            output,
            "| Original import path | {} |",
            md_cell(original_path)
        );
    }
    let provenance_labels: Vec<String> = provenance
        .iter()
        .map(|entry| format!("{}/{}", entry.collection, entry.folder_label))
        .collect();
    let _ = writeln!(
        output,
        "| Local provenance labels (unverified) | {} |",
        if provenance_labels.is_empty() {
            "none".to_string()
        } else {
            md_cell(&provenance_labels.join(", "))
        }
    );
    let _ = writeln!(output);

    if !report.tlsh_unavailable.is_empty() {
        let _ = writeln!(output, "### TLSH Availability");
        let _ = writeln!(output);
        for entry in &report.tlsh_unavailable {
            let location = match (&entry.section_index, &entry.section_name) {
                (Some(index), Some(name)) => format!(" (section {index} {})", md_code(name)),
                (Some(index), None) => format!(" (section {index})"),
                _ => String::new(),
            };
            let _ = writeln!(
                output,
                "- `{}`{}: `{}` — {}",
                md_cell(&entry.scope),
                location,
                md_cell(&entry.reason),
                md_cell(&entry.message)
            );
        }
        let _ = writeln!(output);
    }

    if !report.diagnostics.is_empty() {
        let _ = writeln!(output, "### Inspection Diagnostics");
        let _ = writeln!(output);
        for diagnostic in &report.diagnostics {
            let _ = writeln!(
                output,
                "- `{}`: {}",
                diagnostic_level_label(diagnostic.level),
                md_cell(&diagnostic.message)
            );
        }
        let _ = writeln!(output);
    }
}

fn write_indicators(output: &mut String, report: &InspectionReport) {
    let _ = writeln!(output, "## Indicators");
    let _ = writeln!(output);
    if report.indicators.is_empty() {
        let _ = writeln!(
            output,
            "No evidence-backed toolchain, packer, or structural indicators were reported."
        );
    } else {
        for indicator in &report.indicators {
            let offset = indicator
                .evidence_offset
                .map(|value| format!(", offset {value:#x}"))
                .unwrap_or_default();
            let _ = writeln!(
                output,
                "- **{}** ({}): {} *Evidence basis: {}*{}",
                md_cell(&indicator.name),
                md_cell(&indicator.kind),
                md_cell(&indicator.detail),
                md_cell(&indicator.confidence_basis),
                offset
            );
        }
    }
    let _ = writeln!(output);
}

fn write_sections(output: &mut String, report: &InspectionReport) {
    let _ = writeln!(output, "## Sections & Entropy");
    let _ = writeln!(output);
    let tlsh_by_index: BTreeMap<usize, &gem_core::TlshSection> = report
        .section_tlsh
        .iter()
        .map(|section| (section.index, section))
        .collect();
    if let Some(triage) = &report.pe_triage {
        let _ = writeln!(output, "Full-file entropy: {:.4}", triage.entropy.full_file);
        let _ = writeln!(output);
        let _ = writeln!(
            output,
            "| # | Name | Virtual Size | Raw Offset | Raw Size | Entropy | Executable | SHA-256 | TLSH |"
        );
        let _ = writeln!(
            output,
            "| --- | --- | --- | --- | --- | --- | --- | --- | --- |"
        );
        for section in &triage.entropy.sections {
            let tlsh = tlsh_by_index.get(&section.index);
            let tlsh_text = tlsh
                .and_then(|entry| entry.tlsh.as_deref())
                .map(md_code)
                .unwrap_or_else(|| {
                    tlsh.and_then(|entry| entry.unavailable_reason.as_deref())
                        .map(|reason| format!("unavailable: {}", md_cell(reason)))
                        .unwrap_or_else(|| "not executable".to_string())
                });
            let entropy = section
                .entropy
                .map(|value| format!("{value:.4}"))
                .unwrap_or_else(|| "n/a".to_string());
            let _ = writeln!(
                output,
                "| {} | {} | {} | {} | {} | {} | {} | {} | {} |",
                section.index,
                md_code(&section.name),
                section.virtual_size,
                section.raw_offset,
                section.raw_size,
                entropy,
                section.characteristics & 0x2000_0000 != 0,
                section
                    .sha256
                    .as_deref()
                    .map(md_code)
                    .unwrap_or_else(|| "n/a".to_string()),
                tlsh_text
            );
        }
    } else if let Some(elf) = &report.elf {
        let _ = writeln!(
            output,
            "| # | Name | Type | Flags | Address | Offset | Size | TLSH |"
        );
        let _ = writeln!(output, "| --- | --- | --- | --- | --- | --- | --- | --- |");
        for section in &elf.sections {
            let tlsh = tlsh_by_index.get(&section.index);
            let tlsh_text = tlsh
                .and_then(|entry| entry.tlsh.as_deref())
                .map(md_code)
                .unwrap_or_else(|| {
                    tlsh.and_then(|entry| entry.unavailable_reason.as_deref())
                        .map(|reason| format!("unavailable: {}", md_cell(reason)))
                        .unwrap_or_else(|| "not executable".to_string())
                });
            let _ = writeln!(
                output,
                "| {} | {} | {} | {} | {:#x} | {:#x} | {:#x} | {} |",
                section.index,
                md_code(&section.name),
                md_cell(&section.section_type),
                md_cell(&section.flags.join(",")),
                section.address,
                section.offset,
                section.size,
                tlsh_text
            );
        }
    } else {
        let _ = writeln!(
            output,
            "No parsed section table is available for this input."
        );
    }
    let _ = writeln!(output);
}

fn write_triage_summary(output: &mut String, report: &InspectionReport) {
    let _ = writeln!(output, "## Triage Summary");
    let _ = writeln!(output);
    if let Some(triage) = &report.pe_triage {
        write_pe_summary(output, report, triage);
    } else if report.elf.is_some() || report.elf_triage.is_some() {
        if let Some(elf) = &report.elf {
            let _ = writeln!(output, "### ELF Triage");
            let _ = writeln!(output);
            let _ = writeln!(
                output,
                "- Class: {}; type: {}; machine: {} ({:#06x})",
                md_cell(&elf.class),
                md_cell(&elf.object_type),
                md_cell(&elf.machine),
                elf.machine_raw
            );
            let _ = writeln!(
                output,
                "- Entry point: rva={} file_offset={}",
                opt_hex(elf.entry_point.rva),
                opt_hex(elf.entry_point.file_offset)
            );
            let _ = writeln!(
                output,
                "- Interpreter: {}",
                elf.interpreter
                    .as_deref()
                    .map(md_code)
                    .unwrap_or_else(|| "none".to_string())
            );
            let _ = writeln!(
                output,
                "- SONAME: {}",
                elf.soname
                    .as_deref()
                    .map(md_code)
                    .unwrap_or_else(|| "none".to_string())
            );
            let _ = writeln!(
                output,
                "- Libraries: {} ({}); imports: {}; exports: {}",
                if elf.libraries.is_empty() {
                    "none".to_string()
                } else {
                    md_cell(&elf.libraries.join(", "))
                },
                elf.libraries.len(),
                elf.imports.len(),
                elf.exports.len()
            );
            if !elf.imports.is_empty() {
                let _ = writeln!(output, "- Imported symbols (bounded):");
                for symbol in elf.imports.iter().take(MAX_ELF_IMPORTS) {
                    let _ = writeln!(
                        output,
                        "  - {} (value {:#x}, {})",
                        md_code(&symbol.name),
                        symbol.value,
                        md_cell(&symbol.binding)
                    );
                }
                if elf.imports.len() > MAX_ELF_IMPORTS {
                    let _ = writeln!(
                        output,
                        "  - ... {} additional imports omitted",
                        elf.imports.len() - MAX_ELF_IMPORTS
                    );
                }
            }
        }
        if let Some(triage) = &report.elf_triage {
            let _ = writeln!(output);
            let _ = writeln!(output, "### ELF Triage (raw-byte)");
            let _ = writeln!(output);
            let _ = writeln!(
                output,
                "- Build-ID: {}",
                triage
                    .build_id
                    .as_ref()
                    .map(|b| md_code(&b.value))
                    .unwrap_or_else(|| "none".to_string())
            );
            let _ = writeln!(
                output,
                "- Import hash (SHA-256): {}",
                triage
                    .import_hash_sha256
                    .as_ref()
                    .map(|v| md_code(v))
                    .unwrap_or_else(|| "none".to_string())
            );
            let _ = writeln!(output, "- Import count: {}", triage.import_count);
            let _ = writeln!(
                output,
                "- NX: {}",
                triage
                    .security
                    .nx
                    .map_or("unknown".to_string(), |v| v.to_string())
            );
            let _ = writeln!(
                output,
                "- PIE: {}",
                triage
                    .security
                    .pie
                    .map_or("unknown".to_string(), |v| v.to_string())
            );
            let _ = writeln!(output, "- RELRO: {}", md_cell(&triage.security.relro));
            let _ = writeln!(
                output,
                "- Stack canary: {}",
                triage
                    .security
                    .stack_canary
                    .map_or("unknown".to_string(), |v| v.to_string())
            );
            if let Some(interp) = &triage.dynamic.interpreter {
                let _ = writeln!(output, "- PT_INTERP: {}", md_code(interp));
            }
            if let Some(rpath) = &triage.dynamic.rpath {
                let _ = writeln!(output, "- RPATH: {}", md_code(rpath));
            }
            if let Some(runpath) = &triage.dynamic.runpath {
                let _ = writeln!(output, "- RUNPATH: {}", md_code(runpath));
            }
            let _ = writeln!(output, "- File entropy: {:.4}", triage.entropy.full_file);
            if triage.anomalies.is_empty() {
                let _ = writeln!(output, "- Anomalies: none observed");
            } else {
                let _ = writeln!(output, "- Anomalies:");
                for a in &triage.anomalies {
                    let _ = writeln!(
                        output,
                        "  - `{}` — {}{}",
                        md_cell(&a.code),
                        md_cell(&a.message),
                        a.section_name
                            .as_ref()
                            .map(|n| format!(" (section {})", md_code(n)))
                            .unwrap_or_default()
                    );
                }
            }
        }
    } else {
        let _ = writeln!(
            output,
            "No PE or ELF triage summary is available for this input."
        );
    }
    let _ = writeln!(output);
}

fn write_pe_summary(output: &mut String, report: &InspectionReport, triage: &PeTriage) {
    let _ = writeln!(output, "### PE Triage");
    let _ = writeln!(output);
    if let Some(pe) = &report.pe {
        let _ = writeln!(
            output,
            "- Image: {} ({}-bit), {}, subsystem {}; entry rva={} file_offset={} section={}",
            md_cell(&pe.machine),
            if pe.is_64_bit { 64 } else { 32 },
            if pe.is_dll { "DLL" } else { "executable" },
            md_cell(&pe.subsystem),
            opt_hex(pe.entry_point.rva),
            opt_hex(pe.entry_point.file_offset),
            pe.entry_point
                .section
                .as_deref()
                .map(md_cell)
                .unwrap_or_else(|| "none".to_string())
        );
    }
    let _ = writeln!(
        output,
        "- Imphash: {}",
        triage
            .imphash
            .as_deref()
            .map(md_code)
            .unwrap_or_else(|| "none (no named ordinary imports)".to_string())
    );
    match &triage.rich_header {
        Some(rich) => {
            let _ = writeln!(
                output,
                "- Rich header: present; checksum_valid={}; entries={}; rich_hash_md5={}; truncated={}",
                rich.checksum_valid,
                rich.entries.len(),
                md_code(&rich.rich_hash_md5),
                rich.truncated
            );
            for entry in rich.entries.iter().take(MAX_PE_RICH_ENTRIES) {
                let _ = writeln!(
                    output,
                    "  - product_id={} build_id={} count={}",
                    entry.product_id, entry.build_id, entry.count
                );
            }
            if rich.entries.len() > MAX_PE_RICH_ENTRIES {
                let _ = writeln!(
                    output,
                    "  - ... {} additional Rich entries omitted",
                    rich.entries.len() - MAX_PE_RICH_ENTRIES
                );
            }
        }
        None => {
            let _ = writeln!(output, "- Rich header: none parsed");
        }
    }
    let debug_entries = triage
        .debug
        .as_ref()
        .map(|debug| debug.entries.as_slice())
        .unwrap_or(&[]);
    let code_views: Vec<String> = debug_entries
        .iter()
        .filter_map(|entry| {
            entry.code_view.as_ref().map(|view| {
                format!(
                    "{} pdb={} guid={} age={}",
                    view.signature,
                    view.pdb_path.as_deref().unwrap_or("<none>"),
                    view.guid.as_deref().unwrap_or("<none>"),
                    view.age
                )
            })
        })
        .collect();
    if code_views.is_empty() {
        let _ = writeln!(output, "- PDB / CodeView debug records: none");
    } else {
        let _ = writeln!(output, "- PDB / CodeView debug records:");
        for view in code_views {
            let _ = writeln!(output, "  - {}", md_cell(&view));
        }
    }
    match &triage.overlay {
        Some(overlay) => {
            let _ = writeln!(
                output,
                "- Overlay: offset={:#x} size={} sha256={} entropy={:.4} classification={} overlaps_security_directory={} accounted_by_security_directory={}",
                overlay.offset,
                overlay.size,
                md_code(&overlay.sha256),
                overlay.entropy,
                md_code(&overlay.classification),
                overlay.overlaps_security_directory,
                overlay.accounted_by_security_directory
            );
        }
        None => {
            let _ = writeln!(output, "- Overlay: none");
        }
    }
    if let Some(tls) = &triage.tls_callbacks {
        let callbacks: Vec<String> = tls
            .callbacks
            .iter()
            .map(|callback| format!("{callback:#x}"))
            .collect();
        let _ = writeln!(
            output,
            "- TLS callbacks: directory_rva={:#x} size={} count={} truncated={} callbacks=[{}]",
            tls.directory_rva,
            tls.directory_size,
            tls.callbacks.len(),
            tls.truncated,
            callbacks.join(", ")
        );
    } else {
        let _ = writeln!(output, "- TLS callbacks: no TLS directory parsed");
    }
    if let Some(delay) = &triage.delay_imports {
        let _ = writeln!(
            output,
            "- Delay imports: descriptors={} total_imports={} truncated={}",
            delay.descriptors.len(),
            delay.total_imports,
            delay.truncated
        );
        for descriptor in &delay.descriptors {
            let _ = writeln!(
                output,
                "  - {} (imports={}, truncated={})",
                md_code(&descriptor.dll_name),
                descriptor.imports.len(),
                descriptor.imports_truncated
            );
        }
    } else {
        let _ = writeln!(output, "- Delay imports: none parsed");
    }
    if let Some(security) = &triage.security_directory {
        let _ = writeln!(
            output,
            "- Security directory: file_offset={:#x} size={} in_file={} certificates={} truncated={} metadata_only={}",
            security.file_offset,
            security.size,
            security.in_file,
            security.certificates.len(),
            security.truncated,
            security.parsed_metadata_only
        );
        for certificate in &security.certificates {
            let _ = writeln!(
                output,
                "  - offset={:#x} length={} revision={:#x} type={} pkcs7_sha256={} truncated={}",
                certificate.offset,
                certificate.length,
                certificate.revision,
                certificate.certificate_type,
                certificate
                    .pkcs7_sha256
                    .as_deref()
                    .map(md_code)
                    .unwrap_or_else(|| "none".to_string()),
                certificate.truncated
            );
        }
    } else {
        let _ = writeln!(output, "- Security directory: none parsed");
    }
    if let Some(resources) = &triage.resources {
        let _ = writeln!(
            output,
            "- Resources: leaves={} entries_visited={} truncated={} cycle_offsets={}",
            resources.leaves.len(),
            resources.entries_visited,
            resources.truncated,
            resources.cycle_offsets.len()
        );
        for leaf in &resources.leaves {
            let path: Vec<String> = leaf
                .path
                .iter()
                .map(|element| match (&element.name, element.id) {
                    (Some(name), _) => md_cell(name),
                    (None, Some(id)) => id.to_string(),
                    (None, None) => "<unnamed>".to_string(),
                })
                .collect();
            let _ = writeln!(
                output,
                "  - path={} size={} code_page={} file_offset={} sha256={} hashed={}",
                md_code(&path.join("/")),
                leaf.size,
                leaf.code_page,
                opt_hex(leaf.data_file_offset),
                leaf.sha256
                    .as_deref()
                    .map(md_code)
                    .unwrap_or_else(|| "n/a".to_string()),
                leaf.hashed
            );
        }
    } else {
        let _ = writeln!(output, "- Resources: none parsed");
    }
    let _ = writeln!(
        output,
        "- PE triage diagnostics: {}",
        triage.diagnostics.len()
    );
    for diagnostic in &triage.diagnostics {
        let _ = writeln!(
            output,
            "  - `{}`: {}",
            md_cell(&diagnostic.code),
            md_cell(&diagnostic.message)
        );
    }
}

fn write_anomalies(output: &mut String, report: &InspectionReport) {
    let _ = writeln!(output, "## Anomalies");
    let _ = writeln!(output);
    let anomalies = report
        .pe_triage
        .as_ref()
        .map(|triage| triage.anomalies.as_slice())
        .unwrap_or(&[]);
    if anomalies.is_empty() {
        let _ = writeln!(output, "No evidence-backed anomalies were reported.");
    } else {
        for anomaly in anomalies {
            let location = match (&anomaly.section_name, anomaly.file_offset) {
                (Some(name), Some(offset)) => {
                    format!(" (section {}, offset {offset:#x})", md_code(name))
                }
                (Some(name), None) => format!(" (section {})", md_code(name)),
                (None, Some(offset)) => format!(" (offset {offset:#x})"),
                (None, None) => String::new(),
            };
            let value = anomaly
                .value
                .as_deref()
                .map(|value| format!(" value={}", md_code(value)))
                .unwrap_or_default();
            let _ = writeln!(
                output,
                "- `{}`{}: {}{}",
                md_cell(&anomaly.code),
                location,
                md_cell(&anomaly.message),
                value
            );
        }
    }
    let _ = writeln!(output);
}

fn write_iocs(output: &mut String, report: &InspectionReport) {
    let _ = writeln!(output, "## Candidate IOCs");
    let _ = writeln!(output);
    let strings = report
        .strings
        .as_ref()
        .map(|extraction| extraction.entries.as_slice())
        .unwrap_or(&[]);
    let iocs = extract_iocs_from_strings(strings, DEFAULT_MAX_IOCS);
    let _ = writeln!(
        output,
        "Unique candidate entries: {}; total occurrences: {}; truncated: {}.",
        iocs.total_entries, iocs.total_occurrences, iocs.truncated
    );
    let _ = writeln!(output);
    if iocs.entries.is_empty() {
        let _ = writeln!(output, "No candidate IOC tokens were extracted.");
    } else {
        let _ = writeln!(output, "| Category | Value | Count | Offsets | Encodings |");
        let _ = writeln!(output, "| --- | --- | --- | --- | --- |");
        for entry in &iocs.entries {
            let offsets: Vec<String> = entry
                .offsets
                .iter()
                .map(|offset| format!("{offset:#x}"))
                .collect();
            let _ = writeln!(
                output,
                "| {} | {} | {} | {} | {} |",
                md_cell(&entry.category),
                md_code(&entry.value),
                entry.count,
                md_cell(&offsets.join(", ")),
                md_cell(&entry.encodings.join(", "))
            );
        }
    }
    let _ = writeln!(output);
    let _ = writeln!(
        output,
        "Candidate IOCs are regex/heuristic tokens from extracted strings, not confirmed indicators and never verdicts."
    );
    let _ = writeln!(output);
}

fn write_provenance(output: &mut String, provenance: &[gem_store::StoredCorpusProvenance]) {
    let _ = writeln!(output, "## VXUG Provenance & Companion Reports");
    let _ = writeln!(output);
    if provenance.is_empty() {
        let _ = writeln!(
            output,
            "No local VX-Underground/corpus provenance is linked to this sample."
        );
    } else {
        let _ = writeln!(
            output,
            "External corpus labels are unverified provenance labels, not attribution."
        );
        let _ = writeln!(output);
        for record in provenance {
            let _ = writeln!(
                output,
                "- source={} origin={} collection={} folder_label={} verification_status={} source_url={}",
                md_code(&record.source),
                md_code(&record.origin),
                md_cell(&record.collection),
                md_cell(&record.folder_label),
                md_code(&record.verification_status),
                md_code(&record.source_url)
            );
            if record.archive_chain.is_empty() {
                let _ = writeln!(output, "  - archive chain: none recorded");
            } else {
                for entry in &record.archive_chain {
                    let _ = writeln!(
                        output,
                        "  - archive={} (sha256={}) member={}",
                        md_cell(&entry.archive_name),
                        md_code(&entry.archive_sha256),
                        md_code(&entry.member_path)
                    );
                }
            }
            if record.companion_reports.is_empty() {
                let _ = writeln!(output, "  - companion reports: none associated");
            } else {
                for companion in &record.companion_reports {
                    let _ = writeln!(
                        output,
                        "  - companion report={} sha256={} size_bytes={}",
                        md_cell(&companion.filename),
                        md_code(&companion.sha256),
                        companion.size_bytes
                    );
                }
            }
        }
    }
    let _ = writeln!(output);
}

fn write_external_evidence(
    output: &mut String,
    registry: &Registry,
    analyses: &[gem_store::StoredAnalysis],
) -> Result<(), Box<dyn Error>> {
    let _ = writeln!(output, "## Stored External-Tool Evidence");
    let _ = writeln!(output);
    if analyses.is_empty() {
        let _ = writeln!(
            output,
            "No stored external-tool evidence analyses are linked to this sample."
        );
        let _ = writeln!(output);
        return Ok(());
    }
    let _ = writeln!(
        output,
        "Stored tool observations are summarized as imported; GEM does not re-run or re-validate external tools."
    );
    let _ = writeln!(output);
    for analysis in analyses {
        let mut observations =
            registry.observations_by_analysis(&analysis.analysis_id, &Default::default())?;
        observations.sort_by(|left, right| {
            left.observation
                .observation_id
                .cmp(&right.observation.observation_id)
        });
        let mut artifacts = registry.artifacts_by_analysis(&analysis.analysis_id)?;
        artifacts.sort_by(|left, right| left.artifact.artifact_id.cmp(&right.artifact.artifact_id));
        let _ = writeln!(
            output,
            "### {}:{} (analysis {})",
            md_cell(&analysis.source.kind.to_string()),
            md_cell(&analysis.source.name),
            md_code(&analysis.analysis_id)
        );
        let _ = writeln!(output);
        let _ = writeln!(
            output,
            "- Tool version: {}",
            analysis
                .source
                .version
                .as_deref()
                .map(md_code)
                .unwrap_or_else(|| "unknown".to_string())
        );
        if let Some(method) = &analysis.source.command_or_method {
            let _ = writeln!(output, "- Command/method: {}", md_cell(method));
        }
        let _ = writeln!(
            output,
            "- Bundle: sha256={} size={} bytes; observations={} relationships={} artifacts={}",
            md_code(&analysis.bundle_sha256),
            analysis.bundle_size_bytes,
            analysis.observation_count,
            analysis.relationship_count,
            analysis.artifact_count
        );
        if !artifacts.is_empty() {
            let _ = writeln!(output, "- Artifacts:");
            for artifact in &artifacts {
                let _ = writeln!(
                    output,
                    "  - {} ({}) sha256={} size={} label={}",
                    md_code(&artifact.artifact.artifact_id),
                    md_cell(&artifact.artifact.kind.to_string()),
                    md_code(&artifact.artifact.sha256),
                    artifact.artifact.size_bytes,
                    md_cell(&artifact.artifact.label)
                );
            }
        }
        if observations.is_empty() {
            let _ = writeln!(output, "- Observations: none stored");
        } else {
            let mut counts: BTreeMap<String, usize> = BTreeMap::new();
            for entry in &observations {
                *counts
                    .entry(entry.observation.observation_type.as_str().to_string())
                    .or_default() += 1;
            }
            let summary = counts
                .iter()
                .map(|(kind, count)| format!("{kind}={count}"))
                .collect::<Vec<_>>()
                .join(", ");
            let _ = writeln!(output, "- Observation type counts: {}", md_cell(&summary));
            let _ = writeln!(output, "- Observations (bounded summary):");
            for entry in observations.iter().take(MAX_EVIDENCE_OBSERVATION_LINES) {
                write_observation_summary(output, entry);
            }
            if observations.len() > MAX_EVIDENCE_OBSERVATION_LINES {
                let _ = writeln!(
                    output,
                    "  - ... {} additional observations omitted",
                    observations.len() - MAX_EVIDENCE_OBSERVATION_LINES
                );
            }
        }
        let _ = writeln!(output);
    }
    Ok(())
}

fn write_observation_summary(output: &mut String, entry: &StoredObservation) {
    let observation = &entry.observation;
    let custom = observation
        .custom_type
        .as_deref()
        .map(|value| format!(" custom={}", md_code(value)))
        .unwrap_or_default();
    let location = observation.locations.first().map(|location| {
        let mut parts = Vec::new();
        if let Some(offset) = location.file_offset {
            parts.push(format!("file_offset={offset:#x}"));
        }
        if let Some(address) = location.virtual_address {
            parts.push(format!("virtual_address={address:#x}"));
        }
        if let Some(function) = &location.function {
            parts.push(format!("function={function}"));
        }
        if let Some(detail) = &location.detail {
            parts.push(format!("detail={detail}"));
        }
        parts.join(", ")
    });
    let _ = writeln!(
        output,
        "  - {} {}{} value={} status={} confidence={}{}",
        observation.observation_id,
        observation.observation_type.as_str(),
        custom,
        md_code(&observation.value),
        observation.verification_status.as_str(),
        observation.confidence.as_str(),
        location
            .filter(|text| !text.is_empty())
            .map(|text| format!(" ({})", md_cell(&text)))
            .unwrap_or_default()
    );
}

fn write_cluster_neighbors(
    output: &mut String,
    registry: &Registry,
    report: &InspectionReport,
) -> Result<(), Box<dyn Error>> {
    let _ = writeln!(output, "## Cluster Neighbors");
    let _ = writeln!(output);
    let query = CorpusClusterQuery {
        source: None,
        collection: None,
        pivots: CorpusPivotKind::ALL.to_vec(),
        min_size: 2,
        max_tlsh_distance: DEFAULT_TLSH_MAX_DISTANCE,
        max_tlsh_samples: gem_store::DEFAULT_MAX_TLSH_SAMPLES,
    };
    let cluster_report = registry.cluster_corpus(&query)?;
    let exact_memberships: Vec<&gem_store::CorpusCluster> = cluster_report
        .clusters
        .iter()
        .filter(|cluster| {
            cluster
                .samples
                .iter()
                .any(|sample| sample.sha256 == report.sha256)
        })
        .collect();
    let tlsh_memberships: Vec<&gem_store::CorpusTlshCluster> = cluster_report
        .tlsh_clusters
        .iter()
        .filter(|cluster| {
            cluster
                .samples
                .iter()
                .any(|sample| sample.sha256 == report.sha256)
        })
        .collect();
    if exact_memberships.is_empty() && tlsh_memberships.is_empty() {
        let _ = writeln!(
            output,
            "No corpus provenance-linked exact or TLSH cluster of size >= 2 contains this sample."
        );
    }
    for cluster in exact_memberships {
        let peers: Vec<String> = cluster
            .samples
            .iter()
            .filter(|sample| sample.sha256 != report.sha256)
            .map(|sample| sample.sha256.clone())
            .collect();
        let _ = writeln!(
            output,
            "- exact pivot `{}`={} samples={} peers={} collections={} labels={} cross_label={} cross_collection={}",
            md_cell(&cluster.pivot),
            md_code(&cluster.value),
            cluster.evidence_count,
            peers
                .iter()
                .map(|sha| md_code(sha))
                .collect::<Vec<_>>()
                .join(", "),
            md_cell(&cluster.collections.join(", ")),
            md_cell(&cluster.folder_labels.join(", ")),
            cluster.cross_label_collision,
            cluster.cross_collection_overlap
        );
    }
    for cluster in tlsh_memberships {
        let peers: Vec<String> = cluster
            .samples
            .iter()
            .filter(|sample| sample.sha256 != report.sha256)
            .map(|sample| sample.sha256.clone())
            .collect();
        let _ = writeln!(
            output,
            "- TLSH component samples={} threshold={} min_distance={} max_distance={} peers={} collections={} labels={}",
            cluster.evidence_count,
            cluster.max_distance_threshold,
            cluster.min_distance,
            cluster.max_distance,
            peers
                .iter()
                .map(|sha| md_code(sha))
                .collect::<Vec<_>>()
                .join(", "),
            md_cell(&cluster.collections.join(", ")),
            md_cell(&cluster.folder_labels.join(", "))
        );
    }
    let local_neighbors = match report.file_tlsh.as_deref() {
        Some(current) => {
            registry.tlsh_neighbors(&report.sha256, current, DEFAULT_TLSH_MAX_DISTANCE)?
        }
        None => Vec::new(),
    };
    if local_neighbors.is_empty() {
        let _ = writeln!(
            output,
            "- Local stored TLSH neighbors (threshold {}): none",
            DEFAULT_TLSH_MAX_DISTANCE
        );
    } else {
        let _ = writeln!(
            output,
            "- Local stored TLSH neighbors (threshold {}):",
            DEFAULT_TLSH_MAX_DISTANCE
        );
        for neighbor in local_neighbors {
            let _ = writeln!(
                output,
                "  - distance={} sha256={} tlsh={}",
                neighbor.distance,
                md_code(&neighbor.sha256),
                md_code(&neighbor.tlsh)
            );
        }
    }
    let _ = writeln!(output);
    let _ = writeln!(
        output,
        "Cluster membership and TLSH proximity are investigative similarity leads only; they do not establish common authorship, campaign identity, or maliciousness."
    );
    let _ = writeln!(output);
    Ok(())
}

fn write_workspace(output: &mut String, registry: &Registry, sha256: &str) {
    let _ = writeln!(output, "## Analyst Workspace");
    let _ = writeln!(output);
    let Ok(summary) = registry.sample_workspace_summary(sha256) else {
        let _ = writeln!(output, "- unavailable");
        let _ = writeln!(output);
        return;
    };
    if summary.tags.is_empty() {
        let _ = writeln!(output, "- Tags: (none)");
    } else {
        let _ = writeln!(output, "- Tags: {}", summary.tags.join(", "));
    }
    if summary.case_ids.is_empty() {
        let _ = writeln!(output, "- Cases: (none)");
    } else {
        let _ = writeln!(output, "- Cases: {}", summary.case_ids.join(", "));
    }
    if summary.notes.is_empty() {
        let _ = writeln!(output, "- Notes: (none)");
    } else {
        let _ = writeln!(output, "- Notes:");
        for note in &summary.notes {
            let _ = writeln!(
                output,
                "  - [{}] {}",
                note.note_id,
                note.body.replace('\n', " ")
            );
        }
    }
    let _ = writeln!(output);
}
fn write_evidence_gaps(
    output: &mut String,
    report: &InspectionReport,
    provenance: &[gem_store::StoredCorpusProvenance],
    analyses: &[gem_store::StoredAnalysis],
) {
    let _ = writeln!(output, "## Evidence Gaps & Non-Attribution Statement");
    let _ = writeln!(output);
    let mut gaps = Vec::new();
    if report.format == FileFormat::Unknown {
        gaps.push(
            "Format was not identified as PE or ELF; structural triage is limited.".to_string(),
        );
    }
    if let Some(reason) = report
        .tlsh_unavailable
        .iter()
        .find(|entry| entry.scope == "file")
    {
        gaps.push(format!(
            "Full-file TLSH is unavailable ({}): {}",
            reason.reason, reason.message
        ));
    }
    if !report.section_tlsh.is_empty()
        && report.tlsh_unavailable.len() > usize::from(report.file_tlsh.is_none())
    {
        gaps.push(
            "One or more executable sections did not produce TLSH digests; see TLSH availability above."
                .to_string(),
        );
    }
    if provenance.is_empty() {
        gaps.push("No local corpus provenance is linked to this sample.".to_string());
    }
    if analyses.is_empty() {
        gaps.push(
            "No stored external-tool evidence analyses are linked to this sample.".to_string(),
        );
    } else {
        let mut names: Vec<String> = analyses
            .iter()
            .map(|analysis| analysis.source.name.to_ascii_lowercase())
            .collect();
        names.sort();
        names.dedup();
        for tool in ["yara", "capa", "ghidra", "floss", "gdb"] {
            if !names.iter().any(|name| name == tool) {
                gaps.push(format!(
                    "No stored {} evidence analysis is linked to this sample.",
                    tool.to_ascii_uppercase()
                ));
            }
        }
    }
    if report.strings.is_none() {
        gaps.push("String extraction was not included in this report.".to_string());
    }
    if !report.diagnostics.is_empty() {
        gaps.push(format!(
            "Inspection emitted {} diagnostic(s); review them for parse or coverage limitations.",
            report.diagnostics.len()
        ));
    }
    gaps.push(
        "Static, bytes-only analysis only: GEM has not executed, loaded, emulated, or dynamically validated the sample."
            .to_string(),
    );
    gaps.push(
        "Candidate IOCs, indicators, stored tool matches, corpus labels, cluster memberships, and TLSH proximity are evidence-backed leads, not verdicts or proof of malicious behavior."
            .to_string(),
    );
    for gap in gaps {
        let _ = writeln!(output, "- {}", md_cell(&gap));
    }
    let _ = writeln!(output);
    let _ = writeln!(
        output,
        "**Non-Attribution Statement:** GEM performs no attribution. Nothing in this report should be read as attributing this sample, its behavior, or any related files to a named actor, campaign, family, or origin. External corpus folder labels (including VX-Underground labels) are unverified local provenance metadata."
    );
    let _ = writeln!(output);
}

const CORPUS_TOP_CLUSTERS: usize = 10;

pub(crate) fn run_corpus(
    root: &Path,
    args: CorpusReportArgs,
    out: &mut impl Write,
) -> Result<ExitCode, Box<dyn Error>> {
    let ReportFormatArg::Md = args.format;
    let markdown = render_corpus_report(root, args.collection.as_deref())?;
    if let Some(path) = &args.output {
        write_report_file(path, markdown.as_bytes())?;
        writeln!(out, "wrote corpus report: {}", path.display())?;
    } else {
        write!(out, "{markdown}")?;
    }
    Ok(ExitCode::SUCCESS)
}

fn render_corpus_report(root: &Path, collection: Option<&str>) -> Result<String, Box<dyn Error>> {
    let registry = Registry::open_read_only(root)?.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::NotFound,
            format!("no existing registry at {}", root.display()),
        )
    })?;
    let stats = registry.corpus_stats(None, collection)?;
    let query = CorpusClusterQuery {
        source: None,
        collection: collection.map(str::to_string),
        pivots: CorpusPivotKind::ALL.to_vec(),
        min_size: 2,
        max_tlsh_distance: DEFAULT_TLSH_MAX_DISTANCE,
        max_tlsh_samples: gem_store::DEFAULT_MAX_TLSH_SAMPLES,
    };
    let cluster_report = registry.cluster_corpus(&query)?;
    let samples = registry.corpus_samples(None, collection)?;

    let mut output = String::new();
    let _ = writeln!(output, "# GEM Corpus Report");
    let _ = writeln!(output);
    let _ = writeln!(
        output,
        "> Local deterministic corpus overview. External corpus folder and collection labels are unverified provenance metadata and are not attribution."
    );
    let _ = writeln!(output);
    let _ = writeln!(output, "## Overview");
    let _ = writeln!(output);
    let _ = writeln!(
        output,
        "- Collection filter: {}",
        collection
            .map(md_code)
            .unwrap_or_else(|| "none".to_string())
    );
    let _ = writeln!(output, "- Provenance records: {}", stats.provenance_records);
    let _ = writeln!(output, "- Unique samples: {}", stats.unique_samples);
    let _ = writeln!(
        output,
        "- Companion report references: {}",
        stats.companion_report_references
    );
    let _ = writeln!(
        output,
        "- Cross-collection samples: {}",
        stats.cross_collection_samples
    );
    let _ = writeln!(
        output,
        "- Cross-label samples: {}",
        stats.cross_label_samples
    );
    let _ = writeln!(output);

    let _ = writeln!(output, "## Format Breakdown");
    let _ = writeln!(output);
    let other_samples = stats
        .unique_samples
        .saturating_sub(stats.pe_samples)
        .saturating_sub(stats.elf_samples);
    let _ = writeln!(output, "| Format | Samples |");
    let _ = writeln!(output, "| --- | --- |");
    let _ = writeln!(output, "| PE | {} |", stats.pe_samples);
    let _ = writeln!(output, "| ELF | {} |", stats.elf_samples);
    let _ = writeln!(output, "| Other/unknown | {} |", other_samples);
    let _ = writeln!(output);

    let _ = writeln!(output, "## Collection Breakdown");
    let _ = writeln!(output);
    if stats.collections.is_empty() {
        let _ = writeln!(
            output,
            "No provenance-linked collections are stored for this filter."
        );
    } else {
        let _ = writeln!(
            output,
            "| Collection | Provenance Records | Unique Samples |"
        );
        let _ = writeln!(output, "| --- | --- | --- |");
        for item in &stats.collections {
            let _ = writeln!(
                output,
                "| {} | {} | {} |",
                md_cell(&item.collection),
                item.provenance_records,
                item.unique_samples
            );
        }
        if !stats.folder_labels.is_empty() {
            let _ = writeln!(output);
            let _ = writeln!(
                output,
                "Folder labels (unverified): {}",
                md_cell(&stats.folder_labels.join(", "))
            );
        }
    }
    let _ = writeln!(output);

    let _ = writeln!(output, "## Top Shared Exact Clusters");
    let _ = writeln!(output);
    let mut exact_clusters = cluster_report.clusters.clone();
    exact_clusters.sort_by(|left, right| {
        right
            .evidence_count
            .cmp(&left.evidence_count)
            .then_with(|| left.pivot.cmp(&right.pivot))
            .then_with(|| left.value.cmp(&right.value))
    });
    if exact_clusters.is_empty() {
        let _ = writeln!(output, "No exact-pivot clusters of size >= 2 were found.");
    } else {
        for cluster in exact_clusters.iter().take(CORPUS_TOP_CLUSTERS) {
            let samples: Vec<String> = cluster
                .samples
                .iter()
                .map(|sample| md_code(&sample.sha256))
                .collect();
            let _ = writeln!(
                output,
                "- pivot `{}`={} samples={} collections={} labels={} cross_label={} cross_collection={}",
                md_cell(&cluster.pivot),
                md_code(&cluster.value),
                cluster.evidence_count,
                md_cell(&cluster.collections.join(", ")),
                md_cell(&cluster.folder_labels.join(", ")),
                cluster.cross_label_collision,
                cluster.cross_collection_overlap
            );
            let _ = writeln!(output, "  - samples: {}", samples.join(", "));
            let _ = writeln!(
                output,
                "  - lead only: exact shared fields can reflect shared builders, libraries, or toolchains."
            );
        }
        if exact_clusters.len() > CORPUS_TOP_CLUSTERS {
            let _ = writeln!(
                output,
                "- ... {} additional exact clusters omitted",
                exact_clusters.len() - CORPUS_TOP_CLUSTERS
            );
        }
    }
    let _ = writeln!(output);

    let _ = writeln!(output, "## Top Shared TLSH Clusters");
    let _ = writeln!(output);
    let mut tlsh_clusters = cluster_report.tlsh_clusters.clone();
    tlsh_clusters.sort_by(|left, right| {
        right
            .evidence_count
            .cmp(&left.evidence_count)
            .then_with(|| {
                left.sample_sha256s
                    .first()
                    .cmp(&right.sample_sha256s.first())
            })
    });
    if tlsh_clusters.is_empty() {
        let _ = writeln!(
            output,
            "No TLSH connected components of size >= 2 were found at threshold {}.",
            cluster_report.max_tlsh_distance
        );
    } else {
        for cluster in tlsh_clusters.iter().take(CORPUS_TOP_CLUSTERS) {
            let _ = writeln!(
                output,
                "- TLSH component samples={} min_distance={} max_distance={} threshold={} collections={} labels={} cross_label={} cross_collection={}",
                cluster.evidence_count,
                cluster.min_distance,
                cluster.max_distance,
                cluster.max_distance_threshold,
                md_cell(&cluster.collections.join(", ")),
                md_cell(&cluster.folder_labels.join(", ")),
                cluster.cross_label_collision,
                cluster.cross_collection_overlap
            );
            for sample in &cluster.samples {
                let _ = writeln!(
                    output,
                    "  - sample {} tlsh={}",
                    md_code(&sample.sha256),
                    sample
                        .file_tlsh
                        .as_deref()
                        .map(md_code)
                        .unwrap_or_else(|| "unavailable".to_string())
                );
            }
            for pair in &cluster.pairwise_distances {
                let _ = writeln!(
                    output,
                    "  - distance {} <-> {} = {}",
                    md_code(&pair.sample_sha256_a),
                    md_code(&pair.sample_sha256_b),
                    pair.distance
                );
            }
            let _ = writeln!(
                output,
                "  - lead only: TLSH similarity is fuzzy and does not establish code identity or authorship."
            );
        }
        if tlsh_clusters.len() > CORPUS_TOP_CLUSTERS {
            let _ = writeln!(
                output,
                "- ... {} additional TLSH clusters omitted",
                tlsh_clusters.len() - CORPUS_TOP_CLUSTERS
            );
        }
    }
    let _ = writeln!(output);

    let _ = writeln!(output, "## Cross-Label & Cross-Collection Overlaps");
    let _ = writeln!(output);
    if cluster_report.cross_label_collisions.is_empty()
        && cluster_report.identical_sha_overlaps.is_empty()
    {
        let _ = writeln!(
            output,
            "No cross-label or cross-collection overlap leads were found for this filter."
        );
    } else {
        for lead in &cluster_report.cross_label_collisions {
            let _ = writeln!(
                output,
                "- `{}` pivot={} value={} samples={} collections={} labels={} (unverified external labels)",
                md_cell(&lead.kind),
                lead.pivot
                    .as_deref()
                    .map(md_code)
                    .unwrap_or_else(|| "none".to_string()),
                lead.value
                    .as_deref()
                    .map(md_code)
                    .unwrap_or_else(|| "none".to_string()),
                lead.evidence_count,
                md_cell(&lead.collections.join(", ")),
                md_cell(&lead.folder_labels.join(", "))
            );
            let _ = writeln!(
                output,
                "  - samples: {}",
                lead.sample_sha256s
                    .iter()
                    .map(|sha| md_code(sha))
                    .collect::<Vec<_>>()
                    .join(", ")
            );
        }
        for lead in &cluster_report.identical_sha_overlaps {
            let _ = writeln!(
                output,
                "- `{}` sha256={} collections={} labels={} (unverified external labels)",
                md_cell(&lead.kind),
                lead.sha256
                    .as_deref()
                    .map(md_code)
                    .unwrap_or_else(|| "none".to_string()),
                md_cell(&lead.collections.join(", ")),
                md_cell(&lead.folder_labels.join(", "))
            );
        }
    }
    let _ = writeln!(output);

    let _ = writeln!(output, "## Coverage Gaps");
    let _ = writeln!(output);
    let mut samples_without_companion = 0_u64;
    let mut samples_with_single_label = 0_u64;
    let mut samples_without_tlsh = 0_u64;
    for sample_record in &samples {
        let has_companion = sample_record
            .provenance
            .iter()
            .any(|entry| !entry.companion_reports.is_empty());
        if !has_companion {
            samples_without_companion = samples_without_companion.saturating_add(1);
        }
        let labels: std::collections::BTreeSet<(&str, &str)> = sample_record
            .provenance
            .iter()
            .map(|entry| (entry.collection.as_str(), entry.folder_label.as_str()))
            .collect();
        if labels.len() <= 1 {
            samples_with_single_label = samples_with_single_label.saturating_add(1);
        }
        let bytes =
            registry.read_sample_bytes(&sample_record.sample.sha256, DEFAULT_MAX_FILE_SIZE)?;
        if gem_core::tlsh_hash(&bytes).is_err() {
            samples_without_tlsh = samples_without_tlsh.saturating_add(1);
        }
    }
    let _ = writeln!(
        output,
        "- Samples without any associated companion report: {}",
        samples_without_companion
    );
    let _ = writeln!(
        output,
        "- Samples with only one unverified collection/folder label: {}",
        samples_with_single_label
    );
    let _ = writeln!(
        output,
        "- Samples whose full-file TLSH is unavailable: {}",
        samples_without_tlsh
    );
    let _ = writeln!(output, "- Samples with unknown format: {}", other_samples);
    if stats.unique_samples == 0 {
        let _ = writeln!(
            output,
            "- No provenance-linked samples exist for the selected filter; corpus-level conclusions are unavailable."
        );
    }
    let _ = writeln!(
        output,
        "- Coverage reflects only locally stored provenance and evidence; unimported corpus material and unrun external tools are not represented."
    );
    let _ = writeln!(output);
    let _ = writeln!(output, "## Evidence Gaps & Non-Attribution Statement");
    let _ = writeln!(output);
    let _ = writeln!(
        output,
        "- Cluster membership, cross-label overlap, and TLSH proximity are investigative leads only, not verdicts, family identification, or proof of common origin."
    );
    let _ = writeln!(
        output,
        "- Static metadata only: GEM has not executed or dynamically validated any sample in this corpus."
    );
    let _ = writeln!(
        output,
        "**Non-Attribution Statement:** GEM performs no attribution. External VX-Underground/corpus labels are unverified local provenance metadata and must not be presented as actor or campaign attribution."
    );
    let _ = writeln!(output);
    Ok(output)
}

fn diagnostic_level_label(level: DiagnosticLevel) -> &'static str {
    match level {
        DiagnosticLevel::Info => "info",
        DiagnosticLevel::Warning => "warning",
        DiagnosticLevel::Error => "error",
    }
}

fn opt_hex(value: Option<u64>) -> String {
    value
        .map(|value| format!("{value:#x}"))
        .unwrap_or_else(|| "none".to_string())
}

fn md_text(value: &str) -> String {
    value.replace(['\r', '\n', '\t'], " ")
}

pub(crate) fn md_cell(value: &str) -> String {
    md_text(value).replace('|', "\\|")
}

pub(crate) fn md_code(value: &str) -> String {
    format!("`{}`", md_text(value).replace('`', "'"))
}
