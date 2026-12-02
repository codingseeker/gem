use std::error::Error;
use std::io::Write;
use std::process::ExitCode;

use gem_core::{audit_pe_layout, sha256_hex};
use gem_store::{Registry, read_analysis_result};
use serde_json::json;

use crate::cli::{NativeArgs, NativeCommand};
use crate::sample::resolve_data_root;

pub(crate) fn run(args: NativeArgs, out: &mut impl Write) -> Result<ExitCode, Box<dyn Error>> {
    match args.action {
        NativeCommand::PeLayout(options) => {
            let bytes = read_analysis_result(&options.path, options.max_file_size)?;
            let report = audit_pe_layout(&bytes, &options.analysis_id)?;
            let imported = if options.ingest {
                let root = resolve_data_root(args.data_dir);
                let mut registry = Registry::open(&root)?;
                let encoded = serde_json::to_vec_pretty(&report.evidence)?;
                let digest = sha256_hex(&encoded);
                let size = u64::try_from(encoded.len())?;
                Some(registry.ingest_evidence_bundle(
                    &report.evidence,
                    &digest,
                    size,
                    Some(&options.path.display().to_string()),
                )?)
            } else {
                None
            };
            if options.json {
                writeln!(
                    out,
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "report": report,
                        "ingestion": imported,
                    }))?
                )?;
            } else {
                writeln!(
                    out,
                    "PE raw file layout audit: {} bytes  sha256={}",
                    report.file_size_bytes, report.sample_sha256
                )?;
                writeln!(
                    out,
                    "analysis: {}  regions={}  diagnostics={}",
                    report.analysis.analysis_id,
                    report.regions.len(),
                    report.diagnostics.len()
                )?;
                for region in &report.regions {
                    writeln!(
                        out,
                        "  {} [{:#x}, {:#x}) declared_end={:#x}{}",
                        region.kind,
                        region.start_offset,
                        region.end_offset_exclusive,
                        region.declared_end_offset_exclusive,
                        region
                            .label
                            .as_ref()
                            .map_or_else(String::new, |label| format!("  {label}"))
                    )?;
                }
                for diagnostic in &report.diagnostics {
                    writeln!(out, "diagnostic {}: {}", diagnostic.code, diagnostic.detail)?;
                }
                if let Some(imported) = imported {
                    writeln!(
                        out,
                        "ingested analysis {} for {}",
                        imported.analysis.analysis_id, imported.analysis.sample_sha256
                    )?;
                }
            }
            Ok(ExitCode::SUCCESS)
        }
    }
}
