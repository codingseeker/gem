use std::error::Error;
use std::io::Write;
use std::path::Path;
use std::process::ExitCode;

use gem_core::{RuntimeImportOptions, adapt_gdb_report, sha256_hex};
use gem_store::{Registry, read_analysis_result, validate_sha256};
use serde_json::json;

use crate::cli::{RuntimeArgs, RuntimeCommand, RuntimeCorrelateArgs, RuntimeImportArgs};
use crate::compare::write_json_report_file;
use crate::sample::resolve_data_root;

pub(crate) fn run(args: RuntimeArgs, out: &mut impl Write) -> Result<ExitCode, Box<dyn Error>> {
    let root = resolve_data_root(args.data_dir);
    match args.action {
        RuntimeCommand::Import(import) => run_import(&root, import, out),
        RuntimeCommand::Correlate(correlate) => run_correlate(&root, correlate, out),
    }
}

fn run_import(
    root: &Path,
    args: RuntimeImportArgs,
    out: &mut impl Write,
) -> Result<ExitCode, Box<dyn Error>> {
    validate_sha256(&args.sample)?;
    let bytes = read_analysis_result(&args.path, args.max_file_size)?;
    let options = RuntimeImportOptions {
        sample_sha256: args.sample,
        analysis_id: args.analysis_id,
        analyst: args.analyst,
    };
    let bundle = adapt_gdb_report(&bytes, &options)?;
    let digest = sha256_hex(&bytes);
    let size = u64::try_from(bytes.len())?;
    let mut registry = Registry::open(root)?;
    let imported = registry.ingest_evidence_bundle(
        &bundle,
        &digest,
        size,
        Some(&args.path.display().to_string()),
    )?;
    if args.json {
        writeln!(
            out,
            "{}",
            serde_json::to_string_pretty(&json!({
                "analysis": imported.analysis,
                "data_root": registry.root().display().to_string(),
            }))?
        )?;
    } else {
        writeln!(
            out,
            "imported GDB runtime analysis {} for {} (events={})",
            imported.analysis.analysis_id,
            imported.analysis.sample_sha256,
            imported.analysis.observation_count
        )?;
    }
    Ok(ExitCode::SUCCESS)
}

fn run_correlate(
    root: &Path,
    args: RuntimeCorrelateArgs,
    out: &mut impl Write,
) -> Result<ExitCode, Box<dyn Error>> {
    validate_sha256(&args.sample)?;
    let registry = Registry::open(root)?;
    let report = registry.correlate_runtime_analyses(
        &args.sample,
        &args.static_analysis_id,
        &args.runtime_analysis_id,
    )?;
    if let Some(path) = &args.output {
        write_json_report_file(path, &report)?;
    }
    if args.json {
        writeln!(out, "{}", serde_json::to_string_pretty(&report)?)?;
    } else {
        print_runtime_correlation(&report, out)?;
        if let Some(path) = args.output {
            writeln!(
                out,
                "exported runtime correlation report: {}",
                path.display()
            )?;
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn print_runtime_correlation(
    report: &gem_core::RuntimeCorrelationReport,
    out: &mut impl Write,
) -> Result<(), Box<dyn Error>> {
    let summary = &report.summary;
    writeln!(
        out,
        "runtime correlation: sample={} predictions={} supported={} not_supported_in_trace={} discrepant={} not_evaluated={} unmatched_runtime={}",
        report.sample_sha256,
        summary.prediction_count,
        summary.supported_count,
        summary.not_supported_in_trace_count,
        summary.discrepancy_count,
        summary.not_evaluated_count,
        summary.uncorrelated_runtime_event_count
    )?;
    for link in &report.links {
        writeln!(
            out,
            "  {} {} static={} runtime={}",
            link.status,
            link.prediction_id,
            link.static_observation_id,
            link.runtime_observation_id.as_deref().unwrap_or("<none>")
        )?;
    }
    for missing in &report.missing_evidence {
        writeln!(out, "missing {}: {}", missing.code, missing.detail)?;
    }
    Ok(())
}
