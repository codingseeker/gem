use std::error::Error;
use std::io::Write;
use std::path::Path;
use std::process::ExitCode;

use gem_core::{ADAPTER_SCHEMA_VERSION, AdapterOptions, adapt_tool_report, sha256_hex};
use gem_store::{REGISTRY_SCHEMA_VERSION, Registry, read_analysis_result, validate_sha256};
use serde_json::json;

use crate::cli::{AnalysisArgs, AnalysisCommand, AnalysisImportArgs};
use crate::sample::resolve_data_root;

pub(crate) fn run(args: AnalysisArgs, out: &mut impl Write) -> Result<ExitCode, Box<dyn Error>> {
    let root = resolve_data_root(args.data_dir);
    match args.action {
        AnalysisCommand::Import(import) => run_import(&root, import, out),
    }
}

fn run_import(
    root: &Path,
    args: AnalysisImportArgs,
    out: &mut impl Write,
) -> Result<ExitCode, Box<dyn Error>> {
    validate_sha256(&args.sample)?;
    let bytes = read_analysis_result(&args.path, args.max_file_size)?;
    let options = AdapterOptions {
        sample_sha256: args.sample,
        analysis_id: args.analysis_id,
        analyst: args.analyst,
        tool_version_override: args.tool_version,
    };
    let adapter = args.tool.into();
    let bundle = adapt_tool_report(adapter, &bytes, &options)?;
    let report_sha256 = sha256_hex(&bytes);
    let report_size = u64::try_from(bytes.len())?;
    let report_path = args.path.display().to_string();
    let mut registry = Registry::open(root)?;
    let outcome = registry.ingest_evidence_bundle(
        &bundle,
        &report_sha256,
        report_size,
        Some(&report_path),
    )?;

    if args.json {
        writeln!(
            out,
            "{}",
            serde_json::to_string_pretty(&json!({
                "schema_version": REGISTRY_SCHEMA_VERSION,
                "adapter_schema_version": ADAPTER_SCHEMA_VERSION,
                "adapter": adapter.as_str(),
                "data_root": registry.root().display().to_string(),
                "analysis": outcome.analysis,
            }))?
        )?;
    } else {
        writeln!(
            out,
            "imported {}  sample={}  source={}:{}  version={}  observations={}  bundle={}",
            outcome.analysis.analysis_id,
            outcome.analysis.sample_sha256,
            outcome.analysis.source.kind,
            outcome.analysis.source.name,
            outcome
                .analysis
                .source
                .version
                .as_deref()
                .unwrap_or("<none>"),
            outcome.analysis.observation_count,
            outcome.analysis.bundle_sha256,
        )?;
    }
    Ok(ExitCode::SUCCESS)
}
