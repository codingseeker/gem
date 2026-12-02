//! Sample registry command handlers.

use std::error::Error;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use gem_core::InspectionOptions;
use gem_store::{ImportStatus, REGISTRY_SCHEMA_VERSION, Registry, SampleRecord, StoreError};
use serde_json::{Value, json};

use crate::cli::{
    SampleArgs, SampleCommand, SampleImportArgs, SampleListArgs, SampleShowArgs, SampleVerifyArgs,
};

pub(crate) fn run(args: SampleArgs, out: &mut impl Write) -> Result<ExitCode, Box<dyn Error>> {
    let root = resolve_data_root(args.data_dir);
    match args.action {
        SampleCommand::Import(import) => run_import(&root, import, out),
        SampleCommand::List(list) => run_list(&root, list, out),
        SampleCommand::Show(show) => run_show(&root, show, out),
        SampleCommand::Verify(verify) => run_verify(&root, verify, out),
    }
}

fn run_import(
    root: &Path,
    args: SampleImportArgs,
    out: &mut impl Write,
) -> Result<ExitCode, Box<dyn Error>> {
    let mut registry = Registry::open(root)?;
    let options = InspectionOptions {
        include_strings: false,
        max_file_size: args.limits.max_file_size,
        ..InspectionOptions::default()
    };
    let outcome = registry.import_file(&args.path, &options)?;

    if args.json {
        write_json(
            out,
            &json!({
                "schema_version": REGISTRY_SCHEMA_VERSION,
                "data_root": root_display(&registry),
                "status": outcome.status,
                "sample": outcome.sample,
            }),
        )?;
    } else {
        let action = match outcome.status {
            ImportStatus::Imported => "imported",
            ImportStatus::Duplicate => "duplicate",
        };
        writeln!(
            out,
            "{action} {}  {} bytes  {}  {}  {}",
            outcome.sample.sha256,
            outcome.sample.size_bytes,
            outcome.sample.format,
            outcome.sample.architecture_label(),
            outcome.sample.storage_path
        )?;
    }
    Ok(ExitCode::SUCCESS)
}

fn run_list(
    root: &Path,
    args: SampleListArgs,
    out: &mut impl Write,
) -> Result<ExitCode, Box<dyn Error>> {
    let registry = Registry::open(root)?;
    let samples = registry.list()?;

    if args.json {
        write_json(
            out,
            &json!({
                "schema_version": REGISTRY_SCHEMA_VERSION,
                "data_root": root_display(&registry),
                "samples": samples,
            }),
        )?;
    } else {
        writeln!(out, "data: {}", registry.root().display())?;
        if samples.is_empty() {
            writeln!(out, "no samples registered")?;
        } else {
            writeln!(
                out,
                "{:<64}  {:>12}  {:<7}  {:<28}  STORAGE",
                "SHA256", "SIZE", "FORMAT", "ARCHITECTURE"
            )?;
            for sample in &samples {
                writeln!(
                    out,
                    "{}  {:>12}  {:<7}  {:<28}  {}",
                    sample.sha256,
                    sample.size_bytes,
                    sample.format,
                    sample.architecture_label(),
                    sample.storage_path
                )?;
            }
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn run_show(
    root: &Path,
    args: SampleShowArgs,
    out: &mut impl Write,
) -> Result<ExitCode, Box<dyn Error>> {
    let registry = Registry::open(root)?;
    let sample = registry
        .find(&args.sha256)?
        .ok_or_else(|| StoreError::NotFound {
            sha256: args.sha256.clone(),
        })?;

    if args.json {
        write_json(
            out,
            &json!({
                "schema_version": REGISTRY_SCHEMA_VERSION,
                "data_root": root_display(&registry),
                "sample": sample,
            }),
        )?;
    } else {
        writeln!(out, "data: {}", registry.root().display())?;
        print_sample(&sample, out)?;
    }
    Ok(ExitCode::SUCCESS)
}

fn run_verify(
    root: &Path,
    args: SampleVerifyArgs,
    out: &mut impl Write,
) -> Result<ExitCode, Box<dyn Error>> {
    let registry = Registry::open(root)?;
    let results = match &args.sha256 {
        Some(sha256) => vec![registry.verify(sha256)?],
        None => registry.verify_all()?,
    };
    let all_intact = results.iter().all(|result| result.intact);

    if args.json {
        write_json(
            out,
            &json!({
                "schema_version": REGISTRY_SCHEMA_VERSION,
                "data_root": root_display(&registry),
                "all_intact": all_intact,
                "results": results,
            }),
        )?;
    } else {
        writeln!(out, "data: {}", registry.root().display())?;
        if results.is_empty() {
            writeln!(out, "no samples registered")?;
        } else {
            for result in &results {
                if result.intact {
                    writeln!(
                        out,
                        "{}  ok  {}",
                        result.sample.sha256, result.sample.storage_path
                    )?;
                } else {
                    writeln!(
                        out,
                        "{}  FAILED  {}",
                        result.sample.sha256,
                        result.problems.join("; ")
                    )?;
                }
            }
        }
    }

    Ok(if all_intact {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    })
}

fn print_sample(sample: &SampleRecord, out: &mut impl Write) -> Result<(), Box<dyn Error>> {
    writeln!(out, "sha256: {}", sample.sha256)?;
    writeln!(out, "size: {} bytes", sample.size_bytes)?;
    writeln!(out, "format: {}", sample.format)?;
    writeln!(out, "architecture: {}", sample.architecture_label())?;
    writeln!(out, "storage: {}", sample.storage_path)?;
    writeln!(
        out,
        "original: {}",
        sample.original_path.as_deref().unwrap_or("<unknown>")
    )?;
    writeln!(out, "imported_at_unix: {}", sample.imported_at_unix)?;
    Ok(())
}

fn write_json(out: &mut impl Write, value: &Value) -> Result<(), Box<dyn Error>> {
    writeln!(out, "{}", serde_json::to_string_pretty(value)?)?;
    Ok(())
}

fn root_display(registry: &Registry) -> String {
    registry.root().display().to_string()
}

/// Resolve the data root without writing anything.
///
/// Precedence: `--data-dir`, `GEM_DATA_DIR`, `$XDG_DATA_HOME/gem`,
/// `$HOME/.local/share/gem`, then `./data`. User-level defaults keep samples
/// outside the Git working tree.
pub(crate) fn resolve_data_root(explicit: Option<PathBuf>) -> PathBuf {
    if let Some(path) = explicit {
        return path;
    }
    if let Some(path) = std::env::var_os("GEM_DATA_DIR") {
        return PathBuf::from(path);
    }
    if let Some(path) = std::env::var_os("XDG_DATA_HOME") {
        return PathBuf::from(path).join("gem");
    }
    if let Some(home) = std::env::var_os("HOME") {
        return PathBuf::from(home).join(".local/share/gem");
    }
    PathBuf::from("data")
}
