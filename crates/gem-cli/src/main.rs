//! GEM command-line entry point.

mod analysis;
mod cli;
mod compare;
mod corpus;
mod evidence;
mod lab;
mod native;
mod output;
mod query;
mod report;
mod runtime;
mod sample;
mod triage;
mod yara;

use std::error::Error;
use std::io::{self, Write};
use std::process::ExitCode;

use clap::Parser;
use cli::{Cli, Command, LimitOptions, StringOptions};
use gem_core::{InspectionOptions, inspect_file, sha256_file};
use serde_json::json;

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(code) => code,
        Err(error) if is_broken_pipe(error.as_ref()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("error: {error}");
            ExitCode::FAILURE
        }
    }
}

fn run(cli: Cli) -> Result<ExitCode, Box<dyn Error>> {
    let stdout = io::stdout();
    let mut out = stdout.lock();

    let code = match cli.command {
        Command::Inspect(args) => {
            let options = build_options(&args.strings, &args.limits, !args.no_strings);
            let report = inspect_file(&args.path, &options)?;

            if args.json {
                writeln!(out, "{}", serde_json::to_string_pretty(&report)?)?;
            } else {
                output::print_inspection(&report, &mut out)?;
            }
            ExitCode::SUCCESS
        }
        Command::Identify(args) => {
            let options = InspectionOptions {
                include_strings: false,
                max_file_size: args.limits.max_file_size,
                ..InspectionOptions::default()
            };
            let report = inspect_file(&args.path, &options)?;

            if args.json {
                writeln!(out, "{}", serde_json::to_string_pretty(&report)?)?;
            } else {
                output::print_identification(&report, &mut out)?;
            }
            ExitCode::SUCCESS
        }
        Command::Strings(args) => {
            let options = build_options(&args.strings, &args.limits, true);
            let report = inspect_file(&args.path, &options)?;
            let strings = report
                .strings
                .ok_or("internal error: string extraction was disabled")?;

            if args.json {
                writeln!(
                    out,
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "schema_version": gem_core::INSPECTION_SCHEMA_VERSION,
                        "path": report.path,
                        "strings": strings,
                    }))?
                )?;
            } else {
                output::print_strings(&strings, &report.path, &mut out)?;
            }
            ExitCode::SUCCESS
        }
        Command::Triage(args) => triage::run_triage(args, &mut out)?,
        Command::Report(args) => report::run(args, &mut out)?,
        Command::Yara(args) => yara::run(args, &mut out)?,
        Command::Iocs(args) => triage::run_iocs(args, &mut out)?,
        Command::Hash(args) => {
            let digest = sha256_file(&args.path)?;
            if args.json {
                writeln!(
                    out,
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "schema_version": gem_core::INSPECTION_SCHEMA_VERSION,
                        "path": args.path.display().to_string(),
                        "sha256": digest,
                    }))?
                )?;
            } else {
                writeln!(out, "{digest}  {}", args.path.display())?;
            }
            ExitCode::SUCCESS
        }
        Command::Sample(args) => sample::run(args, &mut out)?,
        Command::Tag(args) => lab::run_tag(args, &mut out)?,
        Command::Note(args) => lab::run_note(args, &mut out)?,
        Command::Case(args) => lab::run_case(args, &mut out)?,
        Command::Gc(args) => lab::run_gc(args, &mut out)?,
        Command::Completions(args) => lab::run_completions(args, &mut out)?,
        Command::Evidence(args) => evidence::run(args, &mut out)?,
        Command::Analysis(args) => analysis::run(args, &mut out)?,
        Command::Native(args) => native::run(args, &mut out)?,
        Command::Runtime(args) => runtime::run(args, &mut out)?,
        Command::Corpus(args) => corpus::run(args, &mut out)?,
        Command::Compare(args) => compare::run(args, &mut out)?,
        Command::Query(args) => query::run(args, &mut out)?,
    };

    out.flush()?;
    Ok(code)
}

pub(crate) fn build_options(
    strings: &StringOptions,
    limits: &LimitOptions,
    include_strings: bool,
) -> InspectionOptions {
    InspectionOptions {
        include_strings,
        min_string_length: strings.min_string_length,
        max_string_length: strings.max_string_length,
        max_strings: strings.max_strings,
        scan_ascii: strings.string_encoding.scan_ascii(),
        scan_utf16le: strings.string_encoding.scan_utf16le(),
        max_file_size: limits.max_file_size,
    }
}

fn is_broken_pipe(mut error: &(dyn Error + 'static)) -> bool {
    loop {
        if let Some(io_error) = error.downcast_ref::<io::Error>() {
            if io_error.kind() == io::ErrorKind::BrokenPipe {
                return true;
            }
        }
        match error.source() {
            Some(source) => error = source,
            None => return false,
        }
    }
}
