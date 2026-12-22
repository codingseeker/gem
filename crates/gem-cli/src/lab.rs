use std::error::Error;
use std::io::Write;
use std::process::ExitCode;

use clap::CommandFactory;
use gem_store::Registry;
use serde_json::json;

use crate::cli::{
    CaseArgs, CaseCommand, Cli, CompletionsArgs, GcArgs, NoteArgs, NoteCommand, TagArgs, TagCommand,
};
use crate::sample::resolve_data_root;

pub(crate) fn run_tag(args: TagArgs, out: &mut impl Write) -> Result<ExitCode, Box<dyn Error>> {
    let root = resolve_data_root(args.data_dir);
    let mut registry = Registry::open(&root)?;
    match args.action {
        TagCommand::Add(a) => {
            let record = registry.add_tag(&a.sha256, &a.tag)?;
            if a.json {
                writeln!(
                    out,
                    "{}",
                    serde_json::to_string_pretty(&json!({"status":"ok","tag":record}))?
                )?;
            } else {
                writeln!(out, "tagged {} {}", record.sample_sha256, record.tag)?;
            }
        }
        TagCommand::Remove(a) => {
            let removed = registry.remove_tag(&a.sha256, &a.tag)?;
            if a.json {
                writeln!(
                    out,
                    "{}",
                    serde_json::to_string_pretty(
                        &json!({"status":"ok","removed":removed,"sha256":a.sha256,"tag":a.tag})
                    )?
                )?;
            } else {
                writeln!(out, "{}", if removed { "removed" } else { "not found" })?;
            }
        }
        TagCommand::List(a) => {
            let tags = registry.list_tags(a.sha256.as_deref())?;
            if a.json {
                writeln!(
                    out,
                    "{}",
                    serde_json::to_string_pretty(&json!({"status":"ok","tags":tags}))?
                )?;
            } else {
                for t in &tags {
                    writeln!(out, "{}\t{}", t.sample_sha256, t.tag)?;
                }
            }
        }
    }
    Ok(ExitCode::SUCCESS)
}

pub(crate) fn run_note(args: NoteArgs, out: &mut impl Write) -> Result<ExitCode, Box<dyn Error>> {
    let root = resolve_data_root(args.data_dir);
    let mut registry = Registry::open(&root)?;
    match args.action {
        NoteCommand::Add(a) => {
            let record = registry.add_note(&a.sha256, &a.text)?;
            if a.json {
                writeln!(
                    out,
                    "{}",
                    serde_json::to_string_pretty(&json!({"status":"ok","note":record}))?
                )?;
            } else {
                writeln!(out, "note {} {}", record.note_id, record.sample_sha256)?;
            }
        }
        NoteCommand::List(a) => {
            let notes = registry.list_notes(&a.sha256)?;
            if a.json {
                writeln!(
                    out,
                    "{}",
                    serde_json::to_string_pretty(&json!({"status":"ok","notes":notes}))?
                )?;
            } else {
                for n in &notes {
                    writeln!(out, "{}\t{}\t{}", n.note_id, n.sample_sha256, n.body)?;
                }
            }
        }
        NoteCommand::Remove(a) => {
            let removed = registry.remove_note(a.note_id)?;
            if a.json {
                writeln!(
                    out,
                    "{}",
                    serde_json::to_string_pretty(
                        &json!({"status":"ok","removed":removed,"note_id":a.note_id})
                    )?
                )?;
            } else {
                writeln!(out, "{}", if removed { "removed" } else { "not found" })?;
            }
        }
    }
    Ok(ExitCode::SUCCESS)
}

pub(crate) fn run_case(args: CaseArgs, out: &mut impl Write) -> Result<ExitCode, Box<dyn Error>> {
    let root = resolve_data_root(args.data_dir);
    let mut registry = Registry::open(&root)?;
    match args.action {
        CaseCommand::Create(a) => {
            let record = registry.create_case(&a.case_id, a.title.as_deref())?;
            if a.json {
                writeln!(
                    out,
                    "{}",
                    serde_json::to_string_pretty(&json!({"status":"ok","case":record}))?
                )?;
            } else {
                writeln!(out, "created case {}", record.case_id)?;
            }
        }
        CaseCommand::Add(a) => {
            let added = registry.add_case_sample(&a.case_id, &a.sha256)?;
            if a.json {
                writeln!(
                    out,
                    "{}",
                    serde_json::to_string_pretty(
                        &json!({"status":"ok","added":added,"case_id":a.case_id,"sha256":a.sha256})
                    )?
                )?;
            } else {
                writeln!(out, "{}", if added { "added" } else { "already present" })?;
            }
        }
        CaseCommand::Remove(a) => {
            let removed = registry.remove_case_sample(&a.case_id, &a.sha256)?;
            if a.json {
                writeln!(
                    out,
                    "{}",
                    serde_json::to_string_pretty(
                        &json!({"status":"ok","removed":removed,"case_id":a.case_id,"sha256":a.sha256})
                    )?
                )?;
            } else {
                writeln!(out, "{}", if removed { "removed" } else { "not found" })?;
            }
        }
        CaseCommand::Show(a) => {
            let record = registry.show_case(&a.case_id)?;
            if a.json {
                writeln!(
                    out,
                    "{}",
                    serde_json::to_string_pretty(&json!({"status":"ok","case":record}))?
                )?;
            } else {
                writeln!(out, "{}\t{}", record.case_id, record.title)?;
                for s in &record.sample_sha256s {
                    writeln!(out, "  {s}")?;
                }
            }
        }
        CaseCommand::List(a) => {
            let cases = registry.list_cases()?;
            if a.json {
                writeln!(
                    out,
                    "{}",
                    serde_json::to_string_pretty(&json!({"status":"ok","cases":cases}))?
                )?;
            } else {
                for c in &cases {
                    writeln!(
                        out,
                        "{}\t{}\t{}",
                        c.case_id,
                        c.title,
                        c.sample_sha256s.len()
                    )?;
                }
            }
        }
    }
    Ok(ExitCode::SUCCESS)
}

pub(crate) fn run_gc(args: GcArgs, out: &mut impl Write) -> Result<ExitCode, Box<dyn Error>> {
    let root = resolve_data_root(args.data_dir);
    let registry = Registry::open(&root)?;
    let report = registry.gc(args.dry_run)?;
    if args.json {
        writeln!(
            out,
            "{}",
            serde_json::to_string_pretty(&json!({"status":"ok","gc":report}))?
        )?;
    } else {
        writeln!(
            out,
            "dry_run={} orphaned_blobs={} orphaned_bytes={} dangling_temp_files={} dangling_temp_bytes={}",
            report.dry_run,
            report.orphaned_blob_count,
            report.orphaned_bytes,
            report.dangling_temp_count,
            report.dangling_temp_bytes
        )?;
    }
    Ok(ExitCode::SUCCESS)
}

pub(crate) fn run_completions(
    args: CompletionsArgs,
    out: &mut impl Write,
) -> Result<ExitCode, Box<dyn Error>> {
    let mut cmd = Cli::command();
    clap_complete::generate(args.shell, &mut cmd, "gem", out);
    Ok(ExitCode::SUCCESS)
}
