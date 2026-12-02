use std::error::Error;
use std::io::Write;
use std::path::Path;
use std::process::ExitCode;

use gem_store::{
    ObservationFilter, REGISTRY_SCHEMA_VERSION, Registry, StoreError, StoredAnalysis,
    StoredObservation, StoredRelationship, validate_sha256,
};
use serde_json::{Value, json};

use crate::build_options;
use crate::cli::{
    EvidenceAnalysesArgs, EvidenceArgs, EvidenceCommand, EvidenceExportArgs, EvidenceImportArgs,
    EvidenceInspectArgs, EvidenceObservationsArgs, EvidenceRelationshipsArgs, EvidenceShowArgs,
    EvidenceStatusArgs,
};
use crate::sample::resolve_data_root;

pub(crate) fn run(args: EvidenceArgs, out: &mut impl Write) -> Result<ExitCode, Box<dyn Error>> {
    let root = resolve_data_root(args.data_dir);
    match args.action {
        EvidenceCommand::Import(import) => run_import(&root, import, out),
        EvidenceCommand::Inspect(inspect) => run_inspect(&root, inspect, out),
        EvidenceCommand::Analyses(analyses) => run_analyses(&root, analyses, out),
        EvidenceCommand::Show(show) => run_show(&root, show, out),
        EvidenceCommand::Observations(observations) => run_observations(&root, observations, out),
        EvidenceCommand::Relationships(relationships) => {
            run_relationships(&root, relationships, out)
        }
        EvidenceCommand::Export(export) => run_export(&root, export, out),
        EvidenceCommand::Status(status) => run_status(&root, status, out),
    }
}

fn run_import(
    root: &Path,
    args: EvidenceImportArgs,
    out: &mut impl Write,
) -> Result<ExitCode, Box<dyn Error>> {
    let mut registry = Registry::open(root)?;
    let outcome = registry.ingest_evidence_file(&args.path, args.max_file_size)?;

    if args.json {
        write_json(
            out,
            &json!({
                "schema_version": REGISTRY_SCHEMA_VERSION,
                "data_root": root_display(&registry),
                "analysis": outcome.analysis,
            }),
        )?;
    } else {
        writeln!(
            out,
            "ingested {}  sample={}  source={}:{}  observations={}  artifacts={}  relationships={}  bundle={}",
            outcome.analysis.analysis_id,
            outcome.analysis.sample_sha256,
            outcome.analysis.source.kind,
            outcome.analysis.source.name,
            outcome.analysis.observation_count,
            outcome.analysis.artifact_count,
            outcome.analysis.relationship_count,
            outcome.analysis.bundle_sha256,
        )?;
    }
    Ok(ExitCode::SUCCESS)
}

fn run_inspect(
    root: &Path,
    args: EvidenceInspectArgs,
    out: &mut impl Write,
) -> Result<ExitCode, Box<dyn Error>> {
    validate_sha256(&args.sha256)?;
    let analysis_id = args
        .analysis_id
        .unwrap_or_else(|| format!("gem-inspect-{}", &args.sha256[..16]));
    let options = build_options(&args.strings, &args.limits, !args.no_strings);
    let mut registry = Registry::open(root)?;
    let outcome = registry.inspect_and_record_sample(&args.sha256, &analysis_id, &options)?;

    if args.json {
        write_json(
            out,
            &json!({
                "schema_version": REGISTRY_SCHEMA_VERSION,
                "data_root": root_display(&registry),
                "analysis": outcome.analysis,
            }),
        )?;
    } else {
        writeln!(
            out,
            "recorded {}  sample={}  observations={}  artifacts={}  bundle={}",
            outcome.analysis.analysis_id,
            outcome.analysis.sample_sha256,
            outcome.analysis.observation_count,
            outcome.analysis.artifact_count,
            outcome.analysis.bundle_sha256,
        )?;
    }
    Ok(ExitCode::SUCCESS)
}

fn run_analyses(
    root: &Path,
    args: EvidenceAnalysesArgs,
    out: &mut impl Write,
) -> Result<ExitCode, Box<dyn Error>> {
    let registry = Registry::open(root)?;
    let analyses = registry.list_analyses(args.sample.as_deref())?;

    if args.json {
        write_json(
            out,
            &json!({
                "schema_version": REGISTRY_SCHEMA_VERSION,
                "data_root": root_display(&registry),
                "analyses": analyses,
            }),
        )?;
    } else {
        writeln!(out, "data: {}", registry.root().display())?;
        if analyses.is_empty() {
            writeln!(out, "no analyses registered")?;
        } else {
            for analysis in &analyses {
                writeln!(
                    out,
                    "{}  sample={}  source={}:{}  obs={}  art={}  rel={}",
                    analysis.analysis_id,
                    analysis.sample_sha256,
                    analysis.source.kind,
                    analysis.source.name,
                    analysis.observation_count,
                    analysis.artifact_count,
                    analysis.relationship_count,
                )?;
            }
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn run_show(
    root: &Path,
    args: EvidenceShowArgs,
    out: &mut impl Write,
) -> Result<ExitCode, Box<dyn Error>> {
    let registry = Registry::open(root)?;
    let analysis =
        registry
            .get_analysis(&args.analysis_id)?
            .ok_or_else(|| StoreError::AnalysisNotFound {
                analysis_id: args.analysis_id.clone(),
            })?;
    let artifacts = registry.artifacts_by_analysis(&args.analysis_id)?;
    let summary = registry.verification_summary(None, Some(&args.analysis_id))?;

    if args.json {
        write_json(
            out,
            &json!({
                "schema_version": REGISTRY_SCHEMA_VERSION,
                "data_root": root_display(&registry),
                "analysis": analysis,
                "artifacts": artifacts,
                "verification_summary": summary,
            }),
        )?;
    } else {
        writeln!(out, "data: {}", registry.root().display())?;
        print_analysis(&analysis, out)?;
        writeln!(out, "artifacts ({}):", artifacts.len())?;
        for artifact in &artifacts {
            writeln!(
                out,
                "  {}  kind={}  sha256={}  size={}  label={}",
                artifact.artifact.artifact_id,
                artifact.artifact.kind,
                artifact.artifact.sha256,
                artifact.artifact.size_bytes,
                artifact.artifact.label,
            )?;
        }
        writeln!(
            out,
            "verification: observations={} relationships={}",
            summary.total_observations, summary.total_relationships
        )?;
    }
    Ok(ExitCode::SUCCESS)
}

fn run_observations(
    root: &Path,
    args: EvidenceObservationsArgs,
    out: &mut impl Write,
) -> Result<ExitCode, Box<dyn Error>> {
    let registry = Registry::open(root)?;
    let filter = ObservationFilter {
        observation_type: args.observation_type.map(Into::into),
        verification_status: args.status.map(Into::into),
        confidence: args.confidence.map(Into::into),
    };
    let observations = match (&args.sample, &args.analysis) {
        (Some(sample), None) => registry.observations_by_sample(sample, &filter)?,
        (None, Some(analysis)) => registry.observations_by_analysis(analysis, &filter)?,
        _ => return Err("exactly one of --sample or --analysis is required".into()),
    };

    if args.json {
        write_json(
            out,
            &json!({
                "schema_version": REGISTRY_SCHEMA_VERSION,
                "data_root": root_display(&registry),
                "observations": observations,
            }),
        )?;
    } else {
        writeln!(out, "data: {}", registry.root().display())?;
        if observations.is_empty() {
            writeln!(out, "no matching observations")?;
        } else {
            for entry in &observations {
                print_observation(entry, out)?;
            }
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn run_relationships(
    root: &Path,
    args: EvidenceRelationshipsArgs,
    out: &mut impl Write,
) -> Result<ExitCode, Box<dyn Error>> {
    let registry = Registry::open(root)?;
    let relationships = match (&args.sample, &args.analysis) {
        (Some(sample), None) => registry.relationships_by_sample(sample)?,
        (None, Some(analysis)) => registry.relationships_by_analysis(analysis)?,
        _ => return Err("exactly one of --sample or --analysis is required".into()),
    };

    if args.json {
        write_json(
            out,
            &json!({
                "schema_version": REGISTRY_SCHEMA_VERSION,
                "data_root": root_display(&registry),
                "relationships": relationships,
            }),
        )?;
    } else {
        writeln!(out, "data: {}", registry.root().display())?;
        if relationships.is_empty() {
            writeln!(out, "no relationships registered")?;
        } else {
            for entry in &relationships {
                print_relationship(entry, out)?;
            }
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn run_export(
    root: &Path,
    args: EvidenceExportArgs,
    out: &mut impl Write,
) -> Result<ExitCode, Box<dyn Error>> {
    let _ = args.json;
    let registry = Registry::open(root)?;
    let exported = registry.export_analysis(&args.analysis_id)?;
    writeln!(out, "{}", serde_json::to_string_pretty(&exported.bundle)?)?;
    Ok(ExitCode::SUCCESS)
}

fn run_status(
    root: &Path,
    args: EvidenceStatusArgs,
    out: &mut impl Write,
) -> Result<ExitCode, Box<dyn Error>> {
    let registry = Registry::open(root)?;
    let summary =
        registry.verification_summary(args.sample.as_deref(), args.analysis.as_deref())?;

    if args.json {
        write_json(
            out,
            &json!({
                "schema_version": REGISTRY_SCHEMA_VERSION,
                "data_root": root_display(&registry),
                "summary": summary,
            }),
        )?;
    } else {
        writeln!(out, "data: {}", registry.root().display())?;
        writeln!(
            out,
            "observations: {}  relationships: {}",
            summary.total_observations, summary.total_relationships
        )?;
        for entry in &summary.observations_by_status {
            writeln!(
                out,
                "  observation status {}: {}",
                entry.status, entry.count
            )?;
        }
        for entry in &summary.relationships_by_status {
            writeln!(
                out,
                "  relationship status {}: {}",
                entry.status, entry.count
            )?;
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn print_analysis(analysis: &StoredAnalysis, out: &mut impl Write) -> Result<(), Box<dyn Error>> {
    writeln!(out, "analysis_id: {}", analysis.analysis_id)?;
    writeln!(out, "sample_sha256: {}", analysis.sample_sha256)?;
    writeln!(
        out,
        "source: {}:{} (version: {})",
        analysis.source.kind,
        analysis.source.name,
        analysis.source.version.as_deref().unwrap_or("<none>")
    )?;
    if let Some(analyst) = &analysis.source.analyst {
        writeln!(out, "analyst: {analyst}")?;
    }
    writeln!(out, "bundle_sha256: {}", analysis.bundle_sha256)?;
    writeln!(out, "bundle_size_bytes: {}", analysis.bundle_size_bytes)?;
    writeln!(out, "imported_at_unix: {}", analysis.imported_at_unix)?;
    Ok(())
}

fn print_observation(
    entry: &StoredObservation,
    out: &mut impl Write,
) -> Result<(), Box<dyn Error>> {
    writeln!(
        out,
        "[{}] {}  type={}  status={}  confidence={}  source={}:{}  value={}",
        entry.analysis_id,
        entry.observation.observation_id,
        entry.observation.observation_type,
        entry.observation.verification_status,
        entry.observation.confidence,
        entry.source.kind,
        entry.source.name,
        entry.observation.value,
    )?;
    Ok(())
}

fn print_relationship(
    entry: &StoredRelationship,
    out: &mut impl Write,
) -> Result<(), Box<dyn Error>> {
    writeln!(
        out,
        "[{}] {}  type={}  precision={}  status={}  confidence={}  method={}  supporting={}",
        entry.analysis_id,
        entry.relationship.relationship_id,
        entry.relationship.relationship_type,
        entry.relationship.match_precision,
        entry.relationship.verification_status,
        entry.relationship.confidence,
        entry.relationship.method,
        entry.relationship.supporting_observations.len(),
    )?;
    Ok(())
}

fn write_json(out: &mut impl Write, value: &Value) -> Result<(), Box<dyn Error>> {
    writeln!(out, "{}", serde_json::to_string_pretty(value)?)?;
    Ok(())
}

fn root_display(registry: &Registry) -> String {
    registry.root().display().to_string()
}
