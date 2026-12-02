use std::error::Error;
use std::io::Write;
use std::path::Path;
use std::process::ExitCode;

use gem_store::{FeatureSearchQuery, ObservationSearchQuery, REGISTRY_SCHEMA_VERSION, Registry};
use serde_json::json;

use crate::cli::{
    CompareFilterOptions, QueryArgs, QueryCommand, QueryFeatureArgs, QueryObservationsArgs,
    QuerySharedArgs,
};
use crate::compare::{build_comparison_options, print_supporting_link, write_json_report_file};
use crate::sample::resolve_data_root;

pub(crate) fn run(args: QueryArgs, out: &mut impl Write) -> Result<ExitCode, Box<dyn Error>> {
    let root = resolve_data_root(args.data_dir);
    match args.action {
        QueryCommand::Observations(obs_args) => run_observations(&root, obs_args, out),
        QueryCommand::Feature(feat_args) => run_feature(&root, feat_args, out),
        QueryCommand::Shared(shared_args) => run_shared(&root, shared_args, out),
    }
}

fn run_observations(
    root: &Path,
    args: QueryObservationsArgs,
    out: &mut impl Write,
) -> Result<ExitCode, Box<dyn Error>> {
    let registry = Registry::open(root)?;
    let query = ObservationSearchQuery {
        sample_sha256: args.sample,
        analysis_id: args.analysis,
        observation_type: args.observation_type.map(Into::into),
        value_query: args.value,
        match_mode: args.match_mode.into(),
        verification_status: args.status.map(Into::into),
        confidence: args.confidence.map(Into::into),
        limit: args.limit,
    };
    let hits = registry.search_observations(&query)?;

    if args.json {
        writeln!(
            out,
            "{}",
            serde_json::to_string_pretty(&json!({
                "schema_version": REGISTRY_SCHEMA_VERSION,
                "data_root": registry.root().display().to_string(),
                "count": hits.len(),
                "observations": hits,
            }))?
        )?;
    } else {
        writeln!(out, "data: {}", registry.root().display())?;
        if hits.is_empty() {
            writeln!(out, "no matching observations")?;
        } else {
            writeln!(out, "matching observations ({}):", hits.len())?;
            for hit in &hits {
                let norm = hit
                    .normalized
                    .as_ref()
                    .map(|n| n.normalized_value.as_str())
                    .or(hit.stored.observation.normalized_value.as_deref())
                    .unwrap_or("<none>");
                let precision = hit
                    .match_precision
                    .map_or_else(String::new, |p| format!("  match={p}"));
                writeln!(
                    out,
                    "  [{} / {}] {}  type={}  status={}  conf={}  raw={:?}  norm={:?}{}",
                    &hit.stored.sample_sha256[..12.min(hit.stored.sample_sha256.len())],
                    hit.stored.analysis_id,
                    hit.stored.observation.observation_id,
                    hit.stored.observation.observation_type,
                    hit.stored.observation.verification_status,
                    hit.stored.observation.confidence,
                    hit.stored.observation.value,
                    norm,
                    precision,
                )?;
            }
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn run_feature(
    root: &Path,
    args: QueryFeatureArgs,
    out: &mut impl Write,
) -> Result<ExitCode, Box<dyn Error>> {
    let registry = Registry::open(root)?;
    let query = FeatureSearchQuery {
        feature_kind: args.feature_type.into(),
        value: args.value,
        match_mode: args.match_mode.into(),
    };
    let report = registry.find_samples_by_feature(&query)?;

    if args.json {
        writeln!(
            out,
            "{}",
            serde_json::to_string_pretty(&json!({
                "schema_version": REGISTRY_SCHEMA_VERSION,
                "data_root": registry.root().display().to_string(),
                "result": report,
            }))?
        )?;
    } else {
        writeln!(out, "data: {}", registry.root().display())?;
        writeln!(
            out,
            "feature query: type={}  raw={:?}  normalized={:?}  rule={}  matching_samples={}",
            report.feature_kind,
            report.raw_query,
            report.normalized_query,
            report.normalization_rule,
            report.matching_samples.len()
        )?;
        for sample_match in &report.matching_samples {
            writeln!(
                out,
                "  sample={}  format={}  arch={}  precision={}  raw=[{}]",
                sample_match.sample.sha256,
                sample_match.sample.format,
                sample_match.sample.architecture_label(),
                sample_match.match_precision,
                sample_match.raw_values.join(", ")
            )?;
            for link in &sample_match.supporting_observations {
                print_supporting_link(link, "    evidence", out)?;
            }
        }
        for note in &report.non_conclusions {
            writeln!(out, "non-conclusion: {note}")?;
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn run_shared(
    root: &Path,
    args: QuerySharedArgs,
    out: &mut impl Write,
) -> Result<ExitCode, Box<dyn Error>> {
    let filters = CompareFilterOptions {
        feature_types: args.feature_types,
        exact_only: args.exact_only,
        normalized_only: args.normalized_only,
        no_unique: true,
        no_structural: true,
        max_supporting: None,
    };
    let options = build_comparison_options(&filters)?;
    let registry = Registry::open(root)?;
    let report = registry.find_samples_sharing_with(&args.sha256, &options)?;

    let payload = json!({
        "schema_version": REGISTRY_SCHEMA_VERSION,
        "data_root": registry.root().display().to_string(),
        "result": report,
    });

    if let Some(output_path) = &args.output {
        write_json_report_file(output_path, &payload)?;
    }

    if args.json {
        writeln!(out, "{}", serde_json::to_string_pretty(&payload)?)?;
    } else {
        writeln!(out, "data: {}", registry.root().display())?;
        writeln!(
            out,
            "target sample: {}  compared_peers={}  matching_peers={}",
            report.target_sample.sha256,
            report.compared_sample_count,
            report.peers.len()
        )?;
        for peer in &report.peers {
            writeln!(
                out,
                "  peer={}  format={}  arch={}  shared={} (exact={}, normalized={})",
                peer.sample.sha256,
                peer.sample.format,
                peer.sample.architecture_label(),
                peer.shared_feature_count,
                peer.exact_match_count,
                peer.normalized_match_count,
            )?;
            for shared in &peer.shared_features {
                writeln!(
                    out,
                    "    [{} {}] {:?}",
                    shared.feature_kind, shared.match_precision, shared.canonical_value
                )?;
                for link in &shared.supporting_observations {
                    print_supporting_link(link, "      evidence", out)?;
                }
            }
        }
        if !report.target_missing_evidence.is_empty() {
            writeln!(out, "target missing evidence:")?;
            for item in &report.target_missing_evidence {
                writeln!(out, "  {}: {} ({})", item.category, item.detail, item.code)?;
            }
        }
        for note in &report.non_conclusions {
            writeln!(out, "non-conclusion: {note}")?;
        }
        if let Some(output_path) = &args.output {
            writeln!(out, "exported shared report: {}", output_path.display())?;
        }
    }
    Ok(ExitCode::SUCCESS)
}
