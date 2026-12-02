use std::error::Error;
use std::fs;
use std::io::Write;
use std::path::Path;
use std::process::ExitCode;

use gem_core::{
    ComparisonOptions, ComparisonReport, FeatureKind, FunctionComparisonOptions,
    FunctionComparisonReport, GemError, SupportingEvidenceLink, compare_reports, inspect_file,
};
use gem_store::Registry;
use serde::Serialize;

use crate::build_options;
use crate::cli::{
    CompareArgs, CompareCommand, CompareFilesArgs, CompareFilterOptions, CompareFunctionsArgs,
    CompareSamplesArgs,
};
use crate::sample::resolve_data_root;

pub(crate) fn run(args: CompareArgs, out: &mut impl Write) -> Result<ExitCode, Box<dyn Error>> {
    match args.action {
        CompareCommand::Samples(samples_args) => {
            let root = resolve_data_root(args.data_dir);
            run_compare_samples(&root, samples_args, out)
        }
        CompareCommand::Files(files_args) => run_compare_files(files_args, out),
        CompareCommand::Functions(functions_args) => {
            let root = resolve_data_root(args.data_dir);
            run_compare_functions(&root, functions_args, out)
        }
    }
}

fn run_compare_functions(
    root: &Path,
    args: CompareFunctionsArgs,
    out: &mut impl Write,
) -> Result<ExitCode, Box<dyn Error>> {
    if args.sha256s.len() < 2 {
        return Err("provide at least two sample SHA-256 digests".into());
    }
    let options = FunctionComparisonOptions {
        max_supporting_per_match: args.max_supporting.unwrap_or(1_000),
    };
    options.validate()?;
    let registry = Registry::open(root)?;
    let refs: Vec<&str> = args.sha256s.iter().map(String::as_str).collect();
    let report = registry.compare_function_samples(&refs, &options)?;
    if let Some(path) = &args.output {
        write_json_report_file(path, &report)?;
    }
    if args.json {
        writeln!(out, "{}", serde_json::to_string_pretty(&report)?)?;
    } else {
        print_function_report(&report, out)?;
        if let Some(path) = &args.output {
            writeln!(
                out,
                "exported function comparison report: {}",
                path.display()
            )?;
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn print_function_report(
    report: &FunctionComparisonReport,
    out: &mut impl Write,
) -> Result<(), Box<dyn Error>> {
    writeln!(
        out,
        "function comparison: samples={} functions={} names={} metadata={} calls={} control_flow={} missing_evidence={}",
        report.summary.sample_count,
        report.summary.function_count,
        report.summary.shared_name_match_count,
        report.summary.shared_metadata_match_count,
        report.summary.shared_call_pattern_count,
        report.summary.shared_control_flow_count,
        report.summary.missing_evidence_count
    )?;
    for sample in &report.samples {
        writeln!(
            out,
            "  {} functions={} referenced={} control_flow={}",
            sample.sha256,
            sample.function_count,
            sample.referenced_function_count,
            sample.functions_with_control_flow
        )?;
    }
    for item in &report.shared_name_matches {
        writeln!(
            out,
            "shared function name {} ({}) across {} samples",
            item.normalized_name, item.match_precision, item.sample_count
        )?;
    }
    for item in &report.shared_metadata_matches {
        writeln!(
            out,
            "shared function metadata size={} convention={} signature={}",
            item.metadata.size_bytes, item.metadata.calling_convention, item.metadata.signature
        )?;
    }
    for item in &report.shared_imported_call_patterns {
        writeln!(
            out,
            "shared imported-call pattern [{}]",
            item.pattern.join(", ")
        )?;
    }
    for item in &report.shared_control_flow_patterns {
        writeln!(
            out,
            "shared control-flow fingerprint {} blocks={} edges={}",
            item.fingerprint, item.block_count, item.edge_count
        )?;
    }
    for item in &report.missing_evidence {
        writeln!(
            out,
            "missing {} evidence for {}: {}",
            item.category,
            item.sample_sha256.as_deref().unwrap_or("all samples"),
            item.detail
        )?;
    }
    Ok(())
}

pub(crate) fn build_comparison_options(
    filters: &CompareFilterOptions,
) -> Result<ComparisonOptions, GemError> {
    if filters.exact_only && filters.normalized_only {
        return Err(GemError::InvalidComparison(
            "--exact-only and --normalized-only cannot both be set".to_string(),
        ));
    }
    let defaults = ComparisonOptions::default();
    let feature_kinds = if filters.feature_types.is_empty() {
        defaults.feature_kinds
    } else {
        filters
            .feature_types
            .iter()
            .copied()
            .map(Into::into)
            .collect()
    };
    let options = ComparisonOptions {
        feature_kinds,
        include_exact: !filters.normalized_only,
        include_normalized: !filters.exact_only,
        include_unique: !filters.no_unique,
        include_structural: !filters.no_structural,
        max_supporting_per_match: filters
            .max_supporting
            .unwrap_or(defaults.max_supporting_per_match),
    };
    options.validate()?;
    Ok(options)
}

fn run_compare_samples(
    root: &Path,
    args: CompareSamplesArgs,
    out: &mut impl Write,
) -> Result<ExitCode, Box<dyn Error>> {
    if args.all && !args.sha256s.is_empty() {
        return Err("cannot specify both --all and explicit sample digests".into());
    }
    if !args.all && args.sha256s.len() < 2 {
        return Err("provide at least two sample SHA-256 digests or pass --all".into());
    }
    let options = build_comparison_options(&args.filters)?;
    let registry = Registry::open(root)?;
    let report = if args.all {
        registry.compare_all_samples(&options)?
    } else {
        let refs: Vec<&str> = args.sha256s.iter().map(String::as_str).collect();
        registry.compare_samples(&refs, &options)?
    };

    if let Some(output_path) = &args.output {
        write_json_report_file(output_path, &report)?;
    }

    if args.json {
        writeln!(out, "{}", serde_json::to_string_pretty(&report)?)?;
    } else {
        print_comparison_report(&report, Some(registry.root()), out)?;
        if let Some(output_path) = &args.output {
            writeln!(out, "exported comparison report: {}", output_path.display())?;
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn run_compare_files(
    args: CompareFilesArgs,
    out: &mut impl Write,
) -> Result<ExitCode, Box<dyn Error>> {
    if args.paths.len() < 2 {
        return Err("provide at least two binary paths to compare".into());
    }
    let cmp_options = build_comparison_options(&args.filters)?;
    let inspect_options = build_options(&args.strings, &args.limits, !args.no_strings);

    let mut reports = Vec::with_capacity(args.paths.len());
    for path in &args.paths {
        reports.push(inspect_file(path, &inspect_options)?);
    }

    let report = compare_reports(&reports, &cmp_options)?;

    if let Some(output_path) = &args.output {
        write_json_report_file(output_path, &report)?;
    }

    if args.json {
        writeln!(out, "{}", serde_json::to_string_pretty(&report)?)?;
    } else {
        print_comparison_report(&report, None, out)?;
        if let Some(output_path) = &args.output {
            writeln!(out, "exported comparison report: {}", output_path.display())?;
        }
    }
    Ok(ExitCode::SUCCESS)
}

pub(crate) fn write_json_report_file<T: Serialize>(
    path: &Path,
    value: &T,
) -> Result<(), Box<dyn Error>> {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(
                format!("refusing to write through symbolic link {}", path.display()).into(),
            );
        }
        if meta.is_dir() {
            return Err(format!("output path {} is a directory", path.display()).into());
        }
    }
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        if let Ok(meta) = fs::symlink_metadata(parent)
            && meta.file_type().is_symlink()
        {
            return Err(
                format!("refusing to write under symbolic link {}", parent.display()).into(),
            );
        }
        if !parent.exists() {
            return Err(format!("parent directory {} does not exist", parent.display()).into());
        }
    }
    let bytes = serde_json::to_vec_pretty(value)?;
    fs::write(path, [bytes.as_slice(), b"\n"].concat())?;
    Ok(())
}

pub(crate) fn print_comparison_report(
    report: &ComparisonReport,
    data_root: Option<&Path>,
    out: &mut impl Write,
) -> Result<(), Box<dyn Error>> {
    if let Some(root) = data_root {
        writeln!(out, "data: {}", root.display())?;
    }
    writeln!(
        out,
        "comparison: scope={}  total_samples={}  distinct_samples={}  shared_matches={} (exact={}, normalized={})",
        match report.comparison_scope {
            gem_core::ComparisonScope::Pair => "pair",
            gem_core::ComparisonScope::Collection => "collection",
        },
        report.summary.total_samples,
        report.summary.distinct_samples,
        report.summary.total_shared_matches,
        report.summary.exact_match_count,
        report.summary.normalized_match_count,
    )?;

    writeln!(out, "samples ({}):", report.samples.len())?;
    for sample in &report.samples {
        let fmt = sample
            .format
            .map_or_else(|| "unknown".to_string(), |f| f.as_str().to_string());
        let arch = sample.architecture.as_deref().unwrap_or("unknown");
        let analyses = if sample.analysis_ids.is_empty() {
            "<none>".to_string()
        } else {
            sample.analysis_ids.join(", ")
        };
        let labels = if sample.input_labels.is_empty() {
            String::new()
        } else {
            format!("  labels={}", sample.input_labels.join(", "))
        };
        writeln!(
            out,
            "  {}  format={}  arch={}  obs={}  analyses=[{}]{}",
            sample.sha256, fmt, arch, sample.observation_count, analyses, labels
        )?;
    }

    if !report.duplicate_binaries.is_empty() {
        writeln!(
            out,
            "duplicate binaries ({}):",
            report.duplicate_binaries.len()
        )?;
        for dup in &report.duplicate_binaries {
            writeln!(
                out,
                "  {}  occurrences={}  labels=[{}]  {}",
                dup.sha256,
                dup.occurrences,
                dup.labels.join(", "),
                dup.explanation
            )?;
        }
    }

    writeln!(out, "methods ({}):", report.methods_used.len())?;
    for method in &report.methods_used {
        let rules = if method.normalization_rules.is_empty() {
            String::new()
        } else {
            format!("  rules=[{}]", method.normalization_rules.join(", "))
        };
        writeln!(
            out,
            "  {} [{}]: {}{}",
            method.method_id, method.match_precision, method.description, rules
        )?;
    }

    writeln!(out, "shared features ({}):", report.shared_features.len())?;
    for shared in &report.shared_features {
        let rule = shared
            .normalization_rule
            .as_deref()
            .map_or_else(String::new, |r| format!("  rule={r}"));
        writeln!(
            out,
            "  {} [{} {}]  value={:?}  samples={}{}",
            shared.match_id,
            shared.feature_kind,
            shared.match_precision,
            shared.canonical_value,
            shared.sample_count,
            rule
        )?;
        for (sha, raws) in &shared.raw_values_by_sample {
            writeln!(
                out,
                "    sample {}: raw=[{}]",
                &sha[..12.min(sha.len())],
                raws.join(", ")
            )?;
        }
        for link in &shared.supporting_observations {
            print_supporting_link(link, "    evidence", out)?;
        }
    }

    writeln!(out, "structural comparison:")?;
    writeln!(
        out,
        "  shared formats={}  shared architectures={}  shared sections={}  shared segments={}  differences={}",
        report.structural_comparison.shared_formats.len(),
        report.structural_comparison.shared_architectures.len(),
        report.structural_comparison.shared_sections.len(),
        report.structural_comparison.shared_segments.len(),
        report.structural_comparison.differences.len(),
    )?;
    for diff in &report.structural_comparison.differences {
        let vals: Vec<String> = diff
            .values_by_sample
            .iter()
            .map(|(sha, v)| format!("{}={}", &sha[..12.min(sha.len())], v))
            .collect();
        writeln!(
            out,
            "  diff {}: {} ({})",
            diff.facet,
            vals.join(", "),
            diff.explanation
        )?;
    }

    writeln!(out, "unique features by sample:")?;
    for (sha, entries) in &report.unique_features_by_sample {
        let mut counts: std::collections::BTreeMap<FeatureKind, usize> =
            std::collections::BTreeMap::new();
        for e in entries {
            *counts.entry(e.feature_kind).or_insert(0) += 1;
        }
        let breakdown: Vec<String> = counts
            .into_iter()
            .map(|(k, c)| format!("{k}={c}"))
            .collect();
        writeln!(
            out,
            "  {}: total={} [{}]",
            sha,
            entries.len(),
            breakdown.join(", ")
        )?;
    }

    if !report.missing_evidence.is_empty() {
        writeln!(
            out,
            "missing or unavailable evidence ({}):",
            report.missing_evidence.len()
        )?;
        for item in &report.missing_evidence {
            let scope = item.sample_sha256.as_deref().unwrap_or("collection");
            writeln!(
                out,
                "  [{}] {}: {} ({})",
                scope, item.category, item.detail, item.code
            )?;
        }
    }

    writeln!(out, "non-conclusions:")?;
    for note in &report.non_conclusions {
        writeln!(out, "  - {note}")?;
    }

    Ok(())
}

pub(crate) fn print_supporting_link(
    link: &SupportingEvidenceLink,
    prefix: &str,
    out: &mut impl Write,
) -> Result<(), Box<dyn Error>> {
    let loc_str = if let Some(loc) = link.locations.first() {
        let mut parts = Vec::new();
        if let Some(off) = loc.file_offset {
            parts.push(format!("offset={off:#x}"));
        }
        if let Some(va) = loc.virtual_address {
            parts.push(format!("va={va:#x}"));
        }
        if let Some(rva) = loc.rva {
            parts.push(format!("rva={rva:#x}"));
        }
        if let Some(sec) = &loc.section {
            parts.push(format!("section={sec}"));
        }
        if parts.is_empty() {
            String::new()
        } else {
            format!("  loc=[{}]", parts.join(" "))
        }
    } else {
        String::new()
    };
    writeln!(
        out,
        "{}: sample={}  analysis={}  obs={}  source={}:{}  status={}  conf={}  raw={:?}  norm={:?}{}",
        prefix,
        &link.sample_sha256[..12.min(link.sample_sha256.len())],
        link.analysis_id,
        link.observation_id,
        link.source_kind,
        link.source_name,
        link.verification_status,
        link.confidence,
        link.raw_value,
        link.normalized_value,
        loc_str
    )?;
    Ok(())
}
