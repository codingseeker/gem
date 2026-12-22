use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::GemError;
use crate::evidence::{
    AnalysisEntity, Confidence, EvidenceBundle, MatchPrecision, ObservationEntity, ObservationType,
    SampleEntity, SourceKind, SourceLocation, SourceProvenance, VerificationStatus,
    evidence_from_inspection, is_valid_sha256_hex,
};
use crate::model::{FileFormat, InspectionReport};
use crate::normalize::{FeatureKind, NormalizedFeature, normalize_observation};

pub const COMPARISON_SCHEMA_VERSION: u32 = 1;
pub const MAX_COMPARISON_SAMPLES: usize = 500;
pub const DEFAULT_MAX_SUPPORTING_PER_MATCH: usize = 1_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ComparisonScope {
    Pair,
    Collection,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComparableObservation {
    pub analysis_id: String,
    pub source: SourceProvenance,
    pub observation: ObservationEntity,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SampleEvidenceInput {
    pub sample: SampleEntity,
    #[serde(default)]
    pub input_labels: Vec<String>,
    #[serde(default)]
    pub analyses: Vec<AnalysisEntity>,
    #[serde(default)]
    pub observations: Vec<ComparableObservation>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ComparisonOptions {
    pub feature_kinds: Vec<FeatureKind>,
    pub include_exact: bool,
    pub include_normalized: bool,
    pub include_unique: bool,
    pub include_structural: bool,
    pub max_supporting_per_match: usize,
}

impl Default for ComparisonOptions {
    fn default() -> Self {
        Self {
            feature_kinds: FeatureKind::ALL.to_vec(),
            include_exact: true,
            include_normalized: true,
            include_unique: true,
            include_structural: true,
            max_supporting_per_match: DEFAULT_MAX_SUPPORTING_PER_MATCH,
        }
    }
}

impl ComparisonOptions {
    pub fn validate(&self) -> Result<(), GemError> {
        if self.feature_kinds.is_empty() {
            return Err(GemError::InvalidComparison(
                "at least one feature kind must be selected".to_string(),
            ));
        }
        if !self.include_exact && !self.include_normalized {
            return Err(GemError::InvalidComparison(
                "at least one of exact or normalized matching must be enabled".to_string(),
            ));
        }
        if self.max_supporting_per_match == 0 {
            return Err(GemError::InvalidComparison(
                "max_supporting_per_match must be at least 1".to_string(),
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComparedSampleSummary {
    pub sha256: String,
    pub size_bytes: Option<u64>,
    pub format: Option<FileFormat>,
    pub architecture: Option<String>,
    pub analysis_ids: Vec<String>,
    pub observation_count: usize,
    pub feature_counts_by_kind: BTreeMap<FeatureKind, usize>,
    pub input_labels: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DuplicateBinaryGroup {
    pub sha256: String,
    pub occurrences: usize,
    pub labels: Vec<String>,
    pub explanation: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComparisonMethodDescription {
    pub method_id: String,
    pub match_precision: MatchPrecision,
    pub description: String,
    pub normalization_rules: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SupportingEvidenceLink {
    pub sample_sha256: String,
    pub analysis_id: String,
    pub observation_id: String,
    pub observation_type: ObservationType,
    pub raw_value: String,
    pub normalized_value: String,
    pub confidence: Confidence,
    pub verification_status: VerificationStatus,
    pub source_kind: SourceKind,
    pub source_name: String,
    pub locations: Vec<SourceLocation>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SharedFeatureMatch {
    pub match_id: String,
    pub feature_kind: FeatureKind,
    pub match_precision: MatchPrecision,
    pub canonical_value: String,
    pub normalization_rule: Option<String>,
    pub method: String,
    pub sample_count: usize,
    pub sample_sha256s: Vec<String>,
    pub raw_values_by_sample: BTreeMap<String, Vec<String>>,
    pub supporting_observations: Vec<SupportingEvidenceLink>,
    pub supporting_truncated: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StructuralFacetMatch {
    pub facet: String,
    pub value: String,
    pub match_precision: MatchPrecision,
    pub sample_sha256s: Vec<String>,
    pub supporting_observations: Vec<SupportingEvidenceLink>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StructuralDifference {
    pub facet: String,
    pub values_by_sample: BTreeMap<String, String>,
    pub explanation: String,
    pub supporting_observations: Vec<SupportingEvidenceLink>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StructuralComparisonSummary {
    pub shared_formats: Vec<StructuralFacetMatch>,
    pub shared_architectures: Vec<StructuralFacetMatch>,
    pub shared_sections: Vec<StructuralFacetMatch>,
    pub shared_segments: Vec<StructuralFacetMatch>,
    pub differences: Vec<StructuralDifference>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UniqueFeatureEntry {
    pub feature_kind: FeatureKind,
    pub raw_value: String,
    pub normalized_value: String,
    pub normalization_rule: String,
    pub supporting_observations: Vec<SupportingEvidenceLink>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MissingEvidenceItem {
    pub sample_sha256: Option<String>,
    pub category: String,
    pub code: String,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComparisonSummary {
    pub total_samples: usize,
    pub distinct_samples: usize,
    pub duplicate_binary_groups: usize,
    pub total_shared_matches: usize,
    pub exact_match_count: usize,
    pub normalized_match_count: usize,
    pub shared_by_kind: BTreeMap<FeatureKind, usize>,
    pub unique_counts_by_sample: BTreeMap<String, usize>,
    pub missing_evidence_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComparisonReport {
    pub schema_version: u32,
    pub comparison_scope: ComparisonScope,
    pub samples: Vec<ComparedSampleSummary>,
    pub duplicate_binaries: Vec<DuplicateBinaryGroup>,
    pub methods_used: Vec<ComparisonMethodDescription>,
    pub shared_features: Vec<SharedFeatureMatch>,
    pub structural_comparison: StructuralComparisonSummary,
    pub unique_features_by_sample: BTreeMap<String, Vec<UniqueFeatureEntry>>,
    pub missing_evidence: Vec<MissingEvidenceItem>,
    pub non_conclusions: Vec<String>,
    pub summary: ComparisonSummary,
}

pub fn sample_input_from_bundle(
    bundle: &EvidenceBundle,
    sample_override: Option<SampleEntity>,
    label: Option<String>,
) -> Result<SampleEvidenceInput, GemError> {
    bundle.validate()?;
    let sample = sample_override.unwrap_or_else(|| SampleEntity {
        sha256: bundle.analysis.sample_sha256.clone(),
        size_bytes: bundle.sample.as_ref().and_then(|s| s.size_bytes),
        format: bundle.sample.as_ref().and_then(|s| s.format),
        architecture: bundle.sample.as_ref().and_then(|s| s.architecture.clone()),
    });
    let observations = bundle
        .observations
        .iter()
        .cloned()
        .map(|observation| ComparableObservation {
            analysis_id: bundle.analysis.analysis_id.clone(),
            source: bundle.analysis.source.clone(),
            observation,
        })
        .collect();
    let input_labels = label.into_iter().collect();
    Ok(SampleEvidenceInput {
        sample,
        input_labels,
        analyses: vec![bundle.analysis.clone()],
        observations,
    })
}

pub fn sample_input_from_report(
    report: &InspectionReport,
    analysis_id: &str,
) -> Result<SampleEvidenceInput, GemError> {
    let bundle = evidence_from_inspection(report, analysis_id, None)?;
    let sample = SampleEntity {
        sha256: report.sha256.clone(),
        size_bytes: Some(report.size_bytes),
        format: Some(report.format),
        architecture: report.architecture.as_ref().map(|a| a.name.clone()),
    };
    sample_input_from_bundle(&bundle, Some(sample), Some(report.path.clone()))
}

pub fn compare_reports(
    reports: &[InspectionReport],
    options: &ComparisonOptions,
) -> Result<ComparisonReport, GemError> {
    let mut inputs = Vec::with_capacity(reports.len());
    for (index, report) in reports.iter().enumerate() {
        let short = &report.sha256[..12.min(report.sha256.len())];
        let analysis_id = format!("gem-compare-{index}-{short}");
        inputs.push(sample_input_from_report(report, &analysis_id)?);
    }
    compare_samples(&inputs, options)
}

struct MergedSample {
    sample: SampleEntity,
    occurrences: usize,
    input_labels: Vec<String>,
    analyses: BTreeMap<String, AnalysisEntity>,
    observations: Vec<(ComparableObservation, Option<NormalizedFeature>)>,
}

struct FeatureRecord {
    link: SupportingEvidenceLink,
    exact_key: String,
    normalization_rule: String,
}

pub fn compare_samples(
    inputs: &[SampleEvidenceInput],
    options: &ComparisonOptions,
) -> Result<ComparisonReport, GemError> {
    options.validate()?;
    if inputs.len() < 2 {
        return Err(GemError::InvalidComparison(
            "at least two samples are required for comparison".to_string(),
        ));
    }
    if inputs.len() > MAX_COMPARISON_SAMPLES {
        return Err(GemError::InvalidComparison(format!(
            "cannot compare {} samples in one run (maximum {MAX_COMPARISON_SAMPLES})",
            inputs.len()
        )));
    }

    let enabled_kinds: BTreeSet<FeatureKind> = options.feature_kinds.iter().copied().collect();
    let mut merged: BTreeMap<String, MergedSample> = BTreeMap::new();

    for input in inputs {
        if !is_valid_sha256_hex(&input.sample.sha256) {
            return Err(GemError::InvalidComparison(format!(
                "invalid sample sha256 {:?}",
                input.sample.sha256
            )));
        }
        let entry = merged
            .entry(input.sample.sha256.clone())
            .or_insert_with(|| MergedSample {
                sample: input.sample.clone(),
                occurrences: 0,
                input_labels: Vec::new(),
                analyses: BTreeMap::new(),
                observations: Vec::new(),
            });
        entry.occurrences += 1;
        for label in &input.input_labels {
            if !entry.input_labels.contains(label) {
                entry.input_labels.push(label.clone());
            }
        }
        if entry.sample.size_bytes.is_none() {
            entry.sample.size_bytes = input.sample.size_bytes;
        }
        if entry.sample.format.is_none() {
            entry.sample.format = input.sample.format;
        }
        if entry.sample.architecture.is_none() {
            entry.sample.architecture = input.sample.architecture.clone();
        }
        for analysis in &input.analyses {
            entry
                .analyses
                .entry(analysis.analysis_id.clone())
                .or_insert_with(|| analysis.clone());
        }
        let mut seen_obs: BTreeSet<(String, String)> = entry
            .observations
            .iter()
            .map(|(o, _)| (o.analysis_id.clone(), o.observation.observation_id.clone()))
            .collect();
        for obs in &input.observations {
            let key = (
                obs.analysis_id.clone(),
                obs.observation.observation_id.clone(),
            );
            if seen_obs.insert(key) {
                let normalized = normalize_observation(&obs.observation);
                entry.observations.push((obs.clone(), normalized));
            }
        }
    }

    let duplicate_binaries: Vec<DuplicateBinaryGroup> = merged
        .values()
        .filter(|m| m.occurrences >= 2)
        .map(|m| DuplicateBinaryGroup {
            sha256: m.sample.sha256.clone(),
            occurrences: m.occurrences,
            labels: m.input_labels.clone(),
            explanation: format!(
                "SHA-256 {} appeared {} times; binary byte content is identical.",
                m.sample.sha256, m.occurrences
            ),
        })
        .collect();

    let mut exact_index: BTreeMap<(FeatureKind, String), BTreeMap<String, Vec<FeatureRecord>>> =
        BTreeMap::new();
    let mut norm_index: BTreeMap<(FeatureKind, String), BTreeMap<String, Vec<FeatureRecord>>> =
        BTreeMap::new();
    let mut sample_summaries = Vec::with_capacity(merged.len());

    for (sha, sample_data) in &merged {
        let mut feature_counts_by_kind: BTreeMap<FeatureKind, usize> = BTreeMap::new();
        for (comp_obs, maybe_norm) in &sample_data.observations {
            let Some(norm) = maybe_norm else {
                continue;
            };
            if !enabled_kinds.contains(&norm.kind) {
                continue;
            }
            *feature_counts_by_kind.entry(norm.kind).or_insert(0) += 1;
            let link = SupportingEvidenceLink {
                sample_sha256: sha.clone(),
                analysis_id: comp_obs.analysis_id.clone(),
                observation_id: comp_obs.observation.observation_id.clone(),
                observation_type: comp_obs.observation.observation_type,
                raw_value: norm.raw_value.clone(),
                normalized_value: norm.normalized_value.clone(),
                confidence: comp_obs.observation.confidence,
                verification_status: comp_obs.observation.verification_status,
                source_kind: comp_obs.source.kind,
                source_name: comp_obs.source.name.clone(),
                locations: comp_obs.observation.locations.clone(),
            };
            exact_index
                .entry((norm.kind, norm.exact_key.clone()))
                .or_default()
                .entry(sha.clone())
                .or_default()
                .push(FeatureRecord {
                    link: link.clone(),
                    exact_key: norm.exact_key.clone(),
                    normalization_rule: norm.normalization_rule.clone(),
                });
            norm_index
                .entry((norm.kind, norm.normalized_value.clone()))
                .or_default()
                .entry(sha.clone())
                .or_default()
                .push(FeatureRecord {
                    link,
                    exact_key: norm.exact_key.clone(),
                    normalization_rule: norm.normalization_rule.clone(),
                });
        }

        sample_summaries.push(ComparedSampleSummary {
            sha256: sha.clone(),
            size_bytes: sample_data.sample.size_bytes,
            format: sample_data.sample.format,
            architecture: sample_data.sample.architecture.clone(),
            analysis_ids: sample_data.analyses.keys().cloned().collect(),
            observation_count: sample_data.observations.len(),
            feature_counts_by_kind,
            input_labels: sample_data.input_labels.clone(),
        });
    }

    let mut shared_features = Vec::new();
    let mut applied_rules: BTreeSet<String> = BTreeSet::new();

    if options.include_exact {
        for ((kind, exact_key), by_sample) in &exact_index {
            if by_sample.len() < 2 {
                continue;
            }
            shared_features.push(build_shared_match(
                *kind,
                MatchPrecision::Exact,
                exact_key.clone(),
                None,
                "exact_feature_match",
                by_sample,
                options.max_supporting_per_match,
            ));
        }
    }

    if options.include_normalized {
        for ((kind, norm_val), by_sample) in &norm_index {
            if by_sample.len() < 2 {
                continue;
            }
            let distinct_exact: BTreeSet<&str> = by_sample
                .values()
                .flat_map(|records| records.iter().map(|r| r.exact_key.as_str()))
                .collect();
            let covered_by_exact = if options.include_exact && distinct_exact.len() == 1 {
                if let Some(only_exact) = distinct_exact.iter().next() {
                    exact_index
                        .get(&(*kind, (*only_exact).to_string()))
                        .is_some_and(|exact_samples| exact_samples.len() == by_sample.len())
                } else {
                    false
                }
            } else {
                false
            };
            if covered_by_exact {
                continue;
            }
            let rule = by_sample
                .values()
                .flat_map(|records| records.iter().map(|r| r.normalization_rule.as_str()))
                .next()
                .unwrap_or("normalized")
                .to_string();
            applied_rules.insert(rule.clone());
            shared_features.push(build_shared_match(
                *kind,
                MatchPrecision::Normalized,
                norm_val.clone(),
                Some(rule),
                "normalized_feature_match",
                by_sample,
                options.max_supporting_per_match,
            ));
        }
    }

    shared_features.sort_by(|a, b| {
        a.feature_kind
            .cmp(&b.feature_kind)
            .then_with(|| a.match_precision.cmp(&b.match_precision))
            .then_with(|| a.canonical_value.cmp(&b.canonical_value))
    });
    for (index, item) in shared_features.iter_mut().enumerate() {
        item.match_id = format!(
            "match-{}-{}-{index}",
            item.feature_kind.as_str(),
            item.match_precision.as_str()
        );
    }

    let structural_comparison = if options.include_structural {
        build_structural_comparison(&merged, options.max_supporting_per_match)
    } else {
        StructuralComparisonSummary::default()
    };

    let mut unique_features_by_sample: BTreeMap<String, Vec<UniqueFeatureEntry>> =
        merged.keys().map(|sha| (sha.clone(), Vec::new())).collect();
    if options.include_unique {
        for ((kind, norm_val), by_sample) in &norm_index {
            if by_sample.len() != 1 {
                continue;
            }
            if let Some((sha, records)) = by_sample.iter().next()
                && let Some(bucket) = unique_features_by_sample.get_mut(sha)
            {
                let mut raw_values: Vec<String> =
                    records.iter().map(|r| r.link.raw_value.clone()).collect();
                raw_values.sort();
                raw_values.dedup();
                let raw_value = raw_values.join(" | ");
                let rule = records
                    .first()
                    .map(|r| r.normalization_rule.clone())
                    .unwrap_or_default();
                let supporting_observations = records
                    .iter()
                    .take(options.max_supporting_per_match)
                    .map(|r| r.link.clone())
                    .collect();
                bucket.push(UniqueFeatureEntry {
                    feature_kind: *kind,
                    raw_value,
                    normalized_value: norm_val.clone(),
                    normalization_rule: rule,
                    supporting_observations,
                });
            }
        }
    }

    let missing_evidence = collect_missing_evidence(&merged);
    let methods_used = build_methods_used(options, !duplicate_binaries.is_empty(), &applied_rules);

    let mut shared_by_kind: BTreeMap<FeatureKind, usize> = BTreeMap::new();
    let mut exact_match_count = 0usize;
    let mut normalized_match_count = 0usize;
    for m in &shared_features {
        *shared_by_kind.entry(m.feature_kind).or_insert(0) += 1;
        match m.match_precision {
            MatchPrecision::Exact => exact_match_count += 1,
            MatchPrecision::Normalized => normalized_match_count += 1,
            _ => {}
        }
    }

    let unique_counts_by_sample: BTreeMap<String, usize> = unique_features_by_sample
        .iter()
        .map(|(sha, list)| (sha.clone(), list.len()))
        .collect();

    let non_conclusions = build_non_conclusions(
        normalized_match_count > 0,
        !missing_evidence.is_empty(),
        !duplicate_binaries.is_empty(),
    );

    let summary = ComparisonSummary {
        total_samples: inputs.len(),
        distinct_samples: merged.len(),
        duplicate_binary_groups: duplicate_binaries.len(),
        total_shared_matches: shared_features.len(),
        exact_match_count,
        normalized_match_count,
        shared_by_kind,
        unique_counts_by_sample,
        missing_evidence_count: missing_evidence.len(),
    };

    let comparison_scope = if inputs.len() == 2 {
        ComparisonScope::Pair
    } else {
        ComparisonScope::Collection
    };

    Ok(ComparisonReport {
        schema_version: COMPARISON_SCHEMA_VERSION,
        comparison_scope,
        samples: sample_summaries,
        duplicate_binaries,
        methods_used,
        shared_features,
        structural_comparison,
        unique_features_by_sample,
        missing_evidence,
        non_conclusions,
        summary,
    })
}

fn build_shared_match(
    feature_kind: FeatureKind,
    match_precision: MatchPrecision,
    canonical_value: String,
    normalization_rule: Option<String>,
    method: &str,
    by_sample: &BTreeMap<String, Vec<FeatureRecord>>,
    max_supporting: usize,
) -> SharedFeatureMatch {
    let sample_sha256s: Vec<String> = by_sample.keys().cloned().collect();
    let mut raw_values_by_sample = BTreeMap::new();
    let mut all_links = Vec::new();
    for (sha, records) in by_sample {
        let mut raws: Vec<String> = records.iter().map(|r| r.link.raw_value.clone()).collect();
        raws.sort();
        raws.dedup();
        raw_values_by_sample.insert(sha.clone(), raws);
        for rec in records {
            all_links.push(rec.link.clone());
        }
    }
    all_links.sort_by(|a, b| {
        a.sample_sha256
            .cmp(&b.sample_sha256)
            .then_with(|| a.analysis_id.cmp(&b.analysis_id))
            .then_with(|| a.observation_id.cmp(&b.observation_id))
    });
    let supporting_truncated = all_links.len() > max_supporting;
    if supporting_truncated {
        all_links.truncate(max_supporting);
    }

    SharedFeatureMatch {
        match_id: String::new(),
        feature_kind,
        match_precision,
        canonical_value,
        normalization_rule,
        method: method.to_string(),
        sample_count: sample_sha256s.len(),
        sample_sha256s,
        raw_values_by_sample,
        supporting_observations: all_links,
        supporting_truncated,
    }
}

fn build_structural_comparison(
    merged: &BTreeMap<String, MergedSample>,
    max_supporting: usize,
) -> StructuralComparisonSummary {
    let mut formats: BTreeMap<String, Vec<(String, Option<SupportingEvidenceLink>)>> =
        BTreeMap::new();
    let mut architectures: BTreeMap<String, Vec<(String, Option<SupportingEvidenceLink>)>> =
        BTreeMap::new();
    let mut sections: BTreeMap<String, BTreeMap<String, Vec<SupportingEvidenceLink>>> =
        BTreeMap::new();
    let mut segments: BTreeMap<String, BTreeMap<String, Vec<SupportingEvidenceLink>>> =
        BTreeMap::new();

    let mut format_by_sample: BTreeMap<String, (String, Option<SupportingEvidenceLink>)> =
        BTreeMap::new();
    let mut arch_by_sample: BTreeMap<String, (String, Option<SupportingEvidenceLink>)> =
        BTreeMap::new();
    let mut section_count_by_sample: BTreeMap<String, usize> = BTreeMap::new();
    let mut symbol_count_by_sample: BTreeMap<String, usize> = BTreeMap::new();

    for (sha, data) in merged {
        let mut fmt_link: Option<SupportingEvidenceLink> = None;
        let mut fmt_val = data.sample.format.map(|f| f.as_str().to_string());
        let mut arch_val = data.sample.architecture.clone();
        let mut sec_count = 0usize;
        let mut sym_count = 0usize;

        for (obs, norm) in &data.observations {
            let link = make_link(sha, obs, norm.as_ref());
            match obs.observation.observation_type {
                ObservationType::FormatMetadata => {
                    if fmt_val.is_none() {
                        fmt_val = Some(obs.observation.value.clone());
                    }
                    if arch_val.is_none() {
                        arch_val = obs
                            .observation
                            .attributes
                            .get("architecture")
                            .and_then(Value::as_str)
                            .map(str::to_string);
                    }
                    if fmt_link.is_none() {
                        fmt_link = Some(link);
                    }
                }
                ObservationType::Section => {
                    sec_count += 1;
                    let key = norm
                        .as_ref()
                        .map(|n| n.normalized_value.clone())
                        .unwrap_or_else(|| obs.observation.value.to_ascii_lowercase());
                    sections
                        .entry(key)
                        .or_default()
                        .entry(sha.clone())
                        .or_default()
                        .push(link);
                }
                ObservationType::Segment => {
                    let key = norm
                        .as_ref()
                        .map(|n| n.normalized_value.clone())
                        .unwrap_or_else(|| obs.observation.value.to_ascii_lowercase());
                    segments
                        .entry(key)
                        .or_default()
                        .entry(sha.clone())
                        .or_default()
                        .push(link);
                }
                ObservationType::Symbol => {
                    sym_count += 1;
                }
                _ => {}
            }
        }

        section_count_by_sample.insert(sha.clone(), sec_count);
        symbol_count_by_sample.insert(sha.clone(), sym_count);

        if let Some(fmt) = fmt_val {
            let canonical = fmt.to_ascii_lowercase();
            formats
                .entry(canonical.clone())
                .or_default()
                .push((sha.clone(), fmt_link.clone()));
            format_by_sample.insert(sha.clone(), (canonical, fmt_link.clone()));
        }
        if let Some(arch) = arch_val {
            let canonical = arch.to_ascii_lowercase();
            architectures
                .entry(canonical.clone())
                .or_default()
                .push((sha.clone(), fmt_link.clone()));
            arch_by_sample.insert(sha.clone(), (canonical, fmt_link));
        }
    }

    let shared_formats = formats
        .into_iter()
        .filter(|(_, entries)| entries.len() >= 2)
        .map(|(value, entries)| StructuralFacetMatch {
            facet: "format".to_string(),
            value,
            match_precision: MatchPrecision::Exact,
            sample_sha256s: entries.iter().map(|(s, _)| s.clone()).collect(),
            supporting_observations: entries
                .into_iter()
                .filter_map(|(_, l)| l)
                .take(max_supporting)
                .collect(),
        })
        .collect();

    let shared_architectures = architectures
        .into_iter()
        .filter(|(_, entries)| entries.len() >= 2)
        .map(|(value, entries)| StructuralFacetMatch {
            facet: "architecture".to_string(),
            value,
            match_precision: MatchPrecision::Normalized,
            sample_sha256s: entries.iter().map(|(s, _)| s.clone()).collect(),
            supporting_observations: entries
                .into_iter()
                .filter_map(|(_, l)| l)
                .take(max_supporting)
                .collect(),
        })
        .collect();

    let shared_sections = collect_structural_facet_matches("section", sections, max_supporting);
    let shared_segments = collect_structural_facet_matches("segment", segments, max_supporting);

    let mut differences = Vec::new();
    let distinct_formats: BTreeSet<&str> =
        format_by_sample.values().map(|(v, _)| v.as_str()).collect();
    if distinct_formats.len() >= 2 {
        differences.push(StructuralDifference {
            facet: "format".to_string(),
            values_by_sample: format_by_sample
                .iter()
                .map(|(k, (v, _))| (k.clone(), v.clone()))
                .collect(),
            explanation: "Compared binaries use different executable container formats."
                .to_string(),
            supporting_observations: format_by_sample
                .values()
                .filter_map(|(_, l)| l.clone())
                .take(max_supporting)
                .collect(),
        });
    }

    let distinct_arches: BTreeSet<&str> =
        arch_by_sample.values().map(|(v, _)| v.as_str()).collect();
    if distinct_arches.len() >= 2 {
        differences.push(StructuralDifference {
            facet: "architecture".to_string(),
            values_by_sample: arch_by_sample
                .iter()
                .map(|(k, (v, _))| (k.clone(), v.clone()))
                .collect(),
            explanation: "Compared binaries target different CPU architectures.".to_string(),
            supporting_observations: arch_by_sample
                .values()
                .filter_map(|(_, l)| l.clone())
                .take(max_supporting)
                .collect(),
        });
    }

    let distinct_sec_counts: BTreeSet<usize> = section_count_by_sample.values().copied().collect();
    if distinct_sec_counts.len() >= 2 {
        differences.push(StructuralDifference {
            facet: "section_count".to_string(),
            values_by_sample: section_count_by_sample
                .iter()
                .map(|(k, v)| (k.clone(), v.to_string()))
                .collect(),
            explanation: "Samples have differing numbers of recorded section observations."
                .to_string(),
            supporting_observations: Vec::new(),
        });
    }

    let has_syms = symbol_count_by_sample.values().any(|&c| c > 0);
    let lacks_syms = symbol_count_by_sample.values().any(|&c| c == 0);
    if has_syms && lacks_syms {
        differences.push(StructuralDifference {
            facet: "symbol_table_presence".to_string(),
            values_by_sample: symbol_count_by_sample
                .iter()
                .map(|(k, v)| (k.clone(), v.to_string()))
                .collect(),
            explanation:
                "Some samples expose static symbol observations while others have none (for example, stripped binaries)."
                    .to_string(),
            supporting_observations: Vec::new(),
        });
    }

    StructuralComparisonSummary {
        shared_formats,
        shared_architectures,
        shared_sections,
        shared_segments,
        differences,
    }
}

fn collect_structural_facet_matches(
    facet: &str,
    map: BTreeMap<String, BTreeMap<String, Vec<SupportingEvidenceLink>>>,
    max_supporting: usize,
) -> Vec<StructuralFacetMatch> {
    map.into_iter()
        .filter(|(_, by_sample)| by_sample.len() >= 2)
        .map(|(value, by_sample)| {
            let sample_sha256s: Vec<String> = by_sample.keys().cloned().collect();
            let mut raw_values = BTreeSet::new();
            let mut supporting = Vec::new();
            for links in by_sample.into_values() {
                for link in links {
                    raw_values.insert(link.raw_value.clone());
                    supporting.push(link);
                }
            }
            let precision = if raw_values.len() <= 1 {
                MatchPrecision::Exact
            } else {
                MatchPrecision::Normalized
            };
            supporting.truncate(max_supporting);
            StructuralFacetMatch {
                facet: facet.to_string(),
                value,
                match_precision: precision,
                sample_sha256s,
                supporting_observations: supporting,
            }
        })
        .collect()
}

fn make_link(
    sha: &str,
    obs: &ComparableObservation,
    norm: Option<&NormalizedFeature>,
) -> SupportingEvidenceLink {
    let normalized_value = norm
        .map(|n| n.normalized_value.clone())
        .or_else(|| obs.observation.normalized_value.clone())
        .unwrap_or_else(|| obs.observation.value.clone());
    SupportingEvidenceLink {
        sample_sha256: sha.to_string(),
        analysis_id: obs.analysis_id.clone(),
        observation_id: obs.observation.observation_id.clone(),
        observation_type: obs.observation.observation_type,
        raw_value: obs.observation.value.clone(),
        normalized_value,
        confidence: obs.observation.confidence,
        verification_status: obs.observation.verification_status,
        source_kind: obs.source.kind,
        source_name: obs.source.name.clone(),
        locations: obs.observation.locations.clone(),
    }
}

fn collect_missing_evidence(merged: &BTreeMap<String, MergedSample>) -> Vec<MissingEvidenceItem> {
    let mut items = Vec::new();
    for (sha, data) in merged {
        if data.analyses.is_empty() {
            items.push(MissingEvidenceItem {
                sample_sha256: Some(sha.clone()),
                category: "analysis".to_string(),
                code: "no_analyses".to_string(),
                detail: format!(
                    "No analyses are recorded for sample {sha}; run `gem evidence inspect` or import analysis evidence first."
                ),
            });
            continue;
        }

        let mut string_count = 0usize;
        let mut symbol_count = 0usize;
        let mut import_count = 0usize;
        let mut low_verification_count = 0usize;

        for (obs, _) in &data.observations {
            match obs.observation.observation_type {
                ObservationType::String => string_count += 1,
                ObservationType::Symbol => symbol_count += 1,
                ObservationType::Import => import_count += 1,
                ObservationType::Diagnostic => {
                    let is_error = obs
                        .observation
                        .attributes
                        .get("level")
                        .and_then(Value::as_str)
                        == Some("error");
                    if is_error {
                        items.push(MissingEvidenceItem {
                            sample_sha256: Some(sha.clone()),
                            category: "format_metadata".to_string(),
                            code: "format_parse_error".to_string(),
                            detail: format!(
                                "Analysis {} recorded a parse diagnostic error: {}",
                                obs.analysis_id, obs.observation.value
                            ),
                        });
                    }
                }
                _ => {}
            }
            if matches!(
                obs.observation.verification_status,
                VerificationStatus::Unverified
                    | VerificationStatus::Disputed
                    | VerificationStatus::Refuted
            ) {
                low_verification_count += 1;
            }
        }

        let strings_disabled = data.analyses.values().any(|a| {
            a.source
                .configuration
                .get("include_strings")
                .and_then(Value::as_bool)
                == Some(false)
        });
        if string_count == 0 {
            let detail = if strings_disabled {
                "String extraction was disabled in analysis configuration (`include_strings: false`)."
                    .to_string()
            } else {
                "No string observations are present for this sample.".to_string()
            };
            items.push(MissingEvidenceItem {
                sample_sha256: Some(sha.clone()),
                category: "string".to_string(),
                code: "strings_unavailable".to_string(),
                detail,
            });
        }

        if matches!(
            data.sample.format,
            Some(FileFormat::Pe) | Some(FileFormat::Elf)
        ) {
            if symbol_count == 0 {
                items.push(MissingEvidenceItem {
                    sample_sha256: Some(sha.clone()),
                    category: "symbol".to_string(),
                    code: "symbols_unavailable".to_string(),
                    detail: "No static symbol observations are present (binary may be stripped or lack a symbol table)."
                        .to_string(),
                });
            }
            if import_count == 0 {
                items.push(MissingEvidenceItem {
                    sample_sha256: Some(sha.clone()),
                    category: "import".to_string(),
                    code: "imports_unavailable".to_string(),
                    detail: "No import observations are present for this binary.".to_string(),
                });
            }
        }

        if low_verification_count > 0 {
            items.push(MissingEvidenceItem {
                sample_sha256: Some(sha.clone()),
                category: "verification".to_string(),
                code: "unverified_or_disputed_evidence".to_string(),
                detail: format!(
                    "{low_verification_count} observation(s) carry unverified, disputed, or refuted status."
                ),
            });
        }
    }
    items
}

fn build_methods_used(
    options: &ComparisonOptions,
    has_duplicates: bool,
    applied_rules: &BTreeSet<String>,
) -> Vec<ComparisonMethodDescription> {
    let mut methods = vec![ComparisonMethodDescription {
        method_id: "binary_sha256_identity".to_string(),
        match_precision: MatchPrecision::Exact,
        description: if has_duplicates {
            "Compared complete-file SHA-256 digests and detected identical duplicate binaries."
                .to_string()
        } else {
            "Compared complete-file SHA-256 digests to verify sample identity and detect duplicates."
                .to_string()
        },
        normalization_rules: Vec::new(),
    }];

    if options.include_exact {
        methods.push(ComparisonMethodDescription {
            method_id: "exact_feature_match".to_string(),
            match_precision: MatchPrecision::Exact,
            description:
                "Matched raw observation feature keys verbatim without case folding or decoration stripping."
                    .to_string(),
            normalization_rules: Vec::new(),
        });
    }

    if options.include_normalized {
        methods.push(ComparisonMethodDescription {
            method_id: "normalized_feature_match".to_string(),
            match_precision: MatchPrecision::Normalized,
            description:
                "Matched canonicalized feature keys across samples where raw representations differed in casing, whitespace, DLL extension, or ELF symbol version suffixes."
                    .to_string(),
            normalization_rules: applied_rules.iter().cloned().collect(),
        });
    }

    if options.include_structural {
        methods.push(ComparisonMethodDescription {
            method_id: "structural_characteristic_comparison".to_string(),
            match_precision: MatchPrecision::Structural,
            description:
                "Compared container format, architecture, section names/flags, segment types/flags, and symbol table availability."
                    .to_string(),
            normalization_rules: Vec::new(),
        });
    }

    methods
}

fn build_non_conclusions(
    has_normalized: bool,
    has_missing: bool,
    has_duplicates: bool,
) -> Vec<String> {
    let mut out = vec![
        "Shared imports, strings, symbols, or structural characteristics are investigative leads only and do not independently prove common authorship, shared source code, common infrastructure, malware-family membership, or malicious intent.".to_string(),
        "No composite similarity or attribution score is computed; evaluate each match against its supporting observations and source provenance.".to_string(),
    ];
    if has_normalized {
        out.push(
            "Normalized matches collapse formatting, casing, DLL suffix, or symbol version decorations; inspect raw_values_by_sample and observation locations before treating normalized matches as identical.".to_string(),
        );
    }
    if has_missing {
        out.push(
            "Missing or unavailable evidence (such as stripped symbols, disabled string extraction, or parser errors) prevents concluding that unshared features are absent from a sample.".to_string(),
        );
    }
    if has_duplicates {
        out.push(
            "Identical SHA-256 digests prove byte-for-byte duplicate files in the compared inputs, not independent provenance or origin.".to_string(),
        );
    }
    out
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::panic,
        clippy::unwrap_used
    )]
    use super::*;
    use crate::{InspectionOptions, inspect_bytes};

    fn fixture_bytes(name: &str) -> Vec<u8> {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../fixtures/binaries")
            .join(name);
        std::fs::read(path).expect("read fixture")
    }

    #[test]
    fn detects_duplicate_binaries_and_validates_inputs() {
        let pe = inspect_bytes(
            &fixture_bytes("pe_x86_64.exe"),
            "copy_a.exe",
            &InspectionOptions::default(),
        )
        .expect("inspect a");
        let pe_copy = inspect_bytes(
            &fixture_bytes("pe_x86_64.exe"),
            "copy_b.exe",
            &InspectionOptions::default(),
        )
        .expect("inspect b");

        let report = compare_reports(&[pe, pe_copy], &ComparisonOptions::default())
            .expect("compare duplicates");
        assert_eq!(report.summary.total_samples, 2);
        assert_eq!(report.summary.distinct_samples, 1);
        assert_eq!(report.duplicate_binaries.len(), 1);
        assert_eq!(report.duplicate_binaries[0].occurrences, 2);
        assert_eq!(
            report.duplicate_binaries[0].labels,
            vec!["copy_a.exe", "copy_b.exe"]
        );
    }

    #[test]
    fn compares_pe64_and_pe32_with_exact_and_structural_evidence() {
        let pe64 = inspect_bytes(
            &fixture_bytes("pe_x86_64.exe"),
            "pe64.exe",
            &InspectionOptions::default(),
        )
        .expect("inspect pe64");
        let pe32 = inspect_bytes(
            &fixture_bytes("pe_x86_32.exe"),
            "pe32.exe",
            &InspectionOptions::default(),
        )
        .expect("inspect pe32");

        let report = compare_reports(&[pe64, pe32], &ComparisonOptions::default())
            .expect("compare pe64 vs pe32");

        assert_eq!(report.comparison_scope, ComparisonScope::Pair);
        assert_eq!(report.summary.distinct_samples, 2);
        assert!(report.shared_features.iter().any(|m| {
            m.feature_kind == FeatureKind::Import
                && m.match_precision == MatchPrecision::Exact
                && m.canonical_value == "KERNEL32.dll!Sleep"
                && m.supporting_observations.len() == 2
        }));
        assert!(
            report
                .structural_comparison
                .differences
                .iter()
                .any(|d| d.facet == "architecture")
        );
        assert!(!report.non_conclusions.is_empty());
    }

    #[test]
    fn distinguishes_exact_from_normalized_matches_and_flags_missing_evidence() {
        let sha_a = "1111111111111111111111111111111111111111111111111111111111111111";
        let sha_b = "2222222222222222222222222222222222222222222222222222222222222222";

        let source = SourceProvenance {
            kind: SourceKind::Tool,
            name: "test".to_string(),
            version: None,
            analyst: None,
            command_or_method: None,
            configuration: BTreeMap::new(),
        };

        let input_a = SampleEvidenceInput {
            sample: SampleEntity {
                sha256: sha_a.to_string(),
                size_bytes: Some(100),
                format: Some(FileFormat::Pe),
                architecture: Some("x86_64".to_string()),
            },
            input_labels: vec!["a".to_string()],
            analyses: vec![AnalysisEntity {
                analysis_id: "a-1".to_string(),
                sample_sha256: sha_a.to_string(),
                source: source.clone(),
                created_at_unix: None,
                notes: None,
            }],
            observations: vec![
                ComparableObservation {
                    analysis_id: "a-1".to_string(),
                    source: source.clone(),
                    observation: ObservationEntity {
                        observation_id: "obs-1".to_string(),
                        sample_sha256: None,
                        observation_type: ObservationType::Import,
                        custom_type: None,
                        value: "KERNEL32.dll!CreateFileW".to_string(),
                        raw_value: None,
                        normalized_value: None,
                        attributes: BTreeMap::new(),
                        locations: Vec::new(),
                        confidence: Confidence::Verified,
                        verification_status: VerificationStatus::Verified,
                        limitations: Vec::new(),
                        provenance: None,
                    },
                },
                ComparableObservation {
                    analysis_id: "a-1".to_string(),
                    source: source.clone(),
                    observation: ObservationEntity {
                        observation_id: "obs-2".to_string(),
                        sample_sha256: None,
                        observation_type: ObservationType::String,
                        custom_type: None,
                        value: "UniqueOnlyInA".to_string(),
                        raw_value: None,
                        normalized_value: None,
                        attributes: BTreeMap::new(),
                        locations: Vec::new(),
                        confidence: Confidence::High,
                        verification_status: VerificationStatus::Observed,
                        limitations: Vec::new(),
                        provenance: None,
                    },
                },
            ],
        };

        let input_b = SampleEvidenceInput {
            sample: SampleEntity {
                sha256: sha_b.to_string(),
                size_bytes: Some(200),
                format: Some(FileFormat::Pe),
                architecture: Some("x86_64".to_string()),
            },
            input_labels: vec!["b".to_string()],
            analyses: vec![AnalysisEntity {
                analysis_id: "b-1".to_string(),
                sample_sha256: sha_b.to_string(),
                source: source.clone(),
                created_at_unix: None,
                notes: None,
            }],
            observations: vec![ComparableObservation {
                analysis_id: "b-1".to_string(),
                source,
                observation: ObservationEntity {
                    observation_id: "obs-1".to_string(),
                    sample_sha256: None,
                    observation_type: ObservationType::Import,
                    custom_type: None,
                    value: "kernel32!createfilew".to_string(),
                    raw_value: None,
                    normalized_value: None,
                    attributes: BTreeMap::new(),
                    locations: Vec::new(),
                    confidence: Confidence::Verified,
                    verification_status: VerificationStatus::Verified,
                    limitations: Vec::new(),
                    provenance: None,
                },
            }],
        };

        let report =
            compare_samples(&[input_a, input_b], &ComparisonOptions::default()).expect("compare");
        assert_eq!(report.summary.exact_match_count, 0);
        assert_eq!(report.summary.normalized_match_count, 1);
        let m = &report.shared_features[0];
        assert_eq!(m.match_precision, MatchPrecision::Normalized);
        assert_eq!(m.canonical_value, "kernel32!createfilew");
        assert_eq!(m.normalization_rule.as_deref(), Some("pe_import_canonical"));
        assert_eq!(
            m.raw_values_by_sample.get(sha_a),
            Some(&vec!["KERNEL32.dll!CreateFileW".to_string()])
        );
        assert_eq!(report.unique_features_by_sample[sha_a].len(), 1);
        assert!(
            report
                .missing_evidence
                .iter()
                .any(|item| item.sample_sha256.as_deref() == Some(sha_b)
                    && item.code == "strings_unavailable")
        );
    }
}
