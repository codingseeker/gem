use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::compare::{ComparableObservation, MissingEvidenceItem, SampleEvidenceInput};
use crate::error::GemError;
use crate::evidence::{
    Confidence, ObservationType, SourceKind, SourceLocation, VerificationStatus,
    is_valid_sha256_hex,
};

pub const FUNCTION_COMPARISON_SCHEMA_VERSION: u32 = 1;
pub const MAX_FUNCTION_COMPARISON_SAMPLES: usize = 500;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FunctionComparisonOptions {
    pub max_supporting_per_match: usize,
}

impl Default for FunctionComparisonOptions {
    fn default() -> Self {
        Self {
            max_supporting_per_match: 1_000,
        }
    }
}

impl FunctionComparisonOptions {
    pub fn validate(&self) -> Result<(), GemError> {
        if self.max_supporting_per_match == 0 {
            return Err(GemError::InvalidComparison(
                "max_supporting_per_match must be at least 1".to_string(),
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FunctionEvidenceLink {
    pub sample_sha256: String,
    pub analysis_id: String,
    pub observation_id: String,
    pub function_key: String,
    pub name: String,
    pub raw_value: String,
    pub entry_address: Option<String>,
    pub size_bytes: Option<u64>,
    pub signature: Option<String>,
    pub calling_convention: Option<String>,
    pub external: Option<bool>,
    pub thunk: Option<bool>,
    pub basic_block_count: Option<u64>,
    pub control_flow_edge_count: Option<u64>,
    pub control_flow_fingerprint: Option<String>,
    pub call_targets: Vec<String>,
    pub source_kind: SourceKind,
    pub source_name: String,
    pub confidence: Confidence,
    pub verification_status: VerificationStatus,
    pub locations: Vec<SourceLocation>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FunctionSampleSummary {
    pub sha256: String,
    pub analysis_ids: Vec<String>,
    pub function_count: usize,
    pub referenced_function_count: usize,
    pub functions_with_control_flow: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FunctionNameMatch {
    pub match_id: String,
    pub method: String,
    pub match_precision: crate::MatchPrecision,
    pub normalized_name: String,
    pub sample_count: usize,
    pub sample_sha256s: Vec<String>,
    pub raw_names_by_sample: BTreeMap<String, Vec<String>>,
    pub supporting_functions: Vec<FunctionEvidenceLink>,
    pub supporting_truncated: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FunctionMetadataMatch {
    pub match_id: String,
    pub method: String,
    pub sample_count: usize,
    pub sample_sha256s: Vec<String>,
    pub metadata: FunctionMetadataKey,
    pub supporting_functions: Vec<FunctionEvidenceLink>,
    pub supporting_truncated: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct FunctionMetadataKey {
    pub size_bytes: u64,
    pub calling_convention: String,
    pub signature: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FunctionPatternMatch {
    pub match_id: String,
    pub method: String,
    pub sample_count: usize,
    pub sample_sha256s: Vec<String>,
    pub pattern: Vec<String>,
    pub supporting_functions: Vec<FunctionEvidenceLink>,
    pub supporting_truncated: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FunctionControlFlowMatch {
    pub match_id: String,
    pub method: String,
    pub sample_count: usize,
    pub sample_sha256s: Vec<String>,
    pub block_count: u64,
    pub edge_count: u64,
    pub fingerprint: String,
    pub supporting_functions: Vec<FunctionEvidenceLink>,
    pub supporting_truncated: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UniqueFunction {
    pub sample_sha256: String,
    pub function: FunctionEvidenceLink,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FunctionComparisonSummary {
    pub sample_count: usize,
    pub function_count: usize,
    pub shared_name_match_count: usize,
    pub shared_metadata_match_count: usize,
    pub shared_call_pattern_count: usize,
    pub shared_control_flow_count: usize,
    pub missing_evidence_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FunctionComparisonReport {
    pub schema_version: u32,
    pub samples: Vec<FunctionSampleSummary>,
    pub shared_name_matches: Vec<FunctionNameMatch>,
    pub shared_metadata_matches: Vec<FunctionMetadataMatch>,
    pub shared_imported_call_patterns: Vec<FunctionPatternMatch>,
    pub shared_control_flow_patterns: Vec<FunctionControlFlowMatch>,
    pub unique_functions_by_sample: BTreeMap<String, Vec<UniqueFunction>>,
    pub missing_evidence: Vec<MissingEvidenceItem>,
    pub non_conclusions: Vec<String>,
    pub summary: FunctionComparisonSummary,
}

#[derive(Clone)]
struct FunctionRecord {
    link: FunctionEvidenceLink,
    normalized_name: String,
}

pub fn compare_functions(
    inputs: &[SampleEvidenceInput],
    options: &FunctionComparisonOptions,
) -> Result<FunctionComparisonReport, GemError> {
    options.validate()?;
    if inputs.len() < 2 {
        return Err(GemError::InvalidComparison(
            "at least two samples are required for function comparison".to_string(),
        ));
    }
    if inputs.len() > MAX_FUNCTION_COMPARISON_SAMPLES {
        return Err(GemError::InvalidComparison(format!(
            "cannot compare {} samples in one run (maximum {MAX_FUNCTION_COMPARISON_SAMPLES})",
            inputs.len()
        )));
    }

    let mut functions_by_sample: BTreeMap<String, Vec<FunctionRecord>> = BTreeMap::new();
    let mut sample_metadata: BTreeMap<String, (BTreeSet<String>, usize, usize)> = BTreeMap::new();
    let mut missing_evidence = Vec::new();
    for input in inputs {
        let sha = &input.sample.sha256;
        if !is_valid_sha256_hex(sha) {
            return Err(GemError::InvalidComparison(format!(
                "invalid sample sha256 {sha:?}"
            )));
        }
        let entry = sample_metadata.entry(sha.clone()).or_default();
        for analysis in &input.analyses {
            entry.0.insert(analysis.analysis_id.clone());
        }
        let function_obs: Vec<&ComparableObservation> = input
            .observations
            .iter()
            .filter(|item| {
                item.observation.observation_type == ObservationType::Function
                    && function_role(item) == "definition"
            })
            .collect();
        let mut definitions = Vec::new();
        for item in function_obs {
            let link = function_link(sha, item);
            definitions.push(FunctionRecord {
                normalized_name: normalize_name(&link.name),
                link,
            });
        }
        let ref_count = input
            .observations
            .iter()
            .filter(|item| {
                item.observation.observation_type == ObservationType::Function
                    && function_role(item) == "reference"
            })
            .count();
        let flow_count = definitions
            .iter()
            .filter(|record| record.link.control_flow_fingerprint.is_some())
            .count();
        entry.1 += definitions.len();
        entry.2 += ref_count;
        functions_by_sample
            .entry(sha.clone())
            .or_default()
            .extend(definitions);
        if !input.analyses.is_empty()
            && functions_by_sample
                .get(sha)
                .is_some_and(|items| items.is_empty())
        {
            missing_evidence.push(MissingEvidenceItem {
                sample_sha256: Some(sha.clone()),
                category: "function".to_string(),
                code: "function_evidence_unavailable".to_string(),
                detail: format!(
                    "Sample {sha} has analyses but no function-definition observations. Import Ghidra function evidence first."
                ),
            });
        }
        let _ = flow_count;
    }

    let distinct_samples: BTreeSet<String> = inputs
        .iter()
        .map(|input| input.sample.sha256.clone())
        .collect();
    if distinct_samples.len() < 2 {
        return Err(GemError::InvalidComparison(
            "function comparison requires at least two distinct samples".to_string(),
        ));
    }
    for sha in &distinct_samples {
        if !sample_metadata.contains_key(sha) {
            sample_metadata.insert(sha.clone(), (BTreeSet::new(), 0, 0));
        }
        if sample_metadata
            .get(sha)
            .is_some_and(|entry| entry.0.is_empty())
        {
            missing_evidence.push(MissingEvidenceItem {
                sample_sha256: Some(sha.clone()),
                category: "analysis".to_string(),
                code: "no_analyses".to_string(),
                detail: format!("No analysis provenance is recorded for sample {sha}."),
            });
        }
        if functions_by_sample.get(sha).is_none_or(Vec::is_empty)
            && !missing_evidence.iter().any(|item| {
                item.sample_sha256.as_deref() == Some(sha)
                    && item.code == "function_evidence_unavailable"
            })
        {
            missing_evidence.push(MissingEvidenceItem {
                sample_sha256: Some(sha.clone()),
                category: "function".to_string(),
                code: "function_evidence_unavailable".to_string(),
                detail: format!(
                    "No function-definition observations are available for sample {sha}. Import Ghidra function evidence first."
                ),
            });
        }
    }
    missing_evidence.sort_by(|a, b| {
        a.sample_sha256
            .cmp(&b.sample_sha256)
            .then_with(|| a.code.cmp(&b.code))
    });

    let mut name_groups: BTreeMap<String, BTreeMap<String, Vec<FunctionEvidenceLink>>> =
        BTreeMap::new();
    let mut metadata_groups: BTreeMap<
        FunctionMetadataKey,
        BTreeMap<String, Vec<FunctionEvidenceLink>>,
    > = BTreeMap::new();
    let mut call_groups: BTreeMap<Vec<String>, BTreeMap<String, Vec<FunctionEvidenceLink>>> =
        BTreeMap::new();
    let mut flow_groups: BTreeMap<(u64, u64, String), BTreeMap<String, Vec<FunctionEvidenceLink>>> =
        BTreeMap::new();
    let mut unique_functions_by_sample: BTreeMap<String, Vec<UniqueFunction>> = distinct_samples
        .iter()
        .map(|sha| (sha.clone(), Vec::new()))
        .collect();

    for (sha, functions) in &functions_by_sample {
        for record in functions {
            let link = &record.link;
            if !record.normalized_name.is_empty() {
                name_groups
                    .entry(record.normalized_name.clone())
                    .or_default()
                    .entry(sha.clone())
                    .or_default()
                    .push(link.clone());
            }
            if let Some(metadata) = metadata_key(link) {
                metadata_groups
                    .entry(metadata)
                    .or_default()
                    .entry(sha.clone())
                    .or_default()
                    .push(link.clone());
            }
            let pattern = normalize_call_pattern(&link.call_targets);
            if !pattern.is_empty() {
                call_groups
                    .entry(pattern)
                    .or_default()
                    .entry(sha.clone())
                    .or_default()
                    .push(link.clone());
            }
            if let (Some(blocks), Some(edges), Some(fingerprint)) = (
                link.basic_block_count,
                link.control_flow_edge_count,
                link.control_flow_fingerprint.as_deref(),
            ) {
                flow_groups
                    .entry((blocks, edges, fingerprint.to_string()))
                    .or_default()
                    .entry(sha.clone())
                    .or_default()
                    .push(link.clone());
            }
        }
    }

    let shared_name_matches: Vec<FunctionNameMatch> = name_groups
        .into_iter()
        .filter(|(_, by_sample)| by_sample.len() >= 2)
        .enumerate()
        .map(|(index, (name, by_sample))| {
            let raw_names: BTreeSet<&str> = by_sample
                .values()
                .flat_map(|items| items.iter().map(|item| item.name.as_str()))
                .collect();
            let precision = if raw_names.len() == 1 {
                crate::MatchPrecision::Exact
            } else {
                crate::MatchPrecision::Normalized
            };
            let raw_names_by_sample = by_sample
                .iter()
                .map(|(sha, functions)| {
                    let names = functions
                        .iter()
                        .map(|function| function.name.clone())
                        .collect::<BTreeSet<_>>()
                        .into_iter()
                        .collect();
                    (sha.clone(), names)
                })
                .collect();
            let (sample_sha256s, support, truncated) =
                flatten_support(by_sample, options.max_supporting_per_match);
            FunctionNameMatch {
                match_id: format!("function-name-{index:06}"),
                method: "normalized_function_name".to_string(),
                match_precision: precision,
                normalized_name: name,
                sample_count: sample_sha256s.len(),
                sample_sha256s,
                raw_names_by_sample,
                supporting_functions: support,
                supporting_truncated: truncated,
            }
        })
        .collect();

    let shared_metadata_matches: Vec<FunctionMetadataMatch> = metadata_groups
        .into_iter()
        .filter(|(_, by_sample)| by_sample.len() >= 2)
        .enumerate()
        .map(|(index, (metadata, by_sample))| {
            let (sample_sha256s, supporting_functions, supporting_truncated) =
                flatten_support(by_sample, options.max_supporting_per_match);
            FunctionMetadataMatch {
                match_id: format!("function-metadata-{index:06}"),
                method: "exact_function_metadata_tuple".to_string(),
                sample_count: sample_sha256s.len(),
                sample_sha256s,
                metadata,
                supporting_functions,
                supporting_truncated,
            }
        })
        .collect();

    let shared_imported_call_patterns: Vec<FunctionPatternMatch> = call_groups
        .into_iter()
        .filter(|(_, by_sample)| by_sample.len() >= 2)
        .enumerate()
        .map(|(index, (pattern, by_sample))| {
            let (sample_sha256s, supporting_functions, supporting_truncated) =
                flatten_support(by_sample, options.max_supporting_per_match);
            FunctionPatternMatch {
                match_id: format!("function-call-pattern-{index:06}"),
                method: "normalized_imported_call_target_set".to_string(),
                sample_count: sample_sha256s.len(),
                sample_sha256s,
                pattern,
                supporting_functions,
                supporting_truncated,
            }
        })
        .collect();

    let shared_control_flow_patterns: Vec<FunctionControlFlowMatch> = flow_groups
        .into_iter()
        .filter(|(_, by_sample)| by_sample.len() >= 2)
        .enumerate()
        .map(
            |(index, ((block_count, edge_count, fingerprint), by_sample))| {
                let (sample_sha256s, supporting_functions, supporting_truncated) =
                    flatten_support(by_sample, options.max_supporting_per_match);
                FunctionControlFlowMatch {
                    match_id: format!("function-control-flow-{index:06}"),
                    method: "exact_ghidra_basic_block_graph_fingerprint".to_string(),
                    sample_count: sample_sha256s.len(),
                    sample_sha256s,
                    block_count,
                    edge_count,
                    fingerprint,
                    supporting_functions,
                    supporting_truncated,
                }
            },
        )
        .collect();

    let named_samples: BTreeMap<String, BTreeSet<String>> = functions_by_sample
        .iter()
        .map(|(sha, functions)| {
            (
                sha.clone(),
                functions
                    .iter()
                    .map(|function| function.normalized_name.clone())
                    .filter(|name| !name.is_empty())
                    .collect(),
            )
        })
        .collect();
    for (sha, functions) in &functions_by_sample {
        let others: BTreeSet<String> = named_samples
            .iter()
            .filter(|(other_sha, _)| *other_sha != sha)
            .flat_map(|(_, names)| names.iter().cloned())
            .collect();
        for function in functions {
            if function.normalized_name.is_empty() || !others.contains(&function.normalized_name) {
                unique_functions_by_sample
                    .entry(sha.clone())
                    .or_default()
                    .push(UniqueFunction {
                        sample_sha256: sha.clone(),
                        function: function.link.clone(),
                    });
            }
        }
    }
    for functions in unique_functions_by_sample.values_mut() {
        functions.sort_by(|a, b| {
            a.function
                .function_key
                .cmp(&b.function.function_key)
                .then_with(|| a.function.analysis_id.cmp(&b.function.analysis_id))
                .then_with(|| a.function.observation_id.cmp(&b.function.observation_id))
        });
    }

    let samples: Vec<FunctionSampleSummary> = distinct_samples
        .iter()
        .map(|sha| {
            let (analysis_ids, function_count, referenced_function_count) =
                sample_metadata.get(sha).cloned().unwrap_or_default();
            let functions = functions_by_sample.get(sha).map_or(&[][..], Vec::as_slice);
            FunctionSampleSummary {
                sha256: sha.clone(),
                analysis_ids: analysis_ids.into_iter().collect(),
                function_count,
                referenced_function_count,
                functions_with_control_flow: functions
                    .iter()
                    .filter(|function| function.link.control_flow_fingerprint.is_some())
                    .count(),
            }
        })
        .collect();
    let function_count = samples.iter().map(|sample| sample.function_count).sum();
    let summary = FunctionComparisonSummary {
        sample_count: distinct_samples.len(),
        function_count,
        shared_name_match_count: shared_name_matches.len(),
        shared_metadata_match_count: shared_metadata_matches.len(),
        shared_call_pattern_count: shared_imported_call_patterns.len(),
        shared_control_flow_count: shared_control_flow_patterns.len(),
        missing_evidence_count: missing_evidence.len(),
    };
    let non_conclusions = vec![
        "A matching function name, signature, size, call-target set, or control-flow shape is an investigative lead and does not prove identical implementation, shared source code, or common authorship.".to_string(),
        "Call-target patterns and control-flow fingerprints depend on the recorded disassembler analysis and can be incomplete when symbols, references, or code recovery are missing.".to_string(),
        "Function matching uses no fuzzy code similarity or attribution score.".to_string(),
    ];

    Ok(FunctionComparisonReport {
        schema_version: FUNCTION_COMPARISON_SCHEMA_VERSION,
        samples,
        shared_name_matches,
        shared_metadata_matches,
        shared_imported_call_patterns,
        shared_control_flow_patterns,
        unique_functions_by_sample,
        missing_evidence,
        non_conclusions,
        summary,
    })
}

fn function_role(item: &ComparableObservation) -> &str {
    item.observation
        .attributes
        .get("function_role")
        .and_then(Value::as_str)
        .unwrap_or("definition")
}

fn function_link(sample_sha256: &str, item: &ComparableObservation) -> FunctionEvidenceLink {
    let attributes = &item.observation.attributes;
    let entry_address = attributes
        .get("entry_address")
        .and_then(Value::as_str)
        .map(str::to_string)
        .or_else(|| {
            item.observation
                .locations
                .first()
                .and_then(|location| location.virtual_address)
                .map(|address| format!("0x{address:x}"))
        });
    let function_key = entry_address
        .clone()
        .unwrap_or_else(|| format!("{}:{}", item.analysis_id, item.observation.observation_id));
    let mut call_targets = string_values(attributes.get("call_targets"));
    if call_targets.is_empty() {
        if let Some(target) = attributes.get("target_symbol").and_then(Value::as_str) {
            call_targets.push(target.to_string());
        }
    }
    call_targets.sort();
    call_targets.dedup();
    FunctionEvidenceLink {
        sample_sha256: sample_sha256.to_string(),
        analysis_id: item.analysis_id.clone(),
        observation_id: item.observation.observation_id.clone(),
        function_key,
        name: item.observation.value.clone(),
        raw_value: item
            .observation
            .raw_value
            .clone()
            .unwrap_or_else(|| item.observation.value.clone()),
        entry_address,
        size_bytes: attributes
            .get("size_bytes")
            .and_then(Value::as_u64)
            .or_else(|| {
                item.observation
                    .locations
                    .first()
                    .and_then(|location| location.size)
            }),
        signature: non_empty_string(attributes.get("signature")),
        calling_convention: non_empty_string(attributes.get("calling_convention")),
        external: attributes.get("external").and_then(Value::as_bool),
        thunk: attributes.get("thunk").and_then(Value::as_bool),
        basic_block_count: attributes.get("basic_block_count").and_then(Value::as_u64),
        control_flow_edge_count: attributes
            .get("control_flow_edge_count")
            .and_then(Value::as_u64),
        control_flow_fingerprint: non_empty_string(attributes.get("control_flow_fingerprint")),
        call_targets,
        source_kind: item.source.kind,
        source_name: item.source.name.clone(),
        confidence: item.observation.confidence,
        verification_status: item.observation.verification_status,
        locations: item.observation.locations.clone(),
    }
}

fn metadata_key(link: &FunctionEvidenceLink) -> Option<FunctionMetadataKey> {
    Some(FunctionMetadataKey {
        size_bytes: link.size_bytes?,
        calling_convention: normalize_name(link.calling_convention.as_deref()?),
        signature: normalize_name(link.signature.as_deref()?),
    })
}

fn normalize_name(value: &str) -> String {
    value
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_ascii_lowercase()
}

fn normalize_call_pattern(values: &[String]) -> Vec<String> {
    values
        .iter()
        .map(|value| normalize_call_target(value))
        .filter(|value| !value.is_empty())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

fn normalize_call_target(value: &str) -> String {
    let trimmed = value.trim();
    if let Some((library, symbol)) = trimmed.split_once('!') {
        let library = library.trim().to_ascii_lowercase();
        let library = library.strip_suffix(".dll").unwrap_or(&library);
        format!("{library}!{}", normalize_name(symbol))
    } else {
        normalize_name(trimmed)
    }
}

fn non_empty_string(value: Option<&Value>) -> Option<String> {
    value
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_string)
}

fn string_values(value: Option<&Value>) -> Vec<String> {
    value
        .and_then(Value::as_array)
        .map(|values| {
            values
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

fn flatten_support(
    by_sample: BTreeMap<String, Vec<FunctionEvidenceLink>>,
    max_supporting: usize,
) -> (Vec<String>, Vec<FunctionEvidenceLink>, bool) {
    let sample_sha256s: Vec<String> = by_sample.keys().cloned().collect();
    let mut supporting: Vec<FunctionEvidenceLink> = by_sample.into_values().flatten().collect();
    supporting.sort_by(|a, b| {
        a.sample_sha256
            .cmp(&b.sample_sha256)
            .then_with(|| a.function_key.cmp(&b.function_key))
            .then_with(|| a.analysis_id.cmp(&b.analysis_id))
            .then_with(|| a.observation_id.cmp(&b.observation_id))
    });
    supporting.dedup_by(|a, b| {
        a.sample_sha256 == b.sample_sha256
            && a.analysis_id == b.analysis_id
            && a.observation_id == b.observation_id
    });
    let truncated = supporting.len() > max_supporting;
    supporting.truncate(max_supporting);
    (sample_sha256s, supporting, truncated)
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
    use crate::{EvidenceBundle, sample_input_from_bundle};

    #[test]
    fn reports_function_matches_with_provenance_and_distinct_evidence() {
        let first: EvidenceBundle = serde_json::from_str(include_str!(
            "../../../fixtures/adapters/ghidra-evidence-v1.json"
        ))
        .expect("first Ghidra evidence fixture");
        let mut second_value: Value = serde_json::from_str(include_str!(
            "../../../fixtures/adapters/ghidra-evidence-v1.json"
        ))
        .expect("second Ghidra evidence fixture");
        second_value["analysis"]["analysis_id"] = Value::String("ghidra-fixture-2".into());
        second_value["analysis"]["sample_sha256"] = Value::String("9".repeat(64));
        let function = &mut second_value["observations"][0];
        function["sample_sha256"] = Value::String("9".repeat(64));
        function["value"] = Value::String("ENTRY".into());
        function["attributes"]["function_role"] = Value::String("definition".into());
        function["attributes"]["signature"] = Value::String("void entry(void)".into());
        function["attributes"]["calling_convention"] = Value::String("default".into());
        function["attributes"]["call_targets"] = serde_json::json!(["KERNEL32.dll!CreateFileW"]);
        function["attributes"]["basic_block_count"] = Value::from(2);
        function["attributes"]["control_flow_edge_count"] = Value::from(1);
        function["attributes"]["control_flow_fingerprint"] = Value::String("a".repeat(64));
        let second: EvidenceBundle = serde_json::from_value(second_value).expect("second bundle");
        let inputs = [
            sample_input_from_bundle(&first, None, None).expect("first input"),
            sample_input_from_bundle(&second, None, None).expect("second input"),
        ];
        let report = compare_functions(&inputs, &FunctionComparisonOptions::default())
            .expect("function comparison");
        assert_eq!(report.summary.shared_name_match_count, 1);
        assert_eq!(
            report.shared_name_matches[0].match_precision,
            crate::MatchPrecision::Normalized
        );
        assert_eq!(report.shared_name_matches[0].supporting_functions.len(), 2);
        assert_eq!(
            report.shared_name_matches[0].supporting_functions[0].source_name,
            "ghidra"
        );
        assert_eq!(report.summary.missing_evidence_count, 0);
    }

    #[test]
    fn rejects_single_distinct_sample_and_invalid_digest() {
        let fixture: EvidenceBundle = serde_json::from_str(include_str!(
            "../../../fixtures/adapters/ghidra-evidence-v1.json"
        ))
        .expect("Ghidra evidence fixture");
        let input = sample_input_from_bundle(&fixture, None, None).expect("input");
        assert!(
            compare_functions(
                &[input.clone(), input],
                &FunctionComparisonOptions::default()
            )
            .is_err()
        );
    }
}
