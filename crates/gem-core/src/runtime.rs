use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::compare::{ComparableObservation, MissingEvidenceItem};
use crate::error::GemError;
use crate::evidence::{
    AnalysisEntity, Confidence, EVIDENCE_SCHEMA_VERSION, EvidenceBundle, ObservationEntity,
    ObservationProvenance, ObservationType, SourceKind, SourceLocation, SourceProvenance,
    VerificationStatus, is_valid_evidence_id, is_valid_sha256_hex,
};

pub const GDB_RUNTIME_SCHEMA_VERSION: u32 = 1;
pub const RUNTIME_CORRELATION_SCHEMA_VERSION: u32 = 1;
pub const MAX_RUNTIME_EVENTS: usize = 100_000;
pub const MAX_RUNTIME_EVENT_VALUE_LENGTH: usize = 8192;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuntimeImportOptions {
    pub sample_sha256: String,
    pub analysis_id: String,
    pub analyst: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
struct GdbReport {
    schema_version: u32,
    debugger: GdbMetadata,
    session: GdbSession,
    events: Vec<GdbEvent>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
struct GdbMetadata {
    name: String,
    version: String,
    command: Option<String>,
    configuration: BTreeMap<String, Value>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
struct GdbSession {
    session_id: String,
    user_initiated: bool,
    started_at_unix: Option<i64>,
    process: GdbProcess,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
struct GdbProcess {
    pid: Option<u64>,
    executable_sha256: Option<String>,
    target: Option<String>,
    architecture: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
struct GdbEvent {
    event_id: String,
    sequence: u64,
    timestamp_ms: Option<u64>,
    thread_id: Option<String>,
    event_type: String,
    value: String,
    address: Option<String>,
    function: Option<String>,
    prediction_id: Option<String>,
    outcome: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeCorrelationLink {
    pub sample_sha256: String,
    pub static_analysis_id: String,
    pub static_observation_id: String,
    pub runtime_analysis_id: String,
    pub runtime_observation_id: Option<String>,
    pub prediction_id: String,
    pub status: String,
    pub static_value: String,
    pub static_confidence: Confidence,
    pub static_verification_status: VerificationStatus,
    pub runtime_value: Option<String>,
    pub runtime_confidence: Option<Confidence>,
    pub runtime_verification_status: Option<VerificationStatus>,
    pub static_locations: Vec<SourceLocation>,
    pub runtime_locations: Vec<SourceLocation>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeCorrelationReport {
    pub schema_version: u32,
    pub sample_sha256: String,
    pub static_analysis_id: String,
    pub runtime_analysis_id: String,
    pub links: Vec<RuntimeCorrelationLink>,
    pub uncorrelated_runtime_observations: Vec<String>,
    pub missing_evidence: Vec<MissingEvidenceItem>,
    pub summary: RuntimeCorrelationSummary,
    pub non_conclusions: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeCorrelationSummary {
    pub prediction_count: usize,
    pub supported_count: usize,
    pub not_supported_in_trace_count: usize,
    pub discrepancy_count: usize,
    pub not_evaluated_count: usize,
    pub uncorrelated_runtime_event_count: usize,
}

pub fn adapt_gdb_report(
    bytes: &[u8],
    options: &RuntimeImportOptions,
) -> Result<EvidenceBundle, GemError> {
    if !is_valid_sha256_hex(&options.sample_sha256) {
        return Err(GemError::InvalidEvidence(format!(
            "invalid sample sha256 {:?}",
            options.sample_sha256
        )));
    }
    if !is_valid_evidence_id(&options.analysis_id) {
        return Err(GemError::InvalidEvidence(format!(
            "invalid analysis_id {:?}",
            options.analysis_id
        )));
    }
    let report: GdbReport = serde_json::from_slice(bytes).map_err(|error| {
        GemError::InvalidEvidence(format!("invalid GDB runtime report: {error}"))
    })?;
    if report.schema_version != GDB_RUNTIME_SCHEMA_VERSION {
        return Err(GemError::InvalidEvidence(format!(
            "unsupported GDB runtime schema version {}; supported version is {}",
            report.schema_version, GDB_RUNTIME_SCHEMA_VERSION
        )));
    }
    if report.debugger.name != "gdb" || report.debugger.version.trim().is_empty() {
        return Err(GemError::InvalidEvidence(
            "debugger name must be gdb and debugger version must be provided".to_string(),
        ));
    }
    if !report.session.user_initiated {
        return Err(GemError::InvalidEvidence(
            "runtime evidence import requires a user-initiated debugging session".to_string(),
        ));
    }
    if !is_valid_evidence_id(&report.session.session_id) {
        return Err(GemError::InvalidEvidence(
            "invalid GDB session_id".to_string(),
        ));
    }
    if let Some(started) = report.session.started_at_unix
        && started < 0
    {
        return Err(GemError::InvalidEvidence(
            "session.started_at_unix must be non-negative".to_string(),
        ));
    }
    if let Some(executable_sha256) = &report.session.process.executable_sha256
        && executable_sha256 != &options.sample_sha256
    {
        return Err(GemError::InvalidEvidence(
            "GDB process executable_sha256 does not match --sample".to_string(),
        ));
    }
    if report.events.len() > MAX_RUNTIME_EVENTS {
        return Err(GemError::InvalidEvidence(format!(
            "GDB report has {} events; maximum is {MAX_RUNTIME_EVENTS}",
            report.events.len()
        )));
    }

    let mut seen_ids = BTreeSet::new();
    let mut prior_sequence = None;
    for event in &report.events {
        if !is_valid_evidence_id(&event.event_id) || !seen_ids.insert(event.event_id.as_str()) {
            return Err(GemError::InvalidEvidence(format!(
                "invalid or duplicate runtime event ID {:?}",
                event.event_id
            )));
        }
        if prior_sequence.is_some_and(|prior| event.sequence <= prior) {
            return Err(GemError::InvalidEvidence(
                "runtime event sequence values must be strictly increasing in source order"
                    .to_string(),
            ));
        }
        prior_sequence = Some(event.sequence);
        if event.event_type.trim().is_empty() || event.value.trim().is_empty() {
            return Err(GemError::InvalidEvidence(format!(
                "runtime event {} requires event_type and value",
                event.event_id
            )));
        }
        if event.value.chars().count() > MAX_RUNTIME_EVENT_VALUE_LENGTH {
            return Err(GemError::InvalidEvidence(format!(
                "runtime event {} value exceeds {MAX_RUNTIME_EVENT_VALUE_LENGTH} characters",
                event.event_id
            )));
        }
        if let Some(prediction_id) = &event.prediction_id
            && !is_valid_evidence_id(prediction_id)
        {
            return Err(GemError::InvalidEvidence(format!(
                "invalid prediction_id {:?}",
                prediction_id
            )));
        }
        if event
            .address
            .as_deref()
            .is_some_and(|address| parse_address(address).is_none())
        {
            return Err(GemError::InvalidEvidence(format!(
                "runtime event {} has an invalid address",
                event.event_id
            )));
        }
        if event.prediction_id.is_some() && event.outcome.is_none() {
            return Err(GemError::InvalidEvidence(format!(
                "runtime event {} with prediction_id must include outcome",
                event.event_id
            )));
        }
        if let Some(outcome) = &event.outcome
            && !matches!(
                outcome.as_str(),
                "observed" | "not_observed" | "contradicts"
            )
        {
            return Err(GemError::InvalidEvidence(format!(
                "unsupported runtime correlation outcome {outcome:?}"
            )));
        }
    }

    let mut configuration = report.debugger.configuration;
    configuration.insert(
        "session_id".to_string(),
        Value::String(report.session.session_id.clone()),
    );
    configuration.insert("user_initiated".to_string(), Value::Bool(true));
    configuration.insert(
        "process".to_string(),
        json!({
            "pid": report.session.process.pid,
            "executable_sha256": report.session.process.executable_sha256,
            "target": report.session.process.target,
            "architecture": report.session.process.architecture,
        }),
    );
    configuration.insert(
        "runtime_adapter_schema_version".to_string(),
        Value::from(GDB_RUNTIME_SCHEMA_VERSION),
    );
    let analysis = AnalysisEntity {
        analysis_id: options.analysis_id.clone(),
        sample_sha256: options.sample_sha256.clone(),
        source: SourceProvenance {
            kind: SourceKind::Tool,
            name: "gdb".to_string(),
            version: Some(report.debugger.version),
            analyst: options.analyst.clone(),
            command_or_method: report.debugger.command,
            configuration,
        },
        created_at_unix: report.session.started_at_unix,
        notes: Some(
            "User-initiated GDB runtime evidence imported from a structured event record."
                .to_string(),
        ),
    };
    let observations = report.events.into_iter().enumerate().map(|(index, event)| {
        let mut attributes = BTreeMap::from([
            ("event_id".to_string(), Value::String(event.event_id.clone())),
            ("event_type".to_string(), Value::String(event.event_type)),
            ("sequence".to_string(), Value::from(event.sequence)),
        ]);
        if let Some(timestamp) = event.timestamp_ms {
            attributes.insert("timestamp_ms".to_string(), Value::from(timestamp));
        }
        if let Some(thread_id) = event.thread_id {
            attributes.insert("thread_id".to_string(), Value::String(thread_id));
        }
        if let Some(address) = &event.address {
            attributes.insert("raw_address".to_string(), Value::String(address.clone()));
        }
        if let Some(prediction_id) = event.prediction_id {
            attributes.insert("prediction_id".to_string(), Value::String(prediction_id));
        }
        if let Some(outcome) = event.outcome {
            attributes.insert("outcome".to_string(), Value::String(outcome));
        }
        let locations = if event.address.is_some() || event.function.is_some() {
            vec![SourceLocation {
                virtual_address: event.address.as_deref().and_then(parse_address),
                detail: Some("GDB runtime event location".to_string()),
                function: event.function,
                ..SourceLocation::default()
            }]
        } else {
            Vec::new()
        };
        ObservationEntity {
            observation_id: format!("gdb-event-{index:06}"),
            sample_sha256: Some(options.sample_sha256.clone()),
            observation_type: ObservationType::RuntimeEvent,
            custom_type: None,
            value: event.value.clone(),
            raw_value: Some(event.value),
            normalized_value: None,
            attributes,
            locations,
            confidence: Confidence::Medium,
            verification_status: VerificationStatus::Observed,
            limitations: vec![
                "Runtime event records only the imported user-collected evidence; it is not independently reproduced by GEM.".to_string(),
            ],
            provenance: Some(ObservationProvenance {
                raw_source_ref: Some(format!("gdb:event:{}", event.event_id)),
                note: Some(format!("source event index {index}; sequence {}", event.sequence)),
                ..ObservationProvenance::default()
            }),
        }
    }).collect();
    let bundle = EvidenceBundle {
        schema_version: EVIDENCE_SCHEMA_VERSION,
        analysis,
        sample: None,
        artifacts: Vec::new(),
        observations,
        relationships: Vec::new(),
    };
    bundle.validate()?;
    Ok(bundle)
}

pub fn correlate_runtime_evidence(
    sample_sha256: &str,
    static_analysis_id: &str,
    runtime_analysis_id: &str,
    static_observations: &[ComparableObservation],
    runtime_observations: &[ComparableObservation],
) -> Result<RuntimeCorrelationReport, GemError> {
    if !is_valid_sha256_hex(sample_sha256) {
        return Err(GemError::InvalidComparison(
            "invalid sample SHA-256".to_string(),
        ));
    }
    if !is_valid_evidence_id(static_analysis_id) || !is_valid_evidence_id(runtime_analysis_id) {
        return Err(GemError::InvalidComparison(
            "invalid analysis ID".to_string(),
        ));
    }
    let predictions: Vec<_> = static_observations
        .iter()
        .filter(|item| {
            item.analysis_id == static_analysis_id
                && item.observation.observation_type != ObservationType::RuntimeEvent
                && item
                    .observation
                    .attributes
                    .get("prediction_id")
                    .and_then(Value::as_str)
                    .is_some_and(is_valid_evidence_id)
        })
        .collect();
    let invalid_prediction_count = static_observations
        .iter()
        .filter(|item| {
            item.analysis_id == static_analysis_id
                && item.observation.observation_type != ObservationType::RuntimeEvent
                && item.observation.attributes.contains_key("prediction_id")
                && !item
                    .observation
                    .attributes
                    .get("prediction_id")
                    .and_then(Value::as_str)
                    .is_some_and(is_valid_evidence_id)
        })
        .count();
    let runtime_events: Vec<_> = runtime_observations
        .iter()
        .filter(|item| {
            item.analysis_id == runtime_analysis_id
                && item.observation.observation_type == ObservationType::RuntimeEvent
        })
        .collect();
    let runtime_event_count = runtime_events.len();
    let mut events_by_prediction: BTreeMap<String, Vec<&ComparableObservation>> = BTreeMap::new();
    let mut uncorrelated = Vec::new();
    for event in runtime_events {
        let Some(prediction_id) = event
            .observation
            .attributes
            .get("prediction_id")
            .and_then(Value::as_str)
            .filter(|prediction_id| is_valid_evidence_id(prediction_id))
        else {
            uncorrelated.push(event.observation.observation_id.clone());
            continue;
        };
        events_by_prediction
            .entry(prediction_id.to_string())
            .or_default()
            .push(event);
    }
    uncorrelated.sort();
    let mut links = Vec::new();
    let mut supported = 0;
    let mut not_supported = 0;
    let mut discrepancy = 0;
    let mut not_evaluated = 0;
    let mut matched_event_ids = BTreeSet::new();
    for prediction in &predictions {
        let prediction_id = prediction
            .observation
            .attributes
            .get("prediction_id")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let matches = events_by_prediction.get(prediction_id);
        if let Some(matches) = matches.filter(|events| !events.is_empty()) {
            for event in matches {
                matched_event_ids.insert(event.observation.observation_id.clone());
                let outcome = event
                    .observation
                    .attributes
                    .get("outcome")
                    .and_then(Value::as_str)
                    .unwrap_or("not_evaluated");
                let status = match outcome {
                    "observed" => {
                        supported += 1;
                        "supported"
                    }
                    "not_observed" => {
                        not_supported += 1;
                        "not_supported_in_trace"
                    }
                    "contradicts" => {
                        discrepancy += 1;
                        "discrepant"
                    }
                    _ => {
                        not_evaluated += 1;
                        "not_evaluated"
                    }
                };
                links.push(RuntimeCorrelationLink {
                    sample_sha256: sample_sha256.to_string(),
                    static_analysis_id: static_analysis_id.to_string(),
                    static_observation_id: prediction.observation.observation_id.clone(),
                    runtime_analysis_id: runtime_analysis_id.to_string(),
                    runtime_observation_id: Some(event.observation.observation_id.clone()),
                    prediction_id: prediction_id.to_string(),
                    status: status.to_string(),
                    static_value: prediction.observation.value.clone(),
                    static_confidence: prediction.observation.confidence,
                    static_verification_status: prediction.observation.verification_status,
                    runtime_value: Some(event.observation.value.clone()),
                    runtime_confidence: Some(event.observation.confidence),
                    runtime_verification_status: Some(event.observation.verification_status),
                    static_locations: prediction.observation.locations.clone(),
                    runtime_locations: event.observation.locations.clone(),
                });
            }
        } else {
            not_evaluated += 1;
            links.push(RuntimeCorrelationLink {
                sample_sha256: sample_sha256.to_string(),
                static_analysis_id: static_analysis_id.to_string(),
                static_observation_id: prediction.observation.observation_id.clone(),
                runtime_analysis_id: runtime_analysis_id.to_string(),
                runtime_observation_id: None,
                prediction_id: prediction_id.to_string(),
                status: "not_evaluated".to_string(),
                static_value: prediction.observation.value.clone(),
                static_confidence: prediction.observation.confidence,
                static_verification_status: prediction.observation.verification_status,
                runtime_value: None,
                runtime_confidence: None,
                runtime_verification_status: None,
                static_locations: prediction.observation.locations.clone(),
                runtime_locations: Vec::new(),
            });
        }
    }
    let mut unmatched_runtime: Vec<String> = events_by_prediction
        .values()
        .flatten()
        .filter(|event| !matched_event_ids.contains(&event.observation.observation_id))
        .map(|event| event.observation.observation_id.clone())
        .collect();
    unmatched_runtime.extend(uncorrelated.iter().cloned());
    unmatched_runtime.sort();
    unmatched_runtime.dedup();
    links.sort_by(|left, right| {
        left.prediction_id
            .cmp(&right.prediction_id)
            .then_with(|| left.static_observation_id.cmp(&right.static_observation_id))
            .then_with(|| {
                left.runtime_observation_id
                    .cmp(&right.runtime_observation_id)
            })
    });
    let mut missing_evidence = Vec::new();
    if predictions.is_empty() {
        missing_evidence.push(MissingEvidenceItem {
            sample_sha256: Some(sample_sha256.to_string()),
            category: "runtime_correlation".to_string(),
            code: "static_predictions_unavailable".to_string(),
            detail: "Static observations with prediction_id attributes were not found in the selected analysis.".to_string(),
        });
    }
    if invalid_prediction_count > 0 {
        missing_evidence.push(MissingEvidenceItem {
            sample_sha256: Some(sample_sha256.to_string()),
            category: "runtime_correlation".to_string(),
            code: "invalid_static_prediction_ids".to_string(),
            detail: format!("{invalid_prediction_count} static observation(s) have missing or invalid prediction_id values."),
        });
    }
    if runtime_event_count == 0 {
        missing_evidence.push(MissingEvidenceItem {
            sample_sha256: Some(sample_sha256.to_string()),
            category: "runtime_correlation".to_string(),
            code: "runtime_events_unavailable".to_string(),
            detail: "The selected GDB analysis contains no runtime event observations.".to_string(),
        });
    }
    if !unmatched_runtime.is_empty() {
        missing_evidence.push(MissingEvidenceItem {
            sample_sha256: Some(sample_sha256.to_string()),
            category: "runtime_correlation".to_string(),
            code: "runtime_events_unmatched".to_string(),
            detail: format!(
                "{} runtime event(s) have no matching static prediction ID.",
                unmatched_runtime.len()
            ),
        });
    }
    Ok(RuntimeCorrelationReport {
        schema_version: RUNTIME_CORRELATION_SCHEMA_VERSION,
        sample_sha256: sample_sha256.to_string(),
        static_analysis_id: static_analysis_id.to_string(),
        runtime_analysis_id: runtime_analysis_id.to_string(),
        summary: RuntimeCorrelationSummary {
            prediction_count: predictions.len(),
            supported_count: supported,
            not_supported_in_trace_count: not_supported,
            discrepancy_count: discrepancy,
            not_evaluated_count: not_evaluated,
            uncorrelated_runtime_event_count: unmatched_runtime.len(),
        },
        links,
        uncorrelated_runtime_observations: unmatched_runtime,
        missing_evidence,
        non_conclusions: vec![
            "A missing event means the selected trace did not evaluate the prediction; it does not establish that the behavior is impossible.".to_string(),
            "Correlation keys and outcomes are evidence labels. GEM does not launch GDB, execute a sample, or independently validate debugger output.".to_string(),
        ],
    })
}

fn parse_address(value: &str) -> Option<u64> {
    let trimmed = value.trim();
    if let Some(hex) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        u64::from_str_radix(hex, 16).ok()
    } else {
        trimmed.parse().ok()
    }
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

    const SAMPLE: &str = "9605f10af2e9cd4f56aaac5903c50c465928fcd9fd3d659a05e78efddbf66afa";

    #[test]
    fn adapts_user_collected_gdb_events_with_order_and_provenance() {
        let bundle = adapt_gdb_report(
            include_bytes!("../../../fixtures/runtime/gdb-events-v1.json"),
            &RuntimeImportOptions {
                sample_sha256: SAMPLE.to_string(),
                analysis_id: "gdb-runtime-test".to_string(),
                analyst: Some("test-analyst".to_string()),
            },
        )
        .expect("runtime bundle");
        assert_eq!(bundle.analysis.source.name, "gdb");
        assert_eq!(bundle.analysis.source.version.as_deref(), Some("15.1"));
        assert_eq!(bundle.observations.len(), 4);
        assert_eq!(bundle.observations[1].attributes["sequence"], 2);
        assert_eq!(
            bundle.observations[0].locations[0].virtual_address,
            Some(0x401020)
        );
        assert_eq!(bundle.observations[0].attributes["raw_address"], "0x401020");
        assert_eq!(
            bundle.observations[0].attributes["prediction_id"],
            "pred-open-config"
        );
    }

    #[test]
    fn rejects_out_of_order_events_and_invalid_addresses() {
        let fixture = include_str!("../../../fixtures/runtime/gdb-events-v1.json");
        let out_of_order = fixture.replace("\"sequence\": 2", "\"sequence\": 1");
        let options = RuntimeImportOptions {
            sample_sha256: SAMPLE.to_string(),
            analysis_id: "gdb-runtime-invalid".to_string(),
            analyst: None,
        };
        assert!(adapt_gdb_report(out_of_order.as_bytes(), &options).is_err());
        let invalid_address = fixture.replace("0x401020", "not-an-address");
        assert!(adapt_gdb_report(invalid_address.as_bytes(), &options).is_err());
    }
}
