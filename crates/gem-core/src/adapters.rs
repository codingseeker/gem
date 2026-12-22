use std::collections::BTreeMap;

use serde_json::{Map, Value, json};

use crate::error::GemError;
use crate::evidence::{
    AnalysisEntity, Confidence, EVIDENCE_SCHEMA_VERSION, EvidenceBundle, ObservationEntity,
    ObservationProvenance, ObservationType, SourceKind, SourceLocation, SourceProvenance,
    VerificationStatus, is_valid_evidence_id, is_valid_sha256_hex, parse_evidence_json,
};

pub const ADAPTER_SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdapterKind {
    Yara,
    Capa,
    Ghidra,
    Floss,
}

impl AdapterKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Yara => "yara",
            Self::Capa => "capa",
            Self::Ghidra => "ghidra",
            Self::Floss => "floss",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdapterOptions {
    pub sample_sha256: String,
    pub analysis_id: String,
    pub analyst: Option<String>,
    pub tool_version_override: Option<String>,
}

pub fn adapt_tool_report(
    kind: AdapterKind,
    bytes: &[u8],
    options: &AdapterOptions,
) -> Result<EvidenceBundle, GemError> {
    validate_options(options)?;
    match kind {
        AdapterKind::Yara => adapt_yara_report(bytes, options),
        AdapterKind::Capa => adapt_capa_report(bytes, options),
        AdapterKind::Ghidra => adapt_ghidra_bundle(bytes, options),
        AdapterKind::Floss => adapt_floss_report(bytes, options),
    }
}

fn validate_options(options: &AdapterOptions) -> Result<(), GemError> {
    if !is_valid_sha256_hex(&options.sample_sha256) {
        return Err(GemError::InvalidEvidence(format!(
            "adapter sample SHA-256 {:?} is invalid",
            options.sample_sha256
        )));
    }
    if !is_valid_evidence_id(&options.analysis_id) {
        return Err(GemError::InvalidEvidence(format!(
            "adapter analysis ID {:?} is invalid",
            options.analysis_id
        )));
    }
    if let Some(analyst) = &options.analyst
        && analyst.trim().is_empty()
    {
        return Err(GemError::InvalidEvidence(
            "adapter analyst must not be empty when provided".to_string(),
        ));
    }
    if let Some(version) = &options.tool_version_override
        && version.trim().is_empty()
    {
        return Err(GemError::InvalidEvidence(
            "tool version override must not be empty when provided".to_string(),
        ));
    }
    Ok(())
}

fn parse_root(bytes: &[u8], context: &str) -> Result<Value, GemError> {
    let value: Value = serde_json::from_slice(bytes).map_err(|error| {
        GemError::InvalidEvidence(format!("invalid {context} JSON syntax: {error}"))
    })?;
    if !value.is_object() {
        return Err(GemError::InvalidEvidence(format!(
            "{context} report root must be a JSON object"
        )));
    }
    Ok(value)
}

fn object<'a>(value: &'a Value, context: &str) -> Result<&'a Map<String, Value>, GemError> {
    value
        .as_object()
        .ok_or_else(|| GemError::InvalidEvidence(format!("{context} must be a JSON object")))
}

fn array<'a>(value: &'a Value, context: &str) -> Result<&'a Vec<Value>, GemError> {
    value
        .as_array()
        .ok_or_else(|| GemError::InvalidEvidence(format!("{context} must be a JSON array")))
}

fn string<'a>(value: &'a Value, context: &str) -> Result<&'a str, GemError> {
    value
        .as_str()
        .filter(|text| !text.trim().is_empty())
        .ok_or_else(|| GemError::InvalidEvidence(format!("{context} must be a non-empty string")))
}

fn required<'a>(value: &'a Value, key: &str, context: &str) -> Result<&'a Value, GemError> {
    value
        .get(key)
        .ok_or_else(|| GemError::InvalidEvidence(format!("{context} is missing {key:?}")))
}

fn parse_version(value: &str, tool: &str) -> Result<(u32, u32), GemError> {
    let normalized = value.trim().strip_prefix('v').unwrap_or(value.trim());
    let mut fields = normalized.split(['.', '-', '+']);
    let major = fields
        .next()
        .and_then(|field| field.parse::<u32>().ok())
        .ok_or_else(|| GemError::InvalidEvidence(format!("invalid {tool} version {value:?}")))?;
    let minor = fields
        .next()
        .and_then(|field| field.parse::<u32>().ok())
        .ok_or_else(|| GemError::InvalidEvidence(format!("invalid {tool} version {value:?}")))?;
    Ok((major, minor))
}

fn json_version(value: &Value, tool: &str) -> Result<String, GemError> {
    let version = string(value, &format!("{tool} tool version"))?.to_string();
    parse_version(&version, tool)?;
    Ok(version)
}

fn reject_unsupported_version(tool: &str, version: &str, supported: &str) -> GemError {
    GemError::UnsupportedToolVersion {
        tool: tool.to_string(),
        found: version.to_string(),
        supported: supported.to_string(),
    }
}

fn optional_sample_sha(root: &Value, expected: &str, path: &[&str]) -> Result<(), GemError> {
    let mut current = root;
    for key in path {
        let Some(next) = current.get(*key) else {
            return Ok(());
        };
        current = next;
    }
    let found = string(current, "report sample SHA-256")?;
    if found != expected {
        return Err(GemError::InvalidEvidence(format!(
            "report sample SHA-256 {found:?} does not match requested sample {expected:?}"
        )));
    }
    Ok(())
}

fn build_bundle(
    options: &AdapterOptions,
    tool: &str,
    version: &str,
    method: &str,
    configuration: BTreeMap<String, Value>,
    observations: Vec<ObservationEntity>,
) -> EvidenceBundle {
    EvidenceBundle {
        schema_version: EVIDENCE_SCHEMA_VERSION,
        analysis: AnalysisEntity {
            analysis_id: options.analysis_id.clone(),
            sample_sha256: options.sample_sha256.clone(),
            source: SourceProvenance {
                kind: SourceKind::Tool,
                name: tool.to_string(),
                version: Some(version.to_string()),
                analyst: options.analyst.clone(),
                command_or_method: Some(method.to_string()),
                configuration,
            },
            created_at_unix: None,
            notes: None,
        },
        sample: None,
        artifacts: Vec::new(),
        observations,
        relationships: Vec::new(),
    }
}

fn adapt_yara_report(bytes: &[u8], options: &AdapterOptions) -> Result<EvidenceBundle, GemError> {
    match parse_root(bytes, "YARA adapter") {
        Ok(root) => adapt_yara_json(root, options),
        Err(_) => adapt_yara_text(bytes, options),
    }
}

fn adapt_yara_json(root: Value, options: &AdapterOptions) -> Result<EvidenceBundle, GemError> {
    let version = options
        .tool_version_override
        .as_deref()
        .map(str::to_string)
        .or_else(|| {
            root.get("tool_version")
                .and_then(Value::as_str)
                .map(str::to_string)
        })
        .or_else(|| {
            root.get("version")
                .and_then(Value::as_str)
                .map(str::to_string)
        })
        .unwrap_or_else(|| "unknown".to_string());
    // Accept envelope format when present; otherwise tolerate yara-x/generic JSON.
    let looks_like_envelope = root.get("adapter").is_some()
        || root.get("adapter_schema_version").is_some()
        || (root.get("schema_version").is_some() && root.get("tool").is_some());
    if looks_like_envelope {
        check_adapter_envelope(&root, "yara")?;
        if version != "unknown" {
            if let Ok((major, minor)) = parse_version(&version, "YARA") {
                if major != 4 || minor < 3 {
                    return Err(reject_unsupported_version(
                        "YARA",
                        &version,
                        "4.3.x through 4.x (yara-python structured match API)",
                    ));
                }
            }
        }
    }
    optional_sample_sha(&root, &options.sample_sha256, &["sample_sha256"])?;
    optional_sample_sha(&root, &options.sample_sha256, &["scanned_file", "sha256"])?;

    let matches_value = required(&root, "matches", "YARA adapter")?;
    let matches = array(matches_value, "YARA matches")?;
    let mut observations = Vec::new();
    for (match_index, match_value) in matches.iter().enumerate() {
        let context = format!("YARA match {match_index}");
        let rule = string(required(match_value, "rule", &context)?, "YARA rule")?;
        let namespace = match_value
            .get("namespace")
            .map(|value| string(value, "YARA namespace"))
            .transpose()?
            .unwrap_or("default");
        let tags = parse_string_array(match_value.get("tags"), "YARA tags")?;
        let metadata = match_value
            .get("meta")
            .cloned()
            .unwrap_or_else(|| json!({}));
        if !metadata.is_object() {
            return Err(GemError::InvalidEvidence(format!(
                "{context} meta must be a JSON object"
            )));
        }
        let mut locations = Vec::new();
        let mut string_matches = Vec::new();
        if let Some(strings_value) = match_value.get("strings") {
            for (string_index, string_value) in array(strings_value, &format!("{context} strings"))?
                .iter()
                .enumerate()
            {
                let string_context = format!("{context} string {string_index}");
                let identifier = string(
                    required(string_value, "identifier", &string_context)?,
                    "YARA string identifier",
                )?;
                let instances = array(
                    required(string_value, "instances", &string_context)?,
                    "YARA string instances",
                )?;
                for instance in instances {
                    let offset = required(instance, "offset", "YARA string instance")?
                        .as_u64()
                        .ok_or_else(|| {
                            GemError::InvalidEvidence(
                                "YARA string offset must be an unsigned integer".to_string(),
                            )
                        })?;
                    let length = required(instance, "length", "YARA string instance")?
                        .as_u64()
                        .ok_or_else(|| {
                            GemError::InvalidEvidence(
                                "YARA string length must be an unsigned integer".to_string(),
                            )
                        })?;
                    locations.push(SourceLocation {
                        file_offset: Some(offset),
                        size: Some(length),
                        detail: Some(format!("YARA string {identifier}")),
                        ..SourceLocation::default()
                    });
                    string_matches.push(json!({
                        "identifier": identifier,
                        "offset": offset,
                        "length": length,
                        "xor_key": instance.get("xor_key").cloned().unwrap_or(Value::Null),
                    }));
                }
            }
        }
        if locations.is_empty() {
            locations.push(SourceLocation {
                detail: Some(format!(
                    "YARA rule {namespace}:{rule} matched; no string offsets were reported"
                )),
                ..SourceLocation::default()
            });
        }
        let mut attributes = BTreeMap::new();
        attributes.insert(
            "namespace".to_string(),
            Value::String(namespace.to_string()),
        );
        attributes.insert("tags".to_string(), json!(tags));
        attributes.insert("rule_metadata".to_string(), metadata);
        attributes.insert("matched_strings".to_string(), json!(string_matches));
        observations.push(ObservationEntity {
            observation_id: format!("yara-match-{match_index:06}"),
            sample_sha256: Some(options.sample_sha256.clone()),
            observation_type: ObservationType::RuleMatch,
            custom_type: None,
            value: rule.to_string(),
            raw_value: Some(format!("{namespace}:{rule}")),
            normalized_value: Some(format!("{namespace}:{rule}").to_ascii_lowercase()),
            attributes,
            locations,
            confidence: Confidence::High,
            verification_status: VerificationStatus::Observed,
            limitations: vec![
                "YARA rule match is an observation from the recorded rule set and configuration; it does not establish maliciousness.".to_string(),
            ],
            provenance: Some(ObservationProvenance {
                rule_id: Some(format!("{namespace}:{rule}")),
                rule_name: Some(rule.to_string()),
                raw_source_ref: Some(format!("yara:{namespace}:{rule}")),
                note: None,
            }),
        });
    }

    let mut configuration = BTreeMap::new();
    configuration.insert(
        "adapter_schema_version".to_string(),
        Value::from(ADAPTER_SCHEMA_VERSION),
    );
    let report_kind = if root.get("adapter").and_then(Value::as_str) == Some("yara-x") {
        "yara_x_json"
    } else {
        "yara_json"
    };
    configuration.insert(
        "report_kind".to_string(),
        Value::String(report_kind.to_string()),
    );
    let method = if report_kind == "yara_x_json" {
        "imported yara-x JSON output"
    } else {
        "imported yara structured JSON"
    };
    let bundle = build_bundle(
        options,
        "yara",
        &version,
        method,
        configuration,
        observations,
    );
    bundle.validate()?;
    Ok(bundle)
}

fn adapt_yara_text(bytes: &[u8], options: &AdapterOptions) -> Result<EvidenceBundle, GemError> {
    let text = std::str::from_utf8(bytes).map_err(|error| {
        GemError::InvalidEvidence(format!("YARA text output is not UTF-8: {error}"))
    })?;
    let mut observations: Vec<ObservationEntity> = Vec::new();
    let mut current_rule: Option<String> = None;
    let mut current_namespace = "default".to_string();
    let mut current_tags: Vec<String> = Vec::new();
    let mut current_locations: Vec<SourceLocation> = Vec::new();
    let mut current_strings: Vec<Value> = Vec::new();
    let mut diagnostics: Vec<String> = Vec::new();
    let max_lines = 100_000usize;
    let mut line_count = 0usize;

    let flush = |observations: &mut Vec<ObservationEntity>,
                 rule: &str,
                 namespace: &str,
                 tags: &[String],
                 locations: &mut Vec<SourceLocation>,
                 string_matches: &mut Vec<Value>,
                 options: &AdapterOptions| {
        let obs_index = observations.len();
        let locs = if locations.is_empty() {
            vec![SourceLocation {
                detail: Some(format!(
                    "YARA rule {namespace}:{rule} matched; no string offsets were reported"
                )),
                ..SourceLocation::default()
            }]
        } else {
            std::mem::take(locations)
        };
        let matched_strings = std::mem::take(string_matches);
        let mut attributes = BTreeMap::new();
        attributes.insert(
            "namespace".to_string(),
            Value::String(namespace.to_string()),
        );
        attributes.insert("tags".to_string(), json!(tags));
        attributes.insert("rule_metadata".to_string(), json!({}));
        attributes.insert("matched_strings".to_string(), json!(matched_strings));
        observations.push(ObservationEntity {
            observation_id: format!("yara-match-{obs_index:06}"),
            sample_sha256: Some(options.sample_sha256.clone()),
            observation_type: ObservationType::RuleMatch,
            custom_type: None,
            value: rule.to_string(),
            raw_value: Some(format!("{namespace}:{rule}")),
            normalized_value: Some(format!("{namespace}:{rule}").to_ascii_lowercase()),
            attributes,
            locations: locs,
            confidence: Confidence::High,
            verification_status: VerificationStatus::Observed,
            limitations: vec![
                "YARA rule match is an observation from yara -s -m style text output; it does not establish maliciousness.".to_string(),
            ],
            provenance: Some(ObservationProvenance {
                rule_id: Some(format!("{namespace}:{rule}")),
                rule_name: Some(rule.to_string()),
                raw_source_ref: Some(format!("yara:{namespace}:{rule}")),
                note: None,
            }),
        });
    };

    for line in text.lines() {
        line_count += 1;
        if line_count > max_lines {
            diagnostics.push(format!("truncated after {max_lines} lines"));
            break;
        }
        let trimmed = line.trim_end();
        if trimmed.is_empty() {
            continue;
        }
        // String match line: 0xOFFSET:$identifier: ...
        if let Some(rest) = trimmed.strip_prefix("0x") {
            let mut parts = rest.splitn(3, ':');
            let offset_hex = parts.next().unwrap_or("");
            let identifier = parts.next().unwrap_or("");
            if !offset_hex.is_empty() && identifier.starts_with('$') {
                if let Ok(offset) = u64::from_str_radix(offset_hex, 16) {
                    let detail = format!("YARA string {identifier}");
                    current_locations.push(SourceLocation {
                        file_offset: Some(offset),
                        detail: Some(detail),
                        ..SourceLocation::default()
                    });
                    current_strings.push(json!({
                        "identifier": identifier,
                        "offset": offset,
                        "length": null,
                        "matched_data_preview": parts.next().unwrap_or("").chars().take(128).collect::<String>(),
                    }));
                    continue;
                }
            }
        }
        // Rule line: RULE_NAME [tag,...] FILEPATH  (yara -s -m)
        let parts: Vec<&str> = trimmed.split_whitespace().collect();
        let Some(&rule_name) = parts.first() else {
            continue;
        };
        let is_identifier = !rule_name.is_empty()
            && rule_name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.' || c == '-');
        if !is_identifier || rule_name.starts_with("0x") {
            diagnostics.push(format!(
                "unparsed line {}: {}",
                line_count,
                trimmed.chars().take(120).collect::<String>()
            ));
            continue;
        }
        if let Some(prev) = current_rule.take() {
            flush(
                &mut observations,
                &prev,
                &current_namespace,
                &current_tags,
                &mut current_locations,
                &mut current_strings,
                options,
            );
        }
        current_namespace = "default".to_string();
        current_tags.clear();
        // tags in brackets: [tag1,tag2]
        if parts.len() > 1 {
            if let Some(tag_token) = parts.get(1) {
                if tag_token.starts_with('[') && tag_token.ends_with(']') {
                    let inner = tag_token.trim_start_matches('[').trim_end_matches(']');
                    if !inner.is_empty() {
                        current_tags = inner
                            .split(',')
                            .map(|t| t.trim().to_string())
                            .filter(|t| !t.is_empty())
                            .collect();
                    }
                }
            }
        }
        current_rule = Some(rule_name.to_string());
    }
    if let Some(prev) = current_rule.take() {
        flush(
            &mut observations,
            &prev,
            &current_namespace,
            &current_tags,
            &mut current_locations,
            &mut current_strings,
            options,
        );
    }
    if observations.is_empty() && !diagnostics.is_empty() {
        return Err(GemError::InvalidEvidence(format!(
            "YARA text output could not be parsed (no rule matches found): {}",
            diagnostics
                .first()
                .cloned()
                .unwrap_or_else(|| "unknown parse error".to_string())
        )));
    }

    let mut configuration = BTreeMap::new();
    configuration.insert(
        "adapter_schema_version".to_string(),
        Value::from(ADAPTER_SCHEMA_VERSION),
    );
    configuration.insert(
        "report_kind".to_string(),
        Value::String("yara_text_sm".to_string()),
    );
    if !diagnostics.is_empty() {
        configuration.insert("parse_diagnostics".to_string(), json!(diagnostics));
    }
    let version = options
        .tool_version_override
        .clone()
        .unwrap_or_else(|| "unknown".to_string());
    let bundle = build_bundle(
        options,
        "yara",
        &version,
        "imported yara -s -m text output",
        configuration,
        observations,
    );
    bundle.validate()?;
    Ok(bundle)
}

fn adapt_capa_report(bytes: &[u8], options: &AdapterOptions) -> Result<EvidenceBundle, GemError> {
    let root = parse_root(bytes, "capa")?;
    let meta = required(&root, "meta", "capa report")?;
    let version = json_version(required(meta, "version", "capa meta")?, "capa")?;
    let (major, _) = parse_version(&version, "capa")?;
    if !(7..=10).contains(&major) {
        return Err(reject_unsupported_version(
            "capa",
            &version,
            "7.x through 10.x static JSON result documents",
        ));
    }
    if options
        .tool_version_override
        .as_deref()
        .is_some_and(|override_version| override_version != version)
    {
        return Err(GemError::InvalidEvidence(format!(
            "--tool-version does not match capa report version {version}"
        )));
    }
    if meta.get("flavor").and_then(Value::as_str) != Some("static") {
        return Err(GemError::InvalidEvidence(
            "only static capa result documents are supported".to_string(),
        ));
    }
    optional_sample_sha(&root, &options.sample_sha256, &["meta", "sample", "sha256"])?;
    let rules = object(required(&root, "rules", "capa report")?, "capa rules")?;
    let mut observations = Vec::new();
    let mut index = 0usize;
    for (rule_id, rule_value) in rules {
        let rule_context = format!("capa rule {rule_id:?}");
        let rule_meta = rule_value.get("meta").cloned().unwrap_or_else(|| json!({}));
        if !rule_meta.is_object() {
            return Err(GemError::InvalidEvidence(format!(
                "{rule_context} meta must be a JSON object"
            )));
        }
        let name = rule_meta
            .get("name")
            .and_then(Value::as_str)
            .filter(|name| !name.trim().is_empty())
            .unwrap_or(rule_id);
        let source = rule_value
            .get("source")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let source_sha256 = crate::hash::sha256_hex(source.as_bytes());
        let matches = array(
            required(rule_value, "matches", &rule_context)?,
            "capa rule matches",
        )?;
        let evidence = CapaRuleEvidence {
            index,
            rule_id,
            name,
            metadata: &rule_meta,
            source_sha256: &source_sha256,
        };
        if matches.is_empty() {
            observations.push(capa_observation(options, &evidence, None, None));
            index += 1;
            continue;
        }
        for rule_match in matches {
            let pair = array(rule_match, "capa match pair")?;
            let [address, matched] = pair.as_slice() else {
                return Err(GemError::InvalidEvidence(format!(
                    "{rule_context} match entries must be [address, match] pairs"
                )));
            };
            let location = capa_location(address)?;
            observations.push(capa_observation(
                options,
                &evidence,
                Some(location),
                Some(matched.clone()),
            ));
            index += 1;
        }
    }
    if observations.len() > crate::evidence::MAX_EVIDENCE_OBSERVATIONS {
        return Err(GemError::InvalidEvidence(format!(
            "capa result produced {} observations, exceeding maximum {}",
            observations.len(),
            crate::evidence::MAX_EVIDENCE_OBSERVATIONS
        )));
    }

    let mut configuration = BTreeMap::new();
    configuration.insert(
        "adapter_schema_version".to_string(),
        Value::from(ADAPTER_SCHEMA_VERSION),
    );
    configuration.insert("capa_report_metadata".to_string(), meta.clone());
    let bundle = build_bundle(
        options,
        "capa",
        &version,
        "imported capa static JSON result document",
        configuration,
        observations,
    );
    bundle.validate()?;
    Ok(bundle)
}

struct CapaRuleEvidence<'a> {
    index: usize,
    rule_id: &'a str,
    name: &'a str,
    metadata: &'a Value,
    source_sha256: &'a str,
}

fn capa_observation(
    options: &AdapterOptions,
    evidence: &CapaRuleEvidence<'_>,
    location: Option<SourceLocation>,
    rule_match: Option<Value>,
) -> ObservationEntity {
    let mut attributes = BTreeMap::new();
    attributes.insert(
        "rule_id".to_string(),
        Value::String(evidence.rule_id.to_string()),
    );
    attributes.insert("rule_metadata".to_string(), evidence.metadata.clone());
    attributes.insert(
        "rule_source_sha256".to_string(),
        Value::String(evidence.source_sha256.to_string()),
    );
    if let Some(rule_match) = rule_match {
        attributes.insert("match".to_string(), rule_match);
    }
    ObservationEntity {
        observation_id: format!("capa-capability-{:06}", evidence.index),
        sample_sha256: Some(options.sample_sha256.clone()),
        observation_type: ObservationType::Capability,
        custom_type: None,
        value: evidence.name.to_string(),
        raw_value: Some(evidence.rule_id.to_string()),
        normalized_value: Some(evidence.name.to_ascii_lowercase()),
        attributes,
        locations: vec![location.unwrap_or_else(|| SourceLocation {
            detail: Some(format!("capa matched rule {}; no location was reported", evidence.rule_id)),
            ..SourceLocation::default()
        })],
        confidence: Confidence::High,
        verification_status: VerificationStatus::Observed,
        limitations: vec![
            "capa capability match reflects the recorded rule set and extractor; inspect rule provenance and match locations.".to_string(),
        ],
        provenance: Some(ObservationProvenance {
            rule_id: Some(evidence.rule_id.to_string()),
            rule_name: Some(evidence.name.to_string()),
            raw_source_ref: Some(format!("sha256:{}", evidence.source_sha256)),
            note: None,
        }),
    }
}

fn capa_location(address: &Value) -> Result<SourceLocation, GemError> {
    if let Some(number) = address.as_u64() {
        return Ok(SourceLocation {
            virtual_address: Some(number),
            detail: Some("capa match address".to_string()),
            ..SourceLocation::default()
        });
    }
    let object = object(address, "capa match address")?;
    for (key, field) in [
        ("absolute", "virtual_address"),
        ("virtual_address", "virtual_address"),
        ("file", "file_offset"),
        ("file_offset", "file_offset"),
        ("relative", "rva"),
        ("rva", "rva"),
    ] {
        if let Some(value) = object.get(key) {
            let number = parse_address_value(value)?;
            let mut location = SourceLocation {
                detail: Some(format!("capa {key} match address")),
                ..SourceLocation::default()
            };
            match field {
                "virtual_address" => location.virtual_address = Some(number),
                "file_offset" => location.file_offset = Some(number),
                "rva" => location.rva = Some(number),
                _ => {}
            }
            return Ok(location);
        }
    }
    Err(GemError::InvalidEvidence(
        "unsupported capa address representation".to_string(),
    ))
}

fn parse_address_value(value: &Value) -> Result<u64, GemError> {
    if let Some(number) = value.as_u64() {
        return Ok(number);
    }
    let text = string(value, "capa address value")?;
    let (radix, digits) = text
        .strip_prefix("0x")
        .map(|rest| (16, rest))
        .unwrap_or((10, text));
    u64::from_str_radix(digits, radix)
        .map_err(|_| GemError::InvalidEvidence(format!("invalid capa address {text:?}")))
}

fn adapt_ghidra_bundle(bytes: &[u8], options: &AdapterOptions) -> Result<EvidenceBundle, GemError> {
    let bundle = parse_evidence_json(bytes)?;
    if bundle.analysis.source.kind != SourceKind::Tool
        || !bundle.analysis.source.name.eq_ignore_ascii_case("ghidra")
    {
        return Err(GemError::InvalidEvidence(
            "Ghidra input must be a GEM evidence bundle with source kind tool and source name ghidra".to_string(),
        ));
    }
    if bundle.analysis.sample_sha256 != options.sample_sha256 {
        return Err(GemError::InvalidEvidence(format!(
            "Ghidra bundle sample SHA-256 {:?} does not match requested sample {:?}",
            bundle.analysis.sample_sha256, options.sample_sha256
        )));
    }
    if bundle.analysis.analysis_id != options.analysis_id {
        return Err(GemError::InvalidEvidence(format!(
            "Ghidra bundle analysis ID {:?} does not match requested analysis ID {:?}",
            bundle.analysis.analysis_id, options.analysis_id
        )));
    }
    if bundle
        .analysis
        .source
        .configuration
        .get("adapter")
        .and_then(Value::as_str)
        != Some("gem-ghidra-export-v1")
    {
        return Err(GemError::InvalidEvidence(
            "Ghidra bundle is missing adapter marker gem-ghidra-export-v1".to_string(),
        ));
    }
    if bundle
        .analysis
        .source
        .version
        .as_deref()
        .is_none_or(|version| version.trim().is_empty())
    {
        return Err(GemError::InvalidEvidence(
            "Ghidra bundle must preserve a non-empty tool version".to_string(),
        ));
    }
    if let Some(version_override) = &options.tool_version_override {
        if bundle.analysis.source.version.as_deref() != Some(version_override.as_str()) {
            return Err(GemError::InvalidEvidence(format!(
                "--tool-version does not match Ghidra bundle version {:?}",
                bundle.analysis.source.version
            )));
        }
    }
    bundle.validate()?;
    Ok(bundle)
}

fn adapt_floss_report(bytes: &[u8], options: &AdapterOptions) -> Result<EvidenceBundle, GemError> {
    let root = parse_root(bytes, "FLOSS")?;
    let version = options
        .tool_version_override
        .as_deref()
        .map(str::to_string)
        .or_else(|| {
            root.get("metadata")
                .and_then(|m| m.get("version"))
                .and_then(Value::as_str)
                .map(str::to_string)
        })
        .unwrap_or_else(|| "unknown".to_string());
    // Basic schema sanity: expect "strings" object or known FLOSS keys.
    let strings_obj = root
        .get("strings")
        .and_then(Value::as_object)
        .cloned()
        .or_else(|| {
            // Some FLOSS outputs place categories at top-level.
            let mut map = Map::new();
            for key in [
                "static_strings",
                "stack_strings",
                "tight_strings",
                "decoded_strings",
            ] {
                if let Some(v) = root.get(key) {
                    map.insert(key.to_string(), v.clone());
                }
            }
            if map.is_empty() { None } else { Some(map) }
        })
        .ok_or_else(|| {
            GemError::InvalidEvidence(
                "FLOSS report missing 'strings' object or string categories".to_string(),
            )
        })?;

    let mut observations = Vec::new();
    let mut total = 0usize;
    let max_total = 50_000usize;
    let categories = [
        ("static_strings", "static"),
        ("stack_strings", "stack"),
        ("tight_strings", "tight"),
        ("decoded_strings", "decoded"),
    ];
    for (key, method) in categories {
        let Some(value) = strings_obj.get(key) else {
            continue;
        };
        let items = array(value, &format!("FLOSS {key}"))?;
        for item in items.iter() {
            if total >= max_total {
                break;
            }
            let (text, offset, encoding, score) = if let Some(obj) = item.as_object() {
                let text = obj
                    .get("string")
                    .and_then(Value::as_str)
                    .or_else(|| obj.get("s").and_then(Value::as_str))
                    .unwrap_or_default()
                    .to_string();
                let offset = obj
                    .get("offset")
                    .and_then(Value::as_u64)
                    .or_else(|| obj.get("va").and_then(Value::as_u64));
                let encoding = obj
                    .get("encoding")
                    .and_then(Value::as_str)
                    .map(str::to_string);
                let score = obj.get("score").cloned();
                (text, offset, encoding, score)
            } else if let Some(s) = item.as_str() {
                (s.to_string(), None, None, None)
            } else {
                continue;
            };
            if text.is_empty() {
                continue;
            }
            let mut attributes = BTreeMap::new();
            attributes.insert(
                "extraction_method".to_string(),
                Value::String(method.to_string()),
            );
            attributes.insert("floss_category".to_string(), Value::String(key.to_string()));
            if let Some(enc) = encoding {
                attributes.insert("encoding".to_string(), Value::String(enc));
            }
            if let Some(sc) = score {
                attributes.insert("score".to_string(), sc);
            }
            let mut locations = Vec::new();
            if let Some(off) = offset {
                locations.push(SourceLocation {
                    file_offset: Some(off),
                    detail: Some(format!("FLOSS {method} string")),
                    ..SourceLocation::default()
                });
            }
            observations.push(ObservationEntity {
                observation_id: format!("floss-{total:06}"),
                sample_sha256: Some(options.sample_sha256.clone()),
                observation_type: ObservationType::String,
                custom_type: None,
                value: text.clone(),
                raw_value: Some(text.clone()),
                normalized_value: Some(text.to_ascii_lowercase()),
                attributes,
                locations,
                confidence: Confidence::Medium,
                verification_status: VerificationStatus::Observed,
                limitations: vec!["FLOSS-extracted string is an observation from the recorded FLOSS output; it does not establish runtime behavior or maliciousness.".to_string()],
                provenance: Some(ObservationProvenance {
                    rule_id: None,
                    rule_name: None,
                    raw_source_ref: Some(format!("floss:{method}:{total}")),
                    note: Some("mandiant-floss".to_string()),
                }),
            });
            total += 1;
        }
    }

    let mut configuration = BTreeMap::new();
    configuration.insert(
        "adapter_schema_version".to_string(),
        Value::from(ADAPTER_SCHEMA_VERSION),
    );
    configuration.insert(
        "report_kind".to_string(),
        Value::String("floss_json".to_string()),
    );
    configuration.insert("total_strings".to_string(), Value::from(total as u64));
    let bundle = build_bundle(
        options,
        "floss",
        &version,
        "imported Mandiant FLOSS JSON",
        configuration,
        observations,
    );
    bundle.validate()?;
    Ok(bundle)
}

fn check_adapter_envelope(root: &Value, tool: &str) -> Result<(), GemError> {
    let version = required(root, "schema_version", "adapter report")?
        .as_u64()
        .ok_or_else(|| {
            GemError::InvalidEvidence(
                "adapter schema_version must be an unsigned integer".to_string(),
            )
        })?;
    if version != u64::from(ADAPTER_SCHEMA_VERSION) {
        return Err(GemError::InvalidEvidence(format!(
            "unsupported {tool} adapter schema version {version}; this build supports version {ADAPTER_SCHEMA_VERSION}"
        )));
    }
    let found_tool = string(required(root, "tool", "adapter report")?, "adapter tool")?;
    if found_tool != tool {
        return Err(GemError::InvalidEvidence(format!(
            "adapter report declares tool {found_tool:?}, expected {tool:?}"
        )));
    }
    Ok(())
}

fn parse_string_array(value: Option<&Value>, context: &str) -> Result<Vec<String>, GemError> {
    let Some(value) = value else {
        return Ok(Vec::new());
    };
    array(value, context)?
        .iter()
        .map(|entry| string(entry, context).map(str::to_string))
        .collect()
}
