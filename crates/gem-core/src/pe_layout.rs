use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeMap;

use crate::error::GemError;
use crate::evidence::{
    AnalysisEntity, Confidence, EVIDENCE_SCHEMA_VERSION, EvidenceBundle, ObservationEntity,
    ObservationProvenance, ObservationType, SourceKind, SourceLocation, SourceProvenance,
    VerificationStatus, is_valid_evidence_id,
};
use crate::sha256_hex;

pub const PE_LAYOUT_SCHEMA_VERSION: u32 = 1;
pub const PE_LAYOUT_METHOD: &str = "gem-pe-file-layout-audit-v1";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeFileRegion {
    pub kind: String,
    pub start_offset: u64,
    pub end_offset_exclusive: u64,
    pub declared_end_offset_exclusive: u64,
    pub label: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeLayoutDiagnostic {
    pub code: String,
    pub detail: String,
    pub start_offset: Option<u64>,
    pub end_offset_exclusive: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeLayoutAuditReport {
    pub schema_version: u32,
    pub sample_sha256: String,
    pub file_size_bytes: u64,
    pub analysis: AnalysisEntity,
    pub regions: Vec<PeFileRegion>,
    pub diagnostics: Vec<PeLayoutDiagnostic>,
    pub evidence: EvidenceBundle,
}

#[derive(Debug, Clone)]
struct Claim {
    kind: String,
    label: Option<String>,
    start: u64,
    declared_end: u64,
    end: u64,
}

pub fn audit_pe_layout(bytes: &[u8], analysis_id: &str) -> Result<PeLayoutAuditReport, GemError> {
    if !is_valid_evidence_id(analysis_id) {
        return Err(GemError::InvalidEvidence(format!(
            "invalid analysis_id {analysis_id:?}"
        )));
    }
    let sample_sha256 = sha256_hex(bytes);
    let file_size = u64::try_from(bytes.len()).map_err(|_| {
        GemError::InvalidEvidence("input length exceeds supported range".to_string())
    })?;
    let pe = goblin::pe::PE::parse(bytes)
        .map_err(|error| GemError::InvalidEvidence(format!("PE parse failed: {error}")))?;
    let optional =
        pe.header.optional_header.as_ref().ok_or_else(|| {
            GemError::InvalidEvidence("PE image has no optional header".to_string())
        })?;

    let mut claims = Vec::with_capacity(pe.sections.len() + 2);
    let mut diagnostics = Vec::new();
    let header_end = u64::from(optional.windows_fields.size_of_headers);
    add_claim(&mut claims, "headers", None, 0, header_end, file_size);
    for (index, section) in pe.sections.iter().enumerate() {
        let start = u64::from(section.pointer_to_raw_data);
        let size = u64::from(section.size_of_raw_data);
        if size == 0 {
            continue;
        }
        let end = start.checked_add(size).ok_or_else(|| {
            GemError::InvalidEvidence(format!("section {index} raw range overflows u64"))
        })?;
        add_claim(
            &mut claims,
            "section",
            Some(section.name().unwrap_or("<invalid-name>").to_string()),
            start,
            end,
            file_size,
        );
    }

    let coff = &pe.header.coff_header;
    let symbols_start = u64::from(coff.pointer_to_symbol_table);
    let symbol_count = u64::from(coff.number_of_symbol_table);
    if symbols_start != 0 || symbol_count != 0 {
        if symbols_start == 0 || symbol_count == 0 {
            diagnostics.push(PeLayoutDiagnostic {
                code: "incomplete_coff_symbol_table".to_string(),
                detail: "COFF symbol table pointer and symbol count are not both populated"
                    .to_string(),
                start_offset: Some(symbols_start),
                end_offset_exclusive: None,
            });
        } else if let Some(symbols_end) = symbols_start.checked_add(symbol_count.saturating_mul(18))
        {
            let string_table_size = usize::try_from(symbols_end)
                .ok()
                .and_then(|offset| bytes.get(offset..offset.saturating_add(4)))
                .map(|length| {
                    u64::from(u32::from_le_bytes([
                        length[0], length[1], length[2], length[3],
                    ]))
                })
                .filter(|length| *length >= 4);
            let declared_end = match string_table_size {
                Some(size) => symbols_end.saturating_add(size),
                None => {
                    diagnostics.push(PeLayoutDiagnostic {
                        code: "coff_string_table_unavailable".to_string(),
                        detail: "COFF symbol data is present but its string-table length is unavailable or malformed".to_string(),
                        start_offset: Some(symbols_end),
                        end_offset_exclusive: None,
                    });
                    symbols_end
                }
            };
            add_claim(
                &mut claims,
                "coff_symbol_and_string_table",
                None,
                symbols_start,
                declared_end,
                file_size,
            );
        } else {
            diagnostics.push(PeLayoutDiagnostic {
                code: "coff_symbol_range_overflow".to_string(),
                detail: "COFF symbol-table range overflows u64".to_string(),
                start_offset: Some(symbols_start),
                end_offset_exclusive: None,
            });
        }
    }

    if let Some(certificate) = optional
        .data_directories
        .get_certificate_table()
        .filter(|directory| directory.virtual_address != 0 || directory.size != 0)
    {
        let start = u64::from(certificate.virtual_address);
        let size = u64::from(certificate.size);
        match start.checked_add(size) {
            Some(end) => {
                if start == 0 || size == 0 {
                    diagnostics.push(PeLayoutDiagnostic {
                        code: "incomplete_certificate_range".to_string(),
                        detail: "certificate directory has only one non-zero range field"
                            .to_string(),
                        start_offset: Some(start),
                        end_offset_exclusive: Some(end),
                    });
                }
                add_claim(
                    &mut claims,
                    "certificate_table",
                    None,
                    start,
                    end,
                    file_size,
                );
            }
            None => diagnostics.push(PeLayoutDiagnostic {
                code: "certificate_range_overflow".to_string(),
                detail: "certificate directory file range overflows u64".to_string(),
                start_offset: Some(start),
                end_offset_exclusive: None,
            }),
        }
    }

    claims.sort_by(|left, right| {
        left.start
            .cmp(&right.start)
            .then_with(|| left.end.cmp(&right.end))
            .then_with(|| left.kind.cmp(&right.kind))
            .then_with(|| left.label.cmp(&right.label))
    });
    for left_index in 0..claims.len() {
        for right in claims.iter().skip(left_index + 1) {
            if right.start >= claims[left_index].end {
                break;
            }
            let left = &claims[left_index];
            diagnostics.push(PeLayoutDiagnostic {
                code: "claimed_ranges_overlap".to_string(),
                detail: format!("{} overlaps {}", region_name(left), region_name(right)),
                start_offset: Some(right.start),
                end_offset_exclusive: Some(left.end.min(right.end)),
            });
        }
    }
    for claim in &claims {
        if claim.declared_end > file_size {
            diagnostics.push(PeLayoutDiagnostic {
                code: "claimed_range_out_of_bounds".to_string(),
                detail: format!(
                    "{} declares end offset {}, beyond file size {}",
                    region_name(claim),
                    claim.declared_end,
                    file_size
                ),
                start_offset: Some(claim.start),
                end_offset_exclusive: Some(claim.declared_end),
            });
        }
    }

    let mut regions: Vec<PeFileRegion> = claims
        .iter()
        .map(|claim| PeFileRegion {
            kind: claim.kind.clone(),
            start_offset: claim.start,
            end_offset_exclusive: claim.end,
            declared_end_offset_exclusive: claim.declared_end,
            label: claim.label.clone(),
        })
        .collect();
    let mut cursor = 0_u64;
    for claim in &claims {
        if claim.start > cursor {
            regions.push(PeFileRegion {
                kind: "unclaimed_range".to_string(),
                start_offset: cursor,
                end_offset_exclusive: claim.start,
                declared_end_offset_exclusive: claim.start,
                label: Some("unclaimed bytes between PE structures".to_string()),
            });
        }
        cursor = cursor.max(claim.end);
    }
    if cursor < file_size {
        regions.push(PeFileRegion {
            kind: "overlay_candidate".to_string(),
            start_offset: cursor,
            end_offset_exclusive: file_size,
            declared_end_offset_exclusive: file_size,
            label: Some("unclaimed trailing bytes; not proof of an overlay payload".to_string()),
        });
    }
    regions.sort_by(|left, right| {
        left.start_offset
            .cmp(&right.start_offset)
            .then_with(|| left.end_offset_exclusive.cmp(&right.end_offset_exclusive))
            .then_with(|| left.kind.cmp(&right.kind))
    });
    diagnostics.sort_by(|left, right| {
        left.start_offset
            .cmp(&right.start_offset)
            .then_with(|| left.code.cmp(&right.code))
            .then_with(|| left.detail.cmp(&right.detail))
    });

    let analysis = AnalysisEntity {
        analysis_id: analysis_id.to_string(),
        sample_sha256: sample_sha256.clone(),
        source: SourceProvenance {
            kind: SourceKind::Builtin,
            name: "gem-pe-layout".to_string(),
            version: Some(env!("CARGO_PKG_VERSION").to_string()),
            analyst: None,
            command_or_method: Some(PE_LAYOUT_METHOD.to_string()),
            configuration: BTreeMap::from([
                ("parser".to_string(), Value::String("goblin".to_string())),
                ("parser_version".to_string(), Value::String("0.10.7".to_string())),
            ]),
        },
        created_at_unix: None,
        notes: Some(
            "Experimental file-backed PE range audit; ranges are structural claims, not semantic validation.".to_string(),
        ),
    };
    let observations = regions
        .iter()
        .enumerate()
        .map(|(index, region)| ObservationEntity {
            observation_id: format!("pe-layout-region-{index:06}"),
            sample_sha256: Some(sample_sha256.clone()),
            observation_type: ObservationType::Custom,
            custom_type: Some("pe_file_region".to_string()),
            value: region.kind.clone(),
            raw_value: Some(format!(
                "{}..{}",
                region.start_offset, region.declared_end_offset_exclusive
            )),
            normalized_value: None,
            attributes: BTreeMap::from([
                (
                    "declared_end_offset_exclusive".to_string(),
                    json!(region.declared_end_offset_exclusive),
                ),
                (
                    "end_offset_exclusive".to_string(),
                    json!(region.end_offset_exclusive),
                ),
                ("label".to_string(), json!(region.label)),
                ("start_offset".to_string(), json!(region.start_offset)),
            ]),
            locations: vec![SourceLocation {
                file_offset: Some(region.start_offset),
                size: Some(
                    region
                        .end_offset_exclusive
                        .saturating_sub(region.start_offset),
                ),
                detail: Some(format!("{} file range", region.kind)),
                ..SourceLocation::default()
            }],
            confidence: Confidence::Medium,
            verification_status: VerificationStatus::Observed,
            limitations: vec![
                "Raw range classification does not establish payload format or meaning."
                    .to_string(),
            ],
            provenance: Some(ObservationProvenance {
                raw_source_ref: Some(PE_LAYOUT_METHOD.to_string()),
                note: region.label.clone(),
                ..ObservationProvenance::default()
            }),
        })
        .chain(
            diagnostics
                .iter()
                .enumerate()
                .map(|(index, diagnostic)| ObservationEntity {
                    observation_id: format!("pe-layout-diagnostic-{index:06}"),
                    sample_sha256: Some(sample_sha256.clone()),
                    observation_type: ObservationType::Diagnostic,
                    custom_type: None,
                    value: diagnostic.code.clone(),
                    raw_value: Some(diagnostic.detail.clone()),
                    normalized_value: None,
                    attributes: BTreeMap::from([("detail".to_string(), json!(diagnostic.detail))]),
                    locations: match (diagnostic.start_offset, diagnostic.end_offset_exclusive) {
                        (Some(start), Some(end)) if end >= start => vec![SourceLocation {
                            file_offset: Some(start),
                            size: Some(end - start),
                            detail: Some(diagnostic.code.clone()),
                            ..SourceLocation::default()
                        }],
                        (Some(start), _) => vec![SourceLocation {
                            file_offset: Some(start),
                            detail: Some(diagnostic.code.clone()),
                            ..SourceLocation::default()
                        }],
                        _ => Vec::new(),
                    },
                    confidence: Confidence::Medium,
                    verification_status: VerificationStatus::Observed,
                    limitations: vec![
                        "Diagnostic reflects the custom structural audit.".to_string(),
                    ],
                    provenance: Some(ObservationProvenance {
                        raw_source_ref: Some(PE_LAYOUT_METHOD.to_string()),
                        note: Some(diagnostic.detail.clone()),
                        ..ObservationProvenance::default()
                    }),
                }),
        )
        .collect();
    let evidence = EvidenceBundle {
        schema_version: EVIDENCE_SCHEMA_VERSION,
        analysis: analysis.clone(),
        sample: None,
        artifacts: Vec::new(),
        observations,
        relationships: Vec::new(),
    };
    evidence.validate()?;
    Ok(PeLayoutAuditReport {
        schema_version: PE_LAYOUT_SCHEMA_VERSION,
        sample_sha256,
        file_size_bytes: file_size,
        analysis,
        regions,
        diagnostics,
        evidence,
    })
}

fn add_claim(
    claims: &mut Vec<Claim>,
    kind: &str,
    label: Option<String>,
    start: u64,
    declared_end: u64,
    file_size: u64,
) {
    claims.push(Claim {
        kind: kind.to_string(),
        label,
        start,
        declared_end,
        end: declared_end.min(file_size),
    });
}

fn region_name(claim: &Claim) -> String {
    match &claim.label {
        Some(label) => format!("{} {label}", claim.kind),
        None => claim.kind.clone(),
    }
}
