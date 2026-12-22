#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]
use std::fs;
use std::path::Path;

use gem_core::{AdapterKind, AdapterOptions, GemError, ObservationType, adapt_tool_report};

const SAMPLE: &str = "124502fce993694e2cd4b90bd19993ff3fbdba8a59f1f7677fd96c6f7facdb0c";

fn fixture(name: &str) -> Vec<u8> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures/adapters")
        .join(name);
    fs::read(path).expect("read adapter fixture")
}

fn options(analysis_id: &str) -> AdapterOptions {
    AdapterOptions {
        sample_sha256: SAMPLE.to_string(),
        analysis_id: analysis_id.to_string(),
        analyst: Some("fixture-analyst".to_string()),
        tool_version_override: None,
    }
}

#[test]
fn adapts_yara_python_match_with_metadata_and_offsets() {
    let bundle = adapt_tool_report(
        AdapterKind::Yara,
        &fixture("yara-python-v1.json"),
        &options("yara-fixture-1"),
    )
    .expect("adapt YARA report");

    assert_eq!(bundle.analysis.source.name, "yara");
    assert_eq!(bundle.analysis.source.version.as_deref(), Some("4.5.2"));
    assert_eq!(
        bundle.analysis.source.analyst.as_deref(),
        Some("fixture-analyst")
    );
    assert_eq!(bundle.observations.len(), 1);
    assert_eq!(
        bundle.observations[0].observation_type,
        ObservationType::RuleMatch
    );
    assert_eq!(bundle.observations[0].value, "GEM_Harmless_Fixture");
    assert_eq!(bundle.observations[0].locations[0].file_offset, Some(1024));
    assert_eq!(
        bundle.observations[0].attributes["rule_metadata"]["severity"],
        0
    );
    assert_eq!(
        bundle.observations[0]
            .provenance
            .as_ref()
            .and_then(|p| p.rule_id.as_deref()),
        Some("fixture:GEM_Harmless_Fixture")
    );
}

#[test]
fn adapts_capa_result_with_rule_provenance_and_address() {
    let bundle = adapt_tool_report(
        AdapterKind::Capa,
        &fixture("capa-v1.json"),
        &options("capa-fixture-1"),
    )
    .expect("adapt capa report");

    assert_eq!(bundle.analysis.source.name, "capa");
    assert_eq!(bundle.analysis.source.version.as_deref(), Some("10.0.0"));
    assert_eq!(bundle.observations.len(), 1);
    assert_eq!(
        bundle.observations[0].observation_type,
        ObservationType::Capability
    );
    assert_eq!(bundle.observations[0].value, "Synthetic fixture capability");
    assert_eq!(
        bundle.observations[0].locations[0].virtual_address,
        Some(0x401000)
    );
    assert!(bundle.observations[0].attributes["rule_source_sha256"].is_string());
}

#[test]
fn validates_ghidra_bundle_adapter_marker_and_preserves_function_data() {
    let bundle = adapt_tool_report(
        AdapterKind::Ghidra,
        &fixture("ghidra-evidence-v1.json"),
        &options("ghidra-fixture-1"),
    )
    .expect("adapt Ghidra bundle");

    assert_eq!(bundle.analysis.source.name, "ghidra");
    assert_eq!(bundle.analysis.source.version.as_deref(), Some("11.0.3"));
    assert_eq!(
        bundle.observations[0].observation_type,
        ObservationType::Function
    );
    assert_eq!(
        bundle.observations[0].locations[0].virtual_address,
        Some(0x401000)
    );
    assert_eq!(bundle.observations[0].attributes["size_bytes"], 32);
}

#[test]
fn rejects_unsupported_tool_versions_and_malformed_tool_shapes() {
    let yara = String::from_utf8(fixture("yara-python-v1.json")).expect("utf-8 fixture");
    let unsupported = yara.replace("4.5.2", "4.2.0");
    assert!(matches!(
        adapt_tool_report(
            AdapterKind::Yara,
            unsupported.as_bytes(),
            &options("yara-old-1")
        ),
        Err(GemError::UnsupportedToolVersion { .. })
    ));

    let unsupported_adapter = yara.replace("\"schema_version\": 1", "\"schema_version\": 2");
    assert!(
        adapt_tool_report(
            AdapterKind::Yara,
            unsupported_adapter.as_bytes(),
            &options("yara-schema-2")
        )
        .is_err()
    );

    let malformed_capa = br#"{"meta":{"version":"10.0.0","flavor":"static"},"rules":{"rule":{"matches":[["bad"]]}}}"#;
    assert!(
        adapt_tool_report(
            AdapterKind::Capa,
            malformed_capa,
            &options("capa-malformed-1")
        )
        .is_err()
    );
}

#[test]
fn rejects_report_for_a_different_sample_and_mismatched_analysis_id() {
    let yara = String::from_utf8(fixture("yara-python-v1.json")).expect("utf-8 fixture");
    let wrong_sample = yara.replace(SAMPLE, &"0".repeat(64));
    assert!(
        adapt_tool_report(
            AdapterKind::Yara,
            wrong_sample.as_bytes(),
            &options("yara-wrong-sample")
        )
        .is_err()
    );

    assert!(
        adapt_tool_report(
            AdapterKind::Ghidra,
            &fixture("ghidra-evidence-v1.json"),
            &options("different-analysis-id")
        )
        .is_err()
    );
}
