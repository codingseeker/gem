#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use gem_core::{AdapterKind, AdapterOptions, adapt_tool_report};

fn opts() -> AdapterOptions {
    AdapterOptions {
        sample_sha256: "a".repeat(64),
        analysis_id: "a1".into(),
        analyst: None,
        tool_version_override: None,
    }
}

#[test]
fn yara_text_sm_imports() {
    let text = b"evil_rule [trojan] sample.exe\n0x10:$a: 4142\n0x20:$b: 4344\n";
    let bundle = adapt_tool_report(AdapterKind::Yara, text, &opts()).unwrap();
    assert_eq!(bundle.analysis.source.name, "yara");
    assert_eq!(bundle.observations.len(), 1);
    assert_eq!(bundle.observations[0].value, "evil_rule");
    assert_eq!(bundle.observations[0].locations.len(), 2);
}

#[test]
fn floss_json_imports() {
    let json = br#"{"metadata":{"version":"3.1.0"},"strings":{"static_strings":[{"string":"http://example.com","offset":100,"encoding":"ascii"}],"stack_strings":[{"string":"C:\\Windows","offset":200}],"tight_strings":[],"decoded_strings":[{"string":"cmd.exe"}]}}"#;
    let mut o = opts();
    o.tool_version_override = None;
    let bundle = adapt_tool_report(AdapterKind::Floss, json, &o).unwrap();
    assert_eq!(bundle.analysis.source.name, "floss");
    assert_eq!(bundle.observations.len(), 3);
    assert!(
        bundle
            .observations
            .iter()
            .all(|obs| obs.observation_type == gem_core::ObservationType::String)
    );
    assert!(bundle.observations.iter().any(|obs| {
        obs.attributes
            .get("extraction_method")
            .and_then(|v| v.as_str())
            == Some("decoded")
    }));
}

#[test]
fn yarax_json_imports() {
    let json = br#"{"version":"1.0.0","matches":[{"rule":"rx","namespace":"default","tags":["t"],"meta":{},"strings":[{"identifier":"$a","instances":[{"offset":16,"length":2}]}]}]}"#;
    let bundle = adapt_tool_report(AdapterKind::Yara, json, &opts()).unwrap();
    assert_eq!(bundle.observations.len(), 1);
}
