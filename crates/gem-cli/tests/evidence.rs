#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

use serde_json::{Value, json};

static COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(label: &str) -> Self {
        let counter = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "gem-cli-ev-{label}-{}-{counter}",
            std::process::id()
        ));
        fs::create_dir_all(&path).expect("create temporary directory");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures/binaries")
        .join(name)
}

fn gem(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_gem"))
        .args(args)
        .output()
        .expect("failed to run gem")
}

fn json_output(output: &Output) -> Value {
    assert!(
        output.status.success(),
        "gem failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).expect("valid JSON")
}

#[test]
fn evidence_inspect_query_and_deterministic_export_flow() {
    let data = TempDir::new("inspect-flow");
    let data_dir = data.path().to_str().expect("utf-8 path");
    let pe = fixture("pe_x86_64.exe");
    let pe_str = pe.to_str().expect("utf-8 path");

    let import = json_output(&gem(&[
        "sample",
        "--data-dir",
        data_dir,
        "import",
        pe_str,
        "--json",
    ]));
    let sha256 = import["sample"]["sha256"].as_str().expect("sha256");

    let recorded = json_output(&gem(&[
        "evidence",
        "--data-dir",
        data_dir,
        "inspect",
        sha256,
        "--analysis-id",
        "pe-native-1",
        "--json",
    ]));
    assert_eq!(recorded["analysis"]["analysis_id"], "pe-native-1");
    assert_eq!(recorded["analysis"]["source"]["name"], "gem-core");
    assert!(
        recorded["analysis"]["observation_count"]
            .as_u64()
            .unwrap_or(0)
            > 0
    );

    let analyses = json_output(&gem(&[
        "evidence",
        "--data-dir",
        data_dir,
        "analyses",
        "--sample",
        sha256,
        "--json",
    ]));
    assert_eq!(analyses["analyses"].as_array().expect("analyses").len(), 1);

    let shown = json_output(&gem(&[
        "evidence",
        "--data-dir",
        data_dir,
        "show",
        "pe-native-1",
        "--json",
    ]));
    assert_eq!(shown["artifacts"].as_array().expect("artifacts").len(), 1);
    assert_eq!(
        shown["verification_summary"]["total_observations"],
        recorded["analysis"]["observation_count"]
    );

    let imports = json_output(&gem(&[
        "evidence",
        "--data-dir",
        data_dir,
        "observations",
        "--sample",
        sha256,
        "--type",
        "import",
        "--status",
        "verified",
        "--json",
    ]));
    let obs_list = imports["observations"].as_array().expect("observations");
    assert!(!obs_list.is_empty());
    assert_eq!(obs_list[0]["source"]["name"], "gem-core");

    let status = json_output(&gem(&[
        "evidence",
        "--data-dir",
        data_dir,
        "status",
        "--analysis",
        "pe-native-1",
        "--json",
    ]));
    assert_eq!(
        status["summary"]["total_observations"],
        recorded["analysis"]["observation_count"]
    );

    let first_export = gem(&["evidence", "--data-dir", data_dir, "export", "pe-native-1"]);
    let second_export = gem(&["evidence", "--data-dir", data_dir, "export", "pe-native-1"]);
    assert!(first_export.status.success());
    assert_eq!(first_export.stdout, second_export.stdout);

    let bundle: Value = serde_json::from_slice(&first_export.stdout).expect("bundle JSON");
    assert_eq!(bundle["schema_version"], 1);
    assert_eq!(bundle["analysis"]["analysis_id"], "pe-native-1");
}

#[test]
fn evidence_import_rejects_errors_and_queries_relationships() {
    let data = TempDir::new("import-flow");
    let data_dir = data.path().to_str().expect("utf-8 path");
    let elf = fixture("elf_x86_64_executable");
    let elf_str = elf.to_str().expect("utf-8 path");

    let import = json_output(&gem(&[
        "sample",
        "--data-dir",
        data_dir,
        "import",
        elf_str,
        "--json",
    ]));
    let sha256 = import["sample"]["sha256"].as_str().expect("sha256");

    let bad_schema = data.path().join("bad_schema.json");
    fs::write(&bad_schema, br#"{"schema_version":99}"#).expect("write");
    let bad_out = gem(&[
        "evidence",
        "--data-dir",
        data_dir,
        "import",
        bad_schema.to_str().expect("path"),
    ]);
    assert!(!bad_out.status.success());
    assert!(
        String::from_utf8_lossy(&bad_out.stderr).contains("unsupported evidence schema version")
    );

    let good_file = data.path().join("good.json");
    let good_payload = json!({
        "schema_version": 1,
        "analysis": {
            "analysis_id": "capa-elf-1",
            "sample_sha256": sha256,
            "source": {
                "kind": "tool",
                "name": "capa",
                "version": "7.0.0"
            }
        },
        "observations": [
            {
                "observation_id": "cap-1",
                "observation_type": "capability",
                "value": "write file",
                "confidence": "high",
                "verification_status": "observed"
            }
        ],
        "relationships": [
            {
                "relationship_id": "rel-1",
                "relationship_type": "corroborates",
                "source_sample_sha256": sha256,
                "method": "capability_evidence",
                "match_precision": "structural",
                "supporting_observations": [{ "observation_id": "cap-1" }],
                "non_conclusions": ["does not prove malicious intent"],
                "confidence": "high",
                "verification_status": "observed"
            }
        ]
    });
    fs::write(
        &good_file,
        serde_json::to_vec_pretty(&good_payload).expect("json"),
    )
    .expect("write");

    let ingested = gem(&[
        "evidence",
        "--data-dir",
        data_dir,
        "import",
        good_file.to_str().expect("path"),
    ]);
    assert!(ingested.status.success());
    let text = String::from_utf8(ingested.stdout).expect("utf-8");
    assert!(text.contains("ingested capa-elf-1"));

    let duplicate = gem(&[
        "evidence",
        "--data-dir",
        data_dir,
        "import",
        good_file.to_str().expect("path"),
    ]);
    assert!(!duplicate.status.success());
    assert!(String::from_utf8_lossy(&duplicate.stderr).contains("refusing to overwrite"));

    let rels = json_output(&gem(&[
        "evidence",
        "--data-dir",
        data_dir,
        "relationships",
        "--analysis",
        "capa-elf-1",
        "--json",
    ]));
    assert_eq!(rels["relationships"].as_array().expect("rels").len(), 1);
}
