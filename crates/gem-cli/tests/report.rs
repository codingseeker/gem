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

use gem_core::sha256_hex;
use serde_json::Value;

static COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(label: &str) -> Self {
        let counter = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "gem-cli-report-{label}-{}-{counter}",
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
        .join("../../fixtures")
        .join(name)
}

fn gem(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_gem"))
        .args(args)
        .output()
        .expect("failed to run gem")
}

fn stdout_json(output: &Output) -> Value {
    assert!(
        output.status.success(),
        "gem failed: {}\nstdout: {}\nstderr: {}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).expect("valid JSON output")
}

fn stdout_text(output: &Output) -> String {
    assert!(
        output.status.success(),
        "gem failed: {}\nstdout: {}\nstderr: {}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout.clone()).expect("utf-8 stdout")
}

fn write_file(path: &Path, bytes: &[u8]) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("create parent directory");
    }
    fs::write(path, bytes).expect("write fixture file");
}

#[test]
fn sample_report_is_deterministic_and_covers_evidence_sections() {
    let temp = TempDir::new("dossier");
    let data = temp.path().join("data");
    let data_dir = data.to_str().expect("utf-8 data dir");
    let sample_path = fixture("binaries/pe_x86_64.exe");
    let sample_arg = sample_path.to_str().expect("utf-8 sample path");
    let imported = stdout_json(&gem(&[
        "sample",
        "--data-dir",
        data_dir,
        "import",
        sample_arg,
        "--json",
    ]));
    let sample = imported["sample"]["sha256"]
        .as_str()
        .expect("sample sha256")
        .to_string();

    let yara = fixture("adapters/yara-python-v1.json");
    let capa = fixture("adapters/capa-v1.json");
    let ghidra = fixture("adapters/ghidra-evidence-v1.json");
    for (tool, path, analysis_id) in [
        ("yara", yara, "yara-report-1"),
        ("capa", capa, "capa-report-1"),
        ("ghidra", ghidra, "ghidra-fixture-1"),
    ] {
        let path_arg = path.to_str().expect("utf-8 analysis path");
        let _ = stdout_json(&gem(&[
            "analysis",
            "--data-dir",
            data_dir,
            "import",
            tool,
            path_arg,
            "--sample",
            &sample,
            "--analysis-id",
            analysis_id,
            "--json",
        ]));
    }

    let first = stdout_text(&gem(&[
        "report",
        &sample,
        "--format",
        "md",
        "--data-dir",
        data_dir,
    ]));
    let second = stdout_text(&gem(&[
        "report",
        &sample,
        "--format",
        "md",
        "--data-dir",
        data_dir,
    ]));
    assert_eq!(first, second, "report output must be deterministic");

    for heading in [
        "# GEM Sample Dossier",
        "## Identity & Hashes",
        "## Indicators",
        "## Sections & Entropy",
        "## Triage Summary",
        "## Anomalies",
        "## Candidate IOCs",
        "## VXUG Provenance & Companion Reports",
        "## Stored External-Tool Evidence",
        "## Cluster Neighbors",
        "## Evidence Gaps & Non-Attribution Statement",
        "**Non-Attribution Statement:**",
    ] {
        assert!(first.contains(heading), "missing heading {heading:?}");
    }
    assert!(first.contains(&sample));
    assert!(first.contains("| TLSH | `T1"));
    assert!(first.contains("### PE Triage"));
    assert!(first.contains("Imphash:"));
    assert!(first.contains("### tool:yara (analysis `yara-report-1`)"));
    assert!(first.contains("### tool:capa (analysis `capa-report-1`)"));
    assert!(first.contains("### tool:ghidra (analysis `ghidra-fixture-1`)"));
    assert!(first.contains("- Tool version: `4.5.2`"));
    assert!(first.contains("- Tool version: `11.0.3`"));

    let output_path = temp.path().join("dossier.md");
    let output_arg = output_path.to_str().expect("utf-8 output path");
    let written = gem(&[
        "report",
        &sample,
        "--format",
        "md",
        "--output",
        output_arg,
        "--data-dir",
        data_dir,
    ]);
    assert!(written.status.success());
    assert_eq!(
        fs::read_to_string(&output_path).expect("read dossier"),
        first
    );

    let missing = gem(&[
        "report",
        &"0".repeat(64),
        "--format",
        "md",
        "--data-dir",
        data_dir,
    ]);
    assert!(!missing.status.success());
    let stderr = String::from_utf8_lossy(&missing.stderr);
    assert!(stderr.contains("not registered"), "stderr: {stderr}");
}

#[cfg(unix)]
#[test]
fn sample_report_refuses_symlink_output_path() {
    let temp = TempDir::new("symlink");
    let data = temp.path().join("data");
    let data_dir = data.to_str().expect("utf-8 data dir");
    let sample_path = fixture("binaries/pe_x86_64.exe");
    let sample_arg = sample_path.to_str().expect("utf-8 sample path");
    let imported = stdout_json(&gem(&[
        "sample",
        "--data-dir",
        data_dir,
        "import",
        sample_arg,
        "--json",
    ]));
    let sample = imported["sample"]["sha256"].as_str().expect("sha256");

    let target = temp.path().join("target.md");
    write_file(&target, b"untouched");
    let link = temp.path().join("link.md");
    std::os::unix::fs::symlink(&target, &link).expect("create symlink");
    let link_arg = link.to_str().expect("utf-8 link path");
    let output = gem(&[
        "report",
        sample,
        "--format",
        "md",
        "--output",
        link_arg,
        "--data-dir",
        data_dir,
    ]);
    assert!(!output.status.success());
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("symbolic link"),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        fs::read_to_string(&target).expect("read target"),
        "untouched"
    );
}

#[test]
fn corpus_report_summarizes_formats_clusters_overlaps_and_gaps() {
    let temp = TempDir::new("corpus");
    let corpus_root = temp.path().join("corpus");
    let similar_a = fs::read(fixture("binaries/pe_tlsh_similar_a.exe")).expect("read PE A");
    let similar_b = fs::read(fixture("binaries/pe_tlsh_similar_b.exe")).expect("read PE B");
    let elf = fs::read(fixture("binaries/elf_x86_64_stripped")).expect("read ELF");
    let pdf = b"%PDF-1.4\nsynthetic harmless report\n";

    let campaign_a = corpus_root.join("APTs/2024/2024.05.01 MockCampaignA");
    write_file(&campaign_a.join("Samples/sample_a.exe"), &similar_a);
    write_file(&campaign_a.join("Papers/MockCampaignA_Report.pdf"), pdf);
    let campaign_b = corpus_root.join("APTs/2025/2025.02.10 MockCampaignB");
    write_file(&campaign_b.join("Samples/sample_b.exe"), &similar_b);
    let collection = corpus_root.join("Samples/OpenSourceMalware");
    write_file(&collection.join("elf_sample"), &elf);

    let data = temp.path().join("data");
    let data_dir = data.to_str().expect("utf-8 data dir");
    let corpus_arg = corpus_root.to_str().expect("utf-8 corpus root");
    let imported = stdout_json(&gem(&[
        "corpus",
        "--data-dir",
        data_dir,
        "import",
        "vxug",
        corpus_arg,
        "--json",
    ]));
    assert_eq!(imported["samples_imported"], 3);
    let _ = sha256_hex(&similar_a);
    let _ = sha256_hex(&elf);

    let first = stdout_text(&gem(&[
        "corpus",
        "--data-dir",
        data_dir,
        "report",
        "--format",
        "md",
    ]));
    let second = stdout_text(&gem(&[
        "corpus",
        "--data-dir",
        data_dir,
        "report",
        "--format",
        "md",
    ]));
    assert_eq!(first, second, "corpus report must be deterministic");

    for heading in [
        "# GEM Corpus Report",
        "## Overview",
        "## Format Breakdown",
        "## Collection Breakdown",
        "## Top Shared Exact Clusters",
        "## Top Shared TLSH Clusters",
        "## Cross-Label & Cross-Collection Overlaps",
        "## Coverage Gaps",
        "## Evidence Gaps & Non-Attribution Statement",
        "**Non-Attribution Statement:**",
    ] {
        assert!(first.contains(heading), "missing heading {heading:?}");
    }
    assert!(first.contains("| PE | 2 |"));
    assert!(first.contains("| ELF | 1 |"));
    assert!(first.contains("| Other/unknown | 0 |"));
    assert!(first.contains("- Provenance records: 3"));
    assert!(first.contains("- Unique samples: 3"));
    assert!(first.contains("- Companion report references: 1"));
    assert!(first.contains("- Samples without any associated companion report: 2"));
    assert!(first.contains("APTs"));

    let filtered = stdout_text(&gem(&[
        "corpus",
        "--data-dir",
        data_dir,
        "report",
        "--collection",
        "OpenSourceMalware",
        "--format",
        "md",
    ]));
    assert!(filtered.contains("- Collection filter: `OpenSourceMalware`"));
    assert!(filtered.contains("| PE | 0 |"));
    assert!(filtered.contains("| ELF | 1 |"));
    assert!(filtered.contains("- Unique samples: 1"));

    let output_path = temp.path().join("corpus-report.md");
    let output_arg = output_path.to_str().expect("utf-8 output path");
    let written = gem(&[
        "corpus",
        "--data-dir",
        data_dir,
        "report",
        "--format",
        "md",
        "--output",
        output_arg,
    ]);
    assert!(written.status.success());
    assert_eq!(
        fs::read_to_string(&output_path).expect("read corpus report"),
        first
    );
}

#[test]
fn yara_draft_is_deterministic_escaped_bounded_and_labeled() {
    let temp = TempDir::new("yara");
    let data = temp.path().join("data");
    let data_dir = data.to_str().expect("utf-8 data dir");

    let mut bytes = fs::read(fixture("binaries/pe_x86_64.exe")).expect("read PE fixture");
    bytes.extend_from_slice(b"KERNEL32.dll\x00");
    bytes.extend_from_slice(b"http://fixture.invalid/unique-path\x00");
    bytes.extend_from_slice(b"C:\\fixture\\\"quoted\"\\payload\x00");
    let sample_path = temp.path().join("yara_input.bin");
    write_file(&sample_path, &bytes);
    let sample_arg = sample_path.to_str().expect("utf-8 sample path");
    let imported = stdout_json(&gem(&[
        "sample",
        "--data-dir",
        data_dir,
        "import",
        sample_arg,
        "--json",
    ]));
    let sample = imported["sample"]["sha256"]
        .as_str()
        .expect("sha256")
        .to_string();

    let first = stdout_text(&gem(&["yara", "--data-dir", data_dir, "draft", &sample]));
    let second = stdout_text(&gem(&["yara", "--data-dir", data_dir, "draft", &sample]));
    assert_eq!(first, second, "YARA draft output must be deterministic");
    assert!(first.starts_with(
        "// DRAFT RULE GENERATED BY GEM — UNVALIDATED. REVIEW AND TEST AGAINST CLEANWARE BEFORE DEPLOYMENT.\n"
    ));
    assert!(first.contains(&format!("rule gem_draft_{} {{", &sample[..12])));
    assert!(first.contains("    meta:"));
    assert!(first.contains("        status = \"draft_unvalidated\""));
    assert!(first.contains("        generator = \"gem\""));
    assert!(first.contains(&format!("        sample_sha256 = \"{sample}\"")));
    assert!(first.contains("        provenance_note = \""));
    assert!(first.contains("uint16(0) == 0x5A4D"));
    assert!(first.contains("filesize < "));
    assert!(first.contains("pe.imphash() == \""));
    assert!(first.contains(" of ($s*)"));
    assert!(
        !first.contains("KERNEL32.dll"),
        "common DLL noise must be filtered"
    );
    assert!(
        first.contains("$s1 = "),
        "high-signal strings should be emitted"
    );
    assert!(
        first.contains("C:\\\\fixture\\\\\\\"quoted\\\"\\\\payload")
            || first.contains("http://fixture.invalid/unique-path"),
        "expected escaped or high-signal string in draft: {first}"
    );
    assert!(
        first.matches("$s").count() >= 1,
        "expected at least one string identifier"
    );
    assert!(first.trim_end().ends_with('}'));
    let strings_count = first
        .lines()
        .filter(|line| line.trim_start().starts_with("$s"))
        .count();
    assert!(
        (1..=12).contains(&strings_count),
        "strings must be bounded, got {strings_count}"
    );

    let clustered = stdout_text(&gem(&[
        "yara",
        "--data-dir",
        data_dir,
        "draft",
        &sample,
        "--cluster-by",
        "tlsh",
        "--rule-name",
        "custom_fixture_rule",
    ]));
    assert!(clustered.contains("rule custom_fixture_rule {"));
    assert!(clustered.contains("        cluster_sample_count = 1"));
    assert!(clustered.contains("        cluster_pivot = \"tlsh\""));
    assert!(clustered.contains("        cluster_pivot_value = \"T1"));

    let invalid_name = gem(&[
        "yara",
        "--data-dir",
        data_dir,
        "draft",
        &sample,
        "--rule-name",
        "bad-name",
    ]);
    assert!(!invalid_name.status.success());
    assert!(String::from_utf8_lossy(&invalid_name.stderr).contains("invalid YARA rule name"));

    let output_path = temp.path().join("draft.yar");
    let output_arg = output_path.to_str().expect("utf-8 output path");
    let written = gem(&[
        "yara",
        "--data-dir",
        data_dir,
        "draft",
        &sample,
        "--output",
        output_arg,
    ]);
    assert!(written.status.success());
    assert_eq!(fs::read_to_string(&output_path).expect("read draft"), first);
}
