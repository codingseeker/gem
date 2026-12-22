#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use serde_json::Value;

fn fixture(name: &str) -> PathBuf {
    fixture_dir().join(name)
}

fn fixture_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures/binaries")
        .to_path_buf()
}

fn gem(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_gem"))
        .args(args)
        .output()
        .expect("failed to run gem")
}

fn gem_with_path(command: &str, path: &Path, extra: &[&str]) -> Output {
    let mut args = vec![command, path.to_str().expect("utf-8 path")];
    args.extend_from_slice(extra);
    gem(&args)
}

fn stdout_json(output: &Output) -> Value {
    assert!(
        output.status.success(),
        "gem failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).expect("valid JSON output")
}

#[test]
fn inspect_pe_as_json() {
    let output = gem_with_path("inspect", &fixture("pe_x86_64.exe"), &["--json"]);
    let json = stdout_json(&output);

    assert_eq!(json["schema_version"], 1);
    assert_eq!(json["format"], "pe");
    assert_eq!(json["size_bytes"], 2070);
    assert_eq!(json["architecture"]["name"], "x86_64");
    assert_eq!(json["architecture"]["bits"], 64);
    assert_eq!(json["pe"]["machine"], "x86_64");
    assert_eq!(json["pe"]["imports"][0]["library"], "KERNEL32.dll");
    assert_eq!(json["pe"]["imports"][0]["name"], "Sleep");
    assert_eq!(json["pe"]["exports"][0]["name"], "gem_fixture_export");
    assert_eq!(json["pe"]["entry_point"]["file_offset"], 1024);
    assert_eq!(json["pe"]["sections"][0]["name"], ".text");
    assert_eq!(
        json["pe_triage"]["imphash"],
        "0fbf8822bc0d6f9905c87f1296c3b22f"
    );
    assert_eq!(json["pe_triage"]["overlay"]["offset"], 2048);
    assert_eq!(json["pe_triage"]["overlay"]["size"], 22);
    assert_eq!(
        json["pe_triage"]["overlay"]["classification"],
        "unaccounted"
    );
    assert_eq!(json["pe_triage"]["entropy"]["sections"][0]["name"], ".text");
    assert_eq!(json["elf"], Value::Null);
    assert_eq!(json["pe_triage"]["rich_header"], Value::Null);
    assert_eq!(json["diagnostics"], Value::Array(Vec::new()));
}

#[test]
fn inspect_pe_triage_json_covers_rich_tls_and_security_metadata() {
    let rich_output = gem_with_path("inspect", &fixture("pe_rich_valid.exe"), &["--json"]);
    let rich = stdout_json(&rich_output);
    assert_eq!(rich["pe_triage"]["rich_header"]["checksum_valid"], true);
    assert_eq!(
        rich["pe_triage"]["rich_header"]["entries"][0]["product_id"],
        256
    );
    assert_eq!(
        rich["pe_triage"]["rich_header"]["entries"][0]["build_id"],
        40219
    );
    assert_eq!(
        rich["pe_triage"]["rich_header"]["rich_hash_md5"],
        "bd69d65af00b7adca65e85a54d7b425c"
    );

    let tls_output = gem_with_path("inspect", &fixture("pe_tls_delay.exe"), &["--json"]);
    let tls = stdout_json(&tls_output);
    assert_eq!(
        tls["pe_triage"]["tls_callbacks"]["callbacks"],
        serde_json::json!([0x1_4000_1040_u64, 0x1_4000_1050_u64])
    );
    assert_eq!(
        tls["pe_triage"]["delay_imports"]["descriptors"][0]["dll_name"],
        "WS2_32.dll"
    );

    let security_output = gem_with_path(
        "inspect",
        &fixture("pe_security_directory.exe"),
        &["--json"],
    );
    let security = stdout_json(&security_output);
    assert_eq!(
        security["pe_triage"]["security_directory"]["parsed_metadata_only"],
        true
    );
    assert_eq!(
        security["pe_triage"]["overlay"]["classification"],
        "security_directory"
    );
}

#[test]
fn inspect_elf_as_json() {
    let output = gem_with_path("inspect", &fixture("elf_x86_64_shared.so"), &["--json"]);
    let json = stdout_json(&output);

    assert_eq!(json["format"], "elf");
    assert_eq!(json["elf"]["object_type"], "shared_object");
    assert_eq!(json["elf"]["class"], "elf64");
    assert_eq!(json["elf"]["machine"], "x86_64");
    assert!(
        json["elf"]["exports"]
            .as_array()
            .expect("exports array")
            .iter()
            .any(|entry| entry["name"] == "gem_fixture_export")
    );
    assert!(
        json["elf"]["sections"]
            .as_array()
            .expect("sections array")
            .iter()
            .any(|entry| entry["name"] == ".text")
    );
    assert_eq!(json["pe"], Value::Null);
}

#[test]
fn inspect_can_disable_strings() {
    let output = gem_with_path(
        "inspect",
        &fixture("pe_x86_64.exe"),
        &["--json", "--no-strings"],
    );
    let json = stdout_json(&output);
    assert_eq!(json["strings"], Value::Null);
}

#[test]
fn strings_json_is_sorted_and_filtered_by_encoding() {
    let output = gem_with_path(
        "strings",
        &fixture("elf_x86_64_executable"),
        &[
            "--json",
            "--string-encoding",
            "ascii",
            "--min-string-length",
            "12",
        ],
    );
    let json = stdout_json(&output);
    let strings = json["strings"]["entries"]
        .as_array()
        .expect("string entries");

    assert!(!strings.is_empty());
    assert!(strings.iter().all(|entry| entry["encoding"] == "ascii"));
    let offsets: Vec<u64> = strings
        .iter()
        .map(|entry| entry["offset"].as_u64().expect("offset"))
        .collect();
    let mut sorted = offsets.clone();
    sorted.sort_unstable();
    assert_eq!(offsets, sorted);
    assert!(
        strings
            .iter()
            .any(|entry| entry["value"] == "GEM_ASCII_FIXTURE_STRING")
    );
}

#[test]
fn strings_utf16_encoding_is_selected() {
    let output = gem_with_path(
        "strings",
        &fixture("elf_x86_64_executable"),
        &["--json", "--string-encoding", "utf16le"],
    );
    let json = stdout_json(&output);
    let strings = json["strings"]["entries"]
        .as_array()
        .expect("string entries");
    assert!(!strings.is_empty());
    assert!(strings.iter().all(|entry| entry["encoding"] == "utf16le"));
    assert!(
        strings
            .iter()
            .any(|entry| entry["value"] == "GEM_UTF16_FIXTURE")
    );
}

#[test]
fn hash_matches_core_and_supports_json() {
    let path = fixture("pe_x86_64.exe");
    let expected = gem_core::sha256_file(&path).expect("hash fixture");

    let text = gem_with_path("hash", &path, &[]);
    assert!(text.status.success());
    let text = String::from_utf8(text.stdout).expect("utf-8 output");
    assert!(text.starts_with(&expected));

    let json = stdout_json(&gem_with_path("hash", &path, &["--json"]));
    assert_eq!(json["sha256"], expected);
    assert_eq!(json["path"], path.display().to_string());
}

#[test]
fn identify_reports_format_and_hash() {
    let output = gem_with_path("identify", &fixture("elf_x86_64_stripped"), &[]);
    assert!(output.status.success());
    let text = String::from_utf8(output.stdout).expect("utf-8 output");
    assert!(text.starts_with("elf  x86_64 (64-bit)  "));
    assert!(text.contains("10848"));
}

#[test]
fn inspect_text_output_contains_offsets() {
    let output = gem_with_path("inspect", &fixture("pe_x86_64.exe"), &[]);
    assert!(output.status.success());
    let text = String::from_utf8(output.stdout).expect("utf-8 output");
    assert!(text.contains("sha256: "));
    assert!(text.contains("entry point: rva=0x1000 va=0x140001000 file=0x400 section=.text"));
    assert!(text.contains("KERNEL32.dll!Sleep"));
    assert!(text.contains("gem_fixture_export"));
}

#[test]
fn missing_file_exits_nonzero_with_context() {
    let output = gem(&["inspect", "fixtures/binaries/definitely-missing"]);
    assert!(!output.status.success());
    let stderr = String::from_utf8(output.stderr).expect("utf-8 stderr");
    assert!(stderr.starts_with("error: failed to read "));
}

#[test]
fn invalid_string_length_exits_nonzero() {
    let output = gem_with_path(
        "inspect",
        &fixture("pe_x86_64.exe"),
        &["--min-string-length", "0"],
    );
    assert!(!output.status.success());
    let stderr = String::from_utf8(output.stderr).expect("utf-8 stderr");
    assert!(stderr.contains("invalid inspection options"));
}

#[test]
fn file_size_limit_is_enforced() {
    let output = gem_with_path(
        "inspect",
        &fixture("pe_x86_64.exe"),
        &["--max-file-size", "16"],
    );
    assert!(!output.status.success());
    let stderr = String::from_utf8(output.stderr).expect("utf-8 stderr");
    assert!(stderr.contains("exceeding the configured limit"));
}

#[test]
fn malformed_pe_produces_report_with_diagnostic() {
    let bytes = fs::read(fixture("pe_x86_64.exe")).expect("fixture bytes");
    let path = temporary_path("gem-malformed-pe");
    fs::write(&path, &bytes[..0x100]).expect("write fixture");

    let output = gem_with_path("inspect", &path, &["--json"]);
    let json = stdout_json(&output);
    assert_eq!(json["format"], "pe");
    assert_eq!(json["pe"], Value::Null);
    assert!(
        json["diagnostics"]
            .as_array()
            .expect("diagnostics")
            .iter()
            .any(|entry| entry["level"] == "error"
                && entry["message"]
                    .as_str()
                    .unwrap_or_default()
                    .contains("PE parse failed"))
    );

    let _ = fs::remove_file(path);
}

#[test]
fn broken_pipe_is_not_reported_as_an_error() {
    use std::process::Stdio;

    let path = temporary_path("gem-broken-pipe");
    let mut bytes = Vec::new();
    for index in 0..20_000 {
        bytes.extend_from_slice(format!("GEM_STRING_{index:08}\0").as_bytes());
    }
    fs::write(&path, &bytes).expect("write string fixture");

    let mut child = Command::new(env!("CARGO_BIN_EXE_gem"))
        .args([
            "strings",
            path.to_str().expect("utf-8 path"),
            "--max-strings",
            "20000",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn gem");

    // Drop the read end to create a broken pipe while gem is still writing.
    drop(child.stdout.take());

    let output = child.wait_with_output().expect("wait for gem");
    assert!(
        output.status.success(),
        "broken pipe should exit successfully: status={:?} stderr={}",
        output.status.code(),
        String::from_utf8_lossy(&output.stderr)
    );

    let _ = fs::remove_file(&path);
}

#[test]
fn json_output_is_deterministic() {
    let path = fixture("elf_x86_64_shared.so");
    let first = gem_with_path("inspect", &path, &["--json"]).stdout;
    let second = gem_with_path("inspect", &path, &["--json"]).stdout;
    assert_eq!(first, second);
}

fn temporary_path(name: &str) -> PathBuf {
    std::env::temp_dir().join(format!("{name}-{}.bin", std::process::id()))
}
