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

use serde_json::Value;

static COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(label: &str) -> Self {
        let counter = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("gem-cli-{label}-{}-{counter}", std::process::id()));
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

fn gem_env(args: &[&str], envs: &[(&str, &Path)]) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_gem"));
    command.args(args);
    for (key, value) in envs {
        command.env(key, value);
    }
    command.output().expect("failed to run gem")
}

fn json_output(output: &Output) -> Value {
    assert!(
        output.status.success(),
        "gem failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).expect("valid JSON")
}

fn sample_args<'a>(data_dir: &'a str, rest: &[&'a str]) -> Vec<&'a str> {
    let mut args = vec!["sample", "--data-dir", data_dir];
    args.extend_from_slice(rest);
    args
}

#[test]
fn import_list_show_flow_is_deterministic() {
    let data = TempDir::new("flow");
    let data_dir = data.path().to_str().expect("utf-8 path");
    let source = fixture("pe_x86_64.exe");
    let source_str = source.to_str().expect("utf-8 path");

    let import = json_output(&gem(&sample_args(
        data_dir,
        &["import", source_str, "--json"],
    )));
    assert_eq!(import["schema_version"], 1);
    assert_eq!(import["status"], "imported");
    let sha256 = import["sample"]["sha256"]
        .as_str()
        .expect("sha256")
        .to_string();
    assert_eq!(sha256.len(), 64);
    assert_eq!(import["sample"]["format"], "pe");
    assert_eq!(import["sample"]["architecture"], "x86_64");
    assert_eq!(import["sample"]["bits"], 64);
    assert_eq!(import["sample"]["endianness"], "little");
    assert_eq!(import["sample"]["size_bytes"], 2070);
    assert!(import["data_root"].as_str().is_some());

    let duplicate = json_output(&gem(&sample_args(
        data_dir,
        &["import", source_str, "--json"],
    )));
    assert_eq!(duplicate["status"], "duplicate");
    assert_eq!(duplicate["sample"]["sha256"], sha256);

    let listed = json_output(&gem(&sample_args(data_dir, &["list", "--json"])));
    let samples = listed["samples"].as_array().expect("samples array");
    assert_eq!(samples.len(), 1);
    assert_eq!(samples[0]["sha256"], sha256);

    let shown = json_output(&gem(&sample_args(data_dir, &["show", &sha256, "--json"])));
    assert_eq!(shown["sample"]["sha256"], sha256);
    assert_eq!(
        shown["sample"]["storage_path"],
        import["sample"]["storage_path"]
    );

    // Re-running list must produce byte-identical ordering.
    let first = gem(&sample_args(data_dir, &["list", "--json"])).stdout;
    let second = gem(&sample_args(data_dir, &["list", "--json"])).stdout;
    assert_eq!(first, second);
}

#[test]
fn verify_detects_tampering_and_exits_nonzero() {
    let data = TempDir::new("tamper");
    let data_dir = data.path().to_str().expect("utf-8 path");
    let source = fixture("elf_x86_64_executable");
    let source_str = source.to_str().expect("utf-8 path");

    let import = json_output(&gem(&sample_args(
        data_dir,
        &["import", source_str, "--json"],
    )));
    let sha256 = import["sample"]["sha256"].as_str().expect("sha256");
    let storage_path = import["sample"]["storage_path"]
        .as_str()
        .expect("storage path");
    let stored = data.path().join(storage_path);

    let stored_bytes = fs::read(&stored).expect("stored bytes");
    let mut tampered = stored_bytes.clone();
    tampered[0] ^= 0xff;
    fs::write(&stored, &tampered).expect("tamper");

    let output = gem(&sample_args(data_dir, &["verify", "--json"]));
    assert!(!output.status.success());
    let report: Value = serde_json::from_slice(&output.stdout).expect("valid JSON");
    assert_eq!(report["all_intact"], false);
    let result = &report["results"][0];
    assert_eq!(result["sample"]["sha256"], sha256);
    assert_eq!(result["intact"], false);
    assert!(
        result["problems"]
            .as_array()
            .expect("problems")
            .iter()
            .any(|problem| problem
                .as_str()
                .unwrap_or_default()
                .contains("sha256 mismatch"))
    );

    // Restoring the original bytes makes verification pass again.
    fs::write(&stored, &stored_bytes).expect("restore");
    let restored = gem(&sample_args(data_dir, &["verify", sha256, "--json"]));
    assert!(restored.status.success());
    let report: Value = serde_json::from_slice(&restored.stdout).expect("valid JSON");
    assert_eq!(report["all_intact"], true);
}

#[test]
fn verify_missing_file_and_unknown_sample_fail() {
    let data = TempDir::new("missing");
    let data_dir = data.path().to_str().expect("utf-8 path");

    let unknown = gem(&sample_args(
        data_dir,
        &["verify", &"0".repeat(64), "--json"],
    ));
    assert!(!unknown.status.success());
    assert!(
        String::from_utf8_lossy(&unknown.stderr).contains("is not registered"),
        "stderr: {}",
        String::from_utf8_lossy(&unknown.stderr)
    );

    let import = json_output(&gem(&sample_args(
        data_dir,
        &[
            "import",
            fixture("pe_x86_64.exe").to_str().expect("utf-8 path"),
            "--json",
        ],
    )));
    let sha256 = import["sample"]["sha256"].as_str().expect("sha256");
    let stored = data
        .path()
        .join(import["sample"]["storage_path"].as_str().expect("path"));
    fs::remove_file(stored).expect("remove stored file");

    let output = gem(&sample_args(data_dir, &["verify", sha256, "--json"]));
    assert!(!output.status.success());
    let report: Value = serde_json::from_slice(&output.stdout).expect("valid JSON");
    assert_eq!(report["all_intact"], false);
    assert_eq!(report["results"][0]["present"], false);
}

#[test]
fn empty_registry_lists_and_verifies_cleanly() {
    let data = TempDir::new("empty");

    let listed = json_output(&gem(&sample_args(
        data.path().to_str().expect("utf-8 path"),
        &["list", "--json"],
    )));
    assert_eq!(listed["samples"], Value::Array(Vec::new()));

    let verified = gem(&sample_args(
        data.path().to_str().expect("utf-8 path"),
        &["verify", "--json"],
    ));
    assert!(verified.status.success());
    let report: Value = serde_json::from_slice(&verified.stdout).expect("valid JSON");
    assert_eq!(report["all_intact"], true);
    assert_eq!(report["results"], Value::Array(Vec::new()));
}

#[test]
fn show_unknown_or_invalid_digest_fails() {
    let data = TempDir::new("show");
    let data_dir = data.path().to_str().expect("utf-8 path");

    let missing = gem(&sample_args(data_dir, &["show", &"a".repeat(64)]));
    assert!(!missing.status.success());
    assert!(String::from_utf8_lossy(&missing.stderr).contains("is not registered"));

    let invalid = gem(&sample_args(data_dir, &["show", "not-a-digest"]));
    assert!(!invalid.status.success());
    assert!(String::from_utf8_lossy(&invalid.stderr).contains("invalid SHA-256"));
}

#[test]
fn text_output_is_informative() {
    let data = TempDir::new("text");
    let data_dir = data.path().to_str().expect("utf-8 path");
    let source_path = fixture("pe_x86_64.exe");
    let source = source_path.to_str().expect("utf-8 path");

    let import = gem(&sample_args(data_dir, &["import", source]));
    assert!(import.status.success());
    let text = String::from_utf8(import.stdout).expect("utf-8");
    assert!(text.starts_with("imported "));
    assert!(text.contains("2070 bytes"));
    assert!(text.contains("samples/"));

    let list = gem(&sample_args(data_dir, &["list"]));
    let text = String::from_utf8(list.stdout).expect("utf-8");
    assert!(text.contains("SHA256"));
    assert!(text.contains("ARCHITECTURE"));

    let verify = gem(&sample_args(data_dir, &["verify"]));
    assert!(verify.status.success());
    assert!(
        String::from_utf8(verify.stdout)
            .expect("utf-8")
            .contains(" ok ")
    );
}

#[test]
fn data_directory_can_come_from_the_environment() {
    let data = TempDir::new("env");
    let source_path = fixture("pe_x86_64.exe");
    let source = source_path.to_str().expect("utf-8 path");

    let import = gem_env(
        &["sample", "import", source, "--json"],
        &[("GEM_DATA_DIR", data.path())],
    );
    let import = json_output(&import);
    assert_eq!(import["status"], "imported");

    let listed = gem_env(
        &["sample", "list", "--json"],
        &[("GEM_DATA_DIR", data.path())],
    );
    let listed = json_output(&listed);
    assert_eq!(listed["samples"].as_array().expect("samples").len(), 1);
}

#[test]
fn data_dir_is_created_on_first_use() {
    let parent = TempDir::new("create");
    let nested = parent.path().join("does/not/exist/yet");
    let nested_str = nested.to_str().expect("utf-8 path");

    let listed = json_output(&gem(&sample_args(nested_str, &["list", "--json"])));
    assert_eq!(listed["samples"], Value::Array(Vec::new()));
    assert!(nested.join("registry.sqlite3").is_file());
}

#[test]
#[cfg(unix)]
fn default_data_root_uses_home_when_environment_is_unset() {
    let home = TempDir::new("home");
    let output = Command::new(env!("CARGO_BIN_EXE_gem"))
        .args(["sample", "list", "--json"])
        .env_clear()
        .env("HOME", home.path())
        .output()
        .expect("failed to run gem");

    assert!(
        output.status.success(),
        "gem failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let expected = home
        .path()
        .join(".local/share/gem")
        .canonicalize()
        .expect("canonical expected root");
    assert!(expected.join("registry.sqlite3").is_file());

    let json: Value = serde_json::from_slice(&output.stdout).expect("valid JSON");
    assert_eq!(
        json["data_root"].as_str(),
        Some(expected.to_str().expect("utf-8 root"))
    );
}

#[test]
fn symlink_import_is_rejected() {
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;

        let data = TempDir::new("symlink");
        let link = data.path().join("link.exe");
        symlink(fixture("pe_x86_64.exe"), &link).expect("create symlink");

        let output = gem(&sample_args(
            data.path().to_str().expect("utf-8 path"),
            &["import", link.to_str().expect("utf-8 path")],
        ));
        assert!(!output.status.success());
        assert!(String::from_utf8_lossy(&output.stderr).contains("symbolic link"));
    }
}
