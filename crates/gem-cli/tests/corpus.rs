#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]
use std::fs;
use std::io::{Cursor, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

use gem_core::sha256_hex;
use gem_store::Registry;
use serde_json::Value;
use sevenz_rust2::encoder_options::{AesEncoderOptions, Lzma2Options};
use sevenz_rust2::{ArchiveEntry, ArchiveWriter, Password};
use zip::write::SimpleFileOptions;
use zip::{AesMode, CompressionMethod, ZipWriter};

static COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(label: &str) -> Self {
        let counter = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "gem-cli-corpus-{label}-{}-{counter}",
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

fn pe_a() -> Vec<u8> {
    fs::read(fixture("pe_x86_64.exe")).expect("read PE fixture")
}

fn pe_b() -> Vec<u8> {
    let mut bytes = pe_a();
    bytes
        .get_mut(0x88..0x8c)
        .expect("timestamp offset")
        .copy_from_slice(&[0x11, 0x22, 0x33, 0x44]);
    bytes
}

fn elf_fixture() -> Vec<u8> {
    fs::read(fixture("elf_x86_64_stripped")).expect("read ELF fixture")
}

fn write_file(path: &Path, bytes: &[u8]) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("create parent directory");
    }
    fs::write(path, bytes).expect("write fixture file");
}

fn make_zip(entries: &[(&str, &[u8])], password: Option<&str>) -> Vec<u8> {
    let mut writer = ZipWriter::new(Cursor::new(Vec::new()));
    for (name, data) in entries {
        let options = match password {
            Some(password) => SimpleFileOptions::default()
                .compression_method(CompressionMethod::Stored)
                .with_aes_encryption(AesMode::Aes256, password),
            None => SimpleFileOptions::default().compression_method(CompressionMethod::Deflated),
        };
        writer.start_file(*name, options).expect("start zip entry");
        writer.write_all(data).expect("write zip entry");
    }
    writer.finish().expect("finish zip").into_inner()
}

fn make_zip_with_symlink(name: &str, target: &str) -> Vec<u8> {
    let mut writer = ZipWriter::new(Cursor::new(Vec::new()));
    writer
        .add_symlink(name, target, SimpleFileOptions::default())
        .expect("add zip symlink");
    writer.finish().expect("finish zip").into_inner()
}

fn make_7z(entries: &[(&str, &[u8])], password: Option<&str>) -> Vec<u8> {
    let mut writer = ArchiveWriter::new(Cursor::new(Vec::new())).expect("create 7z writer");
    if let Some(password) = password {
        writer.set_content_methods(vec![
            AesEncoderOptions::new(Password::new(password)).into(),
            Lzma2Options::default().into(),
        ]);
    }
    for (name, data) in entries {
        let entry = ArchiveEntry::new_file(name);
        writer
            .push_archive_entry(entry, Some(Cursor::new(*data)))
            .expect("push 7z entry");
    }
    writer.finish().expect("finish 7z").into_inner()
}

fn gem(args: &[&str], envs: &[(&str, &str)]) -> Output {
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
        "gem failed: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).expect("valid JSON")
}

fn collect_files(root: &Path) -> Vec<PathBuf> {
    let mut files = Vec::new();
    if let Ok(entries) = fs::read_dir(root) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                files.extend(collect_files(&path));
            } else if path.is_file() {
                files.push(path);
            }
        }
    }
    files.sort();
    files
}

fn all_file_bytes(root: &Path) -> Vec<(PathBuf, Vec<u8>)> {
    collect_files(root)
        .into_iter()
        .map(|path| {
            let bytes = fs::read(&path).expect("read data file");
            (path, bytes)
        })
        .collect()
}

fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

fn assert_no_secret_in_data_root(root: &Path, secret: &str) {
    for (path, bytes) in all_file_bytes(root) {
        assert!(
            !contains_bytes(&bytes, secret.as_bytes()),
            "secret found in {}",
            path.display()
        );
    }
}

fn assert_no_loose_executables(root: &Path, expected_cas_files: usize) {
    let samples_root = root.join("samples");
    let cas_files = collect_files(&samples_root);
    assert_eq!(cas_files.len(), expected_cas_files);
    for path in &cas_files {
        let relative = path
            .strip_prefix(&samples_root)
            .expect("path under samples");
        assert_eq!(relative.components().count(), 2);
        let name = path
            .file_name()
            .and_then(|value| value.to_str())
            .expect("utf-8 file name");
        assert_eq!(name.len(), 64);
        assert!(name.chars().all(|character| character.is_ascii_hexdigit()));
        let display = path.display().to_string();
        assert!(!display.contains("sample_a"));
        assert!(!display.contains("evil"));
        assert!(!display.contains(".exe"));
    }
    for path in collect_files(root) {
        if path.starts_with(&samples_root) {
            continue;
        }
        let name = path
            .file_name()
            .and_then(|value| value.to_str())
            .unwrap_or_default();
        assert!(
            name == "registry.sqlite3"
                || name == "registry.sqlite3-wal"
                || name == "registry.sqlite3-shm",
            "unexpected loose file outside CAS: {}",
            path.display()
        );
    }
}

struct MainFixture {
    a: Vec<u8>,
    b: Vec<u8>,
    elf: Vec<u8>,
    pdf: Vec<u8>,
    zip_archive: Vec<u8>,
    sevenz_archive: Vec<u8>,
}

fn build_main_corpus(root: &Path) -> MainFixture {
    let a = pe_a();
    let b = pe_b();
    let elf = elf_fixture();
    let pdf = b"%PDF-1.4\nsynthetic harmless report\n".to_vec();
    let zip_archive = make_zip(&[("sample_a.exe", &a)], Some("infected"));
    let sevenz_archive = make_7z(&[("pe_b.exe", &b), ("sample_a.exe", &a)], None);

    let campaign_a = root.join("APTs/2024/2024.05.01 MockCampaignA");
    write_file(&campaign_a.join("Samples/sample_a.zip"), &zip_archive);
    write_file(&campaign_a.join("Papers/MockCampaignA_Report.pdf"), &pdf);
    let campaign_b = root.join("APTs/2025/2025.02.10 MockCampaignB");
    write_file(&campaign_b.join("Samples/nested.7z"), &sevenz_archive);

    let collection = root.join("Samples/OpenSourceMalware");
    write_file(&collection.join("README.txt"), b"harmless clutter\n");
    write_file(&collection.join("elf_sample"), &elf);

    MainFixture {
        a,
        b,
        elf,
        pdf,
        zip_archive,
        sevenz_archive,
    }
}

#[test]
fn imports_vxug_tree_with_provenance_dedupe_and_deterministic_clusters() {
    let temp = TempDir::new("main");
    let corpus_root = temp.path().join("corpus");
    fs::create_dir_all(&corpus_root).expect("create corpus root");
    let fixture_data = build_main_corpus(&corpus_root);
    let data_root = temp.path().join("data");
    let data_dir = data_root.to_str().expect("utf-8 data dir");
    let corpus_arg = corpus_root.to_str().expect("utf-8 corpus path");

    let output = gem(
        &[
            "corpus",
            "--data-dir",
            data_dir,
            "import",
            "vxug",
            corpus_arg,
            "--archive-password-env",
            "GEM_TEST_ARCHIVE_PASSWORD",
            "--inspect",
            "--json",
        ],
        &[("GEM_TEST_ARCHIVE_PASSWORD", "infected")],
    );
    let summary = json_output(&output);
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(!stdout.contains("infected"));
    assert_eq!(summary["schema_version"], 1);
    assert_eq!(summary["source"], "vx-underground");
    assert_eq!(summary["dry_run"], false);
    assert_eq!(summary["scanned_files"], 5);
    assert_eq!(summary["archives_opened"], 2);
    assert_eq!(summary["archive_entries_seen"], 3);
    assert_eq!(summary["samples_imported"], 3);
    assert_eq!(summary["pe_imported"], 2);
    assert_eq!(summary["elf_imported"], 1);
    assert_eq!(summary["pe_samples_seen"], 3);
    assert_eq!(summary["elf_samples_seen"], 1);
    assert_eq!(summary["duplicate_cas_hits"], 1);
    assert_eq!(summary["provenance_links_created"], 4);
    assert_eq!(summary["duplicate_provenance_links"], 0);
    assert_eq!(summary["cross_collection_provenance_links"], 1);
    assert_eq!(summary["companion_hashes"], 1);
    assert_eq!(summary["skipped_non_binaries"], 1);
    assert_eq!(summary["skipped_format_filtered"], 0);
    assert_eq!(
        summary["diagnostics"]
            .as_array()
            .expect("diagnostics")
            .len(),
        0
    );

    let sha_a = sha256_hex(&fixture_data.a);
    let sha_b = sha256_hex(&fixture_data.b);
    let sha_elf = sha256_hex(&fixture_data.elf);
    let inspections = summary["inspections"].as_array().expect("inspections");
    assert_eq!(inspections.len(), 3);
    let inspection_a = inspections
        .iter()
        .find(|item| item["sha256"] == sha_a)
        .expect("inspection A");
    let inspection_b = inspections
        .iter()
        .find(|item| item["sha256"] == sha_b)
        .expect("inspection B");
    let imphash_a = inspection_a["pe_pivots"]["imphash"]
        .as_str()
        .expect("imphash A");
    let imphash_b = inspection_b["pe_pivots"]["imphash"]
        .as_str()
        .expect("imphash B");
    assert_eq!(imphash_a.len(), 32);
    assert_eq!(imphash_a, imphash_b);
    assert_eq!(inspection_a["pe_triage"]["imphash"], imphash_a);
    assert_eq!(inspection_b["pe_triage"]["imphash"], imphash_b);
    assert_eq!(
        inspection_a["pe_triage"]["overlay"]["sha256"],
        inspection_a["pe_pivots"]["overlay_sha256"]
    );
    assert!(inspection_a["pe_triage"]["anomalies"].is_array());
    let inspection_elf = inspections
        .iter()
        .find(|item| item["sha256"] == sha_elf)
        .expect("inspection ELF");
    assert_eq!(inspection_elf["pe_triage"], Value::Null);
    assert!(inspections.iter().any(|item| item["sha256"] == sha_elf));
    assert!(
        inspection_a["pe_pivots"]["section_sha256"]
            .as_array()
            .is_some_and(|sections| !sections.is_empty())
    );

    assert_no_secret_in_data_root(&data_root, "infected");
    assert_no_loose_executables(&data_root, 3);
    let registry = Registry::open(&data_root).expect("open data root");
    let verification = registry.verify_all().expect("verify all");
    assert_eq!(verification.len(), 3);
    assert!(verification.iter().all(|result| result.intact));

    let stats_output = gem(
        &[
            "corpus",
            "--data-dir",
            data_dir,
            "stats",
            "--source",
            "vx-underground",
            "--json",
        ],
        &[],
    );
    let stats = json_output(&stats_output);
    assert_eq!(stats["provenance_records"], 4);
    assert_eq!(stats["unique_samples"], 3);
    assert_eq!(stats["pe_samples"], 2);
    assert_eq!(stats["elf_samples"], 1);
    assert_eq!(stats["companion_report_references"], 1);
    assert_eq!(stats["cross_collection_samples"], 1);
    assert_eq!(stats["cross_label_samples"], 1);
    let collections = stats["collections"].as_array().expect("collections");
    let apts = collections
        .iter()
        .find(|item| item["collection"] == "APTs")
        .expect("APTs collection");
    assert_eq!(apts["provenance_records"], 3);
    assert_eq!(apts["unique_samples"], 2);
    let open = collections
        .iter()
        .find(|item| item["collection"] == "OpenSourceMalware")
        .expect("OpenSourceMalware collection");
    assert_eq!(open["provenance_records"], 1);
    assert_eq!(open["unique_samples"], 1);
    let filtered_stats = json_output(&gem(
        &[
            "corpus",
            "--data-dir",
            data_dir,
            "stats",
            "--collection",
            "APTs",
            "--json",
        ],
        &[],
    ));
    assert_eq!(filtered_stats["provenance_records"], 3);
    assert_eq!(filtered_stats["unique_samples"], 2);

    let provenance_output = gem(
        &[
            "corpus",
            "--data-dir",
            data_dir,
            "provenance",
            &sha_a,
            "--json",
        ],
        &[],
    );
    let provenance_json = json_output(&provenance_output);
    assert_eq!(provenance_json["schema_version"], 1);
    assert_eq!(provenance_json["sample"]["sha256"], sha_a);
    let provenance = provenance_json["provenance"]
        .as_array()
        .expect("provenance records");
    assert_eq!(provenance.len(), 2);
    let campaign_a = provenance
        .iter()
        .find(|record| record["folder_label"] == "2024.05.01 MockCampaignA")
        .expect("campaign A provenance");
    assert_eq!(campaign_a["source"], "vx-underground");
    assert_eq!(campaign_a["source_url"], "https://vx-underground.org/");
    assert_eq!(campaign_a["origin"], "vx-underground-local-corpus");
    assert_eq!(
        campaign_a["verification_status"],
        "unverified_external_label"
    );
    assert_eq!(campaign_a["collection"], "APTs");
    let chain = campaign_a["archive_chain"]
        .as_array()
        .expect("archive chain");
    assert_eq!(chain.len(), 1);
    assert_eq!(chain[0]["archive_name"], "sample_a.zip");
    assert_eq!(
        chain[0]["archive_sha256"],
        sha256_hex(&fixture_data.zip_archive)
    );
    assert_eq!(chain[0]["member_path"], "sample_a.exe");
    let companions = campaign_a["companion_reports"]
        .as_array()
        .expect("companion reports");
    assert_eq!(companions.len(), 1);
    assert_eq!(companions[0]["filename"], "MockCampaignA_Report.pdf");
    assert_eq!(companions[0]["sha256"], sha256_hex(&fixture_data.pdf));
    assert_eq!(companions[0]["size_bytes"], fixture_data.pdf.len() as u64);

    let campaign_b = provenance
        .iter()
        .find(|record| record["folder_label"] == "2025.02.10 MockCampaignB")
        .expect("campaign B provenance");
    let chain_b = campaign_b["archive_chain"]
        .as_array()
        .expect("archive chain B");
    assert_eq!(chain_b.len(), 1);
    assert_eq!(chain_b[0]["archive_name"], "nested.7z");
    assert_eq!(
        chain_b[0]["archive_sha256"],
        sha256_hex(&fixture_data.sevenz_archive)
    );
    assert_eq!(chain_b[0]["member_path"], "sample_a.exe");
    assert_eq!(
        campaign_b["companion_reports"]
            .as_array()
            .expect("companions B")
            .len(),
        0
    );

    let provenance_b = json_output(&gem(
        &[
            "corpus",
            "--data-dir",
            data_dir,
            "provenance",
            &sha_b,
            "--json",
        ],
        &[],
    ));
    let records_b = provenance_b["provenance"].as_array().expect("provenance B");
    assert_eq!(records_b.len(), 1);
    assert_eq!(records_b[0]["folder_label"], "2025.02.10 MockCampaignB");
    assert_eq!(
        records_b[0]["archive_chain"][0]["archive_name"],
        "nested.7z"
    );
    assert_eq!(records_b[0]["archive_chain"][0]["member_path"], "pe_b.exe");

    let cluster_args = [
        "corpus",
        "--data-dir",
        data_dir,
        "cluster",
        "--by",
        "imphash",
        "--min-size",
        "2",
        "--json",
    ];
    let first_cluster = gem(&cluster_args, &[]);
    let second_cluster = gem(&cluster_args, &[]);
    assert_eq!(first_cluster.stdout, second_cluster.stdout);
    let cluster_report = json_output(&first_cluster);
    assert_eq!(cluster_report["by"], serde_json::json!(["imphash"]));
    assert_eq!(cluster_report["min_size"], 2);
    let clusters = cluster_report["clusters"].as_array().expect("clusters");
    assert_eq!(clusters.len(), 1);
    let cluster = &clusters[0];
    assert_eq!(cluster["pivot"], "imphash");
    assert_eq!(cluster["value"], imphash_a);
    assert_eq!(cluster["evidence_count"], 2);
    assert_eq!(cluster["collections"], serde_json::json!(["APTs"]));
    assert_eq!(cluster["cross_label_collision"], true);
    assert_eq!(cluster["cross_collection_overlap"], false);
    assert_eq!(cluster["lead"], true);
    let cluster_samples = cluster["samples"].as_array().expect("cluster samples");
    assert_eq!(cluster_samples.len(), 2);
    let sample_a = cluster_samples
        .iter()
        .find(|sample| sample["sha256"] == sha_a)
        .expect("sample A cluster");
    assert_eq!(
        sample_a["folder_labels"].as_array().expect("labels").len(),
        2
    );
    let sample_a_companions = sample_a["companion_reports"]
        .as_array()
        .expect("sample A companions");
    assert_eq!(sample_a_companions.len(), 1);
    assert_eq!(
        sample_a_companions[0]["sha256"],
        sha256_hex(&fixture_data.pdf)
    );
    assert_eq!(sample_a["evidence"]["imphash"], imphash_a);
    assert!(
        cluster["gaps"]
            .as_array()
            .is_some_and(|gaps| !gaps.is_empty())
    );
    assert!(
        cluster_report["non_conclusions"]
            .as_array()
            .is_some_and(|items| items.iter().any(|item| item
                .as_str()
                .is_some_and(|text| text.contains("attribution"))))
    );
    let collisions = cluster_report["cross_label_collisions"]
        .as_array()
        .expect("collisions");
    assert_eq!(collisions.len(), 1);
    assert_eq!(collisions[0]["kind"], "cross_label_pivot_collision");
    assert_eq!(collisions[0]["evidence_count"], 2);
    assert_eq!(collisions[0]["lead"], true);
    let overlaps = cluster_report["identical_sha_overlaps"]
        .as_array()
        .expect("overlaps");
    assert_eq!(overlaps.len(), 1);
    assert_eq!(overlaps[0]["kind"], "cross_label_identical_sha_overlap");
    assert_eq!(overlaps[0]["sha256"], sha_a);
    assert_eq!(overlaps[0]["evidence_count"], 2);
    assert_eq!(overlaps[0]["collections"], serde_json::json!(["APTs"]));
    assert_eq!(
        overlaps[0]["folder_labels"]
            .as_array()
            .expect("overlap labels")
            .len(),
        2
    );

    let tlsh_args = [
        "corpus",
        "--data-dir",
        data_dir,
        "cluster",
        "--by",
        "tlsh",
        "--max-distance",
        "30",
        "--json",
    ];
    let first_tlsh = gem(&tlsh_args, &[]);
    let second_tlsh = gem(&tlsh_args, &[]);
    assert_eq!(first_tlsh.stdout, second_tlsh.stdout);
    let tlsh_report = json_output(&first_tlsh);
    assert_eq!(tlsh_report["by"], serde_json::json!(["tlsh"]));
    assert_eq!(tlsh_report["max_tlsh_distance"], 30);
    let tlsh_clusters = tlsh_report["tlsh_clusters"]
        .as_array()
        .expect("tlsh clusters");
    assert_eq!(tlsh_clusters.len(), 1);
    let tlsh_cluster = &tlsh_clusters[0];
    assert_eq!(tlsh_cluster["pivot"], "tlsh");
    assert_eq!(tlsh_cluster["evidence_count"], 2);
    let tlsh_samples = tlsh_cluster["samples"].as_array().expect("tlsh samples");
    assert_eq!(tlsh_samples.len(), 2);
    assert!(tlsh_samples.iter().all(|sample| {
        sample["file_tlsh"]
            .as_str()
            .is_some_and(|digest| digest.starts_with("T1"))
    }));
    let tlsh_pairs = tlsh_cluster["pairwise_distances"]
        .as_array()
        .expect("pairwise distances");
    assert_eq!(tlsh_pairs.len(), 1);
    let distance = tlsh_pairs[0]["distance"].as_u64().expect("distance");
    assert!(distance <= 30);
    assert_eq!(tlsh_cluster["min_distance"], distance);
    assert_eq!(tlsh_cluster["max_distance"], distance);
    assert_eq!(tlsh_cluster["max_distance_threshold"], 30);
    let labels = tlsh_cluster["unverified_external_labels"]
        .as_array()
        .expect("unverified labels");
    assert_eq!(labels.len(), 2);
    assert!(
        labels
            .iter()
            .all(|label| { label["verification_status"] == "unverified_external_label" })
    );

    let all_report = json_output(&gem(
        &[
            "corpus",
            "--data-dir",
            data_dir,
            "cluster",
            "--by",
            "all",
            "--json",
        ],
        &[],
    ));
    assert!(
        all_report["by"]
            .as_array()
            .is_some_and(|pivots| pivots.iter().any(|value| value == "tlsh"))
    );
    assert_eq!(
        all_report["tlsh_clusters"]
            .as_array()
            .expect("all tlsh clusters")
            .len(),
        1
    );

    let dry_root = temp.path().join("dry-data");
    let dry_summary_output = gem(
        &[
            "corpus",
            "--data-dir",
            dry_root.to_str().expect("utf-8 dry dir"),
            "import",
            "vxug",
            corpus_arg,
            "--archive-password",
            "infected",
            "--inspect",
            "--dry-run",
            "--json",
        ],
        &[],
    );
    let dry_summary = json_output(&dry_summary_output);
    assert_eq!(dry_summary["dry_run"], true);
    assert!(!dry_root.exists());
    for field in [
        "scanned_files",
        "archives_opened",
        "archive_entries_seen",
        "samples_imported",
        "pe_imported",
        "elf_imported",
        "duplicate_cas_hits",
        "provenance_links_created",
        "duplicate_provenance_links",
        "cross_collection_provenance_links",
        "companion_hashes",
        "skipped_non_binaries",
        "skipped_format_filtered",
    ] {
        assert_eq!(dry_summary[field], summary[field], "dry-run field {field}");
    }
    assert_eq!(
        dry_summary["inspections"]
            .as_array()
            .expect("dry inspections")
            .len(),
        3
    );
    assert!(!String::from_utf8_lossy(&dry_summary_output.stdout).contains("infected"));

    let filtered_root = temp.path().join("filtered-data");
    let filtered_summary = json_output(&gem(
        &[
            "corpus",
            "--data-dir",
            filtered_root.to_str().expect("utf-8 filtered dir"),
            "import",
            "vxug",
            corpus_arg,
            "--archive-password",
            "infected",
            "--formats",
            "pe",
            "--json",
        ],
        &[],
    ));
    assert_eq!(filtered_summary["samples_imported"], 2);
    assert_eq!(filtered_summary["pe_imported"], 2);
    assert_eq!(filtered_summary["elf_imported"], 0);
    assert_eq!(filtered_summary["skipped_format_filtered"], 1);
    assert_eq!(filtered_summary["duplicate_cas_hits"], 1);
}

#[test]
fn rejects_traversal_bombs_symlinks_depth_and_wrong_passwords_safely() {
    let temp = TempDir::new("safety");
    let corpus_root = temp.path().join("corpus");
    fs::create_dir_all(&corpus_root).expect("create corpus root");
    let collection = corpus_root.join("Samples/OpenSourceMalware");
    let a = pe_a();

    write_file(
        &collection.join("traversal.zip"),
        &make_zip(&[("../evil.exe", &a)], None),
    );
    write_file(
        &collection.join("symlink.zip"),
        &make_zip_with_symlink("link.exe", "target.exe"),
    );
    let bomb_data = vec![0_u8; 2 * 1024 * 1024];
    write_file(
        &collection.join("bomb.zip"),
        &make_zip(&[("bomb.exe", &bomb_data)], None),
    );

    let inner2 = make_zip(&[("deep_a.exe", &a)], None);
    let inner1 = make_zip(&[("inner2.zip", &inner2)], None);
    let top_depth = make_zip(&[("inner1.zip", &inner1)], None);
    write_file(&collection.join("depth.zip"), &top_depth);

    write_file(
        &collection.join("wrong_zip.zip"),
        &make_zip(&[("locked_zip.exe", &a)], Some("real-secret")),
    );
    write_file(
        &collection.join("wrong_7z.7z"),
        &make_7z(&[("locked_7z.exe", &a)], Some("real-secret")),
    );

    let data_root = temp.path().join("data");
    let output = gem(
        &[
            "corpus",
            "--data-dir",
            data_root.to_str().expect("utf-8 data dir"),
            "import",
            "vxug",
            corpus_root.to_str().expect("utf-8 corpus"),
            "--archive-password",
            "wrong-password",
            "--json",
        ],
        &[],
    );
    let summary = json_output(&output);
    assert_eq!(summary["samples_imported"], 0);
    assert_eq!(summary["pe_imported"], 0);
    assert_eq!(summary["provenance_links_created"], 0);
    let diagnostics = summary["diagnostics"].as_array().expect("diagnostics");
    let codes: Vec<&str> = diagnostics
        .iter()
        .filter_map(|item| item["code"].as_str())
        .collect();
    for expected in [
        "unsafe_path",
        "symlink_or_special_entry",
        "compression_ratio_exceeded",
        "max_archive_depth_exceeded",
        "invalid_password",
    ] {
        assert!(
            codes.contains(&expected),
            "missing diagnostic {expected:?}; got {codes:?}"
        );
    }
    assert!(diagnostics.iter().any(|item| {
        item["code"] == "invalid_password"
            && item["archive"]
                .as_str()
                .is_some_and(|archive| archive.ends_with("wrong_7z.7z"))
    }));
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!stdout.contains("wrong-password"));
    assert!(!stdout.contains("real-secret"));
    assert!(!stderr.contains("wrong-password"));
    assert!(!stderr.contains("real-secret"));
    assert_no_secret_in_data_root(&data_root, "wrong-password");
    assert_no_secret_in_data_root(&data_root, "real-secret");
    assert_no_loose_executables(&data_root, 0);
    assert!(!corpus_root.join("evil.exe").exists());
    assert!(
        !corpus_root
            .join("Samples/OpenSourceMalware/evil.exe")
            .exists()
    );
}

#[test]
fn encrypted_archives_require_explicit_passwords() {
    let temp = TempDir::new("passwords");
    let corpus_root = temp.path().join("corpus");
    fs::create_dir_all(&corpus_root).expect("create corpus root");
    let collection = corpus_root.join("Samples/OpenSourceMalware");
    let a = pe_a();
    write_file(
        &collection.join("locked.zip"),
        &make_zip(&[("locked_zip.exe", &a)], Some("infected")),
    );
    write_file(
        &collection.join("locked.7z"),
        &make_7z(&[("locked_7z.exe", &a)], Some("infected")),
    );
    let corpus_arg = corpus_root.to_str().expect("utf-8 corpus");

    let no_password_root = temp.path().join("no-password");
    let no_password_output = gem(
        &[
            "corpus",
            "--data-dir",
            no_password_root.to_str().expect("utf-8 data dir"),
            "import",
            "vxug",
            corpus_arg,
            "--json",
        ],
        &[],
    );
    let no_password = json_output(&no_password_output);
    assert_eq!(no_password["samples_imported"], 0);
    let no_password_diagnostics = no_password["diagnostics"].as_array().expect("diagnostics");
    let no_password_codes: Vec<&str> = no_password_diagnostics
        .iter()
        .filter_map(|item| item["code"].as_str())
        .collect();
    assert!(
        no_password_codes.contains(&"password_required"),
        "codes: {no_password_codes:?}"
    );
    assert!(!String::from_utf8_lossy(&no_password_output.stdout).contains("infected"));

    let wrong_root = temp.path().join("wrong-password");
    let wrong_output = gem(
        &[
            "corpus",
            "--data-dir",
            wrong_root.to_str().expect("utf-8 data dir"),
            "import",
            "vxug",
            corpus_arg,
            "--archive-password",
            "incorrect",
            "--json",
        ],
        &[],
    );
    let wrong = json_output(&wrong_output);
    assert_eq!(wrong["samples_imported"], 0);
    let wrong_diagnostics = wrong["diagnostics"].as_array().expect("diagnostics");
    assert!(
        wrong_diagnostics
            .iter()
            .all(|item| item["code"] == "invalid_password")
    );
    assert_eq!(wrong_diagnostics.len(), 2);
    assert!(!String::from_utf8_lossy(&wrong_output.stdout).contains("incorrect"));
    assert!(!String::from_utf8_lossy(&wrong_output.stdout).contains("infected"));

    let default_root = temp.path().join("default-password");
    let default_summary = json_output(&gem(
        &[
            "corpus",
            "--data-dir",
            default_root.to_str().expect("utf-8 data dir"),
            "import",
            "vxug",
            corpus_arg,
            "--vxug-default-password",
            "--json",
        ],
        &[],
    ));
    assert_eq!(default_summary["samples_imported"], 1);
    assert_eq!(default_summary["duplicate_cas_hits"], 1);
    assert_eq!(default_summary["pe_imported"], 1);
    assert_eq!(
        default_summary["diagnostics"]
            .as_array()
            .expect("diagnostics")
            .len(),
        0
    );
    assert_no_loose_executables(&default_root, 1);

    let missing_env_root = temp.path().join("missing-env");
    let missing_env = gem(
        &[
            "corpus",
            "--data-dir",
            missing_env_root.to_str().expect("utf-8 data dir"),
            "import",
            "vxug",
            corpus_arg,
            "--archive-password-env",
            "GEM_CORPUS_TEST_MISSING_PASSWORD_ENV",
            "--json",
        ],
        &[],
    );
    assert!(!missing_env.status.success());
    let stderr = String::from_utf8_lossy(&missing_env.stderr);
    assert!(stderr.contains("GEM_CORPUS_TEST_MISSING_PASSWORD_ENV"));
    assert!(!missing_env_root.exists());
}

#[test]
fn corpus_ingestion_has_no_network_client_dependencies() {
    let workspace_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let mut manifests = vec![workspace_root.join("Cargo.toml")];
    for crate_name in ["gem-core", "gem-store", "gem-cli"] {
        manifests.push(
            workspace_root
                .join("crates")
                .join(crate_name)
                .join("Cargo.toml"),
        );
    }
    let forbidden = [
        "reqwest",
        "ureq",
        "hyper",
        "curl",
        "isahc",
        "surf",
        "attohttpc",
        "trust-dns",
        "hickory-dns",
        "native-tls",
        "rustls",
    ];
    for manifest in manifests {
        let text = fs::read_to_string(&manifest).expect("read manifest");
        for line in text.lines() {
            let trimmed = line.trim();
            if trimmed.starts_with('#') || trimmed.starts_with("//") {
                continue;
            }
            for name in forbidden {
                assert!(
                    !trimmed.contains(name),
                    "network-related dependency {name:?} found in {}: {trimmed}",
                    manifest.display()
                );
            }
        }
    }
}
