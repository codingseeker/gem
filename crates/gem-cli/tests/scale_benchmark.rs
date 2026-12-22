#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::fs;
use std::path::Path;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use gem_core::{sha256_hex, tlsh_hash};
use serde_json::Value;

static COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempDir {
    path: std::path::PathBuf,
}

impl TempDir {
    fn new(label: &str) -> Self {
        let counter = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "gem-scale-{label}-{}-{counter}",
            std::process::id()
        ));
        std::fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }
    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn gem() -> Command {
    Command::new(env!("CARGO_BIN_EXE_gem"))
}

fn fixture_bytes(name: &str) -> Vec<u8> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures/binaries")
        .join(name);
    fs::read(path).expect("fixture bytes")
}

fn write_file(path: &Path, bytes: &[u8]) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("mkdir");
    }
    fs::write(path, bytes).expect("write");
}

fn run_json(cmd: &mut Command) -> Value {
    let output = cmd.output().expect("run gem");
    assert!(
        output.status.success(),
        "command failed: status={:?}\nstdout={}\nstderr={}",
        output.status.code(),
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).expect("json output")
}

fn make_variant(base: &[u8], index: u32, cluster: u8) -> Vec<u8> {
    let mut out = base.to_vec();
    // Mutate trailing bytes (overlay/padding area) to keep PE structure/imphash stable
    // while creating deterministic near-duplicate TLSH groups.
    let len = out.len();
    let mut seed = index.wrapping_mul(2654435761) ^ u32::from(cluster);
    for i in 0..32usize {
        let pos = len.saturating_sub(64 + i);
        if pos < len {
            seed = seed.wrapping_mul(1664525).wrapping_add(1013904223);
            let byte = ((seed >> 24) as u8) ^ cluster.wrapping_mul(17) ^ (i as u8);
            out[pos] = byte;
        }
    }
    // Add a small deterministic tail to ensure uniqueness and TLSH variety.
    out.extend_from_slice(&index.to_le_bytes());
    out.extend_from_slice(&[cluster, cluster ^ 0x5a, 0, 0]);
    out
}

#[test]
#[ignore = "release-scale benchmark; run with --release -- --ignored --nocapture"]
fn corpus_scale_benchmark_1000_samples() {
    let temp = TempDir::new("gem-scale");
    let root = temp.path().join("vxug");
    let pe_base = fixture_bytes("pe_x86_64.exe");
    let elf_base = fixture_bytes("elf_x86_64_executable");

    // 900 PE variants in 3 imphash-identical/TLSH-near clusters + 100 ELF variants.
    let mut expected_files = 0usize;
    let staging = temp.path().join("staging");
    for i in 0..900u32 {
        let cluster = (i % 3) as u8;
        let family = match cluster {
            0 => "APT28",
            1 => "Lazarus",
            _ => "FIN7",
        };
        let bytes = make_variant(&pe_base, i, cluster);
        let name = format!("sample_{i:04}.exe");
        let path = staging
            .join("APTs/2024/2024.01.01 ScaleCampaign/Samples")
            .join(family)
            .join(&name);
        write_file(&path, &bytes);
        expected_files += 1;
    }
    for i in 0..100u32 {
        let mut bytes = elf_base.clone();
        // Keep ELF valid-looking but unique by appending a benign note-like tail.
        bytes.extend_from_slice(b"\0GEM_SCALE");
        bytes.extend_from_slice(&i.to_le_bytes());
        let name = format!("elf_{i:04}.bin");
        let path = staging
            .join("APTs/2024/2024.01.01 ScaleCampaign/Samples")
            .join("ELF")
            .join(&name);
        write_file(&path, &bytes);
        expected_files += 1;
    }
    assert_eq!(expected_files, 1000);

    // Pack into a VXUG-style zip tree (deterministic names/order).
    let zip_path = root.join("APTs/2024/2024.01.01 ScaleCampaign/Samples/samples.zip");
    fs::create_dir_all(zip_path.parent().expect("zip parent")).expect("mkdir zip parent");
    let status = Command::new("python3")
        .arg("-c")
        .arg(
            "import os, zipfile, sys
root=sys.argv[1]
zip_path=sys.argv[2]
with zipfile.ZipFile(zip_path,'w',compression=zipfile.ZIP_DEFLATED,compresslevel=9) as z:
    for base,_,files in sorted(os.walk(root)):
        for name in sorted(files):
            full=os.path.join(base,name)
            rel=os.path.relpath(full, root).replace(os.sep,'/')
            z.write(full, rel)
",
        )
        .arg(&staging)
        .arg(&zip_path)
        .status()
        .expect("run python3 zip");
    assert!(status.success(), "zip creation failed");

    let data_dir = temp.path().join("data");

    let t0 = Instant::now();
    let import = run_json(
        gem()
            .arg("corpus")
            .arg("import")
            .arg("vxug")
            .arg(&root)
            .arg("--data-dir")
            .arg(&data_dir)
            .arg("--inspect")
            .arg("--json"),
    );
    let import_ms = t0.elapsed().as_millis();
    assert_eq!(import["schema_version"], 1);
    assert_eq!(import["samples_imported"], 1000);
    assert_eq!(import["skipped_non_binaries"], 0);
    assert!(
        import["diagnostics"]
            .as_array()
            .is_some_and(|d| d.is_empty()),
        "diagnostics: {}",
        import["diagnostics"]
    );

    let t1 = Instant::now();
    let cluster_all = run_json(
        gem()
            .arg("corpus")
            .arg("cluster")
            .arg("--by")
            .arg("all")
            .arg("--data-dir")
            .arg(&data_dir)
            .arg("--json"),
    );
    let cluster_all_ms = t1.elapsed().as_millis();
    let exact_clusters = cluster_all["clusters"].as_array().expect("clusters array");
    // all PE variants share the same imphash from the same base fixture
    assert!(
        exact_clusters
            .iter()
            .any(|c| c["pivot"] == "imphash" && c["evidence_count"].as_u64().unwrap_or(0) >= 900),
        "expected imphash cluster >=900: {}",
        cluster_all["clusters"]
    );

    let t2 = Instant::now();
    let cluster_tlsh = run_json(
        gem()
            .arg("corpus")
            .arg("cluster")
            .arg("--by")
            .arg("tlsh")
            .arg("--max-distance")
            .arg("30")
            .arg("--max-tlsh-samples")
            .arg("2000")
            .arg("--data-dir")
            .arg(&data_dir)
            .arg("--json"),
    );
    let cluster_tlsh_ms = t2.elapsed().as_millis();
    let tlsh_clusters = cluster_tlsh["tlsh_clusters"]
        .as_array()
        .expect("tlsh_clusters");
    assert!(!tlsh_clusters.is_empty(), "expected TLSH clusters");

    // pick one sample sha for query
    let sample_sha = cluster_all["clusters"]
        .as_array()
        .and_then(|arr| arr.iter().find(|c| c["pivot"] == "imphash"))
        .and_then(|c| c["samples"].as_array())
        .and_then(|s| s.first())
        .and_then(|s| s["sha256"].as_str())
        .expect("sample sha");

    let t3 = Instant::now();
    let shared = run_json(
        gem()
            .arg("query")
            .arg("shared")
            .arg(sample_sha)
            .arg("--data-dir")
            .arg(&data_dir)
            .arg("--json"),
    );
    let query_ms = t3.elapsed().as_millis();

    eprintln!(
        "scale_benchmark: files={expected_files} import_ms={import_ms} cluster_all_ms={cluster_all_ms} cluster_tlsh_ms={cluster_tlsh_ms} query_ms={query_ms}"
    );
    eprintln!(
        "scale_benchmark: exact_clusters={} tlsh_clusters={}",
        exact_clusters.len(),
        tlsh_clusters.len()
    );
    eprintln!(
        "scale_benchmark: shared_keys={:?}",
        shared
            .as_object()
            .map(|o| o.keys().cloned().collect::<Vec<_>>())
    );

    // Reasonable completion bounds (generous for CI/containers; release run should be much faster).
    assert!(import_ms < 300_000, "import too slow: {import_ms}ms");
    assert!(
        cluster_all_ms < 120_000,
        "cluster --by all too slow: {cluster_all_ms}ms"
    );
    assert!(
        cluster_tlsh_ms < 300_000,
        "tlsh cluster too slow: {cluster_tlsh_ms}ms"
    );
    assert!(query_ms < 120_000, "query too slow: {query_ms}ms");

    // Query should return a JSON object with some content.
    assert!(shared.is_object(), "shared query should return JSON object");

    // Sanity: TLSH is computed for generated PE variants
    let tlsh = tlsh_hash(&make_variant(&pe_base, 0, 0));
    assert!(tlsh.is_ok(), "tlsh hash failed: {:?}", tlsh.err());
    let _ = sha256_hex(&elf_base);
}
