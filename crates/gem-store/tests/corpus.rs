#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use gem_core::{
    ArchiveChainEntry, CompanionReport, CorpusProvenance, InspectionOptions, VXUG_ORIGIN,
    VXUG_SOURCE_URL, VXUG_VERIFICATION_STATUS, compute_pe_pivots, sha256_hex, tlsh_hash,
};
use gem_store::{CorpusClusterQuery, CorpusPivotKind, ImportStatus, Registry, StoreError};

static COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(label: &str) -> Self {
        let counter = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "gem-store-corpus-{label}-{}-{counter}",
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

fn inspection_options() -> InspectionOptions {
    InspectionOptions {
        include_strings: false,
        max_file_size: 64 * 1024 * 1024,
        ..InspectionOptions::default()
    }
}

fn provenance(label: &str) -> CorpusProvenance {
    CorpusProvenance::vxug(
        "APTs",
        label,
        vec![ArchiveChainEntry {
            archive_sha256: "a".repeat(64),
            archive_name: format!("{label}.zip"),
            member_path: "sample.exe".to_string(),
        }],
        vec![CompanionReport {
            filename: format!("{label}.pdf"),
            sha256: "b".repeat(64),
            size_bytes: 42,
        }],
    )
}

fn count_files(root: &Path) -> usize {
    let mut count = 0;
    if let Ok(entries) = fs::read_dir(root) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                count += count_files(&path);
            } else if path.is_file() {
                count += 1;
            }
        }
    }
    count
}

#[test]
fn provenance_links_dedupe_cas_and_preserve_multiple_labels() {
    let directory = TempDir::new("links");
    let mut registry = Registry::open(directory.path()).expect("open registry");
    let bytes_a = pe_a();
    let bytes_b = pe_b();
    let sha_a = sha256_hex(&bytes_a);
    let sha_b = sha256_hex(&bytes_b);
    assert_ne!(sha_a, sha_b);

    let outcome_a = registry
        .import_bytes(
            &bytes_a,
            Some("campaign-a/sample_a.zip!/sample.exe"),
            &inspection_options(),
        )
        .expect("import A");
    let outcome_b = registry
        .import_bytes(
            &bytes_b,
            Some("campaign-b/nested.7z!/pe_b.exe"),
            &inspection_options(),
        )
        .expect("import B");
    assert_eq!(outcome_a.status, ImportStatus::Imported);
    assert_eq!(outcome_b.status, ImportStatus::Imported);
    assert_eq!(outcome_a.sample.sha256, sha_a);
    assert_eq!(outcome_b.sample.sha256, sha_b);

    let duplicate_a = registry
        .import_bytes(
            &bytes_a,
            Some("campaign-b/nested.7z!/sample_a.exe"),
            &inspection_options(),
        )
        .expect("duplicate A");
    assert_eq!(duplicate_a.status, ImportStatus::Duplicate);
    assert_eq!(duplicate_a.sample.sha256, sha_a);
    assert_eq!(count_files(&registry.root().join("samples")), 2);

    let link_a_campaign_a = registry
        .link_corpus_provenance(&sha_a, &provenance("2024.05.01 MockCampaignA"))
        .expect("link A campaign A");
    assert!(link_a_campaign_a.created);
    assert_eq!(link_a_campaign_a.total_links_for_sample, 1);
    assert_eq!(link_a_campaign_a.distinct_folder_labels_for_sample, 1);

    let link_b = registry
        .link_corpus_provenance(&sha_b, &provenance("2025.02.10 MockCampaignB"))
        .expect("link B campaign B");
    assert!(link_b.created);

    let link_a_campaign_b = registry
        .link_corpus_provenance(&sha_a, &provenance("2025.02.10 MockCampaignB"))
        .expect("link A campaign B");
    assert!(link_a_campaign_b.created);
    assert_eq!(link_a_campaign_b.total_links_for_sample, 2);
    assert_eq!(link_a_campaign_b.distinct_folder_labels_for_sample, 2);
    assert_eq!(link_a_campaign_b.distinct_collections_for_sample, 1);

    let repeated = registry
        .link_corpus_provenance(&sha_a, &provenance("2025.02.10 MockCampaignB"))
        .expect("repeat link");
    assert!(!repeated.created);
    assert_eq!(repeated.total_links_for_sample, 2);

    let records = registry
        .provenance_for_sample(&sha_a)
        .expect("provenance for A");
    assert_eq!(records.len(), 2);
    assert_eq!(records[0].folder_label, "2024.05.01 MockCampaignA");
    assert_eq!(records[1].folder_label, "2025.02.10 MockCampaignB");
    for record in &records {
        assert_eq!(record.source, "vx-underground");
        assert_eq!(record.source_url, VXUG_SOURCE_URL);
        assert_eq!(record.origin, VXUG_ORIGIN);
        assert_eq!(record.verification_status, VXUG_VERIFICATION_STATUS);
        assert_eq!(record.archive_chain.len(), 1);
        assert_eq!(record.companion_reports.len(), 1);
    }

    let stats = registry
        .corpus_stats(Some("vx-underground"), None)
        .expect("stats");
    assert_eq!(stats.provenance_records, 3);
    assert_eq!(stats.unique_samples, 2);
    assert_eq!(stats.pe_samples, 2);
    assert_eq!(stats.elf_samples, 0);
    assert_eq!(stats.companion_report_references, 3);
    assert_eq!(stats.cross_collection_samples, 1);
    assert_eq!(stats.cross_label_samples, 1);
    assert_eq!(stats.collections.len(), 1);
    assert_eq!(stats.collections[0].collection, "APTs");
    assert_eq!(stats.collections[0].provenance_records, 3);
    assert_eq!(stats.collections[0].unique_samples, 2);

    let filtered = registry
        .corpus_stats(Some("vx-underground"), Some("APTs"))
        .expect("filtered stats");
    assert_eq!(filtered.provenance_records, 3);
    let no_match = registry
        .corpus_stats(None, Some("OpenSourceMalware"))
        .expect("no match stats");
    assert_eq!(no_match.provenance_records, 0);

    let query = CorpusClusterQuery {
        source: Some("vx-underground".to_string()),
        collection: None,
        pivots: vec![CorpusPivotKind::Imphash],
        min_size: 2,
        max_tlsh_distance: gem_core::DEFAULT_TLSH_MAX_DISTANCE,
        max_tlsh_samples: gem_store::DEFAULT_MAX_TLSH_SAMPLES,
    };
    let report = registry.cluster_corpus(&query).expect("cluster");
    assert_eq!(report.by, vec!["imphash".to_string()]);
    assert_eq!(report.clusters.len(), 1);
    let cluster = &report.clusters[0];
    assert_eq!(cluster.evidence_count, 2);
    assert_eq!(cluster.samples.len(), 2);
    assert!(cluster.cross_label_collision);
    assert!(!cluster.cross_collection_overlap);
    assert!(cluster.lead);
    assert_eq!(cluster.collections, vec!["APTs".to_string()]);
    assert_eq!(cluster.folder_labels.len(), 2);
    assert!(cluster.samples.iter().any(|sample| sample.sha256 == sha_a));
    assert!(cluster.samples.iter().any(|sample| sample.sha256 == sha_b));
    let sample_a = cluster
        .samples
        .iter()
        .find(|sample| sample.sha256 == sha_a)
        .expect("sample A in cluster");
    assert_eq!(sample_a.folder_labels.len(), 2);
    assert_eq!(sample_a.companion_reports.len(), 2);
    let pivots_a = compute_pe_pivots(&bytes_a);
    assert_eq!(sample_a.evidence.imphash, pivots_a.imphash);
    assert_eq!(
        sample_a.evidence.imphash.as_deref(),
        Some(cluster.value.as_str())
    );
    assert!(
        cluster
            .gaps
            .iter()
            .any(|gap| gap.contains("investigative lead"))
    );
    assert!(
        report
            .non_conclusions
            .iter()
            .any(|item| item.contains("attribution"))
    );
    assert_eq!(report.identical_sha_overlaps.len(), 1);
    assert_eq!(
        report.identical_sha_overlaps[0].kind,
        "cross_label_identical_sha_overlap"
    );
    assert_eq!(
        report.identical_sha_overlaps[0].sha256.as_deref(),
        Some(sha_a.as_str())
    );
}

#[test]
fn tlsh_clusters_are_deterministic_components_with_pairwise_distances() {
    let directory = TempDir::new("tlsh");
    let mut registry = Registry::open(directory.path()).expect("open registry");
    let bytes_a = fs::read(fixture("pe_tlsh_similar_a.exe")).expect("read fixture A");
    let bytes_b = fs::read(fixture("pe_tlsh_similar_b.exe")).expect("read fixture B");
    let sha_a = sha256_hex(&bytes_a);
    let sha_b = sha256_hex(&bytes_b);
    let tlsh_a = tlsh_hash(&bytes_a).expect("hash A");
    let tlsh_b = tlsh_hash(&bytes_b).expect("hash B");
    let expected_distance = gem_core::tlsh_distance(&tlsh_a, &tlsh_b).expect("distance");
    assert!(expected_distance < gem_core::DEFAULT_TLSH_MAX_DISTANCE);

    for bytes in [&bytes_a, &bytes_b] {
        registry
            .import_bytes(bytes, None, &inspection_options())
            .expect("import sample");
    }
    registry
        .link_corpus_provenance(&sha_a, &provenance("campaign-a"))
        .expect("link A");
    registry
        .link_corpus_provenance(&sha_b, &provenance("campaign-b"))
        .expect("link B");

    let query = CorpusClusterQuery {
        source: Some("vx-underground".to_string()),
        collection: None,
        pivots: vec![CorpusPivotKind::Tlsh],
        min_size: 2,
        max_tlsh_distance: gem_core::DEFAULT_TLSH_MAX_DISTANCE,
        max_tlsh_samples: gem_store::DEFAULT_MAX_TLSH_SAMPLES,
    };
    let first = registry.cluster_corpus(&query).expect("cluster first");
    let second = registry.cluster_corpus(&query).expect("cluster second");
    assert_eq!(first, second);
    assert_eq!(first.max_tlsh_distance, 30);
    assert!(first.clusters.is_empty());
    assert_eq!(first.tlsh_clusters.len(), 1);
    let cluster = &first.tlsh_clusters[0];
    assert_eq!(cluster.pivot, "tlsh");
    assert_eq!(cluster.evidence_count, 2);
    assert_eq!(cluster.sample_sha256s.len(), 2);
    assert_eq!(cluster.pairwise_distances.len(), 1);
    assert_eq!(cluster.pairwise_distances[0].distance, expected_distance);
    assert_eq!(cluster.min_distance, expected_distance);
    assert_eq!(cluster.max_distance, expected_distance);
    assert_eq!(cluster.unverified_external_labels.len(), 2);
    assert!(
        cluster
            .unverified_external_labels
            .iter()
            .all(|label| label.verification_status == VXUG_VERIFICATION_STATUS)
    );
    assert!(cluster.cross_label_collision);
    assert!(!cluster.cross_collection_overlap);
    assert_eq!(cluster.samples.len(), 2);
    assert!(
        cluster
            .gaps
            .iter()
            .any(|gap| gap.contains("fuzzy structural lead"))
    );

    let strict = CorpusClusterQuery {
        max_tlsh_distance: expected_distance.saturating_sub(1),
        ..query
    };
    let strict_report = registry.cluster_corpus(&strict).expect("cluster strict");
    assert!(strict_report.tlsh_clusters.is_empty());
}

#[test]
fn provenance_rejects_unknown_sample_and_confirmed_attribution_status() {
    let directory = TempDir::new("reject");
    let mut registry = Registry::open(directory.path()).expect("open registry");
    let missing_sha = "0".repeat(64);
    let error = registry
        .link_corpus_provenance(&missing_sha, &provenance("missing"))
        .expect_err("unknown sample must be rejected");
    assert!(matches!(error, StoreError::NotFound { .. }));

    let bytes = pe_a();
    let sha = sha256_hex(&bytes);
    registry
        .import_bytes(&bytes, None, &inspection_options())
        .expect("import");
    let mut invalid = provenance("invalid");
    invalid.verification_status = "confirmed_attribution".to_string();
    let error = registry
        .link_corpus_provenance(&sha, &invalid)
        .expect_err("confirmed status must be rejected");
    assert!(matches!(error, StoreError::InvalidIdentifier { .. }));

    let mut invalid_origin = provenance("invalid-origin");
    invalid_origin.origin = "external".to_string();
    let error = registry
        .link_corpus_provenance(&sha, &invalid_origin)
        .expect_err("non-corpus origin must be rejected");
    assert!(matches!(error, StoreError::InvalidIdentifier { .. }));
}
