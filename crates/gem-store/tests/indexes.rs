#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use gem_store::Registry;
use rusqlite::Connection;

static COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(label: &str) -> Self {
        let counter = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "gem-store-indexes-{label}-{}-{counter}",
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

fn plan(db: &Connection, sql: &str) -> Vec<String> {
    let mut stmt = db
        .prepare(&format!("EXPLAIN QUERY PLAN {sql}"))
        .expect("prepare");
    let rows = stmt
        .query_map([], |row| row.get::<_, String>(3))
        .expect("query");
    rows.map(|r| r.expect("row")).collect()
}

#[test]
fn correlation_indexes_are_used() {
    let dir = TempDir::new("idx");
    let _registry = Registry::open(dir.path()).expect("open");
    let db = Connection::open(dir.path().join("registry.sqlite3")).expect("open sqlite");

    let obs_type = plan(
        &db,
        "SELECT observation_id FROM observations WHERE observation_type='capability' AND normalized_value='abc'",
    )
    .join(" ");
    assert!(
        obs_type.contains("idx_observations_type_normalized"),
        "plan: {obs_type}"
    );

    let tlsh = plan(
        &db,
        "SELECT observation_id FROM observations WHERE custom_type='file.tlsh' AND normalized_value='T1...'",
    )
    .join(" ");
    assert!(
        tlsh.contains("idx_observations_custom_normalized"),
        "plan: {tlsh}"
    );

    let provenance = plan(
        &db,
        "SELECT provenance_id FROM corpus_provenance WHERE collection='vxug' AND folder_label='APT'",
    )
    .join(" ");
    assert!(
        provenance.contains("idx_corpus_provenance_collection_label"),
        "plan: {provenance}"
    );

    let sample_tlsh = plan(
        &db,
        "SELECT observation_id FROM observations WHERE sample_sha256='abc' AND custom_type='file.tlsh'",
    )
    .join(" ");
    assert!(
        sample_tlsh.contains("idx_observations_sample_custom_type"),
        "plan: {sample_tlsh}"
    );

    let tag_lookup = plan(&db, "SELECT sample_sha256 FROM sample_tags WHERE tag='apt'").join(" ");
    assert!(
        tag_lookup.contains("idx_sample_tags_tag"),
        "plan: {tag_lookup}"
    );

    let note_lookup = plan(
        &db,
        "SELECT note_id FROM sample_notes WHERE sample_sha256='abc'",
    )
    .join(" ");
    assert!(
        note_lookup.contains("idx_sample_notes_sample"),
        "plan: {note_lookup}"
    );

    let case_lookup = plan(
        &db,
        "SELECT case_id FROM case_samples WHERE sample_sha256='abc'",
    )
    .join(" ");
    assert!(
        case_lookup.contains("idx_case_samples_sample"),
        "plan: {case_lookup}"
    );
}
