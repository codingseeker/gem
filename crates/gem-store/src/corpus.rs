//! Corpus provenance persistence, statistics, and exact-pivot clustering.

use std::collections::{BTreeMap, BTreeSet};

use gem_core::{
    ArchiveChainEntry, CompanionReport, CorpusProvenance, PePivots, VXUG_ORIGIN,
    VXUG_VERIFICATION_STATUS, compute_pe_pivots, tlsh_distance, tlsh_hash,
};
use rusqlite::{Row, params};

use crate::error::StoreError;
use crate::model::{
    CORPUS_SCHEMA_VERSION, ClusterProvenanceRef, ClusterSample, CorpusCluster, CorpusClusterQuery,
    CorpusClusterReport, CorpusCollectionStats, CorpusLead, CorpusPivotKind, CorpusSampleRecord,
    CorpusStats, CorpusTlshCluster, CorpusTlshLabel, ProvenanceLinkOutcome, StoredCorpusProvenance,
    TlshNeighbor, TlshPairwiseDistance,
};
use crate::paths::validate_sha256;
use crate::registry::{Registry, now_unix};

pub(crate) const SCHEMA_V3: &str = "
CREATE TABLE corpus_provenance (
    provenance_id          INTEGER PRIMARY KEY,
    sample_sha256          TEXT NOT NULL REFERENCES samples(sha256) ON DELETE RESTRICT,
    source                 TEXT NOT NULL CHECK (length(source) > 0),
    source_url             TEXT NOT NULL CHECK (length(source_url) > 0),
    origin                 TEXT NOT NULL CHECK (origin = 'vx-underground-local-corpus'),
    collection             TEXT NOT NULL CHECK (length(collection) > 0),
    folder_label           TEXT NOT NULL CHECK (length(folder_label) > 0),
    verification_status    TEXT NOT NULL CHECK (verification_status = 'unverified_external_label'),
    archive_chain_json     TEXT NOT NULL,
    companion_reports_json TEXT NOT NULL,
    ingested_at_unix       INTEGER NOT NULL CHECK (ingested_at_unix >= 0),
    UNIQUE (sample_sha256, source, collection, folder_label, archive_chain_json, companion_reports_json)
) STRICT;

CREATE INDEX idx_corpus_provenance_sample ON corpus_provenance(sample_sha256, provenance_id);
CREATE INDEX idx_corpus_provenance_source_collection ON corpus_provenance(source, collection);
";

const SELECT_PROVENANCE: &str = "SELECT provenance_id, sample_sha256, source, source_url, \
    origin, collection, folder_label, verification_status, archive_chain_json, \
    companion_reports_json, ingested_at_unix FROM corpus_provenance";

impl Registry {
    /// Attach one corpus provenance record to a registered sample.
    ///
    /// Repeating an identical link is idempotent. Distinct archive chains,
    /// collections, or folder labels on the same sample digest create multiple
    /// provenance links while keeping one content-addressed sample blob.
    pub fn link_corpus_provenance(
        &mut self,
        sample_sha256: &str,
        provenance: &CorpusProvenance,
    ) -> Result<ProvenanceLinkOutcome, StoreError> {
        validate_sha256(sample_sha256)?;
        validate_provenance(provenance)?;

        if self.find(sample_sha256)?.is_none() {
            return Err(StoreError::NotFound {
                sha256: sample_sha256.to_string(),
            });
        }

        let archive_chain_json =
            serde_json::to_string(&provenance.archive_chain).map_err(|error| {
                StoreError::InvalidStoredJson {
                    context: "corpus_provenance.archive_chain".to_string(),
                    detail: error.to_string(),
                }
            })?;
        let companion_reports_json =
            serde_json::to_string(&provenance.companion_reports).map_err(|error| {
                StoreError::InvalidStoredJson {
                    context: "corpus_provenance.companion_reports".to_string(),
                    detail: error.to_string(),
                }
            })?;
        let ingested_at_unix = now_unix();

        let external_tx = self.in_external_transaction();
        let inserted_sql = "INSERT OR IGNORE INTO corpus_provenance (
                sample_sha256, source, source_url, origin, collection, folder_label,
                verification_status, archive_chain_json, companion_reports_json,
                ingested_at_unix
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)";
        let inserted_params = params![
            sample_sha256,
            provenance.source,
            provenance.source_url,
            provenance.origin,
            provenance.collection,
            provenance.folder_label,
            provenance.verification_status,
            archive_chain_json,
            companion_reports_json,
            ingested_at_unix,
        ];

        if external_tx {
            let inserted = self.connection.execute(inserted_sql, inserted_params)?;
            let record = if inserted > 0 {
                let provenance_id = self.connection.last_insert_rowid();
                let mapped: Result<StoredCorpusProvenance, StoreError> =
                    self.connection.query_row(
                        &format!("{SELECT_PROVENANCE} WHERE provenance_id = ?1"),
                        params![provenance_id],
                        map_provenance_row,
                    )?;
                mapped?
            } else {
                let mapped: Result<StoredCorpusProvenance, StoreError> =
                    self.connection.query_row(
                        &format!(
                            "{SELECT_PROVENANCE} WHERE sample_sha256 = ?1 AND source = ?2 \
                         AND collection = ?3 AND folder_label = ?4 AND archive_chain_json = ?5 \
                         AND companion_reports_json = ?6"
                        ),
                        params![
                            sample_sha256,
                            provenance.source,
                            provenance.collection,
                            provenance.folder_label,
                            archive_chain_json,
                            companion_reports_json,
                        ],
                        map_provenance_row,
                    )?;
                mapped?
            };

            let total_links = count_i64(&self.connection, "COUNT(*)", sample_sha256)?;
            let distinct_collections = count_i64(
                &self.connection,
                "COUNT(DISTINCT collection)",
                sample_sha256,
            )?;
            let distinct_folder_labels = count_i64(
                &self.connection,
                "COUNT(DISTINCT folder_label)",
                sample_sha256,
            )?;

            return Ok(ProvenanceLinkOutcome {
                created: inserted > 0,
                record,
                total_links_for_sample: total_links,
                distinct_collections_for_sample: distinct_collections,
                distinct_folder_labels_for_sample: distinct_folder_labels,
            });
        }

        let transaction = self.connection.transaction()?;
        let inserted = transaction.execute(inserted_sql, inserted_params)?;

        let record = if inserted > 0 {
            let provenance_id = transaction.last_insert_rowid();
            let mapped: Result<StoredCorpusProvenance, StoreError> = transaction.query_row(
                &format!("{SELECT_PROVENANCE} WHERE provenance_id = ?1"),
                params![provenance_id],
                map_provenance_row,
            )?;
            mapped?
        } else {
            let mapped: Result<StoredCorpusProvenance, StoreError> = transaction.query_row(
                &format!(
                    "{SELECT_PROVENANCE} WHERE sample_sha256 = ?1 AND source = ?2 \
                     AND collection = ?3 AND folder_label = ?4 AND archive_chain_json = ?5 \
                     AND companion_reports_json = ?6"
                ),
                params![
                    sample_sha256,
                    provenance.source,
                    provenance.collection,
                    provenance.folder_label,
                    archive_chain_json,
                    companion_reports_json,
                ],
                map_provenance_row,
            )?;
            mapped?
        };

        let total_links = count_i64(&transaction, "COUNT(*)", sample_sha256)?;
        let distinct_collections =
            count_i64(&transaction, "COUNT(DISTINCT collection)", sample_sha256)?;
        let distinct_folder_labels =
            count_i64(&transaction, "COUNT(DISTINCT folder_label)", sample_sha256)?;
        transaction.commit()?;

        Ok(ProvenanceLinkOutcome {
            created: inserted > 0,
            record,
            total_links_for_sample: total_links,
            distinct_collections_for_sample: distinct_collections,
            distinct_folder_labels_for_sample: distinct_folder_labels,
        })
    }

    /// Return provenance records for one sample digest in deterministic order.
    pub fn provenance_for_sample(
        &self,
        sha256: &str,
    ) -> Result<Vec<StoredCorpusProvenance>, StoreError> {
        validate_sha256(sha256)?;
        if self.find(sha256)?.is_none() {
            return Err(StoreError::NotFound {
                sha256: sha256.to_string(),
            });
        }
        let mut statement = self.connection.prepare(&format!(
            "{SELECT_PROVENANCE} WHERE sample_sha256 = ?1 \
             ORDER BY collection ASC, folder_label ASC, provenance_id ASC"
        ))?;
        let rows = statement.query_map(params![sha256], map_provenance_row)?;
        collect_provenance_rows(rows)
    }

    /// Return provenance records matching optional source and collection filters.
    pub fn corpus_provenance_records(
        &self,
        source: Option<&str>,
        collection: Option<&str>,
    ) -> Result<Vec<StoredCorpusProvenance>, StoreError> {
        let mut statement = self.connection.prepare(&format!(
            "{SELECT_PROVENANCE} WHERE (?1 IS NULL OR source = ?1) \
             AND (?2 IS NULL OR collection = ?2) \
             ORDER BY sample_sha256 ASC, collection ASC, folder_label ASC, provenance_id ASC"
        ))?;
        let rows = statement.query_map(params![source, collection], map_provenance_row)?;
        collect_provenance_rows(rows)
    }

    /// Return corpus samples joined with their matching provenance links.
    pub fn corpus_samples(
        &self,
        source: Option<&str>,
        collection: Option<&str>,
    ) -> Result<Vec<CorpusSampleRecord>, StoreError> {
        let records = self.corpus_provenance_records(source, collection)?;
        let mut grouped: BTreeMap<String, Vec<StoredCorpusProvenance>> = BTreeMap::new();
        for record in records {
            grouped
                .entry(record.sample_sha256.clone())
                .or_default()
                .push(record);
        }
        let mut samples = Vec::with_capacity(grouped.len());
        for (sha256, provenance) in grouped {
            if let Some(sample) = self.find(&sha256)? {
                samples.push(CorpusSampleRecord { sample, provenance });
            }
        }
        Ok(samples)
    }

    /// Compute deterministic corpus statistics under optional filters.
    pub fn corpus_stats(
        &self,
        source: Option<&str>,
        collection: Option<&str>,
    ) -> Result<CorpusStats, StoreError> {
        let records = self.corpus_provenance_records(source, collection)?;
        let mut unique_samples = BTreeSet::new();
        let mut collections: BTreeMap<String, (u64, BTreeSet<String>)> = BTreeMap::new();
        let mut folder_labels = BTreeSet::new();
        let mut sample_labels: BTreeMap<String, (BTreeSet<String>, BTreeSet<String>)> =
            BTreeMap::new();
        let mut companion_report_references = 0_u64;

        for record in &records {
            unique_samples.insert(record.sample_sha256.clone());
            folder_labels.insert(record.folder_label.clone());
            companion_report_references =
                companion_report_references.saturating_add(record.companion_reports.len() as u64);
            let entry = collections
                .entry(record.collection.clone())
                .or_insert_with(|| (0, BTreeSet::new()));
            entry.0 = entry.0.saturating_add(1);
            entry.1.insert(record.sample_sha256.clone());
            let labels = sample_labels
                .entry(record.sample_sha256.clone())
                .or_insert_with(|| (BTreeSet::new(), BTreeSet::new()));
            labels.0.insert(record.collection.clone());
            labels.1.insert(record.folder_label.clone());
        }

        let mut pe_samples = 0_u64;
        let mut elf_samples = 0_u64;
        for sha256 in &unique_samples {
            if let Some(sample) = self.find(sha256)? {
                match sample.format.as_str() {
                    "pe" => pe_samples = pe_samples.saturating_add(1),
                    "elf" => elf_samples = elf_samples.saturating_add(1),
                    _ => {}
                }
            }
        }

        let cross_collection_samples = sample_labels
            .values()
            .filter(|(collections, labels)| collections.len() > 1 || labels.len() > 1)
            .count() as u64;
        let cross_label_samples = sample_labels
            .values()
            .filter(|(_, labels)| labels.len() > 1)
            .count() as u64;

        let collection_stats = collections
            .into_iter()
            .map(
                |(collection, (provenance_records, samples))| CorpusCollectionStats {
                    collection,
                    provenance_records,
                    unique_samples: samples.len() as u64,
                },
            )
            .collect();

        Ok(CorpusStats {
            schema_version: CORPUS_SCHEMA_VERSION,
            source_filter: source.map(str::to_string),
            collection_filter: collection.map(str::to_string),
            provenance_records: records.len() as u64,
            unique_samples: unique_samples.len() as u64,
            pe_samples,
            elf_samples,
            companion_report_references,
            cross_collection_samples,
            cross_label_samples,
            collections: collection_stats,
            folder_labels: folder_labels.into_iter().collect(),
        })
    }

    /// Find stored samples whose full-file TLSH digest is within
    /// `max_distance` of `current_tlsh`, excluding `sample_sha256` itself.
    ///
    /// Uses persisted `file.tlsh` observations when present and falls back to
    /// hashing verified stored bytes. Results are ordered by distance then
    /// SHA-256 for deterministic output.
    pub fn tlsh_neighbors(
        &self,
        sample_sha256: &str,
        current_tlsh: &str,
        max_distance: u32,
    ) -> Result<Vec<TlshNeighbor>, StoreError> {
        validate_sha256(sample_sha256)?;
        let mut neighbors = Vec::new();
        for sample in self.list()? {
            if sample.sha256 == sample_sha256 {
                continue;
            }
            let observations = self.observations_by_sample(&sample.sha256, &Default::default())?;
            let stored_tlsh = observations
                .iter()
                .find(|entry| entry.observation.custom_type.as_deref() == Some("file.tlsh"))
                .and_then(|entry| {
                    entry
                        .observation
                        .normalized_value
                        .clone()
                        .or_else(|| Some(entry.observation.value.clone()))
                });
            let stored_tlsh = match stored_tlsh {
                Some(value) => value,
                None => {
                    let bytes = match self
                        .read_sample_bytes(&sample.sha256, gem_core::DEFAULT_MAX_FILE_SIZE)
                    {
                        Ok(bytes) => bytes,
                        Err(_) => continue,
                    };
                    match tlsh_hash(&bytes) {
                        Ok(digest) => digest,
                        Err(_) => continue,
                    }
                }
            };
            let Ok(distance) = tlsh_distance(current_tlsh, &stored_tlsh) else {
                continue;
            };
            if distance <= max_distance {
                neighbors.push(TlshNeighbor {
                    sha256: sample.sha256,
                    distance,
                    tlsh: stored_tlsh,
                });
            }
        }
        neighbors.sort_by(|left, right| {
            left.distance
                .cmp(&right.distance)
                .then_with(|| left.sha256.cmp(&right.sha256))
        });
        Ok(neighbors)
    }

    /// Build deterministic exact-pivot clusters and investigative overlap leads.
    pub fn cluster_corpus(
        &self,
        query: &CorpusClusterQuery,
    ) -> Result<CorpusClusterReport, StoreError> {
        if query.min_size == 0 {
            return Err(StoreError::InvalidIdentifier {
                value: "0".to_string(),
                detail: "minimum cluster size must be at least 1".to_string(),
            });
        }
        let pivots: Vec<CorpusPivotKind> = if query.pivots.is_empty() {
            CorpusPivotKind::ALL.to_vec()
        } else {
            let mut selected = query.pivots.clone();
            selected.sort();
            selected.dedup();
            selected
        };

        let mut records =
            self.corpus_samples(query.source.as_deref(), query.collection.as_deref())?;
        records.sort_by(|left, right| left.sample.sha256.cmp(&right.sample.sha256));
        let mut cluster_samples = Vec::with_capacity(records.len());
        let mut pivot_map: BTreeMap<(usize, String), BTreeSet<usize>> = BTreeMap::new();

        for record in &records {
            let bytes =
                self.read_sample_bytes(&record.sample.sha256, gem_core::DEFAULT_MAX_FILE_SIZE)?;
            let (evidence, elf_evidence) = if record.sample.format == "pe" {
                (compute_pe_pivots(&bytes), gem_core::ElfPivots::default())
            } else if record.sample.format == "elf" {
                (PePivots::default(), gem_core::compute_elf_pivots(&bytes))
            } else {
                (PePivots::default(), gem_core::ElfPivots::default())
            };
            let file_tlsh = tlsh_hash(&bytes).ok();
            let provenance: Vec<ClusterProvenanceRef> = record
                .provenance
                .iter()
                .map(|entry| ClusterProvenanceRef {
                    source: entry.source.clone(),
                    source_url: entry.source_url.clone(),
                    origin: entry.origin.clone(),
                    collection: entry.collection.clone(),
                    folder_label: entry.folder_label.clone(),
                    verification_status: entry.verification_status.clone(),
                    archive_chain: entry.archive_chain.clone(),
                    companion_reports: entry.companion_reports.clone(),
                })
                .collect();
            let collections = sorted_unique(provenance.iter().map(|entry| &entry.collection));
            let folder_labels = sorted_unique(provenance.iter().map(|entry| &entry.folder_label));
            let companion_reports = merge_companion_reports(
                provenance
                    .iter()
                    .flat_map(|entry| entry.companion_reports.iter()),
            );
            let sample = ClusterSample {
                sha256: record.sample.sha256.clone(),
                size_bytes: record.sample.size_bytes,
                format: record.sample.format.clone(),
                provenance,
                collections,
                folder_labels,
                companion_reports,
                evidence,
                elf_evidence,
                file_tlsh,
            };
            let sample_index = cluster_samples.len();
            for (pivot_index, pivot_kind) in pivots.iter().enumerate() {
                if *pivot_kind == CorpusPivotKind::Tlsh {
                    continue;
                }
                for value in pivot_values(*pivot_kind, &sample.evidence, &sample.elf_evidence) {
                    pivot_map
                        .entry((pivot_index, value))
                        .or_default()
                        .insert(sample_index);
                }
            }
            cluster_samples.push(sample);
        }

        let mut clusters = Vec::new();
        for ((pivot_index, value), indices) in pivot_map {
            if indices.len() < query.min_size {
                continue;
            }
            let Some(pivot_kind) = pivots.get(pivot_index).copied() else {
                continue;
            };
            let samples: Vec<ClusterSample> = indices
                .iter()
                .filter_map(|index| cluster_samples.get(*index).cloned())
                .collect();
            let collections =
                sorted_unique(samples.iter().flat_map(|sample| sample.collections.iter()));
            let folder_labels = sorted_unique(
                samples
                    .iter()
                    .flat_map(|sample| sample.folder_labels.iter()),
            );
            let companion_reports = merge_companion_reports(
                samples
                    .iter()
                    .flat_map(|sample| sample.companion_reports.iter()),
            );
            let gaps = pivot_gaps(pivot_kind);
            clusters.push(CorpusCluster {
                pivot: pivot_kind.as_str().to_string(),
                value,
                evidence_count: samples.len() as u64,
                samples,
                collections: collections.clone(),
                folder_labels: folder_labels.clone(),
                companion_reports: companion_reports.clone(),
                cross_label_collision: folder_labels.len() > 1,
                cross_collection_overlap: collections.len() > 1,
                lead: true,
                gaps: gaps.clone(),
                non_conclusions: general_non_conclusions(),
            });
        }

        let tlsh_clusters = if pivots.contains(&CorpusPivotKind::Tlsh) {
            let tlsh_count = cluster_samples
                .iter()
                .filter(|sample| sample.file_tlsh.is_some())
                .count();
            if tlsh_count > query.max_tlsh_samples {
                return Err(StoreError::InvalidIdentifier {
                    value: tlsh_count.to_string(),
                    detail: format!(
                        "TLSH clustering compares samples pairwise (O(N^2)) and is limited to {} samples with TLSH digests; got {tlsh_count}. Narrow with --collection <name> or raise --max-tlsh-samples.",
                        query.max_tlsh_samples
                    ),
                });
            }
            build_tlsh_clusters(&cluster_samples, query)
        } else {
            Vec::new()
        };

        let mut cross_label_collisions = Vec::new();
        for cluster in &clusters {
            if !cluster.cross_label_collision && !cluster.cross_collection_overlap {
                continue;
            }
            cross_label_collisions.push(CorpusLead {
                kind: "cross_label_pivot_collision".to_string(),
                pivot: Some(cluster.pivot.clone()),
                value: Some(cluster.value.clone()),
                sha256: None,
                evidence_count: cluster.evidence_count,
                sample_sha256s: cluster
                    .samples
                    .iter()
                    .map(|sample| sample.sha256.clone())
                    .collect(),
                collections: cluster.collections.clone(),
                folder_labels: cluster.folder_labels.clone(),
                companion_reports: cluster.companion_reports.clone(),
                lead: true,
                gaps: cluster.gaps.clone(),
                non_conclusions: general_non_conclusions(),
            });
        }

        for cluster in &tlsh_clusters {
            if !cluster.cross_label_collision && !cluster.cross_collection_overlap {
                continue;
            }
            cross_label_collisions.push(CorpusLead {
                kind: "cross_label_tlsh_cluster".to_string(),
                pivot: Some("tlsh".to_string()),
                value: cluster.sample_sha256s.first().cloned(),
                sha256: None,
                evidence_count: cluster.evidence_count,
                sample_sha256s: cluster.sample_sha256s.clone(),
                collections: cluster.collections.clone(),
                folder_labels: cluster.folder_labels.clone(),
                companion_reports: cluster.companion_reports.clone(),
                lead: true,
                gaps: cluster.gaps.clone(),
                non_conclusions: general_non_conclusions(),
            });
        }

        let mut identical_sha_overlaps = Vec::new();
        for sample in &cluster_samples {
            let distinct_collections = sample.collections.len();
            let distinct_labels = sample.folder_labels.len();
            if sample.provenance.len() <= 1 || (distinct_collections <= 1 && distinct_labels <= 1) {
                continue;
            }
            let kind = if distinct_collections > 1 {
                "cross_collection_identical_sha_overlap"
            } else {
                "cross_label_identical_sha_overlap"
            };
            let gaps = vec![
                "Identical SHA-256 confirms byte identity only, not authorship, intent, or common origin."
                    .to_string(),
                "Provenance labels are local, unverified external labels; no attribution is implied."
                    .to_string(),
            ];
            identical_sha_overlaps.push(CorpusLead {
                kind: kind.to_string(),
                pivot: None,
                value: None,
                sha256: Some(sample.sha256.clone()),
                evidence_count: sample.provenance.len() as u64,
                sample_sha256s: vec![sample.sha256.clone()],
                collections: sample.collections.clone(),
                folder_labels: sample.folder_labels.clone(),
                companion_reports: sample.companion_reports.clone(),
                lead: true,
                gaps,
                non_conclusions: general_non_conclusions(),
            });
        }

        Ok(CorpusClusterReport {
            schema_version: CORPUS_SCHEMA_VERSION,
            by: pivots
                .iter()
                .map(|pivot| pivot.as_str().to_string())
                .collect(),
            min_size: query.min_size,
            max_tlsh_distance: query.max_tlsh_distance,
            source_filter: query.source.clone(),
            collection_filter: query.collection.clone(),
            clusters,
            tlsh_clusters,
            cross_label_collisions,
            identical_sha_overlaps,
            non_conclusions: general_non_conclusions(),
        })
    }
}

fn validate_provenance(provenance: &CorpusProvenance) -> Result<(), StoreError> {
    if provenance.source.trim().is_empty()
        || provenance.source_url.trim().is_empty()
        || provenance.collection.trim().is_empty()
        || provenance.folder_label.trim().is_empty()
    {
        return Err(StoreError::InvalidIdentifier {
            value: provenance.collection.clone(),
            detail: "corpus provenance source, source_url, collection, and folder_label must be non-empty"
                .to_string(),
        });
    }
    if provenance.origin != VXUG_ORIGIN {
        return Err(StoreError::InvalidIdentifier {
            value: provenance.origin.clone(),
            detail: format!("corpus provenance origin must be {VXUG_ORIGIN:?}"),
        });
    }
    if provenance.verification_status != VXUG_VERIFICATION_STATUS {
        return Err(StoreError::InvalidIdentifier {
            value: provenance.verification_status.clone(),
            detail: format!(
                "corpus provenance verification_status must be {VXUG_VERIFICATION_STATUS:?}"
            ),
        });
    }
    for entry in &provenance.archive_chain {
        validate_sha256(&entry.archive_sha256)?;
        if entry.archive_name.trim().is_empty() || entry.member_path.trim().is_empty() {
            return Err(StoreError::InvalidIdentifier {
                value: entry.archive_name.clone(),
                detail: "archive chain archive_name and member_path must be non-empty".to_string(),
            });
        }
    }
    for report in &provenance.companion_reports {
        validate_sha256(&report.sha256)?;
        if report.filename.trim().is_empty() {
            return Err(StoreError::InvalidIdentifier {
                value: report.filename.clone(),
                detail: "companion report filename must be non-empty".to_string(),
            });
        }
    }
    Ok(())
}

fn count_i64(
    connection: &rusqlite::Connection,
    expression: &str,
    sample_sha256: &str,
) -> Result<u64, StoreError> {
    let sql = format!("SELECT {expression} FROM corpus_provenance WHERE sample_sha256 = ?1");
    let value: i64 = connection.query_row(&sql, params![sample_sha256], |row| row.get(0))?;
    Ok(u64::try_from(value).unwrap_or(0))
}

fn map_provenance_row(
    row: &Row<'_>,
) -> rusqlite::Result<Result<StoredCorpusProvenance, StoreError>> {
    let archive_chain_json: String = row.get(8)?;
    let companion_reports_json: String = row.get(9)?;
    let archive_chain: Vec<ArchiveChainEntry> = match serde_json::from_str(&archive_chain_json) {
        Ok(value) => value,
        Err(error) => {
            return Ok(Err(StoreError::InvalidStoredJson {
                context: "corpus_provenance.archive_chain_json".to_string(),
                detail: error.to_string(),
            }));
        }
    };
    let companion_reports: Vec<CompanionReport> =
        match serde_json::from_str(&companion_reports_json) {
            Ok(value) => value,
            Err(error) => {
                return Ok(Err(StoreError::InvalidStoredJson {
                    context: "corpus_provenance.companion_reports_json".to_string(),
                    detail: error.to_string(),
                }));
            }
        };
    let ingested_at_unix: i64 = row.get(10)?;
    Ok(Ok(StoredCorpusProvenance {
        provenance_id: row.get(0)?,
        sample_sha256: row.get(1)?,
        source: row.get(2)?,
        source_url: row.get(3)?,
        origin: row.get(4)?,
        collection: row.get(5)?,
        folder_label: row.get(6)?,
        verification_status: row.get(7)?,
        archive_chain,
        companion_reports,
        ingested_at_unix,
    }))
}

fn collect_provenance_rows(
    rows: impl Iterator<Item = rusqlite::Result<Result<StoredCorpusProvenance, StoreError>>>,
) -> Result<Vec<StoredCorpusProvenance>, StoreError> {
    let mut records = Vec::new();
    for row in rows {
        records.push(row??);
    }
    Ok(records)
}

fn pivot_values(
    kind: CorpusPivotKind,
    pivots: &PePivots,
    elf: &gem_core::ElfPivots,
) -> Vec<String> {
    match kind {
        CorpusPivotKind::Imphash => pivots.imphash.iter().cloned().collect(),
        CorpusPivotKind::RichHash => pivots.rich_hash.iter().cloned().collect(),
        CorpusPivotKind::SectionSha256 => {
            let mut v = pivots.section_sha256.clone();
            v.extend(elf.section_sha256.clone());
            v.sort();
            v.dedup();
            v
        }
        CorpusPivotKind::OverlaySha256 => pivots.overlay_sha256.iter().cloned().collect(),
        CorpusPivotKind::ResourceSha256 => pivots.resource_sha256.iter().cloned().collect(),
        CorpusPivotKind::NormalizedImports => pivots.normalized_imports.clone(),
        CorpusPivotKind::ElfBuildId => elf.build_id.iter().cloned().collect(),
        CorpusPivotKind::ElfImportHash => elf.import_hash.iter().cloned().collect(),
        CorpusPivotKind::Tlsh => Vec::new(),
    }
}

fn sorted_unique<'a>(values: impl Iterator<Item = &'a String>) -> Vec<String> {
    values
        .cloned()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

fn merge_companion_reports<'a>(
    reports: impl Iterator<Item = &'a CompanionReport>,
) -> Vec<CompanionReport> {
    let mut merged: BTreeMap<(String, String), CompanionReport> = BTreeMap::new();
    for report in reports {
        merged
            .entry((report.filename.clone(), report.sha256.clone()))
            .or_insert_with(|| report.clone());
    }
    merged.into_values().collect()
}

fn pivot_gaps(kind: CorpusPivotKind) -> Vec<String> {
    let mut gaps = vec![
        "Exact shared pivot is an investigative lead only; no code-level or behavioral validation is implied."
            .to_string(),
        "Provenance labels are local, unverified external labels and are not attribution."
            .to_string(),
    ];
    match kind {
        CorpusPivotKind::Imphash => gaps.push(
            "Imphash depends on linker/library resolution and can collide across unrelated builds."
                .to_string(),
        ),
        CorpusPivotKind::RichHash => gaps.push(
            "Rich header information is compiler/toolchain metadata and can be copied or absent."
                .to_string(),
        ),
        CorpusPivotKind::SectionSha256 => gaps.push(
            "Shared section bytes do not establish whole-file identity or common authorship."
                .to_string(),
        ),
        CorpusPivotKind::OverlaySha256 => gaps.push(
            "Shared overlay bytes may be appended data and do not establish whole-file identity."
                .to_string(),
        ),
        CorpusPivotKind::ResourceSha256 => gaps.push(
            "Shared resource directory bytes do not establish whole-file identity or intent."
                .to_string(),
        ),
        CorpusPivotKind::NormalizedImports => gaps.push(
            "Shared normalized imports can reflect common libraries or toolchains and are weak leads."
                .to_string(),
        ),
        CorpusPivotKind::ElfBuildId => gaps.push(
            "GNU Build-ID is an evidence-backed build fingerprint when present; absence or reuse does not establish identity."
                .to_string(),
        ),
        CorpusPivotKind::ElfImportHash => gaps.push(
            "ELF import hash is a coarse static lead derived from normalized dynamic imports; it is not an imphash and may collide."
                .to_string(),
        ),
        CorpusPivotKind::Tlsh => gaps.push(
            "TLSH similarity is a fuzzy structural lead and does not establish code identity, authorship, or maliciousness."
                .to_string(),
        ),
    }
    gaps
}

fn build_tlsh_clusters(
    samples: &[ClusterSample],
    query: &CorpusClusterQuery,
) -> Vec<CorpusTlshCluster> {
    let count = samples.len();
    let mut parent: Vec<usize> = (0..count).collect();
    for left in 0..count {
        let Some(left_sample) = samples.get(left) else {
            continue;
        };
        let Some(left_tlsh) = left_sample.file_tlsh.as_deref() else {
            continue;
        };
        for right in left.saturating_add(1)..count {
            let Some(right_sample) = samples.get(right) else {
                continue;
            };
            let Some(right_tlsh) = right_sample.file_tlsh.as_deref() else {
                continue;
            };
            let Ok(distance) = tlsh_distance(left_tlsh, right_tlsh) else {
                continue;
            };
            if distance <= query.max_tlsh_distance {
                union(&mut parent, left, right);
            }
        }
    }

    let mut components: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    for index in 0..count {
        let has_tlsh = samples
            .get(index)
            .and_then(|sample| sample.file_tlsh.as_ref())
            .is_some();
        if !has_tlsh {
            continue;
        }
        let root = find(&mut parent, index);
        components.entry(root).or_default().push(index);
    }

    let mut ordered_components: Vec<Vec<usize>> = components
        .into_values()
        .filter(|component| component.len() >= query.min_size)
        .collect();
    ordered_components.sort_by(|left, right| {
        let left_sha = left
            .first()
            .and_then(|index| samples.get(*index))
            .map(|sample| sample.sha256.as_str());
        let right_sha = right
            .first()
            .and_then(|index| samples.get(*index))
            .map(|sample| sample.sha256.as_str());
        left_sha.cmp(&right_sha)
    });

    let mut clusters = Vec::new();
    for component_indices in ordered_components {
        let mut component_samples: Vec<ClusterSample> = component_indices
            .iter()
            .filter_map(|index| samples.get(*index).cloned())
            .collect();
        component_samples.sort_by(|left, right| left.sha256.cmp(&right.sha256));
        let sample_sha256s: Vec<String> = component_samples
            .iter()
            .map(|sample| sample.sha256.clone())
            .collect();

        let mut pairwise_distances = Vec::new();
        let mut min_distance = u32::MAX;
        let mut max_distance = 0_u32;
        for left in 0..component_samples.len() {
            let Some(left_sample) = component_samples.get(left) else {
                continue;
            };
            let Some(left_tlsh) = left_sample.file_tlsh.as_deref() else {
                continue;
            };
            for right in left.saturating_add(1)..component_samples.len() {
                let Some(right_sample) = component_samples.get(right) else {
                    continue;
                };
                let Some(right_tlsh) = right_sample.file_tlsh.as_deref() else {
                    continue;
                };
                let Ok(distance) = tlsh_distance(left_tlsh, right_tlsh) else {
                    continue;
                };
                min_distance = min_distance.min(distance);
                max_distance = max_distance.max(distance);
                pairwise_distances.push(TlshPairwiseDistance {
                    sample_sha256_a: left_sample.sha256.clone(),
                    sample_sha256_b: right_sample.sha256.clone(),
                    distance,
                });
            }
        }
        if min_distance == u32::MAX {
            min_distance = 0;
        }
        pairwise_distances.sort_by(|left, right| {
            left.sample_sha256_a
                .cmp(&right.sample_sha256_a)
                .then_with(|| left.sample_sha256_b.cmp(&right.sample_sha256_b))
        });

        let collections = sorted_unique(
            component_samples
                .iter()
                .flat_map(|sample| sample.collections.iter()),
        );
        let folder_labels = sorted_unique(
            component_samples
                .iter()
                .flat_map(|sample| sample.folder_labels.iter()),
        );
        let companion_reports = merge_companion_reports(
            component_samples
                .iter()
                .flat_map(|sample| sample.companion_reports.iter()),
        );
        let mut label_map: BTreeMap<(String, String, String), CorpusTlshLabel> = BTreeMap::new();
        for sample in &component_samples {
            for provenance in &sample.provenance {
                let key = (
                    provenance.collection.clone(),
                    provenance.folder_label.clone(),
                    provenance.verification_status.clone(),
                );
                label_map.entry(key).or_insert_with(|| CorpusTlshLabel {
                    collection: provenance.collection.clone(),
                    folder_label: provenance.folder_label.clone(),
                    verification_status: provenance.verification_status.clone(),
                });
            }
        }
        let unverified_external_labels: Vec<CorpusTlshLabel> = label_map.into_values().collect();
        let mut gaps = vec![
            "TLSH similarity is a fuzzy structural lead only; it does not establish code identity, authorship, maliciousness, or common origin."
                .to_string(),
            "Connected components chain pairwise edges at or below the distance threshold; the farthest pair in a component may exceed the threshold."
                .to_string(),
            "Provenance labels are local, unverified external labels and are not attribution."
                .to_string(),
        ];
        if query.min_size < 2 {
            gaps.push(
                "Singleton components are not similarity evidence and only reflect that no other stored sample fell within the threshold."
                    .to_string(),
            );
        }
        clusters.push(CorpusTlshCluster {
            pivot: "tlsh".to_string(),
            evidence_count: component_samples.len() as u64,
            sample_sha256s,
            samples: component_samples,
            pairwise_distances,
            min_distance,
            max_distance,
            max_distance_threshold: query.max_tlsh_distance,
            cross_label_collision: folder_labels.len() > 1,
            cross_collection_overlap: collections.len() > 1,
            collections,
            folder_labels,
            unverified_external_labels,
            companion_reports,
            lead: true,
            gaps,
            non_conclusions: general_non_conclusions(),
        });
    }
    clusters
}

fn find(parent: &mut [usize], index: usize) -> usize {
    let Some(mut current) = parent.get(index).copied() else {
        return index;
    };
    while let Some(&next) = parent.get(current)
        && next != current
    {
        let grandparent = parent.get(next).copied().unwrap_or(next);
        if let Some(slot) = parent.get_mut(current) {
            *slot = grandparent;
        }
        current = grandparent;
    }
    current
}

fn union(parent: &mut [usize], left: usize, right: usize) {
    let left_root = find(parent, left);
    let right_root = find(parent, right);
    if left_root == right_root {
        return;
    }
    let (low, high) = if left_root < right_root {
        (left_root, right_root)
    } else {
        (right_root, left_root)
    };
    if let Some(slot) = parent.get_mut(high) {
        *slot = low;
    }
}

fn general_non_conclusions() -> Vec<String> {
    vec![
        "Clusters and overlaps are investigative leads only; they do not establish attribution, common authorship, or campaign linkage."
            .to_string(),
        "VX-Underground folder, collection, and report labels are local, unverified external labels."
            .to_string(),
    ]
}
