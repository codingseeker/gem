use rusqlite::{OptionalExtension, Row, params};
use serde::{Deserialize, Serialize};

use crate::error::StoreError;
use crate::paths::validate_sha256;
use crate::registry::{Registry, now_unix};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TagRecord {
    pub sample_sha256: String,
    pub tag: String,
    pub created_at_unix: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NoteRecord {
    pub note_id: i64,
    pub sample_sha256: String,
    pub body: String,
    pub created_at_unix: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaseRecord {
    pub case_id: String,
    pub title: String,
    pub created_at_unix: i64,
    pub sample_sha256s: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SampleWorkspaceSummary {
    pub tags: Vec<String>,
    pub notes: Vec<NoteRecord>,
    pub case_ids: Vec<String>,
}

fn validate_tag(tag: &str) -> Result<String, StoreError> {
    let trimmed = tag.trim();
    if trimmed.is_empty() {
        return Err(StoreError::InvalidIdentifier {
            value: tag.to_string(),
            detail: "tag must not be empty".to_string(),
        });
    }
    Ok(trimmed.to_string())
}

fn validate_case_id(case_id: &str) -> Result<String, StoreError> {
    let trimmed = case_id.trim();
    if trimmed.is_empty() {
        return Err(StoreError::InvalidIdentifier {
            value: case_id.to_string(),
            detail: "case id must not be empty".to_string(),
        });
    }
    Ok(trimmed.to_string())
}

fn validate_note_body(body: &str) -> Result<String, StoreError> {
    let trimmed = body.trim();
    if trimmed.is_empty() {
        return Err(StoreError::InvalidIdentifier {
            value: body.to_string(),
            detail: "note body must not be empty".to_string(),
        });
    }
    Ok(trimmed.to_string())
}

fn map_tag(row: &Row<'_>) -> rusqlite::Result<TagRecord> {
    Ok(TagRecord {
        sample_sha256: row.get(0)?,
        tag: row.get(1)?,
        created_at_unix: row.get(2)?,
    })
}

fn map_note(row: &Row<'_>) -> rusqlite::Result<NoteRecord> {
    Ok(NoteRecord {
        note_id: row.get(0)?,
        sample_sha256: row.get(1)?,
        body: row.get(2)?,
        created_at_unix: row.get(3)?,
    })
}

impl Registry {
    pub fn add_tag(&mut self, sha256: &str, tag: &str) -> Result<TagRecord, StoreError> {
        validate_sha256(sha256)?;
        let tag = validate_tag(tag)?;
        if self.find(sha256)?.is_none() {
            return Err(StoreError::NotFound {
                sha256: sha256.to_string(),
            });
        }
        let created = now_unix();
        self.connection.execute(
            "INSERT OR IGNORE INTO sample_tags (sample_sha256, tag, created_at_unix) VALUES (?1, ?2, ?3)",
            params![sha256, tag, created],
        )?;
        let record = self.connection.query_row(
            "SELECT sample_sha256, tag, created_at_unix FROM sample_tags WHERE sample_sha256 = ?1 AND tag = ?2",
            params![sha256, tag],
            map_tag,
        )?;
        Ok(record)
    }

    pub fn remove_tag(&mut self, sha256: &str, tag: &str) -> Result<bool, StoreError> {
        validate_sha256(sha256)?;
        let tag = validate_tag(tag)?;
        let changed = self.connection.execute(
            "DELETE FROM sample_tags WHERE sample_sha256 = ?1 AND tag = ?2",
            params![sha256, tag],
        )?;
        Ok(changed > 0)
    }

    pub fn list_tags(&self, sha256: Option<&str>) -> Result<Vec<TagRecord>, StoreError> {
        if let Some(sha) = sha256 {
            validate_sha256(sha)?;
            let mut stmt = self.connection.prepare(
                "SELECT sample_sha256, tag, created_at_unix FROM sample_tags WHERE sample_sha256 = ?1 ORDER BY tag ASC",
            )?;
            let rows = stmt.query_map(params![sha], map_tag)?;
            return rows.collect::<Result<Vec<_>, _>>().map_err(Into::into);
        }
        let mut stmt = self.connection.prepare(
            "SELECT sample_sha256, tag, created_at_unix FROM sample_tags ORDER BY sample_sha256 ASC, tag ASC",
        )?;
        let rows = stmt.query_map([], map_tag)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(Into::into)
    }

    pub fn add_note(&mut self, sha256: &str, body: &str) -> Result<NoteRecord, StoreError> {
        validate_sha256(sha256)?;
        let body = validate_note_body(body)?;
        if self.find(sha256)?.is_none() {
            return Err(StoreError::NotFound {
                sha256: sha256.to_string(),
            });
        }
        let created = now_unix();
        self.connection.execute(
            "INSERT INTO sample_notes (sample_sha256, body, created_at_unix) VALUES (?1, ?2, ?3)",
            params![sha256, body, created],
        )?;
        let id = self.connection.last_insert_rowid();
        Ok(NoteRecord {
            note_id: id,
            sample_sha256: sha256.to_string(),
            body,
            created_at_unix: created,
        })
    }

    pub fn list_notes(&self, sha256: &str) -> Result<Vec<NoteRecord>, StoreError> {
        validate_sha256(sha256)?;
        let mut stmt = self.connection.prepare(
            "SELECT note_id, sample_sha256, body, created_at_unix FROM sample_notes WHERE sample_sha256 = ?1 ORDER BY note_id ASC",
        )?;
        let rows = stmt.query_map(params![sha256], map_note)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(Into::into)
    }

    pub fn remove_note(&mut self, note_id: i64) -> Result<bool, StoreError> {
        let changed = self.connection.execute(
            "DELETE FROM sample_notes WHERE note_id = ?1",
            params![note_id],
        )?;
        Ok(changed > 0)
    }

    pub fn create_case(
        &mut self,
        case_id: &str,
        title: Option<&str>,
    ) -> Result<CaseRecord, StoreError> {
        let case_id = validate_case_id(case_id)?;
        let title = title
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(&case_id)
            .to_string();
        let created = now_unix();
        self.connection.execute(
            "INSERT INTO cases (case_id, title, created_at_unix) VALUES (?1, ?2, ?3)",
            params![case_id, title, created],
        )?;
        Ok(CaseRecord {
            case_id,
            title,
            created_at_unix: created,
            sample_sha256s: Vec::new(),
        })
    }

    pub fn add_case_sample(&mut self, case_id: &str, sha256: &str) -> Result<bool, StoreError> {
        let case_id = validate_case_id(case_id)?;
        validate_sha256(sha256)?;
        if self.find(sha256)?.is_none() {
            return Err(StoreError::NotFound {
                sha256: sha256.to_string(),
            });
        }
        let exists: Option<i64> = self
            .connection
            .query_row(
                "SELECT 1 FROM cases WHERE case_id = ?1",
                params![case_id],
                |r| r.get(0),
            )
            .optional()?;
        if exists.is_none() {
            return Err(StoreError::InvalidIdentifier {
                value: case_id,
                detail: "case not found".to_string(),
            });
        }
        let added = now_unix();
        let changed = self.connection.execute(
            "INSERT OR IGNORE INTO case_samples (case_id, sample_sha256, added_at_unix) VALUES (?1, ?2, ?3)",
            params![case_id, sha256, added],
        )?;
        Ok(changed > 0)
    }

    pub fn remove_case_sample(&mut self, case_id: &str, sha256: &str) -> Result<bool, StoreError> {
        let case_id = validate_case_id(case_id)?;
        validate_sha256(sha256)?;
        let changed = self.connection.execute(
            "DELETE FROM case_samples WHERE case_id = ?1 AND sample_sha256 = ?2",
            params![case_id, sha256],
        )?;
        Ok(changed > 0)
    }

    pub fn list_cases(&self) -> Result<Vec<CaseRecord>, StoreError> {
        let mut stmt = self
            .connection
            .prepare("SELECT case_id, title, created_at_unix FROM cases ORDER BY case_id ASC")?;
        let rows = stmt.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, i64>(2)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (case_id, title, created_at_unix) = row?;
            let sample_sha256s = self.case_sample_sha256s(&case_id)?;
            out.push(CaseRecord {
                case_id,
                title,
                created_at_unix,
                sample_sha256s,
            });
        }
        Ok(out)
    }

    pub fn show_case(&self, case_id: &str) -> Result<CaseRecord, StoreError> {
        let case_id = validate_case_id(case_id)?;
        let row = self
            .connection
            .query_row(
                "SELECT case_id, title, created_at_unix FROM cases WHERE case_id = ?1",
                params![case_id],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, i64>(2)?,
                    ))
                },
            )
            .optional()?;
        let Some((case_id, title, created_at_unix)) = row else {
            return Err(StoreError::InvalidIdentifier {
                value: case_id,
                detail: "case not found".to_string(),
            });
        };
        let sample_sha256s = self.case_sample_sha256s(&case_id)?;
        Ok(CaseRecord {
            case_id,
            title,
            created_at_unix,
            sample_sha256s,
        })
    }

    fn case_sample_sha256s(&self, case_id: &str) -> Result<Vec<String>, StoreError> {
        let mut stmt = self.connection.prepare(
            "SELECT sample_sha256 FROM case_samples WHERE case_id = ?1 ORDER BY sample_sha256 ASC",
        )?;
        let rows = stmt.query_map(params![case_id], |row| row.get::<_, String>(0))?;
        rows.collect::<Result<Vec<String>, rusqlite::Error>>()
            .map_err(StoreError::from)
    }

    pub fn sample_workspace_summary(
        &self,
        sha256: &str,
    ) -> Result<SampleWorkspaceSummary, StoreError> {
        validate_sha256(sha256)?;
        let tags = self
            .list_tags(Some(sha256))?
            .into_iter()
            .map(|r| r.tag)
            .collect();
        let notes = self.list_notes(sha256)?;
        let mut stmt = self.connection.prepare(
            "SELECT case_id FROM case_samples WHERE sample_sha256 = ?1 ORDER BY case_id ASC",
        )?;
        let rows = stmt.query_map(params![sha256], |row| row.get::<_, String>(0))?;
        let case_ids = rows.collect::<Result<Vec<String>, rusqlite::Error>>()?;
        Ok(SampleWorkspaceSummary {
            tags,
            notes,
            case_ids,
        })
    }

    pub fn remove_sample(
        &mut self,
        sha256: &str,
        purge_blob: bool,
    ) -> Result<RemoveSampleResult, StoreError> {
        validate_sha256(sha256)?;
        let sample = self.find(sha256)?.ok_or_else(|| StoreError::NotFound {
            sha256: sha256.to_string(),
        })?;
        let tx = self.connection.transaction()?;
        // delete dependents in FK-safe order
        tx.execute("DELETE FROM relationship_evidence WHERE relationship_id IN (SELECT relationship_id FROM relationships WHERE source_sample_sha256 = ?1 OR target_sample_sha256 = ?1)", params![sha256])?;
        tx.execute("DELETE FROM observation_locations WHERE observation_id IN (SELECT observation_id FROM observations WHERE sample_sha256 = ?1)", params![sha256])?;
        tx.execute("DELETE FROM relationships WHERE source_sample_sha256 = ?1 OR target_sample_sha256 = ?1", params![sha256])?;
        tx.execute(
            "DELETE FROM observations WHERE sample_sha256 = ?1",
            params![sha256],
        )?;
        tx.execute(
            "DELETE FROM artifacts WHERE sample_sha256 = ?1",
            params![sha256],
        )?;
        tx.execute(
            "DELETE FROM analyses WHERE sample_sha256 = ?1",
            params![sha256],
        )?;
        tx.execute(
            "DELETE FROM corpus_provenance WHERE sample_sha256 = ?1",
            params![sha256],
        )?;
        tx.execute(
            "DELETE FROM case_samples WHERE sample_sha256 = ?1",
            params![sha256],
        )?;
        tx.execute(
            "DELETE FROM sample_notes WHERE sample_sha256 = ?1",
            params![sha256],
        )?;
        tx.execute(
            "DELETE FROM sample_tags WHERE sample_sha256 = ?1",
            params![sha256],
        )?;
        let removed = tx.execute("DELETE FROM samples WHERE sha256 = ?1", params![sha256])?;
        tx.commit()?;

        let mut blob_removed = false;
        if purge_blob {
            let path = crate::paths::resolve_storage_path(self.root(), &sample.storage_path)?;
            match std::fs::remove_file(&path) {
                Ok(()) => blob_removed = true,
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => blob_removed = false,
                Err(err) => {
                    return Err(StoreError::Write {
                        path: path.display().to_string(),
                        source: err,
                    });
                }
            }
            // best-effort cleanup of empty parent dir
            if let Some(parent) = path.parent() {
                let _ = std::fs::remove_dir(parent);
            }
        }
        Ok(RemoveSampleResult {
            sha256: sha256.to_string(),
            removed: removed > 0,
            blob_removed,
        })
    }

    pub fn gc(&self, dry_run: bool) -> Result<GcReport, StoreError> {
        let mut orphaned_blobs = Vec::new();
        let mut dangling_temp_files = Vec::new();
        let mut orphaned_bytes: u64 = 0;
        let mut temp_bytes: u64 = 0;
        let samples_dir = self.root().join(crate::paths::SAMPLES_DIR);
        if samples_dir.exists() {
            let mut prefixes: Vec<std::path::PathBuf> = std::fs::read_dir(&samples_dir)
                .map_err(|e| StoreError::Read {
                    path: samples_dir.display().to_string(),
                    source: e,
                })?
                .filter_map(|e| e.ok().map(|e| e.path()))
                .collect();
            prefixes.sort();
            for prefix in prefixes {
                let meta = std::fs::symlink_metadata(&prefix).map_err(|e| StoreError::Read {
                    path: prefix.display().to_string(),
                    source: e,
                })?;
                if !meta.is_dir() {
                    continue;
                }
                let mut entries: Vec<std::path::PathBuf> = std::fs::read_dir(&prefix)
                    .map_err(|e| StoreError::Read {
                        path: prefix.display().to_string(),
                        source: e,
                    })?
                    .filter_map(|e| e.ok().map(|e| e.path()))
                    .collect();
                entries.sort();
                for entry in entries {
                    let name = entry
                        .file_name()
                        .and_then(|n| n.to_str())
                        .unwrap_or("")
                        .to_string();
                    let emeta =
                        std::fs::symlink_metadata(&entry).map_err(|e| StoreError::Read {
                            path: entry.display().to_string(),
                            source: e,
                        })?;
                    if !emeta.is_file() {
                        continue;
                    }
                    let size = emeta.len();
                    if name.starts_with(".tmp-") {
                        dangling_temp_files.push(entry.display().to_string());
                        temp_bytes = temp_bytes.saturating_add(size);
                        if !dry_run {
                            let _ = std::fs::remove_file(&entry);
                        }
                        continue;
                    }
                    if !crate::paths::is_lower_hex_sha256(&name) {
                        continue;
                    }
                    let exists: Option<i64> = self
                        .connection
                        .query_row(
                            "SELECT 1 FROM samples WHERE sha256 = ?1",
                            params![name],
                            |row| row.get(0),
                        )
                        .optional()?;
                    if exists.is_none() {
                        orphaned_blobs.push(name.clone());
                        orphaned_bytes = orphaned_bytes.saturating_add(size);
                        if !dry_run {
                            let _ = std::fs::remove_file(&entry);
                        }
                    }
                }
                if !dry_run {
                    let _ = std::fs::remove_dir(&prefix); // only succeeds if empty
                }
            }
        }
        Ok(GcReport {
            dry_run,
            orphaned_blob_count: orphaned_blobs.len() as u64,
            orphaned_bytes,
            dangling_temp_count: dangling_temp_files.len() as u64,
            dangling_temp_bytes: temp_bytes,
            orphaned_blobs,
            dangling_temp_files,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoveSampleResult {
    pub sha256: String,
    pub removed: bool,
    pub blob_removed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GcReport {
    pub dry_run: bool,
    pub orphaned_blob_count: u64,
    pub orphaned_bytes: u64,
    pub dangling_temp_count: u64,
    pub dangling_temp_bytes: u64,
    pub orphaned_blobs: Vec<String>,
    pub dangling_temp_files: Vec<String>,
}
