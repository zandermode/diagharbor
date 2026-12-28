//! Local SQLite storage.
//!
//! The store keeps denormalized summaries for fast listing, the full Unified
//! Diagnostic IR JSON for reopening a bundle without re-parsing, generated
//! report records, saved analysis notebooks and key/value settings. It never
//! stores or transmits anything outside the local database file chosen by the
//! caller.

use chrono::{DateTime, Utc};
use diag_core::{BundleSummary, DiagError, DiagResult, DiagnosticBundle};
use diag_notebook::NotebookQuery;
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::Path;

const DB_SCHEMA_VERSION: i64 = 3;

fn db_err(e: rusqlite::Error) -> DiagError {
    DiagError::Database(e.to_string())
}

fn parse_time(s: &str) -> DiagResult<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(s)
        .map(|t| t.with_timezone(&Utc))
        .map_err(|e| DiagError::Database(format!("invalid stored timestamp '{s}': {e}")))
}

/// Filesystem fingerprint recorded when a bundle is imported. Used to detect
/// that the source file changed after import.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct SourceFingerprint {
    /// File length in bytes for regular files, `0` for directories.
    pub size: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub modified_secs: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub modified_nanos: Option<u32>,
    /// SHA-256 of the source computed during import (when available).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
}

/// Compare the recorded fingerprint with the file currently on disk.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceStatus {
    /// Size and modification time match the recorded fingerprint.
    Unchanged,
    /// The source exists but its size or modification time differs.
    Changed,
    /// The source path no longer exists (or is unreadable).
    Missing,
    /// No fingerprint was recorded (stored by an older version).
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceCheck {
    pub bundle_id: String,
    pub title: String,
    pub source_path: String,
    pub status: SourceStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

fn fingerprint_path(path: &Path, sha256: Option<String>) -> Option<SourceFingerprint> {
    let meta = std::fs::metadata(path).ok()?;
    let modified = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok());
    Some(SourceFingerprint {
        size: if meta.is_file() { meta.len() } else { 0 },
        modified_secs: modified.map(|d| d.as_secs() as i64),
        modified_nanos: modified.map(|d| d.subsec_nanos()),
        sha256,
    })
}

/// Streaming SHA-256 of a regular file. Returns `None` for directories,
/// missing files and unreadable files.
fn hash_source_file(path: &Path) -> Option<String> {
    use sha2::{Digest, Sha256};
    let meta = std::fs::metadata(path).ok()?;
    if !meta.is_file() {
        return None;
    }
    let mut file = std::fs::File::open(path).ok()?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let read = std::io::Read::read(&mut file, &mut buf).ok()?;
        if read == 0 {
            break;
        }
        hasher.update(&buf[..read]);
    }
    Some(hex::encode(hasher.finalize()))
}

/// Deterministic SHA-256 content digest of a directory tree: entries are
/// visited in sorted relative-path order; regular files contribute their size
/// and bytes, directories/links/special files contribute a marker and path
/// only. Symlinks are never followed. Returns `None` on unreadable entries.
fn hash_directory(root: &Path) -> Option<String> {
    use sha2::{Digest, Sha256};
    enum Kind {
        Directory,
        File,
        Symlink,
        Special,
    }
    let mut collected: Vec<(String, Kind, std::path::PathBuf, u64)> = Vec::new();
    let mut stack: Vec<std::path::PathBuf> = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let mut children: Vec<std::path::PathBuf> = std::fs::read_dir(&dir)
            .ok()?
            .collect::<Result<Vec<_>, _>>()
            .ok()?
            .into_iter()
            .map(|e| e.path())
            .collect();
        children.sort();
        for child in children {
            let rel = child.strip_prefix(root).ok()?;
            let rel = rel.to_string_lossy().replace('\\', "/");
            let meta = std::fs::symlink_metadata(&child).ok()?;
            let ft = meta.file_type();
            let (kind, size) = if ft.is_symlink() {
                (Kind::Symlink, 0)
            } else if ft.is_dir() {
                stack.push(child.clone());
                (Kind::Directory, 0)
            } else if ft.is_file() {
                (Kind::File, meta.len())
            } else {
                (Kind::Special, 0)
            };
            collected.push((rel, kind, child, size));
        }
    }
    collected.sort_by(|a, b| a.0.cmp(&b.0));
    let mut hasher = Sha256::new();
    for (rel, kind, path, size) in collected {
        match kind {
            Kind::Directory => {
                hasher.update(b"D\0");
                hasher.update(rel.as_bytes());
                hasher.update(b"\0");
            }
            Kind::File => {
                hasher.update(b"F\0");
                hasher.update(rel.as_bytes());
                hasher.update(b"\0");
                hasher.update(size.to_le_bytes());
                let mut file = std::fs::File::open(&path).ok()?;
                let mut buf = [0u8; 64 * 1024];
                loop {
                    let read = std::io::Read::read(&mut file, &mut buf).ok()?;
                    if read == 0 {
                        break;
                    }
                    hasher.update(&buf[..read]);
                }
            }
            Kind::Symlink => {
                hasher.update(b"L\0");
                hasher.update(rel.as_bytes());
                hasher.update(b"\0");
            }
            Kind::Special => {
                hasher.update(b"S\0");
                hasher.update(rel.as_bytes());
                hasher.update(b"\0");
            }
        }
    }
    Some(hex::encode(hasher.finalize()))
}

/// Content hash for a regular file or directory source.
fn hash_source_path(path: &Path) -> Option<String> {
    let meta = std::fs::metadata(path).ok()?;
    if meta.is_file() {
        hash_source_file(path)
    } else if meta.is_dir() {
        hash_directory(path)
    } else {
        None
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredBundle {
    pub summary: BundleSummary,
    /// Absolute path of the original bundle file. The original is never modified.
    pub source_path: String,
    pub stored_at: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_fingerprint: Option<SourceFingerprint>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReportRecord {
    pub id: String,
    /// `html`, `markdown` or `json`.
    pub kind: String,
    pub title: String,
    pub bundle_ids: Vec<String>,
    pub created_at: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_path: Option<String>,
    pub redaction_applied: bool,
    /// Full rendered content when stored in the database. Omitted in list results.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content: Option<String>,
}

impl ReportRecord {
    pub fn new(kind: impl Into<String>, title: impl Into<String>, bundle_ids: Vec<String>) -> Self {
        Self {
            id: uuid::Uuid::new_v4().to_string(),
            kind: kind.into(),
            title: title.into(),
            bundle_ids,
            created_at: Utc::now(),
            file_path: None,
            redaction_applied: false,
            content: None,
        }
    }
}

/// A saved local analysis notebook: a named, deterministic query definition.
/// Notebooks execute no code; see `diag-notebook`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NotebookRecord {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub description: String,
    pub query: NotebookQuery,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl NotebookRecord {
    pub fn new(
        name: impl Into<String>,
        description: impl Into<String>,
        query: NotebookQuery,
    ) -> Self {
        let now = Utc::now();
        Self {
            id: uuid::Uuid::new_v4().to_string(),
            name: name.into(),
            description: description.into(),
            query,
            created_at: now,
            updated_at: now,
        }
    }
}

fn validate_notebook(record: &NotebookRecord) -> DiagResult<()> {
    let name = record.name.trim();
    if name.is_empty() {
        return Err(DiagError::Parse("notebook name must not be empty".into()));
    }
    if name.chars().count() > 120 {
        return Err(DiagError::Parse(
            "notebook name is too long (max 120 characters)".into(),
        ));
    }
    if record.description.chars().count() > 500 {
        return Err(DiagError::Parse(
            "notebook description is too long (max 500 characters)".into(),
        ));
    }
    record.query.validate()
}

fn notebook_from_row(
    id: String,
    name: String,
    description: String,
    query_json: String,
    created_at: String,
    updated_at: String,
) -> DiagResult<NotebookRecord> {
    let query: NotebookQuery = serde_json::from_str(&query_json)
        .map_err(|e| DiagError::Database(format!("corrupt stored notebook query: {e}")))?;
    Ok(NotebookRecord {
        id,
        name,
        description,
        query,
        created_at: parse_time(&created_at)?,
        updated_at: parse_time(&updated_at)?,
    })
}

type StoredBundleRow = (
    String,
    String,
    String,
    Option<i64>,
    Option<i64>,
    Option<i64>,
    Option<String>,
);

fn stored_bundle_from_row(
    summary_json: String,
    source_path: String,
    stored_at: String,
    size: Option<i64>,
    mtime_secs: Option<i64>,
    mtime_nanos: Option<i64>,
    sha256: Option<String>,
) -> DiagResult<StoredBundle> {
    let summary: BundleSummary = serde_json::from_str(&summary_json)
        .map_err(|e| DiagError::Database(format!("corrupt stored summary: {e}")))?;
    let source_fingerprint = if size.is_some() || mtime_secs.is_some() || sha256.is_some() {
        Some(SourceFingerprint {
            size: size.unwrap_or(0).max(0) as u64,
            modified_secs: mtime_secs,
            modified_nanos: mtime_nanos.and_then(|n| u32::try_from(n).ok()),
            sha256,
        })
    } else {
        None
    };
    Ok(StoredBundle {
        summary,
        source_path,
        stored_at: parse_time(&stored_at)?,
        source_fingerprint,
    })
}

fn check_stored_source(stored: &StoredBundle) -> SourceCheck {
    let base = |status: SourceStatus, detail: Option<String>| SourceCheck {
        bundle_id: stored.summary.bundle_id.clone(),
        title: stored.summary.title.clone(),
        source_path: stored.source_path.clone(),
        status,
        detail,
    };
    let Some(stored_fp) = &stored.source_fingerprint else {
        return base(
            SourceStatus::Unknown,
            Some("stored before source fingerprinting was available".into()),
        );
    };
    let path = Path::new(&stored.source_path);
    let Some(current) = fingerprint_path(path, None) else {
        return base(
            SourceStatus::Missing,
            Some("source path no longer exists or is unreadable".into()),
        );
    };
    let size_changed = current.size != stored_fp.size;
    let mtime_changed = current.modified_secs != stored_fp.modified_secs
        || current.modified_nanos != stored_fp.modified_nanos;
    let mut parts = Vec::new();
    if size_changed {
        parts.push(format!("size {} -> {} bytes", stored_fp.size, current.size));
    }
    if mtime_changed {
        parts.push("modification time changed".to_string());
    }

    // Content is compared by SHA-256 for regular files and directory trees, so
    // a metadata-only change (e.g. `touch`) is not reported as a different
    // bundle and a same-size, same-mtime rewrite is still detected.
    let current_hash = hash_source_path(path);
    match (&stored_fp.sha256, &current_hash) {
        (Some(expected), Some(actual)) if expected == actual => {
            parts.push("content hash matches stored SHA-256".to_string());
            if size_changed || mtime_changed {
                return base(
                    SourceStatus::Unchanged,
                    Some(format!("metadata changed but {}", parts.join("; "))),
                );
            }
            base(SourceStatus::Unchanged, Some(parts.join("; ")))
        }
        (Some(expected), Some(actual)) => {
            parts.push(format!(
                "content hash changed ({} -> {})",
                &expected[..expected.len().min(12)],
                &actual[..actual.len().min(12)]
            ));
            base(SourceStatus::Changed, Some(parts.join("; ")))
        }
        (None, Some(_)) => {
            if !parts.is_empty() {
                parts.push("no stored content hash to compare".to_string());
                return base(SourceStatus::Changed, Some(parts.join("; ")));
            }
            base(
                SourceStatus::Unchanged,
                Some("size and modification time unchanged; no stored content hash".to_string()),
            )
        }
        _ => {
            if !parts.is_empty() {
                parts.push("content hash unavailable".to_string());
                return base(SourceStatus::Changed, Some(parts.join("; ")));
            }
            base(
                SourceStatus::Unchanged,
                Some("size and modification time unchanged; content hash unavailable".to_string()),
            )
        }
    }
}

pub struct Store {
    conn: Connection,
}

impl Store {
    /// Open (or create) a database file. Parent directories are created.
    pub fn open(path: impl AsRef<Path>) -> DiagResult<Self> {
        let path = path.as_ref();
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)
                    .map_err(|e| DiagError::Io(format!("{}: {e}", parent.display())))?;
            }
        }
        let conn = Connection::open(path).map_err(db_err)?;
        let store = Self { conn };
        store.migrate(true)?;
        Ok(store)
    }

    pub fn open_in_memory() -> DiagResult<Self> {
        let conn = Connection::open_in_memory().map_err(db_err)?;
        let store = Self { conn };
        store.migrate(false)?;
        Ok(store)
    }

    fn migrate(&self, file_backed: bool) -> DiagResult<()> {
        self.conn
            .execute_batch("PRAGMA foreign_keys = ON;")
            .map_err(db_err)?;
        if file_backed {
            // WAL improves desktop responsiveness; fall back silently if unsupported.
            let _ = self.conn.pragma_update(None, "journal_mode", "WAL");
        }
        let version: i64 = self
            .conn
            .query_row("PRAGMA user_version", [], |row| row.get(0))
            .map_err(db_err)?;
        if version > DB_SCHEMA_VERSION {
            return Err(DiagError::Database(format!(
                "database schema version {version} is newer than supported {DB_SCHEMA_VERSION}"
            )));
        }
        if version < 1 {
            self.conn
                .execute_batch(
                    "BEGIN;
                     CREATE TABLE IF NOT EXISTS bundles (
                         bundle_id TEXT PRIMARY KEY,
                         title TEXT NOT NULL,
                         adapter_id TEXT NOT NULL,
                         adapter_name TEXT NOT NULL,
                         imported_at TEXT NOT NULL,
                         source_path TEXT NOT NULL,
                         stored_at TEXT NOT NULL,
                         summary_json TEXT NOT NULL,
                         bundle_json TEXT NOT NULL
                     );
                     CREATE INDEX IF NOT EXISTS idx_bundles_imported ON bundles(imported_at DESC);
                     CREATE TABLE IF NOT EXISTS reports (
                         id TEXT PRIMARY KEY,
                         kind TEXT NOT NULL,
                         title TEXT NOT NULL,
                         bundle_ids_json TEXT NOT NULL,
                         created_at TEXT NOT NULL,
                         file_path TEXT,
                         redaction_applied INTEGER NOT NULL DEFAULT 0,
                         content TEXT
                     );
                     CREATE INDEX IF NOT EXISTS idx_reports_created ON reports(created_at DESC);
                     CREATE TABLE IF NOT EXISTS settings (
                         key TEXT PRIMARY KEY,
                         value TEXT NOT NULL
                     );
                     PRAGMA user_version = 1;
                     COMMIT;",
                )
                .map_err(db_err)?;
        }
        if version < 2 {
            self.conn
                .execute_batch(
                    "BEGIN;
                     ALTER TABLE bundles ADD COLUMN source_size INTEGER;
                     ALTER TABLE bundles ADD COLUMN source_mtime_secs INTEGER;
                     ALTER TABLE bundles ADD COLUMN source_mtime_nanos INTEGER;
                     ALTER TABLE bundles ADD COLUMN source_sha256 TEXT;
                     PRAGMA user_version = 2;
                     COMMIT;",
                )
                .map_err(db_err)?;
        }
        if version < 3 {
            self.conn
                .execute_batch(
                    "BEGIN;
                     CREATE TABLE IF NOT EXISTS notebooks (
                         id TEXT PRIMARY KEY,
                         name TEXT NOT NULL UNIQUE,
                         description TEXT NOT NULL DEFAULT '',
                         query_json TEXT NOT NULL,
                         created_at TEXT NOT NULL,
                         updated_at TEXT NOT NULL
                     );
                     CREATE INDEX IF NOT EXISTS idx_notebooks_name ON notebooks(name ASC);
                     PRAGMA user_version = 3;
                     COMMIT;",
                )
                .map_err(db_err)?;
        }
        Ok(())
    }

    /// Insert or replace a bundle. Re-importing the same bundle ID updates the
    /// stored IR and source path without touching the original bundle file. The
    /// current size, modification time and source hash are recorded so later
    /// changes to the source can be detected.
    pub fn save_bundle(&self, bundle: &DiagnosticBundle, source_path: &str) -> DiagResult<()> {
        let summary = bundle.summary();
        let summary_json = serde_json::to_string(&summary)
            .map_err(|e| DiagError::Database(format!("failed to serialize summary: {e}")))?;
        let bundle_json = serde_json::to_string(bundle)
            .map_err(|e| DiagError::Database(format!("failed to serialize bundle: {e}")))?;
        let stored_at = Utc::now().to_rfc3339();
        // The content hash is always computed from the source path itself when
        // it is a regular file or a directory tree. `bundle.metadata.source_sha256`
        // describes the imported archive and may not correspond to the stored
        // path (for example when the source path is an extracted directory).
        let source_sha256 = hash_source_path(Path::new(source_path));
        let fingerprint = fingerprint_path(Path::new(source_path), source_sha256);
        let source_size = fingerprint.as_ref().map(|f| f.size as i64);
        let source_mtime_secs = fingerprint.as_ref().and_then(|f| f.modified_secs);
        let source_mtime_nanos = fingerprint
            .as_ref()
            .and_then(|f| f.modified_nanos)
            .map(i64::from);
        let source_sha256 = fingerprint.as_ref().and_then(|f| f.sha256.clone());
        self.conn
            .execute(
                "INSERT INTO bundles (bundle_id, title, adapter_id, adapter_name, imported_at, source_path, stored_at, summary_json, bundle_json, source_size, source_mtime_secs, source_mtime_nanos, source_sha256)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)
                 ON CONFLICT(bundle_id) DO UPDATE SET
                     title = excluded.title,
                     adapter_id = excluded.adapter_id,
                     adapter_name = excluded.adapter_name,
                     imported_at = excluded.imported_at,
                     source_path = excluded.source_path,
                     stored_at = excluded.stored_at,
                     summary_json = excluded.summary_json,
                     bundle_json = excluded.bundle_json,
                     source_size = excluded.source_size,
                     source_mtime_secs = excluded.source_mtime_secs,
                     source_mtime_nanos = excluded.source_mtime_nanos,
                     source_sha256 = excluded.source_sha256",
                params![
                    bundle.metadata.bundle_id,
                    bundle.metadata.title,
                    bundle.metadata.adapter_id,
                    bundle.metadata.adapter_name,
                    bundle.metadata.imported_at.to_rfc3339(),
                    source_path,
                    stored_at,
                    summary_json,
                    bundle_json,
                    source_size,
                    source_mtime_secs,
                    source_mtime_nanos,
                    source_sha256,
                ],
            )
            .map_err(db_err)?;
        Ok(())
    }

    pub fn list_bundles(&self) -> DiagResult<Vec<StoredBundle>> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT summary_json, source_path, stored_at, source_size, source_mtime_secs, source_mtime_nanos, source_sha256
                 FROM bundles ORDER BY imported_at DESC, bundle_id ASC",
            )
            .map_err(db_err)?;
        let rows = stmt
            .query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, Option<i64>>(3)?,
                    row.get::<_, Option<i64>>(4)?,
                    row.get::<_, Option<i64>>(5)?,
                    row.get::<_, Option<String>>(6)?,
                ))
            })
            .map_err(db_err)?;
        let mut out = Vec::new();
        for row in rows {
            let (summary_json, source_path, stored_at, size, secs, nanos, sha) =
                row.map_err(db_err)?;
            out.push(stored_bundle_from_row(
                summary_json,
                source_path,
                stored_at,
                size,
                secs,
                nanos,
                sha,
            )?);
        }
        Ok(out)
    }

    pub fn get_bundle(&self, bundle_id: &str) -> DiagResult<Option<DiagnosticBundle>> {
        let json: Option<String> = self
            .conn
            .query_row(
                "SELECT bundle_json FROM bundles WHERE bundle_id = ?1",
                params![bundle_id],
                |row| row.get(0),
            )
            .optional()
            .map_err(db_err)?;
        match json {
            Some(j) => {
                let bundle = serde_json::from_str(&j)
                    .map_err(|e| DiagError::Database(format!("corrupt stored bundle: {e}")))?;
                Ok(Some(bundle))
            }
            None => Ok(None),
        }
    }

    pub fn get_stored_bundle(&self, bundle_id: &str) -> DiagResult<Option<StoredBundle>> {
        let row: Option<StoredBundleRow> = self
            .conn
            .query_row(
                "SELECT summary_json, source_path, stored_at, source_size, source_mtime_secs, source_mtime_nanos, source_sha256
                 FROM bundles WHERE bundle_id = ?1",
                params![bundle_id],
                |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                        row.get(5)?,
                        row.get(6)?,
                    ))
                },
            )
            .optional()
            .map_err(db_err)?;
        match row {
            Some((summary_json, source_path, stored_at, size, secs, nanos, sha)) => {
                Ok(Some(stored_bundle_from_row(
                    summary_json,
                    source_path,
                    stored_at,
                    size,
                    secs,
                    nanos,
                    sha,
                )?))
            }
            None => Ok(None),
        }
    }

    /// Compare every stored bundle's recorded source fingerprint with the file
    /// currently on disk. Never modifies the source file.
    pub fn check_bundle_sources(&self) -> DiagResult<Vec<SourceCheck>> {
        let mut out = Vec::new();
        for stored in self.list_bundles()? {
            out.push(check_stored_source(&stored));
        }
        Ok(out)
    }

    /// Check one stored bundle's source. Returns `None` when the bundle is not
    /// in the store.
    pub fn check_bundle_source(&self, bundle_id: &str) -> DiagResult<Option<SourceCheck>> {
        Ok(self
            .get_stored_bundle(bundle_id)?
            .map(|stored| check_stored_source(&stored)))
    }

    pub fn get_bundle_source_path(&self, bundle_id: &str) -> DiagResult<Option<String>> {
        self.conn
            .query_row(
                "SELECT source_path FROM bundles WHERE bundle_id = ?1",
                params![bundle_id],
                |row| row.get(0),
            )
            .optional()
            .map_err(db_err)
    }

    pub fn delete_bundle(&self, bundle_id: &str) -> DiagResult<bool> {
        let n = self
            .conn
            .execute(
                "DELETE FROM bundles WHERE bundle_id = ?1",
                params![bundle_id],
            )
            .map_err(db_err)?;
        Ok(n > 0)
    }

    pub fn bundle_count(&self) -> DiagResult<usize> {
        let n: i64 = self
            .conn
            .query_row("SELECT COUNT(*) FROM bundles", [], |row| row.get(0))
            .map_err(db_err)?;
        Ok(n.max(0) as usize)
    }

    /// Save (or replace) a report record.
    pub fn save_report(&self, record: &ReportRecord) -> DiagResult<()> {
        if record.kind.trim().is_empty() {
            return Err(DiagError::Database("report kind must not be empty".into()));
        }
        let ids_json = serde_json::to_string(&record.bundle_ids)
            .map_err(|e| DiagError::Database(format!("failed to serialize bundle ids: {e}")))?;
        self.conn
            .execute(
                "INSERT INTO reports (id, kind, title, bundle_ids_json, created_at, file_path, redaction_applied, content)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
                 ON CONFLICT(id) DO UPDATE SET
                     kind = excluded.kind,
                     title = excluded.title,
                     bundle_ids_json = excluded.bundle_ids_json,
                     created_at = excluded.created_at,
                     file_path = excluded.file_path,
                     redaction_applied = excluded.redaction_applied,
                     content = excluded.content",
                params![
                    record.id,
                    record.kind,
                    record.title,
                    ids_json,
                    record.created_at.to_rfc3339(),
                    record.file_path,
                    if record.redaction_applied { 1i64 } else { 0i64 },
                    record.content,
                ],
            )
            .map_err(db_err)?;
        Ok(())
    }

    /// List report metadata newest-first. `content` is omitted from each record.
    pub fn list_reports(&self) -> DiagResult<Vec<ReportRecord>> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT id, kind, title, bundle_ids_json, created_at, file_path, redaction_applied
                 FROM reports ORDER BY created_at DESC, id ASC",
            )
            .map_err(db_err)?;
        let rows = stmt
            .query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, String>(4)?,
                    row.get::<_, Option<String>>(5)?,
                    row.get::<_, i64>(6)?,
                ))
            })
            .map_err(db_err)?;
        let mut out = Vec::new();
        for row in rows {
            let (id, kind, title, ids_json, created_at, file_path, redaction) =
                row.map_err(db_err)?;
            let bundle_ids: Vec<String> = serde_json::from_str(&ids_json)
                .map_err(|e| DiagError::Database(format!("corrupt report bundle ids: {e}")))?;
            out.push(ReportRecord {
                id,
                kind,
                title,
                bundle_ids,
                created_at: parse_time(&created_at)?,
                file_path,
                redaction_applied: redaction != 0,
                content: None,
            });
        }
        Ok(out)
    }

    pub fn get_report(&self, id: &str) -> DiagResult<Option<ReportRecord>> {
        let row = self
            .conn
            .query_row(
                "SELECT id, kind, title, bundle_ids_json, created_at, file_path, redaction_applied, content
                 FROM reports WHERE id = ?1",
                params![id],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, String>(3)?,
                        row.get::<_, String>(4)?,
                        row.get::<_, Option<String>>(5)?,
                        row.get::<_, i64>(6)?,
                        row.get::<_, Option<String>>(7)?,
                    ))
                },
            )
            .optional()
            .map_err(db_err)?;
        match row {
            Some((id, kind, title, ids_json, created_at, file_path, redaction, content)) => {
                let bundle_ids: Vec<String> = serde_json::from_str(&ids_json)
                    .map_err(|e| DiagError::Database(format!("corrupt report bundle ids: {e}")))?;
                Ok(Some(ReportRecord {
                    id,
                    kind,
                    title,
                    bundle_ids,
                    created_at: parse_time(&created_at)?,
                    file_path,
                    redaction_applied: redaction != 0,
                    content,
                }))
            }
            None => Ok(None),
        }
    }

    pub fn delete_report(&self, id: &str) -> DiagResult<bool> {
        let n = self
            .conn
            .execute("DELETE FROM reports WHERE id = ?1", params![id])
            .map_err(db_err)?;
        Ok(n > 0)
    }

    /// Insert or update a notebook definition. Names are unique; saving a new
    /// notebook with an existing name is rejected.
    pub fn save_notebook(&self, record: &NotebookRecord) -> DiagResult<()> {
        validate_notebook(record)?;
        let query_json = serde_json::to_string(&record.query)
            .map_err(|e| DiagError::Database(format!("failed to serialize notebook query: {e}")))?;
        let updated_at = Utc::now().to_rfc3339();
        self.conn
            .execute(
                "INSERT INTO notebooks (id, name, description, query_json, created_at, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                 ON CONFLICT(id) DO UPDATE SET
                     name = excluded.name,
                     description = excluded.description,
                     query_json = excluded.query_json,
                     updated_at = excluded.updated_at",
                params![
                    record.id,
                    record.name.trim(),
                    record.description.trim(),
                    query_json,
                    record.created_at.to_rfc3339(),
                    updated_at,
                ],
            )
            .map_err(|e| match e {
                rusqlite::Error::SqliteFailure(err, _)
                    if err.code == rusqlite::ErrorCode::ConstraintViolation =>
                {
                    DiagError::Database(format!(
                        "a notebook named '{}' already exists",
                        record.name.trim()
                    ))
                }
                other => db_err(other),
            })?;
        Ok(())
    }

    /// List saved notebooks ordered by name.
    pub fn list_notebooks(&self) -> DiagResult<Vec<NotebookRecord>> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT id, name, description, query_json, created_at, updated_at
                 FROM notebooks ORDER BY name ASC, id ASC",
            )
            .map_err(db_err)?;
        let rows = stmt
            .query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, String>(4)?,
                    row.get::<_, String>(5)?,
                ))
            })
            .map_err(db_err)?;
        let mut out = Vec::new();
        for row in rows {
            let (id, name, description, query_json, created_at, updated_at) =
                row.map_err(db_err)?;
            out.push(notebook_from_row(
                id,
                name,
                description,
                query_json,
                created_at,
                updated_at,
            )?);
        }
        Ok(out)
    }

    pub fn get_notebook(&self, id: &str) -> DiagResult<Option<NotebookRecord>> {
        let row = self
            .conn
            .query_row(
                "SELECT id, name, description, query_json, created_at, updated_at
                 FROM notebooks WHERE id = ?1",
                params![id],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, String>(3)?,
                        row.get::<_, String>(4)?,
                        row.get::<_, String>(5)?,
                    ))
                },
            )
            .optional()
            .map_err(db_err)?;
        match row {
            Some((id, name, description, query_json, created_at, updated_at)) => Ok(Some(
                notebook_from_row(id, name, description, query_json, created_at, updated_at)?,
            )),
            None => Ok(None),
        }
    }

    /// Look up a notebook by id first, then by exact name.
    pub fn find_notebook(&self, id_or_name: &str) -> DiagResult<Option<NotebookRecord>> {
        if let Some(found) = self.get_notebook(id_or_name)? {
            return Ok(Some(found));
        }
        let row = self
            .conn
            .query_row(
                "SELECT id, name, description, query_json, created_at, updated_at
                 FROM notebooks WHERE name = ?1 ORDER BY created_at ASC, id ASC LIMIT 1",
                params![id_or_name.trim()],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, String>(3)?,
                        row.get::<_, String>(4)?,
                        row.get::<_, String>(5)?,
                    ))
                },
            )
            .optional()
            .map_err(db_err)?;
        match row {
            Some((id, name, description, query_json, created_at, updated_at)) => Ok(Some(
                notebook_from_row(id, name, description, query_json, created_at, updated_at)?,
            )),
            None => Ok(None),
        }
    }

    pub fn delete_notebook(&self, id: &str) -> DiagResult<bool> {
        let n = self
            .conn
            .execute("DELETE FROM notebooks WHERE id = ?1", params![id])
            .map_err(db_err)?;
        Ok(n > 0)
    }

    pub fn get_setting(&self, key: &str) -> DiagResult<Option<String>> {
        self.conn
            .query_row(
                "SELECT value FROM settings WHERE key = ?1",
                params![key],
                |row| row.get(0),
            )
            .optional()
            .map_err(db_err)
    }

    pub fn set_setting(&self, key: &str, value: &str) -> DiagResult<()> {
        self.conn
            .execute(
                "INSERT INTO settings (key, value) VALUES (?1, ?2)
                 ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                params![key, value],
            )
            .map_err(db_err)?;
        Ok(())
    }

    pub fn delete_setting(&self, key: &str) -> DiagResult<bool> {
        let n = self
            .conn
            .execute("DELETE FROM settings WHERE key = ?1", params![key])
            .map_err(db_err)?;
        Ok(n > 0)
    }

    pub fn all_settings(&self) -> DiagResult<BTreeMap<String, String>> {
        let mut stmt = self
            .conn
            .prepare("SELECT key, value FROM settings ORDER BY key ASC")
            .map_err(db_err)?;
        let rows = stmt
            .query_map([], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })
            .map_err(db_err)?;
        let mut map = BTreeMap::new();
        for row in rows {
            let (k, v) = row.map_err(db_err)?;
            map.insert(k, v);
        }
        Ok(map)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;
    use diag_core::*;

    fn sample_bundle() -> DiagnosticBundle {
        let now = Utc::now();
        DiagnosticBundle {
            schema_version: SCHEMA_VERSION.into(),
            metadata: BundleMetadata {
                bundle_id: "b-store-1".into(),
                title: "Stored bundle".into(),
                collected_at: None,
                imported_at: now,
                parsed_at: now,
                adapter_id: "generic".into(),
                adapter_name: "Generic".into(),
                adapter_version: "0.1.0".into(),
                schema_version: SCHEMA_VERSION.into(),
                format: "zip".into(),
                parse_status: ParseStatus::Parsed,
                trust_state: TrustState::Observed,
                source_file_name: "fixture.zip".into(),
                source_sha256: Some("b".repeat(64)),
                entry_count: 1,
                total_uncompressed_bytes: 5,
                warnings: vec![],
                limitations: vec![],
            },
            source: SourceInfo {
                kind: "generic".into(),
                archive_format: "zip".into(),
                detected_version: None,
                authenticity: AuthenticityStatus::NotVerified,
                root_prefix: None,
                manifest_path: None,
                notes: vec![],
            },
            host: HostInfo {
                hostname: Fact::Observed("fixture-host".into()),
                ..HostInfo::default()
            },
            operating_system: OperatingSystem::default(),
            hardware: HardwareInfo::default(),
            runtime: vec![],
            packages: vec![],
            services: vec![],
            containers: vec![],
            processes: vec![],
            network: NetworkInfo::default(),
            files: vec![],
            logs: vec![],
            events: vec![],
            findings: vec![],
            evidence: vec![],
        }
    }

    #[test]
    fn bundle_roundtrip_in_memory() {
        let store = Store::open_in_memory().unwrap();
        let bundle = sample_bundle();
        store.save_bundle(&bundle, "/tmp/fixture.zip").unwrap();
        assert_eq!(store.bundle_count().unwrap(), 1);
        let listed = store.list_bundles().unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].summary.bundle_id, "b-store-1");
        assert_eq!(listed[0].source_path, "/tmp/fixture.zip");
        let loaded = store.get_bundle("b-store-1").unwrap().unwrap();
        assert_eq!(loaded, bundle);
        assert_eq!(
            store
                .get_bundle_source_path("b-store-1")
                .unwrap()
                .as_deref(),
            Some("/tmp/fixture.zip")
        );
        assert!(store.get_bundle("missing").unwrap().is_none());
        assert!(store.delete_bundle("b-store-1").unwrap());
        assert!(!store.delete_bundle("b-store-1").unwrap());
        assert_eq!(store.bundle_count().unwrap(), 0);
    }

    #[test]
    fn save_bundle_upserts() {
        let store = Store::open_in_memory().unwrap();
        let mut bundle = sample_bundle();
        store.save_bundle(&bundle, "/a.zip").unwrap();
        bundle.metadata.title = "Updated".into();
        store.save_bundle(&bundle, "/b.zip").unwrap();
        assert_eq!(store.bundle_count().unwrap(), 1);
        let listed = store.list_bundles().unwrap();
        assert_eq!(listed[0].summary.title, "Updated");
        assert_eq!(listed[0].source_path, "/b.zip");
    }

    #[test]
    fn file_database_persists_across_reopen() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("nested").join("diagharbor.db");
        {
            let store = Store::open(&db).unwrap();
            store.save_bundle(&sample_bundle(), "/tmp/x.zip").unwrap();
            store.set_setting("theme", "dark").unwrap();
        }
        let store = Store::open(&db).unwrap();
        assert_eq!(store.bundle_count().unwrap(), 1);
        assert_eq!(store.get_setting("theme").unwrap().as_deref(), Some("dark"));
    }

    #[test]
    fn report_crud() {
        let store = Store::open_in_memory().unwrap();
        let mut rec = ReportRecord::new("html", "Report 1", vec!["b-1".into()]);
        rec.content = Some("<html></html>".into());
        rec.file_path = Some("/tmp/report.html".into());
        rec.redaction_applied = true;
        store.save_report(&rec).unwrap();
        let listed = store.list_reports().unwrap();
        assert_eq!(listed.len(), 1);
        assert!(listed[0].content.is_none());
        let full = store.get_report(&rec.id).unwrap().unwrap();
        assert_eq!(full.content.as_deref(), Some("<html></html>"));
        assert!(full.redaction_applied);
        assert!(store.delete_report(&rec.id).unwrap());
        assert!(store.get_report(&rec.id).unwrap().is_none());
    }

    #[test]
    fn settings_crud() {
        let store = Store::open_in_memory().unwrap();
        assert_eq!(store.get_setting("k").unwrap(), None);
        store.set_setting("k", "v1").unwrap();
        store.set_setting("k", "v2").unwrap();
        assert_eq!(store.get_setting("k").unwrap().as_deref(), Some("v2"));
        store.set_setting("a", "1").unwrap();
        let all = store.all_settings().unwrap();
        assert_eq!(all.len(), 2);
        assert_eq!(all.get("a").map(String::as_str), Some("1"));
        assert!(store.delete_setting("k").unwrap());
        assert_eq!(store.get_setting("k").unwrap(), None);
    }

    #[test]
    fn source_fingerprint_detects_changes_and_missing_files() {
        let dir = tempfile::tempdir().unwrap();
        let source = dir.path().join("bundle.zip");
        std::fs::write(&source, b"first version").unwrap();
        let store = Store::open_in_memory().unwrap();
        let bundle = sample_bundle();
        store
            .save_bundle(&bundle, source.to_str().unwrap())
            .unwrap();

        let check = store.check_bundle_source("b-store-1").unwrap().unwrap();
        assert_eq!(check.status, SourceStatus::Unchanged);
        assert!(check
            .detail
            .as_deref()
            .unwrap()
            .contains("content hash matches"));

        // Same size, different modification time.
        std::thread::sleep(std::time::Duration::from_millis(20));
        std::fs::write(&source, b"FIRST VERSION").unwrap();
        let check = store.check_bundle_source("b-store-1").unwrap().unwrap();
        assert_eq!(check.status, SourceStatus::Changed);
        assert!(check
            .detail
            .as_deref()
            .unwrap()
            .contains("modification time"));

        // Different size.
        std::fs::write(&source, b"a longer second version").unwrap();
        let check = store.check_bundle_source("b-store-1").unwrap().unwrap();
        assert_eq!(check.status, SourceStatus::Changed);
        assert!(check.detail.as_deref().unwrap().contains("size"));

        // Re-importing refreshes the fingerprint.
        store
            .save_bundle(&bundle, source.to_str().unwrap())
            .unwrap();
        assert_eq!(
            store
                .check_bundle_source("b-store-1")
                .unwrap()
                .unwrap()
                .status,
            SourceStatus::Unchanged
        );

        // Rewriting the same bytes changes only metadata: the content hash
        // still matches, so the source is reported as unchanged.
        std::thread::sleep(std::time::Duration::from_millis(20));
        std::fs::write(&source, b"a longer second version").unwrap();
        let check = store.check_bundle_source("b-store-1").unwrap().unwrap();
        assert_eq!(check.status, SourceStatus::Unchanged);
        let detail = check.detail.as_deref().unwrap();
        assert!(detail.contains("metadata changed"), "detail: {detail}");
        assert!(detail.contains("content hash matches"), "detail: {detail}");

        // Removing the source is reported as Missing, never as unchanged.
        std::fs::remove_file(&source).unwrap();
        let checks = store.check_bundle_sources().unwrap();
        assert_eq!(checks.len(), 1);
        assert_eq!(checks[0].status, SourceStatus::Missing);
        assert!(store.check_bundle_source("missing").unwrap().is_none());
    }

    #[test]
    fn directory_source_fingerprint_hashes_content() {
        let dir = tempfile::tempdir().unwrap();
        let source = dir.path().join("bundle-dir");
        std::fs::create_dir_all(source.join("logs")).unwrap();
        std::fs::write(source.join("a.txt"), b"first").unwrap();
        std::fs::write(source.join("logs/b.log"), b"one").unwrap();
        let store = Store::open_in_memory().unwrap();
        let bundle = sample_bundle();
        store
            .save_bundle(&bundle, source.to_str().unwrap())
            .unwrap();
        let stored = store.list_bundles().unwrap();
        let fp = stored[0].source_fingerprint.as_ref().unwrap();
        assert_eq!(fp.size, 0);
        assert!(fp.sha256.as_ref().is_some_and(|h| h.len() == 64));

        let check = store.check_bundle_source("b-store-1").unwrap().unwrap();
        assert_eq!(check.status, SourceStatus::Unchanged);
        assert!(check
            .detail
            .as_deref()
            .unwrap()
            .contains("content hash matches"));

        // Same-size content rewrite inside a nested file is detected even if
        // metadata were unchanged, because the tree digest changes.
        std::fs::write(source.join("logs/b.log"), b"two").unwrap();
        let check = store.check_bundle_source("b-store-1").unwrap().unwrap();
        assert_eq!(check.status, SourceStatus::Changed);
        assert!(check
            .detail
            .as_deref()
            .unwrap()
            .contains("content hash changed"));

        // Refreshing the fingerprint and rewriting identical bytes (which only
        // touches metadata) stays Unchanged.
        store
            .save_bundle(&bundle, source.to_str().unwrap())
            .unwrap();
        std::thread::sleep(std::time::Duration::from_millis(20));
        std::fs::write(source.join("logs/b.log"), b"two").unwrap();
        let check = store.check_bundle_source("b-store-1").unwrap().unwrap();
        assert_eq!(check.status, SourceStatus::Unchanged);
        let detail = check.detail.as_deref().unwrap();
        assert!(detail.contains("content hash matches"), "detail: {detail}");
    }

    #[test]
    fn v1_database_is_migrated_and_legacy_rows_report_unknown() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("legacy.db");
        {
            let conn = Connection::open(&db).unwrap();
            conn.execute_batch(
                "CREATE TABLE bundles (
                     bundle_id TEXT PRIMARY KEY,
                     title TEXT NOT NULL,
                     adapter_id TEXT NOT NULL,
                     adapter_name TEXT NOT NULL,
                     imported_at TEXT NOT NULL,
                     source_path TEXT NOT NULL,
                     stored_at TEXT NOT NULL,
                     summary_json TEXT NOT NULL,
                     bundle_json TEXT NOT NULL
                 );
                 CREATE TABLE reports (
                     id TEXT PRIMARY KEY, kind TEXT NOT NULL, title TEXT NOT NULL,
                     bundle_ids_json TEXT NOT NULL, created_at TEXT NOT NULL,
                     file_path TEXT, redaction_applied INTEGER NOT NULL DEFAULT 0, content TEXT
                 );
                 CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
                 PRAGMA user_version = 1;",
            )
            .unwrap();
            let summary = serde_json::to_string(&sample_bundle().summary()).unwrap();
            let bundle_json = serde_json::to_string(&sample_bundle()).unwrap();
            conn.execute(
                "INSERT INTO bundles VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                params![
                    "b-store-1",
                    "Stored bundle",
                    "generic",
                    "Generic",
                    "2026-01-01T00:00:00Z",
                    "/tmp/legacy.zip",
                    "2026-01-01T00:00:00Z",
                    summary,
                    bundle_json
                ],
            )
            .unwrap();
        }
        let store = Store::open(&db).unwrap();
        let version: i64 = store
            .conn
            .query_row("PRAGMA user_version", [], |row| row.get(0))
            .unwrap();
        assert_eq!(version, 3);
        let listed = store.list_bundles().unwrap();
        assert_eq!(listed.len(), 1);
        assert!(listed[0].source_fingerprint.is_none());
        let check = store.check_bundle_source("b-store-1").unwrap().unwrap();
        assert_eq!(check.status, SourceStatus::Unknown);
        // The v3 notebooks table exists after migrating a v1 database.
        assert!(store.list_notebooks().unwrap().is_empty());
    }

    fn sample_notebook(name: &str) -> NotebookRecord {
        NotebookRecord::new(
            name,
            "triage notebook",
            NotebookQuery {
                search: Some(diag_notebook::NotebookSearch {
                    query: "error".into(),
                    regex: false,
                    case_sensitive: false,
                    path_filter: Some("log".into()),
                    extensions: vec![".log".into()],
                }),
                timeline: Some(diag_notebook::NotebookTimeline {
                    severities: vec![Severity::Error],
                    ..Default::default()
                }),
                findings: Some(diag_notebook::NotebookFindings {
                    min_severity: Some(Severity::Warning),
                    category: None,
                }),
            },
        )
    }

    #[test]
    fn notebook_crud_lookup_and_validation() {
        let store = Store::open_in_memory().unwrap();
        let record = sample_notebook("Triage errors");
        store.save_notebook(&record).unwrap();

        let listed = store.list_notebooks().unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].id, record.id);
        assert_eq!(listed[0].query, record.query);

        // Lookup by id and by exact name.
        assert_eq!(
            store.get_notebook(&record.id).unwrap().unwrap().name,
            "Triage errors"
        );
        assert_eq!(
            store.find_notebook("Triage errors").unwrap().unwrap().id,
            record.id
        );
        assert!(store.find_notebook("missing").unwrap().is_none());

        // Duplicate names are rejected.
        let duplicate = sample_notebook("Triage errors");
        assert!(store.save_notebook(&duplicate).is_err());

        // Empty/invalid queries and names are rejected.
        let empty = NotebookRecord::new("Empty", "", NotebookQuery::default());
        assert!(store.save_notebook(&empty).is_err());
        let bad_name = sample_notebook("   ");
        assert!(store.save_notebook(&bad_name).is_err());

        // Update by id keeps the same row.
        let mut updated = record.clone();
        updated.description = "updated".into();
        store.save_notebook(&updated).unwrap();
        let fetched = store.get_notebook(&record.id).unwrap().unwrap();
        assert_eq!(fetched.description, "updated");
        assert_eq!(store.list_notebooks().unwrap().len(), 1);

        assert!(store.delete_notebook(&record.id).unwrap());
        assert!(!store.delete_notebook(&record.id).unwrap());
        assert!(store.list_notebooks().unwrap().is_empty());
    }
}
