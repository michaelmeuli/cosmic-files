//! SQLite-backed on-disk cache of analysed AB1 files: one row per file, keyed by canonical path.
//!
//! Replaces the earlier single JSON file, which was re-read and fully rewritten on every scan
//! that found a new file (25–50 MB for ~900 files), wasn't written atomically, and never dropped
//! entries for deleted files. Here each analysed file is one upsert, writes are transactional,
//! and [`DiskCache::prune_under`] removes rows for files a scan no longer sees.
//!
//! The record itself stays serde_json text in the `record` column: it is already `Serialize`,
//! readable with the `sqlite3` CLI, and nothing queries inside it.

use super::batch::{ANALYSIS_VERSION, SampleSusceptibilityRecord, analysis_fingerprint};
use rusqlite::{
    Connection, ErrorCode, OpenFlags, OptionalExtension, Transaction, TransactionBehavior, ffi,
    params,
};
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// Bumped when the table layout changes; a database with another `user_version` is recreated.
const SCHEMA_VERSION: i64 = 2;

/// Queued rows are written each time their number reaches a multiple of this, so a long first
/// scan that crashes keeps most of its progress.
const FLUSH_EVERY_ROWS: usize = 20;

/// A queued row also triggers a write once this long has passed since the last attempt.
const FLUSH_AFTER: Duration = Duration::from_secs(5);

/// Inserts a record, or replaces the row of the same path.
const UPSERT_SQL: &str =
    "INSERT INTO ab1_record (path, mtime_secs, file_size, version, refs, record)
     VALUES (?1, ?2, ?3, ?4, ?5, ?6)
     ON CONFLICT(path) DO UPDATE SET
         mtime_secs = excluded.mtime_secs,
         file_size  = excluded.file_size,
         version    = excluded.version,
         refs       = excluded.refs,
         record     = excluded.record";

/// Folder names of cloud-sync clients, where SQLite's lock/journal files can be synced
/// mid-write and corrupt the database.
const SYNCED_FOLDER_MARKERS: [&str; 4] = ["OneDrive", "Dropbox", "Google Drive", "iCloud"];

/// One open cache database (table `ab1_record`: path, mtime, size, `ANALYSIS_VERSION`,
/// [`analysis_fingerprint`] (`REF_FINGERPRINT`, with `+iupac` in IUPAC-aware mode) and the
/// record as JSON). Writes are queued and flushed in batches ([`DiskCache::queue`],
/// [`DiskCache::flush`]). A corrupt database is moved aside and started afresh, one that can't
/// be opened is not used: analysis never depends on the cache.
pub(crate) struct DiskCache {
    conn: Connection,
    /// The database file, for log messages.
    path: PathBuf,
    /// Rows from [`DiskCache::queue`] not yet written.
    pending: Vec<PendingRow>,
    /// When [`DiskCache::flush`] last tried to write, or when the cache was opened.
    last_flush: Instant,
}

/// A serialised record waiting to be written.
struct PendingRow {
    /// Canonical path of the AB1 file.
    key: String,
    /// The file's modification time (Unix seconds) and size when it was analysed; a row whose
    /// file has changed since is stale.
    mtime_secs: u64,
    file_size: u64,
    /// The record as JSON.
    json: String,
}

impl PendingRow {
    /// `None`, after logging, if `record` can't be serialised.
    fn new(
        key: &str,
        mtime_secs: u64,
        file_size: u64,
        record: &SampleSusceptibilityRecord,
    ) -> Option<Self> {
        let json = serde_json::to_string(record)
            .inspect_err(|e| log::warn!("ab1 cache: failed to serialise record for {key}: {e}"))
            .ok()?;
        Some(Self {
            key: key.to_string(),
            mtime_secs,
            file_size,
            json,
        })
    }

    /// Inserts the row, replacing any previous one for its key.
    fn upsert(&self, conn: &Connection) -> rusqlite::Result<()> {
        conn.prepare_cached(UPSERT_SQL)?.execute(params![
            self.key,
            to_i64(self.mtime_secs),
            to_i64(self.file_size),
            ANALYSIS_VERSION,
            analysis_fingerprint(),
            self.json
        ])?;
        Ok(())
    }
}

impl DiskCache {
    /// Opens (or creates) the cache at `path`. A file that isn't a usable SQLite database, or
    /// fails [`check_integrity`], gets the extension `.corrupt` and is replaced by a fresh one.
    /// Returns `None`, after logging, if the cache can't be opened at all; callers then run
    /// uncached.
    pub(crate) fn open(path: &Path) -> Option<Self> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
            && let Err(e) = std::fs::create_dir_all(parent)
        {
            log::warn!("ab1 cache: failed to create {}: {e}", parent.display());
            return None;
        }
        let path_str = path.to_string_lossy();
        if SYNCED_FOLDER_MARKERS.iter().any(|m| path_str.contains(m)) {
            log::warn!(
                "ab1 cache: {} is in a cloud-synced folder; syncing an SQLite database while it \
                 is written can corrupt it. Point the cache path at a local folder.",
                path.display()
            );
        }
        let old_json = path.with_extension("json");
        if old_json.is_file() {
            log::info!(
                "ab1 cache: {} is no longer used (replaced by {}) and can be deleted",
                old_json.display(),
                path.display()
            );
        }

        match Self::try_open(path) {
            Ok(cache) => Some(cache),
            Err(e) if is_corruption(&e) => {
                let corrupt = path.with_extension("corrupt");
                log::warn!(
                    "ab1 cache: {} is unreadable or damaged ({e}); moving it to {} and starting \
                     afresh",
                    path.display(),
                    corrupt.display()
                );
                if let Err(e) = std::fs::rename(path, &corrupt) {
                    log::warn!("ab1 cache: failed to move corrupt cache aside: {e}");
                    return None;
                }
                Self::try_open(path)
                    .inspect_err(|e| {
                        log::warn!("ab1 cache: failed to open {}: {e}", path.display());
                    })
                    .ok()
            }
            Err(e) => {
                log::warn!("ab1 cache: failed to open {}: {e}", path.display());
                None
            }
        }
    }

    /// Opens an existing cache read-only, for lookups (the preview's scan-cache lookups, the
    /// startup preload). `None` when no database exists at `path` yet (nothing is created), it
    /// has another schema, or it can't be read. Never writes, so it doesn't wait on a scan
    /// holding the write lock.
    pub(crate) fn open_existing(path: &Path) -> Option<Self> {
        if !path.is_file() {
            return None;
        }
        let open = || -> rusqlite::Result<Option<Self>> {
            let conn = Connection::open_with_flags(
                path,
                OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
            )?;
            conn.busy_timeout(Duration::from_secs(5))?;
            let version: i64 = conn.pragma_query_value(None, "user_version", |r| r.get(0))?;
            Ok((version == SCHEMA_VERSION).then(|| Self::new(conn, path)))
        };
        open()
            .inspect_err(|e| log::warn!("ab1 cache: failed to read {}: {e}", path.display()))
            .ok()
            .flatten()
    }

    /// Opens `path`, checks its integrity and (re)creates the table if the schema version
    /// differs. Errors go to the caller, which decides whether to start over with a new file.
    fn try_open(path: &Path) -> rusqlite::Result<Self> {
        let conn = Connection::open(path)?;
        conn.busy_timeout(Duration::from_secs(5))?;
        // Rollback journal rather than WAL: no long-lived -wal/-shm side files, which matters
        // when the cache sits on a network share. A no-op (no write) when already set.
        conn.pragma_update(None, "journal_mode", "DELETE")?;
        check_integrity(&conn)?;
        let version: i64 = conn.pragma_query_value(None, "user_version", |r| r.get(0))?;
        // Only touch the schema when it differs (a new file has version 0): writing it on
        // every open would wait on, and fail behind, a scan holding the write lock.
        if version != SCHEMA_VERSION {
            conn.execute_batch(
                "DROP TABLE IF EXISTS ab1_record;
                 CREATE TABLE ab1_record (
                     path       TEXT PRIMARY KEY NOT NULL,
                     mtime_secs INTEGER NOT NULL,
                     file_size  INTEGER NOT NULL,
                     version    INTEGER NOT NULL,
                     refs       TEXT NOT NULL,
                     record     TEXT NOT NULL
                 );",
            )?;
            conn.pragma_update(None, "user_version", SCHEMA_VERSION)?;
        }
        Ok(Self::new(conn, path))
    }

    /// A cache on an open connection, with nothing queued.
    fn new(conn: Connection, path: &Path) -> Self {
        Self {
            conn,
            path: path.to_path_buf(),
            pending: Vec::new(),
            last_flush: Instant::now(),
        }
    }

    /// The cached record for `key` if it was stored for this exact `mtime_secs`/`file_size`
    /// by the current [`ANALYSIS_VERSION`] against the current [`analysis_fingerprint`].
    pub(crate) fn get(
        &self,
        key: &str,
        mtime_secs: u64,
        file_size: u64,
    ) -> Option<SampleSusceptibilityRecord> {
        let row: Option<String> = self
            .conn
            .query_row(
                "SELECT record FROM ab1_record
                 WHERE path = ?1 AND mtime_secs = ?2 AND file_size = ?3 AND version = ?4
                   AND refs = ?5",
                params![
                    key,
                    to_i64(mtime_secs),
                    to_i64(file_size),
                    ANALYSIS_VERSION,
                    analysis_fingerprint()
                ],
                |r| r.get(0),
            )
            .optional()
            .inspect_err(|e| log::warn!("ab1 cache: lookup failed in {}: {e}", self.display()))
            .ok()
            .flatten();
        let json = row?;
        serde_json::from_str(&json)
            .inspect_err(|e| log::warn!("ab1 cache: dropping undecodable row {key}: {e}"))
            .ok()
    }

    /// Every row written by the current [`ANALYSIS_VERSION`] and [`analysis_fingerprint`], as `(key, mtime_secs, file_size,
    /// record)`, in one query. Rows that don't decode are skipped. Callers check the stamps
    /// against the files themselves.
    pub(crate) fn load_current(&self) -> Vec<(String, u64, u64, SampleSusceptibilityRecord)> {
        let mut stmt = match self.conn.prepare(
            "SELECT path, mtime_secs, file_size, record FROM ab1_record
             WHERE version = ?1 AND refs = ?2",
        ) {
            Ok(stmt) => stmt,
            Err(e) => {
                log::warn!("ab1 cache: load query failed in {}: {e}", self.display());
                return Vec::new();
            }
        };
        let rows = stmt.query_map(params![ANALYSIS_VERSION, analysis_fingerprint()], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, i64>(1)?,
                r.get::<_, i64>(2)?,
                r.get::<_, String>(3)?,
            ))
        });
        let Ok(rows) = rows else {
            return Vec::new();
        };
        rows.filter_map(Result::ok)
            .filter_map(|(key, mtime, size, json)| {
                let record = serde_json::from_str(&json)
                    .inspect_err(|e| log::warn!("ab1 cache: skipping undecodable row {key}: {e}"))
                    .ok()?;
                Some((
                    key,
                    u64::try_from(mtime).unwrap_or(0),
                    u64::try_from(size).unwrap_or(0),
                    record,
                ))
            })
            .collect()
    }

    /// Stores `record` for `key` at once, replacing any previous row.
    pub(crate) fn put(
        &mut self,
        key: &str,
        mtime_secs: u64,
        file_size: u64,
        record: &SampleSusceptibilityRecord,
    ) {
        let Some(row) = PendingRow::new(key, mtime_secs, file_size, record) else {
            return;
        };
        if let Err(e) = row.upsert(&self.conn) {
            log::warn!(
                "ab1 cache: failed to write {key} to {}: {e}",
                self.display()
            );
        }
    }

    /// Like [`Self::put`], but buffers the row and writes it together with others
    /// ([`FLUSH_EVERY_ROWS`], [`FLUSH_AFTER`]), so a scan costs few transactions without holding
    /// the write lock while it aligns. The time limit is only checked here; call [`Self::flush`]
    /// after the last row.
    pub(crate) fn queue(
        &mut self,
        key: &str,
        mtime_secs: u64,
        file_size: u64,
        record: &SampleSusceptibilityRecord,
    ) {
        let Some(row) = PendingRow::new(key, mtime_secs, file_size, record) else {
            return;
        };
        self.pending.push(row);
        if self.pending.len().is_multiple_of(FLUSH_EVERY_ROWS)
            || self.last_flush.elapsed() >= FLUSH_AFTER
        {
            self.flush();
        }
    }

    /// Writes the queued rows in one transaction. Also done on drop. If that fails (another
    /// connection holding the database past the busy timeout), nothing is written and the rows
    /// stay queued for the next attempt.
    pub(crate) fn flush(&mut self) {
        if self.pending.is_empty() {
            return;
        }
        match self.write_pending() {
            Ok(()) => self.pending.clear(),
            Err(e) => log::warn!(
                "ab1 cache: failed to write {} rows to {}: {e}",
                self.pending.len(),
                self.display()
            ),
        }
        self.last_flush = Instant::now();
    }

    /// Rolls back, by dropping the transaction, on any error.
    fn write_pending(&self) -> rusqlite::Result<()> {
        // Immediate: takes the write lock up front, where the busy timeout applies.
        let tx = Transaction::new_unchecked(&self.conn, TransactionBehavior::Immediate)?;
        for row in &self.pending {
            row.upsert(&tx)?;
        }
        tx.commit()
    }

    /// Deletes rows for files under `root` whose key isn't in `keep`, i.e. files a scan of
    /// `root` no longer found (deleted, renamed, or outside the age window). Rows outside
    /// `root` are left alone, so one database can serve several scan directories. The rows are
    /// deleted in one transaction (one sync to disk however many there are); if that fails,
    /// none is deleted and the next scan tries again. Returns the number of rows deleted.
    pub(crate) fn prune_under(&mut self, root: &Path, keep: &HashSet<String>) -> usize {
        let stale: Vec<String> = {
            let mut stmt = match self.conn.prepare("SELECT path FROM ab1_record") {
                Ok(stmt) => stmt,
                Err(e) => {
                    log::warn!("ab1 cache: prune query failed: {e}");
                    return 0;
                }
            };
            let Ok(rows) = stmt.query_map([], |r| r.get::<_, String>(0)) else {
                return 0;
            };
            rows.filter_map(Result::ok)
                .filter(|p| Path::new(p).starts_with(root) && !keep.contains(p))
                .collect()
        };
        if stale.is_empty() {
            return 0;
        }
        self.delete_rows(&stale).unwrap_or_else(|e| {
            log::warn!(
                "ab1 cache: failed to prune {} rows from {}: {e}",
                stale.len(),
                self.display()
            );
            0
        })
    }

    /// Deletes the rows of `paths` in one transaction; rolls back, by dropping it, on any error.
    fn delete_rows(&self, paths: &[String]) -> rusqlite::Result<usize> {
        // Immediate: takes the write lock up front, where the busy timeout applies.
        let tx = Transaction::new_unchecked(&self.conn, TransactionBehavior::Immediate)?;
        let mut deleted = 0;
        {
            let mut stmt = tx.prepare("DELETE FROM ab1_record WHERE path = ?1")?;
            for path in paths {
                deleted += stmt.execute(params![path])?;
            }
        }
        tx.commit()?;
        Ok(deleted)
    }

    /// The database file this cache was opened from.
    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    /// The database path, for log messages.
    fn display(&self) -> std::path::Display<'_> {
        self.path.display()
    }
}

impl Drop for DiskCache {
    fn drop(&mut self) {
        self.flush();
        if !self.pending.is_empty() {
            log::warn!(
                "ab1 cache: {} rows were not written to {}",
                self.pending.len(),
                self.display()
            );
        }
    }
}

/// Checks the structure of every page (`PRAGMA quick_check`, which reads the whole database):
/// damage past the header otherwise only shows as failing queries, scan after scan. Reported
/// damage is returned as [`ErrorCode::DatabaseCorrupt`].
fn check_integrity(conn: &Connection) -> rusqlite::Result<()> {
    // One finding is enough; a sound database gives the single row "ok".
    let report: String = conn.query_row("PRAGMA quick_check(1)", [], |r| r.get(0))?;
    if report == "ok" {
        Ok(())
    } else {
        Err(rusqlite::Error::SqliteFailure(
            ffi::Error::new(ffi::SQLITE_CORRUPT),
            Some(report),
        ))
    }
}

/// `true` for errors meaning the file exists but isn't a usable SQLite database.
fn is_corruption(e: &rusqlite::Error) -> bool {
    matches!(
        e.sqlite_error_code(),
        Some(ErrorCode::NotADatabase | ErrorCode::DatabaseCorrupt)
    )
}

/// SQLite integers are signed; mtimes and sizes never get near `i64::MAX`.
fn to_i64(v: u64) -> i64 {
    i64::try_from(v).unwrap_or(i64::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SusceptibilityCalls;

    fn record(name: &str) -> SampleSusceptibilityRecord {
        SampleSusceptibilityRecord {
            sample_id: name.to_string(),
            gene: Some("16S".to_string()),
            file_name: format!("{name}-16S.ab1"),
            file_path: PathBuf::from(name),
            file_created: None,
            susceptibility_calls: SusceptibilityCalls::default(),
            species: Some("Mycobacterium kansasii".to_string()),
            identity: Some(99.5),
            species_gtdb: None,
            identity_gtdb: None,
            is_susceptible: None,
            seq_id_hits: Vec::new(),
            analysis_version: ANALYSIS_VERSION,
            iupac_alignment: false,
            poor_read: None,
            mixed_trace: None,
            not_mtbc: None,
            cut_sites: Vec::new(),
        }
    }

    #[test]
    fn put_get_round_trip_and_staleness() {
        let dir = tempfile::tempdir().unwrap();
        let mut cache = DiskCache::open(&dir.path().join("c.sqlite")).unwrap();
        cache.put("a", 10, 100, &record("a"));

        let got = cache.get("a", 10, 100).expect("hit");
        assert_eq!(got.sample_id, "a");
        assert_eq!(got.species.as_deref(), Some("Mycobacterium kansasii"));
        assert!(cache.get("a", 11, 100).is_none(), "mtime changed");
        assert!(cache.get("a", 10, 101).is_none(), "size changed");
        assert!(cache.get("b", 10, 100).is_none(), "unknown key");

        // Upsert replaces the row.
        let mut newer = record("a");
        newer.identity = Some(98.0);
        cache.put("a", 12, 100, &newer);
        assert!(cache.get("a", 10, 100).is_none());
        assert_eq!(cache.get("a", 12, 100).unwrap().identity, Some(98.0));
    }

    #[test]
    fn rows_of_another_analysis_version_miss() {
        let dir = tempfile::tempdir().unwrap();
        let cache = DiskCache::open(&dir.path().join("c.sqlite")).unwrap();
        cache
            .conn
            .execute(
                "INSERT INTO ab1_record VALUES ('a', 1, 1, ?1, ?2, '{}')",
                params![ANALYSIS_VERSION - 1, analysis_fingerprint()],
            )
            .unwrap();
        assert!(cache.get("a", 1, 1).is_none());
    }

    #[test]
    fn rows_of_another_reference_fingerprint_miss() {
        let dir = tempfile::tempdir().unwrap();
        let mut cache = DiskCache::open(&dir.path().join("c.sqlite")).unwrap();
        cache.put("a", 1, 1, &record("a"));
        assert!(cache.get("a", 1, 1).is_some());
        cache
            .conn
            .execute("UPDATE ab1_record SET refs = 'other'", [])
            .unwrap();
        assert!(cache.get("a", 1, 1).is_none());
        assert!(cache.load_current().is_empty());
    }

    #[test]
    fn load_current_returns_only_current_version_rows() {
        let dir = tempfile::tempdir().unwrap();
        let mut cache = DiskCache::open(&dir.path().join("c.sqlite")).unwrap();
        cache.put("a", 10, 100, &record("a"));
        cache
            .conn
            .execute(
                "INSERT INTO ab1_record VALUES ('old', 1, 1, ?1, ?2, '{}')",
                params![ANALYSIS_VERSION - 1, analysis_fingerprint()],
            )
            .unwrap();
        let rows = cache.load_current();
        assert_eq!(rows.len(), 1);
        let (key, mtime, size, rec) = &rows[0];
        assert_eq!((key.as_str(), *mtime, *size), ("a", 10, 100));
        assert_eq!(rec.sample_id, "a");
    }

    #[test]
    fn open_existing_does_not_create_a_database() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("missing.sqlite");
        assert!(DiskCache::open_existing(&path).is_none());
        assert!(!path.exists());
        DiskCache::open(&path).unwrap();
        assert!(DiskCache::open_existing(&path).is_some());
    }

    #[test]
    fn queued_rows_are_written_every_n_rows_and_on_drop() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("c.sqlite");
        let mut cache = DiskCache::open(&path).unwrap();
        for i in 0..(FLUSH_EVERY_ROWS + 3) {
            cache.queue(&format!("f{i}"), 1, 1, &record("x"));
        }
        let reader = DiskCache::open_existing(&path).unwrap();
        assert_eq!(reader.load_current().len(), FLUSH_EVERY_ROWS);

        drop(cache);
        assert_eq!(reader.load_current().len(), FLUSH_EVERY_ROWS + 3);
    }

    #[test]
    fn queued_row_is_written_after_the_time_limit() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("c.sqlite");
        let mut cache = DiskCache::open(&path).unwrap();
        cache.last_flush = Instant::now().checked_sub(FLUSH_AFTER).unwrap();
        cache.queue("a", 1, 1, &record("a"));
        assert!(cache.pending.is_empty());
        assert!(cache.get("a", 1, 1).is_some());
    }

    #[test]
    fn busy_flush_is_retried() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("c.sqlite");
        let mut cache = DiskCache::open(&path).unwrap();
        cache.conn.busy_timeout(Duration::from_millis(50)).unwrap();
        cache.queue("a", 1, 1, &record("a"));

        // A read transaction keeps the shared lock, so the commit can't get the exclusive one.
        let reader = Connection::open(&path).unwrap();
        reader.execute_batch("BEGIN").unwrap();
        let rows: i64 = reader
            .query_row("SELECT COUNT(*) FROM ab1_record", [], |r| r.get(0))
            .unwrap();
        assert_eq!(rows, 0);
        cache.flush();
        assert_eq!(cache.pending.len(), 1, "row kept after a busy commit");
        assert!(cache.conn.is_autocommit(), "rolled back");
        reader.execute_batch("COMMIT").unwrap();

        cache.flush();
        assert!(cache.pending.is_empty());
        assert!(cache.get("a", 1, 1).is_some());
    }

    #[test]
    fn prune_only_touches_unseen_rows_under_root() {
        let dir = tempfile::tempdir().unwrap();
        let mut cache = DiskCache::open(&dir.path().join("c.sqlite")).unwrap();
        let root = dir.path().join("scan");
        let other = dir.path().join("other");
        let kept = root.join("kept.ab1").to_string_lossy().into_owned();
        let gone = root
            .join("sub")
            .join("gone.ab1")
            .to_string_lossy()
            .into_owned();
        let elsewhere = other.join("x.ab1").to_string_lossy().into_owned();
        for key in [&kept, &gone, &elsewhere] {
            cache.put(key, 1, 1, &record("x"));
        }

        let keep = HashSet::from([kept.clone()]);
        assert_eq!(cache.prune_under(&root, &keep), 1);
        assert!(cache.get(&kept, 1, 1).is_some());
        assert!(cache.get(&gone, 1, 1).is_none());
        assert!(cache.get(&elsewhere, 1, 1).is_some(), "outside root");
    }

    /// A prune that can't commit deletes nothing (all rows go in one transaction), and the next
    /// one deletes them all.
    #[test]
    fn busy_prune_deletes_nothing_and_is_redone() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("c.sqlite");
        let mut cache = DiskCache::open(&path).unwrap();
        cache.conn.busy_timeout(Duration::from_millis(50)).unwrap();
        let root = dir.path().join("scan");
        let keys: Vec<String> = (0..3)
            .map(|i| root.join(format!("{i}.ab1")).to_string_lossy().into_owned())
            .collect();
        for key in &keys {
            cache.put(key, 1, 1, &record("x"));
        }

        // A read transaction keeps the shared lock, so the commit can't get the exclusive one.
        let reader = Connection::open(&path).unwrap();
        reader.execute_batch("BEGIN").unwrap();
        let rows: i64 = reader
            .query_row("SELECT COUNT(*) FROM ab1_record", [], |r| r.get(0))
            .unwrap();
        assert_eq!(rows, 3);
        assert_eq!(cache.prune_under(&root, &HashSet::new()), 0);
        assert!(cache.conn.is_autocommit(), "rolled back");
        assert!(keys.iter().all(|k| cache.get(k, 1, 1).is_some()));
        reader.execute_batch("COMMIT").unwrap();

        assert_eq!(cache.prune_under(&root, &HashSet::new()), 3);
        assert!(keys.iter().all(|k| cache.get(k, 1, 1).is_none()));
    }

    #[test]
    fn corrupt_file_is_moved_aside() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("c.sqlite");
        std::fs::write(
            &path,
            b"definitely not an sqlite database, just some text padding",
        )
        .unwrap();

        let mut cache = DiskCache::open(&path).expect("recreated");
        cache.put("a", 1, 1, &record("a"));
        assert!(cache.get("a", 1, 1).is_some());
        assert!(path.with_extension("corrupt").is_file());
    }

    #[test]
    fn damaged_page_is_detected_and_rebuilt() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("c.sqlite");
        {
            let mut cache = DiskCache::open(&path).unwrap();
            let large = record(&"x".repeat(2_000));
            for i in 0..20 {
                cache.put(&format!("f{i}"), 1, 1, &large);
            }
        }
        // Keep the first two pages (header, schema, table root) and damage all that follow.
        let page_size: i64 = Connection::open(&path)
            .unwrap()
            .pragma_query_value(None, "page_size", |r| r.get(0))
            .unwrap();
        let intact = 2 * usize::try_from(page_size).unwrap();
        let mut bytes = std::fs::read(&path).unwrap();
        assert!(bytes.len() > 4 * intact, "too few pages to damage");
        bytes[intact..].fill(0xA5);
        std::fs::write(&path, &bytes).unwrap();

        let mut cache = DiskCache::open(&path).expect("recreated");
        assert!(path.with_extension("corrupt").is_file());
        assert!(cache.get("f0", 1, 1).is_none());
        cache.put("a", 1, 1, &record("a"));
        assert!(cache.get("a", 1, 1).is_some());
    }

    #[test]
    fn queued_rows_do_not_block_another_writer() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("c.sqlite");
        let mut scan = DiskCache::open(&path).unwrap();
        scan.queue("a", 1, 1, &record("a"));

        let mut other = DiskCache::open(&path).unwrap();
        other.conn.busy_timeout(Duration::ZERO).unwrap();
        other.put("b", 1, 1, &record("b"));
        assert!(other.get("b", 1, 1).is_some());

        scan.flush();
        assert!(other.get("a", 1, 1).is_some());
    }

    #[test]
    fn lookups_do_not_wait_on_a_writer() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("c.sqlite");
        DiskCache::open(&path).unwrap().put("a", 1, 1, &record("a"));
        // A write transaction with an uncommitted change holds the write lock.
        let writer = Connection::open(&path).unwrap();
        writer
            .execute_batch("BEGIN IMMEDIATE; DELETE FROM ab1_record;")
            .unwrap();

        let start = Instant::now();
        let reader = DiskCache::open_existing(&path).expect("read-only open");
        assert!(reader.get("a", 1, 1).is_some(), "uncommitted delete");
        // Reopening read-write for the same schema writes nothing either.
        assert!(DiskCache::open(&path).is_some());
        assert!(
            start.elapsed() < Duration::from_secs(2),
            "waited on the lock"
        );

        // No database, no file.
        assert!(DiskCache::open_existing(&dir.path().join("none.sqlite")).is_none());
        assert!(!dir.path().join("none.sqlite").exists());
    }
}
