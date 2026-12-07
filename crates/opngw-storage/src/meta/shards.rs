//! A metadata shard per bucket (opngw ADR-0161 §1): `buckets/<bucket id>/meta.db` beside the node
//! database holds one bucket's rows, with the node database's schema (and the bucket's row in
//! `buckets`, so the foreign keys hold). The node database keeps the bucket list; buckets created
//! before shards keep their rows there until they are split, lazily on first use or by
//! [`Meta::split_next`] in the background.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::str::FromStr as _;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions, SqliteSynchronous};
use sqlx::{ConnectOptions as _, Connection as _, SqlitePool};

use super::{MIGRATOR, Meta, MetaResult, Quota};

/// Most shards open at once; the least recently used one closes when another opens.
const OPEN_SHARDS: usize = 256;
/// Connections of a shard's pool.
const SHARD_CONNECTIONS: u32 = 4;

pub(super) type Transaction = sqlx::Transaction<'static, sqlx::Sqlite>;

fn options(path: &Path) -> MetaResult<SqliteConnectOptions> {
    Ok(SqliteConnectOptions::from_str("sqlite:")?
        .filename(path)
        .create_if_missing(true)
        .journal_mode(SqliteJournalMode::Wal)
        .synchronous(SqliteSynchronous::Normal)
        .foreign_keys(true)
        // `INSERT OR REPLACE` then fires the delete triggers that keep chunk counts.
        .pragma("recursive_triggers", "ON")
        .busy_timeout(Duration::from_secs(5)))
}

/// Opens (and creates and migrates) the database at `path`.
pub(super) async fn connect(path: &Path, connections: u32) -> MetaResult<SqlitePool> {
    let pool = SqlitePoolOptions::new()
        .max_connections(connections)
        .connect_with(options(path)?)
        .await?;
    MIGRATOR.run(&pool).await.map_err(sqlx::Error::from)?;
    Ok(pool)
}

fn io(error: std::io::Error) -> super::MetaError {
    sqlx::Error::Io(error).into()
}

/// Removes a directory; one that is not there is fine.
async fn remove_dir(dir: &Path) -> MetaResult<()> {
    match tokio::fs::remove_dir_all(dir).await {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(io(e)),
        _ => Ok(()),
    }
}

/// Open shards by bucket name, with the tick of their last use.
#[derive(Debug, Default)]
struct Lru {
    pools: HashMap<String, (SqlitePool, u64)>,
    tick: u64,
}

impl Lru {
    fn get(&mut self, bucket: &str) -> Option<SqlitePool> {
        self.tick += 1;
        let tick = self.tick;
        self.pools.get_mut(bucket).map(|(pool, used)| {
            *used = tick;
            pool.clone()
        })
    }

    /// Adds a shard; the least recently used one goes when too many are open. A caller still
    /// holding its pool keeps it working until it drops it.
    fn insert(&mut self, bucket: &str, pool: SqlitePool) {
        if self.pools.len() >= OPEN_SHARDS && !self.pools.contains_key(bucket) {
            let oldest = self
                .pools
                .iter()
                .min_by_key(|(_, (_, used))| *used)
                .map(|(name, _)| name.clone());
            if let Some(oldest) = oldest {
                self.pools.remove(&oldest);
            }
        }
        self.tick += 1;
        self.pools.insert(bucket.to_owned(), (pool, self.tick));
    }
}

/// What quota checks know of a bucket's bytes: the total read after its last commit, and how
/// many commits there were (a total read before a later commit is not kept).
#[derive(Debug, Default)]
struct Total {
    commits: u64,
    bytes: Option<u64>,
}

/// The shards of a node.
#[derive(Debug)]
pub(super) struct Shards {
    /// The data directory (the node database's).
    dir: PathBuf,
    /// The node database's file.
    node: PathBuf,
    open: Mutex<Lru>,
    /// One lock per bucket: a bucket is opened, split or removed by one caller at a time.
    locks: Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
    totals: Mutex<HashMap<String, Total>>,
    /// Changes of the bucket list, one at a time.
    changing: tokio::sync::Mutex<()>,
}

impl Shards {
    pub(super) fn new(node: &Path) -> Self {
        Self {
            dir: node.parent().map_or_else(PathBuf::new, Path::to_path_buf),
            node: node.to_path_buf(),
            open: Mutex::default(),
            locks: Mutex::default(),
            totals: Mutex::default(),
            changing: tokio::sync::Mutex::const_new(()),
        }
    }

    fn root(&self) -> PathBuf {
        self.dir.join("buckets")
    }

    fn dir_of(&self, id: &str) -> PathBuf {
        self.root().join(id)
    }

    fn cached(&self, bucket: &str) -> Option<SqlitePool> {
        self.open
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(bucket)
    }

    fn lock(&self, bucket: &str) -> Arc<tokio::sync::Mutex<()>> {
        Arc::clone(
            self.locks
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .entry(bucket.to_owned())
                .or_default(),
        )
    }

    /// Forgets the bucket's cached total after a commit changed it.
    fn changed(&self, bucket: &str) {
        let mut totals = self.totals.lock().unwrap_or_else(PoisonError::into_inner);
        let total = totals.entry(bucket.to_owned()).or_default();
        total.commits += 1;
        total.bytes = None;
    }
}

impl Meta {
    /// The database with `bucket`'s rows: its shard (split from the node database first where
    /// needed), or the node database for a bucket this node does not know.
    pub(super) async fn pool(&self, bucket: &str) -> MetaResult<SqlitePool> {
        Ok(self
            .shard(bucket)
            .await?
            .unwrap_or_else(|| self.node.clone()))
    }

    /// A write transaction in `bucket`'s database that holds the write lock from its start. A
    /// deferred transaction that reads first fails at once (`SQLITE_BUSY`, no waiting) when
    /// another writer committed in between; this one waits for the lock instead
    /// (`busy_timeout`). Commit it with [`Meta::commit`].
    pub(super) async fn write(&self, bucket: &str) -> MetaResult<Transaction> {
        let pool = self.pool(bucket).await?;
        Ok(pool.begin_with("BEGIN IMMEDIATE").await?)
    }

    /// Commits a write to `bucket`.
    pub(super) async fn commit(&self, bucket: &str, tx: Transaction) -> MetaResult<()> {
        tx.commit().await?;
        self.shards.changed(bucket);
        Ok(())
    }

    /// The shard of a bucket this node knows (opened, and split first if its rows are still in
    /// the node database); `None` for a bucket it does not know.
    pub(super) async fn shard(&self, bucket: &str) -> MetaResult<Option<SqlitePool>> {
        if let Some(pool) = self.shards.cached(bucket) {
            return Ok(Some(pool));
        }
        let lock = self.shards.lock(bucket);
        let _held = lock.lock().await;
        if let Some(pool) = self.shards.cached(bucket) {
            return Ok(Some(pool));
        }
        let row: Option<(String, i64, i64)> =
            sqlx::query_as("SELECT id, created, sharded FROM buckets WHERE name = ?")
                .bind(bucket)
                .fetch_optional(&self.node)
                .await?;
        let Some((id, created, sharded)) = row else {
            return Ok(None);
        };
        let pool = if sharded == 0 {
            self.split(bucket, &id).await?
        } else {
            let dir = self.shards.dir_of(&id);
            tokio::fs::create_dir_all(&dir).await.map_err(io)?;
            let pool = connect(&dir.join("meta.db"), SHARD_CONNECTIONS).await?;
            // A new bucket's shard starts with its row.
            sqlx::query("INSERT OR IGNORE INTO buckets (name, id, created) VALUES (?, ?, ?)")
                .bind(bucket)
                .bind(&id)
                .bind(created)
                .execute(&pool)
                .await?;
            pool
        };
        self.shards
            .open
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(bucket, pool.clone());
        Ok(Some(pool))
    }

    /// Moves a bucket's rows from the node database into a new shard (with the bucket's lock
    /// held). The shard is complete before the node database marks the bucket in the same
    /// transaction that removes the rows there; a crash before that leaves the bucket unmarked,
    /// and the next split starts over with a new shard.
    async fn split(&self, bucket: &str, id: &str) -> MetaResult<SqlitePool> {
        // The node database's write lock keeps every other writer out of it until the rows are
        // gone, so the copy misses nothing.
        let mut node = self.node.begin_with("BEGIN IMMEDIATE").await?;
        let dir = self.shards.dir_of(id);
        remove_dir(&dir).await?;
        tokio::fs::create_dir_all(&dir).await.map_err(io)?;
        let file = dir.join("meta.db");
        let pool = connect(&file, SHARD_CONNECTIONS).await?;
        let mut conn = options(&file)?.connect().await?;
        sqlx::query("ATTACH DATABASE ? AS node")
            .bind(self.shards.node.to_string_lossy().into_owned())
            .execute(&mut conn)
            .await?;
        let copied = Self::copy(&mut conn, bucket).await;
        conn.close().await?;
        copied?;
        for statement in [
            "DELETE FROM objects WHERE bucket = ?",
            "DELETE FROM versions WHERE bucket = ?",
            "DELETE FROM uploads WHERE bucket = ?",
            "DELETE FROM revs WHERE bucket = ?",
            "DELETE FROM bucket_settings WHERE bucket = ?",
            "DELETE FROM replica_state WHERE bucket = ?",
            "UPDATE buckets SET sharded = 1 WHERE name = ?",
        ] {
            sqlx::query(statement)
                .bind(bucket)
                .execute(&mut *node)
                .await?;
        }
        node.commit().await?;
        tracing::debug!(bucket, "metadata moved into the bucket's shard");
        Ok(pool)
    }

    /// Copies a bucket's rows from the attached node database, in one transaction.
    async fn copy(conn: &mut sqlx::SqliteConnection, bucket: &str) -> MetaResult<()> {
        let mut tx = conn.begin().await?;
        for statement in [
            "INSERT INTO main.buckets SELECT * FROM node.buckets WHERE name = ?1",
            "INSERT INTO main.bucket_settings SELECT * FROM node.bucket_settings WHERE bucket = ?1",
            "INSERT INTO main.objects SELECT * FROM node.objects WHERE bucket = ?1",
            "INSERT INTO main.versions SELECT * FROM node.versions WHERE bucket = ?1",
            "INSERT INTO main.revs SELECT * FROM node.revs WHERE bucket = ?1",
            "INSERT INTO main.replica_state SELECT * FROM node.replica_state WHERE bucket = ?1",
            "INSERT INTO main.uploads SELECT * FROM node.uploads WHERE bucket = ?1",
            "INSERT INTO main.parts SELECT p.* FROM node.parts p \
             JOIN node.uploads u ON u.id = p.upload WHERE u.bucket = ?1",
        ] {
            sqlx::query(statement)
                .bind(bucket)
                .execute(&mut *tx)
                .await?;
        }
        tx.commit().await?;
        Ok(())
    }

    /// Splits one bucket whose rows are still in the node database; returns whether there was
    /// one. Storage nodes call it in the background until it returns `false`
    /// ([`crate::Storage::split_remaining`]).
    ///
    /// # Errors
    ///
    /// Returns database and I/O errors.
    pub async fn split_next(&self) -> MetaResult<bool> {
        let next: Option<String> =
            sqlx::query_scalar("SELECT name FROM buckets WHERE sharded = 0 ORDER BY name LIMIT 1")
                .fetch_optional(&self.node)
                .await?;
        let Some(bucket) = next else {
            return Ok(false);
        };
        self.shard(&bucket).await?;
        Ok(true)
    }

    /// Removes the shards of buckets this node no longer knows (left by a removal that was
    /// interrupted); returns how many.
    ///
    /// # Errors
    ///
    /// Returns database and I/O errors.
    pub async fn remove_orphan_shards(&self) -> MetaResult<usize> {
        // Directories first: a shard opened later belongs to a bucket listed afterwards.
        let mut dirs = Vec::new();
        match tokio::fs::read_dir(self.shards.root()).await {
            Ok(mut entries) => {
                while let Some(entry) = entries.next_entry().await.map_err(io)? {
                    dirs.push(entry.file_name().to_string_lossy().into_owned());
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(io(e)),
        }
        let ids: HashSet<String> = sqlx::query_scalar("SELECT id FROM buckets")
            .fetch_all(&self.node)
            .await?
            .into_iter()
            .collect();
        let mut removed = 0;
        for dir in dirs.iter().filter(|d| !ids.contains(*d)) {
            remove_dir(&self.shards.dir_of(dir)).await?;
            removed += 1;
        }
        Ok(removed)
    }

    /// Buckets whose rows are in shards. Queries over all buckets read the node database first
    /// and these shards afterwards: rows only ever move from the node database into a shard,
    /// and a bucket is listed here once they are gone from the node database, so nothing is
    /// missed.
    pub(super) async fn sharded(&self) -> MetaResult<Vec<String>> {
        Ok(
            sqlx::query_scalar("SELECT name FROM buckets WHERE sharded = 1 ORDER BY name")
                .fetch_all(&self.node)
                .await?,
        )
    }

    /// Makes the stored buckets these (`name`, `id`). Removed buckets lose their objects and
    /// uploads (their shards are deleted); returns whether any was removed.
    ///
    /// # Errors
    ///
    /// Returns database and I/O errors.
    pub async fn set_buckets(
        &self,
        buckets: &[(String, uuid::Uuid)],
        now: i64,
    ) -> MetaResult<bool> {
        let _changing = self.shards.changing.lock().await;
        let stored: Vec<(String, String)> = sqlx::query_as("SELECT name, id FROM buckets")
            .fetch_all(&self.node)
            .await?;
        // A bucket removed and created again (under a new id) starts empty.
        let gone: Vec<(String, String)> = stored
            .into_iter()
            .filter(|(name, id)| {
                !buckets
                    .iter()
                    .any(|(n, i)| n == name && i.to_string() == *id)
            })
            .collect();
        // Nobody opens or splits a removed bucket meanwhile.
        let locks: Vec<_> = gone
            .iter()
            .map(|(name, _)| self.shards.lock(name))
            .collect();
        let mut held = Vec::with_capacity(locks.len());
        for lock in &locks {
            held.push(lock.lock().await);
        }
        let mut tx = self.node.begin_with("BEGIN IMMEDIATE").await?;
        for (name, _) in &gone {
            sqlx::query("DELETE FROM buckets WHERE name = ?")
                .bind(name)
                .execute(&mut *tx)
                .await?;
        }
        // New buckets start in their own shard.
        for (name, id) in buckets {
            sqlx::query(
                "INSERT OR IGNORE INTO buckets (name, id, created, sharded) VALUES (?, ?, ?, 1)",
            )
            .bind(name)
            .bind(id.to_string())
            .bind(now)
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;
        for (name, id) in &gone {
            self.shards
                .open
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .pools
                .remove(name);
            self.shards.changed(name);
            // A shard left behind is removed by `remove_orphan_shards`.
            if let Err(error) = remove_dir(&self.shards.dir_of(id)).await {
                tracing::warn!(bucket = name, %error, "removing a bucket's shard failed");
            }
        }
        drop(held);
        Ok(!gone.is_empty())
    }

    /// Bytes of the tenant's buckets other than `bucket` as of their last commits, for a quota
    /// check of a write to `bucket`. The write's transaction adds its own bucket's bytes, so
    /// writes to one bucket stay exact; concurrent writes to *different* buckets of one tenant
    /// can overshoot the quota by what is in flight at that moment (opngw ADR-0161 §1). Runs
    /// before the write's transaction starts (it may open other shards).
    pub(super) async fn other_bytes(&self, quota: Option<&Quota>, bucket: &str) -> MetaResult<u64> {
        let Some(quota) = quota else {
            return Ok(0);
        };
        let mut bytes = 0u64;
        for other in quota.buckets.iter().filter(|b| *b != bucket) {
            bytes = bytes.saturating_add(self.total(other).await?);
        }
        Ok(bytes)
    }

    /// A bucket's bytes as of its last commit, read from its database when not known.
    async fn total(&self, bucket: &str) -> MetaResult<u64> {
        let commits = {
            let totals = self
                .shards
                .totals
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            match totals.get(bucket) {
                Some(Total {
                    bytes: Some(bytes), ..
                }) => return Ok(*bytes),
                Some(total) => total.commits,
                None => 0,
            }
        };
        let bytes = self.bucket_bytes(bucket).await?;
        let mut totals = self
            .shards
            .totals
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let total = totals.entry(bucket.to_owned()).or_default();
        if total.commits == commits {
            total.bytes = Some(bytes);
        }
        Ok(bytes)
    }
}

#[cfg(test)]
mod tests {
    use uuid::Uuid;

    use super::*;
    use crate::meta::{Condition, MetaError, Object, Part, Upload, Versioning};

    fn object(key: &str, blob: Uuid, size: u64) -> Object {
        Object {
            key: key.to_owned(),
            size,
            etag: "e".to_owned(),
            headers: crate::meta::Headers::new(),
            blobs: vec![(blob, size)],
            chunks: None,
            modified: 1,
        }
    }

    async fn meta() -> (Meta, PathBuf) {
        let dir = std::env::temp_dir().join(format!("opngw-shards-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        (Meta::open(&dir.join("meta.db")).await.unwrap(), dir)
    }

    /// A bucket from before shards: its rows in the node database, not marked.
    async fn legacy(meta: &Meta, bucket: &str, id: Uuid, blob: Uuid, part: Uuid) {
        let statements = [
            "INSERT INTO buckets (name, id, created, sharded) VALUES (?1, ?2, 0, 0)",
            "INSERT INTO bucket_settings (bucket, versioning) VALUES (?1, 'Enabled')",
            "INSERT INTO objects (bucket, name, size, etag, headers, blobs, modified) \
             VALUES (?1, 'k', 3, 'e', '{}', ?3, 1)",
            "INSERT INTO revs (bucket, name, rev, changed) VALUES (?1, 'k', 1, 0)",
            "INSERT INTO replica_state (bucket, seq) VALUES (?1, 1)",
            "INSERT INTO uploads (id, bucket, name, headers, created) \
             VALUES ('u', ?1, 'm', '{}', 0)",
            "INSERT INTO parts (upload, number, size, etag, blob, modified) \
             VALUES ('u', 1, 2, 'e', ?4, 0)",
        ];
        for statement in statements {
            sqlx::query(statement)
                .bind(bucket)
                .bind(id.to_string())
                .bind(format!("[[\"{blob}\",3]]"))
                .bind(part.to_string())
                .execute(&meta.node)
                .await
                .unwrap();
        }
    }

    async fn node_rows(meta: &Meta) -> i64 {
        sqlx::query_scalar(
            "SELECT (SELECT COUNT(*) FROM objects) + (SELECT COUNT(*) FROM versions) \
             + (SELECT COUNT(*) FROM uploads) + (SELECT COUNT(*) FROM parts) \
             + (SELECT COUNT(*) FROM revs) + (SELECT COUNT(*) FROM bucket_settings) \
             + (SELECT COUNT(*) FROM replica_state)",
        )
        .fetch_one(&meta.node)
        .await
        .unwrap()
    }

    async fn sharded(meta: &Meta, bucket: &str) -> bool {
        sqlx::query_scalar::<_, i64>("SELECT sharded FROM buckets WHERE name = ?")
            .bind(bucket)
            .fetch_one(&meta.node)
            .await
            .unwrap()
            == 1
    }

    #[tokio::test]
    async fn first_use_moves_a_bucket_into_its_shard() {
        let (meta, dir) = meta().await;
        let (id, blob, part) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
        legacy(&meta, "a", id, blob, part).await;
        assert!(!sharded(&meta, "a").await);
        // Blobs referenced only from the node database still count.
        let referenced = meta.referenced().await.unwrap();
        assert!(referenced.contains(&blob) && referenced.contains(&part));

        let stored = meta.object("a", "k").await.unwrap().unwrap();
        assert_eq!(stored.blobs, vec![(blob, 3)]);
        assert!(sharded(&meta, "a").await);
        assert_eq!(node_rows(&meta).await, 0);
        assert!(
            dir.join("buckets")
                .join(id.to_string())
                .join("meta.db")
                .exists()
        );
        assert_eq!(meta.versioning("a").await.unwrap(), Versioning::Enabled);
        assert_eq!(meta.rev("a", "k").await.unwrap(), 1);
        let parts = meta.parts("a", "u", 0, 10).await.unwrap();
        assert_eq!(parts.len(), 1);
        assert_eq!(parts[0].blob, part);
        let referenced = meta.referenced().await.unwrap();
        assert!(referenced.contains(&blob) && referenced.contains(&part));
        assert_eq!(
            meta.uploads_before(1).await.unwrap(),
            [("a".to_owned(), "u".to_owned())]
        );
        // Nothing is left to split.
        assert!(!meta.split_next().await.unwrap());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn an_interrupted_split_starts_over() {
        let (meta, dir) = meta().await;
        let (id, blob, part) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
        legacy(&meta, "a", id, blob, part).await;
        // A crash after the shard was written but before the node database marked the bucket:
        // the shard has rows (and one the node database never had), the bucket is unmarked.
        let shard_dir = dir.join("buckets").join(id.to_string());
        std::fs::create_dir_all(&shard_dir).unwrap();
        let half = connect(&shard_dir.join("meta.db"), 1).await.unwrap();
        for statement in [
            "INSERT INTO buckets (name, id, created) VALUES ('a', ?, 0)",
            "INSERT INTO objects (bucket, name, size, etag, headers, blobs, modified) \
             VALUES ('a', 'k', 3, 'e', '{}', '[]', 1)",
            "INSERT INTO objects (bucket, name, size, etag, headers, blobs, modified) \
             VALUES ('a', 'ghost', 3, 'e', '{}', '[]', 1)",
        ] {
            sqlx::query(statement)
                .bind(id.to_string())
                .execute(&half)
                .await
                .unwrap();
        }
        half.close().await;

        assert!(meta.split_next().await.unwrap());
        assert!(sharded(&meta, "a").await);
        assert_eq!(node_rows(&meta).await, 0);
        let listed = meta.list("a", "", "", 10).await.unwrap();
        assert_eq!(
            listed.iter().map(|e| e.key.as_str()).collect::<Vec<_>>(),
            ["k"]
        );
        assert_eq!(
            meta.object("a", "k").await.unwrap().unwrap().blobs,
            vec![(blob, 3)]
        );
        assert_eq!(meta.parts("a", "u", 0, 10).await.unwrap().len(), 1);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn removing_a_bucket_deletes_its_shard() {
        let (meta, dir) = meta().await;
        let (a, b) = (Uuid::new_v4(), Uuid::new_v4());
        meta.set_buckets(&[("a".to_owned(), a), ("b".to_owned(), b)], 0)
            .await
            .unwrap();
        meta.put_object("a", &object("k", Uuid::new_v4(), 3), &Condition::default())
            .await
            .unwrap();
        meta.put_object("b", &object("k", Uuid::new_v4(), 3), &Condition::default())
            .await
            .unwrap();
        let shard = dir.join("buckets").join(a.to_string());
        assert!(shard.join("meta.db").exists());

        assert!(meta.set_buckets(&[("b".to_owned(), b)], 0).await.unwrap());
        assert!(!shard.exists());
        assert!(meta.object("a", "k").await.unwrap().is_none());
        assert!(meta.object("b", "k").await.unwrap().is_some());
        // Created again under a new id, it starts empty.
        let again = Uuid::new_v4();
        meta.set_buckets(&[("a".to_owned(), again), ("b".to_owned(), b)], 0)
            .await
            .unwrap();
        assert!(meta.object("a", "k").await.unwrap().is_none());
        assert!(dir.join("buckets").join(again.to_string()).exists());
        // A shard whose removal was interrupted goes later.
        std::fs::create_dir_all(shard.clone()).unwrap();
        assert_eq!(meta.remove_orphan_shards().await.unwrap(), 1);
        assert!(!shard.exists());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn a_quota_covers_every_bucket_of_the_tenant() {
        let (meta, dir) = meta().await;
        let (id, blob, part) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
        // "a" still in the node database (3 bytes object, 2 bytes part), "b" in its shard.
        legacy(&meta, "a", id, blob, part).await;
        meta.set_buckets(&[("a".to_owned(), id), ("b".to_owned(), Uuid::new_v4())], 0)
            .await
            .unwrap();
        let condition = Condition {
            quota: Some(Quota {
                buckets: vec!["a".to_owned(), "b".to_owned()],
                bytes: 10,
            }),
            ..Condition::default()
        };
        meta.put_object("b", &object("x", Uuid::new_v4(), 4), &condition)
            .await
            .unwrap();
        // 3 + 2 + 4 used: one more byte fits, two do not.
        assert!(matches!(
            meta.put_object("a", &object("y", Uuid::new_v4(), 2), &condition)
                .await,
            Err(MetaError::QuotaExceeded)
        ));
        let quota = condition.quota.clone();
        let upload = Upload {
            bucket: "b".to_owned(),
            key: "m".to_owned(),
            headers: crate::meta::Headers::new(),
            chunks: false,
        };
        meta.create_upload("v", &upload, 0).await.unwrap();
        let big = Part {
            number: 1,
            size: 2,
            etag: "e".to_owned(),
            blob: Uuid::new_v4(),
            chunks: None,
            modified: 0,
        };
        assert!(matches!(
            meta.put_part("b", "v", &big, quota.as_ref()).await,
            Err(MetaError::QuotaExceeded)
        ));
        // A replaced object does not count twice.
        meta.put_object("b", &object("x", Uuid::new_v4(), 5), &condition)
            .await
            .unwrap();
        assert!(matches!(
            meta.put_object("a", &object("y", Uuid::new_v4(), 1), &condition)
                .await,
            Err(MetaError::QuotaExceeded)
        ));
        // Freed space counts again after the commit.
        meta.delete_object("b", "x").await.unwrap();
        meta.put_object("a", &object("y", Uuid::new_v4(), 5), &condition)
            .await
            .unwrap();
        let _ = std::fs::remove_dir_all(dir);
    }
}
