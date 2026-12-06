//! Metadata in SQLite: buckets (from the control plane), objects with their blobs, multipart
//! uploads and their parts. Keys are compared bytewise (UTF-8 order), as S3 lists them.

use std::collections::{BTreeMap, HashSet};
use std::path::Path;
use std::str::FromStr as _;
use std::time::Duration;

use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions, SqliteSynchronous};
use sqlx::{Row as _, SqlitePool};
use uuid::Uuid;

mod replica;
mod versions;

pub use replica::{
    ApplyRule, Digest, KeyState, ReplicaCounters, RevEntry, Row, SettingsState, TOMBSTONE_MS,
};
pub use versions::{Lifecycle, LifecycleRule, Version, VersionLookup, Versioning};

static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("./migrations");

/// Metadata errors.
#[derive(Debug, thiserror::Error)]
pub enum MetaError {
    /// The database failed.
    #[error(transparent)]
    Database(#[from] sqlx::Error),
    /// A stored value cannot be read.
    #[error("corrupt metadata: {0}")]
    Corrupt(&'static str),
    /// A condition (`If-Match`, `If-None-Match`) does not hold.
    #[error("precondition failed")]
    Precondition,
    /// The multipart upload does not exist (any more).
    #[error("no such upload")]
    NoSuchUpload,
    /// The tenant's storage is full.
    #[error("quota exceeded")]
    QuotaExceeded,
}

type MetaResult<T> = Result<T, MetaError>;

/// Stored headers (`content-type`, `cache-control`, `x-amz-meta-*`, …).
pub type Headers = BTreeMap<String, String>;

/// An object.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Object {
    /// Key.
    pub key: String,
    /// Size in bytes.
    pub size: u64,
    /// `ETag` without quotes.
    pub etag: String,
    /// Stored headers.
    pub headers: Headers,
    /// Blobs and their sizes, in order.
    pub blobs: Vec<(Uuid, u64)>,
    /// Last modification, Unix milliseconds.
    pub modified: i64,
}

/// An object in a listing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// Key.
    pub key: String,
    /// Size in bytes.
    pub size: u64,
    /// `ETag` without quotes.
    pub etag: String,
    /// Last modification, Unix milliseconds.
    pub modified: i64,
}

/// A multipart upload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Upload {
    /// Bucket.
    pub bucket: String,
    /// Key of the object it creates.
    pub key: String,
    /// Headers for the object.
    pub headers: Headers,
}

/// An uploaded part.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Part {
    /// Part number (1–10 000).
    pub number: u32,
    /// Size in bytes.
    pub size: u64,
    /// MD5 hex.
    pub etag: String,
    /// Blob.
    pub blob: Uuid,
    /// Upload time, Unix milliseconds.
    pub modified: i64,
}

/// What a write requires of the current object.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Condition {
    /// The current `ETag` must be this one.
    pub if_match: Option<String>,
    /// There must be no current object (`If-None-Match: *`).
    pub if_absent: bool,
    /// The space the bucket's tenant may use.
    pub quota: Option<Quota>,
}

/// The space a tenant may use: the names of its buckets and the bytes its objects and unfinished
/// uploads may take together.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Quota {
    pub buckets: Vec<String>,
    pub bytes: u64,
}

/// What a write replaces, so it does not count twice.
enum Replacing<'a> {
    Object { bucket: &'a str, key: &'a str },
    Part { upload: &'a str, number: u32 },
}

/// The metadata database.
#[derive(Debug, Clone)]
pub struct Meta {
    pool: SqlitePool,
}

fn int(value: u64) -> i64 {
    i64::try_from(value).unwrap_or(i64::MAX)
}

fn uint(value: i64) -> u64 {
    u64::try_from(value).unwrap_or(0)
}

fn encode_blobs(blobs: &[(Uuid, u64)]) -> String {
    serde_json::to_string(blobs).unwrap_or_else(|_| "[]".to_owned())
}

fn decode_blobs(text: &str) -> MetaResult<Vec<(Uuid, u64)>> {
    serde_json::from_str(text).map_err(|_| MetaError::Corrupt("blobs"))
}

fn encode_headers(headers: &Headers) -> String {
    serde_json::to_string(headers).unwrap_or_else(|_| "{}".to_owned())
}

fn decode_headers(text: &str) -> MetaResult<Headers> {
    serde_json::from_str(text).map_err(|_| MetaError::Corrupt("headers"))
}

fn object(row: &sqlx::sqlite::SqliteRow) -> MetaResult<Object> {
    Ok(Object {
        key: row.try_get("name")?,
        size: uint(row.try_get("size")?),
        etag: row.try_get("etag")?,
        headers: decode_headers(row.try_get("headers")?)?,
        blobs: decode_blobs(row.try_get("blobs")?)?,
        modified: row.try_get("modified")?,
    })
}

fn part(row: &sqlx::sqlite::SqliteRow) -> MetaResult<Part> {
    let blob: String = row.try_get("blob")?;
    Ok(Part {
        number: u32::try_from(row.try_get::<i64, _>("number")?)
            .map_err(|_| MetaError::Corrupt("part number"))?,
        size: uint(row.try_get("size")?),
        etag: row.try_get("etag")?,
        blob: Uuid::parse_str(&blob).map_err(|_| MetaError::Corrupt("part blob"))?,
        modified: row.try_get("modified")?,
    })
}

impl Meta {
    /// Opens (and creates) the database at `path`.
    ///
    /// # Errors
    ///
    /// Returns database errors.
    pub async fn open(path: &Path) -> MetaResult<Self> {
        let options = SqliteConnectOptions::from_str("sqlite:")?
            .filename(path)
            .create_if_missing(true)
            .journal_mode(SqliteJournalMode::Wal)
            .synchronous(SqliteSynchronous::Normal)
            .foreign_keys(true)
            .busy_timeout(Duration::from_secs(5));
        let pool = SqlitePoolOptions::new()
            .max_connections(8)
            .connect_with(options)
            .await?;
        MIGRATOR.run(&pool).await.map_err(sqlx::Error::from)?;
        Ok(Self { pool })
    }

    /// A write transaction that holds the write lock from its start. A deferred transaction
    /// that reads first fails at once (`SQLITE_BUSY`, no waiting) when another writer committed
    /// in between; this one waits for the lock instead (`busy_timeout`).
    async fn write(&self) -> MetaResult<sqlx::Transaction<'static, sqlx::Sqlite>> {
        Ok(self.pool.begin_with("BEGIN IMMEDIATE").await?)
    }

    /// Makes the stored buckets these (`name`, `id`). Removed buckets lose their objects and
    /// uploads; returns whether any was removed.
    ///
    /// # Errors
    ///
    /// Returns database errors.
    pub async fn set_buckets(&self, buckets: &[(String, Uuid)], now: i64) -> MetaResult<bool> {
        let mut tx = self.write().await?;
        let stored: Vec<(String, String)> = sqlx::query_as("SELECT name, id FROM buckets")
            .fetch_all(&mut *tx)
            .await?;
        let mut removed = false;
        for (name, id) in &stored {
            // A bucket removed and created again (under a new id) starts empty.
            let keep = buckets
                .iter()
                .any(|(n, i)| n == name && i.to_string() == *id);
            if !keep {
                sqlx::query("DELETE FROM buckets WHERE name = ?")
                    .bind(name)
                    .execute(&mut *tx)
                    .await?;
                removed = true;
            }
        }
        for (name, id) in buckets {
            sqlx::query("INSERT OR IGNORE INTO buckets (name, id, created) VALUES (?, ?, ?)")
                .bind(name)
                .bind(id.to_string())
                .bind(now)
                .execute(&mut *tx)
                .await?;
        }
        tx.commit().await?;
        Ok(removed)
    }

    /// Creation time of each bucket (Unix milliseconds).
    ///
    /// # Errors
    ///
    /// Returns database errors.
    pub async fn bucket_times(&self) -> MetaResult<BTreeMap<String, i64>> {
        let rows: Vec<(String, i64)> = sqlx::query_as("SELECT name, created FROM buckets")
            .fetch_all(&self.pool)
            .await?;
        Ok(rows.into_iter().collect())
    }

    /// An object.
    ///
    /// # Errors
    ///
    /// Returns database errors.
    pub async fn object(&self, bucket: &str, key: &str) -> MetaResult<Option<Object>> {
        sqlx::query("SELECT * FROM objects WHERE bucket = ? AND name = ?")
            .bind(bucket)
            .bind(key)
            .fetch_optional(&self.pool)
            .await?
            .as_ref()
            .map(object)
            .transpose()
    }

    /// Stores an object if `condition` holds; returns the blobs of the object it replaced.
    ///
    /// # Errors
    ///
    /// Returns [`MetaError::Precondition`] when the condition fails, or database errors.
    pub async fn put_object(
        &self,
        bucket: &str,
        new: &Object,
        condition: &Condition,
    ) -> MetaResult<Vec<Uuid>> {
        let mut tx = self.write().await?;
        let old = Self::current(&mut tx, bucket, &new.key, condition).await?;
        let mode = Self::versioning_in(&mut tx, bucket).await?;
        let kept = Self::keeps_current(&mut tx, bucket, &new.key, mode).await?;
        let replacing = Replacing::Object {
            bucket,
            key: if kept { "" } else { &new.key },
        };
        Self::check_quota(&mut tx, condition.quota.as_ref(), new.size, &replacing).await?;
        let released = Self::retire(&mut tx, bucket, &new.key, mode, old).await?;
        Self::insert_object(&mut tx, bucket, new, &mode.new_version()).await?;
        Self::touch(&mut tx, bucket, &new.key).await?;
        tx.commit().await?;
        crate::replication::note_key(bucket, &new.key);
        Ok(released)
    }

    /// Refuses a write of `adding` bytes that takes the tenant over its quota. Runs inside the
    /// write transaction, so concurrent writes cannot pass the limit together.
    async fn check_quota(
        tx: &mut sqlx::SqliteConnection,
        quota: Option<&Quota>,
        adding: u64,
        replacing: &Replacing<'_>,
    ) -> MetaResult<()> {
        let Some(quota) = quota else {
            return Ok(());
        };
        let buckets = serde_json::to_string(&quota.buckets)
            .map_err(|_| MetaError::Corrupt("bucket names"))?;
        let (bucket, key) = match replacing {
            Replacing::Object { bucket, key } => (*bucket, *key),
            Replacing::Part { .. } => ("", ""),
        };
        let (upload, number) = match replacing {
            Replacing::Part { upload, number } => (*upload, i64::from(*number)),
            Replacing::Object { .. } => ("", -1),
        };
        let used: i64 = sqlx::query_scalar(
            "SELECT
               (SELECT COALESCE(SUM(size), 0) FROM objects
                 WHERE bucket IN (SELECT value FROM json_each(?1))
                   AND NOT (bucket = ?2 AND name = ?3))
             + (SELECT COALESCE(SUM(size), 0) FROM versions
                 WHERE bucket IN (SELECT value FROM json_each(?1)))
             + (SELECT COALESCE(SUM(p.size), 0) FROM parts p JOIN uploads u ON u.id = p.upload
                 WHERE u.bucket IN (SELECT value FROM json_each(?1))
                   AND NOT (p.upload = ?4 AND p.number = ?5))",
        )
        .bind(buckets)
        .bind(bucket)
        .bind(key)
        .bind(upload)
        .bind(number)
        .fetch_one(&mut *tx)
        .await?;
        if uint(used).saturating_add(adding) > quota.bytes {
            return Err(MetaError::QuotaExceeded);
        }
        Ok(())
    }

    async fn current(
        tx: &mut sqlx::SqliteConnection,
        bucket: &str,
        key: &str,
        condition: &Condition,
    ) -> MetaResult<Vec<Uuid>> {
        let current: Option<(String, String)> =
            sqlx::query_as("SELECT etag, blobs FROM objects WHERE bucket = ? AND name = ?")
                .bind(bucket)
                .bind(key)
                .fetch_optional(&mut *tx)
                .await?;
        let holds = match (&current, &condition.if_match) {
            (_, Some(_)) if condition.if_absent => false,
            (Some(_), None) => !condition.if_absent,
            (None, None) => true,
            (Some((etag, _)), Some(expected)) => expected == "*" || etag == expected,
            (None, Some(_)) => false,
        };
        if !holds {
            return Err(MetaError::Precondition);
        }
        current.map_or_else(
            || Ok(Vec::new()),
            |(_, blobs)| {
                Ok(decode_blobs(&blobs)?
                    .into_iter()
                    .map(|(id, _)| id)
                    .collect())
            },
        )
    }

    async fn insert_object(
        tx: &mut sqlx::SqliteConnection,
        bucket: &str,
        new: &Object,
        version: &str,
    ) -> MetaResult<()> {
        sqlx::query(
            "INSERT INTO objects (bucket, name, size, etag, headers, blobs, modified, version)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?)
             ON CONFLICT (bucket, name) DO UPDATE SET size = excluded.size, etag = excluded.etag,
               headers = excluded.headers, blobs = excluded.blobs, modified = excluded.modified,
               version = excluded.version",
        )
        .bind(bucket)
        .bind(&new.key)
        .bind(int(new.size))
        .bind(&new.etag)
        .bind(encode_headers(&new.headers))
        .bind(encode_blobs(&new.blobs))
        .bind(new.modified)
        .bind(version)
        .execute(&mut *tx)
        .await?;
        Ok(())
    }

    /// Deletes an object; returns its blobs (empty if there was none). In a bucket with
    /// versioning the object becomes a noncurrent version behind a new delete marker.
    ///
    /// # Errors
    ///
    /// Returns database errors.
    pub async fn delete_object(&self, bucket: &str, key: &str) -> MetaResult<Vec<Uuid>> {
        let mut tx = self.write().await?;
        let mode = Self::versioning_in(&mut tx, bucket).await?;
        let current: Option<String> =
            sqlx::query_scalar("SELECT blobs FROM objects WHERE bucket = ? AND name = ?")
                .bind(bucket)
                .bind(key)
                .fetch_optional(&mut *tx)
                .await?;
        let old = current.map_or_else(
            || Ok(Vec::new()),
            |b| Ok::<_, MetaError>(decode_blobs(&b)?.into_iter().map(|(id, _)| id).collect()),
        )?;
        let released = Self::retire(&mut tx, bucket, key, mode, old).await?;
        sqlx::query("DELETE FROM objects WHERE bucket = ? AND name = ?")
            .bind(bucket)
            .bind(key)
            .execute(&mut *tx)
            .await?;
        if mode != Versioning::Off {
            Self::add_delete_marker(&mut tx, bucket, key, &mode.new_version()).await?;
        }
        Self::touch(&mut tx, bucket, key).await?;
        tx.commit().await?;
        crate::replication::note_key(bucket, key);
        Ok(released)
    }

    /// Up to `limit` objects with keys after `after` and at least `prefix`, in key order.
    ///
    /// # Errors
    ///
    /// Returns database errors.
    pub async fn list(
        &self,
        bucket: &str,
        prefix: &str,
        after: &str,
        limit: u32,
    ) -> MetaResult<Vec<Entry>> {
        let rows = sqlx::query(
            "SELECT name, size, etag, modified FROM objects
             WHERE bucket = ? AND name > ? AND name >= ? ORDER BY name LIMIT ?",
        )
        .bind(bucket)
        .bind(after)
        .bind(prefix)
        .bind(i64::from(limit))
        .fetch_all(&self.pool)
        .await?;
        rows.iter()
            .map(|row| {
                Ok(Entry {
                    key: row.try_get("name")?,
                    size: uint(row.try_get("size")?),
                    etag: row.try_get("etag")?,
                    modified: row.try_get("modified")?,
                })
            })
            .collect()
    }

    /// Starts a multipart upload.
    ///
    /// # Errors
    ///
    /// Returns database errors.
    pub async fn create_upload(&self, id: &str, upload: &Upload, now: i64) -> MetaResult<()> {
        sqlx::query(
            "INSERT INTO uploads (id, bucket, name, headers, created) VALUES (?, ?, ?, ?, ?)",
        )
        .bind(id)
        .bind(&upload.bucket)
        .bind(&upload.key)
        .bind(encode_headers(&upload.headers))
        .bind(now)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// A multipart upload.
    ///
    /// # Errors
    ///
    /// Returns database errors.
    pub async fn upload(&self, id: &str) -> MetaResult<Option<Upload>> {
        let row: Option<(String, String, String)> =
            sqlx::query_as("SELECT bucket, name, headers FROM uploads WHERE id = ?")
                .bind(id)
                .fetch_optional(&self.pool)
                .await?;
        row.map(|(bucket, key, headers)| {
            Ok(Upload {
                bucket,
                key,
                headers: decode_headers(&headers)?,
            })
        })
        .transpose()
    }

    /// Stores a part; returns the blob of the part it replaced.
    ///
    /// # Errors
    ///
    /// Returns [`MetaError::NoSuchUpload`] when the upload is gone, or database errors.
    pub async fn put_part(
        &self,
        upload: &str,
        part: &Part,
        quota: Option<&Quota>,
    ) -> MetaResult<Option<Uuid>> {
        let mut tx = self.write().await?;
        let exists: Option<i64> = sqlx::query_scalar("SELECT 1 FROM uploads WHERE id = ?")
            .bind(upload)
            .fetch_optional(&mut *tx)
            .await?;
        if exists.is_none() {
            return Err(MetaError::NoSuchUpload);
        }
        let replacing = Replacing::Part {
            upload,
            number: part.number,
        };
        Self::check_quota(&mut tx, quota, part.size, &replacing).await?;
        let old: Option<String> =
            sqlx::query_scalar("SELECT blob FROM parts WHERE upload = ? AND number = ?")
                .bind(upload)
                .bind(i64::from(part.number))
                .fetch_optional(&mut *tx)
                .await?;
        sqlx::query(
            "INSERT INTO parts (upload, number, size, etag, blob, modified) VALUES (?, ?, ?, ?, ?, ?)
             ON CONFLICT (upload, number) DO UPDATE SET size = excluded.size, etag = excluded.etag,
               blob = excluded.blob, modified = excluded.modified",
        )
        .bind(upload)
        .bind(i64::from(part.number))
        .bind(int(part.size))
        .bind(&part.etag)
        .bind(part.blob.to_string())
        .bind(part.modified)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(old.and_then(|b| Uuid::parse_str(&b).ok()))
    }

    /// Up to `limit` parts after part number `after`.
    ///
    /// # Errors
    ///
    /// Returns database errors.
    pub async fn parts(&self, upload: &str, after: u32, limit: u32) -> MetaResult<Vec<Part>> {
        sqlx::query("SELECT * FROM parts WHERE upload = ? AND number > ? ORDER BY number LIMIT ?")
            .bind(upload)
            .bind(i64::from(after))
            .bind(i64::from(limit))
            .fetch_all(&self.pool)
            .await?
            .iter()
            .map(part)
            .collect()
    }

    /// Turns an upload into an object (if `condition` holds); returns the blobs no longer needed
    /// (the replaced object's and those of parts left out).
    ///
    /// # Errors
    ///
    /// Returns [`MetaError::NoSuchUpload`], [`MetaError::Precondition`] or database errors.
    pub async fn complete(
        &self,
        upload: &str,
        bucket: &str,
        new: &Object,
        condition: &Condition,
    ) -> MetaResult<Vec<Uuid>> {
        let mut tx = self.write().await?;
        let parts: Vec<String> = sqlx::query_scalar("SELECT blob FROM parts WHERE upload = ?")
            .bind(upload)
            .fetch_all(&mut *tx)
            .await?;
        let deleted = sqlx::query("DELETE FROM uploads WHERE id = ?")
            .bind(upload)
            .execute(&mut *tx)
            .await?;
        if deleted.rows_affected() == 0 {
            return Err(MetaError::NoSuchUpload);
        }
        let old = Self::current(&mut tx, bucket, &new.key, condition).await?;
        let mode = Self::versioning_in(&mut tx, bucket).await?;
        let kept = Self::keeps_current(&mut tx, bucket, &new.key, mode).await?;
        // The upload's parts are gone with it; they become the object.
        let replacing = Replacing::Object {
            bucket,
            key: if kept { "" } else { &new.key },
        };
        Self::check_quota(&mut tx, condition.quota.as_ref(), new.size, &replacing).await?;
        let mut unused = Self::retire(&mut tx, bucket, &new.key, mode, old).await?;
        Self::insert_object(&mut tx, bucket, new, &mode.new_version()).await?;
        Self::touch(&mut tx, bucket, &new.key).await?;
        tx.commit().await?;
        crate::replication::note_key(bucket, &new.key);
        let used: HashSet<Uuid> = new.blobs.iter().map(|(id, _)| *id).collect();
        unused.extend(
            parts
                .iter()
                .filter_map(|b| Uuid::parse_str(b).ok())
                .filter(|id| !used.contains(id)),
        );
        Ok(unused)
    }

    /// Drops an upload; returns its parts' blobs.
    ///
    /// # Errors
    ///
    /// Returns [`MetaError::NoSuchUpload`] or database errors.
    pub async fn abort(&self, upload: &str) -> MetaResult<Vec<Uuid>> {
        let mut tx = self.write().await?;
        let parts: Vec<String> = sqlx::query_scalar("SELECT blob FROM parts WHERE upload = ?")
            .bind(upload)
            .fetch_all(&mut *tx)
            .await?;
        let deleted = sqlx::query("DELETE FROM uploads WHERE id = ?")
            .bind(upload)
            .execute(&mut *tx)
            .await?;
        if deleted.rows_affected() == 0 {
            return Err(MetaError::NoSuchUpload);
        }
        tx.commit().await?;
        Ok(parts
            .iter()
            .filter_map(|b| Uuid::parse_str(b).ok())
            .collect())
    }

    /// Ids of multipart uploads started before `before` (Unix milliseconds).
    ///
    /// # Errors
    ///
    /// Returns database errors.
    pub async fn uploads_before(&self, before: i64) -> MetaResult<Vec<String>> {
        Ok(sqlx::query_scalar(
            "SELECT id FROM uploads WHERE created < ? ORDER BY created LIMIT 1000",
        )
        .bind(before)
        .fetch_all(&self.pool)
        .await?)
    }

    /// Every blob objects and parts refer to.
    ///
    /// # Errors
    ///
    /// Returns database errors.
    pub async fn referenced(&self) -> MetaResult<HashSet<Uuid>> {
        let mut ids = HashSet::new();
        let objects: Vec<String> = sqlx::query_scalar("SELECT blobs FROM objects")
            .fetch_all(&self.pool)
            .await?;
        for blobs in objects {
            ids.extend(decode_blobs(&blobs)?.into_iter().map(|(id, _)| id));
        }
        let versions: Vec<String> = sqlx::query_scalar("SELECT blobs FROM versions")
            .fetch_all(&self.pool)
            .await?;
        for blobs in versions {
            ids.extend(decode_blobs(&blobs)?.into_iter().map(|(id, _)| id));
        }
        let parts: Vec<String> = sqlx::query_scalar("SELECT blob FROM parts")
            .fetch_all(&self.pool)
            .await?;
        ids.extend(parts.iter().filter_map(|b| Uuid::parse_str(b).ok()));
        Ok(ids)
    }
}
