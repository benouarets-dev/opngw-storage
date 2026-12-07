//! Metadata in SQLite: buckets (from the control plane), objects with their blobs or chunk
//! manifests, multipart uploads and their parts, and each bucket's chunks with their reference
//! counts (opngw ADR-0161 §2). Keys are compared bytewise (UTF-8 order), as S3 lists them.

use std::collections::{BTreeMap, HashSet};
use std::path::Path;
use std::sync::Arc;

use sqlx::{Row as _, SqlitePool};
use uuid::Uuid;

use crate::chunk::ChunkId;

mod chunks;
mod replica;
mod shards;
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
    /// A key's state refers to chunks, which replication does not move yet (opngw ADR-0161 §4).
    #[error("objects stored as chunks are not replicated yet")]
    ChunksNotReplicated,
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
    /// Blobs and their sizes, in order (empty for an object stored as chunks).
    pub blobs: Vec<(Uuid, u64)>,
    /// The chunk manifest (chunk ids and their sizes, in order) of an object stored as chunks;
    /// `None` for one stored as blobs.
    pub chunks: Option<Vec<(ChunkId, u64)>>,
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
    /// Whether its parts are written as chunks.
    pub chunks: bool,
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
    /// Blob (nil for a part stored as chunks).
    pub blob: Uuid,
    /// The chunk manifest of a part stored as chunks.
    pub chunks: Option<Vec<(ChunkId, u64)>>,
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
    Object {
        bucket: &'a str,
        key: &'a str,
    },
    Part {
        bucket: &'a str,
        upload: &'a str,
        number: u32,
    },
}

/// The metadata: the node database (the bucket list) and a shard per bucket (opngw ADR-0161 §1).
#[derive(Debug, Clone)]
pub struct Meta {
    node: SqlitePool,
    shards: Arc<shards::Shards>,
}

fn int(value: u64) -> i64 {
    i64::try_from(value).unwrap_or(i64::MAX)
}

fn uint(value: i64) -> u64 {
    u64::try_from(value).unwrap_or(0)
}

/// A chunk manifest as stored: `{"chunks": [[id, size], ...]}`.
#[derive(serde::Serialize, serde::Deserialize)]
struct Manifest {
    chunks: Vec<(ChunkId, u64)>,
}

/// An object's data as stored in its `blobs` column: a JSON array of blobs, or a JSON object
/// holding a chunk manifest (opngw ADR-0161 §2; see migration 0005).
fn encode_data(blobs: &[(Uuid, u64)], chunks: Option<&[(ChunkId, u64)]>) -> String {
    match chunks {
        Some(chunks) => serde_json::to_string(&Manifest {
            chunks: chunks.to_vec(),
        })
        .unwrap_or_else(|_| "{\"chunks\":[]}".to_owned()),
        None => serde_json::to_string(blobs).unwrap_or_else(|_| "[]".to_owned()),
    }
}

/// Whether a stored `blobs` (or `parts.blob`) value is a chunk manifest.
fn is_manifest(text: &str) -> bool {
    text.starts_with('{')
}

/// An object's data: its blobs, or (for one stored as chunks) its chunk manifest.
pub(crate) type Data = (Vec<(Uuid, u64)>, Option<Vec<(ChunkId, u64)>>);

/// The blobs and chunk manifest of a stored `blobs` value.
fn decode_data(text: &str) -> MetaResult<Data> {
    if is_manifest(text) {
        let manifest: Manifest =
            serde_json::from_str(text).map_err(|_| MetaError::Corrupt("chunk manifest"))?;
        Ok((Vec::new(), Some(manifest.chunks)))
    } else {
        Ok((decode_blobs(text)?, None))
    }
}

/// The blobs of a stored `blobs` value; none for a chunk manifest.
fn decode_blobs(text: &str) -> MetaResult<Vec<(Uuid, u64)>> {
    if is_manifest(text) {
        return Ok(Vec::new());
    }
    serde_json::from_str(text).map_err(|_| MetaError::Corrupt("blobs"))
}

fn encode_headers(headers: &Headers) -> String {
    serde_json::to_string(headers).unwrap_or_else(|_| "{}".to_owned())
}

fn decode_headers(text: &str) -> MetaResult<Headers> {
    serde_json::from_str(text).map_err(|_| MetaError::Corrupt("headers"))
}

fn object(row: &sqlx::sqlite::SqliteRow) -> MetaResult<Object> {
    let (blobs, chunks) = decode_data(row.try_get("blobs")?)?;
    Ok(Object {
        key: row.try_get("name")?,
        size: uint(row.try_get("size")?),
        etag: row.try_get("etag")?,
        headers: decode_headers(row.try_get("headers")?)?,
        blobs,
        chunks,
        modified: row.try_get("modified")?,
    })
}

fn part(row: &sqlx::sqlite::SqliteRow) -> MetaResult<Part> {
    let stored: String = row.try_get("blob")?;
    let (blob, chunks) = if is_manifest(&stored) {
        (Uuid::nil(), decode_data(&stored)?.1)
    } else {
        let blob = Uuid::parse_str(&stored).map_err(|_| MetaError::Corrupt("part blob"))?;
        (blob, None)
    };
    Ok(Part {
        number: u32::try_from(row.try_get::<i64, _>("number")?)
            .map_err(|_| MetaError::Corrupt("part number"))?,
        size: uint(row.try_get("size")?),
        etag: row.try_get("etag")?,
        blob,
        chunks,
        modified: row.try_get("modified")?,
    })
}

impl Meta {
    /// Opens (and creates) the node database at `path`; the shards are in `buckets/` beside
    /// it.
    ///
    /// # Errors
    ///
    /// Returns database errors.
    pub async fn open(path: &Path) -> MetaResult<Self> {
        Ok(Self {
            node: shards::connect(path, 8).await?,
            shards: Arc::new(shards::Shards::new(path)),
        })
    }

    /// Creation time of each bucket (Unix milliseconds).
    ///
    /// # Errors
    ///
    /// Returns database errors.
    pub async fn bucket_times(&self) -> MetaResult<BTreeMap<String, i64>> {
        let rows: Vec<(String, i64)> = sqlx::query_as("SELECT name, created FROM buckets")
            .fetch_all(&self.node)
            .await?;
        Ok(rows.into_iter().collect())
    }

    /// An object.
    ///
    /// # Errors
    ///
    /// Returns database errors.
    pub async fn object(&self, bucket: &str, key: &str) -> MetaResult<Option<Object>> {
        let pool = self.pool(bucket).await?;
        sqlx::query("SELECT * FROM objects WHERE bucket = ? AND name = ?")
            .bind(bucket)
            .bind(key)
            .fetch_optional(&pool)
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
        let others = self.other_bytes(condition.quota.as_ref(), bucket).await?;
        let mut tx = self.write(bucket).await?;
        let old = Self::current(&mut tx, bucket, &new.key, condition).await?;
        let mode = Self::versioning_in(&mut tx, bucket).await?;
        let kept = Self::keeps_current(&mut tx, bucket, &new.key, mode).await?;
        let replacing = Replacing::Object {
            bucket,
            key: if kept { "" } else { &new.key },
        };
        Self::check_quota(
            &mut tx,
            condition.quota.as_ref(),
            others,
            new.size,
            &replacing,
        )
        .await?;
        let released = Self::retire(&mut tx, bucket, &new.key, mode, old).await?;
        Self::insert_object(&mut tx, bucket, new, &mode.new_version()).await?;
        Self::touch(&mut tx, bucket, &new.key).await?;
        self.commit(bucket, tx).await?;
        crate::replication::note_key(bucket, &new.key);
        Ok(released)
    }

    /// Refuses a write of `adding` bytes that takes the tenant over its quota: the bytes of the
    /// written bucket, read inside the write transaction (so concurrent writes to it cannot pass
    /// the limit together), and `others`, those of the tenant's other buckets
    /// ([`Meta::other_bytes`]).
    async fn check_quota(
        tx: &mut sqlx::SqliteConnection,
        quota: Option<&Quota>,
        others: u64,
        adding: u64,
        replacing: &Replacing<'_>,
    ) -> MetaResult<()> {
        let Some(quota) = quota else {
            return Ok(());
        };
        let (bucket, key, upload, number) = match replacing {
            Replacing::Object { bucket, key } => (*bucket, *key, "", -1),
            Replacing::Part {
                bucket,
                upload,
                number,
            } => (*bucket, "", *upload, i64::from(*number)),
        };
        let used: i64 = sqlx::query_scalar(
            "SELECT
               (SELECT COALESCE(SUM(size), 0) FROM objects WHERE bucket = ?1 AND name <> ?2)
             + (SELECT COALESCE(SUM(size), 0) FROM versions WHERE bucket = ?1)
             + (SELECT COALESCE(SUM(p.size), 0) FROM parts p JOIN uploads u ON u.id = p.upload
                 WHERE u.bucket = ?1 AND NOT (p.upload = ?3 AND p.number = ?4))",
        )
        .bind(bucket)
        .bind(key)
        .bind(upload)
        .bind(number)
        .fetch_one(&mut *tx)
        .await?;
        if uint(used).saturating_add(others).saturating_add(adding) > quota.bytes {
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
        .bind(encode_data(&new.blobs, new.chunks.as_deref()))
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
        let mut tx = self.write(bucket).await?;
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
        self.commit(bucket, tx).await?;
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
        let pool = self.pool(bucket).await?;
        let rows = sqlx::query(
            "SELECT name, size, etag, modified FROM objects
             WHERE bucket = ? AND name > ? AND name >= ? ORDER BY name LIMIT ?",
        )
        .bind(bucket)
        .bind(after)
        .bind(prefix)
        .bind(i64::from(limit))
        .fetch_all(&pool)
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
        let pool = self.pool(&upload.bucket).await?;
        sqlx::query(
            "INSERT INTO uploads (id, bucket, name, headers, created, chunks)
             VALUES (?, ?, ?, ?, ?, ?)",
        )
        .bind(id)
        .bind(&upload.bucket)
        .bind(&upload.key)
        .bind(encode_headers(&upload.headers))
        .bind(now)
        .bind(i64::from(upload.chunks))
        .execute(&pool)
        .await?;
        Ok(())
    }

    /// A multipart upload.
    ///
    /// # Errors
    ///
    /// Returns database errors.
    pub async fn upload(&self, bucket: &str, id: &str) -> MetaResult<Option<Upload>> {
        let pool = self.pool(bucket).await?;
        let row: Option<(String, String, String, i64)> =
            sqlx::query_as("SELECT bucket, name, headers, chunks FROM uploads WHERE id = ?")
                .bind(id)
                .fetch_optional(&pool)
                .await?;
        row.map(|(bucket, key, headers, chunks)| {
            Ok(Upload {
                bucket,
                key,
                headers: decode_headers(&headers)?,
                chunks: chunks != 0,
            })
        })
        .transpose()
    }

    /// Stores a part; returns the blob of the part it replaced (`None` also for one stored as
    /// chunks: the chunks' counts drop with the row).
    ///
    /// # Errors
    ///
    /// Returns [`MetaError::NoSuchUpload`] when the upload is gone, or database errors.
    pub async fn put_part(
        &self,
        bucket: &str,
        upload: &str,
        part: &Part,
        quota: Option<&Quota>,
    ) -> MetaResult<Option<Uuid>> {
        let others = self.other_bytes(quota, bucket).await?;
        let mut tx = self.write(bucket).await?;
        let exists: Option<i64> = sqlx::query_scalar("SELECT 1 FROM uploads WHERE id = ?")
            .bind(upload)
            .fetch_optional(&mut *tx)
            .await?;
        if exists.is_none() {
            return Err(MetaError::NoSuchUpload);
        }
        let replacing = Replacing::Part {
            bucket,
            upload,
            number: part.number,
        };
        Self::check_quota(&mut tx, quota, others, part.size, &replacing).await?;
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
        .bind(match &part.chunks {
            Some(chunks) => encode_data(&[], Some(chunks)),
            None => part.blob.to_string(),
        })
        .bind(part.modified)
        .execute(&mut *tx)
        .await?;
        self.commit(bucket, tx).await?;
        Ok(old.and_then(|b| Uuid::parse_str(&b).ok()))
    }

    /// Up to `limit` parts after part number `after`.
    ///
    /// # Errors
    ///
    /// Returns database errors.
    pub async fn parts(
        &self,
        bucket: &str,
        upload: &str,
        after: u32,
        limit: u32,
    ) -> MetaResult<Vec<Part>> {
        let pool = self.pool(bucket).await?;
        sqlx::query("SELECT * FROM parts WHERE upload = ? AND number > ? ORDER BY number LIMIT ?")
            .bind(upload)
            .bind(i64::from(after))
            .bind(i64::from(limit))
            .fetch_all(&pool)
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
        let others = self.other_bytes(condition.quota.as_ref(), bucket).await?;
        let mut tx = self.write(bucket).await?;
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
        Self::check_quota(
            &mut tx,
            condition.quota.as_ref(),
            others,
            new.size,
            &replacing,
        )
        .await?;
        let mut unused = Self::retire(&mut tx, bucket, &new.key, mode, old).await?;
        Self::insert_object(&mut tx, bucket, new, &mode.new_version()).await?;
        Self::touch(&mut tx, bucket, &new.key).await?;
        self.commit(bucket, tx).await?;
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
    pub async fn abort(&self, bucket: &str, upload: &str) -> MetaResult<Vec<Uuid>> {
        let mut tx = self.write(bucket).await?;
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
        self.commit(bucket, tx).await?;
        Ok(parts
            .iter()
            .filter_map(|b| Uuid::parse_str(b).ok())
            .collect())
    }

    /// Multipart uploads (bucket, id) started before `before` (Unix milliseconds), up to 1000
    /// per database.
    ///
    /// # Errors
    ///
    /// Returns database errors.
    pub async fn uploads_before(&self, before: i64) -> MetaResult<Vec<(String, String)>> {
        const QUERY: &str =
            "SELECT bucket, id FROM uploads WHERE created < ? ORDER BY created LIMIT 1000";
        let mut uploads: Vec<(String, String)> = sqlx::query_as(QUERY)
            .bind(before)
            .fetch_all(&self.node)
            .await?;
        for bucket in self.sharded().await? {
            if let Some(pool) = self.shard(&bucket).await? {
                uploads.extend(
                    sqlx::query_as::<_, (String, String)>(QUERY)
                        .bind(before)
                        .fetch_all(&pool)
                        .await?,
                );
            }
        }
        Ok(uploads)
    }

    /// Every blob objects and parts refer to, in the node database and in every shard (the node
    /// database first, see [`Meta::sharded`]).
    ///
    /// # Errors
    ///
    /// Returns database errors.
    pub async fn referenced(&self) -> MetaResult<HashSet<Uuid>> {
        let mut ids = HashSet::new();
        Self::referenced_in(&self.node, &mut ids).await?;
        for bucket in self.sharded().await? {
            if let Some(pool) = self.shard(&bucket).await? {
                Self::referenced_in(&pool, &mut ids).await?;
            }
        }
        Ok(ids)
    }

    async fn referenced_in(pool: &SqlitePool, ids: &mut HashSet<Uuid>) -> MetaResult<()> {
        let objects: Vec<String> = sqlx::query_scalar("SELECT blobs FROM objects")
            .fetch_all(pool)
            .await?;
        for blobs in objects {
            ids.extend(decode_blobs(&blobs)?.into_iter().map(|(id, _)| id));
        }
        let versions: Vec<String> = sqlx::query_scalar("SELECT blobs FROM versions")
            .fetch_all(pool)
            .await?;
        for blobs in versions {
            ids.extend(decode_blobs(&blobs)?.into_iter().map(|(id, _)| id));
        }
        let parts: Vec<String> = sqlx::query_scalar("SELECT blob FROM parts")
            .fetch_all(pool)
            .await?;
        ids.extend(parts.iter().filter_map(|b| Uuid::parse_str(b).ok()));
        Ok(())
    }
}
