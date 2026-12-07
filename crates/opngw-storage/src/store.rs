//! The storage engine: buckets and access keys from the control plane, metadata, blobs and
//! chunks.

use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::time::{Duration, SystemTime};

use uuid::Uuid;

use crate::blob::{self, Blobs, DataKey};
use crate::chunk::{self, ChunkId, Chunks};
use crate::meta::{Meta, MetaError};

/// How long a chunk nothing refers to (or a chunk file without a row) stays before garbage
/// collection removes it (opngw ADR-0161 §3); [`Storage::set_chunk_grace`] changes it in tests.
pub const CHUNK_GRACE: Duration = Duration::from_hours(1);

/// Engine errors.
#[derive(Debug, thiserror::Error)]
pub enum StorageError {
    /// Metadata failed.
    #[error(transparent)]
    Meta(#[from] MetaError),
    /// Blob files failed.
    #[error(transparent)]
    Io(#[from] std::io::Error),
}

/// A bucket as the control plane hands it over.
#[derive(Clone, PartialEq, Eq)]
pub struct Bucket {
    /// Id in the control plane; a bucket removed and created again under the same name gets a
    /// new one (and starts empty).
    pub id: Uuid,
    /// Name, unique per installation.
    pub name: String,
    /// Owning tenant.
    pub tenant: Uuid,
    /// Data key encrypting its objects.
    pub key: DataKey,
    /// HMAC key of its chunk ids (opngw ADR-0161 §2), separate from the data key.
    pub chunk_key: [u8; 32],
    /// Whether new objects are written as chunks (otherwise as blobs). Objects already stored
    /// stay readable either way.
    pub chunks: bool,
}

impl std::fmt::Debug for Bucket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Bucket")
            .field("id", &self.id)
            .field("name", &self.name)
            .field("tenant", &self.tenant)
            .field("chunks", &self.chunks)
            .finish_non_exhaustive()
    }
}

/// An access key as the control plane hands it over.
#[derive(Clone, PartialEq, Eq)]
pub struct AccessKey {
    /// Access key id.
    pub id: String,
    /// Secret access key.
    pub secret: String,
    /// Owning tenant.
    pub tenant: Uuid,
    /// Buckets it may use; empty means all of the tenant's.
    pub buckets: Vec<String>,
    /// Whether it may write (otherwise read and list only).
    pub write: bool,
}

impl std::fmt::Debug for AccessKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AccessKey")
            .field("id", &self.id)
            .field("tenant", &self.tenant)
            .field("buckets", &self.buckets)
            .field("write", &self.write)
            .finish_non_exhaustive()
    }
}

impl AccessKey {
    /// Whether the key may use `bucket` (for writing if `write`).
    #[must_use]
    pub fn allows(&self, bucket: &Bucket, write: bool) -> bool {
        bucket.tenant == self.tenant
            && (self.buckets.is_empty() || self.buckets.contains(&bucket.name))
            && (self.write || !write)
    }
}

#[derive(Debug, Default)]
struct State {
    buckets: HashMap<String, Bucket>,
    keys: HashMap<String, AccessKey>,
    /// Creation time of each bucket on this node (Unix milliseconds).
    created: HashMap<String, i64>,
    /// Bytes each tenant may store; tenants not listed have no limit.
    quotas: HashMap<Uuid, u64>,
}

/// A storage node's engine.
#[derive(Debug)]
pub struct Storage {
    pub(crate) meta: Meta,
    pub(crate) blobs: Blobs,
    pub(crate) chunks: Chunks,
    /// [`CHUNK_GRACE`] in milliseconds, unless a test changed it.
    chunk_grace: AtomicU64,
    state: RwLock<State>,
    /// Blobs written but not yet recorded in the metadata (garbage collection skips them).
    pending: Mutex<HashSet<Uuid>>,
    /// Replication within the region (ADR-0139 of opngw).
    pub(crate) replication: crate::replication::State,
    /// Whether [`Storage::split_remaining`] was started.
    splitting: AtomicBool,
    /// The scrub of chunk files (opngw ADR-0161 §3).
    pub(crate) scrub: crate::scrub::State,
}

/// Keeps a freshly written blob from garbage collection until it is recorded.
#[derive(Debug)]
pub(crate) struct Hold {
    storage: Arc<Storage>,
    id: Uuid,
}

impl Drop for Hold {
    fn drop(&mut self) {
        self.storage
            .pending
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&self.id);
    }
}

fn millis(duration: Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

pub(crate) fn now_millis() -> i64 {
    let now = time::OffsetDateTime::now_utc();
    i64::try_from(now.unix_timestamp_nanos() / 1_000_000).unwrap_or(i64::MAX)
}

impl Storage {
    /// Opens the data directory: metadata in `meta.db` and a shard per bucket in `buckets/`,
    /// blobs beside them. Blobs nothing refers to (from interrupted writes or removed buckets)
    /// are removed. Buckets whose metadata is still in `meta.db` are split on first use or by
    /// [`Storage::split_remaining`]; opening does not wait for that.
    ///
    /// # Errors
    ///
    /// Returns metadata or I/O errors.
    pub async fn open(dir: &Path) -> Result<Arc<Self>, StorageError> {
        tokio::fs::create_dir_all(dir).await?;
        let storage = Arc::new(Self {
            meta: Meta::open(&dir.join("meta.db")).await?,
            blobs: Blobs::open(dir).await?,
            chunks: Chunks::new(dir),
            chunk_grace: AtomicU64::new(millis(CHUNK_GRACE)),
            state: RwLock::new(State::default()),
            pending: Mutex::new(HashSet::new()),
            replication: crate::replication::State::default(),
            splitting: AtomicBool::new(false),
            scrub: crate::scrub::State::default(),
        });
        let removed = storage.collect_garbage().await?;
        if removed > 0 {
            tracing::info!(removed, "removed unreferenced blobs");
        }
        Ok(storage)
    }

    /// Makes the buckets and access keys these. Removed buckets are deleted with their objects.
    ///
    /// # Errors
    ///
    /// Returns metadata or I/O errors.
    pub async fn sync(
        &self,
        buckets: Vec<Bucket>,
        keys: Vec<AccessKey>,
    ) -> Result<(), StorageError> {
        let names: Vec<(String, Uuid)> = buckets.iter().map(|b| (b.name.clone(), b.id)).collect();
        let removed = self.meta.set_buckets(&names, now_millis()).await?;
        let created = self.meta.bucket_times().await?;
        {
            let mut state = self.state.write().unwrap_or_else(PoisonError::into_inner);
            state.buckets = buckets.into_iter().map(|b| (b.name.clone(), b)).collect();
            state.keys = keys.into_iter().map(|k| (k.id.clone(), k)).collect();
            state.created = created.into_iter().collect();
        }
        if removed {
            self.collect_garbage().await?;
        }
        Ok(())
    }

    /// Aborts multipart uploads older than `max_age` (abandoned by their clients) and removes
    /// their parts, then applies the buckets' lifecycle rules ([`Storage::apply_lifecycle`]);
    /// returns how many uploads, objects and versions it removed.
    ///
    /// # Errors
    ///
    /// Returns metadata or I/O errors.
    pub async fn expire_uploads(
        self: &Arc<Self>,
        max_age: std::time::Duration,
    ) -> Result<usize, StorageError> {
        let age = i64::try_from(max_age.as_millis()).unwrap_or(i64::MAX);
        self.start_split();
        self.start_scrub();
        let uploads = self
            .meta
            .uploads_before(now_millis().saturating_sub(age))
            .await?;
        let mut expired = 0;
        for (bucket, id) in uploads {
            match self.meta.abort(&bucket, &id).await {
                Ok(blobs) => {
                    self.release(blobs).await;
                    expired += 1;
                }
                Err(MetaError::NoSuchUpload) => {}
                Err(e) => return Err(e.into()),
            }
        }
        // Storage nodes call this periodically: the lifecycle rules and chunk collection run
        // with it, so nodes need no new task for them.
        expired += self.apply_lifecycle().await?;
        match self.collect_chunks().await {
            Ok(0) => {}
            Ok(removed) => tracing::info!(removed, "removed unreferenced chunks"),
            Err(error) => tracing::warn!(%error, "collecting chunks failed"),
        }
        Ok(expired)
    }

    /// Applies the buckets' lifecycle rules once (ADR-0105 of opngw, the S3 subset in
    /// [`crate::meta::LifecycleRule`]): expires current objects (behind a delete marker where
    /// versioning is on), removes noncurrent versions and aborts old multipart uploads, up to
    /// 1000 of each per rule and pass. Returns how many objects, versions and uploads it removed.
    ///
    /// # Errors
    ///
    /// Returns metadata errors.
    pub async fn apply_lifecycle(self: &Arc<Self>) -> Result<usize, StorageError> {
        // Only where this node may write (the primary, or without replication); the changes
        // replicate like any other write, without waiting for a quorum.
        let (result, changes) = crate::replication::collect(self.lifecycle_pass()).await;
        if !changes.is_empty()
            && let Err(error) = self.replicate(changes).await
        {
            tracing::info!(
                error,
                "lifecycle changes not yet on every replica (repair follows)"
            );
        }
        result
    }

    async fn lifecycle_pass(&self) -> Result<usize, StorageError> {
        let now = now_millis();
        let mut removed = 0;
        for (bucket, rules) in self.meta.lifecycle_buckets().await? {
            if self.route(&bucket, false, false, true) != crate::replication::Route::Local {
                continue;
            }
            for rule in rules.iter().filter(|r| r.enabled) {
                if let Some(days) = rule.expiration_days {
                    for key in self
                        .meta
                        .expired_objects(&bucket, &rule.prefix, days, now)
                        .await?
                    {
                        let blobs = self.meta.delete_object(&bucket, &key).await?;
                        self.release(blobs).await;
                        removed += 1;
                    }
                }
                if let Some(days) = rule.noncurrent_days {
                    let blobs = self
                        .meta
                        .expire_versions(&bucket, &rule.prefix, days, now)
                        .await?;
                    removed += usize::from(!blobs.is_empty());
                    self.release(blobs).await;
                }
                if let Some(days) = rule.abort_upload_days {
                    for id in self
                        .meta
                        .stale_uploads(&bucket, &rule.prefix, days, now)
                        .await?
                    {
                        match self.meta.abort(&bucket, &id).await {
                            Ok(blobs) => {
                                self.release(blobs).await;
                                removed += 1;
                            }
                            Err(MetaError::NoSuchUpload) => {}
                            Err(e) => return Err(e.into()),
                        }
                    }
                }
            }
        }
        Ok(removed)
    }

    /// Moves the metadata of buckets still in the node database into their shards (opngw
    /// ADR-0161 §1), one bucket at a time with a pause after each, so a node with many buckets
    /// serves at once and converts over time (a bucket used before its turn is split on first
    /// use). Storage nodes run it once in the background; [`Storage::expire_uploads`] and
    /// [`Storage::run_replication`] start it if it is not running yet.
    pub async fn split_remaining(self: Arc<Self>) {
        match self.meta.remove_orphan_shards().await {
            Ok(0) => {}
            Ok(removed) => tracing::info!(removed, "removed shards of removed buckets"),
            Err(error) => tracing::warn!(%error, "removing shards of removed buckets failed"),
        }
        let mut split = 0usize;
        loop {
            match self.meta.split_next().await {
                Ok(true) => split += 1,
                Ok(false) => break,
                Err(error) => {
                    // Buckets left are split on first use, or by the next node start.
                    tracing::warn!(%error, "splitting bucket metadata failed");
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        if split > 0 {
            tracing::info!(split, "bucket metadata moved into shards");
        }
    }

    /// Starts [`Storage::split_remaining`] in the background, once.
    pub(crate) fn start_split(self: &Arc<Self>) {
        if !self.splitting.swap(true, Ordering::Relaxed) {
            tokio::spawn(Arc::clone(self).split_remaining());
        }
    }

    /// Removes blobs nothing refers to; returns how many.
    ///
    /// # Errors
    ///
    /// Returns metadata or I/O errors.
    pub async fn collect_garbage(&self) -> Result<usize, StorageError> {
        // Disk first: a blob finished later is not considered; one listed is either still
        // pending or already recorded when the references are read afterwards.
        let on_disk = self.blobs.ids().await?;
        let pending = self
            .pending
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        let referenced = self.meta.referenced().await?;
        let mut removed = 0;
        for id in on_disk {
            if !referenced.contains(&id) && !pending.contains(&id) {
                self.blobs.remove(id).await?;
                removed += 1;
            }
        }
        Ok(removed)
    }

    /// Changes how long unreferenced chunks stay ([`CHUNK_GRACE`]); for tests.
    pub fn set_chunk_grace(&self, grace: Duration) {
        self.chunk_grace.store(millis(grace), Ordering::Relaxed);
    }

    /// Removes the chunks of every bucket that nothing has referred to for the grace period
    /// ([`CHUNK_GRACE`]), and chunk files older than that without a row (left by a crash between
    /// writing a chunk and committing the object); returns how many (opngw ADR-0161 §3). Each
    /// bucket is checked under its shard's write lock, and chunks that writes in flight hold are
    /// left alone. Blobs are collected by [`Storage::collect_garbage`].
    ///
    /// # Errors
    ///
    /// Returns metadata or I/O errors.
    pub async fn collect_chunks(&self) -> Result<usize, StorageError> {
        let grace = self.chunk_grace.load(Ordering::Relaxed);
        let cutoff = SystemTime::now()
            .checked_sub(Duration::from_millis(grace))
            .unwrap_or(SystemTime::UNIX_EPOCH);
        let unused_before = now_millis().saturating_sub(i64::try_from(grace).unwrap_or(i64::MAX));
        let buckets: HashMap<String, Uuid> = self
            .state
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .buckets
            .values()
            .map(|b| (b.name.clone(), b.id))
            .collect();
        let mut removed = 0;
        for name in self.meta.sharded_buckets().await? {
            let Some(&id) = buckets.get(&name) else {
                continue;
            };
            // Files first: one written later is not old enough anyway. A bucket without chunk
            // files has nothing to collect (and its shard is not opened for it).
            let files = self.chunks.files(id).await?;
            if files.is_empty() {
                continue;
            }
            let orphans: Vec<ChunkId> = files
                .into_iter()
                .filter(|f| f.modified <= cutoff)
                .map(|f| f.id)
                .collect();
            removed += self
                .meta
                .collect_chunks(&name, unused_before, &orphans, |chunk| {
                    self.chunks
                        .remove_unless_held(id, chunk)
                        .unwrap_or_else(|error| {
                            tracing::warn!(%chunk, %error, "removing a chunk failed");
                            false
                        })
                })
                .await?;
        }
        Ok(removed)
    }

    /// The bytes a bucket's data takes on this node's disk: its chunk files and the blob files
    /// its objects, versions and parts refer to (encrypted, with their framing).
    ///
    /// # Errors
    ///
    /// Returns metadata or I/O errors.
    pub async fn stored_bytes(&self, bucket: &str) -> Result<u64, StorageError> {
        let Some(info) = self.bucket(bucket) else {
            return Ok(0);
        };
        let mut bytes: u64 = self
            .chunks
            .files(info.id)
            .await?
            .iter()
            .map(|f| f.len)
            .sum();
        for id in self.meta.bucket_blobs(bucket).await? {
            bytes += self.blobs.stored_size(id).await;
        }
        Ok(bytes)
    }

    /// Starts writing an object's (or a part's) data in `bucket`: as chunks if `chunks`,
    /// otherwise as a blob.
    pub(crate) async fn writer(
        self: &Arc<Self>,
        bucket: &Bucket,
        chunks: bool,
    ) -> Result<DataWriter, StorageError> {
        if chunks {
            // The shard (and its directory) exists before chunk files go there.
            self.meta.prepare(&bucket.name).await?;
            return Ok(DataWriter::Chunks(Box::new(self.chunks.writer(
                bucket.id,
                &bucket.key,
                &bucket.chunk_key,
            ))));
        }
        let writer = self.blobs.create(&bucket.key).await?;
        let hold = self.hold(writer.id());
        Ok(DataWriter::Blob(Box::new(writer), hold))
    }

    pub(crate) fn hold(self: &Arc<Self>, id: Uuid) -> Hold {
        self.pending
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(id);
        Hold {
            storage: Arc::clone(self),
            id,
        }
    }

    /// Removes blobs no longer referenced; failures are logged (garbage collection retries).
    pub(crate) async fn release(&self, blobs: Vec<Uuid>) {
        for id in blobs {
            if let Err(error) = self.blobs.remove(id).await {
                tracing::warn!(%id, %error, "removing a blob failed");
            }
        }
    }

    pub(crate) fn key(&self, id: &str) -> Option<AccessKey> {
        self.state
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .keys
            .get(id)
            .cloned()
    }

    /// Sets the bytes each tenant may store (objects and unfinished uploads); tenants not listed
    /// have no limit. Writes that would pass the limit are refused (`QuotaExceeded`).
    pub fn set_quotas(&self, quotas: HashMap<Uuid, u64>) {
        self.state
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .quotas = quotas;
    }

    /// The quota of a bucket's tenant, with the names of all its buckets.
    pub(crate) fn quota(&self, bucket: &Bucket) -> Option<crate::meta::Quota> {
        let state = self.state.read().unwrap_or_else(PoisonError::into_inner);
        let bytes = *state.quotas.get(&bucket.tenant)?;
        Some(crate::meta::Quota {
            buckets: state
                .buckets
                .values()
                .filter(|b| b.tenant == bucket.tenant)
                .map(|b| b.name.clone())
                .collect(),
            bytes,
        })
    }

    pub(crate) fn bucket(&self, name: &str) -> Option<Bucket> {
        self.state
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .buckets
            .get(name)
            .cloned()
    }

    pub(crate) fn created(&self) -> HashMap<String, i64> {
        self.state
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .created
            .clone()
    }

    /// The buckets a key may see, by name.
    pub(crate) fn visible(&self, key: &AccessKey) -> Vec<Bucket> {
        let state = self.state.read().unwrap_or_else(PoisonError::into_inner);
        let mut buckets: Vec<Bucket> = state
            .buckets
            .values()
            .filter(|b| key.allows(b, false))
            .cloned()
            .collect();
        buckets.sort_by(|a, b| a.name.cmp(&b.name));
        buckets
    }
}

/// An object's data being written ([`Storage::writer`]).
#[derive(Debug)]
pub(crate) enum DataWriter {
    Blob(Box<blob::Writer>, Hold),
    Chunks(Box<chunk::Writer>),
}

/// What keeps written data from garbage collection until the metadata refers to it.
#[derive(Debug)]
pub(crate) struct Held {
    _blob: Option<Hold>,
    _chunks: Option<chunk::Held>,
}

/// Data a [`DataWriter`] stored.
#[derive(Debug)]
pub(crate) struct Stored {
    pub size: u64,
    pub md5: [u8; 16],
    pub sha256: [u8; 32],
    /// The blob, for data stored as a blob.
    pub blobs: Vec<(Uuid, u64)>,
    /// The manifest, for data stored as chunks.
    pub chunks: Option<Vec<(ChunkId, u64)>>,
    /// Drop it once the metadata is committed.
    pub hold: Held,
}

impl Stored {
    /// The blobs to remove when the data is not recorded after all (chunks are left to
    /// collection: other writes may share them).
    pub fn blob_ids(&self) -> Vec<Uuid> {
        self.blobs.iter().map(|(id, _)| *id).collect()
    }
}

impl DataWriter {
    /// Adds plaintext.
    pub async fn write(&mut self, data: &[u8]) -> std::io::Result<()> {
        match self {
            Self::Blob(writer, _) => writer.write(data).await,
            Self::Chunks(writer) => writer.write(data).await,
        }
    }

    /// Finishes the data.
    pub async fn finish(self) -> std::io::Result<Stored> {
        match self {
            Self::Blob(writer, hold) => {
                let written = writer.finish().await?;
                Ok(Stored {
                    size: written.size,
                    md5: written.md5,
                    sha256: written.sha256,
                    blobs: vec![(written.id, written.size)],
                    chunks: None,
                    hold: Held {
                        _blob: Some(hold),
                        _chunks: None,
                    },
                })
            }
            Self::Chunks(writer) => {
                let (written, held) = writer.finish().await?;
                Ok(Stored {
                    size: written.size,
                    md5: written.md5,
                    sha256: written.sha256,
                    blobs: Vec::new(),
                    chunks: Some(written.chunks),
                    hold: Held {
                        _blob: None,
                        _chunks: Some(held),
                    },
                })
            }
        }
    }

    /// Drops unfinished data (chunks already stored are left to collection).
    pub async fn discard(self) {
        if let Self::Blob(writer, _) = self {
            writer.discard().await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::meta::{Condition, Object};

    async fn blob(storage: &Storage) -> Uuid {
        let mut writer = storage.blobs.create(&[7; 32]).await.unwrap();
        writer.write(b"abc").await.unwrap();
        writer.finish().await.unwrap().id
    }

    #[tokio::test]
    async fn garbage_collection_keeps_blobs_of_every_shard() {
        let dir = std::env::temp_dir().join(format!("opngw-store-{}", Uuid::new_v4()));
        let storage = Storage::open(&dir).await.unwrap();
        let bucket = |name: &str| Bucket {
            id: Uuid::new_v4(),
            name: name.to_owned(),
            tenant: Uuid::nil(),
            key: [7; 32],
            chunk_key: [8; 32],
            chunks: false,
        };
        storage
            .sync(vec![bucket("a"), bucket("b")], Vec::new())
            .await
            .unwrap();
        let (kept, other, unused) = (
            blob(&storage).await,
            blob(&storage).await,
            blob(&storage).await,
        );
        for (name, id) in [("a", kept), ("b", other)] {
            let object = Object {
                key: "k".to_owned(),
                size: 3,
                etag: "e".to_owned(),
                headers: crate::meta::Headers::new(),
                blobs: vec![(id, 3)],
                chunks: None,
                modified: 1,
            };
            storage
                .meta
                .put_object(name, &object, &Condition::default())
                .await
                .unwrap();
        }
        assert_eq!(storage.collect_garbage().await.unwrap(), 1);
        assert!(storage.blobs.exists(kept).await);
        assert!(storage.blobs.exists(other).await);
        assert!(!storage.blobs.exists(unused).await);
        let _ = std::fs::remove_dir_all(dir);
    }
}
