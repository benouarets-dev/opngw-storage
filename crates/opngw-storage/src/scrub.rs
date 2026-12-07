//! The scrub (opngw ADR-0161 §3): a background task reads every chunk of every bucket on the
//! node at a rate that makes a full pass take [`SCRUB_PASS`] (or what
//! [`Storage::set_scrub_pass`] set), checks every frame tag and recomputes the chunk id. A chunk
//! that fails the check, or whose file is missing, is copied again from another replica of the
//! bucket (the copy is checked the same way) and replaces the local file. A chunk no replica can
//! supply stays failed: reads of objects that need it answer `500 InternalError`.
//!
//! Each pass starts at a random chunk id and wraps around, so a node that restarts more often
//! than a pass lasts still checks every chunk over time.

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use uuid::Uuid;

use crate::chunk::ChunkId;
use crate::store::{Bucket, Storage, StorageError};

/// How long a full scrub pass over a node's chunks takes by default (30 days).
pub const SCRUB_PASS: Duration = Duration::from_hours(30 * 24);
/// Chunk rows read per query.
const PAGE: u32 = 1000;
/// Longest wait before the chunks are counted again when a node has none.
const IDLE: Duration = Duration::from_hours(1);

/// What the scrub found in a bucket since the process started.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ScrubCounters {
    /// Chunks that failed the check (or were missing) and were copied again from a replica.
    pub repaired: u64,
    /// Chunks that failed the check and no replica could supply (each finding counts).
    pub failed: u64,
}

#[derive(Debug, Default)]
struct BucketScrub {
    counters: ScrubCounters,
    /// Chunks no replica could supply; reads that need them fail.
    broken: HashSet<ChunkId>,
}

/// Scrub state of a storage node.
#[derive(Debug, Default)]
pub(crate) struct State {
    running: AtomicBool,
    /// Length of a full pass in milliseconds (0: [`SCRUB_PASS`]).
    pass_ms: AtomicU64,
    /// Findings by bucket id.
    buckets: Mutex<HashMap<Uuid, BucketScrub>>,
    /// Chunks a read found missing that are being repaired.
    repairing: Mutex<HashSet<(Uuid, ChunkId)>>,
}

impl State {
    fn bucket<T>(&self, id: Uuid, f: impl FnOnce(&mut BucketScrub) -> T) -> T {
        f(self
            .buckets
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .entry(id)
            .or_default())
    }
}

/// A random chunk id, where a pass starts.
fn random_id() -> ChunkId {
    let mut bytes = [0u8; 32];
    bytes[..16].copy_from_slice(Uuid::new_v4().as_bytes());
    bytes[16..].copy_from_slice(Uuid::new_v4().as_bytes());
    ChunkId(bytes)
}

impl Storage {
    /// Sets how long a full scrub pass takes (`--scrub-days`); the next pass uses it.
    pub fn set_scrub_pass(&self, full_pass: Duration) {
        self.scrub.pass_ms.store(
            u64::try_from(full_pass.as_millis())
                .unwrap_or(u64::MAX)
                .max(1),
            Ordering::Relaxed,
        );
    }

    /// What the scrub found in `bucket` since the process started.
    #[must_use]
    pub fn scrub_counters(&self, bucket: &str) -> ScrubCounters {
        self.bucket(bucket)
            .map_or_else(ScrubCounters::default, |b| {
                self.scrub.bucket(b.id, |s| s.counters)
            })
    }

    /// Scrubs the node's chunks for as long as the process runs, one full pass after the other
    /// at the pace [`Storage::set_scrub_pass`] sets. Storage nodes run it once in the background;
    /// [`Storage::expire_uploads`] and [`Storage::run_replication`] start it if it is not running
    /// yet. A second call returns at once.
    pub async fn scrub(self: Arc<Self>) {
        if self.scrub.running.swap(true, Ordering::Relaxed) {
            return;
        }
        loop {
            let pass = match self.scrub.pass_ms.load(Ordering::Relaxed) {
                0 => SCRUB_PASS,
                ms => Duration::from_millis(ms),
            };
            let total = match self.chunks_in_use().await {
                Ok(total) => total,
                Err(error) => {
                    tracing::warn!(%error, "counting chunks for the scrub failed");
                    0
                }
            };
            if total == 0 {
                tokio::time::sleep(pass.min(IDLE)).await;
                continue;
            }
            let pace = pass / u32::try_from(total).unwrap_or(u32::MAX);
            if let Err(error) = self.scrub_pass(pace).await {
                tracing::warn!(%error, "scrub pass failed");
                tokio::time::sleep(pace.clamp(Duration::from_secs(1), IDLE)).await;
            }
        }
    }

    /// Starts [`Storage::scrub`] in the background, once.
    pub(crate) fn start_scrub(self: &Arc<Self>) {
        if !self.scrub.running.load(Ordering::Relaxed) {
            tokio::spawn(Arc::clone(self).scrub());
        }
    }

    async fn chunks_in_use(&self) -> Result<u64, StorageError> {
        let mut total = 0;
        for name in self.meta.sharded_buckets().await? {
            if self.bucket(&name).is_some() {
                total += self.meta.chunks_in_use_count(&name).await?;
            }
        }
        Ok(total)
    }

    /// Checks every chunk in use of every bucket once, waiting `pace` after each; returns how
    /// many it checked. Findings go to [`Storage::scrub_counters`].
    ///
    /// # Errors
    ///
    /// Returns metadata errors.
    pub async fn scrub_pass(&self, pace: Duration) -> Result<u64, StorageError> {
        let start = random_id();
        let mut checked = 0;
        for name in self.meta.sharded_buckets().await? {
            // From the start id to the end, then from the beginning up to it.
            for (mut after, until) in [(Some(start), None), (None, Some(start))] {
                while let Some(bucket) = self.bucket(&name) {
                    let rows = self.meta.chunks_in_use(&name, after.as_ref(), PAGE).await?;
                    let mut done = rows.len() < PAGE as usize;
                    for (id, size) in rows {
                        if until.is_some_and(|until| id > until) {
                            done = true;
                            break;
                        }
                        after = Some(id);
                        self.check_chunk(&bucket, (&id, size)).await;
                        checked += 1;
                        if !pace.is_zero() {
                            tokio::time::sleep(pace).await;
                        }
                    }
                    if done {
                        break;
                    }
                }
            }
        }
        Ok(checked)
    }

    /// Checks a chunk of `bucket`, repairs it from another replica if it fails (or its file is
    /// missing), and records the finding.
    pub(crate) async fn check_chunk(&self, bucket: &Bucket, (id, size): (&ChunkId, u64)) {
        // Held so collection does not remove the file while it is checked or replaced.
        let _held = self.chunks.hold(bucket.id, [*id]);
        let error = match self
            .chunks
            .verify(bucket.id, (&bucket.key, &bucket.chunk_key), id, size)
            .await
        {
            Ok(()) => {
                self.scrub.bucket(bucket.id, |s| s.broken.remove(id));
                return;
            }
            Err(error) => error,
        };
        // Collection may have removed a chunk nothing refers to any more meanwhile.
        if !matches!(self.meta.chunk_refs(&bucket.name, id).await, Ok(Some(refs)) if refs > 0) {
            return;
        }
        tracing::warn!(bucket = bucket.name, chunk = %id, %error, "chunk fails the scrub");
        let repaired = self.chunk_from_replicas(bucket, (id, size)).await;
        self.scrub.bucket(bucket.id, |s| {
            if repaired {
                s.counters.repaired += 1;
                s.broken.remove(id);
            } else {
                s.counters.failed += 1;
                s.broken.insert(*id);
            }
        });
        if repaired {
            tracing::info!(bucket = bucket.name, chunk = %id, "chunk repaired from a replica");
        } else {
            tracing::error!(
                bucket = bucket.name,
                chunk = %id,
                "no replica could supply a damaged chunk"
            );
        }
    }

    /// Whether every chunk of a manifest can be read: none failed the scrub and every file is
    /// there. A missing file is repaired in the background (the read still fails).
    pub(crate) async fn chunks_readable(
        self: &Arc<Self>,
        bucket: &Bucket,
        chunks: &[(ChunkId, u64)],
    ) -> bool {
        let broken = self.scrub.bucket(bucket.id, |s| {
            !s.broken.is_empty() && chunks.iter().any(|(id, _)| s.broken.contains(id))
        });
        if broken {
            return false;
        }
        let (files, id, manifest) = (self.chunks.clone(), bucket.id, chunks.to_vec());
        let missing = tokio::task::spawn_blocking(move || files.first_missing(id, &manifest))
            .await
            .unwrap_or(None);
        let Some((chunk, size)) = missing else {
            return true;
        };
        let new = self
            .scrub
            .repairing
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert((bucket.id, chunk));
        if new {
            let (storage, bucket) = (Arc::clone(self), bucket.clone());
            tokio::spawn(async move {
                storage.check_chunk(&bucket, (&chunk, size)).await;
                storage
                    .scrub
                    .repairing
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .remove(&(bucket.id, chunk));
            });
        }
        false
    }
}
