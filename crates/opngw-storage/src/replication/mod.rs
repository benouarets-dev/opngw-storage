//! Replication within a region (opngw ADR-0139).
//!
//! The control plane gives every bucket a replica set whose first node is the primary. Writes
//! land on the primary, which pushes each changed key's complete state to the other replicas and
//! answers once a majority of ready replicas has it. Followers repair what they missed against the
//! primary (anti-entropy), hold short read leases from it, and answer single-object reads by
//! quorum while they have none. A new primary first collects promises for its epoch from a
//! majority (which fences the old one) and merges their newest keys (recovery).

mod api;
mod client;

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::sync::mpsc;
use tokio::time::Instant;
use uuid::Uuid;

pub use api::router;
pub(crate) use client::Client;
pub use client::FORWARDED;

use crate::chunk::ChunkId;
use crate::meta::{ApplyRule, Digest, KeyState, RevEntry, SettingsState, TOMBSTONE_MS};
use crate::store::{Bucket, Storage, StorageError, now_millis};

/// What this storage engine supports, for `ReplicaReport.capabilities`: `chunks` (it reads,
/// replicates and scrubs objects stored as chunks, opngw ADR-0161 §4).
pub const CAPABILITIES: &[&str] = &["chunks"];

/// How long a read lease lasts.
pub const LEASE: Duration = Duration::from_secs(6);
/// Safety margin the primary adds to the leases it grants (clock rates differ slightly).
const MARGIN: Duration = Duration::from_secs(1);
/// How often followers renew their leases.
const LEASE_EVERY: Duration = Duration::from_secs(2);
/// How often a follower in sync compares a bucket with the primary.
const REPAIR_EVERY: Duration = Duration::from_secs(30);
/// How soon a follower out of sync tries again.
const REPAIR_RETRY: Duration = Duration::from_secs(3);
/// Keys per page of a key list.
const PAGE: u32 = 1000;
/// Keys fetched per call during repair.
const FETCH_BATCH: usize = 100;
/// Timeout of small calls.
const CALL: Duration = Duration::from_secs(10);
/// Timeout of a push, before the time its blobs take.
const PUSH_BASE: Duration = Duration::from_secs(10);
/// Bytes per second a push is given for its blobs.
const PUSH_RATE: u64 = 50_000_000;

/// The storage nodes of the region and this node's place among them.
#[derive(Clone, PartialEq, Eq)]
pub struct Cluster {
    /// This node's id.
    pub node: Uuid,
    /// The region's replication secret (signs calls between nodes).
    pub secret: Vec<u8>,
    /// Every storage node of the region, this one included.
    pub peers: Vec<Peer>,
}

impl std::fmt::Debug for Cluster {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Cluster")
            .field("node", &self.node)
            .field("peers", &self.peers)
            .finish_non_exhaustive()
    }
}

impl Cluster {
    fn peer(&self, id: Uuid) -> Option<&Peer> {
        self.peers.iter().find(|p| p.id == id)
    }
}

/// A storage node and its private addresses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Peer {
    /// Node id.
    pub id: Uuid,
    /// Base URL of its S3 endpoint, e.g. `http://10.0.0.5:9000`.
    pub s3: String,
    /// Base URL of its replication endpoint, e.g. `http://10.0.0.5:9001`.
    pub replication: String,
}

/// Where a bucket is kept.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Placement {
    /// Increases whenever the primary changes.
    pub epoch: u64,
    /// The replica set; the first one is the primary.
    pub replicas: Vec<Replica>,
}

/// A member of a replica set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Replica {
    /// Node id.
    pub node: Uuid,
    /// Whether it holds the bucket's data (a replacement is not ready while it fills).
    pub ready: bool,
}

impl Placement {
    /// The primary.
    #[must_use]
    pub fn primary(&self) -> Option<Uuid> {
        self.replicas.first().map(|r| r.node)
    }

    /// Replicas a write or recovery needs: a majority of the ready replicas (a replacement that
    /// still fills does not change it).
    #[must_use]
    pub fn quorum(&self) -> usize {
        self.replicas.iter().filter(|r| r.ready).count() / 2 + 1
    }

    fn contains(&self, node: Uuid) -> bool {
        self.replicas.iter().any(|r| r.node == node)
    }

    fn is_ready(&self, node: Uuid) -> bool {
        self.replicas.iter().any(|r| r.node == node && r.ready)
    }

    fn others(&self, node: Uuid) -> impl Iterator<Item = &Replica> {
        self.replicas.iter().filter(move |r| r.node != node)
    }

    fn epoch(&self) -> i64 {
        i64::try_from(self.epoch).unwrap_or(i64::MAX)
    }
}

/// Replication health of a bucket on this node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BucketHealth {
    /// Bucket name.
    pub bucket: String,
    /// Placement epoch.
    pub epoch: u64,
    /// Whether this node is the primary.
    pub primary: bool,
    /// Primary: whether it serves (recovered and in contact with a majority). Follower: whether
    /// it holds a read lease (it is in sync).
    pub active: bool,
    /// Primary only: the other replicas.
    pub replicas: Vec<ReplicaHealth>,
    /// Chunks the scrub copied again from a replica since the process started.
    pub scrub_repaired: u64,
    /// Chunks the scrub found damaged and no replica could supply since the process started.
    pub scrub_failed: u64,
    /// Bytes the bucket's chunks and blobs take on this node ([`Storage::stored_bytes`]); only
    /// [`Storage::replica_report`] fills it, [`Storage::replication_health`] leaves it 0.
    pub stored_bytes: u64,
}

/// A follower as its primary sees it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplicaHealth {
    /// Node id.
    pub node: Uuid,
    /// Whether it is in sync (has every acknowledged write).
    pub in_sync: bool,
    /// Milliseconds since it last asked for a lease.
    pub last_contact_ms: Option<u64>,
}

/// Keys and settings a request changed.
#[derive(Debug, Default)]
pub(crate) struct Changes {
    keys: BTreeSet<(String, String)>,
    settings: BTreeSet<String>,
}

impl Changes {
    pub(crate) fn is_empty(&self) -> bool {
        self.keys.is_empty() && self.settings.is_empty()
    }
}

tokio::task_local! {
    static CHANGES: RefCell<Changes>;
}

/// Records that `key` changed (no-op outside [`collect`]).
pub(crate) fn note_key(bucket: &str, key: &str) {
    let _ = CHANGES.try_with(|c| {
        c.borrow_mut()
            .keys
            .insert((bucket.to_owned(), key.to_owned()));
    });
}

/// Records that a bucket's settings changed.
pub(crate) fn note_settings(bucket: &str) {
    let _ = CHANGES.try_with(|c| {
        c.borrow_mut().settings.insert(bucket.to_owned());
    });
}

/// Runs `work` and returns what it changed.
pub(crate) async fn collect<F: Future>(work: F) -> (F::Output, Changes) {
    CHANGES
        .scope(RefCell::default(), async {
            let out = work.await;
            (out, CHANGES.with(RefCell::take))
        })
        .await
}

/// Where a request is served.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Route {
    /// Here.
    Local,
    /// By the primary; for a read of a single object a failed forward falls back to a quorum
    /// read here.
    Forward { url: String, quorum: bool },
    /// Here, if a quorum of replicas confirms this node has the newest revision.
    QuorumRead,
    /// Nowhere right now.
    Unavailable,
}

#[derive(Debug)]
struct Config {
    cluster: Cluster,
    placements: HashMap<String, Placement>,
}

#[derive(Debug, Default)]
struct PrimaryState {
    /// Followers in sync, by (node, bucket).
    fresh: HashSet<(Uuid, String)>,
    /// Failed pushes per follower and bucket (repair passes carry it as a token).
    failures: HashMap<(Uuid, String), u64>,
    /// When the leases granted end.
    leases: HashMap<(Uuid, String), Instant>,
    /// When followers last asked for a lease.
    contact: HashMap<(Uuid, String), Instant>,
    /// Buckets recovered for an epoch, and from when they may serve.
    recovered: HashMap<String, (u64, Instant)>,
}

#[derive(Debug, Default)]
struct FollowerState {
    /// Read leases by bucket: epoch and end.
    leases: HashMap<String, (u64, Instant)>,
    /// When to repair a bucket next.
    due: HashMap<String, Instant>,
    /// Buckets with a repair or recovery running.
    running: HashSet<String>,
}

/// Replication state of a storage node.
#[derive(Debug, Default)]
pub(crate) struct State {
    config: RwLock<Option<Arc<Config>>>,
    primary: Mutex<PrimaryState>,
    follower: Mutex<FollowerState>,
    pub(crate) client: Client,
    /// Chunk files copied from other replicas.
    fetched: AtomicU64,
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl State {
    fn config(&self) -> Option<Arc<Config>> {
        self.config
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Whether this primary serves `bucket`: recovered for the placement's epoch, past the wait
    /// after recovery, and in contact with enough ready followers for a majority.
    fn active(&self, me: Uuid, bucket: &str, placement: &Placement, now: Instant) -> bool {
        let state = lock(&self.primary);
        match state.recovered.get(bucket) {
            Some((epoch, from)) if *epoch == placement.epoch && now >= *from => {}
            _ => return false,
        }
        let needed = placement.quorum() - 1;
        needed == 0
            || placement
                .others(me)
                .filter(|r| r.ready)
                .filter(|r| {
                    state
                        .contact
                        .get(&(r.node, bucket.to_owned()))
                        .is_some_and(|t| now.saturating_duration_since(*t) < LEASE)
                })
                .count()
                >= needed
    }

    fn lease_valid(&self, bucket: &str, epoch: u64, now: Instant) -> bool {
        lock(&self.follower)
            .leases
            .get(bucket)
            .is_some_and(|(e, until)| *e == epoch && *until > now)
    }

    /// A push to `node` failed or was given up: it is out of sync. Returns when its lease ends.
    fn failed(&self, node: Uuid, bucket: &str) -> Option<Instant> {
        let mut state = lock(&self.primary);
        let key = (node, bucket.to_owned());
        state.fresh.remove(&key);
        *state.failures.entry(key.clone()).or_default() += 1;
        state.leases.get(&key).copied()
    }

    fn schedule(&self, bucket: &str, at: Instant) {
        let mut state = lock(&self.follower);
        let due = state.due.entry(bucket.to_owned()).or_insert(at);
        if at < *due {
            *due = at;
        }
    }
}

/// A push: the changed keys' states and the settings, under the primary's epoch.
#[derive(Debug, Serialize, Deserialize)]
struct Push {
    bucket_id: Uuid,
    epoch: u64,
    keys: Vec<KeyState>,
    settings: Option<SettingsState>,
}

#[derive(Debug, Serialize, Deserialize)]
struct Empty {}

#[derive(Debug, Serialize, Deserialize)]
struct DigestReply {
    epoch: u64,
    active: bool,
    seq: i64,
    settings_rev: i64,
    digest: Digest,
    token: u64,
}

#[derive(Debug, Serialize, Deserialize)]
struct RevsRequest {
    after: String,
    limit: u32,
    deleted: bool,
}

#[derive(Debug, Serialize, Deserialize)]
struct FetchRequest {
    names: Vec<String>,
    settings: bool,
}

#[derive(Debug, Serialize, Deserialize)]
struct FetchReply {
    keys: Vec<KeyState>,
    settings: Option<SettingsState>,
}

#[derive(Debug, Serialize, Deserialize)]
struct SyncedRequest {
    epoch: u64,
    token: u64,
}

#[derive(Debug, Serialize, Deserialize)]
struct SyncedReply {
    in_sync: bool,
}

#[derive(Debug, Serialize, Deserialize)]
struct PromiseRequest {
    bucket_id: Uuid,
    epoch: u64,
}

#[derive(Debug, Serialize, Deserialize)]
struct PromiseReply {
    promised: i64,
}

#[derive(Debug, Serialize, Deserialize)]
struct RevRequest {
    key: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct RevReply {
    rev: i64,
}

#[derive(Debug, Serialize, Deserialize)]
struct LeaseRequest {
    buckets: Vec<(String, u64)>,
}

#[derive(Debug, Serialize, Deserialize)]
struct LeaseReply {
    ttl_ms: u64,
    fresh: Vec<String>,
}

fn epoch_of(epoch: i64) -> u64 {
    u64::try_from(epoch).unwrap_or(0)
}

impl Storage {
    /// Joins the storage nodes of the region (`None`: serve every bucket alone, as without
    /// replication) and sets where each bucket is kept. Buckets this node no longer holds lose
    /// their data here. Call it after [`Storage::sync`].
    ///
    /// # Errors
    ///
    /// Returns metadata or I/O errors.
    pub async fn set_cluster(
        self: &Arc<Self>,
        cluster: Option<Cluster>,
        placements: HashMap<String, Placement>,
    ) -> Result<(), StorageError> {
        let mut purged = false;
        if let Some(cluster) = &cluster {
            for (bucket, placement) in &placements {
                if !placement.contains(cluster.node) && self.meta.holds_data(bucket).await? {
                    tracing::info!(bucket, "bucket moved to other nodes: removing its copy");
                    self.meta.purge(bucket).await?;
                    purged = true;
                }
            }
        }
        *self
            .replication
            .config
            .write()
            .unwrap_or_else(PoisonError::into_inner) = cluster.map(|cluster| {
            Arc::new(Config {
                cluster,
                placements,
            })
        });
        if purged {
            self.collect_garbage().await?;
        }
        Ok(())
    }

    /// This node's id in the cluster (nil without one).
    pub(crate) fn node_id(&self) -> Uuid {
        self.replication
            .config()
            .map_or_else(Uuid::nil, |c| c.cluster.node)
    }

    /// Replication health of every bucket this node holds.
    #[must_use]
    pub fn replication_health(&self) -> Vec<BucketHealth> {
        let Some(config) = self.replication.config() else {
            return Vec::new();
        };
        let me = config.cluster.node;
        let now = Instant::now();
        let mut all: Vec<BucketHealth> = config
            .placements
            .iter()
            .filter(|(_, p)| p.contains(me))
            .map(|(bucket, placement)| {
                let primary = placement.primary() == Some(me);
                let scrub = self.scrub_counters(bucket);
                if !primary {
                    return BucketHealth {
                        bucket: bucket.clone(),
                        epoch: placement.epoch,
                        primary,
                        active: self.replication.lease_valid(bucket, placement.epoch, now),
                        replicas: Vec::new(),
                        scrub_repaired: scrub.repaired,
                        scrub_failed: scrub.failed,
                        stored_bytes: 0,
                    };
                }
                let active = self.replication.active(me, bucket, placement, now);
                let state = lock(&self.replication.primary);
                let replicas = placement
                    .others(me)
                    .map(|r| {
                        let key = (r.node, bucket.clone());
                        ReplicaHealth {
                            node: r.node,
                            in_sync: state.fresh.contains(&key),
                            last_contact_ms: state.contact.get(&key).map(|t| {
                                u64::try_from(now.saturating_duration_since(*t).as_millis())
                                    .unwrap_or(u64::MAX)
                            }),
                        }
                    })
                    .collect();
                BucketHealth {
                    bucket: bucket.clone(),
                    epoch: placement.epoch,
                    primary,
                    active,
                    replicas,
                    scrub_repaired: scrub.repaired,
                    scrub_failed: scrub.failed,
                    stored_bytes: 0,
                }
            })
            .collect();
        all.sort_by(|a, b| a.bucket.cmp(&b.bucket));
        all
    }

    /// What a storage node reports per bucket (`BucketReport`): [`Storage::replication_health`]
    /// with the bytes each bucket takes on this node. Capabilities are [`CAPABILITIES`].
    pub async fn replica_report(&self) -> Vec<BucketHealth> {
        let mut all = self.replication_health();
        for health in &mut all {
            health.stored_bytes = match self.stored_bytes(&health.bucket).await {
                Ok(bytes) => bytes,
                Err(error) => {
                    tracing::warn!(bucket = health.bucket, %error, "measuring a bucket failed");
                    0
                }
            };
        }
        all
    }

    /// Copies a chunk of `bucket` from another replica in its placement over the local file
    /// (the scrub's repair, opngw ADR-0161 §3); returns whether one supplied a valid copy. The
    /// caller holds the chunk.
    pub(crate) async fn chunk_from_replicas(
        &self,
        bucket: &Bucket,
        (id, size): (&ChunkId, u64),
    ) -> bool {
        let Some(config) = self.replication.config() else {
            return false;
        };
        let Some(placement) = config.placements.get(&bucket.name) else {
            return false;
        };
        for replica in placement.others(config.cluster.node) {
            let Some(peer) = config.cluster.peer(replica.node) else {
                continue;
            };
            match self
                .fetch_chunk(&config.cluster, &peer.replication, bucket, (id, size), true)
                .await
            {
                Ok(true) => return true,
                Ok(false) => {}
                Err(error) => {
                    tracing::warn!(bucket = bucket.name, chunk = %id, error, "copying a chunk failed");
                }
            }
        }
        false
    }

    /// Where a request for `bucket` is served: `read` for reads that followers may serve,
    /// `object` for reads of a single object, `forwarded` when another node sent it.
    pub(crate) fn route(&self, bucket: &str, read: bool, object: bool, forwarded: bool) -> Route {
        let Some(config) = self.replication.config() else {
            return Route::Local;
        };
        let Some(placement) = config.placements.get(bucket) else {
            return Route::Local;
        };
        let me = config.cluster.node;
        let now = Instant::now();
        let primary = placement.primary().and_then(|p| config.cluster.peer(p));
        let forward = |quorum: bool| match primary {
            Some(peer) if !forwarded && peer.id != me => Route::Forward {
                url: peer.s3.clone(),
                quorum,
            },
            _ if quorum => Route::QuorumRead,
            _ => Route::Unavailable,
        };
        if placement.primary() == Some(me) {
            if self.replication.active(me, bucket, placement, now) {
                Route::Local
            } else if read && object {
                Route::QuorumRead
            } else {
                Route::Unavailable
            }
        } else if placement.contains(me) {
            if read && self.replication.lease_valid(bucket, placement.epoch, now) {
                Route::Local
            } else {
                forward(read && object && placement.is_ready(me))
            }
        } else {
            forward(false)
        }
    }

    /// Whether this replica may answer a read of `key`: a majority of ready replicas answered
    /// and none has a newer revision.
    pub(crate) async fn quorum_read(&self, bucket: &str, key: &str) -> bool {
        let Some(config) = self.replication.config() else {
            return true;
        };
        let Some(placement) = config.placements.get(bucket) else {
            return true;
        };
        let me = config.cluster.node;
        if !placement.is_ready(me) {
            return false;
        }
        let Ok(local) = self.meta.rev(bucket, key).await else {
            return false;
        };
        let path = format!("/v1/buckets/{bucket}/rev");
        let body = RevRequest {
            key: key.to_owned(),
        };
        let calls = placement
            .others(me)
            .filter(|r| r.ready)
            .filter_map(|r| config.cluster.peer(r.node))
            .map(|peer| {
                self.replication.client.call::<RevReply>(
                    &config.cluster,
                    &peer.replication,
                    &path,
                    Some(&body),
                    Duration::from_secs(2),
                )
            });
        let replies = futures_join_all(calls).await;
        let mut answered = 1;
        for reply in replies.into_iter().flatten() {
            if reply.rev > local {
                return false;
            }
            answered += 1;
        }
        answered >= placement.quorum()
    }

    /// Replicates what a request changed to the buckets' other replicas; an error means the
    /// write did not reach a quorum (it stays applied here).
    pub(crate) async fn replicate(self: &Arc<Self>, changes: Changes) -> Result<(), String> {
        let Some(config) = self.replication.config() else {
            return Ok(());
        };
        let mut by_bucket: BTreeMap<String, (Vec<String>, bool)> = BTreeMap::new();
        for (bucket, key) in changes.keys {
            by_bucket.entry(bucket).or_default().0.push(key);
        }
        for bucket in changes.settings {
            by_bucket.entry(bucket).or_default().1 = true;
        }
        for (bucket, (keys, settings)) in by_bucket {
            let Some(placement) = config.placements.get(&bucket) else {
                continue;
            };
            let Some(info) = self.bucket(&bucket) else {
                continue;
            };
            if placement.primary() != Some(config.cluster.node) || placement.replicas.len() < 2 {
                continue;
            }
            let mut states = Vec::with_capacity(keys.len());
            for key in &keys {
                states.push(
                    self.meta
                        .key_state(&bucket, key)
                        .await
                        .map_err(|e| e.to_string())?,
                );
            }
            let settings = if settings {
                Some(
                    self.meta
                        .settings_state(&bucket)
                        .await
                        .map_err(|e| e.to_string())?,
                )
            } else {
                None
            };
            let push = Push {
                bucket_id: info.id,
                epoch: placement.epoch,
                keys: states,
                settings,
            };
            self.push_all(&config, &bucket, placement, push).await?;
        }
        Ok(())
    }

    #[allow(clippy::too_many_lines)]
    async fn push_all(
        self: &Arc<Self>,
        config: &Arc<Config>,
        bucket: &str,
        placement: &Placement,
        push: Push,
    ) -> Result<(), String> {
        let me = config.cluster.node;
        // Followers copy at most every blob and chunk of the pushed keys.
        let bytes: u64 = push
            .keys
            .iter()
            .map(|k| {
                let blobs: u64 = k.blobs().unwrap_or_default().iter().map(|b| b.1).sum();
                let chunks: u64 = k.chunks().unwrap_or_default().iter().map(|c| c.1).sum();
                blobs + chunks
            })
            .sum();
        let deadline =
            Instant::now() + PUSH_BASE + Duration::from_millis(bytes / (PUSH_RATE / 1000));
        let push = Arc::new(push);
        let followers: Vec<Replica> = placement.others(me).copied().collect();
        // Followers in sync may hold leases: the write waits for them (or for their leases).
        let mut pending: HashSet<Uuid> = {
            let state = lock(&self.replication.primary);
            followers
                .iter()
                .filter(|r| state.fresh.contains(&(r.node, bucket.to_owned())))
                .map(|r| r.node)
                .collect()
        };
        let (tx, mut rx) = mpsc::channel(followers.len().max(1));
        for replica in &followers {
            let Some(peer) = config.cluster.peer(replica.node).cloned() else {
                continue;
            };
            let storage = Arc::clone(self);
            let config = Arc::clone(config);
            let push = Arc::clone(&push);
            let bucket = bucket.to_owned();
            let tx = tx.clone();
            let node = replica.node;
            tokio::spawn(async move {
                let timeout = deadline.saturating_duration_since(Instant::now()) + CALL;
                let result = storage
                    .replication
                    .client
                    .call::<Empty>(
                        &config.cluster,
                        &peer.replication,
                        &format!("/v1/buckets/{bucket}/push"),
                        Some(push.as_ref()),
                        timeout,
                    )
                    .await;
                let lease = match &result {
                    Ok(_) => None,
                    Err(error) => {
                        tracing::warn!(bucket, %node, error, "push to a replica failed");
                        storage.replication.failed(node, &bucket)
                    }
                };
                let _ = tx.send((node, result.is_ok(), lease)).await;
            });
        }
        drop(tx);
        let quorum = placement.quorum();
        let mut acks = 1;
        let mut succeeded = HashSet::new();
        let mut wait_until = Instant::now();
        loop {
            if acks >= quorum && pending.is_empty() {
                break;
            }
            tokio::select! {
                message = rx.recv() => match message {
                    Some((node, ok, lease)) => {
                        pending.remove(&node);
                        if ok {
                            succeeded.insert(node);
                            if placement.is_ready(node) {
                                acks += 1;
                            }
                        } else if let Some(lease) = lease {
                            wait_until = wait_until.max(lease);
                        }
                    }
                    None => break,
                },
                () = tokio::time::sleep_until(deadline) => break,
            }
        }
        // A follower that did not confirm must not serve reads without this write: it stops
        // getting leases, and the write waits until the one it may hold has ended.
        let now = Instant::now();
        for replica in &followers {
            if succeeded.contains(&replica.node) {
                continue;
            }
            let key = (replica.node, bucket.to_owned());
            let leased = lock(&self.replication.primary)
                .leases
                .get(&key)
                .is_some_and(|until| *until > now);
            if (pending.contains(&replica.node) || leased)
                && let Some(lease) = self.replication.failed(replica.node, bucket)
            {
                wait_until = wait_until.max(lease);
            }
        }
        tokio::time::sleep_until(wait_until).await;
        if acks >= quorum {
            Ok(())
        } else {
            Err(format!(
                "the write reached {acks} of {quorum} replicas needed"
            ))
        }
    }

    /// Copies a chunk file of `bucket` from the node at `source` (as stored, encrypted), checks
    /// every frame and the chunk id, and stores it; `replace` replaces a file already there (the
    /// scrub's repair). Returns `false` when `source` does not have it. The caller holds `id`.
    pub(crate) async fn fetch_chunk(
        &self,
        cluster: &Cluster,
        source: &str,
        bucket: &Bucket,
        (id, size): (&ChunkId, u64),
        replace: bool,
    ) -> Result<bool, String> {
        let timeout = CALL + Duration::from_millis(size / (PUSH_RATE / 1000));
        let Some(sealed) = self
            .replication
            .client
            .chunk(cluster, source, &bucket.name, id, timeout)
            .await?
        else {
            return Ok(false);
        };
        self.chunks
            .import(
                bucket.id,
                (&bucket.key, &bucket.chunk_key),
                (id, size),
                &sealed,
                replace,
            )
            .await
            .map_err(|e| format!("chunk {id} from {source}: {e}"))?;
        self.replication.fetched.fetch_add(1, Ordering::Relaxed);
        Ok(true)
    }

    /// Chunk files copied from other replicas since the process started (only chunks a node
    /// lacked are copied, opngw ADR-0161 §4).
    #[must_use]
    pub fn chunks_fetched(&self) -> u64 {
        self.replication.fetched.load(Ordering::Relaxed)
    }

    /// Applies a key's state from another replica, copying the blobs and chunks this node lacks
    /// from `source` first (chunks it has are not copied again).
    async fn apply_remote(
        self: &Arc<Self>,
        cluster: &Cluster,
        source: &str,
        bucket: &Bucket,
        state: &KeyState,
        rule: ApplyRule,
    ) -> Result<(), String> {
        let local = self
            .meta
            .rev(&bucket.name, &state.name)
            .await
            .map_err(|e| e.to_string())?;
        if !rule.applies(local, state.rev) {
            return Ok(());
        }
        let mut fetched = Vec::new();
        let mut holds = Vec::new();
        let chunks = state.chunks().map_err(|e| e.to_string())?;
        // Held before the files are looked for, until the state refers to them: collection
        // either removed a file before (and it is copied) or leaves it alone.
        let _held = self
            .chunks
            .hold(bucket.id, chunks.iter().map(|(id, _)| *id));
        let result = async {
            if !chunks.is_empty() {
                // The shard (and its directory) exists before chunk files go there.
                self.meta
                    .prepare(&bucket.name)
                    .await
                    .map_err(|e| e.to_string())?;
            }
            for (id, size) in &chunks {
                if self.chunks.exists(bucket.id, id).await {
                    continue;
                }
                if !self
                    .fetch_chunk(cluster, source, bucket, (id, *size), false)
                    .await?
                {
                    return Err(format!("chunk {id} is not available from {source}"));
                }
            }
            for (id, size) in state.blobs().map_err(|e| e.to_string())? {
                if self.blobs.exists(id).await {
                    continue;
                }
                holds.push(self.hold(id));
                let (tx, rx) = mpsc::channel(16);
                let (copied, imported) = tokio::join!(
                    self.replication
                        .client
                        .blob(cluster, source, &bucket.name, id, tx),
                    self.blobs.import(&bucket.key, id, size, rx)
                );
                copied?;
                imported.map_err(|e| format!("blob {id}: {e}"))?;
                fetched.push(id);
            }
            self.meta
                .apply_key(&bucket.name, state, rule)
                .await
                .map_err(|e| e.to_string())
        }
        .await;
        match result {
            Ok(Some(released)) => {
                self.release(released).await;
                Ok(())
            }
            Ok(None) => {
                self.release(fetched).await;
                Ok(())
            }
            Err(error) => {
                self.release(fetched).await;
                Err(error)
            }
        }
    }

    /// Keeps replication going: leases, recovery, repair and tombstone pruning. Runs until the
    /// process ends; storage nodes spawn it once.
    pub async fn run_replication(self: Arc<Self>) {
        self.start_split();
        self.start_scrub();
        let leases = {
            let storage = Arc::clone(&self);
            async move {
                loop {
                    storage.lease_round().await;
                    tokio::time::sleep(LEASE_EVERY).await;
                }
            }
        };
        let work = {
            let storage = Arc::clone(&self);
            async move {
                let mut pruned = Instant::now();
                loop {
                    storage.work_round();
                    if pruned.elapsed() > Duration::from_secs(3600) {
                        pruned = Instant::now();
                        if let Err(error) = storage
                            .meta
                            .prune_tombstones(now_millis() - TOMBSTONE_MS)
                            .await
                        {
                            tracing::warn!(%error, "pruning tombstones failed");
                        }
                    }
                    tokio::time::sleep(Duration::from_secs(1)).await;
                }
            }
        };
        tokio::join!(leases, work);
    }

    /// Asks each primary for leases on the buckets this node follows.
    async fn lease_round(self: &Arc<Self>) {
        let Some(config) = self.replication.config() else {
            return;
        };
        let me = config.cluster.node;
        let mut by_primary: BTreeMap<Uuid, Vec<(String, u64)>> = BTreeMap::new();
        for (bucket, placement) in &config.placements {
            if let Some(primary) = placement.primary()
                && primary != me
                && placement.contains(me)
            {
                by_primary
                    .entry(primary)
                    .or_default()
                    .push((bucket.clone(), placement.epoch));
            }
        }
        let calls = by_primary.into_iter().filter_map(|(primary, buckets)| {
            let peer = config.cluster.peer(primary)?.clone();
            let config = Arc::clone(&config);
            let storage = Arc::clone(self);
            Some(async move {
                let start = Instant::now();
                let request = LeaseRequest {
                    buckets: buckets.clone(),
                };
                let reply = storage
                    .replication
                    .client
                    .call::<LeaseReply>(
                        &config.cluster,
                        &peer.replication,
                        "/v1/lease",
                        Some(&request),
                        LEASE_EVERY,
                    )
                    .await;
                let Ok(reply) = reply else {
                    return;
                };
                let fresh: HashSet<String> = reply.fresh.into_iter().collect();
                let until = start + Duration::from_millis(reply.ttl_ms).min(LEASE);
                let mut out_of_sync = Vec::new();
                {
                    let mut state = lock(&storage.replication.follower);
                    for (bucket, epoch) in buckets {
                        if fresh.contains(&bucket) {
                            state.leases.insert(bucket, (epoch, until));
                        } else {
                            state.leases.remove(&bucket);
                            out_of_sync.push(bucket);
                        }
                    }
                }
                for bucket in out_of_sync {
                    storage
                        .replication
                        .schedule(&bucket, Instant::now() + REPAIR_RETRY);
                }
            })
        });
        futures_join_all(calls).await;
    }

    /// Starts due recoveries and repairs (each bucket at most once at a time).
    fn work_round(self: &Arc<Self>) {
        let Some(config) = self.replication.config() else {
            return;
        };
        let me = config.cluster.node;
        let now = Instant::now();
        for (bucket, placement) in &config.placements {
            if !placement.contains(me) {
                continue;
            }
            let primary = placement.primary() == Some(me);
            if primary {
                let recovered = lock(&self.replication.primary)
                    .recovered
                    .get(bucket)
                    .is_some_and(|(epoch, _)| *epoch == placement.epoch);
                if recovered {
                    continue;
                }
            } else {
                let mut state = lock(&self.replication.follower);
                let due = *state.due.entry(bucket.clone()).or_insert(now);
                if due > now {
                    continue;
                }
            }
            if !lock(&self.replication.follower)
                .running
                .insert(bucket.clone())
            {
                continue;
            }
            let storage = Arc::clone(self);
            let config = Arc::clone(&config);
            let bucket = bucket.clone();
            let placement = placement.clone();
            tokio::spawn(async move {
                let result = if primary {
                    storage.recover(&config, &bucket, &placement).await
                } else {
                    storage.repair(&config, &bucket, &placement).await
                };
                lock(&storage.replication.follower).running.remove(&bucket);
                match result {
                    Ok(next) => {
                        if !primary {
                            lock(&storage.replication.follower)
                                .due
                                .insert(bucket, Instant::now() + next);
                        }
                    }
                    Err(error) => {
                        tracing::info!(bucket, error, primary, "replication not settled yet");
                        if !primary {
                            lock(&storage.replication.follower)
                                .due
                                .insert(bucket, Instant::now() + REPAIR_RETRY);
                        }
                    }
                }
            });
        }
    }

    /// Recovery of a new primary: promises from a majority, then their newest keys. Returns
    /// nothing useful on success (the bucket is marked recovered).
    async fn recover(
        self: &Arc<Self>,
        config: &Config,
        bucket: &str,
        placement: &Placement,
    ) -> Result<Duration, String> {
        let me = config.cluster.node;
        let epoch = placement.epoch();
        let info = self.bucket(bucket).ok_or("bucket not known yet")?;
        let counters = self
            .meta
            .counters(bucket)
            .await
            .map_err(|e| e.to_string())?;
        let wait = if placement.replicas.len() > 1 {
            LEASE + MARGIN
        } else {
            Duration::ZERO
        };
        if counters.recovered == epoch {
            // Recovered before a restart; leases of an older primary have ended by now, but the
            // followers' contacts have to come in again.
            lock(&self.replication.primary)
                .recovered
                .insert(bucket.to_owned(), (placement.epoch, Instant::now() + wait));
            return Ok(Duration::ZERO);
        }
        let promised = self
            .meta
            .promise(bucket, epoch)
            .await
            .map_err(|e| e.to_string())?;
        if promised > epoch {
            return Err(format!("epoch {promised} was promised to a newer primary"));
        }
        let path = format!("/v1/buckets/{bucket}/promise");
        let request = PromiseRequest {
            bucket_id: info.id,
            epoch: placement.epoch,
        };
        let others: Vec<(Replica, Peer)> = placement
            .others(me)
            .filter_map(|r| Some((*r, config.cluster.peer(r.node)?.clone())))
            .collect();
        let replies = futures_join_all(others.iter().map(|(_, peer)| {
            self.replication.client.call::<PromiseReply>(
                &config.cluster,
                &peer.replication,
                &path,
                Some(&request),
                CALL,
            )
        }))
        .await;
        let mut sources = Vec::new();
        for ((replica, peer), reply) in others.iter().zip(replies) {
            match reply {
                Ok(reply) if reply.promised > epoch => {
                    return Err(format!("{} promised a newer epoch", replica.node));
                }
                Ok(_) if replica.ready => sources.push(peer.clone()),
                Ok(_) => {}
                Err(error) => tracing::info!(bucket, node = %replica.node, error, "no promise"),
            }
        }
        if sources.len() + usize::from(placement.is_ready(me)) < placement.quorum() {
            return Err(format!(
                "{} of {} replicas promised",
                sources.len() + 1,
                placement.quorum()
            ));
        }
        for peer in &sources {
            self.merge_from(config, &info, peer).await?;
        }
        self.meta
            .finish_recovery(bucket, epoch)
            .await
            .map_err(|e| e.to_string())?;
        tracing::info!(bucket, epoch, "recovered as primary");
        lock(&self.replication.primary)
            .recovered
            .insert(bucket.to_owned(), (placement.epoch, Instant::now() + wait));
        Ok(Duration::ZERO)
    }

    /// Takes every key (and the settings) where `peer` has a newer revision.
    async fn merge_from(
        self: &Arc<Self>,
        config: &Config,
        bucket: &Bucket,
        peer: &Peer,
    ) -> Result<(), String> {
        let name = &bucket.name;
        let mut after = String::new();
        loop {
            let page: Vec<RevEntry> = self
                .replication
                .client
                .call(
                    &config.cluster,
                    &peer.replication,
                    &format!("/v1/buckets/{name}/revs"),
                    Some(&RevsRequest {
                        after: after.clone(),
                        limit: PAGE,
                        deleted: true,
                    }),
                    CALL,
                )
                .await?;
            let mut newer = Vec::new();
            for entry in &page {
                let local = self
                    .meta
                    .rev(name, &entry.name)
                    .await
                    .map_err(|e| e.to_string())?;
                if entry.rev > local {
                    newer.push(entry.name.clone());
                }
            }
            self.fetch_apply(config, bucket, peer, newer, false, ApplyRule::Newer)
                .await?;
            match page.last() {
                Some(last) if page.len() == PAGE as usize => after.clone_from(&last.name),
                _ => break,
            }
        }
        let theirs: DigestReply = self
            .replication
            .client
            .call(
                &config.cluster,
                &peer.replication,
                &format!("/v1/buckets/{name}/digest"),
                None::<&Empty>,
                CALL,
            )
            .await?;
        let ours = self.meta.counters(name).await.map_err(|e| e.to_string())?;
        if theirs.settings_rev > ours.settings_rev {
            self.fetch_apply(config, bucket, peer, Vec::new(), true, ApplyRule::Newer)
                .await?;
        }
        Ok(())
    }

    /// Fetches keys (and the settings) from `peer` in batches and applies them.
    async fn fetch_apply(
        self: &Arc<Self>,
        config: &Config,
        bucket: &Bucket,
        peer: &Peer,
        names: Vec<String>,
        settings: bool,
        rule: ApplyRule,
    ) -> Result<(), String> {
        let path = format!("/v1/buckets/{}/fetch", bucket.name);
        let mut batches: Vec<Vec<String>> =
            names.chunks(FETCH_BATCH).map(<[String]>::to_vec).collect();
        if settings && batches.is_empty() {
            batches.push(Vec::new());
        }
        for (index, batch) in batches.into_iter().enumerate() {
            let reply: FetchReply = self
                .replication
                .client
                .call(
                    &config.cluster,
                    &peer.replication,
                    &path,
                    Some(&FetchRequest {
                        names: batch,
                        settings: settings && index == 0,
                    }),
                    CALL,
                )
                .await?;
            for state in &reply.keys {
                self.apply_remote(&config.cluster, &peer.replication, bucket, state, rule)
                    .await?;
            }
            if let Some(state) = &reply.settings {
                self.meta
                    .apply_settings(&bucket.name, state, rule)
                    .await
                    .map_err(|e| e.to_string())?;
            }
        }
        Ok(())
    }

    /// A repair pass of a follower against the primary; returns when to repair next.
    #[allow(clippy::too_many_lines)]
    async fn repair(
        self: &Arc<Self>,
        config: &Config,
        name: &str,
        placement: &Placement,
    ) -> Result<Duration, String> {
        let bucket = self.bucket(name).ok_or("bucket not known yet")?;
        let primary = placement
            .primary()
            .and_then(|p| config.cluster.peer(p))
            .ok_or("primary unknown")?
            .clone();
        let theirs: DigestReply = self
            .replication
            .client
            .call(
                &config.cluster,
                &primary.replication,
                &format!("/v1/buckets/{name}/digest"),
                None::<&Empty>,
                CALL,
            )
            .await?;
        if theirs.epoch != placement.epoch || !theirs.active {
            return Err("the primary does not serve yet".to_owned());
        }
        let ours = self.meta.digest(name).await.map_err(|e| e.to_string())?;
        if ours != theirs.digest {
            let rule = ApplyRule::Authoritative {
                snapshot: theirs.seq,
            };
            let mut after = String::new();
            loop {
                let page: Vec<RevEntry> = self
                    .replication
                    .client
                    .call(
                        &config.cluster,
                        &primary.replication,
                        &format!("/v1/buckets/{name}/revs"),
                        Some(&RevsRequest {
                            after: after.clone(),
                            limit: PAGE,
                            deleted: false,
                        }),
                        CALL,
                    )
                    .await?;
                let last = page.len() < PAGE as usize;
                let until = if last {
                    None
                } else {
                    page.last().map(|e| e.name.clone())
                };
                let local = self
                    .meta
                    .revs_between(name, &after, until.as_deref())
                    .await
                    .map_err(|e| e.to_string())?;
                let theirs_revs: HashMap<&str, i64> =
                    page.iter().map(|e| (e.name.as_str(), e.rev)).collect();
                let ours_revs: HashMap<&str, i64> =
                    local.iter().map(|e| (e.name.as_str(), e.rev)).collect();
                let differing: Vec<String> = page
                    .iter()
                    .filter(|e| ours_revs.get(e.name.as_str()) != Some(&e.rev))
                    .map(|e| e.name.clone())
                    .collect();
                for entry in local
                    .iter()
                    .filter(|e| !theirs_revs.contains_key(e.name.as_str()))
                {
                    let released = self
                        .meta
                        .drop_key(name, &entry.name, theirs.seq)
                        .await
                        .map_err(|e| e.to_string())?;
                    self.release(released).await;
                }
                self.fetch_apply(config, &bucket, &primary, differing, false, rule)
                    .await?;
                match until {
                    Some(until) => after = until,
                    None => break,
                }
            }
            let counters = self.meta.counters(name).await.map_err(|e| e.to_string())?;
            if counters.settings_rev != theirs.settings_rev {
                self.fetch_apply(config, &bucket, &primary, Vec::new(), true, rule)
                    .await?;
            }
        }
        let reply: SyncedReply = self
            .replication
            .client
            .call(
                &config.cluster,
                &primary.replication,
                &format!("/v1/buckets/{name}/synced"),
                Some(&SyncedRequest {
                    epoch: placement.epoch,
                    token: theirs.token,
                }),
                CALL,
            )
            .await?;
        Ok(if reply.in_sync {
            REPAIR_EVERY
        } else {
            REPAIR_RETRY
        })
    }
}

/// Awaits all futures concurrently, keeping their order.
async fn futures_join_all<F: Future>(futures: impl IntoIterator<Item = F>) -> Vec<F::Output> {
    let futures: Vec<_> = futures.into_iter().map(Box::pin).collect();
    let mut outputs: Vec<Option<F::Output>> = futures.iter().map(|_| None).collect();
    let mut pending: Vec<(usize, std::pin::Pin<Box<F>>)> =
        futures.into_iter().enumerate().collect();
    std::future::poll_fn(|cx| {
        pending.retain_mut(|(index, future)| match future.as_mut().poll(cx) {
            std::task::Poll::Ready(output) => {
                outputs[*index] = Some(output);
                false
            }
            std::task::Poll::Pending => true,
        });
        if pending.is_empty() {
            std::task::Poll::Ready(())
        } else {
            std::task::Poll::Pending
        }
    })
    .await;
    outputs.into_iter().flatten().collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn placement(nodes: &[(u128, bool)]) -> Placement {
        Placement {
            epoch: 1,
            replicas: nodes
                .iter()
                .map(|(n, ready)| Replica {
                    node: Uuid::from_u128(*n),
                    ready: *ready,
                })
                .collect(),
        }
    }

    #[test]
    fn quorums() {
        assert_eq!(placement(&[(1, true)]).quorum(), 1);
        assert_eq!(placement(&[(1, true), (2, true)]).quorum(), 2);
        assert_eq!(placement(&[(1, true), (2, true), (3, false)]).quorum(), 2);
        assert_eq!(placement(&[(1, true); 5]).quorum(), 3);
    }

    #[tokio::test]
    async fn changes_are_collected_per_task() {
        let ((), changes) = collect(async {
            note_key("b", "k");
            note_settings("b");
        })
        .await;
        assert!(!changes.is_empty());
        assert_eq!(changes.keys.len(), 1);
        // Outside a collection nothing is recorded (and nothing fails).
        note_key("b", "k");
    }
}
