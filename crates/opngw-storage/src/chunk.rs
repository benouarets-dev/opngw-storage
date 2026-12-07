//! Content-addressed chunks within a bucket (opngw ADR-0161 §2). Object data is cut with
//! `FastCDC` (the 2020 algorithm; [`MIN`], [`AVG`], [`MAX`]) as it streams in. A chunk's id is
//! HMAC-SHA-256 over its plaintext under the bucket's chunk id key, so equal data in one bucket is
//! stored once and equal data in two buckets gets different ids.
//!
//! A chunk file is `buckets/<bucket id>/chunks/<2 hex>/<id>`: the magic `OPNGWC1\0`, then the
//! plaintext in the frames of [`crate::blob`] (64 KiB, AES-256-GCM, the index as nonce, a flag on
//! the last frame) under a key derived with HKDF from the bucket's data key and the chunk id. It
//! is written to `tmp/` and renamed into place, unless a file with that id is already there.
//!
//! Writes hold the ids of the chunks they produced ([`Held`]) until their metadata is committed,
//! so garbage collection never removes a chunk a write is about to refer to.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::SystemTime;

use bytes::Bytes;
use md5::Digest as _;
use ring::{aead, digest, hmac};
use tokio::fs::{self, File};
use tokio::io::AsyncWriteExt as _;
use tokio::sync::mpsc;
use uuid::Uuid;

use crate::blob::{self, DataKey};

/// Smallest chunk but an object's last (256 KiB).
pub const MIN: usize = 256 * 1024;
/// Average chunk size `FastCDC` aims for (1 MiB).
pub const AVG: usize = 1024 * 1024;
/// Largest chunk (4 MiB).
pub const MAX: usize = 4 * 1024 * 1024;

const MAGIC: &[u8; 8] = b"OPNGWC1\0";

/// A chunk's id: HMAC-SHA-256 over its plaintext under the bucket's chunk id key, written as 64
/// lowercase hex digits.
#[derive(
    Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize,
)]
#[serde(try_from = "String", into = "String")]
pub struct ChunkId(pub [u8; 32]);

impl ChunkId {
    /// The id of `data` under a bucket's chunk id key.
    #[must_use]
    pub fn of(key: &hmac::Key, data: &[u8]) -> Self {
        let tag = hmac::sign(key, data);
        Self(tag.as_ref().try_into().unwrap_or([0; 32]))
    }

    /// The HMAC key for chunk ids of a bucket.
    #[must_use]
    pub fn key(chunk_key: &[u8; 32]) -> hmac::Key {
        hmac::Key::new(hmac::HMAC_SHA256, chunk_key)
    }
}

impl std::fmt::Display for ChunkId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&crate::hex(&self.0))
    }
}

impl std::fmt::Debug for ChunkId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "ChunkId({self})")
    }
}

impl std::str::FromStr for ChunkId {
    type Err = &'static str;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        if text.len() != 64 || text.bytes().any(|b| b.is_ascii_uppercase()) {
            return Err("a chunk id is 64 lowercase hex digits");
        }
        crate::unhex(text)
            .and_then(|bytes| bytes.try_into().ok())
            .map(Self)
            .ok_or("a chunk id is 64 lowercase hex digits")
    }
}

impl TryFrom<String> for ChunkId {
    type Error = &'static str;

    fn try_from(text: String) -> Result<Self, Self::Error> {
        text.parse()
    }
}

impl From<ChunkId> for String {
    fn from(id: ChunkId) -> Self {
        id.to_string()
    }
}

/// Chunk ids held by writes in flight, per bucket, with how many writes hold each.
type Pending = Arc<Mutex<HashMap<(Uuid, ChunkId), usize>>>;

/// A chunk file on disk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChunkFile {
    /// Its id.
    pub id: ChunkId,
    /// Bytes on disk.
    pub len: u64,
    /// Last modification.
    pub modified: SystemTime,
}

/// The chunk files of a node's buckets.
#[derive(Debug, Clone)]
pub struct Chunks {
    /// The data directory (`tmp/` is the blobs').
    root: PathBuf,
    pending: Pending,
}

impl Chunks {
    /// The chunks under the data directory `root` (whose `tmp/` must exist).
    #[must_use]
    pub fn new(root: &Path) -> Self {
        Self {
            root: root.to_owned(),
            pending: Pending::default(),
        }
    }

    fn dir(&self, bucket: Uuid) -> PathBuf {
        self.root
            .join("buckets")
            .join(bucket.to_string())
            .join("chunks")
    }

    fn path(&self, bucket: Uuid, id: &ChunkId) -> PathBuf {
        let name = id.to_string();
        self.dir(bucket).join(&name[..2]).join(name)
    }

    /// Holds chunk ids from garbage collection until the returned guard is dropped.
    #[must_use]
    pub fn hold(&self, bucket: Uuid, ids: impl IntoIterator<Item = ChunkId>) -> Held {
        let mut held = Held {
            pending: Arc::clone(&self.pending),
            bucket,
            ids: Vec::new(),
        };
        for id in ids {
            held.add(id);
        }
        held
    }

    /// Starts writing an object's data as chunks of `bucket` (data key `key`, chunk id key
    /// `chunk_key`).
    #[must_use]
    pub fn writer(&self, bucket: Uuid, key: &DataKey, chunk_key: &[u8; 32]) -> Writer {
        Writer {
            chunks: self.clone(),
            bucket,
            key: *key,
            ids: ChunkId::key(chunk_key),
            buffer: Vec::new(),
            manifest: Vec::new(),
            held: self.hold(bucket, []),
            size: 0,
            md5: md5::Md5::new(),
            sha256: digest::Context::new(&digest::SHA256),
        }
    }

    /// Stores a chunk unless a file with its id is there; returns whether it wrote one. The
    /// caller holds `id` ([`Chunks::hold`]).
    async fn store(
        &self,
        bucket: Uuid,
        key: &DataKey,
        id: &ChunkId,
        data: &[u8],
    ) -> std::io::Result<bool> {
        let target = self.path(bucket, id);
        if fs::try_exists(&target).await? {
            return Ok(false);
        }
        let sealed = blob::seal_all(&chunk_key_of(key, id), *MAGIC, data);
        self.place(&target, &sealed).await.map(|()| true)
    }

    /// The first chunk of a manifest whose file is not there (blocking: a `stat` per chunk).
    pub(crate) fn first_missing(
        &self,
        bucket: Uuid,
        chunks: &[(ChunkId, u64)],
    ) -> Option<(ChunkId, u64)> {
        chunks
            .iter()
            .find(|(id, _)| !self.path(bucket, id).is_file())
            .copied()
    }

    /// Whether a chunk file is there.
    pub async fn exists(&self, bucket: Uuid, id: &ChunkId) -> bool {
        fs::try_exists(self.path(bucket, id)).await.unwrap_or(false)
    }

    /// Reads plaintext bytes `start..end` of a chunk of `size` bytes into `tx`; returns `false`
    /// when the receiver is gone.
    ///
    /// # Errors
    ///
    /// Returns I/O errors (`NotFound` for a missing chunk), and `InvalidData` when a frame fails
    /// authentication.
    pub async fn read(
        &self,
        bucket: Uuid,
        key: &DataKey,
        (id, size): (&ChunkId, u64),
        range: (u64, u64),
        tx: &mpsc::Sender<std::io::Result<Bytes>>,
    ) -> std::io::Result<bool> {
        if range.0 >= range.1 {
            return Ok(true);
        }
        let mut file = File::open(self.path(bucket, id)).await?;
        blob::read_frames(&mut file, &chunk_key_of(key, id), size, range, tx).await
    }

    /// Checks a chunk file: every frame's tag, and that its plaintext has the chunk's id under
    /// the bucket's chunk id key `chunk_key` (the scrub, opngw ADR-0161 §3).
    ///
    /// # Errors
    ///
    /// Returns I/O errors (`NotFound` for a missing file), and `InvalidData` when the file is not
    /// that chunk.
    pub async fn verify(
        &self,
        bucket: Uuid,
        (key, chunk_key): (&DataKey, &[u8; 32]),
        id: &ChunkId,
        size: u64,
    ) -> std::io::Result<()> {
        let mut ids = hmac::Context::with_key(&ChunkId::key(chunk_key));
        blob::verify(
            &self.path(bucket, id),
            MAGIC,
            &chunk_key_of(key, id),
            size,
            |plain| ids.update(plain),
        )
        .await?;
        same_id(ids, id)
    }

    /// Reads a chunk file as stored (encrypted), for copying it to another replica.
    ///
    /// # Errors
    ///
    /// Returns I/O errors (`NotFound` for a missing chunk).
    pub async fn read_raw(&self, bucket: Uuid, id: &ChunkId) -> std::io::Result<Vec<u8>> {
        fs::read(self.path(bucket, id)).await
    }

    /// Stores a chunk file copied from another replica as it is (encrypted), after checking that
    /// it holds `size` plaintext bytes, that every frame opens and that the plaintext has the id
    /// `id`. A file already there is kept unless `replace` (the scrub replaces a damaged one);
    /// returns whether it wrote one. The caller holds `id` ([`Chunks::hold`]).
    ///
    /// # Errors
    ///
    /// Returns I/O errors, and `InvalidData` when the copy is not that chunk.
    pub async fn import(
        &self,
        bucket: Uuid,
        (key, chunk_key): (&DataKey, &[u8; 32]),
        (id, size): (&ChunkId, u64),
        sealed: &[u8],
        replace: bool,
    ) -> std::io::Result<bool> {
        let mut ids = hmac::Context::with_key(&ChunkId::key(chunk_key));
        blob::verify_bytes(sealed, *MAGIC, &chunk_key_of(key, id), size, |plain| {
            ids.update(plain);
        })?;
        same_id(ids, id)?;
        let target = self.path(bucket, id);
        if !replace && fs::try_exists(&target).await? {
            return Ok(false);
        }
        self.place(&target, sealed).await.map(|()| true)
    }

    /// Writes `sealed` to `tmp/` and renames it to `target`.
    async fn place(&self, target: &Path, sealed: &[u8]) -> std::io::Result<()> {
        let tmp = self
            .root
            .join("tmp")
            .join(format!("{}.chunk", Uuid::new_v4().simple()));
        let result = async {
            let mut file = File::create(&tmp).await?;
            file.write_all(sealed).await?;
            file.sync_all().await?;
            drop(file);
            if let Some(dir) = target.parent() {
                fs::create_dir_all(dir).await?;
            }
            // A concurrent write of the same chunk renames identical bytes over it.
            fs::rename(&tmp, target).await
        }
        .await;
        if result.is_err() {
            let _ = fs::remove_file(&tmp).await;
        }
        result
    }

    /// Removes a chunk file unless a write holds it; returns whether it is gone. Runs under the
    /// lock of the held ids, so a write cannot start holding it in between.
    ///
    /// # Errors
    ///
    /// Returns I/O errors other than `NotFound`.
    pub(crate) fn remove_unless_held(&self, bucket: Uuid, id: &ChunkId) -> std::io::Result<bool> {
        let pending = self.pending.lock().unwrap_or_else(PoisonError::into_inner);
        if pending.contains_key(&(bucket, *id)) {
            return Ok(false);
        }
        match std::fs::remove_file(self.path(bucket, id)) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
            _ => Ok(true),
        }
    }

    /// The chunk files of a bucket (none when it has no `chunks/`).
    ///
    /// # Errors
    ///
    /// Returns I/O errors.
    pub async fn files(&self, bucket: Uuid) -> std::io::Result<Vec<ChunkFile>> {
        let mut files = Vec::new();
        let mut shards = match fs::read_dir(self.dir(bucket)).await {
            Ok(shards) => shards,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(files),
            Err(e) => return Err(e),
        };
        while let Some(shard) = shards.next_entry().await? {
            let mut entries = fs::read_dir(shard.path()).await?;
            while let Some(entry) = entries.next_entry().await? {
                let Some(id) = entry.file_name().to_str().and_then(|n| n.parse().ok()) else {
                    continue;
                };
                let meta = entry.metadata().await?;
                files.push(ChunkFile {
                    id,
                    len: meta.len(),
                    modified: meta.modified()?,
                });
            }
        }
        Ok(files)
    }
}

/// Chunk ids a write holds from garbage collection; released when dropped.
#[derive(Debug)]
pub struct Held {
    pending: Pending,
    bucket: Uuid,
    ids: Vec<ChunkId>,
}

impl Held {
    fn add(&mut self, id: ChunkId) {
        *self
            .pending
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .entry((self.bucket, id))
            .or_default() += 1;
        self.ids.push(id);
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        let mut pending = self.pending.lock().unwrap_or_else(PoisonError::into_inner);
        for id in &self.ids {
            let key = (self.bucket, *id);
            if let Some(count) = pending.get_mut(&key) {
                *count -= 1;
                if *count == 0 {
                    pending.remove(&key);
                }
            }
        }
    }
}

/// What a [`Writer`] stored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Written {
    /// The manifest: chunk ids with their plaintext sizes, in order.
    pub chunks: Vec<(ChunkId, u64)>,
    /// Plaintext size.
    pub size: u64,
    /// MD5 of the whole plaintext (the `ETag` of single uploads).
    pub md5: [u8; 16],
    /// SHA-256 of the whole plaintext.
    pub sha256: [u8; 32],
}

/// An object's data being cut into chunks as it arrives. It buffers at most one largest chunk
/// beyond the data of the latest write.
pub struct Writer {
    chunks: Chunks,
    bucket: Uuid,
    key: DataKey,
    ids: hmac::Key,
    buffer: Vec<u8>,
    manifest: Vec<(ChunkId, u64)>,
    held: Held,
    size: u64,
    md5: md5::Md5,
    sha256: digest::Context,
}

impl std::fmt::Debug for Writer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Writer")
            .field("bucket", &self.bucket)
            .field("size", &self.size)
            .finish_non_exhaustive()
    }
}

impl Writer {
    /// Adds plaintext; every chunk whose end is certain is stored at once.
    ///
    /// # Errors
    ///
    /// Returns I/O errors.
    pub async fn write(&mut self, data: &[u8]) -> std::io::Result<()> {
        self.size += data.len() as u64;
        self.md5.update(data);
        self.sha256.update(data);
        self.buffer.extend_from_slice(data);
        // With a largest chunk's worth buffered, the first cut no longer depends on what follows.
        while self.buffer.len() >= MAX {
            let length = fastcdc::v2020::FastCDC::new(&self.buffer, MIN, AVG, MAX)
                .next()
                .map_or(MAX, |c| c.length);
            self.emit(length).await?;
        }
        Ok(())
    }

    async fn emit(&mut self, length: usize) -> std::io::Result<()> {
        let data = &self.buffer[..length];
        let id = ChunkId::of(&self.ids, data);
        // Held before the file is looked for: collection either removed it before (and it is
        // written again) or leaves it alone.
        self.held.add(id);
        self.chunks.store(self.bucket, &self.key, &id, data).await?;
        self.manifest.push((id, length as u64));
        self.buffer.drain(..length);
        Ok(())
    }

    /// Stores the remaining chunks; returns the manifest and digests, and the hold on the chunks
    /// to drop once the metadata refers to them.
    ///
    /// # Errors
    ///
    /// Returns I/O errors.
    pub async fn finish(mut self) -> std::io::Result<(Written, Held)> {
        let lengths: Vec<usize> = fastcdc::v2020::FastCDC::new(&self.buffer, MIN, AVG, MAX)
            .map(|c| c.length)
            .filter(|l| *l > 0)
            .collect();
        for length in lengths {
            self.emit(length).await?;
        }
        let Self {
            manifest,
            held,
            size,
            md5,
            sha256,
            ..
        } = self;
        let written = Written {
            chunks: manifest,
            size,
            md5: md5.finalize().into(),
            sha256: sha256.finish().as_ref().try_into().unwrap_or([0; 32]),
        };
        Ok((written, held))
    }
}

fn chunk_key_of(key: &DataKey, id: &ChunkId) -> aead::LessSafeKey {
    blob::derive_key(key, &id.0, b"opngw-storage chunk v1")
}

/// Whether the plaintext hashed into `ids` has the id `id`.
fn same_id(ids: hmac::Context, id: &ChunkId) -> std::io::Result<()> {
    if ids.sign().as_ref() == id.0 {
        Ok(())
    } else {
        Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "chunk data does not match its id",
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn read_all(chunks: &Chunks, bucket: Uuid, key: &DataKey, written: &Written) -> Vec<u8> {
        let mut out = Vec::new();
        for (id, size) in &written.chunks {
            let (tx, mut rx) = mpsc::channel(64);
            let reader = {
                let (chunks, key, id, size) = (chunks.clone(), *key, *id, *size);
                tokio::spawn(
                    async move { chunks.read(bucket, &key, (&id, size), (0, size), &tx).await },
                )
            };
            while let Some(piece) = rx.recv().await {
                out.extend_from_slice(&piece.unwrap());
            }
            assert!(reader.await.unwrap().unwrap());
        }
        out
    }

    /// Pseudo-random bytes (xorshift), so content-defined cuts happen.
    fn noise(len: usize, seed: u64) -> Vec<u8> {
        let mut state = seed | 1;
        (0..len)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                state.to_le_bytes()[0]
            })
            .collect()
    }

    #[tokio::test]
    async fn cuts_stores_once_and_reads_back() {
        let dir = std::env::temp_dir().join(format!("opngw-chunk-{}", Uuid::new_v4()));
        std::fs::create_dir_all(dir.join("tmp")).unwrap();
        let chunks = Chunks::new(&dir);
        let (bucket, key, chunk_key) = (Uuid::new_v4(), [3u8; 32], [4u8; 32]);
        let data = noise(9 * 1024 * 1024 + 77, 42);
        let mut writer = chunks.writer(bucket, &key, &chunk_key);
        for piece in data.chunks(100_000) {
            writer.write(piece).await.unwrap();
        }
        let (written, held) = writer.finish().await.unwrap();
        drop(held);
        assert_eq!(written.size, data.len() as u64);
        assert!(written.chunks.len() >= 3);
        assert!(written.chunks.iter().all(|(_, s)| *s <= MAX as u64));
        assert!(
            written.chunks[..written.chunks.len() - 1]
                .iter()
                .all(|(_, s)| *s >= MIN as u64)
        );
        assert_eq!(read_all(&chunks, bucket, &key, &written).await, data);
        let files = chunks.files(bucket).await.unwrap().len();
        assert_eq!(files, written.chunks.len());

        // The same data in other pieces gives the same chunks and no new files.
        let mut again = chunks.writer(bucket, &key, &chunk_key);
        for piece in data.chunks(7_777) {
            again.write(piece).await.unwrap();
        }
        let (second, _held) = again.finish().await.unwrap();
        assert_eq!(second.chunks, written.chunks);
        assert_eq!(chunks.files(bucket).await.unwrap().len(), files);
        for (id, size) in &written.chunks {
            chunks
                .verify(bucket, (&key, &chunk_key), id, *size)
                .await
                .unwrap();
        }

        // Small and empty objects.
        let mut small = chunks.writer(bucket, &key, &chunk_key);
        small.write(b"tiny").await.unwrap();
        let (small, _) = small.finish().await.unwrap();
        assert_eq!(small.chunks.len(), 1);
        let (empty, _) = chunks
            .writer(bucket, &key, &chunk_key)
            .finish()
            .await
            .unwrap();
        assert_eq!(empty.chunks, Vec::new());
        assert_eq!(empty.size, 0);

        // Another data key cannot read a chunk; a flipped byte is detected.
        let (id, size) = small.chunks[0];
        let (tx, _rx) = mpsc::channel(4);
        assert!(
            chunks
                .read(bucket, &[9; 32], (&id, size), (0, size), &tx)
                .await
                .is_err()
        );
        let path = chunks.path(bucket, &id);
        let mut raw = std::fs::read(&path).unwrap();
        assert!(!raw.windows(4).any(|w| w == b"tiny"));
        raw[9] ^= 1;
        std::fs::write(&path, raw).unwrap();
        assert!(
            chunks
                .verify(bucket, (&key, &chunk_key), &id, size)
                .await
                .is_err()
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn imports_only_the_chunk_it_names() {
        let root = std::env::temp_dir().join(format!("opngw-chunk-{}", Uuid::new_v4()));
        let (source, target) = (Chunks::new(&root.join("a")), Chunks::new(&root.join("b")));
        for dir in [&root.join("a"), &root.join("b")] {
            std::fs::create_dir_all(dir.join("tmp")).unwrap();
        }
        let (bucket, key, chunk_key) = (Uuid::new_v4(), [3u8; 32], [4u8; 32]);
        let keys = (&key, &chunk_key);
        let mut writer = source.writer(bucket, &key, &chunk_key);
        writer.write(&noise(200_000, 7)).await.unwrap();
        let (written, _held) = writer.finish().await.unwrap();
        let (id, size) = written.chunks[0];
        let raw = source.read_raw(bucket, &id).await.unwrap();

        // A flipped bit, a cut-off copy and another chunk's file under this id are refused.
        let mut flipped = raw.clone();
        flipped[100] ^= 1;
        let other = ChunkId([7; 32]);
        for (bytes, name) in [
            (&flipped[..], &id),
            (&raw[..raw.len() - 1], &id),
            (&raw[..], &other),
        ] {
            let imported = target
                .import(bucket, keys, (name, size), bytes, false)
                .await;
            assert!(imported.is_err());
        }
        // Data sealed under the right key whose plaintext is not the id's is refused too.
        let forged = blob::seal_all(
            &chunk_key_of(&key, &other),
            *MAGIC,
            &noise(usize::try_from(size).unwrap(), 8),
        );
        let error = target
            .import(bucket, keys, (&other, size), &forged, false)
            .await
            .unwrap_err();
        assert_eq!(error.to_string(), "chunk data does not match its id");
        assert_eq!(target.files(bucket).await.unwrap(), Vec::new());

        // The real copy is stored once; a damaged local file is replaced only when asked.
        assert!(
            target
                .import(bucket, keys, (&id, size), &raw, false)
                .await
                .unwrap()
        );
        assert!(
            !target
                .import(bucket, keys, (&id, size), &raw, false)
                .await
                .unwrap()
        );
        std::fs::write(target.path(bucket, &id), &flipped).unwrap();
        assert!(target.verify(bucket, keys, &id, size).await.is_err());
        assert!(
            target
                .import(bucket, keys, (&id, size), &raw, true)
                .await
                .unwrap()
        );
        target.verify(bucket, keys, &id, size).await.unwrap();
        std::fs::remove_file(target.path(bucket, &id)).unwrap();
        let missing = target.verify(bucket, keys, &id, size).await.unwrap_err();
        assert_eq!(missing.kind(), std::io::ErrorKind::NotFound);
        assert_eq!(
            target.first_missing(bucket, &[(id, size)]),
            Some((id, size))
        );
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn ids_are_lowercase_hex_and_depend_on_the_key() {
        let a = ChunkId::of(&ChunkId::key(&[1; 32]), b"data");
        let b = ChunkId::of(&ChunkId::key(&[2; 32]), b"data");
        assert_ne!(a, b);
        let text = a.to_string();
        assert_eq!(text.len(), 64);
        assert_eq!(text.parse::<ChunkId>(), Ok(a));
        assert!(text.to_uppercase().parse::<ChunkId>().is_err());
        assert!("../x".parse::<ChunkId>().is_err());
    }

    #[test]
    fn held_ids_are_not_removed() {
        let dir = std::env::temp_dir().join(format!("opngw-chunk-{}", Uuid::new_v4()));
        let chunks = Chunks::new(&dir);
        let (bucket, id) = (Uuid::new_v4(), ChunkId([5; 32]));
        let held = chunks.hold(bucket, [id, id]);
        assert!(!chunks.remove_unless_held(bucket, &id).unwrap());
        drop(held);
        assert!(chunks.remove_unless_held(bucket, &id).unwrap());
    }
}
