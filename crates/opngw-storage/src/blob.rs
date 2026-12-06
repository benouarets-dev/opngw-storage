//! Blob files: object data encrypted at rest. Each blob has its own AES-256-GCM key derived with
//! HKDF from the bucket key and the blob id, and is split into chunks of [`CHUNK`] bytes, each
//! sealed with its index as nonce and a flag marking the last one, so chunks cannot be reordered,
//! swapped between blobs or cut off. Ranges decrypt only the chunks they touch; every chunk's tag
//! is checked on read.

use std::io::SeekFrom;
use std::path::{Path, PathBuf};

use bytes::Bytes;
use md5::Digest as _;
use ring::{aead, digest, hkdf};
use tokio::fs::{self, File};
use tokio::io::{AsyncReadExt as _, AsyncSeekExt as _, AsyncWriteExt as _};
use tokio::sync::mpsc;
use uuid::Uuid;

/// Plaintext bytes per chunk.
pub const CHUNK: usize = 64 * 1024;
const TAG: usize = 16;
const MAGIC: &[u8; 8] = b"OPNGWB1\0";

/// A bucket's data key (32 bytes).
pub type DataKey = [u8; 32];

/// What was written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Written {
    /// Blob id.
    pub id: Uuid,
    /// Plaintext size.
    pub size: u64,
    /// MD5 of the plaintext (the `ETag` of single uploads).
    pub md5: [u8; 16],
    /// SHA-256 of the plaintext.
    pub sha256: [u8; 32],
}

/// The blob directory: `blobs/<2 hex>/<id>` and `tmp/` for blobs being written.
#[derive(Debug, Clone)]
pub struct Blobs {
    root: PathBuf,
}

impl Blobs {
    /// Opens (and creates) the directory. Unfinished blobs from an earlier run are removed.
    ///
    /// # Errors
    ///
    /// Returns I/O errors.
    pub async fn open(root: &Path) -> std::io::Result<Self> {
        let tmp = root.join("tmp");
        if fs::try_exists(&tmp).await? {
            fs::remove_dir_all(&tmp).await?;
        }
        fs::create_dir_all(&tmp).await?;
        fs::create_dir_all(root.join("blobs")).await?;
        Ok(Self {
            root: root.to_owned(),
        })
    }

    fn path(&self, id: Uuid) -> PathBuf {
        let name = id.simple().to_string();
        self.root.join("blobs").join(&name[..2]).join(name)
    }

    /// Starts a blob.
    ///
    /// # Errors
    ///
    /// Returns I/O errors.
    pub async fn create(&self, key: &DataKey) -> std::io::Result<Writer> {
        let id = Uuid::new_v4();
        let tmp = self.root.join("tmp").join(id.simple().to_string());
        let mut file = File::create(&tmp).await?;
        file.write_all(MAGIC).await?;
        Ok(Writer {
            id,
            tmp,
            target: self.path(id),
            file,
            key: blob_key(key, id),
            buffer: Vec::with_capacity(CHUNK * 2),
            index: 0,
            size: 0,
            md5: md5::Md5::new(),
            sha256: digest::Context::new(&digest::SHA256),
        })
    }

    /// Removes a blob; a missing one is fine.
    ///
    /// # Errors
    ///
    /// Returns other I/O errors.
    pub async fn remove(&self, id: Uuid) -> std::io::Result<()> {
        match fs::remove_file(self.path(id)).await {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
            _ => Ok(()),
        }
    }

    /// Every blob id on disk.
    ///
    /// # Errors
    ///
    /// Returns I/O errors.
    pub async fn ids(&self) -> std::io::Result<Vec<Uuid>> {
        let mut ids = Vec::new();
        let mut shards = fs::read_dir(self.root.join("blobs")).await?;
        while let Some(shard) = shards.next_entry().await? {
            let mut files = fs::read_dir(shard.path()).await?;
            while let Some(file) = files.next_entry().await? {
                if let Some(id) = file
                    .file_name()
                    .to_str()
                    .and_then(|n| Uuid::parse_str(n).ok())
                {
                    ids.push(id);
                }
            }
        }
        Ok(ids)
    }

    /// Whether a blob is on disk.
    pub async fn exists(&self, id: Uuid) -> bool {
        fs::try_exists(self.path(id)).await.unwrap_or(false)
    }

    /// Opens a blob's file as stored (encrypted), for copying it to another replica.
    ///
    /// # Errors
    ///
    /// Returns I/O errors (`NotFound` for a missing blob).
    pub async fn open_raw(&self, id: Uuid) -> std::io::Result<File> {
        File::open(self.path(id)).await
    }

    /// Stores a blob copied from another replica as it is (encrypted), after checking that every
    /// chunk opens with `key` and that it holds `size` plaintext bytes.
    ///
    /// # Errors
    ///
    /// Returns I/O errors, and `InvalidData` when the copy is not that blob.
    pub async fn import(
        &self,
        key: &DataKey,
        id: Uuid,
        size: u64,
        mut pieces: mpsc::Receiver<std::io::Result<Bytes>>,
    ) -> std::io::Result<()> {
        let expected = MAGIC.len() as u64 + size + chunk_count(size) * TAG as u64;
        let tmp = self
            .root
            .join("tmp")
            .join(format!("{}.import", Uuid::new_v4().simple()));
        let result = async {
            let mut file = File::create(&tmp).await?;
            let mut written = 0u64;
            while let Some(piece) = pieces.recv().await {
                let piece = piece?;
                written += piece.len() as u64;
                if written > expected {
                    return Err(invalid("blob copy too long"));
                }
                file.write_all(&piece).await?;
            }
            if written != expected {
                return Err(invalid("blob copy incomplete"));
            }
            file.sync_all().await?;
            drop(file);
            verify(&tmp, key, id, size).await?;
            let target = self.path(id);
            if let Some(dir) = target.parent() {
                fs::create_dir_all(dir).await?;
            }
            fs::rename(&tmp, &target).await
        }
        .await;
        if result.is_err() {
            let _ = fs::remove_file(&tmp).await;
        }
        result
    }

    /// Reads plaintext bytes `start..end` of a blob of `size` bytes into `tx`; returns `false`
    /// when the receiver is gone.
    ///
    /// # Errors
    ///
    /// Returns I/O errors, and `InvalidData` when a chunk fails authentication.
    pub async fn read(
        &self,
        key: &DataKey,
        id: Uuid,
        size: u64,
        (start, end): (u64, u64),
        tx: &mpsc::Sender<std::io::Result<Bytes>>,
    ) -> std::io::Result<bool> {
        if start >= end {
            return Ok(true);
        }
        let key = blob_key(key, id);
        let chunks = chunk_count(size);
        let mut file = File::open(self.path(id)).await?;
        let chunk = CHUNK as u64;
        let mut buffer = vec![0u8; CHUNK + TAG];
        for index in start / chunk..=(end - 1) / chunk {
            let plain = usize::try_from((size - index * chunk).min(chunk)).unwrap_or(CHUNK);
            let offset = MAGIC.len() as u64 + index * (chunk + TAG as u64);
            file.seek(SeekFrom::Start(offset)).await?;
            let sealed = &mut buffer[..plain + TAG];
            file.read_exact(sealed).await?;
            let opened = key
                .open_in_place(nonce(index), aad(index + 1 == chunks), sealed)
                .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidData, "blob chunk"))?;
            let from = usize::try_from(start.saturating_sub(index * chunk)).unwrap_or(0);
            let to = usize::try_from((end - index * chunk).min(chunk)).unwrap_or(CHUNK);
            if tx
                .send(Ok(Bytes::copy_from_slice(&opened[from..to])))
                .await
                .is_err()
            {
                return Ok(false);
            }
        }
        Ok(true)
    }
}

/// A blob being written.
pub struct Writer {
    id: Uuid,
    tmp: PathBuf,
    target: PathBuf,
    file: File,
    key: aead::LessSafeKey,
    buffer: Vec<u8>,
    index: u64,
    size: u64,
    md5: md5::Md5,
    sha256: digest::Context,
}

impl std::fmt::Debug for Writer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Writer")
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

impl Writer {
    /// Plaintext bytes written so far.
    #[must_use]
    pub const fn size(&self) -> u64 {
        self.size
    }

    /// Adds plaintext.
    ///
    /// # Errors
    ///
    /// Returns I/O errors.
    pub async fn write(&mut self, data: &[u8]) -> std::io::Result<()> {
        self.size += data.len() as u64;
        self.md5.update(data);
        self.sha256.update(data);
        self.buffer.extend_from_slice(data);
        // A full chunk is sealed only once more data follows: the last chunk carries the flag.
        while self.buffer.len() > CHUNK {
            let rest = self.buffer.split_off(CHUNK);
            let chunk = std::mem::replace(&mut self.buffer, rest);
            self.seal(chunk, false).await?;
        }
        Ok(())
    }

    async fn seal(&mut self, mut chunk: Vec<u8>, last: bool) -> std::io::Result<()> {
        self.key
            .seal_in_place_append_tag(nonce(self.index), aad(last), &mut chunk)
            .map_err(|_| std::io::Error::other("seal"))?;
        self.file.write_all(&chunk).await?;
        self.index += 1;
        Ok(())
    }

    /// Seals the last chunk and moves the blob into place.
    ///
    /// # Errors
    ///
    /// Returns I/O errors.
    pub async fn finish(mut self) -> std::io::Result<Written> {
        let last = std::mem::take(&mut self.buffer);
        self.seal(last, true).await?;
        self.file.sync_all().await?;
        if let Some(dir) = self.target.parent() {
            fs::create_dir_all(dir).await?;
        }
        fs::rename(&self.tmp, &self.target).await?;
        Ok(Written {
            id: self.id,
            size: self.size,
            md5: self.md5.finalize().into(),
            sha256: self.sha256.finish().as_ref().try_into().unwrap_or([0; 32]),
        })
    }

    /// The blob's id.
    #[must_use]
    pub const fn id(&self) -> Uuid {
        self.id
    }

    /// Drops the unfinished blob.
    pub async fn discard(self) {
        drop(self.file);
        let _ = fs::remove_file(&self.tmp).await;
    }
}

fn invalid(what: &'static str) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidData, what)
}

/// Checks every chunk of the blob file at `path`.
async fn verify(path: &Path, key: &DataKey, id: Uuid, size: u64) -> std::io::Result<()> {
    let key = blob_key(key, id);
    let chunks = chunk_count(size);
    let mut file = File::open(path).await?;
    let mut magic = [0u8; 8];
    file.read_exact(&mut magic).await?;
    if &magic != MAGIC {
        return Err(invalid("not a blob"));
    }
    let chunk = CHUNK as u64;
    let mut buffer = vec![0u8; CHUNK + TAG];
    for index in 0..chunks {
        let plain = usize::try_from((size - index * chunk).min(chunk)).unwrap_or(CHUNK);
        let sealed = &mut buffer[..plain + TAG];
        file.read_exact(sealed).await?;
        key.open_in_place(nonce(index), aad(index + 1 == chunks), sealed)
            .map_err(|_| invalid("blob chunk"))?;
    }
    Ok(())
}

/// Chunks of a blob of `size` bytes (an empty blob has one empty chunk).
const fn chunk_count(size: u64) -> u64 {
    if size == 0 {
        1
    } else {
        size.div_ceil(CHUNK as u64)
    }
}

fn nonce(index: u64) -> aead::Nonce {
    let mut bytes = [0u8; 12];
    bytes[4..].copy_from_slice(&index.to_be_bytes());
    aead::Nonce::assume_unique_for_key(bytes)
}

fn aad(last: bool) -> aead::Aad<[u8; 1]> {
    aead::Aad::from([u8::from(last)])
}

struct KeyLength;

impl hkdf::KeyType for KeyLength {
    fn len(&self) -> usize {
        32
    }
}

fn blob_key(key: &DataKey, id: Uuid) -> aead::LessSafeKey {
    let mut okm = [0u8; 32];
    let filled = hkdf::Salt::new(hkdf::HKDF_SHA256, id.as_bytes())
        .extract(key)
        .expand(&[b"opngw-storage blob v1"], KeyLength)
        .and_then(|o| o.fill(&mut okm));
    debug_assert!(filled.is_ok());
    let unbound = aead::UnboundKey::new(&aead::AES_256_GCM, &okm)
        .unwrap_or_else(|_| unreachable!("32-byte AES-256-GCM key"));
    aead::LessSafeKey::new(unbound)
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn read_all(
        blobs: &Blobs,
        key: &DataKey,
        w: &Written,
        start: u64,
        end: u64,
    ) -> std::io::Result<Vec<u8>> {
        let (tx, mut rx) = mpsc::channel(64);
        blobs.read(key, w.id, w.size, (start, end), &tx).await?;
        drop(tx);
        let mut out = Vec::new();
        while let Some(piece) = rx.recv().await {
            out.extend_from_slice(&piece?);
        }
        Ok(out)
    }

    #[tokio::test]
    async fn round_trips_ranges_and_detects_tampering() {
        let dir = std::env::temp_dir().join(format!("opngw-blob-{}", Uuid::new_v4()));
        let blobs = Blobs::open(&dir).await.unwrap_or_else(|e| panic!("{e}"));
        let key = [7u8; 32];
        let data: Vec<u8> = (0..(CHUNK * 2 + 123))
            .map(|i| u8::try_from(i % 251).unwrap_or(0))
            .collect();
        for size in [0, 1, CHUNK, CHUNK + 1, data.len()] {
            let mut writer = blobs.create(&key).await.unwrap_or_else(|e| panic!("{e}"));
            for piece in data[..size].chunks(10_000) {
                writer.write(piece).await.unwrap_or_else(|e| panic!("{e}"));
            }
            let written = writer.finish().await.unwrap_or_else(|e| panic!("{e}"));
            assert_eq!(written.size, size as u64);
            let all = read_all(&blobs, &key, &written, 0, size as u64)
                .await
                .unwrap_or_else(|e| panic!("{e}"));
            assert_eq!(all, &data[..size]);
            if size > 10 {
                let s = size as u64;
                let middle = read_all(&blobs, &key, &written, 3, s - 2)
                    .await
                    .unwrap_or_else(|e| panic!("{e}"));
                assert_eq!(middle, &data[3..size - 2]);
            }
            // Another bucket key cannot read it.
            if size > 0 {
                assert!(read_all(&blobs, &[8u8; 32], &written, 0, 1).await.is_err());
            }
        }
        // A flipped byte on disk is detected.
        let mut writer = blobs.create(&key).await.unwrap_or_else(|e| panic!("{e}"));
        writer
            .write(b"secret data")
            .await
            .unwrap_or_else(|e| panic!("{e}"));
        let written = writer.finish().await.unwrap_or_else(|e| panic!("{e}"));
        let path = blobs.path(written.id);
        let mut raw = std::fs::read(&path).unwrap_or_else(|e| panic!("{e}"));
        assert!(!raw.windows(6).any(|w| w == b"secret"));
        raw[10] ^= 1;
        std::fs::write(&path, raw).unwrap_or_else(|e| panic!("{e}"));
        assert!(read_all(&blobs, &key, &written, 0, 11).await.is_err());
        assert_eq!(blobs.ids().await.map_or(0, |i| i.len()), 6);
        let _ = std::fs::remove_dir_all(dir);
    }
}
