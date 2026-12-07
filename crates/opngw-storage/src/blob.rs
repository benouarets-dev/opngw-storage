//! Blob files: object data encrypted at rest. Each blob has its own AES-256-GCM key derived with
//! HKDF from the bucket key and the blob id, and is split into frames of [`FRAME`] bytes, each
//! sealed with its index as nonce and a flag marking the last one, so frames cannot be reordered,
//! swapped between blobs or cut off. Ranges decrypt only the frames they touch; every frame's tag
//! is checked on read. Chunk files ([`crate::chunk`]) use the same frames.

use std::io::SeekFrom;
use std::path::{Path, PathBuf};

use bytes::Bytes;
use md5::Digest as _;
use ring::{aead, digest, hkdf};
use tokio::fs::{self, File};
use tokio::io::{AsyncReadExt as _, AsyncSeekExt as _, AsyncWriteExt as _};
use tokio::sync::mpsc;
use uuid::Uuid;

/// Plaintext bytes per frame.
pub const FRAME: usize = 64 * 1024;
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
            buffer: Vec::with_capacity(FRAME * 2),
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
    /// frame opens with `key` and that it holds `size` plaintext bytes.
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
        let expected = sealed_len(size);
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
            verify(&tmp, MAGIC, &blob_key(key, id), size, |_| {}).await?;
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
    /// Returns I/O errors, and `InvalidData` when a frame fails authentication.
    pub async fn read(
        &self,
        key: &DataKey,
        id: Uuid,
        size: u64,
        range: (u64, u64),
        tx: &mpsc::Sender<std::io::Result<Bytes>>,
    ) -> std::io::Result<bool> {
        if range.0 >= range.1 {
            return Ok(true);
        }
        let mut file = File::open(self.path(id)).await?;
        read_frames(&mut file, &blob_key(key, id), size, range, tx).await
    }

    /// The size of a blob's file on disk; 0 for a missing one.
    pub async fn stored_size(&self, id: Uuid) -> u64 {
        fs::metadata(self.path(id)).await.map_or(0, |m| m.len())
    }
}

/// Reads plaintext bytes `start..end` of the framed file `file` (a blob or a chunk, behind an
/// 8-byte magic) holding `size` bytes sealed with `key` into `tx`; returns `false` when the
/// receiver is gone.
pub(crate) async fn read_frames(
    file: &mut File,
    key: &aead::LessSafeKey,
    size: u64,
    (start, end): (u64, u64),
    tx: &mpsc::Sender<std::io::Result<Bytes>>,
) -> std::io::Result<bool> {
    if start >= end {
        return Ok(true);
    }
    let frames = frame_count(size);
    let frame = FRAME as u64;
    let mut buffer = vec![0u8; FRAME + TAG];
    for index in start / frame..=(end - 1) / frame {
        let plain = usize::try_from((size - index * frame).min(frame)).unwrap_or(FRAME);
        let offset = MAGIC.len() as u64 + index * (frame + TAG as u64);
        file.seek(SeekFrom::Start(offset)).await?;
        let sealed = &mut buffer[..plain + TAG];
        file.read_exact(sealed).await?;
        let opened = key
            .open_in_place(nonce(index), aad(index + 1 == frames), sealed)
            .map_err(|_| invalid("frame fails authentication"))?;
        let from = usize::try_from(start.saturating_sub(index * frame)).unwrap_or(0);
        let to = usize::try_from((end - index * frame).min(frame)).unwrap_or(FRAME);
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

/// Seals `data` in frames behind `magic`, all at once (chunks, which are small).
pub(crate) fn seal_all(key: &aead::LessSafeKey, magic: [u8; 8], data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(usize::try_from(sealed_len(data.len() as u64)).unwrap_or(0));
    out.extend_from_slice(&magic);
    let frames = frame_count(data.len() as u64);
    let mut pieces = data.chunks(FRAME);
    for index in 0..frames {
        let mut frame = pieces.next().unwrap_or_default().to_vec();
        seal_frame(key, index, index + 1 == frames, &mut frame);
        out.extend_from_slice(&frame);
    }
    out
}

/// Bytes of a framed file holding `size` plaintext bytes.
pub(crate) const fn sealed_len(size: u64) -> u64 {
    MAGIC.len() as u64 + size + frame_count(size) * TAG as u64
}

fn seal_frame(key: &aead::LessSafeKey, index: u64, last: bool, frame: &mut Vec<u8>) {
    // Sealing fails only for inputs far beyond a frame's size.
    if key
        .seal_in_place_append_tag(nonce(index), aad(last), frame)
        .is_err()
    {
        unreachable!("a frame is within AES-GCM's limits");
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
        // A full frame is sealed only once more data follows: the last frame carries the flag.
        while self.buffer.len() > FRAME {
            let rest = self.buffer.split_off(FRAME);
            let frame = std::mem::replace(&mut self.buffer, rest);
            self.seal(frame, false).await?;
        }
        Ok(())
    }

    async fn seal(&mut self, mut frame: Vec<u8>, last: bool) -> std::io::Result<()> {
        seal_frame(&self.key, self.index, last, &mut frame);
        self.file.write_all(&frame).await?;
        self.index += 1;
        Ok(())
    }

    /// Seals the last frame and moves the blob into place.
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

/// Checks every frame of the framed file at `path` (behind `magic`), handing each frame's
/// plaintext to `on_plain` in order.
pub(crate) async fn verify(
    path: &Path,
    magic: &[u8; 8],
    key: &aead::LessSafeKey,
    size: u64,
    mut on_plain: impl FnMut(&[u8]),
) -> std::io::Result<()> {
    let frames = frame_count(size);
    let mut file = File::open(path).await?;
    let mut found = [0u8; 8];
    file.read_exact(&mut found).await?;
    if &found != magic {
        return Err(invalid("not a framed file of this kind"));
    }
    let frame = FRAME as u64;
    let mut buffer = vec![0u8; FRAME + TAG];
    for index in 0..frames {
        let plain = usize::try_from((size - index * frame).min(frame)).unwrap_or(FRAME);
        let sealed = &mut buffer[..plain + TAG];
        file.read_exact(sealed).await?;
        on_plain(
            key.open_in_place(nonce(index), aad(index + 1 == frames), sealed)
                .map_err(|_| invalid("frame fails authentication"))?,
        );
    }
    Ok(())
}

/// Checks a framed file held in memory as [`verify`] does: `magic`, exactly the length of `size`
/// plaintext bytes, and every frame, handing each frame's plaintext to `plain` in order.
pub(crate) fn verify_bytes(
    sealed: &[u8],
    magic: [u8; 8],
    key: &aead::LessSafeKey,
    size: u64,
    mut plain: impl FnMut(&[u8]),
) -> std::io::Result<()> {
    if sealed.len() as u64 != sealed_len(size) {
        return Err(invalid("framed file of the wrong length"));
    }
    let (found, mut rest) = sealed.split_at(magic.len());
    if found != magic.as_slice() {
        return Err(invalid("not a framed file of this kind"));
    }
    let frames = frame_count(size);
    let frame = FRAME as u64;
    let mut buffer = Vec::with_capacity(FRAME + TAG);
    for index in 0..frames {
        let length = usize::try_from((size - index * frame).min(frame)).unwrap_or(FRAME) + TAG;
        let (this, next) = rest.split_at(length.min(rest.len()));
        rest = next;
        buffer.clear();
        buffer.extend_from_slice(this);
        plain(
            key.open_in_place(nonce(index), aad(index + 1 == frames), &mut buffer)
                .map_err(|_| invalid("frame fails authentication"))?,
        );
    }
    Ok(())
}

/// Frames of `size` bytes (empty data has one empty frame).
const fn frame_count(size: u64) -> u64 {
    if size == 0 {
        1
    } else {
        size.div_ceil(FRAME as u64)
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
    derive_key(key, id.as_bytes(), b"opngw-storage blob v1")
}

/// The AES-256-GCM key of one framed file: HKDF-SHA-256 over the bucket's data key with `salt`
/// (the file's id) and `info` (what kind of file it is).
pub(crate) fn derive_key(key: &DataKey, salt: &[u8], info: &[u8]) -> aead::LessSafeKey {
    let mut okm = [0u8; 32];
    let filled = hkdf::Salt::new(hkdf::HKDF_SHA256, salt)
        .extract(key)
        .expand(&[info], KeyLength)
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
        let data: Vec<u8> = (0..(FRAME * 2 + 123))
            .map(|i| u8::try_from(i % 251).unwrap_or(0))
            .collect();
        for size in [0, 1, FRAME, FRAME + 1, data.len()] {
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
