//! opngw object storage (M19, ADR-0060): an S3-compatible API subset with AWS Signature Version 4,
//! objects encrypted at rest in blob files or content-addressed chunks ([`chunk`], opngw
//! ADR-0161) with a key per bucket, and metadata in SQLite.
//!
//! The control plane owns buckets and access keys; a storage node receives them with
//! [`Storage::sync`] and serves the S3 API from [`s3::router`]. With [`Storage::set_cluster`] the
//! storage nodes of a region replicate each bucket to its replica set (opngw ADR-0139); they talk
//! to each other through [`replication::router`] and [`Storage::run_replication`]. Objects stored
//! as chunks replicate by copying only the chunks a replica lacks, and [`Storage::scrub`] checks
//! every chunk over time and repairs damaged ones from a replica.

pub mod blob;
pub mod checksum;
pub mod chunk;
pub mod chunked;
pub mod meta;
pub mod replication;
pub mod s3;
mod scrub;
pub mod sigv4;
mod store;
pub mod xml;

pub use scrub::{SCRUB_PASS, ScrubCounters};
pub use store::{AccessKey, Bucket, CHUNK_GRACE, Storage, StorageError};

/// Lowercase hex of bytes.
#[must_use]
pub fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes
        .iter()
        .fold(String::with_capacity(bytes.len() * 2), |mut s, b| {
            let _ = write!(s, "{b:02x}");
            s
        })
}

/// Bytes of a hex string; `None` if it is not hex.
#[must_use]
pub fn unhex(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) {
        return None;
    }
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(text.get(i..i + 2)?, 16).ok())
        .collect()
}
