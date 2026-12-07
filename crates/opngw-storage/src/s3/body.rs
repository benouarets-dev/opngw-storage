//! Request bodies: plain or `aws-chunked`, checked against the signed payload hash,
//! `Content-MD5` and additional checksums (header or trailer) before anything is recorded.

use axum::body::Body;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use http_body_util::BodyExt as _;
use md5::Digest as _;
use ring::digest;

use super::{Ctx, S3Error};
use crate::Bucket;
use crate::checksum::{Algorithm, Hasher};
use crate::chunked::Decoder;
use crate::sigv4::Payload;
use crate::store::{DataWriter, Stored};

/// A body stored as a blob or as chunks.
pub(super) struct Received {
    /// The data, held from garbage collection until `written.hold` is dropped.
    pub written: Stored,
    /// The additional checksum, if the client sent one (echoed in the response).
    pub checksum: Option<(Algorithm, String)>,
}

enum Sink<'a> {
    Data(&'a mut DataWriter),
    Memory(&'a mut Vec<u8>),
}

impl Sink<'_> {
    async fn write(&mut self, data: &[u8]) -> Result<(), S3Error> {
        match self {
            Self::Data(writer) => Ok(writer.write(data).await?),
            Self::Memory(buffer) => {
                buffer.extend_from_slice(data);
                Ok(())
            }
        }
    }
}

/// Stores the body in the bucket: as chunks if `chunks`, otherwise as a blob.
pub(super) async fn store(
    ctx: &Ctx,
    bucket: &Bucket,
    chunks: bool,
    body: Body,
    max: u64,
) -> Result<Received, S3Error> {
    let mut writer = ctx.storage.writer(bucket, chunks).await?;
    let checksum = match pump(ctx, body, max, Sink::Data(&mut writer)).await {
        Ok(checksum) => checksum,
        Err(error) => {
            writer.discard().await;
            return Err(error);
        }
    };
    let written = writer.finish().await?;
    if let Err(error) = digests(ctx, &written.md5, &written.sha256) {
        ctx.storage.release(written.blob_ids()).await;
        return Err(error);
    }
    Ok(Received { written, checksum })
}

/// Reads a small body (an XML document) into memory.
pub(super) async fn small(ctx: &Ctx, body: Body, max: u64) -> Result<Vec<u8>, S3Error> {
    let mut buffer = Vec::new();
    pump(ctx, body, max, Sink::Memory(&mut buffer)).await?;
    let md5: [u8; 16] = md5::Md5::digest(&buffer).into();
    let sha256: [u8; 32] = digest::digest(&digest::SHA256, &buffer)
        .as_ref()
        .try_into()
        .unwrap_or([0; 32]);
    digests(ctx, &md5, &sha256)?;
    Ok(buffer)
}

/// Checks the signed payload hash and `Content-MD5`.
fn digests(ctx: &Ctx, md5: &[u8; 16], sha256: &[u8; 32]) -> Result<(), S3Error> {
    if let Payload::Sha256(expected) = ctx.verified.payload
        && expected != *sha256
    {
        return Err(S3Error::ContentSha256Mismatch);
    }
    if let Some(expected) = ctx.header("content-md5") {
        let expected = STANDARD
            .decode(expected.trim())
            .map_err(|_| S3Error::InvalidDigest)?;
        if expected.len() != 16 {
            return Err(S3Error::InvalidDigest);
        }
        if expected != md5 {
            return Err(S3Error::BadDigest);
        }
    }
    Ok(())
}

fn length(ctx: &Ctx, name: &str) -> Result<u64, S3Error> {
    ctx.header(name)
        .ok_or(S3Error::MissingContentLength)?
        .trim()
        .parse()
        .map_err(|_| S3Error::InvalidArgument(format!("{name} is not a number")))
}

/// Moves the body into `sink`; returns the additional checksum.
async fn pump(
    ctx: &Ctx,
    mut body: Body,
    max: u64,
    mut sink: Sink<'_>,
) -> Result<Option<(Algorithm, String)>, S3Error> {
    let mut decoder = match ctx.verified.payload {
        Payload::Streaming { signed, trailer } => Some(Decoder::new(
            signed.then(|| ctx.verified.signer.clone()),
            &ctx.verified.signature,
            trailer,
        )),
        Payload::Unsigned | Payload::Sha256(_) => None,
    };
    let declared = if decoder.is_some() {
        length(ctx, "x-amz-decoded-content-length")?
    } else {
        length(ctx, "content-length")?
    };
    if declared > max {
        return Err(S3Error::EntityTooLarge);
    }
    // The checksum is announced in a header (`x-amz-trailer`) when it trails the body.
    let (algorithm, mut expected) = if let Some(name) = ctx.header("x-amz-trailer") {
        let algorithm = Algorithm::from_header(name.trim()).ok_or_else(|| {
            S3Error::InvalidArgument(format!("the trailer {name} is not supported"))
        })?;
        (Some(algorithm), None)
    } else {
        Algorithm::ALL
            .into_iter()
            .find_map(|a| {
                ctx.header(a.header())
                    .map(|v| (Some(a), Some(v.trim().to_owned())))
            })
            .unwrap_or((None, None))
    };
    let mut hasher = algorithm.map(Hasher::new);
    let mut size = 0u64;
    let mut plain = Vec::new();
    while let Some(frame) = body.frame().await {
        let Ok(data) = frame.map_err(|_| S3Error::IncompleteBody)?.into_data() else {
            continue;
        };
        let data = if let Some(decoder) = &mut decoder {
            plain.clear();
            decoder.feed(&data, &mut plain)?;
            &plain[..]
        } else {
            &data[..]
        };
        size += data.len() as u64;
        if size > declared {
            return Err(S3Error::IncompleteBody);
        }
        if let Some(hasher) = &mut hasher {
            hasher.update(data);
        }
        sink.write(data).await?;
    }
    if let Some(decoder) = decoder {
        let trailers = decoder.finish()?;
        if let Some(algorithm) = algorithm {
            expected = trailers
                .into_iter()
                .find(|(name, _)| name == algorithm.header())
                .map(|(_, value)| value);
        }
    }
    if size != declared {
        return Err(S3Error::IncompleteBody);
    }
    match (algorithm, hasher, expected) {
        (Some(algorithm), Some(hasher), Some(expected)) => {
            let computed = hasher.finish();
            if computed == expected {
                Ok(Some((algorithm, computed)))
            } else {
                Err(S3Error::BadDigest)
            }
        }
        (Some(_), _, None) => Err(S3Error::InvalidRequest(
            "the announced checksum trailer is missing".to_owned(),
        )),
        _ => Ok(None),
    }
}
