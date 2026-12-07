//! Multipart uploads: create, upload part, complete, abort, list parts. A completed object keeps
//! its parts' blobs in order, or joins their chunk manifests; nothing is copied. Whether parts
//! are written as chunks is decided when the upload starts; an upload of chunks that completes
//! after its bucket stopped writing chunks is written again as a blob.

use std::collections::HashMap;
use std::fmt::Write as _;

use axum::body::Body;
use axum::response::Response;
use http::StatusCode;
use md5::Digest as _;

use super::object::{stored_headers, write_condition, write_through};
use super::{Ctx, MAX_OBJECT, NS, S3Error, body, empty, iso, xml};
use crate::meta::{Object, Part, Upload};
use crate::store::now_millis;
use crate::xml::escape;

/// Most parts of an upload.
const MAX_PARTS: u32 = 10_000;
/// Smallest part but the last (5 MiB, as S3).
const MIN_PART: u64 = 5 * 1024 * 1024;
/// Largest completion document.
const MAX_COMPLETE_BODY: u64 = 4 * 1024 * 1024;

pub(super) async fn create(ctx: &Ctx, bucket: &str, key: &str) -> Result<Response, S3Error> {
    let bucket = ctx.bucket(bucket, true)?;
    let id = uuid::Uuid::new_v4().simple().to_string();
    let upload = Upload {
        bucket: bucket.name.clone(),
        key: key.to_owned(),
        headers: stored_headers(ctx)?,
        chunks: bucket.chunks,
    };
    ctx.storage
        .meta
        .create_upload(&id, &upload, now_millis())
        .await?;
    Ok(xml(format!(
        "<InitiateMultipartUploadResult xmlns=\"{NS}\"><Bucket>{}</Bucket><Key>{}</Key><UploadId>{id}</UploadId></InitiateMultipartUploadResult>",
        escape(&bucket.name),
        escape(key)
    )))
}

/// The upload named in the query, if it creates this object.
async fn upload(ctx: &Ctx, bucket: &str, key: &str) -> Result<(String, Upload), S3Error> {
    let id = ctx.query("uploadId").unwrap_or("").to_owned();
    let upload = ctx
        .storage
        .meta
        .upload(bucket, &id)
        .await?
        .filter(|u| u.bucket == bucket && u.key == key)
        .ok_or(S3Error::NoSuchUpload)?;
    Ok((id, upload))
}

pub(super) async fn upload_part(
    ctx: &Ctx,
    bucket: &str,
    key: &str,
    body: Body,
) -> Result<Response, S3Error> {
    let bucket = ctx.bucket(bucket, true)?;
    let number = ctx
        .query("partNumber")
        .and_then(|n| n.parse::<u32>().ok())
        .filter(|n| (1..=MAX_PARTS).contains(n))
        .ok_or_else(|| {
            S3Error::InvalidArgument(
                "Part number must be an integer between 1 and 10000, inclusive".to_owned(),
            )
        })?;
    let (id, started) = upload(ctx, &bucket.name, key).await?;
    let received = body::store(ctx, &bucket, started.chunks, body, MAX_OBJECT).await?;
    let etag = crate::hex(&received.written.md5);
    let part = Part {
        number,
        size: received.written.size,
        etag: etag.clone(),
        blob: received
            .written
            .blobs
            .first()
            .map_or_else(uuid::Uuid::nil, |(id, _)| *id),
        chunks: received.written.chunks.clone(),
        modified: now_millis(),
    };
    let quota = ctx.storage.quota(&bucket);
    let replaced = match ctx
        .storage
        .meta
        .put_part(&bucket.name, &id, &part, quota.as_ref())
        .await
    {
        Ok(replaced) => replaced,
        Err(error) => {
            ctx.storage.release(received.written.blob_ids()).await;
            return Err(error.into());
        }
    };
    drop(received.written.hold);
    ctx.storage.release(replaced.into_iter().collect()).await;
    let mut response = Response::builder().header(http::header::ETAG, format!("\"{etag}\""));
    if let Some((algorithm, value)) = received.checksum {
        response = response.header(algorithm.header(), value);
    }
    Ok(response.body(Body::empty()).unwrap_or_default())
}

/// Part numbers and `ETag`s of a completion document, in order.
fn requested(document: &[u8]) -> Result<Vec<(u32, String)>, S3Error> {
    let root = crate::xml::parse(document).map_err(|_| S3Error::MalformedXml)?;
    if root.name != "CompleteMultipartUpload" {
        return Err(S3Error::MalformedXml);
    }
    let parts: Vec<(u32, String)> = root
        .all("Part")
        .map(|p| {
            let number = p
                .text_of("PartNumber")
                .and_then(|n| n.parse().ok())
                .ok_or(S3Error::MalformedXml)?;
            let etag = p.text_of("ETag").ok_or(S3Error::MalformedXml)?;
            Ok((number, etag.trim_matches('"').to_ascii_lowercase()))
        })
        .collect::<Result<_, S3Error>>()?;
    if parts.is_empty() || parts.len() > MAX_PARTS as usize {
        return Err(S3Error::MalformedXml);
    }
    if parts.windows(2).any(|w| w[0].0 >= w[1].0) {
        return Err(S3Error::InvalidPartOrder);
    }
    Ok(parts)
}

pub(super) async fn complete(
    ctx: &Ctx,
    bucket: &str,
    key: &str,
    body: Body,
) -> Result<Response, S3Error> {
    let bucket = ctx.bucket(bucket, true)?;
    let (id, upload) = upload(ctx, &bucket.name, key).await?;
    let document = body::small(ctx, body, MAX_COMPLETE_BODY).await?;
    let requested = requested(&document)?;
    let stored: HashMap<u32, Part> = ctx
        .storage
        .meta
        .parts(&bucket.name, &id, 0, MAX_PARTS)
        .await?
        .into_iter()
        .map(|p| (p.number, p))
        .collect();
    let mut digests = md5::Md5::new();
    let mut blobs = Vec::with_capacity(requested.len());
    let mut chunks = Vec::new();
    let mut size = 0u64;
    for (i, (number, etag)) in requested.iter().enumerate() {
        let part = stored
            .get(number)
            .filter(|p| p.etag == *etag)
            .ok_or(S3Error::InvalidPart)?;
        if part.size < MIN_PART && i + 1 < requested.len() {
            return Err(S3Error::EntityTooSmall);
        }
        digests.update(crate::unhex(&part.etag).unwrap_or_default());
        // Parts follow the upload's mode; the object joins their manifests (part boundaries cut
        // chunks) and the counts move from the parts to it in the completing transaction.
        match (&part.chunks, upload.chunks) {
            (Some(manifest), true) => chunks.extend_from_slice(manifest),
            (None, false) => blobs.push((part.blob, part.size)),
            _ => return Err(S3Error::InvalidPart),
        }
        size += part.size;
    }
    let mut chunks = upload.chunks.then_some(chunks);
    // The bucket stopped writing chunks while the upload ran (a replica without the capability
    // joined, opngw ADR-0161 §4): its parts are read through and the object is written as a
    // blob, so no manifest reaches that replica. The parts' chunks go with the upload.
    let mut rewritten = None;
    if !bucket.chunks
        && let Some(manifest) = chunks.take()
    {
        let stored =
            write_through(ctx, &bucket, &bucket, (Vec::new(), Some(manifest)), size).await?;
        blobs.clone_from(&stored.blobs);
        rewritten = Some(stored);
    }
    let mut headers = upload.headers;
    headers.insert(
        "x-amz-mp-parts-count".to_owned(),
        requested.len().to_string(),
    );
    let object = Object {
        key: key.to_owned(),
        size,
        etag: format!("{}-{}", crate::hex(&digests.finalize()), requested.len()),
        headers,
        blobs,
        chunks,
        modified: now_millis(),
    };
    let unused = match ctx
        .storage
        .meta
        .complete(&id, &bucket.name, &object, &write_condition(ctx, &bucket))
        .await
    {
        Ok(unused) => unused,
        Err(error) => {
            if let Some(stored) = rewritten {
                ctx.storage.release(stored.blob_ids()).await;
            }
            return Err(error.into());
        }
    };
    drop(rewritten);
    ctx.storage.release(unused).await;
    Ok(xml(format!(
        "<CompleteMultipartUploadResult xmlns=\"{NS}\"><Location>/{}/{}</Location><Bucket>{}</Bucket><Key>{}</Key><ETag>&quot;{}&quot;</ETag></CompleteMultipartUploadResult>",
        escape(&bucket.name),
        escape(key),
        escape(&bucket.name),
        escape(key),
        object.etag
    )))
}

pub(super) async fn abort(ctx: &Ctx, bucket: &str, key: &str) -> Result<Response, S3Error> {
    let bucket = ctx.bucket(bucket, true)?;
    let (id, _) = upload(ctx, &bucket.name, key).await?;
    let blobs = ctx.storage.meta.abort(&bucket.name, &id).await?;
    ctx.storage.release(blobs).await;
    Ok(empty(StatusCode::NO_CONTENT))
}

pub(super) async fn list_parts(ctx: &Ctx, bucket: &str, key: &str) -> Result<Response, S3Error> {
    let bucket = ctx.bucket(bucket, false)?;
    let (id, _) = upload(ctx, &bucket.name, key).await?;
    let marker: u32 = ctx
        .query("part-number-marker")
        .and_then(|m| m.parse().ok())
        .unwrap_or(0);
    let max: u32 = ctx
        .query("max-parts")
        .and_then(|m| m.parse().ok())
        .unwrap_or(1000)
        .min(1000);
    let mut parts = ctx
        .storage
        .meta
        .parts(&bucket.name, &id, marker, max + 1)
        .await?;
    let truncated = parts.len() > max as usize;
    parts.truncate(max as usize);
    let owner = ctx.key.tenant;
    let mut out = format!(
        "<ListPartsResult xmlns=\"{NS}\"><Bucket>{}</Bucket><Key>{}</Key><UploadId>{id}</UploadId><Initiator><ID>{owner}</ID><DisplayName>{owner}</DisplayName></Initiator><Owner><ID>{owner}</ID><DisplayName>{owner}</DisplayName></Owner><StorageClass>STANDARD</StorageClass><PartNumberMarker>{marker}</PartNumberMarker><MaxParts>{max}</MaxParts><IsTruncated>{truncated}</IsTruncated>",
        escape(&bucket.name),
        escape(key)
    );
    if let Some(last) = parts.last().filter(|_| truncated) {
        let _ = write!(
            out,
            "<NextPartNumberMarker>{}</NextPartNumberMarker>",
            last.number
        );
    }
    for part in &parts {
        let _ = write!(
            out,
            "<Part><PartNumber>{}</PartNumber><LastModified>{}</LastModified><ETag>&quot;{}&quot;</ETag><Size>{}</Size></Part>",
            part.number,
            iso(part.modified),
            part.etag,
            part.size
        );
    }
    out.push_str("</ListPartsResult>");
    Ok(xml(out))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn completion_documents() {
        let ok = br#"<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>"AB"</ETag></Part><Part><PartNumber>3</PartNumber><ETag>cd</ETag></Part></CompleteMultipartUpload>"#;
        assert_eq!(
            requested(ok),
            Ok(vec![(1, "ab".to_owned()), (3, "cd".to_owned())])
        );
        let unordered = br"<CompleteMultipartUpload><Part><PartNumber>2</PartNumber><ETag>a</ETag></Part><Part><PartNumber>1</PartNumber><ETag>b</ETag></Part></CompleteMultipartUpload>";
        assert_eq!(requested(unordered), Err(S3Error::InvalidPartOrder));
        assert_eq!(
            requested(b"<CompleteMultipartUpload/>"),
            Err(S3Error::MalformedXml)
        );
    }
}
