//! Object operations: put, get and head (ranges, conditions), delete, copy.

use std::sync::Arc;

use axum::body::Body;
use axum::response::Response;
use bytes::Bytes;
use http::{Method, StatusCode};
use md5::Digest as _;
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;
use uuid::Uuid;

use super::{Ctx, MAX_OBJECT, S3Error, body, http_date, iso, multipart, parse_http_date, xml};
use crate::blob::DataKey;
use crate::chunk::ChunkId;
use crate::meta::{Condition, Data, Headers, Object, VersionLookup, Versioning};
use crate::store::{Storage, Stored, now_millis};
use crate::xml::escape;

/// Headers stored with an object and returned on reads.
const STORED: [&str; 6] = [
    "cache-control",
    "content-disposition",
    "content-encoding",
    "content-language",
    "content-type",
    "expires",
];
/// Largest total size of `x-amz-meta-*` names and values (as S3).
const MAX_METADATA: usize = 2048;

pub(super) async fn dispatch(
    ctx: &Ctx,
    bucket: &str,
    key: &str,
    body: Body,
) -> Result<Response, S3Error> {
    let copy = ctx.headers.contains_key("x-amz-copy-source");
    match ctx.method {
        Method::GET if ctx.has("uploadId") => multipart::list_parts(ctx, bucket, key).await,
        Method::GET | Method::HEAD => get(ctx, bucket, key).await,
        Method::PUT if ctx.has("partNumber") || ctx.has("uploadId") => {
            if copy {
                Err(S3Error::NotImplemented(
                    "UploadPartCopy is not supported".to_owned(),
                ))
            } else {
                multipart::upload_part(ctx, bucket, key, body).await
            }
        }
        Method::PUT if copy => self::copy(ctx, bucket, key).await,
        Method::PUT => put(ctx, bucket, key, body).await,
        Method::POST if ctx.has("uploads") => multipart::create(ctx, bucket, key).await,
        Method::POST if ctx.has("uploadId") => multipart::complete(ctx, bucket, key, body).await,
        Method::DELETE if ctx.has("uploadId") => multipart::abort(ctx, bucket, key).await,
        Method::DELETE => delete(ctx, bucket, key).await,
        _ => Err(S3Error::MethodNotAllowed),
    }
}

/// Headers of a write that are stored with the object.
pub(super) fn stored_headers(ctx: &Ctx) -> Result<Headers, S3Error> {
    let mut headers = Headers::new();
    for name in STORED {
        if let Some(value) = ctx.header(name) {
            // `aws-chunked` describes the request body, not the object.
            let value = if name == "content-encoding" {
                value
                    .split(',')
                    .map(str::trim)
                    .filter(|v| !v.eq_ignore_ascii_case("aws-chunked") && !v.is_empty())
                    .collect::<Vec<_>>()
                    .join(", ")
            } else {
                value.to_owned()
            };
            if !value.is_empty() {
                headers.insert(name.to_owned(), value);
            }
        }
    }
    let mut size = 0;
    for (name, value) in &ctx.headers {
        let name = name.as_str();
        if name.starts_with("x-amz-meta-") {
            let value = value.to_str().map_err(|_| {
                S3Error::InvalidArgument("metadata values must be ASCII".to_owned())
            })?;
            size += name.len() - "x-amz-meta-".len() + value.len();
            headers.insert(name.to_owned(), value.to_owned());
        }
    }
    if size > MAX_METADATA {
        return Err(S3Error::MetadataTooLarge);
    }
    Ok(headers)
}

/// `If-Match` / `If-None-Match` of a write.
pub(super) fn write_condition(ctx: &Ctx, bucket: &crate::Bucket) -> Condition {
    Condition {
        if_match: ctx.header("if-match").map(|v| unquote(v).to_owned()),
        if_absent: ctx.header("if-none-match").is_some_and(|v| v.trim() == "*"),
        quota: ctx.storage.quota(bucket),
    }
}

/// No condition but the tenant's quota (copies).
fn quota_only(ctx: &Ctx, bucket: &crate::Bucket) -> Condition {
    Condition {
        quota: ctx.storage.quota(bucket),
        ..Condition::default()
    }
}

fn unquote(etag: &str) -> &str {
    let etag = etag.trim();
    let etag = etag.strip_prefix("W/").unwrap_or(etag);
    etag.trim_matches('"')
}

fn etag_matches(list: &str, etag: &str) -> bool {
    list.split(',')
        .map(unquote)
        .any(|candidate| candidate == "*" || candidate == etag)
}

async fn put(ctx: &Ctx, bucket: &str, key: &str, body: Body) -> Result<Response, S3Error> {
    let bucket = ctx.bucket(bucket, true)?;
    let headers = stored_headers(ctx)?;
    let condition = write_condition(ctx, &bucket);
    let received = body::store(ctx, &bucket, bucket.chunks, body, MAX_OBJECT).await?;
    let etag = crate::hex(&received.written.md5);
    let object = Object {
        key: key.to_owned(),
        size: received.written.size,
        etag: etag.clone(),
        headers,
        blobs: received.written.blobs.clone(),
        chunks: received.written.chunks.clone(),
        modified: now_millis(),
    };
    let replaced = match ctx
        .storage
        .meta
        .put_object(&bucket.name, &object, &condition)
        .await
    {
        Ok(replaced) => replaced,
        Err(error) => {
            ctx.storage.release(received.written.blob_ids()).await;
            return Err(error.into());
        }
    };
    drop(received.written.hold);
    ctx.storage.release(replaced).await;
    let mut response = Response::builder().header(http::header::ETAG, format!("\"{etag}\""));
    if let Some(version) = version_header(ctx, &bucket.name, key).await? {
        response = response.header("x-amz-version-id", version);
    }
    if let Some((algorithm, value)) = received.checksum {
        response = response.header(algorithm.header(), value);
    }
    Ok(response.body(Body::empty()).unwrap_or_default())
}

/// A single byte range `bytes=a-b`, `bytes=a-` or `bytes=-n` of an object of `size` bytes.
fn range(header: &str, size: u64) -> Result<Option<(u64, u64)>, S3Error> {
    let Some(spec) = header.trim().strip_prefix("bytes=") else {
        return Ok(None);
    };
    // Several ranges are not supported; S3 then sends the whole object.
    if spec.contains(',') {
        return Ok(None);
    }
    let (first, last) = spec.split_once('-').ok_or(S3Error::InvalidRange { size })?;
    let parse = |t: &str| {
        t.trim()
            .parse::<u64>()
            .map_err(|_| S3Error::InvalidRange { size })
    };
    let (start, end) = match (first.trim().is_empty(), last.trim().is_empty()) {
        (true, false) => {
            let suffix = parse(last)?;
            if suffix == 0 {
                return Err(S3Error::InvalidRange { size });
            }
            (size.saturating_sub(suffix), size)
        }
        (false, true) => (parse(first)?, size),
        (false, false) => {
            let (start, last) = (parse(first)?, parse(last)?);
            if last < start {
                return Ok(None);
            }
            (start, (last + 1).min(size))
        }
        (true, true) => return Err(S3Error::InvalidRange { size }),
    };
    if start >= size {
        return Err(S3Error::InvalidRange { size });
    }
    Ok(Some((start, end)))
}

/// Evaluates `If-Match`, `If-Unmodified-Since`, `If-None-Match` and `If-Modified-Since` with
/// these header names (plain or `x-amz-copy-source-if-…`).
fn preconditions(
    ctx: &Ctx,
    prefix: &str,
    object: &Object,
    not_modified: S3Error,
) -> Result<(), S3Error> {
    let header = |name: &str| ctx.header(&format!("{prefix}{name}"));
    let seconds = object.modified.div_euclid(1000);
    if let Some(list) = header("if-match") {
        if !etag_matches(list, &object.etag) {
            return Err(S3Error::PreconditionFailed);
        }
    } else if let Some(since) = header("if-unmodified-since").and_then(parse_http_date)
        && seconds > since
    {
        return Err(S3Error::PreconditionFailed);
    }
    if let Some(list) = header("if-none-match") {
        if etag_matches(list, &object.etag) {
            return Err(not_modified);
        }
    } else if let Some(since) = header("if-modified-since").and_then(parse_http_date)
        && seconds <= since
    {
        return Err(not_modified);
    }
    Ok(())
}

async fn get(ctx: &Ctx, bucket: &str, key: &str) -> Result<Response, S3Error> {
    let bucket = ctx.bucket(bucket, false)?;
    if ctx.has("partNumber") {
        return Err(S3Error::NotImplemented(
            "partNumber is not supported".to_owned(),
        ));
    }
    let (object, version) = if let Some(version) = ctx.query("versionId") {
        match ctx
            .storage
            .meta
            .object_version(&bucket.name, key, version)
            .await?
        {
            VersionLookup::Object(object) => (object, Some(version.to_owned())),
            VersionLookup::DeleteMarker => return Err(S3Error::MethodNotAllowed),
            VersionLookup::Missing => return Err(S3Error::NoSuchVersion),
        }
    } else {
        let object = ctx
            .storage
            .meta
            .object(&bucket.name, key)
            .await?
            .ok_or(S3Error::NoSuchKey)?;
        (object, version_header(ctx, &bucket.name, key).await?)
    };
    let last_modified = http_date(object.modified);
    preconditions(
        ctx,
        "",
        &object,
        S3Error::NotModified {
            etag: object.etag.clone(),
            last_modified: last_modified.clone(),
        },
    )?;
    let range = match ctx.header("range") {
        Some(header) => range(header, object.size)?,
        None => None,
    };
    let (start, end) = range.unwrap_or((0, object.size));
    let mut response = Response::builder()
        .status(if range.is_some() {
            StatusCode::PARTIAL_CONTENT
        } else {
            StatusCode::OK
        })
        .header(http::header::CONTENT_LENGTH, end - start)
        .header(http::header::ETAG, format!("\"{}\"", object.etag))
        .header(http::header::LAST_MODIFIED, last_modified)
        .header(http::header::ACCEPT_RANGES, "bytes");
    if let Some(version) = &version {
        response = response.header("x-amz-version-id", version.as_str());
    }
    if range.is_some() {
        response = response.header(
            http::header::CONTENT_RANGE,
            format!("bytes {start}-{}/{}", end.saturating_sub(1), object.size),
        );
    }
    if !object.headers.contains_key("content-type") {
        response = response.header(http::header::CONTENT_TYPE, "application/octet-stream");
    }
    for (name, value) in &object.headers {
        let overridden = ctx.query(&format!("response-{name}"));
        response = response.header(name.as_str(), overridden.unwrap_or(value));
    }
    for name in STORED {
        if !object.headers.contains_key(name)
            && let Some(value) = ctx.query(&format!("response-{name}"))
        {
            response = response.header(name, value);
        }
    }
    if ctx.method == Method::HEAD {
        return Ok(response.body(Body::empty()).unwrap_or_default());
    }
    // A chunk the scrub could not repair, or a missing chunk file, fails the read before any
    // data is sent (opngw ADR-0161 §3); damage found while streaming ends the stream.
    if let Some(chunks) = &object.chunks
        && !ctx.storage.chunks_readable(&bucket, chunks).await
    {
        return Err(S3Error::Internal);
    }
    let stream = read(
        ctx.storage.clone(),
        &bucket,
        (object.blobs, object.chunks),
        (start, end),
    );
    Ok(response.body(Body::from_stream(stream)).unwrap_or_default())
}

/// Streams bytes `start..end` of an object of `bucket` made of `data`.
pub(super) fn read(
    storage: Arc<Storage>,
    bucket: &crate::Bucket,
    (blobs, chunks): Data,
    range: (u64, u64),
) -> ReceiverStream<std::io::Result<Bytes>> {
    let (tx, rx) = mpsc::channel(4);
    let (id, key) = (bucket.id, bucket.key);
    tokio::spawn(async move {
        let result = match chunks {
            Some(chunks) => read_chunks(&storage, id, &key, &chunks, range, &tx).await,
            None => read_blobs(&storage, &key, &blobs, range, &tx).await,
        };
        if let Err(error) = result {
            tracing::error!(bucket = %id, %error, "reading an object failed");
            let _ = tx.send(Err(error)).await;
        }
    });
    ReceiverStream::new(rx)
}

async fn read_blobs(
    storage: &Storage,
    key: &DataKey,
    blobs: &[(Uuid, u64)],
    (start, end): (u64, u64),
    tx: &mpsc::Sender<std::io::Result<Bytes>>,
) -> std::io::Result<()> {
    let mut offset = 0u64;
    for (id, size) in blobs {
        let (from, to) = (start.max(offset), end.min(offset + size));
        if from < to
            && !storage
                .blobs
                .read(key, *id, *size, (from - offset, to - offset), tx)
                .await?
        {
            return Ok(());
        }
        offset += size;
    }
    Ok(())
}

/// Reads a range over a chunk manifest: offsets come from the sizes, a binary search finds the
/// first chunk the range touches, and only the frames it touches are decrypted.
async fn read_chunks(
    storage: &Storage,
    bucket: Uuid,
    key: &DataKey,
    chunks: &[(ChunkId, u64)],
    (start, end): (u64, u64),
    tx: &mpsc::Sender<std::io::Result<Bytes>>,
) -> std::io::Result<()> {
    let ends: Vec<u64> = chunks
        .iter()
        .scan(0u64, |total, (_, size)| {
            *total += size;
            Some(*total)
        })
        .collect();
    let first = ends.partition_point(|e| *e <= start);
    for ((id, size), chunk_end) in chunks.iter().zip(&ends).skip(first) {
        let offset = chunk_end - size;
        if offset >= end {
            break;
        }
        let (from, to) = (start.max(offset), end.min(*chunk_end));
        if from < to
            && !storage
                .chunks
                .read(bucket, key, (id, *size), (from - offset, to - offset), tx)
                .await?
        {
            return Ok(());
        }
    }
    Ok(())
}

async fn delete(ctx: &Ctx, bucket: &str, key: &str) -> Result<Response, S3Error> {
    let bucket = ctx.bucket(bucket, true)?;
    if let Some(version) = ctx.query("versionId") {
        // Removes that version for good (a missing one counts as removed, as for objects).
        if let Some(blobs) = ctx
            .storage
            .meta
            .delete_version(&bucket.name, key, version)
            .await?
        {
            ctx.storage.release(blobs).await;
        }
        return Ok(Response::builder()
            .status(StatusCode::NO_CONTENT)
            .header("x-amz-version-id", version)
            .body(Body::empty())
            .unwrap_or_default());
    }
    let blobs = ctx.storage.meta.delete_object(&bucket.name, key).await?;
    ctx.storage.release(blobs).await;
    let mut response = Response::builder().status(StatusCode::NO_CONTENT);
    if ctx.storage.meta.versioning(&bucket.name).await? != Versioning::Off {
        response = response.header("x-amz-delete-marker", "true");
    }
    Ok(response.body(Body::empty()).unwrap_or_default())
}

/// The current version id for the `x-amz-version-id` header: only once the bucket has had
/// versioning enabled.
async fn version_header(ctx: &Ctx, bucket: &str, key: &str) -> Result<Option<String>, S3Error> {
    if ctx.storage.meta.versioning(bucket).await? == Versioning::Off {
        return Ok(None);
    }
    Ok(ctx.storage.meta.current_version(bucket, key).await?)
}

/// `/bucket/key` (or without the leading slash) of `x-amz-copy-source`.
fn copy_source(header: &str) -> Result<(String, String), S3Error> {
    let (path, query) = header.split_once('?').unwrap_or((header, ""));
    if query
        .split('&')
        .any(|p| p.starts_with("versionId=") && p != "versionId=null")
    {
        return Err(S3Error::NotImplemented(
            "versioning is not enabled".to_owned(),
        ));
    }
    let path =
        String::from_utf8(crate::sigv4::percent_decode(path)).map_err(|_| S3Error::InvalidUri)?;
    let path = path.strip_prefix('/').unwrap_or(&path);
    let (bucket, key) = path.split_once('/').ok_or_else(|| {
        S3Error::InvalidArgument("x-amz-copy-source must be /bucket/key".to_owned())
    })?;
    if bucket.is_empty() || key.is_empty() {
        return Err(S3Error::InvalidArgument(
            "x-amz-copy-source must be /bucket/key".to_owned(),
        ));
    }
    Ok((bucket.to_owned(), key.to_owned()))
}

/// Whether the source of a copy is current here: the request came for the target bucket, and a
/// copy must not take an older version of the source (ADR-0139 of opngw).
async fn source_is_current(ctx: &Ctx, bucket: &str, key: &str) -> Result<(), S3Error> {
    let current = match ctx.storage.route(bucket, true, true, true) {
        crate::replication::Route::Local => true,
        crate::replication::Route::QuorumRead => ctx.storage.quorum_read(bucket, key).await,
        _ => false,
    };
    if current {
        Ok(())
    } else {
        Err(S3Error::ServiceUnavailable(
            "The source bucket is not kept on the storage node of the target bucket.".to_owned(),
        ))
    }
}

async fn copy(ctx: &Ctx, bucket: &str, key: &str) -> Result<Response, S3Error> {
    let (source_bucket, source_key) = copy_source(ctx.header("x-amz-copy-source").unwrap_or(""))?;
    let source_bucket = ctx.bucket(&source_bucket, false)?;
    let target = ctx.bucket(bucket, true)?;
    source_is_current(ctx, &source_bucket.name, &source_key).await?;
    let source = ctx
        .storage
        .meta
        .object(&source_bucket.name, &source_key)
        .await?
        .ok_or(S3Error::NoSuchKey)?;
    preconditions(
        ctx,
        "x-amz-copy-source-",
        &source,
        S3Error::PreconditionFailed,
    )?;
    let replace = match ctx.header("x-amz-metadata-directive").unwrap_or("COPY") {
        "COPY" => false,
        "REPLACE" => true,
        _ => {
            return Err(S3Error::InvalidArgument(
                "unknown metadata directive".to_owned(),
            ));
        }
    };
    if !replace && source_bucket.name == target.name && source_key == key {
        return Err(S3Error::InvalidRequest(
            "This copy request is illegal because it is trying to copy an object to itself without changing the object's metadata.".to_owned(),
        ));
    }
    if source.size > MAX_OBJECT {
        return Err(S3Error::InvalidRequest(
            "The specified copy source is larger than the maximum allowable size for a copy source"
                .to_owned(),
        ));
    }
    let headers = if replace {
        stored_headers(ctx)?
    } else {
        source.headers.clone()
    };
    let object = if target.chunks
        && source_bucket.id == target.id
        && let Some(manifest) = source.chunks.clone()
    {
        copy_manifest(ctx, &target, key, &source, manifest, headers).await?
    } else {
        copy_bytes(ctx, &source_bucket, &target, key, source, headers).await?
    };
    Ok(xml(format!(
        "<CopyObjectResult><LastModified>{}</LastModified><ETag>&quot;{}&quot;</ETag></CopyObjectResult>",
        iso(object.modified),
        escape(&object.etag)
    )))
}

/// Copies an object stored as chunks within its bucket: the copy refers to the same chunks
/// (their counts rise with its row), no bytes move (opngw ADR-0161 §2).
async fn copy_manifest(
    ctx: &Ctx,
    bucket: &crate::Bucket,
    key: &str,
    source: &Object,
    manifest: Vec<(ChunkId, u64)>,
    headers: Headers,
) -> Result<Object, S3Error> {
    // The source's chunks stay until the copy refers to them, even if it is deleted meanwhile.
    let hold = ctx
        .storage
        .chunks
        .hold(bucket.id, manifest.iter().map(|(id, _)| *id));
    // A copy's `ETag` is the MD5 of its data, as for a single upload: the source's unless that
    // one is a multipart `ETag`, whose data is then read (not written) once to hash it.
    let etag = if source.etag.len() == 32 && crate::unhex(&source.etag).is_some() {
        source.etag.clone()
    } else {
        let mut stream = read(
            ctx.storage.clone(),
            bucket,
            (Vec::new(), Some(manifest.clone())),
            (0, source.size),
        );
        let mut md5 = md5::Md5::new();
        while let Some(piece) = tokio_stream::StreamExt::next(&mut stream).await {
            md5.update(piece?);
        }
        crate::hex(&md5.finalize())
    };
    let object = Object {
        key: key.to_owned(),
        size: source.size,
        etag,
        headers,
        blobs: Vec::new(),
        chunks: Some(manifest),
        modified: now_millis(),
    };
    let replaced = ctx
        .storage
        .meta
        .put_object(&bucket.name, &object, &quota_only(ctx, bucket))
        .await?;
    drop(hold);
    ctx.storage.release(replaced).await;
    Ok(object)
}

/// Copies an object by reading it and writing it again through the target bucket's write path:
/// re-encrypted under the target's keys, as buckets never share blobs or chunks.
async fn copy_bytes(
    ctx: &Ctx,
    source_bucket: &crate::Bucket,
    target: &crate::Bucket,
    key: &str,
    source: Object,
    headers: Headers,
) -> Result<Object, S3Error> {
    let written = write_through(
        ctx,
        source_bucket,
        target,
        (source.blobs, source.chunks),
        source.size,
    )
    .await?;
    let object = Object {
        key: key.to_owned(),
        size: written.size,
        etag: crate::hex(&written.md5),
        headers,
        blobs: written.blobs.clone(),
        chunks: written.chunks.clone(),
        modified: now_millis(),
    };
    let replaced = match ctx
        .storage
        .meta
        .put_object(&target.name, &object, &quota_only(ctx, target))
        .await
    {
        Ok(replaced) => replaced,
        Err(error) => {
            ctx.storage.release(written.blob_ids()).await;
            return Err(error.into());
        }
    };
    drop(written.hold);
    ctx.storage.release(replaced).await;
    Ok(object)
}

/// Reads `size` bytes of `data` from `source` and writes them to `target` the way it writes
/// now (as chunks if `target.chunks`, otherwise as a blob), under the target's keys.
pub(super) async fn write_through(
    ctx: &Ctx,
    source: &crate::Bucket,
    target: &crate::Bucket,
    data: Data,
    size: u64,
) -> Result<Stored, S3Error> {
    let mut writer = ctx.storage.writer(target, target.chunks).await?;
    let mut stream = read(ctx.storage.clone(), source, data, (0, size));
    let mut failed = None;
    while let Some(piece) = tokio_stream::StreamExt::next(&mut stream).await {
        match piece {
            Ok(piece) => {
                if let Err(error) = writer.write(&piece).await {
                    failed = Some(error);
                    break;
                }
            }
            Err(error) => {
                failed = Some(error);
                break;
            }
        }
    }
    if let Some(error) = failed {
        writer.discard().await;
        return Err(error.into());
    }
    Ok(writer.finish().await?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ranges() {
        assert_eq!(range("bytes=0-9", 100), Ok(Some((0, 10))));
        assert_eq!(range("bytes=90-", 100), Ok(Some((90, 100))));
        assert_eq!(range("bytes=-10", 100), Ok(Some((90, 100))));
        assert_eq!(range("bytes=-200", 100), Ok(Some((0, 100))));
        assert_eq!(range("bytes=50-500", 100), Ok(Some((50, 100))));
        assert_eq!(
            range("bytes=100-", 100),
            Err(S3Error::InvalidRange { size: 100 })
        );
        assert_eq!(range("bytes=0-1,5-6", 100), Ok(None));
        assert_eq!(range("items=0-1", 100), Ok(None));
    }

    #[test]
    fn etags_and_copy_sources() {
        assert!(etag_matches("\"abc\", \"def\"", "def"));
        assert!(etag_matches("W/\"abc\"", "abc"));
        assert!(etag_matches("*", "abc"));
        assert!(!etag_matches("\"abc\"", "abd"));
        assert_eq!(
            copy_source("/photos/a%20b.jpg?versionId=null").ok(),
            Some(("photos".to_owned(), "a b.jpg".to_owned()))
        );
        assert!(copy_source("photos").is_err());
        assert!(copy_source("photos/a?versionId=3").is_err());
    }
}
