//! Bucket operations: list buckets, list objects (v1 and v2), batch delete, location,
//! versioning. Buckets themselves are created and removed in the control plane.

use std::fmt::Write as _;

use axum::body::Body;
use axum::response::Response;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use http::{Method, StatusCode};

use super::{Ctx, NS, S3Error, body, empty, iso, xml};
use crate::meta::Entry;
use crate::sigv4::uri_encode;
use crate::xml::escape;

/// Most keys in one listing or batch delete.
const MAX_KEYS: u32 = 1000;
/// Largest batch delete document.
const MAX_DELETE_BODY: u64 = 2 * 1024 * 1024;
/// Sorts after every key that starts with a given prefix.
const AFTER_PREFIX: char = '\u{10FFFF}';

pub(super) async fn dispatch(ctx: &Ctx, bucket: &str, body: Body) -> Result<Response, S3Error> {
    match ctx.method {
        Method::GET if ctx.has("location") => {
            ctx.bucket(bucket, false)?;
            Ok(xml(format!(
                "<LocationConstraint xmlns=\"{NS}\"></LocationConstraint>"
            )))
        }
        Method::GET if ctx.has("versioning") => {
            let bucket = ctx.bucket(bucket, false)?;
            let status = ctx.storage.meta.versioning(&bucket.name).await?.status();
            Ok(xml(match status {
                Some(status) => format!(
                    "<VersioningConfiguration xmlns=\"{NS}\"><Status>{status}</Status></VersioningConfiguration>"
                ),
                None => format!("<VersioningConfiguration xmlns=\"{NS}\"/>"),
            }))
        }
        Method::PUT if ctx.has("versioning") => {
            super::config::put_versioning(ctx, bucket, body).await
        }
        Method::GET if ctx.has("lifecycle") => super::config::get_lifecycle(ctx, bucket).await,
        Method::PUT if ctx.has("lifecycle") => {
            super::config::put_lifecycle(ctx, bucket, body).await
        }
        Method::DELETE if ctx.has("lifecycle") => {
            super::config::delete_lifecycle(ctx, bucket).await
        }
        Method::GET if ctx.has("versions") => super::config::list_versions(ctx, bucket).await,
        Method::GET if ctx.has("uploads") => Err(S3Error::NotImplemented(
            "listing uploads is not supported".to_owned(),
        )),
        Method::GET => list_objects(ctx, bucket).await,
        Method::HEAD => {
            ctx.bucket(bucket, false)?;
            Ok(empty(StatusCode::OK))
        }
        Method::POST if ctx.has("delete") => delete_objects(ctx, bucket, body).await,
        Method::PUT | Method::DELETE => Err(S3Error::InvalidRequest(
            "buckets are created and removed in opngw, not through the S3 API".to_owned(),
        )),
        _ => Err(S3Error::MethodNotAllowed),
    }
}

pub(super) fn list_buckets(ctx: &Ctx) -> Response {
    let owner = ctx.key.tenant;
    let buckets = ctx.storage.visible(&ctx.key);
    let mut out = format!(
        "<ListAllMyBucketsResult xmlns=\"{NS}\"><Owner><ID>{owner}</ID><DisplayName>{owner}</DisplayName></Owner><Buckets>"
    );
    let created = ctx.storage.created();
    for bucket in buckets {
        let _ = write!(
            out,
            "<Bucket><Name>{}</Name><CreationDate>{}</CreationDate></Bucket>",
            escape(&bucket.name),
            iso(created.get(&bucket.name).copied().unwrap_or_default())
        );
    }
    out.push_str("</Buckets></ListAllMyBucketsResult>");
    xml(out)
}

/// One page of a listing.
struct Listing {
    contents: Vec<Entry>,
    prefixes: Vec<String>,
    truncated: bool,
    /// Where the next page starts.
    next: String,
    /// The last key or common prefix returned (v1 `NextMarker`).
    last: String,
}

async fn list(
    ctx: &Ctx,
    bucket: &str,
    prefix: &str,
    delimiter: &str,
    start: String,
    max: u32,
) -> Result<Listing, S3Error> {
    let mut listing = Listing {
        contents: Vec::new(),
        prefixes: Vec::new(),
        truncated: false,
        next: start.clone(),
        last: String::new(),
    };
    let mut cursor = start;
    let mut count = 0u32;
    'pages: loop {
        let batch = ctx
            .storage
            .meta
            .list(bucket, prefix, &cursor, MAX_KEYS)
            .await?;
        if batch.is_empty() {
            break;
        }
        for entry in batch {
            if !entry.key.starts_with(prefix) {
                break 'pages;
            }
            if count == max {
                listing.truncated = true;
                break 'pages;
            }
            count += 1;
            let common = (!delimiter.is_empty())
                .then(|| entry.key[prefix.len()..].find(delimiter))
                .flatten()
                .map(|i| entry.key[..prefix.len() + i + delimiter.len()].to_owned());
            if let Some(common) = common {
                cursor = format!("{common}{AFTER_PREFIX}");
                listing.next.clone_from(&cursor);
                listing.last.clone_from(&common);
                listing.prefixes.push(common);
                // Skip the rest of the common prefix with a fresh query.
                continue 'pages;
            }
            cursor.clone_from(&entry.key);
            listing.next.clone_from(&entry.key);
            listing.last.clone_from(&entry.key);
            listing.contents.push(entry);
        }
    }
    Ok(listing)
}

/// Where a listing starts: after the continuation token or `start-after` (v2), after the
/// marker (v1).
fn start(ctx: &Ctx, v2: bool, prefix: &str, delimiter: &str) -> Result<String, S3Error> {
    if v2 {
        return match ctx.query("continuation-token") {
            Some(token) => URL_SAFE_NO_PAD
                .decode(token)
                .ok()
                .and_then(|b| String::from_utf8(b).ok())
                .ok_or_else(|| {
                    S3Error::InvalidArgument(
                        "The continuation token provided is incorrect".to_owned(),
                    )
                }),
            None => Ok(ctx.query("start-after").unwrap_or("").to_owned()),
        };
    }
    let marker = ctx.query("marker").unwrap_or("");
    // A common prefix as marker continues after everything below it.
    Ok(
        if !delimiter.is_empty() && marker.ends_with(delimiter) && marker.starts_with(prefix) {
            format!("{marker}{AFTER_PREFIX}")
        } else {
            marker.to_owned()
        },
    )
}

async fn list_objects(ctx: &Ctx, bucket: &str) -> Result<Response, S3Error> {
    let bucket = ctx.bucket(bucket, false)?;
    let v2 = ctx.query("list-type") == Some("2");
    let prefix = ctx.query("prefix").unwrap_or("");
    let delimiter = ctx.query("delimiter").unwrap_or("");
    let max = match ctx.query("max-keys") {
        Some(v) => v
            .parse::<u32>()
            .map_err(|_| S3Error::InvalidArgument("max-keys must be a number".to_owned()))?
            .min(MAX_KEYS),
        None => MAX_KEYS,
    };
    let url = match ctx.query("encoding-type") {
        None => false,
        Some("url") => true,
        Some(_) => {
            return Err(S3Error::InvalidArgument(
                "encoding-type must be url".to_owned(),
            ));
        }
    };
    let encode = |text: &str| {
        if url {
            uri_encode(text.as_bytes(), false)
        } else {
            escape(text)
        }
    };
    let token = ctx.query("continuation-token");
    let start = start(ctx, v2, prefix, delimiter)?;
    let listing = list(ctx, &bucket.name, prefix, delimiter, start, max).await?;
    let mut out = format!(
        "<ListBucketResult xmlns=\"{NS}\"><Name>{}</Name><Prefix>{}</Prefix><MaxKeys>{max}</MaxKeys><IsTruncated>{}</IsTruncated>",
        escape(&bucket.name),
        encode(prefix),
        listing.truncated
    );
    if !delimiter.is_empty() {
        let _ = write!(out, "<Delimiter>{}</Delimiter>", encode(delimiter));
    }
    if url {
        out.push_str("<EncodingType>url</EncodingType>");
    }
    if v2 {
        let _ = write!(
            out,
            "<KeyCount>{}</KeyCount>",
            listing.contents.len() + listing.prefixes.len()
        );
        if let Some(token) = token {
            let _ = write!(
                out,
                "<ContinuationToken>{}</ContinuationToken>",
                escape(token)
            );
        }
        if let Some(after) = ctx.query("start-after") {
            let _ = write!(out, "<StartAfter>{}</StartAfter>", encode(after));
        }
        if listing.truncated {
            let _ = write!(
                out,
                "<NextContinuationToken>{}</NextContinuationToken>",
                URL_SAFE_NO_PAD.encode(listing.next.as_bytes())
            );
        }
    } else {
        let _ = write!(
            out,
            "<Marker>{}</Marker>",
            encode(ctx.query("marker").unwrap_or(""))
        );
        if listing.truncated {
            let _ = write!(out, "<NextMarker>{}</NextMarker>", encode(&listing.last));
        }
    }
    for entry in &listing.contents {
        let _ = write!(
            out,
            "<Contents><Key>{}</Key><LastModified>{}</LastModified><ETag>&quot;{}&quot;</ETag><Size>{}</Size><StorageClass>STANDARD</StorageClass></Contents>",
            encode(&entry.key),
            iso(entry.modified),
            escape(&entry.etag),
            entry.size
        );
    }
    for prefix in &listing.prefixes {
        let _ = write!(
            out,
            "<CommonPrefixes><Prefix>{}</Prefix></CommonPrefixes>",
            encode(prefix)
        );
    }
    out.push_str("</ListBucketResult>");
    Ok(xml(out))
}

async fn delete_objects(ctx: &Ctx, bucket: &str, body: Body) -> Result<Response, S3Error> {
    let bucket = ctx.bucket(bucket, true)?;
    let document = body::small(ctx, body, MAX_DELETE_BODY).await?;
    let root = crate::xml::parse(&document).map_err(|_| S3Error::MalformedXml)?;
    if root.name != "Delete" {
        return Err(S3Error::MalformedXml);
    }
    let quiet = root.text_of("Quiet") == Some("true");
    let keys: Vec<&str> = root
        .all("Object")
        .map(|o| {
            o.child("Key")
                .map(|k| k.text.as_str())
                .ok_or(S3Error::MalformedXml)
        })
        .collect::<Result<_, _>>()?;
    if keys.is_empty() || keys.len() > MAX_KEYS as usize {
        return Err(S3Error::MalformedXml);
    }
    let mut out = format!("<DeleteResult xmlns=\"{NS}\">");
    for key in keys {
        match ctx.storage.meta.delete_object(&bucket.name, key).await {
            Ok(blobs) => {
                ctx.storage.release(blobs).await;
                if !quiet {
                    let _ = write!(out, "<Deleted><Key>{}</Key></Deleted>", escape(key));
                }
            }
            Err(error) => {
                tracing::error!(%error, "deleting an object failed");
                let _ = write!(
                    out,
                    "<Error><Key>{}</Key><Code>InternalError</Code><Message>We encountered an internal error. Please try again.</Message></Error>",
                    escape(key)
                );
            }
        }
    }
    out.push_str("</DeleteResult>");
    Ok(xml(out))
}
