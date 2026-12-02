//! The S3 API, path-style (`/<bucket>/<key>`): every request is signed (`SigV4`), the access key
//! must allow the bucket, and the operation is chosen by method, path and query as S3 does.

mod body;
mod bucket;
mod error;
mod multipart;
mod object;

use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::extract::{Request, State};
use axum::response::Response;
use http::{HeaderMap, HeaderValue, Method};
use time::OffsetDateTime;
use time::macros::format_description;

pub use error::S3Error;

use crate::sigv4::{self, Verified};
use crate::store::{AccessKey, Bucket, Storage};

/// The S3 namespace of response documents.
const NS: &str = "http://s3.amazonaws.com/doc/2006-03-01/";
/// Longest key in bytes.
const MAX_KEY: usize = 1024;
/// Largest single upload, part or copy (5 GiB, as S3).
const MAX_OBJECT: u64 = 5 * 1024 * 1024 * 1024;
/// Query parameters of operations that are not supported.
const UNSUPPORTED: [&str; 16] = [
    "acl",
    "analytics",
    "attributes",
    "cors",
    "encryption",
    "inventory",
    "legal-hold",
    "lifecycle",
    "logging",
    "notification",
    "policy",
    "replication",
    "restore",
    "retention",
    "tagging",
    "website",
];

/// The S3 API of a storage node.
pub fn router(storage: Arc<Storage>) -> Router {
    Router::new().fallback(handle).with_state(storage)
}

async fn handle(State(storage): State<Arc<Storage>>, request: Request) -> Response {
    let id = uuid::Uuid::now_v7().simple().to_string();
    let head = request.method() == Method::HEAD;
    let mut response = match serve(storage, request).await {
        Ok(response) => response,
        Err(error) => error.response(head, &id),
    };
    if let Ok(value) = HeaderValue::from_str(&id) {
        response.headers_mut().insert("x-amz-request-id", value);
    }
    response
}

/// One authenticated request.
pub(crate) struct Ctx {
    storage: Arc<Storage>,
    key: AccessKey,
    verified: Verified,
    method: Method,
    headers: HeaderMap,
    query: Vec<(String, String)>,
}

impl Ctx {
    fn query(&self, name: &str) -> Option<&str> {
        self.query
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }

    fn has(&self, name: &str) -> bool {
        self.query.iter().any(|(k, _)| k == name)
    }

    fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name).and_then(|v| v.to_str().ok())
    }

    /// The bucket, if the key may use it.
    fn bucket(&self, name: &str, write: bool) -> Result<Bucket, S3Error> {
        let bucket = self.storage.bucket(name).ok_or(S3Error::NoSuchBucket)?;
        if self.key.allows(&bucket, write) {
            Ok(bucket)
        } else {
            Err(S3Error::AccessDenied)
        }
    }
}

async fn serve(storage: Arc<Storage>, request: Request) -> Result<Response, S3Error> {
    let (parts, body) = request.into_parts();
    let mut headers = parts.headers;
    // HTTP/2 carries the host in the authority.
    if !headers.contains_key(http::header::HOST)
        && let Some(authority) = parts.uri.authority()
        && let Ok(value) = HeaderValue::from_str(authority.as_str())
    {
        headers.insert(http::header::HOST, value);
    }
    let path = parts.uri.path();
    let raw_query = parts.uri.query().unwrap_or("");
    let verified = sigv4::verify(
        &sigv4::Request {
            method: &parts.method,
            path,
            query: raw_query,
            headers: &headers,
        },
        OffsetDateTime::now_utc(),
        &|id| storage.key(id).map(|k| k.secret),
    )?;
    let key = storage
        .key(&verified.access_key)
        .ok_or(S3Error::InvalidAccessKeyId)?;
    let (bucket, object) = split_path(path)?;
    let ctx = Ctx {
        storage,
        key,
        verified,
        method: parts.method,
        headers,
        query: query_pairs(raw_query),
    };
    if let Some(name) = UNSUPPORTED.iter().find(|n| ctx.has(n)) {
        return Err(S3Error::NotImplemented(format!("?{name} is not supported")));
    }
    match (bucket, object) {
        (None, _) if ctx.method == Method::GET => Ok(bucket::list_buckets(&ctx)),
        (None, _) => Err(S3Error::MethodNotAllowed),
        (Some(bucket), None) => bucket::dispatch(&ctx, &bucket, body).await,
        (Some(bucket), Some(key)) => object::dispatch(&ctx, &bucket, &key, body).await,
    }
}

/// Bucket and key from a path-style path.
fn split_path(path: &str) -> Result<(Option<String>, Option<String>), S3Error> {
    let decode = |text: &str| {
        String::from_utf8(sigv4::percent_decode(text)).map_err(|_| S3Error::InvalidUri)
    };
    let path = path.strip_prefix('/').unwrap_or(path);
    let (bucket, key) = path.split_once('/').unwrap_or((path, ""));
    let bucket = decode(bucket)?;
    let key = decode(key)?;
    if key.len() > MAX_KEY {
        return Err(S3Error::KeyTooLong);
    }
    Ok((
        (!bucket.is_empty()).then_some(bucket),
        (!key.is_empty()).then_some(key),
    ))
}

fn query_pairs(query: &str) -> Vec<(String, String)> {
    query
        .split('&')
        .filter(|p| !p.is_empty())
        .map(|pair| {
            let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
            let decode = |t: &str| {
                String::from_utf8_lossy(&sigv4::percent_decode(&t.replace('+', " "))).into_owned()
            };
            (decode(k), decode(v))
        })
        .collect()
}

/// An XML response.
fn xml(body: impl std::fmt::Display) -> Response {
    Response::builder()
        .header(http::header::CONTENT_TYPE, "application/xml")
        .body(Body::from(format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n{body}"
        )))
        .unwrap_or_default()
}

/// An empty response with this status.
fn empty(status: http::StatusCode) -> Response {
    Response::builder()
        .status(status)
        .body(Body::empty())
        .unwrap_or_default()
}

fn datetime(millis: i64) -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp_nanos(i128::from(millis) * 1_000_000)
        .unwrap_or(OffsetDateTime::UNIX_EPOCH)
}

/// `2009-10-12T17:50:30.000Z`, as S3 writes times in documents.
fn iso(millis: i64) -> String {
    datetime(millis)
        .format(format_description!(
            "[year]-[month]-[day]T[hour]:[minute]:[second].[subsecond digits:3]Z"
        ))
        .unwrap_or_default()
}

const HTTP_DATE: &[time::format_description::BorrowedFormatItem<'static>] = format_description!(
    "[weekday repr:short], [day] [month repr:short] [year] [hour]:[minute]:[second] GMT"
);

/// `Sun, 06 Nov 1994 08:49:37 GMT`.
fn http_date(millis: i64) -> String {
    datetime(millis).format(HTTP_DATE).unwrap_or_default()
}

/// Seconds since the epoch of an HTTP date.
fn parse_http_date(text: &str) -> Option<i64> {
    time::PrimitiveDateTime::parse(text.trim(), HTTP_DATE)
        .ok()
        .map(|t| t.assume_utc().unix_timestamp())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths_and_dates() {
        assert_eq!(
            split_path("/photos/2024/a%20b.jpg").ok(),
            Some((Some("photos".to_owned()), Some("2024/a b.jpg".to_owned())))
        );
        assert_eq!(
            split_path("/photos").ok(),
            Some((Some("photos".to_owned()), None))
        );
        assert_eq!(split_path("/").ok(), Some((None, None)));
        assert!(split_path(&format!("/b/{}", "k".repeat(1025))).is_err());
        assert_eq!(http_date(784_111_777_000), "Sun, 06 Nov 1994 08:49:37 GMT");
        assert_eq!(
            parse_http_date("Sun, 06 Nov 1994 08:49:37 GMT"),
            Some(784_111_777)
        );
        assert_eq!(iso(1_255_369_830_123), "2009-10-12T17:50:30.123Z");
    }
}
