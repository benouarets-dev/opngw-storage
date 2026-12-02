//! AWS Signature Version 4 as S3 uses it: the `Authorization` header and presigned URLs (query
//! parameters), with the payload hash, unsigned payloads and streaming (`aws-chunked`) payloads
//! whose chunks are signed one after another ([`Signer`]).

use std::fmt::Write as _;
use std::time::Duration;

use http::{HeaderMap, Method};
use ring::{digest, hmac};
use time::{OffsetDateTime, PrimitiveDateTime, macros::format_description};

use crate::hex;

/// The only algorithm.
pub const ALGORITHM: &str = "AWS4-HMAC-SHA256";
/// Payload hash of requests whose body is not signed.
pub const UNSIGNED: &str = "UNSIGNED-PAYLOAD";
const STREAMING_SIGNED: &str = "STREAMING-AWS4-HMAC-SHA256-PAYLOAD";
const STREAMING_SIGNED_TRAILER: &str = "STREAMING-AWS4-HMAC-SHA256-PAYLOAD-TRAILER";
const STREAMING_UNSIGNED_TRAILER: &str = "STREAMING-UNSIGNED-PAYLOAD-TRAILER";
/// Hash of the empty string.
pub const EMPTY_SHA256: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
/// Largest clock difference for header-signed requests (as S3).
const MAX_SKEW: Duration = Duration::from_mins(15);
/// Longest validity of a presigned URL (seven days, as S3).
const MAX_EXPIRES: u64 = 604_800;

/// Why a request is not authenticated. Each maps to an S3 error code.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum AuthError {
    /// No signature at all.
    #[error("anonymous requests are not allowed")]
    Missing,
    /// The header or query parameters cannot be read.
    #[error("the authorization is malformed")]
    Malformed,
    /// No such access key.
    #[error("the access key does not exist")]
    UnknownKey,
    /// The signature does not match.
    #[error("the signature does not match")]
    Signature,
    /// The request time is too far from the server time.
    #[error("the request time is too far from the server time")]
    Skewed,
    /// A presigned URL has expired (or is not valid yet).
    #[error("the request has expired")]
    Expired,
    /// The payload hash is neither a hash nor a known payload kind.
    #[error("the payload kind is not supported")]
    Payload,
}

/// What the signature says about the body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Payload {
    /// Not signed (`UNSIGNED-PAYLOAD`, presigned URLs).
    Unsigned,
    /// The body's SHA-256, checked once it is read.
    Sha256([u8; 32]),
    /// `aws-chunked` framing; chunks are signed or not, a trailer follows or not.
    Streaming {
        /// Each chunk carries a signature chained to the seed signature.
        signed: bool,
        /// Trailing headers (checksums) follow the last chunk.
        trailer: bool,
    },
}

/// The request, as it arrived.
#[derive(Debug, Clone, Copy)]
pub struct Request<'a> {
    /// Method.
    pub method: &'a Method,
    /// Path as sent, percent-encoded.
    pub path: &'a str,
    /// Query as sent, without `?`.
    pub query: &'a str,
    /// Headers (with `host`).
    pub headers: &'a HeaderMap,
}

/// An authenticated request.
#[derive(Debug, Clone)]
pub struct Verified {
    /// Access key id.
    pub access_key: String,
    /// The body's signature kind.
    pub payload: Payload,
    /// Signs and checks chunks of a streaming payload.
    pub signer: Signer,
    /// The request's signature, the seed of the chunk signature chain.
    pub signature: String,
}

/// Chunk and trailer signatures of one request.
#[derive(Clone)]
pub struct Signer {
    key: hmac::Key,
    datetime: String,
    scope: String,
}

impl std::fmt::Debug for Signer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Signer")
            .field("scope", &self.scope)
            .finish_non_exhaustive()
    }
}

impl Signer {
    /// A signer for `secret` at `datetime` (`YYYYMMDDTHHMMSSZ`) in `region`.
    #[must_use]
    pub fn new(secret: &str, datetime: &str, region: &str) -> Self {
        let date = datetime.get(..8).unwrap_or_default();
        let scope = format!("{date}/{region}/s3/aws4_request");
        Self {
            key: signing_key(secret, date, region),
            datetime: datetime.to_owned(),
            scope,
        }
    }

    fn sign(&self, string_to_sign: &str) -> String {
        hex(hmac::sign(&self.key, string_to_sign.as_bytes()).as_ref())
    }

    fn check(&self, string_to_sign: &str, signature: &str) -> bool {
        crate::unhex(signature).is_some_and(|tag| {
            tag.len() == 32 && hmac::verify(&self.key, string_to_sign.as_bytes(), &tag).is_ok()
        })
    }

    fn chunk_string(&self, previous: &str, chunk_sha256: &[u8]) -> String {
        format!(
            "AWS4-HMAC-SHA256-PAYLOAD\n{}\n{}\n{previous}\n{EMPTY_SHA256}\n{}",
            self.datetime,
            self.scope,
            hex(chunk_sha256)
        )
    }

    fn trailer_string(&self, previous: &str, trailer: &[u8]) -> String {
        format!(
            "AWS4-HMAC-SHA256-TRAILER\n{}\n{}\n{previous}\n{}",
            self.datetime,
            self.scope,
            hex(digest::digest(&digest::SHA256, trailer).as_ref())
        )
    }

    /// Signature of a chunk with this SHA-256, chained to the `previous` signature.
    #[must_use]
    pub fn chunk(&self, previous: &str, chunk_sha256: &[u8]) -> String {
        self.sign(&self.chunk_string(previous, chunk_sha256))
    }

    /// Whether `signature` signs the chunk with this SHA-256 after `previous`.
    #[must_use]
    pub fn check_chunk(&self, previous: &str, chunk_sha256: &[u8], signature: &str) -> bool {
        self.check(&self.chunk_string(previous, chunk_sha256), signature)
    }

    /// Signature of the trailing headers (each line `name:value\n`).
    #[must_use]
    pub fn trailer(&self, previous: &str, trailer: &[u8]) -> String {
        self.sign(&self.trailer_string(previous, trailer))
    }

    /// Whether `signature` signs these trailing headers.
    #[must_use]
    pub fn check_trailer(&self, previous: &str, trailer: &[u8], signature: &str) -> bool {
        self.check(&self.trailer_string(previous, trailer), signature)
    }

    /// Signs a request (for clients and tests): the `Authorization` header value for these
    /// signed headers, which must all be present in `request.headers`.
    #[must_use]
    pub fn authorization(&self, access_key: &str, request: &Request<'_>, signed: &str) -> String {
        let payload = request
            .headers
            .get("x-amz-content-sha256")
            .and_then(|v| v.to_str().ok())
            .unwrap_or(UNSIGNED);
        let query = query_pairs(request.query);
        let canonical = canonical_request(request, &query, signed, payload);
        let signature = self.sign(&self.string_to_sign(&canonical));
        format!(
            "{ALGORITHM} Credential={access_key}/{}, SignedHeaders={signed}, Signature={signature}",
            self.scope
        )
    }

    /// Presigns a GET-style request (for clients and tests): the query to append, signing only
    /// `host`.
    #[must_use]
    pub fn presign(&self, access_key: &str, request: &Request<'_>, expires: u64) -> String {
        let credential = uri_encode(format!("{access_key}/{}", self.scope).as_bytes(), true);
        let mut query = request.query.to_owned();
        if !query.is_empty() {
            query.push('&');
        }
        let _ = write!(
            query,
            "X-Amz-Algorithm={ALGORITHM}&X-Amz-Credential={credential}&X-Amz-Date={}&X-Amz-Expires={expires}&X-Amz-SignedHeaders=host",
            self.datetime
        );
        let pairs = query_pairs(&query);
        let canonical = canonical_request(
            &Request {
                query: &query,
                ..*request
            },
            &pairs,
            "host",
            UNSIGNED,
        );
        let signature = self.sign(&self.string_to_sign(&canonical));
        format!("{query}&X-Amz-Signature={signature}")
    }

    fn string_to_sign(&self, canonical: &str) -> String {
        format!(
            "{ALGORITHM}\n{}\n{}\n{}",
            self.datetime,
            self.scope,
            hex(digest::digest(&digest::SHA256, canonical.as_bytes()).as_ref())
        )
    }
}

fn signing_key(secret: &str, date: &str, region: &str) -> hmac::Key {
    let mut key = format!("AWS4{secret}").into_bytes();
    for part in [date, region, "s3", "aws4_request"] {
        key = hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, &key), part.as_bytes())
            .as_ref()
            .to_vec();
    }
    hmac::Key::new(hmac::HMAC_SHA256, &key)
}

/// Checks a request's signature. `secret` returns the secret of an access key.
///
/// # Errors
///
/// Returns why the request is not authenticated.
pub fn verify(
    request: &Request<'_>,
    now: OffsetDateTime,
    secret: &dyn Fn(&str) -> Option<String>,
) -> Result<Verified, AuthError> {
    let query = query_pairs(request.query);
    if query.iter().any(|(k, _)| k == "X-Amz-Algorithm") {
        return verify_query(request, &query, now, secret);
    }
    let header = request
        .headers
        .get(http::header::AUTHORIZATION)
        .ok_or(AuthError::Missing)?
        .to_str()
        .map_err(|_| AuthError::Malformed)?;
    let fields = header
        .strip_prefix(ALGORITHM)
        .filter(|f| f.starts_with(' '))
        .ok_or(AuthError::Malformed)?;
    let (mut credential, mut signed, mut signature) = (None, None, None);
    for field in fields.split(',') {
        match field.trim().split_once('=') {
            Some(("Credential", v)) => credential = Some(v),
            Some(("SignedHeaders", v)) => signed = Some(v),
            Some(("Signature", v)) => signature = Some(v),
            _ => return Err(AuthError::Malformed),
        }
    }
    let (credential, signed, signature) = (
        credential.ok_or(AuthError::Malformed)?,
        signed.ok_or(AuthError::Malformed)?,
        signature.ok_or(AuthError::Malformed)?,
    );
    let datetime = header_str(request.headers, "x-amz-date").ok_or(AuthError::Malformed)?;
    let time = parse_datetime(datetime).ok_or(AuthError::Malformed)?;
    if (now - time).unsigned_abs() > MAX_SKEW {
        return Err(AuthError::Skewed);
    }
    // The payload claim must be signed, or it could be swapped for `UNSIGNED-PAYLOAD`.
    let names: Vec<&str> = signed.split(';').collect();
    if !names.contains(&"host") || !names.contains(&"x-amz-content-sha256") {
        return Err(AuthError::Malformed);
    }
    let payload_text =
        header_str(request.headers, "x-amz-content-sha256").ok_or(AuthError::Malformed)?;
    let payload = parse_payload(payload_text)?;
    let canonical = canonical_request(request, &query, signed, payload_text);
    check(credential, datetime, &canonical, signature, secret).map(|(access_key, signer)| {
        Verified {
            access_key,
            payload,
            signer,
            signature: signature.to_owned(),
        }
    })
}

fn verify_query(
    request: &Request<'_>,
    query: &[(String, String)],
    now: OffsetDateTime,
    secret: &dyn Fn(&str) -> Option<String>,
) -> Result<Verified, AuthError> {
    let get = |name: &str| {
        query
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
            .ok_or(AuthError::Malformed)
    };
    if get("X-Amz-Algorithm")? != ALGORITHM {
        return Err(AuthError::Malformed);
    }
    let credential = get("X-Amz-Credential")?;
    let datetime = get("X-Amz-Date")?;
    let signed = get("X-Amz-SignedHeaders")?;
    let signature = get("X-Amz-Signature")?;
    let expires: u64 = get("X-Amz-Expires")?
        .parse()
        .map_err(|_| AuthError::Malformed)?;
    if expires == 0 || expires > MAX_EXPIRES || !signed.split(';').any(|h| h == "host") {
        return Err(AuthError::Malformed);
    }
    let time = parse_datetime(datetime).ok_or(AuthError::Malformed)?;
    let expires =
        time::Duration::seconds(i64::try_from(expires).map_err(|_| AuthError::Malformed)?);
    if now < time - MAX_SKEW || now > time + expires {
        return Err(AuthError::Expired);
    }
    let without: Vec<(String, String)> = query
        .iter()
        .filter(|(k, _)| k != "X-Amz-Signature")
        .cloned()
        .collect();
    let payload_text = header_str(request.headers, "x-amz-content-sha256")
        .filter(|_| signed.split(';').any(|h| h == "x-amz-content-sha256"))
        .unwrap_or(UNSIGNED);
    let payload = match parse_payload(payload_text)? {
        p @ (Payload::Unsigned | Payload::Sha256(_)) => p,
        Payload::Streaming { .. } => return Err(AuthError::Payload),
    };
    let canonical = canonical_request(request, &without, signed, payload_text);
    check(credential, datetime, &canonical, signature, secret).map(|(access_key, signer)| {
        Verified {
            access_key,
            payload,
            signer,
            signature: signature.to_owned(),
        }
    })
}

fn check(
    credential: &str,
    datetime: &str,
    canonical: &str,
    signature: &str,
    secret: &dyn Fn(&str) -> Option<String>,
) -> Result<(String, Signer), AuthError> {
    let mut parts = credential.split('/');
    let (Some(key), Some(date), Some(region), Some("s3"), Some("aws4_request"), None) = (
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
    ) else {
        return Err(AuthError::Malformed);
    };
    if !datetime.starts_with(date) || date.len() != 8 || region.is_empty() {
        return Err(AuthError::Malformed);
    }
    let secret = secret(key).ok_or(AuthError::UnknownKey)?;
    let signer = Signer::new(&secret, datetime, region);
    if signer.check(&signer.string_to_sign(canonical), signature) {
        Ok((key.to_owned(), signer))
    } else {
        Err(AuthError::Signature)
    }
}

fn parse_payload(text: &str) -> Result<Payload, AuthError> {
    Ok(match text {
        UNSIGNED => Payload::Unsigned,
        STREAMING_SIGNED => Payload::Streaming {
            signed: true,
            trailer: false,
        },
        STREAMING_SIGNED_TRAILER => Payload::Streaming {
            signed: true,
            trailer: true,
        },
        STREAMING_UNSIGNED_TRAILER => Payload::Streaming {
            signed: false,
            trailer: true,
        },
        hash => Payload::Sha256(
            crate::unhex(hash)
                .and_then(|b| <[u8; 32]>::try_from(b).ok())
                .ok_or(AuthError::Payload)?,
        ),
    })
}

fn header_str<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers.get(name).and_then(|v| v.to_str().ok())
}

/// `YYYYMMDDTHHMMSSZ`.
fn parse_datetime(text: &str) -> Option<OffsetDateTime> {
    let format = format_description!("[year][month][day]T[hour][minute][second]Z");
    PrimitiveDateTime::parse(text, format)
        .ok()
        .map(PrimitiveDateTime::assume_utc)
}

/// Formats a time as `SigV4` wants it (`YYYYMMDDTHHMMSSZ`).
#[must_use]
pub fn format_datetime(time: OffsetDateTime) -> String {
    let format = format_description!("[year][month][day]T[hour][minute][second]Z");
    time.format(format).unwrap_or_default()
}

/// Decoded query pairs, in their order.
fn query_pairs(query: &str) -> Vec<(String, String)> {
    query
        .split('&')
        .filter(|p| !p.is_empty())
        .map(|pair| {
            let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
            (
                String::from_utf8_lossy(&percent_decode(k)).into_owned(),
                String::from_utf8_lossy(&percent_decode(v)).into_owned(),
            )
        })
        .collect()
}

fn canonical_request(
    request: &Request<'_>,
    query: &[(String, String)],
    signed: &str,
    payload: &str,
) -> String {
    let path = uri_encode(&percent_decode(request.path), false);
    let path = if path.is_empty() {
        "/".to_owned()
    } else {
        path
    };
    let mut pairs: Vec<(String, String)> = query
        .iter()
        .map(|(k, v)| {
            (
                uri_encode(k.as_bytes(), true),
                uri_encode(v.as_bytes(), true),
            )
        })
        .collect();
    pairs.sort();
    let query = pairs
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&");
    let headers = signed.split(';').fold(String::new(), |mut out, name| {
        let values: Vec<String> = request
            .headers
            .get_all(name)
            .iter()
            .map(|v| {
                String::from_utf8_lossy(v.as_bytes())
                    .split_whitespace()
                    .collect::<Vec<_>>()
                    .join(" ")
            })
            .collect();
        out.push_str(name);
        out.push(':');
        out.push_str(&values.join(","));
        out.push('\n');
        out
    });
    format!(
        "{}\n{path}\n{query}\n{headers}\n{signed}\n{payload}",
        request.method.as_str()
    )
}

/// Percent-decodes; invalid escapes stay as they are.
#[must_use]
pub fn percent_decode(text: &str) -> Vec<u8> {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && let Some(byte) = text
                .get(i + 1..i + 3)
                .and_then(|h| u8::from_str_radix(h, 16).ok())
        {
            out.push(byte);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    out
}

/// URI-encodes as `SigV4` does: everything but `A-Z a-z 0-9 - . _ ~` (and `/` unless
/// `encode_slash`).
#[must_use]
pub fn uri_encode(bytes: &[u8], encode_slash: bool) -> String {
    use std::fmt::Write as _;
    bytes
        .iter()
        .fold(String::with_capacity(bytes.len()), |mut out, &b| {
            if b.is_ascii_alphanumeric()
                || matches!(b, b'-' | b'.' | b'_' | b'~')
                || (b == b'/' && !encode_slash)
            {
                out.push(char::from(b));
            } else {
                let _ = write!(out, "%{b:02X}");
            }
            out
        })
}

#[cfg(test)]
mod tests {
    //! Vectors from the S3 documentation ("Signature Calculations for the Authorization Header",
    //! "Query String Authentication", "Signature Calculations for Chunked Upload").
    use super::*;
    use http::HeaderValue;

    const KEY: &str = "AKIAIOSFODNN7EXAMPLE";
    const SECRET: &str = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";

    fn now() -> OffsetDateTime {
        parse_datetime("20130524T000000Z").unwrap_or_else(|| panic!("date"))
    }

    fn secret(key: &str) -> Option<String> {
        (key == KEY).then(|| SECRET.to_owned())
    }

    fn headers(pairs: &[(&'static str, &str)]) -> HeaderMap {
        let mut map = HeaderMap::new();
        for (k, v) in pairs {
            map.append(
                *k,
                HeaderValue::from_str(v).unwrap_or_else(|e| panic!("{e}")),
            );
        }
        map
    }

    fn authorize(headers: &mut HeaderMap, signed: &str, signature: &str) {
        let value = format!(
            "{ALGORITHM} Credential={KEY}/20130524/us-east-1/s3/aws4_request,SignedHeaders={signed},Signature={signature}"
        );
        headers.insert(
            http::header::AUTHORIZATION,
            HeaderValue::from_str(&value).unwrap_or_else(|e| panic!("{e}")),
        );
    }

    #[test]
    fn get_object_with_range() {
        let mut h = headers(&[
            ("host", "examplebucket.s3.amazonaws.com"),
            ("range", "bytes=0-9"),
            ("x-amz-content-sha256", EMPTY_SHA256),
            ("x-amz-date", "20130524T000000Z"),
        ]);
        let signed = "host;range;x-amz-content-sha256;x-amz-date";
        authorize(
            &mut h,
            signed,
            "f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41",
        );
        let request = Request {
            method: &Method::GET,
            path: "/test.txt",
            query: "",
            headers: &h,
        };
        let verified = verify(&request, now(), &secret).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(verified.access_key, KEY);
        // The client side produces the same header.
        let client = Signer::new(SECRET, "20130524T000000Z", "us-east-1");
        assert!(client.authorization(KEY, &request, signed).ends_with(
            "Signature=f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41"
        ));
        // Another time, key or signature fails.
        assert_eq!(
            verify(&request, now() + Duration::from_mins(16), &secret).err(),
            Some(AuthError::Skewed)
        );
        let mut forged = h.clone();
        authorize(&mut forged, signed, &"0".repeat(64));
        let request = Request {
            headers: &forged,
            ..request
        };
        assert_eq!(
            verify(&request, now(), &secret).err(),
            Some(AuthError::Signature)
        );
        assert_eq!(
            verify(&request, now(), &|_| None).err(),
            Some(AuthError::UnknownKey)
        );
    }

    #[test]
    fn put_object_with_an_encoded_key() {
        let mut h = headers(&[
            ("date", "Fri, 24 May 2013 00:00:00 GMT"),
            ("host", "examplebucket.s3.amazonaws.com"),
            (
                "x-amz-content-sha256",
                "44ce7dd67c959e0d3524ffac1771dfbba87d2b6b4b4e99e42034a8b803f8b072",
            ),
            ("x-amz-date", "20130524T000000Z"),
            ("x-amz-storage-class", "REDUCED_REDUNDANCY"),
        ]);
        authorize(
            &mut h,
            "date;host;x-amz-content-sha256;x-amz-date;x-amz-storage-class",
            "98ad721746da40c64f1a55b78f14c238d841ea1380cd77a1b5971af0ece108bd",
        );
        let request = Request {
            method: &Method::PUT,
            path: "/test%24file.text",
            query: "",
            headers: &h,
        };
        let verified = verify(&request, now(), &secret).unwrap_or_else(|e| panic!("{e}"));
        assert!(matches!(verified.payload, Payload::Sha256(_)));
    }

    #[test]
    fn bucket_requests_with_queries() {
        for (query, signature) in [
            (
                "lifecycle",
                "fea454ca298b7da1c68078a5d1bdbfbbe0d65c699e0f91ac7a200a0136783543",
            ),
            (
                "max-keys=2&prefix=J",
                "34b48302e7b5fa45bde8084f4b7868a86f0a534bc59db6670ed5711ef69dc6f7",
            ),
        ] {
            let mut h = headers(&[
                ("host", "examplebucket.s3.amazonaws.com"),
                ("x-amz-content-sha256", EMPTY_SHA256),
                ("x-amz-date", "20130524T000000Z"),
            ]);
            authorize(&mut h, "host;x-amz-content-sha256;x-amz-date", signature);
            let request = Request {
                method: &Method::GET,
                path: "/",
                query,
                headers: &h,
            };
            verify(&request, now(), &secret).unwrap_or_else(|e| panic!("{query}: {e}"));
        }
    }

    #[test]
    fn presigned_url() {
        let h = headers(&[("host", "examplebucket.s3.amazonaws.com")]);
        let query = "X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=AKIAIOSFODNN7EXAMPLE%2F20130524%2Fus-east-1%2Fs3%2Faws4_request&X-Amz-Date=20130524T000000Z&X-Amz-Expires=86400&X-Amz-SignedHeaders=host&X-Amz-Signature=aeeed9bbccd4d02ee5c0109b86d86835f995330da4c265957d157751f604d404";
        let request = Request {
            method: &Method::GET,
            path: "/test.txt",
            query,
            headers: &h,
        };
        let verified = verify(&request, now() + Duration::from_hours(23), &secret)
            .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(verified.payload, Payload::Unsigned);
        assert_eq!(
            verify(&request, now() + Duration::from_hours(25), &secret).err(),
            Some(AuthError::Expired)
        );
        let signer = Signer::new(SECRET, "20130524T000000Z", "us-east-1");
        let presigned = signer.presign(
            KEY,
            &Request {
                query: "",
                ..request
            },
            86_400,
        );
        assert_eq!(presigned, query);
    }

    #[test]
    fn chunk_signature_chain() {
        let h = headers(&[
            ("content-encoding", "aws-chunked"),
            ("content-length", "66824"),
            ("host", "s3.amazonaws.com"),
            ("x-amz-content-sha256", STREAMING_SIGNED),
            ("x-amz-date", "20130524T000000Z"),
            ("x-amz-decoded-content-length", "66560"),
            ("x-amz-storage-class", "REDUCED_REDUNDANCY"),
        ]);
        let mut h = h;
        authorize(
            &mut h,
            "content-encoding;content-length;host;x-amz-content-sha256;x-amz-date;x-amz-decoded-content-length;x-amz-storage-class",
            "4f232c4386841ef735655705268965c44a0e4690baa4adea153f7db9fa80a0a9",
        );
        let request = Request {
            method: &Method::PUT,
            path: "/examplebucket/chunkObject.txt",
            query: "",
            headers: &h,
        };
        let verified = verify(&request, now(), &secret).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(
            verified.payload,
            Payload::Streaming {
                signed: true,
                trailer: false
            }
        );
        let sha = |data: &[u8]| digest::digest(&digest::SHA256, data).as_ref().to_vec();
        let first = verified
            .signer
            .chunk(&verified.signature, &sha(&vec![b'a'; 65_536]));
        assert_eq!(
            first,
            "ad80c730a21e5b8d04586a2213dd63b9a0e99e0e2307b0ade35a65485a288648"
        );
        let second = verified.signer.chunk(&first, &sha(&[b'a'; 1024]));
        assert_eq!(
            second,
            "0055627c9e194cb4542bae2aa5492e3c1575bbb81b612b7d234b86a503ef5497"
        );
        let last = verified.signer.chunk(&second, &sha(b""));
        assert_eq!(
            last,
            "b6c6ea8a5354eaf15b3cb7646744f4275b71ea724fed81ceb9323e279d449df9"
        );
        assert!(verified.signer.check_chunk(&second, &sha(b""), &last));
        assert!(!verified.signer.check_chunk(&first, &sha(b""), &last));
    }

    #[test]
    fn the_payload_claim_must_be_signed() {
        let mut h = headers(&[
            ("host", "examplebucket.s3.amazonaws.com"),
            ("x-amz-content-sha256", UNSIGNED),
            ("x-amz-date", "20130524T000000Z"),
        ]);
        authorize(&mut h, "host;x-amz-date", &"0".repeat(64));
        let request = Request {
            method: &Method::PUT,
            path: "/a",
            query: "",
            headers: &h,
        };
        assert_eq!(
            verify(&request, now(), &secret).err(),
            Some(AuthError::Malformed)
        );
    }
}
