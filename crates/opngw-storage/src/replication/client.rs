//! Calls to other storage nodes: the signed replication API and forwarded S3 requests.

use std::time::Duration;

use axum::body::Body;
use bytes::Bytes;
use http::{HeaderName, HeaderValue, Method, Request, Response, Uri};
use http_body_util::{BodyExt as _, Limited};
use hyper_util::client::legacy::Client as HttpClient;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::TokioExecutor;
use ring::{digest, hmac};
use serde::Serialize;
use serde::de::DeserializeOwned;
use tokio::sync::mpsc;
use uuid::Uuid;

use super::Cluster;
use crate::chunk::ChunkId;

/// Largest JSON body of the replication API.
pub(super) const MAX_JSON: usize = 64 * 1024 * 1024;
/// Header naming the calling node.
pub(super) const NODE: &str = "x-opngw-node";
/// Header with the call's Unix time in seconds.
pub(super) const TIME: &str = "x-opngw-time";
/// Header with the call's signature.
pub(super) const SIGNATURE: &str = "x-opngw-signature";
/// Header marking an S3 request another storage node forwarded.
pub const FORWARDED: &str = "x-opngw-forwarded";

/// Headers that belong to one connection and are not forwarded.
const HOP_BY_HOP: [&str; 8] = [
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];

/// The signature of a replication call: HMAC-SHA256 under the region's secret over method,
/// path, calling node, time and the SHA-256 of the body.
pub(super) fn sign(
    secret: &[u8],
    method: &Method,
    path: &str,
    node: Uuid,
    time: i64,
    body: &[u8],
) -> hmac::Tag {
    let key = hmac::Key::new(hmac::HMAC_SHA256, secret);
    let body = crate::hex(digest::digest(&digest::SHA256, body).as_ref());
    hmac::sign(
        &key,
        format!("{method}\n{path}\n{node}\n{time}\n{body}").as_bytes(),
    )
}

/// Checks a signature made by [`sign`].
pub(super) fn verify(
    secret: &[u8],
    method: &Method,
    path: &str,
    node: Uuid,
    time: i64,
    body: &[u8],
    signature: &[u8],
) -> bool {
    let key = hmac::Key::new(hmac::HMAC_SHA256, secret);
    let body = crate::hex(digest::digest(&digest::SHA256, body).as_ref());
    hmac::verify(
        &key,
        format!("{method}\n{path}\n{node}\n{time}\n{body}").as_bytes(),
        signature,
    )
    .is_ok()
}

pub(super) fn unix_now() -> i64 {
    time::OffsetDateTime::now_utc().unix_timestamp()
}

/// HTTP client for other storage nodes.
#[derive(Clone)]
pub(crate) struct Client {
    http: HttpClient<HttpConnector, Body>,
}

impl std::fmt::Debug for Client {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Client").finish_non_exhaustive()
    }
}

impl Default for Client {
    fn default() -> Self {
        let mut connector = HttpConnector::new();
        connector.set_connect_timeout(Some(Duration::from_secs(3)));
        connector.set_nodelay(true);
        Self {
            http: HttpClient::builder(TokioExecutor::new())
                .pool_idle_timeout(Duration::from_secs(60))
                .build(connector),
        }
    }
}

fn uri(base: &str, path: &str) -> Result<Uri, String> {
    format!("{}{path}", base.trim_end_matches('/'))
        .parse()
        .map_err(|e| format!("bad peer address {base}: {e}"))
}

impl Client {
    fn signed(
        cluster: &Cluster,
        method: Method,
        base: &str,
        path: &str,
        body: Vec<u8>,
    ) -> Result<Request<Body>, String> {
        let time = unix_now();
        let tag = sign(&cluster.secret, &method, path, cluster.node, time, &body);
        Request::builder()
            .method(method)
            .uri(uri(base, path)?)
            .header(NODE, cluster.node.to_string())
            .header(TIME, time.to_string())
            .header(SIGNATURE, crate::hex(tag.as_ref()))
            .header(http::header::CONTENT_TYPE, "application/json")
            .body(Body::from(body))
            .map_err(|e| e.to_string())
    }

    /// A JSON call; `body` `None` sends a `GET`.
    pub(super) async fn call<T: DeserializeOwned>(
        &self,
        cluster: &Cluster,
        base: &str,
        path: &str,
        body: Option<&impl Serialize>,
        timeout: Duration,
    ) -> Result<T, String> {
        let (method, bytes) = match body {
            Some(body) => (
                Method::POST,
                serde_json::to_vec(body).map_err(|e| e.to_string())?,
            ),
            None => (Method::GET, Vec::new()),
        };
        let request = Self::signed(cluster, method, base, path, bytes)?;
        let call = async {
            let response = self
                .http
                .request(request)
                .await
                .map_err(|e| format!("{base}{path}: {e}"))?;
            let status = response.status();
            let body = Limited::new(response.into_body(), MAX_JSON)
                .collect()
                .await
                .map_err(|e| format!("{base}{path}: {e}"))?
                .to_bytes();
            if !status.is_success() {
                return Err(format!(
                    "{base}{path}: {status} {}",
                    String::from_utf8_lossy(&body)
                ));
            }
            serde_json::from_slice(&body).map_err(|e| format!("{base}{path}: {e}"))
        };
        tokio::time::timeout(timeout, call)
            .await
            .map_err(|_| format!("{base}{path}: timed out"))?
    }

    /// Copies a blob file from another node into `tx`.
    pub(super) async fn blob(
        &self,
        cluster: &Cluster,
        base: &str,
        bucket: &str,
        id: Uuid,
        tx: mpsc::Sender<std::io::Result<Bytes>>,
    ) -> Result<(), String> {
        let path = format!("/v1/blobs/{bucket}/{}", id.simple());
        let request = Self::signed(cluster, Method::GET, base, &path, Vec::new())?;
        let response = self
            .http
            .request(request)
            .await
            .map_err(|e| format!("{base}{path}: {e}"))?;
        if !response.status().is_success() {
            let _ = tx
                .send(Err(std::io::Error::other("blob not available")))
                .await;
            return Err(format!("{base}{path}: {}", response.status()));
        }
        let mut body = response.into_body();
        while let Some(frame) = body.frame().await {
            match frame {
                Ok(frame) => {
                    if let Ok(data) = frame.into_data()
                        && tx.send(Ok(data)).await.is_err()
                    {
                        return Ok(());
                    }
                }
                Err(error) => {
                    let _ = tx.send(Err(std::io::Error::other(error.to_string()))).await;
                    return Err(format!("{base}{path}: {error}"));
                }
            }
        }
        Ok(())
    }

    /// Copies a chunk file (as stored, encrypted) of a bucket from another node; `None` when
    /// that node does not have it.
    pub(super) async fn chunk(
        &self,
        cluster: &Cluster,
        base: &str,
        bucket: &str,
        id: &ChunkId,
        timeout: Duration,
    ) -> Result<Option<Bytes>, String> {
        let path = format!("/v1/chunks/{bucket}/{id}");
        let request = Self::signed(cluster, Method::GET, base, &path, Vec::new())?;
        let call = async {
            let response = self
                .http
                .request(request)
                .await
                .map_err(|e| format!("{base}{path}: {e}"))?;
            let status = response.status();
            if status == http::StatusCode::NOT_FOUND {
                return Ok(None);
            }
            if !status.is_success() {
                return Err(format!("{base}{path}: {status}"));
            }
            // No chunk file is larger than a largest chunk's.
            let limit = usize::try_from(crate::blob::sealed_len(crate::chunk::MAX as u64))
                .unwrap_or(usize::MAX);
            Limited::new(response.into_body(), limit)
                .collect()
                .await
                .map(|body| Some(body.to_bytes()))
                .map_err(|e| format!("{base}{path}: {e}"))
        };
        tokio::time::timeout(timeout, call)
            .await
            .map_err(|_| format!("{base}{path}: timed out"))?
    }

    /// Forwards an S3 request to another node's S3 endpoint unchanged (the signed `Host` stays)
    /// and marks it forwarded.
    pub(crate) async fn forward(
        &self,
        base: &str,
        node: Uuid,
        request: Request<Body>,
    ) -> Result<Response<Body>, String> {
        let (parts, body) = request.into_parts();
        let path = parts.uri.path_and_query().map_or("/", |p| p.as_str());
        let mut builder = Request::builder()
            .method(parts.method.clone())
            .uri(uri(base, path)?);
        for (name, value) in &parts.headers {
            if !HOP_BY_HOP.contains(&name.as_str()) {
                builder = builder.header(name, value);
            }
        }
        if !parts.headers.contains_key(http::header::HOST)
            && let Some(authority) = parts.uri.authority()
            && let Ok(value) = HeaderValue::from_str(authority.as_str())
        {
            builder = builder.header(http::header::HOST, value);
        }
        builder = builder.header(
            HeaderName::from_static(FORWARDED),
            HeaderValue::from_str(&node.to_string()).map_err(|e| e.to_string())?,
        );
        let request = builder.body(body).map_err(|e| e.to_string())?;
        let response = self
            .http
            .request(request)
            .await
            .map_err(|e| format!("forwarding to {base}: {e}"))?;
        let (parts, body) = response.into_parts();
        Ok(Response::from_parts(parts, Body::new(body)))
    }
}
