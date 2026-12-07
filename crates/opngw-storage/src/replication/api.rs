//! The replication API between the storage nodes of a region, on its own private listener.
//! Every call is signed with the region's secret ([`super::client::sign`]).

use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::extract::{Request, State};
use axum::response::Response;
use bytes::Bytes;
use http::{Method, StatusCode};
use http_body_util::{BodyExt as _, Limited};
use serde::Serialize;
use serde::de::DeserializeOwned;
use tokio::io::AsyncReadExt as _;
use tokio::time::Instant;
use uuid::Uuid;

use super::client::{MAX_JSON, NODE, SIGNATURE, TIME, unix_now, verify};
use super::{
    DigestReply, Empty, FetchReply, FetchRequest, LEASE, LeaseReply, LeaseRequest, MARGIN,
    PromiseReply, PromiseRequest, Push, RevReply, RevRequest, RevsRequest, SyncedReply,
    SyncedRequest, epoch_of, lock,
};
use crate::chunk::ChunkId;
use crate::meta::ApplyRule;
use crate::store::Storage;

/// Allowed difference between the caller's and this node's clock.
const SKEW: i64 = 300;

/// The replication API of a storage node.
pub fn router(storage: Arc<Storage>) -> Router {
    Router::new().fallback(handle).with_state(storage)
}

#[derive(Debug)]
struct ApiError(StatusCode, String);

impl ApiError {
    fn new(status: StatusCode, message: impl Into<String>) -> Self {
        Self(status, message.into())
    }
}

impl<E: std::fmt::Display> From<E> for ApiError {
    fn from(error: E) -> Self {
        Self(StatusCode::INTERNAL_SERVER_ERROR, error.to_string())
    }
}

fn json(value: &impl Serialize) -> Result<Response, ApiError> {
    Ok(Response::builder()
        .header(http::header::CONTENT_TYPE, "application/json")
        .body(Body::from(serde_json::to_vec(value)?))?)
}

fn parse<T: DeserializeOwned>(body: &Bytes) -> Result<T, ApiError> {
    serde_json::from_slice(body).map_err(|e| ApiError::new(StatusCode::BAD_REQUEST, e.to_string()))
}

async fn handle(State(storage): State<Arc<Storage>>, request: Request) -> Response {
    match serve(storage, request).await {
        Ok(response) => response,
        Err(ApiError(status, message)) => {
            if status.is_server_error() {
                tracing::warn!(%status, message, "replication call failed");
            }
            Response::builder()
                .status(status)
                .header(http::header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({ "error": message }).to_string(),
                ))
                .unwrap_or_default()
        }
    }
}

fn header<'a>(parts: &'a http::request::Parts, name: &str) -> Result<&'a str, ApiError> {
    parts
        .headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| ApiError::new(StatusCode::UNAUTHORIZED, format!("{name} missing")))
}

#[allow(clippy::too_many_lines)]
async fn serve(storage: Arc<Storage>, request: Request) -> Result<Response, ApiError> {
    let config = storage.replication.config().ok_or_else(|| {
        ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "replication is not configured",
        )
    })?;
    let (parts, body) = request.into_parts();
    let body = Limited::new(body, MAX_JSON)
        .collect()
        .await
        .map_err(|e| ApiError::new(StatusCode::PAYLOAD_TOO_LARGE, e.to_string()))?
        .to_bytes();
    let path = parts.uri.path_and_query().map_or("/", |p| p.as_str());
    let unauthorized = |what: &str| ApiError::new(StatusCode::UNAUTHORIZED, what);
    let node: Uuid = header(&parts, NODE)?
        .parse()
        .map_err(|_| unauthorized("bad node"))?;
    let time: i64 = header(&parts, TIME)?
        .parse()
        .map_err(|_| unauthorized("bad time"))?;
    let signature =
        crate::unhex(header(&parts, SIGNATURE)?).ok_or_else(|| unauthorized("bad signature"))?;
    if (unix_now() - time).abs() > SKEW {
        return Err(unauthorized("clock skew too large"));
    }
    if !verify(
        &config.cluster.secret,
        &parts.method,
        path,
        node,
        time,
        &body,
        &signature,
    ) {
        return Err(unauthorized("signature does not match"));
    }
    let Some(caller) = config.cluster.peer(node).cloned() else {
        return Err(ApiError::new(StatusCode::FORBIDDEN, "unknown node"));
    };
    let me = config.cluster.node;
    let segments: Vec<&str> = parts.uri.path().trim_matches('/').split('/').collect();
    let not_found = || ApiError::new(StatusCode::NOT_FOUND, "no such call");
    match (&parts.method, segments.as_slice()) {
        (&Method::POST, ["v1", "lease"]) => {
            let request: LeaseRequest = parse(&body)?;
            let now = Instant::now();
            let mut fresh = Vec::new();
            for (bucket, epoch) in request.buckets {
                let Some(placement) = config.placements.get(&bucket) else {
                    continue;
                };
                if placement.primary() != Some(me)
                    || placement.epoch != epoch
                    || !placement.contains(node)
                {
                    continue;
                }
                let key = (node, bucket.clone());
                lock(&storage.replication.primary)
                    .contact
                    .insert(key.clone(), now);
                if storage.replication.active(me, &bucket, placement, now) {
                    let mut state = lock(&storage.replication.primary);
                    if state.fresh.contains(&key) {
                        state.leases.insert(key, now + LEASE + MARGIN);
                        fresh.push(bucket);
                    }
                }
            }
            json(&LeaseReply {
                ttl_ms: u64::try_from(LEASE.as_millis()).unwrap_or(u64::MAX),
                fresh,
            })
        }
        (&Method::GET, ["v1", "blobs", bucket, id]) => {
            if storage.bucket(bucket).is_none() {
                return Err(not_found());
            }
            let id = Uuid::parse_str(id).map_err(|_| not_found())?;
            let mut file = match storage.blobs.open_raw(id).await {
                Ok(file) => file,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    return Err(ApiError::new(StatusCode::NOT_FOUND, "no such blob"));
                }
                Err(e) => return Err(e.into()),
            };
            let (tx, rx) = tokio::sync::mpsc::channel::<std::io::Result<Bytes>>(4);
            tokio::spawn(async move {
                let mut buffer = vec![0u8; 256 * 1024];
                loop {
                    match file.read(&mut buffer).await {
                        Ok(0) => return,
                        Ok(n) => {
                            if tx
                                .send(Ok(Bytes::copy_from_slice(&buffer[..n])))
                                .await
                                .is_err()
                            {
                                return;
                            }
                        }
                        Err(e) => {
                            let _ = tx.send(Err(e)).await;
                            return;
                        }
                    }
                }
            });
            Ok(Response::builder()
                .header(http::header::CONTENT_TYPE, "application/octet-stream")
                .body(Body::from_stream(
                    tokio_stream::wrappers::ReceiverStream::new(rx),
                ))?)
        }
        (&Method::GET, ["v1", "chunks", bucket, id]) => {
            // A chunk file as stored (encrypted): the caller checks its frames and its id.
            let info = storage.bucket(bucket).ok_or_else(not_found)?;
            let id: ChunkId = id.parse().map_err(|_| not_found())?;
            match storage.chunks.read_raw(info.id, &id).await {
                Ok(bytes) => Ok(Response::builder()
                    .header(http::header::CONTENT_TYPE, "application/octet-stream")
                    .body(Body::from(bytes))?),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    Err(ApiError::new(StatusCode::NOT_FOUND, "no such chunk"))
                }
                Err(e) => Err(e.into()),
            }
        }
        (method, ["v1", "buckets", bucket, call]) => {
            let bucket = (*bucket).to_owned();
            let info = storage
                .bucket(&bucket)
                .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "no such bucket"))?;
            let placement = config.placements.get(&bucket);
            match (method, *call) {
                (&Method::POST, "push") => {
                    let push: Push = parse(&body)?;
                    if push.bucket_id != info.id {
                        return Err(ApiError::new(StatusCode::CONFLICT, "another bucket"));
                    }
                    let epoch = i64::try_from(push.epoch).unwrap_or(i64::MAX);
                    let counters = storage.meta.counters(&bucket).await?;
                    if counters.promised > epoch {
                        return Err(ApiError::new(StatusCode::CONFLICT, "stale epoch"));
                    }
                    if counters.promised < epoch
                        && storage.meta.promise(&bucket, epoch).await? > epoch
                    {
                        return Err(ApiError::new(StatusCode::CONFLICT, "stale epoch"));
                    }
                    for state in &push.keys {
                        storage
                            .apply_remote(
                                &config.cluster,
                                &caller.replication,
                                &info,
                                state,
                                ApplyRule::Newer,
                            )
                            .await
                            .map_err(|e| ApiError::new(StatusCode::BAD_GATEWAY, e))?;
                    }
                    if let Some(settings) = &push.settings {
                        storage
                            .meta
                            .apply_settings(&bucket, settings, ApplyRule::Newer)
                            .await?;
                    }
                    json(&Empty {})
                }
                (&Method::GET, "digest") => {
                    let counters = storage.meta.counters(&bucket).await?;
                    let digest = storage.meta.digest(&bucket).await?;
                    let now = Instant::now();
                    let (epoch, active) = placement.map_or((0, false), |p| {
                        (
                            p.epoch,
                            p.primary() == Some(me)
                                && storage.replication.active(me, &bucket, p, now),
                        )
                    });
                    let token = lock(&storage.replication.primary)
                        .failures
                        .get(&(node, bucket.clone()))
                        .copied()
                        .unwrap_or(0);
                    json(&DigestReply {
                        epoch,
                        active,
                        seq: counters.seq,
                        settings_rev: counters.settings_rev,
                        digest,
                        token,
                    })
                }
                (&Method::POST, "revs") => {
                    let request: RevsRequest = parse(&body)?;
                    json(
                        &storage
                            .meta
                            .revs(
                                &bucket,
                                &request.after,
                                request.limit.min(1000),
                                request.deleted,
                            )
                            .await?,
                    )
                }
                (&Method::POST, "rev") => {
                    let request: RevRequest = parse(&body)?;
                    json(&RevReply {
                        rev: storage.meta.rev(&bucket, &request.key).await?,
                    })
                }
                (&Method::POST, "fetch") => {
                    let request: FetchRequest = parse(&body)?;
                    let mut keys = Vec::with_capacity(request.names.len());
                    for name in request.names.iter().take(1000) {
                        keys.push(storage.meta.key_state(&bucket, name).await?);
                    }
                    let settings = if request.settings {
                        Some(storage.meta.settings_state(&bucket).await?)
                    } else {
                        None
                    };
                    json(&FetchReply { keys, settings })
                }
                (&Method::POST, "synced") => {
                    let request: SyncedRequest = parse(&body)?;
                    let in_sync = placement.is_some_and(|p| {
                        p.primary() == Some(me) && p.epoch == request.epoch && p.contains(node)
                    }) && {
                        let mut state = lock(&storage.replication.primary);
                        let key = (node, bucket.clone());
                        let current = state.failures.get(&key).copied().unwrap_or(0);
                        if current == request.token {
                            state.fresh.insert(key);
                            true
                        } else {
                            false
                        }
                    };
                    json(&SyncedReply { in_sync })
                }
                (&Method::POST, "promise") => {
                    let request: PromiseRequest = parse(&body)?;
                    if request.bucket_id != info.id {
                        return Err(ApiError::new(StatusCode::CONFLICT, "another bucket"));
                    }
                    let epoch = i64::try_from(request.epoch).unwrap_or(i64::MAX);
                    let promised = storage.meta.promise(&bucket, epoch).await?;
                    // An older primary here stops serving at once.
                    let mut state = lock(&storage.replication.primary);
                    if state
                        .recovered
                        .get(&bucket)
                        .is_some_and(|(e, _)| *e < epoch_of(promised))
                    {
                        state.recovered.remove(&bucket);
                    }
                    json(&PromiseReply { promised })
                }
                _ => Err(not_found()),
            }
        }
        _ => Err(not_found()),
    }
}
