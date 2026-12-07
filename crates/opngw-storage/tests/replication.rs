//! Replication within a region (opngw ADR-0139) with real listeners: three storage nodes, quorum
//! writes through any node, a follower that misses writes and repairs, quorum reads without the
//! primary, failover to a new primary, and a replacement node that fills.

// Helpers of this test panic on setup failures like the test itself.
#![allow(clippy::unwrap_used)]

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use http::{HeaderMap, HeaderValue, Method, Request, StatusCode};
use http_body_util::BodyExt as _;
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::TokioExecutor;
use opngw_storage::replication::{self, Cluster, Peer, Placement, Replica};
use opngw_storage::sigv4::{self, Signer};
use opngw_storage::{AccessKey, Bucket, Storage, hex, s3};
use ring::digest;
use time::OffsetDateTime;
use tokio::net::TcpListener;
use tokio::task::JoinHandle;
use uuid::Uuid;

const TENANT: Uuid = Uuid::from_u128(1);
const BUCKET: &str = "photos";
const SECRET: &[u8] = b"replication secret of the test region";

struct Node {
    id: Uuid,
    dir: PathBuf,
    s3: SocketAddr,
    replication: SocketAddr,
    storage: Option<Arc<Storage>>,
    tasks: Vec<JoinHandle<()>>,
}

impl Node {
    async fn new(n: u128, root: &std::path::Path) -> Self {
        let s3 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let replication = TcpListener::bind("127.0.0.1:0").await.unwrap();
        Self {
            id: Uuid::from_u128(n),
            dir: root.join(format!("node-{n}")),
            s3: s3.local_addr().unwrap(),
            replication: replication.local_addr().unwrap(),
            storage: None,
            tasks: Vec::new(),
        }
    }

    fn peer(&self) -> Peer {
        Peer {
            id: self.id,
            s3: format!("http://{}", self.s3),
            replication: format!("http://{}", self.replication),
        }
    }

    async fn start(&mut self, peers: &[Peer], placement: &Placement) {
        let storage = Storage::open(&self.dir).await.unwrap();
        storage
            .sync(
                vec![Bucket {
                    id: Uuid::from_u128(77),
                    name: BUCKET.to_owned(),
                    tenant: TENANT,
                    key: [9; 32],
                    chunk_key: [10; 32],
                    chunks: false,
                }],
                vec![AccessKey {
                    id: "AKTEST".to_owned(),
                    secret: "test-secret".to_owned(),
                    tenant: TENANT,
                    buckets: Vec::new(),
                    write: true,
                }],
            )
            .await
            .unwrap();
        self.place(&storage, peers, placement).await;
        let s3 = TcpListener::bind(self.s3).await.unwrap();
        let replication_listener = TcpListener::bind(self.replication).await.unwrap();
        self.tasks.push(serve(s3, s3::router(Arc::clone(&storage))));
        self.tasks.push(serve(
            replication_listener,
            replication::router(Arc::clone(&storage)),
        ));
        self.tasks
            .push(tokio::spawn(Arc::clone(&storage).run_replication()));
        self.storage = Some(storage);
    }

    async fn place(&self, storage: &Arc<Storage>, peers: &[Peer], placement: &Placement) {
        storage
            .set_cluster(
                Some(Cluster {
                    node: self.id,
                    secret: SECRET.to_vec(),
                    peers: peers.to_vec(),
                }),
                HashMap::from([(BUCKET.to_owned(), placement.clone())]),
            )
            .await
            .unwrap();
    }

    async fn replace(&self, peers: &[Peer], placement: &Placement) {
        self.place(self.storage.as_ref().unwrap(), peers, placement)
            .await;
    }

    async fn stop(&mut self) {
        for task in self.tasks.drain(..) {
            task.abort();
            let _ = task.await;
        }
        self.storage = None;
        // Let open connections notice.
        tokio::time::sleep(Duration::from_millis(200)).await;
    }

    fn health(&self) -> opngw_storage::replication::BucketHealth {
        self.storage
            .as_ref()
            .unwrap()
            .replication_health()
            .into_iter()
            .find(|h| h.bucket == BUCKET)
            .unwrap()
    }
}

/// Serves `router` until the task is aborted; aborting also drops every open connection (as a
/// stopped process would).
fn serve(listener: TcpListener, router: axum::Router) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut connections = tokio::task::JoinSet::new();
        while let Ok((stream, _)) = listener.accept().await {
            let service = hyper_util::service::TowerToHyperService::new(router.clone());
            connections.spawn(async move {
                let _ = hyper_util::server::conn::auto::Builder::new(TokioExecutor::new())
                    .serve_connection(hyper_util::rt::TokioIo::new(stream), service)
                    .await;
            });
        }
    })
}

fn placement(epoch: u64, replicas: &[(&Node, bool)]) -> Placement {
    Placement {
        epoch,
        replicas: replicas
            .iter()
            .map(|(node, ready)| Replica {
                node: node.id,
                ready: *ready,
            })
            .collect(),
    }
}

fn http() -> Client<HttpConnector, Body> {
    Client::builder(TokioExecutor::new()).build_http()
}

/// A signed S3 request to a node.
async fn s3(node: &Node, method: Method, key: &str, body: &[u8]) -> (StatusCode, Vec<u8>) {
    let path = format!("/{BUCKET}/{key}");
    let now = sigv4::format_datetime(OffsetDateTime::now_utc());
    let payload = hex(digest::digest(&digest::SHA256, body).as_ref());
    let mut headers = HeaderMap::new();
    headers.insert("host", HeaderValue::from_static("s3.test"));
    headers.insert("x-amz-date", HeaderValue::from_str(&now).unwrap());
    headers.insert(
        "x-amz-content-sha256",
        HeaderValue::from_str(&payload).unwrap(),
    );
    headers.insert(
        "content-length",
        HeaderValue::from_str(&body.len().to_string()).unwrap(),
    );
    let authorization = Signer::new("test-secret", &now, "auto").authorization(
        "AKTEST",
        &sigv4::Request {
            method: &method,
            path: &path,
            query: "",
            headers: &headers,
        },
        "content-length;host;x-amz-content-sha256;x-amz-date",
    );
    let mut request = Request::builder()
        .method(method)
        .uri(format!("http://{}{path}", node.s3));
    for (name, value) in &headers {
        request = request.header(name, value);
    }
    let request = request
        .header("authorization", authorization)
        .body(Body::from(body.to_vec()))
        .unwrap();
    match http().request(request).await {
        Ok(response) => {
            let status = response.status();
            let body = response.into_body().collect().await.unwrap().to_bytes();
            (status, body.to_vec())
        }
        Err(_) => (StatusCode::BAD_GATEWAY, Vec::new()),
    }
}

/// Waits (up to 60 s) until `check` holds.
async fn eventually<F: Future<Output = bool>>(what: &str, mut check: impl FnMut() -> F) {
    for _ in 0..120 {
        if check().await {
            return;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    panic!("timed out waiting for: {what}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::too_many_lines)]
async fn three_nodes_replicate_repair_fail_over_and_refill() {
    let root = std::env::temp_dir().join(format!("opngw-replication-{}", Uuid::new_v4()));
    let mut a = Node::new(1, &root).await;
    let mut b = Node::new(2, &root).await;
    let mut c = Node::new(3, &root).await;
    let mut d = Node::new(4, &root).await;
    let peers = vec![a.peer(), b.peer(), c.peer(), d.peer()];
    let first = placement(1, &[(&a, true), (&b, true), (&c, true)]);
    a.start(&peers, &first).await;
    b.start(&peers, &first).await;
    c.start(&peers, &first).await;

    // The primary serves once it recovered and its followers keep in contact.
    eventually("a first write", || async {
        s3(&a, Method::PUT, "a.txt", b"one").await.0 == StatusCode::OK
    })
    .await;
    // Any node takes writes (followers forward them) and reads.
    assert_eq!(s3(&b, Method::PUT, "b.txt", b"two").await.0, StatusCode::OK);
    assert_eq!(s3(&c, Method::GET, "a.txt", b"").await.1, b"one");
    eventually("followers in sync", || async {
        b.health().active && c.health().active
    })
    .await;
    assert_eq!(s3(&c, Method::GET, "b.txt", b"").await.1, b"two");

    // A follower misses writes while it is down: the quorum is the primary and one follower.
    c.stop().await;
    assert_eq!(
        s3(&a, Method::PUT, "c.txt", b"three").await.0,
        StatusCode::OK
    );
    assert_eq!(
        s3(&a, Method::DELETE, "b.txt", b"").await.0,
        StatusCode::NO_CONTENT
    );
    c.start(&peers, &first).await;
    eventually("the returning follower in sync again", || async {
        c.health().active
    })
    .await;
    assert_eq!(s3(&c, Method::GET, "c.txt", b"").await.1, b"three");
    assert_eq!(
        s3(&c, Method::GET, "b.txt", b"").await.0,
        StatusCode::NOT_FOUND
    );

    // Without the primary, single-object reads still work by quorum; writes wait for failover.
    a.stop().await;
    eventually("a quorum read without the primary", || async {
        s3(&b, Method::GET, "c.txt", b"").await.1 == b"three"
    })
    .await;
    assert_eq!(
        s3(&b, Method::PUT, "e.txt", b"five").await.0,
        StatusCode::SERVICE_UNAVAILABLE
    );

    // Failover: the control plane makes B the primary under a new epoch.
    let second = placement(2, &[(&b, true), (&c, true), (&a, true)]);
    b.replace(&peers, &second).await;
    c.replace(&peers, &second).await;
    eventually("a write after failover", || async {
        s3(&c, Method::PUT, "d.txt", b"four").await.0 == StatusCode::OK
    })
    .await;
    assert_eq!(s3(&b, Method::GET, "a.txt", b"").await.1, b"one");
    assert_eq!(s3(&b, Method::GET, "c.txt", b"").await.1, b"three");

    // Replacement: A is gone for good, D fills from the primary and becomes in sync.
    d.start(
        &peers,
        &placement(2, &[(&b, true), (&c, true), (&d, false)]),
    )
    .await;
    let third = placement(2, &[(&b, true), (&c, true), (&d, false)]);
    b.replace(&peers, &third).await;
    c.replace(&peers, &third).await;
    eventually("the replacement in sync", || async {
        b.health()
            .replicas
            .iter()
            .any(|r| r.node == d.id && r.in_sync)
            && d.health().active
    })
    .await;
    for (key, body) in [
        ("a.txt", &b"one"[..]),
        ("c.txt", b"three"),
        ("d.txt", b"four"),
    ] {
        assert_eq!(s3(&d, Method::GET, key, b"").await.1, body, "{key}");
    }
    assert_eq!(
        s3(&d, Method::DELETE, "a.txt", b"").await.0,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        s3(&c, Method::GET, "a.txt", b"").await.0,
        StatusCode::NOT_FOUND
    );

    for node in [&mut b, &mut c, &mut d] {
        node.stop().await;
    }
    let _ = std::fs::remove_dir_all(root);
}
