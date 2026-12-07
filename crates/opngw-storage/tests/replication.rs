//! Replication within a region (opngw ADR-0139) with real listeners: three storage nodes, quorum
//! writes through any node, a follower that misses writes and repairs, quorum reads without the
//! primary, failover to a new primary, and a replacement node that fills. Objects stored as
//! chunks replicate by copying only the chunks a node lacks, and the scrub repairs damaged chunks
//! from a replica (opngw ADR-0161 §3, §4).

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
    /// Whether the bucket writes chunks.
    chunks: bool,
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
            chunks: false,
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
        self.sync(&storage).await;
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

    /// Hands the bucket and the access key over, as the control plane does.
    async fn sync(&self, storage: &Storage) {
        storage
            .sync(
                vec![Bucket {
                    id: Uuid::from_u128(77),
                    name: BUCKET.to_owned(),
                    tenant: TENANT,
                    key: [9; 32],
                    chunk_key: [10; 32],
                    chunks: self.chunks,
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
    }

    /// Switches the bucket to chunk writes (or back) on a running node.
    async fn set_chunks(&mut self, chunks: bool) {
        self.chunks = chunks;
        self.sync(self.storage.as_ref().unwrap()).await;
    }

    fn storage(&self) -> &Arc<Storage> {
        self.storage.as_ref().unwrap()
    }

    /// The bucket's chunk files on this node, by path.
    fn chunk_files(&self) -> Vec<PathBuf> {
        let dir = self
            .dir
            .join("buckets")
            .join(Uuid::from_u128(77).to_string())
            .join("chunks");
        let mut files = Vec::new();
        for shard in std::fs::read_dir(dir).into_iter().flatten().flatten() {
            for entry in std::fs::read_dir(shard.path()).unwrap().flatten() {
                files.push(entry.path());
            }
        }
        files.sort();
        files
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

/// Pseudo-random bytes (xorshift), so content-defined cuts happen.
fn noise(len: usize, seed: u64) -> Vec<u8> {
    let mut state = seed | 1;
    (0..len)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state.to_le_bytes()[0]
        })
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::too_many_lines)]
async fn chunk_objects_replicate_copying_only_missing_chunks() {
    let root = std::env::temp_dir().join(format!("opngw-replication-{}", Uuid::new_v4()));
    let mut a = Node::new(11, &root).await;
    let mut b = Node::new(12, &root).await;
    let mut c = Node::new(13, &root).await;
    let mut d = Node::new(14, &root).await;
    let peers = vec![a.peer(), b.peer(), c.peer(), d.peer()];
    let first = placement(1, &[(&a, true), (&b, true), (&c, true)]);
    a.start(&peers, &first).await;
    b.start(&peers, &first).await;
    c.start(&peers, &first).await;

    // A blob object first; then the control plane switches the bucket to chunks (mixed bucket).
    eventually("a blob write", || async {
        s3(&a, Method::PUT, "blob.txt", b"stored as a blob").await.0 == StatusCode::OK
    })
    .await;
    for node in [&mut a, &mut b, &mut c] {
        node.set_chunks(true).await;
    }
    let big = noise(3 * 1024 * 1024 + 5, 1);
    assert_eq!(s3(&a, Method::PUT, "big", &big).await.0, StatusCode::OK);
    eventually("followers in sync", || async {
        b.health().active && c.health().active
    })
    .await;
    assert!(a.chunk_files().len() >= 2);
    for node in [&b, &c] {
        assert_eq!(s3(node, Method::GET, "big", b"").await.1, big);
        assert_eq!(
            s3(node, Method::GET, "blob.txt", b"").await.1,
            b"stored as a blob"
        );
        // Every chunk file came from the primary, each once.
        assert_eq!(node.chunk_files().len(), a.chunk_files().len());
        assert_eq!(
            node.storage().chunks_fetched(),
            node.chunk_files().len() as u64
        );
    }

    // The same data under another key copies nothing (the followers hold every chunk).
    let fetched = b.storage().chunks_fetched();
    assert_eq!(s3(&a, Method::PUT, "copy", &big).await.0, StatusCode::OK);
    eventually("the copy on the follower", || async {
        s3(&b, Method::GET, "copy", b"").await.1 == big
    })
    .await;
    assert_eq!(b.storage().chunks_fetched(), fetched);

    // A follower that missed writes repairs them, copying only the chunks it lacks.
    c.stop().await;
    let more = [&big[..], &noise(2 * 1024 * 1024, 2)].concat();
    assert_eq!(s3(&a, Method::PUT, "more", &more).await.0, StatusCode::OK);
    let files = c.chunk_files().len();
    c.start(&peers, &first).await;
    eventually("the returning follower in sync again", || async {
        c.health().active
    })
    .await;
    assert_eq!(s3(&c, Method::GET, "more", b"").await.1, more);
    let copied = c.storage().chunks_fetched();
    assert!(copied > 0);
    assert_eq!(
        c.chunk_files().len(),
        files + usize::try_from(copied).unwrap()
    );
    assert!(c.chunk_files().len() < files + a.chunk_files().len());

    // A replacement fills with every chunk (and the blob object).
    let filling = placement(1, &[(&a, true), (&b, true), (&c, true), (&d, false)]);
    d.chunks = true;
    d.start(&peers, &filling).await;
    for node in [&a, &b, &c] {
        node.replace(&peers, &filling).await;
    }
    eventually("the replacement in sync", || async {
        a.health()
            .replicas
            .iter()
            .any(|r| r.node == d.id && r.in_sync)
            && d.health().active
    })
    .await;
    for (key, body) in [
        ("big", &big[..]),
        ("copy", &big[..]),
        ("more", &more[..]),
        ("blob.txt", &b"stored as a blob"[..]),
    ] {
        assert_eq!(s3(&d, Method::GET, key, b"").await.1, body, "{key}");
    }
    assert_eq!(d.chunk_files().len(), a.chunk_files().len());
    assert_eq!(d.storage().chunks_fetched(), d.chunk_files().len() as u64);

    // The report has what the agent sends: capabilities, bytes on disk, scrub counters.
    assert_eq!(replication::CAPABILITIES, ["chunks"]);
    let report = d.storage().replica_report().await;
    let bucket = report.iter().find(|h| h.bucket == BUCKET).unwrap();
    assert!(bucket.stored_bytes > more.len() as u64);
    assert_eq!((bucket.scrub_repaired, bucket.scrub_failed), (0, 0));

    for node in [&mut a, &mut b, &mut c, &mut d] {
        node.stop().await;
    }
    let _ = std::fs::remove_dir_all(root);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn scrub_repairs_chunks_from_a_replica_and_counts_what_it_cannot() {
    let root = std::env::temp_dir().join(format!("opngw-replication-{}", Uuid::new_v4()));
    let mut a = Node::new(21, &root).await;
    let mut b = Node::new(22, &root).await;
    a.chunks = true;
    b.chunks = true;
    let peers = vec![a.peer(), b.peer()];
    let both = placement(1, &[(&a, true), (&b, true)]);
    a.start(&peers, &both).await;
    b.start(&peers, &both).await;
    let data = noise(2 * 1024 * 1024, 3);
    eventually("a chunk write", || async {
        s3(&a, Method::PUT, "obj", &data).await.0 == StatusCode::OK
    })
    .await;
    eventually("the follower in sync", || async { b.health().active }).await;
    let files = b.chunk_files();
    assert!(files.len() >= 2);
    let flip = |path: &PathBuf| {
        let mut raw = std::fs::read(path).unwrap();
        raw[20] ^= 1;
        std::fs::write(path, raw).unwrap();
    };
    let counters = |node: &Node| {
        let c = node.storage().scrub_counters(BUCKET);
        (c.repaired, c.failed)
    };

    // A damaged chunk and a missing chunk file are copied again from the other replica.
    flip(&files[0]);
    std::fs::remove_file(&files[1]).unwrap();
    assert_eq!(
        b.storage().scrub_pass(Duration::ZERO).await.unwrap(),
        files.len() as u64
    );
    assert_eq!(counters(&b), (2, 0));
    assert_eq!(b.chunk_files(), files);
    assert_eq!(s3(&b, Method::GET, "obj", b"").await.1, data);

    // A chunk damaged on every replica stays failed, and reads that need it fail.
    let on_a = a.chunk_files();
    flip(&files[0]);
    flip(&on_a[0]);
    b.storage().scrub_pass(Duration::ZERO).await.unwrap();
    assert_eq!(counters(&b), (2, 1));
    assert_eq!(
        s3(&b, Method::GET, "obj", b"").await.0,
        StatusCode::INTERNAL_SERVER_ERROR
    );
    a.storage().scrub_pass(Duration::ZERO).await.unwrap();
    assert_eq!(counters(&a), (0, 1));
    assert_eq!(
        s3(&a, Method::GET, "obj", b"").await.0,
        StatusCode::INTERNAL_SERVER_ERROR
    );
    let report = a.storage().replica_report().await;
    assert_eq!(report[0].scrub_failed, 1);

    // A chunk file missing everywhere fails the read too (and is counted once looked for).
    std::fs::remove_file(&files[1]).unwrap();
    std::fs::remove_file(&on_a[1]).unwrap();
    assert_eq!(
        s3(&a, Method::PUT, "small", b"tiny").await.0,
        StatusCode::OK
    );
    let flipped = std::fs::read(&on_a[0]).unwrap();
    // Even with the first chunk repaired by hand, the missing second one fails the read.
    std::fs::write(&on_a[0], {
        let mut raw = flipped;
        raw[20] ^= 1;
        raw
    })
    .unwrap();
    a.storage().scrub_pass(Duration::ZERO).await.unwrap();
    assert_eq!(counters(&a), (0, 2));
    assert_eq!(
        s3(&a, Method::GET, "obj", b"").await.0,
        StatusCode::INTERNAL_SERVER_ERROR
    );
    assert_eq!(s3(&a, Method::GET, "small", b"").await.1, b"tiny");

    for node in [&mut a, &mut b] {
        node.stop().await;
    }
    let _ = std::fs::remove_dir_all(root);
}
