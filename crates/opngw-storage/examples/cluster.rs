//! Replication with real processes (opngw ADR-0139).
//!
//! `cargo run -p opngw-storage --example cluster -- test` starts three storage node processes
//! (this example with `node <config.json>`), writes through all of them, kills a follower with
//! SIGKILL and brings it back, kills the primary, reads by quorum, fails over to a new primary by
//! rewriting the nodes' placement, and checks every acknowledged write. Each node reloads its
//! config file every second, as a storage node applies a new state from the control plane.
//! Bucket `dev`, access key `AKDEV` / `dev-secret`.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use http::{HeaderMap, HeaderValue, Method, Request, StatusCode};
use http_body_util::BodyExt as _;
use hyper_util::client::legacy::Client;
use hyper_util::rt::TokioExecutor;
use opngw_storage::replication::{self, Cluster, Peer, Placement, Replica};
use opngw_storage::sigv4::{self, Signer};
use opngw_storage::{AccessKey, Bucket, Storage, hex, s3};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

type Error = Box<dyn std::error::Error + Send + Sync>;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct NodeConfig {
    node: Uuid,
    dir: PathBuf,
    s3: SocketAddr,
    replication: SocketAddr,
    peers: Vec<(Uuid, String, String)>,
    epoch: u64,
    replicas: Vec<(Uuid, bool)>,
}

impl NodeConfig {
    fn cluster(&self) -> (Cluster, HashMap<String, Placement>) {
        (
            Cluster {
                node: self.node,
                secret: b"cluster example secret".to_vec(),
                peers: self
                    .peers
                    .iter()
                    .map(|(id, s3, replication)| Peer {
                        id: *id,
                        s3: s3.clone(),
                        replication: replication.clone(),
                    })
                    .collect(),
            },
            HashMap::from([(
                "dev".to_owned(),
                Placement {
                    epoch: self.epoch,
                    replicas: self
                        .replicas
                        .iter()
                        .map(|(node, ready)| Replica {
                            node: *node,
                            ready: *ready,
                        })
                        .collect(),
                },
            )]),
        )
    }
}

#[tokio::main]
async fn main() -> Result<(), Error> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("node") => node(Path::new(args.get(1).ok_or("node <config.json>")?)).await,
        Some("test") => test().await,
        _ => Err("usage: cluster test | cluster node <config.json>".into()),
    }
}

fn read(path: &Path) -> Result<NodeConfig, Error> {
    Ok(serde_json::from_slice(&std::fs::read(path)?)?)
}

/// One storage node process.
async fn node(path: &Path) -> Result<(), Error> {
    let config = read(path)?;
    let storage = Storage::open(&config.dir).await?;
    let tenant = Uuid::nil();
    storage
        .sync(
            vec![Bucket {
                id: Uuid::from_u128(1),
                name: "dev".to_owned(),
                tenant,
                key: [42; 32],
                chunk_key: [43; 32],
                // Replication moves blobs only until opngw ADR-0161 §4.
                chunks: false,
            }],
            vec![AccessKey {
                id: "AKDEV".to_owned(),
                secret: "dev-secret".to_owned(),
                tenant,
                buckets: Vec::new(),
                write: true,
            }],
        )
        .await?;
    let (cluster, placements) = config.cluster();
    storage.set_cluster(Some(cluster), placements).await?;
    let s3_listener = tokio::net::TcpListener::bind(config.s3).await?;
    let replication_listener = tokio::net::TcpListener::bind(config.replication).await?;
    tokio::spawn(axum::serve(s3_listener, s3::router(Arc::clone(&storage))).into_future());
    tokio::spawn(
        axum::serve(
            replication_listener,
            replication::router(Arc::clone(&storage)),
        )
        .into_future(),
    );
    tokio::spawn(Arc::clone(&storage).run_replication());
    let mut current = std::fs::read(path)?;
    loop {
        tokio::time::sleep(Duration::from_secs(1)).await;
        if let Ok(text) = std::fs::read(path)
            && text != current
        {
            current = text;
            let (cluster, placements) = read(path)?.cluster();
            storage.set_cluster(Some(cluster), placements).await?;
            eprintln!("{}: new placement", config.node);
        }
    }
}

struct Proc {
    config: NodeConfig,
    path: PathBuf,
    child: Option<Child>,
}

impl Proc {
    fn start(&mut self) -> Result<(), Error> {
        self.child = Some(
            Command::new(std::env::current_exe()?)
                .arg("node")
                .arg(&self.path)
                .spawn()?,
        );
        Ok(())
    }

    fn kill(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }

    fn place(&mut self, epoch: u64, replicas: &[(Uuid, bool)]) -> Result<(), Error> {
        self.config.epoch = epoch;
        self.config.replicas = replicas.to_vec();
        std::fs::write(&self.path, serde_json::to_vec(&self.config)?)?;
        Ok(())
    }
}

impl Drop for Proc {
    fn drop(&mut self) {
        self.kill();
    }
}

async fn s3(node: &Proc, method: Method, key: &str, body: &[u8]) -> (StatusCode, Vec<u8>) {
    let path = format!("/dev/{key}");
    let now = sigv4::format_datetime(time::OffsetDateTime::now_utc());
    let payload = hex(ring::digest::digest(&ring::digest::SHA256, body).as_ref());
    let mut headers = HeaderMap::new();
    let mut set = |name: &'static str, value: &str| {
        if let Ok(value) = HeaderValue::from_str(value) {
            headers.insert(name, value);
        }
    };
    set("host", "s3.cluster");
    set("x-amz-date", &now);
    set("x-amz-content-sha256", &payload);
    set("content-length", &body.len().to_string());
    let authorization = Signer::new("dev-secret", &now, "auto").authorization(
        "AKDEV",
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
        .uri(format!("http://{}{path}", node.config.s3));
    for (name, value) in &headers {
        request = request.header(name, value);
    }
    let Ok(request) = request
        .header("authorization", authorization)
        .body(Body::from(body.to_vec()))
    else {
        return (StatusCode::BAD_REQUEST, Vec::new());
    };
    let client: Client<_, Body> = Client::builder(TokioExecutor::new()).build_http();
    match client.request(request).await {
        Ok(response) => {
            let status = response.status();
            let body = response
                .into_body()
                .collect()
                .await
                .map_or_else(|_| Vec::new(), |b| b.to_bytes().to_vec());
            (status, body)
        }
        Err(_) => (StatusCode::BAD_GATEWAY, Vec::new()),
    }
}

async fn eventually(what: &str, check: impl AsyncFn() -> bool) -> Result<(), Error> {
    for _ in 0..120 {
        if check().await {
            println!("ok: {what}");
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    Err(format!("timed out: {what}").into())
}

fn expect(what: &str, ok: bool) -> Result<(), Error> {
    if ok {
        println!("ok: {what}");
        Ok(())
    } else {
        Err(format!("failed: {what}").into())
    }
}

/// The driver: three processes, kills and a failover.
#[allow(clippy::too_many_lines)]
async fn test() -> Result<(), Error> {
    let root = std::env::temp_dir().join(format!("opngw-cluster-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&root)?;
    let mut addresses = Vec::new();
    for _ in 0..6 {
        let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
        addresses.push(listener.local_addr()?);
    }
    let ids: Vec<Uuid> = (1..=3).map(Uuid::from_u128).collect();
    let peers: Vec<(Uuid, String, String)> = (0..3)
        .map(|i| {
            (
                ids[i],
                format!("http://{}", addresses[2 * i]),
                format!("http://{}", addresses[2 * i + 1]),
            )
        })
        .collect();
    let first: Vec<(Uuid, bool)> = ids.iter().map(|id| (*id, true)).collect();
    let mut procs: Vec<Proc> = (0..3)
        .map(|i| Proc {
            config: NodeConfig {
                node: ids[i],
                dir: root.join(format!("node-{i}")),
                s3: addresses[2 * i],
                replication: addresses[2 * i + 1],
                peers: peers.clone(),
                epoch: 1,
                replicas: first.clone(),
            },
            path: root.join(format!("node-{i}.json")),
            child: None,
        })
        .collect();
    for proc in &mut procs {
        proc.place(1, &first)?;
        proc.start()?;
    }
    let result = async {
        let [a, b, c] = &mut procs[..] else {
            return Err::<(), Error>("three nodes".into());
        };
        eventually("first write through the primary", async || {
            s3(a, Method::PUT, "one", b"1").await.0 == StatusCode::OK
        })
        .await?;
        expect(
            "write through a follower",
            s3(b, Method::PUT, "two", b"2").await.0 == StatusCode::OK,
        )?;
        expect(
            "read through the other follower",
            s3(c, Method::GET, "two", b"").await.1 == b"2",
        )?;

        c.kill();
        println!("killed follower C");
        expect(
            "write with one follower down",
            s3(a, Method::PUT, "three", b"3").await.0 == StatusCode::OK,
        )?;
        expect(
            "delete with one follower down",
            s3(b, Method::DELETE, "one", b"").await.0 == StatusCode::NO_CONTENT,
        )?;
        c.start()?;
        println!("restarted C");
        eventually("C serves again", async || {
            s3(c, Method::GET, "three", b"").await.1 == b"3"
        })
        .await?;
        // Repair runs at once and then every few seconds.
        tokio::time::sleep(Duration::from_secs(8)).await;

        a.kill();
        println!("killed primary A");
        // C answers from its own copy now (lease or quorum read): it must have repaired.
        eventually("C read its repaired copy without the primary", async || {
            s3(c, Method::GET, "three", b"").await.1 == b"3"
                && s3(c, Method::GET, "one", b"").await.0 == StatusCode::NOT_FOUND
        })
        .await?;
        expect(
            "no writes without a primary",
            s3(c, Method::PUT, "four", b"4").await.0 == StatusCode::SERVICE_UNAVAILABLE,
        )?;

        let second = [(ids[1], true), (ids[2], true), (ids[0], true)];
        b.place(2, &second)?;
        c.place(2, &second)?;
        println!("failover: B is the primary of epoch 2");
        eventually("write after failover", async || {
            s3(c, Method::PUT, "four", b"4").await.0 == StatusCode::OK
        })
        .await?;
        for (key, body) in [("two", &b"2"[..]), ("three", b"3"), ("four", b"4")] {
            expect(
                &format!("{key} on the new primary"),
                s3(b, Method::GET, key, b"").await.1 == body,
            )?;
        }

        // The old primary comes back under the new placement: it repairs as a follower.
        a.place(2, &second)?;
        a.start()?;
        println!("restarted A as a follower");
        eventually("A serves again", async || {
            s3(a, Method::GET, "four", b"").await.1 == b"4"
        })
        .await?;
        tokio::time::sleep(Duration::from_secs(8)).await;
        b.kill();
        println!("killed primary B");
        eventually("A read its repaired copy without the primary", async || {
            s3(a, Method::GET, "four", b"").await.1 == b"4"
                && s3(a, Method::GET, "one", b"").await.0 == StatusCode::NOT_FOUND
        })
        .await?;
        Ok(())
    }
    .await;
    drop(procs);
    let _ = std::fs::remove_dir_all(&root);
    result?;
    println!("cluster test passed");
    Ok(())
}
