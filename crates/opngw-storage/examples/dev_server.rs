//! A local S3 endpoint for trying clients against the storage engine:
//! `cargo run -p opngw-storage --example dev_server -- 127.0.0.1:9000 <data dir>`.
//! Bucket `dev`, access key `AKDEV` with secret `dev-secret`.

use std::net::SocketAddr;
use std::path::PathBuf;

use opngw_storage::{AccessKey, Bucket, Storage, s3};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    let address: SocketAddr = args.next().as_deref().unwrap_or("127.0.0.1:9000").parse()?;
    let dir = args.next().map_or_else(
        || std::env::temp_dir().join("opngw-storage-dev"),
        PathBuf::from,
    );
    let storage = Storage::open(&dir).await?;
    let tenant = uuid::Uuid::nil();
    storage
        .sync(
            vec![Bucket {
                id: uuid::Uuid::nil(),
                name: "dev".to_owned(),
                tenant,
                key: [42; 32],
                chunk_key: [43; 32],
                chunks: true,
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
    let listener = tokio::net::TcpListener::bind(address).await?;
    println!(
        "S3 on http://{address} (bucket dev, key AKDEV / dev-secret), data in {}",
        dir.display()
    );
    axum::serve(listener, s3::router(storage)).await?;
    Ok(())
}
