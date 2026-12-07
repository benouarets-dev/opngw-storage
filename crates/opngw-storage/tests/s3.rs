//! The S3 API end to end through the router: a signing test client against a fresh storage
//! directory.

use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use http::{HeaderMap, HeaderValue, Method, Request, StatusCode};
use http_body_util::BodyExt as _;
use opngw_storage::checksum::{Algorithm, Hasher};
use opngw_storage::sigv4::{self, Signer};
use opngw_storage::{AccessKey, Bucket, Storage, hex, s3};
use ring::digest;
use time::OffsetDateTime;
use tower::ServiceExt as _;
use uuid::Uuid;

const TENANT: Uuid = Uuid::from_u128(1);
const OTHER: Uuid = Uuid::from_u128(2);

struct Client {
    app: Router,
    id: &'static str,
    secret: &'static str,
}

struct Reply {
    status: StatusCode,
    headers: HeaderMap,
    body: Vec<u8>,
}

impl Reply {
    fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }

    fn header(&self, name: &str) -> &str {
        self.headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
    }
}

fn sha256(data: &[u8]) -> Vec<u8> {
    digest::digest(&digest::SHA256, data).as_ref().to_vec()
}

impl Client {
    fn as_key(&self, id: &'static str, secret: &'static str) -> Self {
        Self {
            app: self.app.clone(),
            id,
            secret,
        }
    }

    async fn send(
        &self,
        method: Method,
        target: &str,
        extra: &[(&str, &str)],
        body: Vec<u8>,
    ) -> Reply {
        let payload = hex(&sha256(&body));
        self.signed(method, target, extra, &payload, body).await
    }

    async fn signed(
        &self,
        method: Method,
        target: &str,
        extra: &[(&str, &str)],
        payload: &str,
        body: Vec<u8>,
    ) -> Reply {
        let (path, query) = target.split_once('?').unwrap_or((target, ""));
        let now = sigv4::format_datetime(OffsetDateTime::now_utc());
        let mut headers = HeaderMap::new();
        let mut set = |name: &str, value: &str| {
            headers.insert(
                http::HeaderName::from_bytes(name.as_bytes()).unwrap_or_else(|e| panic!("{e}")),
                HeaderValue::from_str(value).unwrap_or_else(|e| panic!("{e}")),
            );
        };
        set("host", "s3.test");
        set("x-amz-date", &now);
        set("x-amz-content-sha256", payload);
        let length = body.len().to_string();
        if !extra.iter().any(|(k, _)| *k == "content-length") {
            set("content-length", &length);
        }
        for (name, value) in extra {
            set(name, value);
        }
        let mut names: Vec<String> = headers.keys().map(|k| k.as_str().to_owned()).collect();
        names.sort();
        let signed = names.join(";");
        let authorization = Signer::new(self.secret, &now, "auto").authorization(
            self.id,
            &sigv4::Request {
                method: &method,
                path,
                query,
                headers: &headers,
            },
            &signed,
        );
        let mut request = Request::builder().method(method).uri(target);
        for (name, value) in &headers {
            request = request.header(name, value);
        }
        let request = request
            .header("authorization", authorization)
            .body(Body::from(body))
            .unwrap_or_else(|e| panic!("{e}"));
        self.raw(request).await
    }

    async fn raw(&self, request: Request<Body>) -> Reply {
        let response = self
            .app
            .clone()
            .oneshot(request)
            .await
            .unwrap_or_else(|e| match e {});
        let status = response.status();
        let headers = response.headers().clone();
        let body = response
            .into_body()
            .collect()
            .await
            .map_or_else(|_| Vec::new(), |b| b.to_bytes().to_vec());
        Reply {
            status,
            headers,
            body,
        }
    }
}

async fn setup() -> (Client, Arc<Storage>, std::path::PathBuf) {
    let dir = std::env::temp_dir().join(format!("opngw-s3-{}", Uuid::new_v4()));
    let storage = Storage::open(&dir).await.unwrap_or_else(|e| panic!("{e}"));
    sync(&storage, &["photos", "backups", "theirs"]).await;
    let client = Client {
        app: s3::router(Arc::clone(&storage)),
        id: "AKWRITER",
        secret: "writer-secret",
    };
    (client, storage, dir)
}

async fn sync(storage: &Storage, buckets: &[&str]) {
    sync_generation(storage, buckets, 0).await;
}

/// Like `sync`, with bucket ids of another generation (buckets removed and created again).
async fn sync_generation(storage: &Storage, buckets: &[&str], generation: u8) {
    sync_chunked(storage, buckets, generation, &[]).await;
}

/// Like `sync_generation`; the buckets in `chunked` write new objects as chunks.
async fn sync_chunked(storage: &Storage, buckets: &[&str], generation: u8, chunked: &[&str]) {
    let buckets = buckets
        .iter()
        .map(|name| Bucket {
            id: bucket_id(name, generation),
            name: (*name).to_owned(),
            tenant: if *name == "theirs" { OTHER } else { TENANT },
            key: [name.len().try_into().unwrap_or(0); 32],
            chunk_key: [name.len().try_into().unwrap_or(0) ^ 0x5a; 32],
            chunks: chunked.contains(name),
        })
        .collect();
    let key = |id: &str, secret: &str, buckets: &[&str], write: bool| AccessKey {
        id: id.to_owned(),
        secret: secret.to_owned(),
        tenant: TENANT,
        buckets: buckets.iter().map(|b| (*b).to_owned()).collect(),
        write,
    };
    storage
        .sync(
            buckets,
            vec![
                key("AKWRITER", "writer-secret", &[], true),
                key("AKREADER", "reader-secret", &["photos"], false),
            ],
        )
        .await
        .unwrap_or_else(|e| panic!("{e}"));
}

/// The id `sync_generation` gives a bucket.
fn bucket_id(name: &str, generation: u8) -> Uuid {
    let mut id = [generation; 16];
    for (to, from) in id.iter_mut().zip(name.bytes()) {
        *to ^= from;
    }
    Uuid::from_bytes(id)
}

fn code(reply: &Reply) -> String {
    let text = reply.text();
    text.split("<Code>")
        .nth(1)
        .and_then(|t| t.split("</Code>").next())
        .unwrap_or("")
        .to_owned()
}

#[tokio::test]
async fn objects_round_trip_with_ranges_and_conditions() {
    let (client, _, dir) = setup().await;
    let data: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
    let put = client
        .send(
            Method::PUT,
            "/photos/2024/a%20b.bin",
            &[
                ("content-type", "image/png"),
                ("x-amz-meta-camera", "x100"),
                ("cache-control", "max-age=60"),
            ],
            data.clone(),
        )
        .await;
    assert_eq!(put.status, StatusCode::OK, "{}", put.text());
    let etag = put.header("etag").to_owned();
    assert_eq!(etag.len(), 34);

    let get = client
        .send(Method::GET, "/photos/2024/a%20b.bin", &[], vec![])
        .await;
    assert_eq!(get.status, StatusCode::OK);
    assert_eq!(get.body, data);
    assert_eq!(get.header("content-type"), "image/png");
    assert_eq!(get.header("x-amz-meta-camera"), "x100");
    assert_eq!(get.header("cache-control"), "max-age=60");
    assert_eq!(get.header("etag"), etag);

    let head = client
        .send(Method::HEAD, "/photos/2024/a%20b.bin", &[], vec![])
        .await;
    assert_eq!(head.status, StatusCode::OK);
    assert_eq!(head.header("content-length"), "200000");
    assert_eq!(head.body, b"");

    let part = client
        .send(
            Method::GET,
            "/photos/2024/a%20b.bin",
            &[("range", "bytes=65530-65545")],
            vec![],
        )
        .await;
    assert_eq!(part.status, StatusCode::PARTIAL_CONTENT);
    assert_eq!(part.body, &data[65_530..65_546]);
    assert_eq!(part.header("content-range"), "bytes 65530-65545/200000");
    let beyond = client
        .send(
            Method::GET,
            "/photos/2024/a%20b.bin",
            &[("range", "bytes=300000-")],
            vec![],
        )
        .await;
    assert_eq!(beyond.status, StatusCode::RANGE_NOT_SATISFIABLE);

    let cached = client
        .send(
            Method::GET,
            "/photos/2024/a%20b.bin",
            &[("if-none-match", &etag)],
            vec![],
        )
        .await;
    assert_eq!(cached.status, StatusCode::NOT_MODIFIED);
    let stale = client
        .send(
            Method::GET,
            "/photos/2024/a%20b.bin",
            &[("if-match", "\"nope\"")],
            vec![],
        )
        .await;
    assert_eq!(stale.status, StatusCode::PRECONDITION_FAILED);
    // Conditional writes: create only if absent.
    let again = client
        .send(
            Method::PUT,
            "/photos/2024/a%20b.bin",
            &[("if-none-match", "*")],
            b"x".to_vec(),
        )
        .await;
    assert_eq!(again.status, StatusCode::PRECONDITION_FAILED);

    let deleted = client
        .send(Method::DELETE, "/photos/2024/a%20b.bin", &[], vec![])
        .await;
    assert_eq!(deleted.status, StatusCode::NO_CONTENT);
    let gone = client
        .send(Method::GET, "/photos/2024/a%20b.bin", &[], vec![])
        .await;
    assert_eq!(
        (gone.status, code(&gone).as_str()),
        (StatusCode::NOT_FOUND, "NoSuchKey")
    );
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn presigned_urls_read_objects() {
    let (client, _, dir) = setup().await;
    client
        .send(Method::PUT, "/photos/cat.jpg", &[], b"cat".to_vec())
        .await;
    let presigned = {
        let now = sigv4::format_datetime(OffsetDateTime::now_utc());
        let mut headers = HeaderMap::new();
        headers.insert("host", HeaderValue::from_static("s3.test"));
        let query = Signer::new("writer-secret", &now, "auto").presign(
            "AKWRITER",
            &sigv4::Request {
                method: &Method::GET,
                path: "/photos/cat.jpg",
                query: "",
                headers: &headers,
            },
            300,
        );
        let request = Request::get(format!("/photos/cat.jpg?{query}"))
            .header("host", "s3.test")
            .body(Body::empty())
            .unwrap_or_else(|e| panic!("{e}"));
        client.raw(request).await
    };
    assert_eq!(presigned.status, StatusCode::OK);
    assert_eq!(presigned.body, b"cat");

    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn listings_page_and_group_by_delimiter() {
    let (client, _, dir) = setup().await;
    for key in [
        "a.txt",
        "docs/1.txt",
        "docs/2.txt",
        "docs/sub/3.txt",
        "img/x.png",
        "z+y.txt",
    ] {
        let path = format!("/photos/{}", sigv4::uri_encode(key.as_bytes(), false));
        let reply = client
            .send(Method::PUT, &path, &[], key.as_bytes().to_vec())
            .await;
        assert_eq!(reply.status, StatusCode::OK, "{key}");
    }
    let grouped = client
        .send(
            Method::GET,
            "/photos?list-type=2&delimiter=%2F",
            &[],
            vec![],
        )
        .await;
    let text = grouped.text();
    assert!(
        text.contains("<Key>a.txt</Key>") && text.contains("<Key>z+y.txt</Key>"),
        "{text}"
    );
    assert!(text.contains("<Prefix>docs/</Prefix>") && text.contains("<Prefix>img/</Prefix>"));
    assert!(text.contains("<KeyCount>4</KeyCount>"));

    // Pages of two, continued with the token, without repeating or skipping.
    let mut seen = Vec::new();
    let mut token = String::new();
    loop {
        let mut target = "/photos?list-type=2&max-keys=2&prefix=docs%2F&delimiter=%2F".to_owned();
        if !token.is_empty() {
            target = format!("{target}&continuation-token={token}");
        }
        let page = client.send(Method::GET, &target, &[], vec![]).await.text();
        for part in page
            .split("<Key>")
            .skip(1)
            .chain(page.split("<Prefix>").skip(2))
        {
            seen.push(part.split('<').next().unwrap_or("").to_owned());
        }
        match page.split("<NextContinuationToken>").nth(1) {
            Some(rest) => token = rest.split('<').next().unwrap_or("").to_owned(),
            None => break,
        }
    }
    seen.sort();
    assert_eq!(seen, ["docs/1.txt", "docs/2.txt", "docs/sub/"]);

    // v1 with url encoding, as the AWS CLI asks for it.
    let v1 = client
        .send(
            Method::GET,
            "/photos?encoding-type=url&marker=docs%2F2.txt",
            &[],
            vec![],
        )
        .await
        .text();
    assert!(
        v1.contains("<Key>docs/sub/3.txt</Key>") && v1.contains("<Key>z%2By.txt</Key>"),
        "{v1}"
    );
    assert!(!v1.contains("<Key>a.txt</Key>"));

    let buckets = client.send(Method::GET, "/", &[], vec![]).await.text();
    assert!(buckets.contains("<Name>backups</Name>") && buckets.contains("<Name>photos</Name>"));
    assert!(!buckets.contains("theirs"));
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn batch_deletes() {
    let (client, _, dir) = setup().await;
    client
        .send(Method::PUT, "/photos/a.txt", &[], b"a".to_vec())
        .await;
    let batch = br"<Delete><Quiet>false</Quiet><Object><Key>a.txt</Key></Object><Object><Key>missing</Key></Object></Delete>";
    let md5: [u8; 16] = md5_of(batch);
    let deleted = client
        .send(
            Method::POST,
            "/photos?delete",
            &[("content-md5", &STANDARD.encode(md5))],
            batch.to_vec(),
        )
        .await;
    assert_eq!(deleted.status, StatusCode::OK, "{}", deleted.text());
    assert!(
        deleted
            .text()
            .contains("<Deleted><Key>a.txt</Key></Deleted>")
    );
    let gone = client.send(Method::GET, "/photos/a.txt", &[], vec![]).await;
    assert_eq!(code(&gone), "NoSuchKey");
    let _ = std::fs::remove_dir_all(dir);
}

fn md5_of(data: &[u8]) -> [u8; 16] {
    use md5::Digest as _;
    md5::Md5::digest(data).into()
}

#[tokio::test]
async fn multipart_uploads_complete_and_read_across_parts() {
    let (client, _, dir) = setup().await;
    let created = client
        .send(
            Method::POST,
            "/backups/db.tar?uploads",
            &[("content-type", "application/x-tar")],
            vec![],
        )
        .await;
    let text = created.text();
    let upload = text
        .split("<UploadId>")
        .nth(1)
        .and_then(|t| t.split('<').next())
        .unwrap_or_else(|| panic!("{text}"))
        .to_owned();
    let first = vec![1u8; 5 * 1024 * 1024];
    let second = vec![2u8; 1000];
    let mut etags = Vec::new();
    for (number, data) in [(1, &first), (2, &second)] {
        let reply = client
            .send(
                Method::PUT,
                &format!("/backups/db.tar?partNumber={number}&uploadId={upload}"),
                &[],
                data.clone(),
            )
            .await;
        assert_eq!(reply.status, StatusCode::OK, "{}", reply.text());
        etags.push(reply.header("etag").to_owned());
    }
    let parts = client
        .send(
            Method::GET,
            &format!("/backups/db.tar?uploadId={upload}"),
            &[],
            vec![],
        )
        .await;
    assert!(parts.text().contains("<PartNumber>2</PartNumber>"));

    // A small part that is not the last is refused.
    let small = format!(
        "<CompleteMultipartUpload><Part><PartNumber>2</PartNumber><ETag>{}</ETag></Part><Part><PartNumber>3</PartNumber><ETag>x</ETag></Part></CompleteMultipartUpload>",
        etags[1]
    );
    let refused = client
        .send(
            Method::POST,
            &format!("/backups/db.tar?uploadId={upload}"),
            &[],
            small.into_bytes(),
        )
        .await;
    assert_eq!(code(&refused), "EntityTooSmall");

    let document = format!(
        "<CompleteMultipartUpload xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"><Part><PartNumber>1</PartNumber><ETag>{}</ETag></Part><Part><PartNumber>2</PartNumber><ETag>{}</ETag></Part></CompleteMultipartUpload>",
        etags[0], etags[1]
    );
    let done = client
        .send(
            Method::POST,
            &format!("/backups/db.tar?uploadId={upload}"),
            &[],
            document.into_bytes(),
        )
        .await;
    assert_eq!(done.status, StatusCode::OK, "{}", done.text());
    assert!(done.text().contains("-2&quot;</ETag>"), "{}", done.text());

    let across = client
        .send(
            Method::GET,
            "/backups/db.tar",
            &[("range", "bytes=5242870-5242889")],
            vec![],
        )
        .await;
    let mut expected = vec![1u8; 10];
    expected.extend_from_slice(&[2u8; 10]);
    assert_eq!(across.body, expected);
    let head = client
        .send(Method::HEAD, "/backups/db.tar", &[], vec![])
        .await;
    assert_eq!(
        head.header("content-length"),
        (5 * 1024 * 1024 + 1000).to_string()
    );
    assert_eq!(head.header("content-type"), "application/x-tar");
    assert_eq!(head.header("x-amz-mp-parts-count"), "2");

    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn aborted_uploads_leave_nothing() {
    let (client, storage, dir) = setup().await;
    // An aborted upload leaves no blobs behind.
    let created = client
        .send(Method::POST, "/backups/tmp?uploads", &[], vec![])
        .await
        .text();
    let upload = created
        .split("<UploadId>")
        .nth(1)
        .and_then(|t| t.split('<').next())
        .unwrap_or("")
        .to_owned();
    client
        .send(
            Method::PUT,
            &format!("/backups/tmp?partNumber=1&uploadId={upload}"),
            &[],
            b"x".to_vec(),
        )
        .await;
    let aborted = client
        .send(
            Method::DELETE,
            &format!("/backups/tmp?uploadId={upload}"),
            &[],
            vec![],
        )
        .await;
    assert_eq!(aborted.status, StatusCode::NO_CONTENT);
    assert_eq!(storage.collect_garbage().await.unwrap_or(99), 0);

    // An abandoned upload expires with its parts.
    let created = client
        .send(Method::POST, "/backups/left?uploads", &[], vec![])
        .await
        .text();
    let upload = created
        .split("<UploadId>")
        .nth(1)
        .and_then(|t| t.split('<').next())
        .unwrap_or("")
        .to_owned();
    client
        .send(
            Method::PUT,
            &format!("/backups/left?partNumber=1&uploadId={upload}"),
            &[],
            b"x".to_vec(),
        )
        .await;
    assert_eq!(
        storage
            .expire_uploads(std::time::Duration::from_secs(3600))
            .await
            .unwrap_or(99),
        0,
        "young uploads stay"
    );
    assert_eq!(
        storage
            .expire_uploads(std::time::Duration::ZERO)
            .await
            .unwrap_or(0),
        1
    );
    assert_eq!(
        code(
            &client
                .send(
                    Method::GET,
                    &format!("/backups/left?uploadId={upload}"),
                    &[],
                    vec![]
                )
                .await
        ),
        "NoSuchUpload"
    );
    assert_eq!(storage.collect_garbage().await.unwrap_or(99), 0);

    // Removed and created again under the same name (a new id): the bucket starts empty.
    client
        .send(Method::PUT, "/photos/cat.jpg", &[], b"meow".to_vec())
        .await;
    sync_generation(&storage, &["photos", "theirs"], 1).await;
    assert_eq!(
        code(
            &client
                .send(Method::GET, "/photos/cat.jpg", &[], vec![])
                .await
        ),
        "NoSuchKey"
    );
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn copies_between_buckets_and_checks_permissions() {
    let (client, _, dir) = setup().await;
    client
        .send(
            Method::PUT,
            "/photos/cat.jpg",
            &[("x-amz-meta-a", "1")],
            b"meow".to_vec(),
        )
        .await;
    let copied = client
        .send(
            Method::PUT,
            "/backups/cat-copy.jpg",
            &[("x-amz-copy-source", "/photos/cat.jpg")],
            vec![],
        )
        .await;
    assert_eq!(copied.status, StatusCode::OK, "{}", copied.text());
    let read = client
        .send(Method::GET, "/backups/cat-copy.jpg", &[], vec![])
        .await;
    assert_eq!(read.body, b"meow");
    assert_eq!(read.header("x-amz-meta-a"), "1");
    let onto_itself = client
        .send(
            Method::PUT,
            "/photos/cat.jpg",
            &[("x-amz-copy-source", "photos/cat.jpg")],
            vec![],
        )
        .await;
    assert_eq!(code(&onto_itself), "InvalidRequest");

    let reader = client.as_key("AKREADER", "reader-secret");
    assert_eq!(
        reader
            .send(Method::GET, "/photos/cat.jpg", &[], vec![])
            .await
            .status,
        StatusCode::OK
    );
    assert_eq!(
        code(
            &reader
                .send(Method::PUT, "/photos/dog.jpg", &[], b"w".to_vec())
                .await
        ),
        "AccessDenied"
    );
    assert_eq!(
        code(
            &reader
                .send(Method::GET, "/backups/cat-copy.jpg", &[], vec![])
                .await
        ),
        "AccessDenied"
    );
    assert_eq!(
        code(&client.send(Method::GET, "/theirs/x", &[], vec![]).await),
        "AccessDenied"
    );
    assert_eq!(
        code(&client.send(Method::GET, "/nothing/x", &[], vec![]).await),
        "NoSuchBucket"
    );
    let forged = client.as_key("AKWRITER", "wrong");
    assert_eq!(
        code(
            &forged
                .send(Method::GET, "/photos/cat.jpg", &[], vec![])
                .await
        ),
        "SignatureDoesNotMatch"
    );
    let unknown = client.as_key("AKNOBODY", "x");
    assert_eq!(
        code(
            &unknown
                .send(Method::GET, "/photos/cat.jpg", &[], vec![])
                .await
        ),
        "InvalidAccessKeyId"
    );
    let anonymous = client
        .raw(
            Request::get("/photos/cat.jpg")
                .body(Body::empty())
                .unwrap_or_else(|e| panic!("{e}")),
        )
        .await;
    assert_eq!(code(&anonymous), "AccessDenied");

    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn bodies_are_checked() {
    let (client, _, dir) = setup().await;
    let bad_md5 = client
        .send(
            Method::PUT,
            "/photos/a",
            &[("content-md5", &STANDARD.encode([0u8; 16]))],
            b"data".to_vec(),
        )
        .await;
    assert_eq!(code(&bad_md5), "BadDigest");
    let wrong_hash = client
        .signed(
            Method::PUT,
            "/photos/a",
            &[],
            &hex(&sha256(b"other")),
            b"data".to_vec(),
        )
        .await;
    assert_eq!(code(&wrong_hash), "XAmzContentSHA256Mismatch");
    let mut crc = Hasher::new(Algorithm::Crc32);
    crc.update(b"data");
    let bad_crc = client
        .send(
            Method::PUT,
            "/photos/a",
            &[("x-amz-checksum-crc32", "AAAAAA==")],
            b"data".to_vec(),
        )
        .await;
    assert_eq!(code(&bad_crc), "BadDigest");
    let good = client
        .send(
            Method::PUT,
            "/photos/a",
            &[("x-amz-checksum-crc32", &crc.finish())],
            b"data".to_vec(),
        )
        .await;
    assert_eq!(good.status, StatusCode::OK);
    assert_ne!(good.header("x-amz-checksum-crc32"), "");
    let _ = std::fs::remove_dir_all(dir);
}

/// CRC64NVME trailers as current AWS SDKs (boto3 >= 1.36, the C++ SDK in pyarrow) send them by
/// default on `PutObject` and `UploadPart`: validated, echoed, and a mismatch is `BadDigest`.
/// `jSnVw/bqjr4=` is CRC-64/NVME of "hello world" (check value 0xAE8B14860A799888).
#[tokio::test]
async fn crc64nvme_trailers_are_checked() {
    let (client, _, dir) = setup().await;
    let chunked = |checksum: &str| {
        format!("5\r\nhello\r\n6\r\n world\r\n0\r\nx-amz-checksum-crc64nvme:{checksum}\r\n\r\n")
            .into_bytes()
    };
    let headers = [
        ("content-encoding", "aws-chunked"),
        ("x-amz-decoded-content-length", "11"),
        ("x-amz-trailer", "x-amz-checksum-crc64nvme"),
        ("x-amz-sdk-checksum-algorithm", "CRC64NVME"),
    ];
    let put = client
        .signed(
            Method::PUT,
            "/photos/nvme",
            &headers,
            "STREAMING-UNSIGNED-PAYLOAD-TRAILER",
            chunked("jSnVw/bqjr4="),
        )
        .await;
    assert_eq!(put.status, StatusCode::OK, "{}", put.text());
    assert_eq!(put.header("x-amz-checksum-crc64nvme"), "jSnVw/bqjr4=");
    let read = client.send(Method::GET, "/photos/nvme", &[], vec![]).await;
    assert_eq!(read.body, b"hello world");
    let forged = client
        .signed(
            Method::PUT,
            "/photos/nvme",
            &headers,
            "STREAMING-UNSIGNED-PAYLOAD-TRAILER",
            chunked("AAAAAAAAAAA="),
        )
        .await;
    assert_eq!(code(&forged), "BadDigest");
    // As a header, too.
    let header = client
        .send(
            Method::PUT,
            "/photos/nvme-header",
            &[("x-amz-checksum-crc64nvme", "jSnVw/bqjr4=")],
            b"hello world".to_vec(),
        )
        .await;
    assert_eq!(header.status, StatusCode::OK, "{}", header.text());

    // UploadPart with the trailer.
    let created = client
        .send(Method::POST, "/photos/parts?uploads", &[], vec![])
        .await
        .text();
    let upload = created
        .split("<UploadId>")
        .nth(1)
        .and_then(|t| t.split('<').next())
        .unwrap_or("")
        .to_owned();
    let part = client
        .signed(
            Method::PUT,
            &format!("/photos/parts?partNumber=1&uploadId={upload}"),
            &headers,
            "STREAMING-UNSIGNED-PAYLOAD-TRAILER",
            chunked("jSnVw/bqjr4="),
        )
        .await;
    assert_eq!(part.status, StatusCode::OK, "{}", part.text());
    assert_eq!(part.header("x-amz-checksum-crc64nvme"), "jSnVw/bqjr4=");
    let bad_part = client
        .signed(
            Method::PUT,
            &format!("/photos/parts?partNumber=2&uploadId={upload}"),
            &headers,
            "STREAMING-UNSIGNED-PAYLOAD-TRAILER",
            chunked("AAAAAAAAAAA="),
        )
        .await;
    assert_eq!(code(&bad_part), "BadDigest");
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn streaming_uploads_with_trailers() {
    let (client, _, dir) = setup().await;
    let mut crc = Hasher::new(Algorithm::Crc32);
    crc.update(b"hello world");
    let checksum = crc.finish();
    // Unsigned chunks with a CRC32 trailer, as current SDKs send over TLS.
    let body = format!("5\r\nhello\r\n6\r\n world\r\n0\r\nx-amz-checksum-crc32:{checksum}\r\n\r\n");
    let reply = client
        .signed(
            Method::PUT,
            "/photos/stream",
            &[
                ("content-encoding", "aws-chunked"),
                ("x-amz-decoded-content-length", "11"),
                ("x-amz-trailer", "x-amz-checksum-crc32"),
            ],
            "STREAMING-UNSIGNED-PAYLOAD-TRAILER",
            body.into_bytes(),
        )
        .await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.text());
    let read = client
        .send(Method::GET, "/photos/stream", &[], vec![])
        .await;
    assert_eq!(read.body, b"hello world");
    assert_eq!(read.header("content-encoding"), "");

    let forged = "5\r\nhello\r\n6\r\n world\r\n0\r\nx-amz-checksum-crc32:AAAAAA==\r\n\r\n";
    let reply = client
        .signed(
            Method::PUT,
            "/photos/stream",
            &[
                ("content-encoding", "aws-chunked"),
                ("x-amz-decoded-content-length", "11"),
                ("x-amz-trailer", "x-amz-checksum-crc32"),
            ],
            "STREAMING-UNSIGNED-PAYLOAD-TRAILER",
            forged.as_bytes().to_vec(),
        )
        .await;
    assert_eq!(code(&reply), "BadDigest");
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn removed_buckets_lose_their_objects() {
    let (client, storage, dir) = setup().await;
    client
        .send(Method::PUT, "/backups/cat-copy.jpg", &[], b"meow".to_vec())
        .await;
    // Removing a bucket in the control plane removes its objects and blobs.
    sync(&storage, &["photos", "theirs"]).await;
    assert_eq!(
        code(
            &client
                .send(Method::GET, "/backups/cat-copy.jpg", &[], vec![])
                .await
        ),
        "NoSuchBucket"
    );
    assert_eq!(storage.collect_garbage().await.unwrap_or(99), 0);
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn writes_succeed_while_the_node_syncs() {
    let (client, storage, dir) = setup().await;
    let client = Arc::new(client);
    // A sync between an upload's read and write made the upload fail (`SQLITE_BUSY`).
    let syncing = {
        let storage = Arc::clone(&storage);
        tokio::spawn(async move {
            for _ in 0..200 {
                sync(&storage, &["photos", "backups", "theirs"]).await;
                tokio::task::yield_now().await;
            }
        })
    };
    let uploads: Vec<_> = (0..64)
        .map(|i| {
            let client = Arc::clone(&client);
            tokio::spawn(async move {
                client
                    .send(Method::PUT, &format!("/photos/n{i}"), &[], vec![1; 1000])
                    .await
                    .status
            })
        })
        .collect();
    for upload in uploads {
        assert_eq!(upload.await.unwrap_or_default(), StatusCode::OK);
    }
    syncing.await.unwrap_or_else(|e| panic!("{e}"));
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn quotas_limit_what_a_tenant_stores() {
    let (client, storage, dir) = setup().await;
    storage.set_quotas(std::collections::HashMap::from([(TENANT, 3000)]));
    let put = |path: &'static str, size: usize| {
        let client = &client;
        async move { client.send(Method::PUT, path, &[], vec![7; size]).await }
    };
    assert_eq!(put("/photos/a", 2000).await.status, StatusCode::OK);
    // Both buckets of the tenant count together.
    let full = put("/backups/b", 1500).await;
    assert_eq!(full.status, StatusCode::FORBIDDEN);
    assert_eq!(code(&full), "QuotaExceeded");
    // Replacing an object counts only the new size.
    assert_eq!(put("/photos/a", 2900).await.status, StatusCode::OK);
    // Parts of unfinished uploads count as well.
    let created = client
        .send(Method::POST, "/backups/big?uploads", &[], vec![])
        .await
        .text();
    let upload = created
        .split("<UploadId>")
        .nth(1)
        .and_then(|t| t.split('<').next())
        .unwrap_or("")
        .to_owned();
    let part = client
        .send(
            Method::PUT,
            &format!("/backups/big?partNumber=1&uploadId={upload}"),
            &[],
            vec![1; 200],
        )
        .await;
    assert_eq!(code(&part), "QuotaExceeded");
    // Deleting makes room again.
    client.send(Method::DELETE, "/photos/a", &[], vec![]).await;
    assert_eq!(put("/backups/b", 1500).await.status, StatusCode::OK);
    // Another tenant has no limit.
    storage.set_quotas(std::collections::HashMap::from([(OTHER, 1)]));
    assert_eq!(put("/photos/c", 5000).await.status, StatusCode::OK);
    let _ = std::fs::remove_dir_all(dir);
}

/// A `PutBucketVersioning` document.
fn versioning(status: &str) -> Vec<u8> {
    format!(
        "<VersioningConfiguration xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"><Status>{status}</Status></VersioningConfiguration>"
    )
    .into_bytes()
}

#[tokio::test]
async fn versions_are_kept_listed_read_and_removed() {
    let (client, storage, dir) = setup().await;
    let reply = client
        .send(
            Method::PUT,
            "/photos?versioning",
            &[],
            versioning("Enabled"),
        )
        .await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.text());
    let reply = client
        .send(Method::GET, "/photos?versioning", &[], vec![])
        .await;
    assert!(
        reply.text().contains("<Status>Enabled</Status>"),
        "{}",
        reply.text()
    );
    let first = client
        .send(Method::PUT, "/photos/a.txt", &[], b"one".to_vec())
        .await;
    let v1 = first.header("x-amz-version-id").to_owned();
    assert!(!v1.is_empty() && v1 != "null");
    let second = client
        .send(Method::PUT, "/photos/a.txt", &[], b"two!".to_vec())
        .await;
    let v2 = second.header("x-amz-version-id").to_owned();
    assert_ne!(v1, v2);
    let current = client.send(Method::GET, "/photos/a.txt", &[], vec![]).await;
    assert_eq!(current.body, b"two!");
    assert_eq!(current.header("x-amz-version-id"), v2);
    // Garbage collection keeps noncurrent versions.
    storage.collect_garbage().await.unwrap();
    let old = client
        .send(
            Method::GET,
            &format!("/photos/a.txt?versionId={v1}"),
            &[],
            vec![],
        )
        .await;
    assert_eq!(old.status, StatusCode::OK, "{}", old.text());
    assert_eq!(old.body, b"one");

    // Deleting adds a delete marker; the versions stay.
    let deleted = client
        .send(Method::DELETE, "/photos/a.txt", &[], vec![])
        .await;
    assert_eq!(deleted.status, StatusCode::NO_CONTENT);
    assert_eq!(deleted.header("x-amz-delete-marker"), "true");
    let gone = client.send(Method::GET, "/photos/a.txt", &[], vec![]).await;
    assert_eq!(gone.status, StatusCode::NOT_FOUND);
    let listing = client
        .send(Method::GET, "/photos?versions&prefix=a", &[], vec![])
        .await;
    let text = listing.text();
    assert_eq!(listing.status, StatusCode::OK, "{text}");
    assert_eq!(text.matches("<Version>").count(), 2, "{text}");
    assert_eq!(text.matches("<DeleteMarker>").count(), 1, "{text}");
    let marker = text
        .split("<DeleteMarker>")
        .nth(1)
        .and_then(|t| t.split("<VersionId>").nth(1))
        .and_then(|t| t.split("</VersionId>").next())
        .unwrap()
        .to_owned();
    assert!(text.contains("<IsLatest>true</IsLatest>"));
    // Removing the delete marker brings the newest version back.
    let reply = client
        .send(
            Method::DELETE,
            &format!("/photos/a.txt?versionId={marker}"),
            &[],
            vec![],
        )
        .await;
    assert_eq!(reply.status, StatusCode::NO_CONTENT);
    let back = client.send(Method::GET, "/photos/a.txt", &[], vec![]).await;
    assert_eq!(back.status, StatusCode::OK, "{}", back.text());
    assert_eq!(back.body, b"two!");
    // Removing the current version for good makes the older one current.
    client
        .send(
            Method::DELETE,
            &format!("/photos/a.txt?versionId={v2}"),
            &[],
            vec![],
        )
        .await;
    let older = client.send(Method::GET, "/photos/a.txt", &[], vec![]).await;
    assert_eq!(older.body, b"one");
    let missing = client
        .send(Method::GET, "/photos/a.txt?versionId=nope", &[], vec![])
        .await;
    assert_eq!(code(&missing), "NoSuchVersion");

    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn suspended_versioning_replaces_the_null_version() {
    let (client, _, dir) = setup().await;
    // A read-only key cannot change it.
    let reader = client.as_key("AKREADER", "reader-secret");
    let reply = reader
        .send(
            Method::PUT,
            "/photos?versioning",
            &[],
            versioning("Suspended"),
        )
        .await;
    assert_eq!(reply.status, StatusCode::FORBIDDEN);

    client
        .send(
            Method::PUT,
            "/photos?versioning",
            &[],
            versioning("Enabled"),
        )
        .await;
    client
        .send(Method::PUT, "/photos/a.txt", &[], b"one".to_vec())
        .await;
    // Suspended: writes replace the `null` version, the enabled-era version stays.
    client
        .send(
            Method::PUT,
            "/photos?versioning",
            &[],
            versioning("Suspended"),
        )
        .await;
    client
        .send(Method::PUT, "/photos/a.txt", &[], b"three".to_vec())
        .await;
    let put = client
        .send(Method::PUT, "/photos/a.txt", &[], b"four".to_vec())
        .await;
    assert_eq!(put.header("x-amz-version-id"), "null");
    let listing = client
        .send(Method::GET, "/photos?versions", &[], vec![])
        .await
        .text();
    assert_eq!(listing.matches("<Version>").count(), 2, "{listing}");
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn lifecycle_rules_are_stored_and_refused_when_unsupported() {
    let (client, storage, dir) = setup().await;
    let none = client
        .send(Method::GET, "/photos?lifecycle", &[], vec![])
        .await;
    assert_eq!(code(&none), "NoSuchLifecycleConfiguration");
    let rules = b"<LifecycleConfiguration><Rule><ID>tmp</ID><Filter><Prefix>tmp/</Prefix></Filter><Status>Enabled</Status><Expiration><Days>7</Days></Expiration><NoncurrentVersionExpiration><NoncurrentDays>30</NoncurrentDays></NoncurrentVersionExpiration><AbortIncompleteMultipartUpload><DaysAfterInitiation>2</DaysAfterInitiation></AbortIncompleteMultipartUpload></Rule></LifecycleConfiguration>".to_vec();
    let reply = client
        .send(Method::PUT, "/photos?lifecycle", &[], rules)
        .await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.text());
    let stored = client
        .send(Method::GET, "/photos?lifecycle", &[], vec![])
        .await
        .text();
    for part in [
        "<Prefix>tmp/</Prefix>",
        "<Days>7</Days>",
        "<NoncurrentDays>30</NoncurrentDays>",
        "<DaysAfterInitiation>2</DaysAfterInitiation>",
    ] {
        assert!(stored.contains(part), "{stored}");
    }
    let transition = b"<LifecycleConfiguration><Rule><Status>Enabled</Status><Transition><Days>1</Days><StorageClass>GLACIER</StorageClass></Transition></Rule></LifecycleConfiguration>".to_vec();
    let reply = client
        .send(Method::PUT, "/photos?lifecycle", &[], transition)
        .await;
    assert_eq!(code(&reply), "NotImplemented");
    // Nothing is old enough yet.
    client
        .send(Method::PUT, "/photos/tmp/x", &[], b"x".to_vec())
        .await;
    assert_eq!(storage.apply_lifecycle().await.unwrap(), 0);
    let reply = client
        .send(Method::DELETE, "/photos?lifecycle", &[], vec![])
        .await;
    assert_eq!(reply.status, StatusCode::NO_CONTENT);
    let none = client
        .send(Method::GET, "/photos?lifecycle", &[], vec![])
        .await;
    assert_eq!(code(&none), "NoSuchLifecycleConfiguration");
    let _ = std::fs::remove_dir_all(dir);
}

/// Buckets of the chunk tests: `dedup` and `dedup2` write chunks.
const CHUNK_BUCKETS: [&str; 5] = ["photos", "backups", "theirs", "dedup", "dedup2"];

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

/// Names of a bucket's chunk files.
fn chunk_files(dir: &std::path::Path, bucket: &str) -> Vec<String> {
    let root = dir
        .join("buckets")
        .join(bucket_id(bucket, 0).to_string())
        .join("chunks");
    let mut names = Vec::new();
    for shard in std::fs::read_dir(root).into_iter().flatten().flatten() {
        for file in std::fs::read_dir(shard.path())
            .into_iter()
            .flatten()
            .flatten()
        {
            names.push(file.file_name().to_string_lossy().into_owned());
        }
    }
    names.sort();
    names
}

/// The chunk table of a bucket's shard: id and reference count.
async fn chunk_rows(dir: &std::path::Path, bucket: &str) -> Vec<(String, i64)> {
    let options = sqlx::sqlite::SqliteConnectOptions::new()
        .filename(
            dir.join("buckets")
                .join(bucket_id(bucket, 0).to_string())
                .join("meta.db"),
        )
        .read_only(true);
    let pool = sqlx::SqlitePool::connect_with(options)
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    let rows = sqlx::query_as("SELECT id, refs FROM chunks ORDER BY id")
        .fetch_all(&pool)
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    pool.close().await;
    rows
}

async fn chunk_setup() -> (Client, Arc<Storage>, std::path::PathBuf) {
    let (client, storage, dir) = setup().await;
    sync_chunked(&storage, &CHUNK_BUCKETS, 0, &["dedup", "dedup2"]).await;
    (client, storage, dir)
}

#[tokio::test]
async fn equal_uploads_share_chunks_until_collected() {
    let (client, storage, dir) = chunk_setup().await;
    let data = noise(6 * 1024 * 1024 + 321, 7);
    for key in ["a", "b"] {
        let reply = client
            .send(Method::PUT, &format!("/dedup/{key}"), &[], data.clone())
            .await;
        assert_eq!(reply.status, StatusCode::OK, "{}", reply.text());
        assert_eq!(reply.header("etag"), format!("\"{}\"", hex(&md5_of(&data))));
    }
    let files = chunk_files(&dir, "dedup");
    assert!(files.len() >= 2, "{files:?}");
    let rows = chunk_rows(&dir, "dedup").await;
    assert_eq!(
        rows.iter().map(|(id, _)| id.clone()).collect::<Vec<_>>(),
        files
    );
    assert!(rows.iter().all(|(_, refs)| *refs == 2), "{rows:?}");
    // Nothing went to blobs.
    assert!(
        std::fs::read_dir(dir.join("blobs"))
            .unwrap()
            .next()
            .is_none()
    );

    let all = client.send(Method::GET, "/dedup/a", &[], vec![]).await;
    assert_eq!(all.body, data);
    // A chunk is at most 4 MiB: this range crosses at least one chunk boundary.
    for (first, last) in [(100, 4 * 1024 * 1024 + 100), (3, 9), (5_000_000, 6_291_776)] {
        let range = client
            .send(
                Method::GET,
                "/dedup/b",
                &[("range", &format!("bytes={first}-{last}"))],
                vec![],
            )
            .await;
        assert_eq!(range.status, StatusCode::PARTIAL_CONTENT);
        assert_eq!(range.body, data[first..=last], "{first}-{last}");
    }
    let stored = storage.stored_bytes("dedup").await.unwrap();
    assert!(stored > data.len() as u64 && stored < data.len() as u64 * 2);

    // Equal data in another bucket gets other ids and files of its own.
    client
        .send(Method::PUT, "/dedup2/a", &[], data.clone())
        .await;
    let others = chunk_files(&dir, "dedup2");
    assert_eq!(others.len(), files.len());
    assert!(others.iter().all(|id| !files.contains(id)));

    client.send(Method::DELETE, "/dedup/a", &[], vec![]).await;
    assert!(
        chunk_rows(&dir, "dedup")
            .await
            .iter()
            .all(|(_, refs)| *refs == 1)
    );
    client.send(Method::DELETE, "/dedup/b", &[], vec![]).await;
    assert!(
        chunk_rows(&dir, "dedup")
            .await
            .iter()
            .all(|(_, refs)| *refs == 0)
    );
    // Within the grace period nothing goes.
    assert_eq!(storage.collect_chunks().await.unwrap(), 0);
    assert_eq!(chunk_files(&dir, "dedup"), files);
    storage.set_chunk_grace(std::time::Duration::ZERO);
    assert_eq!(storage.collect_chunks().await.unwrap(), files.len());
    assert_eq!(chunk_files(&dir, "dedup"), Vec::<String>::new());
    assert_eq!(chunk_rows(&dir, "dedup").await, Vec::new());
    // The other bucket's chunks are still referred to.
    assert_eq!(chunk_files(&dir, "dedup2"), others);
    let read = client.send(Method::GET, "/dedup2/a", &[], vec![]).await;
    assert_eq!(read.body, data);
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn chunked_copies_and_completions_move_no_bytes() {
    let (client, storage, dir) = chunk_setup().await;
    let data = noise(5 * 1024 * 1024 + 99, 11);
    client
        .send(Method::PUT, "/dedup/src", &[], data.clone())
        .await;
    let files = chunk_files(&dir, "dedup");
    let copied = client
        .send(
            Method::PUT,
            "/dedup/dst",
            &[("x-amz-copy-source", "/dedup/src")],
            vec![],
        )
        .await;
    assert_eq!(copied.status, StatusCode::OK, "{}", copied.text());
    assert_eq!(chunk_files(&dir, "dedup"), files);
    assert!(
        chunk_rows(&dir, "dedup")
            .await
            .iter()
            .all(|(_, refs)| *refs == 2)
    );
    let read = client.send(Method::GET, "/dedup/dst", &[], vec![]).await;
    assert_eq!(read.body, data);
    assert_eq!(read.header("etag"), format!("\"{}\"", hex(&md5_of(&data))));
    // Into another bucket the data is written again under that bucket's keys.
    let across = client
        .send(
            Method::PUT,
            "/dedup2/dst",
            &[("x-amz-copy-source", "/dedup/src")],
            vec![],
        )
        .await;
    assert_eq!(across.status, StatusCode::OK, "{}", across.text());
    assert_eq!(chunk_files(&dir, "dedup2").len(), files.len());
    let read = client.send(Method::GET, "/dedup2/dst", &[], vec![]).await;
    assert_eq!(read.body, data);

    // Parts are chunked as they arrive; completion joins their manifests.
    let created = client
        .send(Method::POST, "/dedup/big?uploads", &[], vec![])
        .await
        .text();
    let upload = created
        .split("<UploadId>")
        .nth(1)
        .and_then(|t| t.split('<').next())
        .unwrap_or_else(|| panic!("{created}"))
        .to_owned();
    let tail = noise(1000, 13);
    let mut etags = Vec::new();
    for (number, part) in [(1, &data), (2, &tail)] {
        let reply = client
            .send(
                Method::PUT,
                &format!("/dedup/big?partNumber={number}&uploadId={upload}"),
                &[],
                part.clone(),
            )
            .await;
        assert_eq!(reply.status, StatusCode::OK, "{}", reply.text());
        etags.push(reply.header("etag").to_owned());
    }
    // The first part is the same data as `src`: only the tail adds a chunk.
    let before = chunk_files(&dir, "dedup");
    assert_eq!(before.len(), files.len() + 1);
    let document = format!(
        "<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>{}</ETag></Part><Part><PartNumber>2</PartNumber><ETag>{}</ETag></Part></CompleteMultipartUpload>",
        etags[0], etags[1]
    );
    let done = client
        .send(
            Method::POST,
            &format!("/dedup/big?uploadId={upload}"),
            &[],
            document.into_bytes(),
        )
        .await;
    assert_eq!(done.status, StatusCode::OK, "{}", done.text());
    assert_eq!(chunk_files(&dir, "dedup"), before);
    let rows = chunk_rows(&dir, "dedup").await;
    assert!(rows.iter().all(|(_, refs)| *refs >= 1), "{rows:?}");
    assert_eq!(rows.iter().map(|(_, refs)| refs).sum::<i64>(), {
        let n = i64::try_from(files.len()).unwrap();
        3 * n + 1
    });
    let mut whole = data.clone();
    whole.extend_from_slice(&tail);
    let read = client.send(Method::GET, "/dedup/big", &[], vec![]).await;
    assert_eq!(read.body, whole);
    let across_parts = client
        .send(
            Method::GET,
            "/dedup/big",
            &[("range", "bytes=5242870-5243000")],
            vec![],
        )
        .await;
    assert_eq!(across_parts.body, whole[5_242_870..=5_243_000]);
    // A copy of a multipart object gets the MD5 of its data as `ETag`.
    let copied = client
        .send(
            Method::PUT,
            "/dedup/big-copy",
            &[("x-amz-copy-source", "/dedup/big")],
            vec![],
        )
        .await;
    assert!(
        copied.text().contains(&hex(&md5_of(&whole))),
        "{}",
        copied.text()
    );
    assert_eq!(chunk_files(&dir, "dedup"), before);

    // An aborted upload drops its parts' references.
    let created = client
        .send(Method::POST, "/dedup/gone?uploads", &[], vec![])
        .await
        .text();
    let upload = created
        .split("<UploadId>")
        .nth(1)
        .and_then(|t| t.split('<').next())
        .unwrap_or_default()
        .to_owned();
    let lonely = noise(2000, 17);
    client
        .send(
            Method::PUT,
            &format!("/dedup/gone?partNumber=1&uploadId={upload}"),
            &[],
            lonely,
        )
        .await;
    assert!(chunk_rows(&dir, "dedup").await.iter().all(|(_, r)| *r >= 1));
    client
        .send(
            Method::DELETE,
            &format!("/dedup/gone?uploadId={upload}"),
            &[],
            vec![],
        )
        .await;
    let zero = chunk_rows(&dir, "dedup")
        .await
        .into_iter()
        .filter(|(_, refs)| *refs == 0)
        .count();
    assert_eq!(zero, 1);
    storage.set_chunk_grace(std::time::Duration::ZERO);
    assert_eq!(storage.collect_chunks().await.unwrap(), 1);
    assert_eq!(chunk_files(&dir, "dedup"), before);
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn blob_objects_stay_readable_once_chunks_are_on() {
    let (client, storage, dir) = setup().await;
    sync_chunked(&storage, &CHUNK_BUCKETS, 0, &[]).await;
    let data = noise(300_000, 19);
    client
        .send(Method::PUT, "/dedup/old", &[], data.clone())
        .await;
    assert_eq!(chunk_files(&dir, "dedup"), Vec::<String>::new());
    sync_chunked(&storage, &CHUNK_BUCKETS, 0, &["dedup"]).await;
    let read = client.send(Method::GET, "/dedup/old", &[], vec![]).await;
    assert_eq!(read.body, data);
    let range = client
        .send(
            Method::GET,
            "/dedup/old",
            &[("range", "bytes=70000-70009")],
            vec![],
        )
        .await;
    assert_eq!(range.body, data[70_000..70_010]);
    // A copy of a blob object within the bucket is written as chunks.
    client
        .send(
            Method::PUT,
            "/dedup/new",
            &[("x-amz-copy-source", "/dedup/old")],
            vec![],
        )
        .await;
    assert_eq!(chunk_files(&dir, "dedup").len(), 1);
    let read = client.send(Method::GET, "/dedup/new", &[], vec![]).await;
    assert_eq!(read.body, data);
    // Deleting the blob object removes its blob.
    client.send(Method::DELETE, "/dedup/old", &[], vec![]).await;
    assert_eq!(storage.collect_garbage().await.unwrap(), 0);
    let blobs: usize = std::fs::read_dir(dir.join("blobs"))
        .unwrap()
        .flatten()
        .map(|d| std::fs::read_dir(d.path()).unwrap().count())
        .sum();
    assert_eq!(blobs, 0);
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn orphan_chunk_files_are_swept_after_the_grace_period() {
    let (client, storage, dir) = chunk_setup().await;
    client
        .send(Method::PUT, "/dedup/kept", &[], b"kept".to_vec())
        .await;
    let kept = chunk_files(&dir, "dedup");
    assert_eq!(kept.len(), 1);
    // A crash between writing a chunk and committing leaves a file without a row.
    let orphan = "ab".repeat(32);
    let shard = dir
        .join("buckets")
        .join(bucket_id("dedup", 0).to_string())
        .join("chunks")
        .join("ab");
    std::fs::create_dir_all(&shard).unwrap();
    std::fs::write(shard.join(&orphan), b"left over").unwrap();
    std::fs::write(shard.join("not-a-chunk"), b"x").unwrap();
    assert_eq!(storage.collect_chunks().await.unwrap(), 0);
    assert!(shard.join(&orphan).exists());
    storage.set_chunk_grace(std::time::Duration::ZERO);
    assert_eq!(storage.collect_chunks().await.unwrap(), 1);
    assert!(!shard.join(&orphan).exists());
    assert!(shard.join("not-a-chunk").exists());
    std::fs::remove_file(shard.join("not-a-chunk")).unwrap();
    assert_eq!(chunk_files(&dir, "dedup"), kept);
    let read = client.send(Method::GET, "/dedup/kept", &[], vec![]).await;
    assert_eq!(read.body, b"kept");
    // An empty object has no chunks.
    client.send(Method::PUT, "/dedup/empty", &[], vec![]).await;
    let empty = client.send(Method::GET, "/dedup/empty", &[], vec![]).await;
    assert_eq!(empty.status, StatusCode::OK);
    assert_eq!(empty.body, Vec::<u8>::new());
    assert_eq!(chunk_files(&dir, "dedup"), kept);
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn uploads_of_chunks_complete_as_blobs_once_chunks_are_off() {
    let (client, storage, dir) = chunk_setup().await;
    let created = client
        .send(Method::POST, "/dedup/late?uploads", &[], vec![])
        .await
        .text();
    let upload = created
        .split("<UploadId>")
        .nth(1)
        .and_then(|t| t.split('<').next())
        .unwrap_or_else(|| panic!("{created}"))
        .to_owned();
    let (first, second) = (noise(5 * 1024 * 1024, 23), noise(1000, 29));
    let mut etags = Vec::new();
    for (number, part) in [(1, &first), (2, &second)] {
        let reply = client
            .send(
                Method::PUT,
                &format!("/dedup/late?partNumber={number}&uploadId={upload}"),
                &[],
                part.clone(),
            )
            .await;
        assert_eq!(reply.status, StatusCode::OK, "{}", reply.text());
        etags.push(reply.header("etag").to_owned());
    }
    assert_ne!(chunk_files(&dir, "dedup"), Vec::<String>::new());
    // A replica without chunk support joins: the control plane clears `chunks` mid-upload.
    sync_chunked(&storage, &CHUNK_BUCKETS, 0, &[]).await;
    let document = format!(
        "<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>{}</ETag></Part><Part><PartNumber>2</PartNumber><ETag>{}</ETag></Part></CompleteMultipartUpload>",
        etags[0], etags[1]
    );
    let done = client
        .send(
            Method::POST,
            &format!("/dedup/late?uploadId={upload}"),
            &[],
            document.into_bytes(),
        )
        .await;
    assert_eq!(done.status, StatusCode::OK, "{}", done.text());
    assert!(done.text().contains("-2&quot;"), "{}", done.text());
    let read = client.send(Method::GET, "/dedup/late", &[], vec![]).await;
    assert_eq!(read.body, [first, second].concat());
    assert_eq!(
        read.header("etag"),
        done.text()
            .split("<ETag>")
            .nth(1)
            .map_or("", |t| t.split('<').next().unwrap_or(""))
            .replace("&quot;", "\"")
    );
    // The object is a blob; the parts' chunks are no longer referred to.
    let blobs: usize = std::fs::read_dir(dir.join("blobs"))
        .unwrap()
        .flatten()
        .map(|d| std::fs::read_dir(d.path()).unwrap().count())
        .sum();
    assert_eq!(blobs, 1);
    assert!(
        chunk_rows(&dir, "dedup")
            .await
            .iter()
            .all(|(_, refs)| *refs == 0)
    );
    let _ = std::fs::remove_dir_all(dir);
}
