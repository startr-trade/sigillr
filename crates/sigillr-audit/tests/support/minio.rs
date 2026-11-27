//! A MinIO server with object lock in a docker container, set up as the deployment sets up
//! Provr's bucket: versioning and object lock on, a compliance-mode default retention as the
//! second guard, a writer user with only the writer policy and an audit user with only the
//! auditor policy (`crates/sigillr-audit/policy/`).
//!
//! The container is driven with the `docker` CLI rather than `testcontainers`: testcontainers
//! 0.28 needs `astral-tokio-tar`, which is unmaintained (RUSTSEC-2026-0440) and fails
//! `cargo deny` (B-024).
//!
//! The image is pinned by digest (B-039). MinIO stopped publishing `minio/minio` images on
//! Docker Hub in 2025; `pgsty/minio` is a build of the same AGPL server with the `mc` client.

#![allow(dead_code)]

use std::io::Write as _;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

use reqwest::StatusCode;
use rusty_s3::{Bucket, Credentials, S3Action, UrlStyle};
use secrecy::SecretString;
use sigillr_audit::AuditConfig;
use sigillr_audit::s3::{AUDITOR_POLICY, WRITER_POLICY};
use sigillr_model::Clock;
use url::Url;

/// The image, pinned by digest.
pub const IMAGE: &str =
    "pgsty/minio@sha256:b6bfe7239bfc83fb90d31612d9704d86039dd714f7904b3f1ad68f211e602372";

pub const BUCKET: &str = "sigillr-audit";
pub const ROOT_USER: &str = "minioroot";
pub const ROOT_PASSWORD: &str = "minioroot-secret";
pub const WRITER_KEY: &str = "sigillr-writer";
pub const WRITER_SECRET: &str = "sigillr-writer-secret";
pub const AUDITOR_KEY: &str = "sigillr-auditor";
pub const AUDITOR_SECRET: &str = "sigillr-auditor-secret";

/// The default retention, in days (`SIGILLR_AUDIT_RETENTION`'s default).
pub const RETENTION_DAYS: u64 = 2557;

const PRESIGN_FOR: Duration = Duration::from_secs(300);

/// A running MinIO; the container is removed on drop.
pub struct Minio {
    id: String,
    /// `http://127.0.0.1:<port>`.
    pub endpoint: Url,
}

/// Installs the process's rustls provider, as the sink does.
fn install_crypto_provider() {
    let _ = rustls::crypto::CryptoProvider::install_default(rustls_graviola::default_provider());
}

/// Runs `docker <args>` with `stdin`, panics unless it exits 0, and returns its stdout.
fn docker(args: &[&str], stdin: Option<&[u8]>) -> String {
    let mut child = Command::new("docker")
        .args(args)
        .stdin(if stdin.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("run docker (the MinIO tests need docker)");
    if let Some(input) = stdin {
        child.stdin.take().unwrap().write_all(input).unwrap();
    }
    let out = child.wait_with_output().unwrap();
    assert!(
        out.status.success(),
        "docker {args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap().trim().to_owned()
}

impl Drop for Minio {
    fn drop(&mut self) {
        let _ = Command::new("docker")
            .args(["rm", "-f", "-v", &self.id])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
}

impl Minio {
    /// Starts MinIO and creates the bucket, its default retention, the two users and their
    /// policies.
    pub async fn start() -> Minio {
        install_crypto_provider();
        let user = format!("MINIO_ROOT_USER={ROOT_USER}");
        let password = format!("MINIO_ROOT_PASSWORD={ROOT_PASSWORD}");
        let id = docker(
            &[
                "run",
                "-d",
                "--label",
                "sigillr-test=sigillr-audit",
                "-p",
                "127.0.0.1::9000",
                "-e",
                &user,
                "-e",
                &password,
                IMAGE,
                "server",
                "/data",
            ],
            None,
        );
        let port = docker(&["port", &id, "9000/tcp"], None);
        let port = port
            .lines()
            .next()
            .and_then(|l| l.rsplit(':').next())
            .unwrap()
            .to_owned();
        let m = Minio {
            endpoint: Url::parse(&format!("http://127.0.0.1:{port}")).unwrap(),
            id,
        };
        m.wait_live().await;
        let writer = WRITER_POLICY.replace("BUCKET", BUCKET);
        let auditor = AUDITOR_POLICY.replace("BUCKET", BUCKET);
        m.exec(
            &["sh", "-c", "cat > /tmp/writer.json"],
            Some(writer.as_bytes()),
        );
        m.exec(
            &["sh", "-c", "cat > /tmp/auditor.json"],
            Some(auditor.as_bytes()),
        );
        let alias = format!("mc alias set local http://127.0.0.1:9000 {ROOT_USER} {ROOT_PASSWORD}");
        let steps = [
            alias,
            format!("mc mb --with-lock local/{BUCKET}"),
            format!("mc retention set --default compliance {RETENTION_DAYS}d local/{BUCKET}"),
            "mc admin policy create local sigillr-audit-writer /tmp/writer.json".to_owned(),
            "mc admin policy create local sigillr-audit-auditor /tmp/auditor.json".to_owned(),
            format!("mc admin user add local {WRITER_KEY} {WRITER_SECRET}"),
            format!("mc admin user add local {AUDITOR_KEY} {AUDITOR_SECRET}"),
            format!("mc admin policy attach local sigillr-audit-writer --user {WRITER_KEY}"),
            format!("mc admin policy attach local sigillr-audit-auditor --user {AUDITOR_KEY}"),
        ];
        for step in &steps {
            let argv: Vec<&str> = step.split_whitespace().collect();
            m.exec(&argv, None);
        }
        m
    }

    /// Runs `cmd` in the container and panics unless it exits 0.
    fn exec(&self, cmd: &[&str], stdin: Option<&[u8]>) {
        let mut args = vec!["exec", "-i", self.id.as_str()];
        args.extend_from_slice(cmd);
        docker(&args, stdin);
    }

    async fn wait_live(&self) {
        let http = reqwest::Client::new();
        let url = self.endpoint.join("/minio/health/live").unwrap();
        for _ in 0..240 {
            if let Ok(r) = http.get(url.clone()).send().await
                && r.status().is_success()
            {
                return;
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
        panic!("MinIO did not become live");
    }

    /// Freezes the server (an outage: connections hang).
    pub async fn pause(&self) {
        docker(&["pause", &self.id], None);
    }

    /// Resumes the server.
    pub async fn unpause(&self) {
        docker(&["unpause", &self.id], None);
    }

    /// The sink's configuration with the writer credential and `spool_dir`; batches close
    /// after 200 ms so tests do not wait.
    pub fn config(&self, spool_dir: &std::path::Path) -> AuditConfig {
        AuditConfig {
            endpoint: self.endpoint.clone(),
            bucket: BUCKET.to_owned(),
            region: "us-east-1".to_owned(),
            access_key_id: WRITER_KEY.to_owned(),
            secret_access_key: SecretString::from(WRITER_SECRET),
            retention: Duration::from_secs(RETENTION_DAYS * 86_400),
            spool_dir: spool_dir.to_owned(),
            spool_max_bytes: 1 << 30,
            batch_max_bytes: 1 << 20,
            batch_max_age: Duration::from_millis(200),
        }
    }

    pub fn root(&self) -> Client {
        self.client(ROOT_USER, ROOT_PASSWORD)
    }

    pub fn writer(&self) -> Client {
        self.client(WRITER_KEY, WRITER_SECRET)
    }

    pub fn auditor(&self) -> Client {
        self.client(AUDITOR_KEY, AUDITOR_SECRET)
    }

    fn client(&self, key: &str, secret: &str) -> Client {
        Client {
            bucket: Bucket::new(
                self.endpoint.clone(),
                UrlStyle::Path,
                BUCKET.to_owned(),
                "us-east-1".to_owned(),
            )
            .unwrap(),
            creds: Credentials::new(key.to_owned(), secret.to_owned()),
            http: reqwest::Client::new(),
            clock: Arc::new(sigillr_model::SystemClock),
        }
    }
}

/// A presigning S3 client for one credential, for the requests the sink never makes.
pub struct Client {
    bucket: Bucket,
    creds: Credentials,
    http: reqwest::Client,
    clock: Arc<dyn Clock>,
}

/// A response's status and body.
pub struct Reply {
    pub status: StatusCode,
    pub body: Vec<u8>,
}

impl Reply {
    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
}

impl Client {
    async fn send(&self, b: reqwest::RequestBuilder) -> Reply {
        let r = b.send().await.expect("S3 request");
        let status = r.status();
        let body = r.bytes().await.expect("S3 body").to_vec();
        Reply { status, body }
    }

    /// `GetObject`.
    pub async fn get(&self, key: &str) -> Reply {
        let url = self
            .bucket
            .get_object(Some(&self.creds), key)
            .sign_with_time(PRESIGN_FOR, &self.clock.now());
        self.send(self.http.get(url)).await
    }

    /// `DeleteObject` of the current version (a delete marker on a versioned bucket).
    pub async fn delete(&self, key: &str) -> Reply {
        let url = self
            .bucket
            .delete_object(Some(&self.creds), key)
            .sign_with_time(PRESIGN_FOR, &self.clock.now());
        self.send(self.http.delete(url)).await
    }

    /// `DeleteObject` of one version (what compliance mode must refuse even to the owner).
    pub async fn delete_version(&self, key: &str, version_id: &str) -> Reply {
        let mut a = self.bucket.delete_object(Some(&self.creds), key);
        a.query_mut().insert("versionId", version_id);
        let url = a.sign_with_time(PRESIGN_FOR, &self.clock.now());
        self.send(self.http.delete(url)).await
    }

    /// `PutObject` with no lock headers (the bucket's default retention applies).
    pub async fn put(&self, key: &str, body: Vec<u8>) -> Reply {
        let url = self
            .bucket
            .put_object(Some(&self.creds), key)
            .sign_with_time(PRESIGN_FOR, &self.clock.now());
        self.send(self.http.put(url).body(body)).await
    }

    /// `PutObjectRetention`: compliance mode until `until` (RFC 3339).
    pub async fn put_retention(&self, key: &str, until: &str) -> Reply {
        let body = format!(
            "<Retention xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"><Mode>COMPLIANCE</Mode><RetainUntilDate>{until}</RetainUntilDate></Retention>"
        );
        let md5 = content_md5(body.as_bytes());
        let mut a = self.bucket.put_object(Some(&self.creds), key);
        a.query_mut().insert("retention", "");
        a.headers_mut().insert("content-md5", md5.clone());
        let url = a.sign_with_time(PRESIGN_FOR, &self.clock.now());
        self.send(self.http.put(url).header("content-md5", md5).body(body))
            .await
    }

    /// `GetObjectRetention`.
    pub async fn get_retention(&self, key: &str) -> Reply {
        let mut a = self.bucket.get_object(Some(&self.creds), key);
        a.query_mut().insert("retention", "");
        let url = a.sign_with_time(PRESIGN_FOR, &self.clock.now());
        self.send(self.http.get(url)).await
    }

    /// `HeadObject`'s `x-amz-version-id`.
    pub async fn version_id(&self, key: &str) -> Option<String> {
        let url = self
            .bucket
            .head_object(Some(&self.creds), key)
            .sign_with_time(PRESIGN_FOR, &self.clock.now());
        let r = self.http.head(url).send().await.expect("HEAD");
        r.headers()
            .get("x-amz-version-id")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned)
    }

    /// Every key under `prefix`, in key order (`ListObjectsV2`, one page of up to 1 000).
    pub async fn list(&self, prefix: &str) -> Vec<String> {
        // `ListObjectsV2` is `GET /<bucket>/?list-type=2` (rusty-s3 offers the action only with
        // its `full` feature, which this workspace leaves off).
        let mut a = self.bucket.get_object(Some(&self.creds), "");
        a.query_mut().insert("list-type", "2");
        a.query_mut().insert("prefix", prefix);
        let url = a.sign_with_time(PRESIGN_FOR, &self.clock.now());
        let r = self.send(self.http.get(url)).await;
        assert!(r.status.is_success(), "list: {} {}", r.status, r.text());
        let xml = r.text();
        let mut keys: Vec<String> = xml
            .split("<Key>")
            .skip(1)
            .filter_map(|s| s.split("</Key>").next())
            .map(str::to_owned)
            .collect();
        keys.sort();
        keys
    }
}

/// The text of the first `<tag>…</tag>` in `xml`.
pub fn xml_text<'a>(xml: &'a str, tag: &str) -> Option<&'a str> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = xml.find(&open)? + open.len();
    let end = start + xml[start..].find(&close)?;
    Some(xml[start..end].trim())
}

/// Base64 of the body's MD5, which `PutObjectRetention` requires as `Content-MD5` (the S3
/// API's demand, never used for integrity here).
fn content_md5(body: &[u8]) -> String {
    use md5::Digest;
    base64(&md5::Md5::digest(body))
}

/// Standard base64 with padding.
fn base64(bytes: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for c in bytes.chunks(3) {
        let n = (u32::from(c[0]) << 16)
            | (u32::from(*c.get(1).unwrap_or(&0)) << 8)
            | u32::from(*c.get(2).unwrap_or(&0));
        for (i, shift) in [18, 12, 6, 0].into_iter().enumerate() {
            if i <= c.len() {
                out.push(A[((n >> shift) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}
