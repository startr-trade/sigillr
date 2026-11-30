//! A versitygw S3 gateway (posix backend, versioning on) in a docker container, set up as the
//! deployment sets up Provr's bucket: object lock on, a compliance-mode default retention as
//! the second guard, and a bucket policy that grants a writer user only the writer policy and
//! an audit user only the auditor policy (`crates/sigillr-audit/policy/`). The person chose
//! versitygw on 2026-11-23 (design/questions-2026-11-22.md, "Decisions taken during build").
//!
//! The container is driven with the `docker` CLI rather than `testcontainers`: testcontainers
//! 0.28 needs `astral-tokio-tar`, which is unmaintained (RUSTSEC-2026-0440) and fails
//! `cargo deny` (B-024).

#![allow(dead_code)]

use std::io::Write as _;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

use reqwest::StatusCode;
use rusty_s3::{Bucket, Credentials, S3Action, UrlStyle};
use secrecy::SecretString;
use sigillr_audit::AuditConfig;
use sigillr_model::Clock;
use url::Url;

/// versitygw v1.11.0 (Apache-2.0), pinned by digest (B-039).
pub const IMAGE: &str =
    "versity/versitygw@sha256:8319a530d08d537426e2f855bae5280709795dc73a3f0c347973ef915d6343c5";

pub const BUCKET: &str = "sigillr-audit";
pub const ROOT_USER: &str = "vgwroot";
pub const ROOT_PASSWORD: &str = "vgwroot-secret";
pub const WRITER_KEY: &str = "sigillr-writer";
pub const WRITER_SECRET: &str = "sigillr-writer-secret";
pub const AUDITOR_KEY: &str = "sigillr-auditor";
pub const AUDITOR_SECRET: &str = "sigillr-auditor-secret";

/// The default retention, in days (`SIGILLR_AUDIT_RETENTION`'s default).
pub const RETENTION_DAYS: u64 = 2557;

const PRESIGN_FOR: Duration = Duration::from_secs(300);

/// The gateway's start inside the container: data, versions and IAM under `/vgw`, the S3 API
/// on 7070 and the admin API on 7080 (inside the container only).
const START: &str = "mkdir -p /vgw/data /vgw/versions /vgw/iam && exec versitygw \
    --iam-dir /vgw/iam --admin-port 127.0.0.1:7080 posix --versioning-dir /vgw/versions /vgw/data";

/// A running versitygw; the container is removed on drop.
pub struct Versitygw {
    id: String,
    /// `http://127.0.0.1:<port>`.
    pub endpoint: Url,
}

/// Installs the process's rustls provider, as the sink does.
fn install_crypto_provider() {
    sigillr_pki::crypto::install_default_provider();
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
        .expect("run docker (the versitygw tests need docker)");
    if let Some(input) = stdin {
        child.stdin.take().unwrap().write_all(input).unwrap();
    }
    let out = child.wait_with_output().unwrap();
    assert!(
        out.status.success(),
        "docker {args:?}: {}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap().trim().to_owned()
}

impl Drop for Versitygw {
    fn drop(&mut self) {
        let _ = Command::new("docker")
            .args(["rm", "-f", "-v", &self.id])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
}

/// The bucket policy: each policy file's statements, granted to its user (the deployment's
/// text, `sigillr_audit::provision::bucket_policy`).
fn bucket_policy() -> String {
    sigillr_audit::provision::bucket_policy(BUCKET, WRITER_KEY, AUDITOR_KEY)
}

impl Versitygw {
    /// Starts versitygw and creates the two users, the bucket with object lock, its default
    /// retention and its policy.
    pub async fn start() -> Versitygw {
        let g = Versitygw::start_bare().await;
        let root = g.root();
        let r = root
            .bucket_put(None, &[("x-amz-bucket-object-lock-enabled", "true")], "")
            .await;
        assert!(
            r.status.is_success(),
            "create the bucket: {} {}",
            r.status,
            r.text()
        );
        let r = root.put_lock_config(&lock_config(RETENTION_DAYS)).await;
        assert!(
            r.status.is_success(),
            "default retention: {} {}",
            r.status,
            r.text()
        );
        let r = root.put_policy(&bucket_policy()).await;
        assert!(
            r.status.is_success(),
            "bucket policy: {} {}",
            r.status,
            r.text()
        );
        g
    }

    /// Starts versitygw and creates the two users, but no bucket (`init-bucket`'s starting
    /// point).
    pub async fn start_bare() -> Versitygw {
        install_crypto_provider();
        let user = format!("ROOT_ACCESS_KEY={ROOT_USER}");
        let password = format!("ROOT_SECRET_KEY={ROOT_PASSWORD}");
        let id = docker(
            &[
                "run",
                "-d",
                "--label",
                "sigillr-test=sigillr-audit",
                "-p",
                "127.0.0.1::7070",
                "-e",
                &user,
                "-e",
                &password,
                "--entrypoint",
                "sh",
                IMAGE,
                "-c",
                START,
            ],
            None,
        );
        let port = docker(&["port", &id, "7070/tcp"], None);
        let port = port
            .lines()
            .next()
            .and_then(|l| l.rsplit(':').next())
            .unwrap()
            .to_owned();
        let g = Versitygw {
            endpoint: Url::parse(&format!("http://127.0.0.1:{port}")).unwrap(),
            id,
        };
        g.wait_live().await;
        for (key, secret) in [(WRITER_KEY, WRITER_SECRET), (AUDITOR_KEY, AUDITOR_SECRET)] {
            g.exec(&[
                "versitygw",
                "admin",
                "--access",
                ROOT_USER,
                "--secret",
                ROOT_PASSWORD,
                "--endpoint-url",
                "http://127.0.0.1:7080",
                "create-user",
                "--access",
                key,
                "--secret",
                secret,
                "--role",
                "user",
            ]);
        }
        g
    }

    /// Runs `cmd` in the container and panics unless it exits 0.
    fn exec(&self, cmd: &[&str]) {
        let mut args = vec!["exec", self.id.as_str()];
        args.extend_from_slice(cmd);
        docker(&args, None);
    }

    /// Waits until the S3 port answers (any HTTP status).
    async fn wait_live(&self) {
        let http = reqwest::Client::new();
        for _ in 0..240 {
            if http.get(self.endpoint.clone()).send().await.is_ok() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
        panic!("versitygw did not start");
    }

    /// Freezes the gateway (an outage: connections hang).
    pub async fn pause(&self) {
        docker(&["pause", &self.id], None);
    }

    /// Resumes the gateway.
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

    /// A bucket-level `PUT` (`?<sub>` when given) with `headers` and `body`, with its
    /// checksum.
    pub async fn bucket_put(
        &self,
        sub: Option<&str>,
        headers: &[(&str, &str)],
        body: &str,
    ) -> Reply {
        let sum = checksum(body.as_bytes());
        let mut a = self.bucket.create_bucket(&self.creds);
        if let Some(sub) = sub {
            a.query_mut().insert(sub.to_owned(), "");
        }
        a.headers_mut().insert("x-amz-checksum-sha256", sum.clone());
        for (k, v) in headers {
            a.headers_mut().insert((*k).to_owned(), (*v).to_owned());
        }
        let url = a.sign_with_time(PRESIGN_FOR, &self.clock.now());
        let mut b = self.http.put(url).header("x-amz-checksum-sha256", sum);
        for (k, v) in headers {
            b = b.header(*k, *v);
        }
        self.send(b.body(body.to_owned())).await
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
        // A PUT into a bucket with a default retention needs a checksum.
        let sum = checksum(&body);
        let mut a = self.bucket.put_object(Some(&self.creds), key);
        a.headers_mut().insert("x-amz-checksum-sha256", sum.clone());
        let url = a.sign_with_time(PRESIGN_FOR, &self.clock.now());
        self.send(
            self.http
                .put(url)
                .header("x-amz-checksum-sha256", sum)
                .body(body),
        )
        .await
    }

    /// `PutObjectRetention`: compliance mode until `until` (RFC 3339).
    pub async fn put_retention(&self, key: &str, until: &str) -> Reply {
        self.put_retention_mode(key, "COMPLIANCE", until).await
    }

    /// `PutObjectRetention` with `mode` until `until` (RFC 3339).
    pub async fn put_retention_mode(&self, key: &str, mode: &str, until: &str) -> Reply {
        let body = format!(
            "<Retention xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"><Mode>{mode}</Mode><RetainUntilDate>{until}</RetainUntilDate></Retention>"
        );
        self.object_put_sub(key, "retention", &body).await
    }

    /// `PutObjectLegalHold` (`ON`).
    pub async fn put_legal_hold(&self, key: &str) -> Reply {
        let body = "<LegalHold xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"><Status>ON</Status></LegalHold>";
        self.object_put_sub(key, "legal-hold", body).await
    }

    /// An object-level `PUT ?<sub>` with `body` and its checksum.
    async fn object_put_sub(&self, key: &str, sub: &str, body: &str) -> Reply {
        let sum = checksum(body.as_bytes());
        let mut a = self.bucket.put_object(Some(&self.creds), key);
        a.query_mut().insert(sub.to_owned(), "");
        a.headers_mut().insert("x-amz-checksum-sha256", sum.clone());
        let url = a.sign_with_time(PRESIGN_FOR, &self.clock.now());
        self.send(
            self.http
                .put(url)
                .header("x-amz-checksum-sha256", sum)
                .body(body.to_owned()),
        )
        .await
    }

    /// `PutObjectLockConfiguration` with `xml`.
    pub async fn put_lock_config(&self, xml: &str) -> Reply {
        self.bucket_put(Some("object-lock"), &[], xml).await
    }

    /// `PutBucketPolicy` with `json`.
    pub async fn put_policy(&self, json: &str) -> Reply {
        self.bucket_put(Some("policy"), &[], json).await
    }

    /// A bucket-level `GET ?<sub>` (`object-lock`, `versioning`, `policy`).
    pub async fn bucket_get(&self, sub: &str) -> Reply {
        let mut a = self.bucket.get_object(Some(&self.creds), "");
        a.query_mut().insert(sub.to_owned(), "");
        let url = a.sign_with_time(PRESIGN_FOR, &self.clock.now());
        self.send(self.http.get(url)).await
    }

    /// `ListObjectsV2` under `prefix`, its answer as is.
    pub async fn list_reply(&self, prefix: &str) -> Reply {
        let mut a = self.bucket.get_object(Some(&self.creds), "");
        a.query_mut().insert("list-type", "2");
        a.query_mut().insert("prefix", prefix);
        let url = a.sign_with_time(PRESIGN_FOR, &self.clock.now());
        self.send(self.http.get(url)).await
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

/// An `ObjectLockConfiguration` with a compliance-mode default retention of `days`.
pub fn lock_config(days: u64) -> String {
    format!(
        "<ObjectLockConfiguration xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"><ObjectLockEnabled>Enabled</ObjectLockEnabled><Rule><DefaultRetention><Mode>COMPLIANCE</Mode><Days>{days}</Days></DefaultRetention></Rule></ObjectLockConfiguration>"
    )
}

/// The text of the first `<tag>…</tag>` in `xml`.
pub fn xml_text<'a>(xml: &'a str, tag: &str) -> Option<&'a str> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = xml.find(&open)? + open.len();
    let end = start + xml[start..].find(&close)?;
    Some(xml[start..end].trim())
}

/// The body's `x-amz-checksum-sha256`, which S3 requires (or `Content-MD5`) on the
/// lock-configuration, policy and retention calls and on a PUT into a locked bucket.
fn checksum(body: &[u8]) -> String {
    sigillr_audit::s3::checksum_sha256(body)
}
