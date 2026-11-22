//! The S3 writer: signed PUTs with compliance-mode object lock that never overwrite (R-1, R-3),
//! and the check that confirms an upload before its segment is deleted: GetObjectAttributes
//! (the stored checksum) plus GetObjectRetention (mode and retain-until), never HEAD or GET, so
//! the writer credential holds no `s3:GetObject` (R-4; the person's decision of 2026-11-22).
//!
//! The writer's policy is [`WRITER_POLICY`]; the audit role's is [`AUDITOR_POLICY`]. Both are
//! applied by the deployment (and by the integration tests), never by the service.
//!
//! Requests are presigned with SigV4 by `rusty-s3` (sans-I/O) and sent with `reqwest` over
//! rustls with the `graviola` provider (Q-2), verified against the platform roots.

use std::sync::Arc;
use std::time::Duration;

use reqwest::StatusCode;
use rusty_s3::{Bucket, Credentials, S3Action, UrlStyle};
use secrecy::ExposeSecret;
use sigillr_model::Clock;
use time::OffsetDateTime;
use url::Url;

use crate::{AuditConfig, AuditError, sha256};

/// How long a presigned request stays valid.
const PRESIGN_FOR: Duration = Duration::from_secs(300);
/// The timeout of one request.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(60);
/// The lock mode every audit object is written with.
pub const LOCK_MODE: &str = "COMPLIANCE";

/// The writer credential's policy (`BUCKET` stands for the bucket name): put objects (with
/// `s3:PutObjectRetention`, which a PUT carrying object-lock headers is authorised as; under
/// COMPLIANCE it can only lengthen), read their attributes (checksum) and retention; no
/// delete, no shortening (R-4). Caveat: S3 and the compatible servers checked also require
/// `s3:GetObject` for GetObjectAttributes (an open point for the person).
pub const WRITER_POLICY: &str = include_str!("../policy/writer.json");
/// The audit role's policy: read and list objects; nothing else.
pub const AUDITOR_POLICY: &str = include_str!("../policy/auditor.json");

/// A presigned request: what is sent, with exactly these headers (they are signed).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedRequest {
    /// `PUT` or `GET`.
    pub method: &'static str,
    /// The presigned URL (it carries `X-Amz-SignedHeaders`).
    pub url: Url,
    /// The signed headers, lower-case names.
    pub headers: Vec<(String, String)>,
}

/// The result of a PUT.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PutOutcome {
    /// The object was created.
    Stored,
    /// An object with that key already exists (`412`, `If-None-Match` failed); nothing was
    /// replaced.
    Exists,
}

/// What GetObjectAttributes and GetObjectRetention tell about an object.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ObjectInfo {
    /// `Checksum/ChecksumSHA256` (base64).
    pub checksum_sha256: Option<String>,
    /// `Retention/Mode`.
    pub lock_mode: Option<String>,
    /// `Retention/RetainUntilDate`.
    pub retain_until: Option<OffsetDateTime>,
}

/// A failed request.
#[derive(Debug, thiserror::Error)]
pub enum S3Error {
    /// The store could not be reached, or the response was cut.
    #[error("object store unreachable: {0}")]
    Transport(String),
    /// The store answered with an unexpected status.
    #[error("object store answered {0}")]
    Status(u16),
}

/// Writes audit objects with the writer credential.
pub struct S3Writer {
    bucket: Bucket,
    creds: Credentials,
    http: reqwest::Client,
    clock: Arc<dyn Clock>,
}

impl std::fmt::Debug for S3Writer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("S3Writer")
            .field("bucket", &self.bucket.name())
            .finish_non_exhaustive()
    }
}

/// Standard base64 (with padding) of `bytes`, as S3 checksum headers carry it.
pub(crate) fn base64(bytes: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b = [
            chunk[0],
            chunk.get(1).copied().unwrap_or(0),
            chunk.get(2).copied().unwrap_or(0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        out.push(A[(n >> 18) as usize & 63] as char);
        out.push(A[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 {
            A[(n >> 6) as usize & 63] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            A[n as usize & 63] as char
        } else {
            '='
        });
    }
    out
}

/// The `x-amz-checksum-sha256` value of `body`.
pub fn checksum_sha256(body: &[u8]) -> String {
    base64(&sha256(body))
}

/// The object key of a segment: `events/<yyyy>/<mm>/<dd>/<instance>/<first seq:012>.jsonl`,
/// dated by the segment's first event (UTC).
pub fn object_key(first_at: OffsetDateTime, instance: &str, first_seq: u64) -> String {
    let d = first_at.to_offset(time::UtcOffset::UTC).date();
    format!(
        "events/{:04}/{:02}/{:02}/{instance}/{first_seq:012}.jsonl",
        d.year(),
        u8::from(d.month()),
        d.day()
    )
}

/// The retain-until date written for an upload at `now`: `now + retention`, to the second.
pub fn retain_until(
    now: OffsetDateTime,
    retention: Duration,
) -> Result<OffsetDateTime, AuditError> {
    let r = time::Duration::try_from(retention)
        .ok()
        .and_then(|d| now.checked_add(d))
        .ok_or_else(|| AuditError::Config("the audit retention is out of range".into()))?;
    Ok(r.replace_nanosecond(0).unwrap_or(r))
}

fn format_date(t: OffsetDateTime) -> String {
    let t = t.replace_nanosecond(0).unwrap_or(t);
    sigillr_model::format::rfc3339(t).unwrap_or_else(|_| t.to_string())
}

/// Installs the process's rustls provider (graviola, Q-2) unless one is installed already.
fn install_crypto_provider() {
    let _ = rustls::crypto::CryptoProvider::install_default(rustls_graviola::default_provider());
}

impl S3Writer {
    /// A writer for `cfg`'s endpoint and bucket (path-style URLs, which every S3-compatible
    /// store accepts), with `cfg`'s writer credential.
    pub fn new(cfg: &AuditConfig, clock: Arc<dyn Clock>) -> Result<S3Writer, AuditError> {
        let bucket = Bucket::new(
            cfg.endpoint.clone(),
            UrlStyle::Path,
            cfg.bucket.clone(),
            cfg.region.clone(),
        )
        .map_err(|e| AuditError::Config(format!("audit bucket: {e}")))?;
        let creds = Credentials::new(
            cfg.access_key_id.clone(),
            cfg.secret_access_key.expose_secret().to_owned(),
        );
        install_crypto_provider();
        let http = reqwest::Client::builder()
            .timeout(REQUEST_TIMEOUT)
            .build()
            .map_err(|e| AuditError::Config(format!("audit HTTP client: {e}")))?;
        Ok(S3Writer {
            bucket,
            creds,
            http,
            clock,
        })
    }

    /// The presigned PUT of `key`: compliance-mode lock until `retain_until`, the body's
    /// SHA-256, `If-None-Match: *` (never replace), `application/x-ndjson`.
    pub fn put_request(
        &self,
        key: &str,
        checksum_b64: &str,
        retain_until: OffsetDateTime,
    ) -> SignedRequest {
        let headers = vec![
            ("content-type".to_owned(), "application/x-ndjson".to_owned()),
            ("if-none-match".to_owned(), "*".to_owned()),
            ("x-amz-checksum-sha256".to_owned(), checksum_b64.to_owned()),
            ("x-amz-object-lock-mode".to_owned(), LOCK_MODE.to_owned()),
            (
                "x-amz-object-lock-retain-until-date".to_owned(),
                format_date(retain_until),
            ),
        ];
        let mut action = self.bucket.put_object(Some(&self.creds), key);
        for (k, v) in &headers {
            action.headers_mut().insert(k.clone(), v.clone());
        }
        let url = action.sign_with_time(PRESIGN_FOR, &self.clock.now());
        SignedRequest {
            method: "PUT",
            url,
            headers,
        }
    }

    /// A presigned GET of `key` with the subresource `sub` (`attributes` or `retention`).
    fn subresource_request(
        &self,
        key: &str,
        sub: &'static str,
        headers: Vec<(String, String)>,
    ) -> SignedRequest {
        let mut action = self.bucket.get_object(Some(&self.creds), key);
        action.query_mut().insert(sub, "");
        for (k, v) in &headers {
            action.headers_mut().insert(k.clone(), v.clone());
        }
        let url = action.sign_with_time(PRESIGN_FOR, &self.clock.now());
        SignedRequest {
            method: "GET",
            url,
            headers,
        }
    }

    /// The presigned GetObjectAttributes of `key` (`GET ?attributes`), asking for its checksum.
    pub fn attributes_request(&self, key: &str) -> SignedRequest {
        self.subresource_request(
            key,
            "attributes",
            vec![(
                "x-amz-object-attributes".to_owned(),
                "Checksum,ObjectSize".to_owned(),
            )],
        )
    }

    /// The presigned GetObjectRetention of `key` (`GET ?retention`).
    pub fn retention_request(&self, key: &str) -> SignedRequest {
        self.subresource_request(key, "retention", Vec::new())
    }

    /// Sends a presigned GET and returns its status and body.
    async fn get(&self, req: SignedRequest) -> Result<(StatusCode, String), S3Error> {
        let mut b = self.http.get(req.url);
        for (k, v) in &req.headers {
            b = b.header(k.as_str(), v.as_str());
        }
        let resp = b
            .send()
            .await
            .map_err(|e| S3Error::Transport(e.without_url().to_string()))?;
        let status = resp.status();
        let body = resp
            .text()
            .await
            .map_err(|e| S3Error::Transport(e.without_url().to_string()))?;
        Ok((status, body))
    }

    /// Uploads `body` as `key`; never replaces an existing object.
    pub async fn put(
        &self,
        key: &str,
        body: Vec<u8>,
        retain_until: OffsetDateTime,
    ) -> Result<PutOutcome, S3Error> {
        let req = self.put_request(key, &checksum_sha256(&body), retain_until);
        let mut b = self.http.put(req.url);
        for (k, v) in &req.headers {
            b = b.header(k.as_str(), v.as_str());
        }
        let resp = b
            .body(body)
            .send()
            .await
            .map_err(|e| S3Error::Transport(e.without_url().to_string()))?;
        match resp.status() {
            s if s.is_success() => Ok(PutOutcome::Stored),
            StatusCode::PRECONDITION_FAILED => Ok(PutOutcome::Exists),
            s => Err(S3Error::Status(s.as_u16())),
        }
    }

    /// The stored SHA-256 checksum (base64) of `key`, `Some(None)` when the object has none, or
    /// `None` when there is no such object.
    pub async fn checksum(&self, key: &str) -> Result<Option<Option<String>>, S3Error> {
        match self.get(self.attributes_request(key)).await? {
            (StatusCode::NOT_FOUND, _) => Ok(None),
            (s, body) if s.is_success() => Ok(Some(parse_attributes_checksum(&body))),
            (s, _) => Err(S3Error::Status(s.as_u16())),
        }
    }

    /// What the store holds as `key` (checksum, lock mode, retain-until), or `None` when there
    /// is no such object.
    pub async fn object_info(&self, key: &str) -> Result<Option<ObjectInfo>, S3Error> {
        let Some(checksum_sha256) = self.checksum(key).await? else {
            return Ok(None);
        };
        let (lock_mode, retain_until) = match self.get(self.retention_request(key)).await? {
            // An object without retention (NoSuchObjectLockConfiguration).
            (StatusCode::NOT_FOUND, _) => (None, None),
            (s, body) if s.is_success() => parse_retention(&body),
            (s, _) => return Err(S3Error::Status(s.as_u16())),
        };
        Ok(Some(ObjectInfo {
            checksum_sha256,
            lock_mode,
            retain_until,
        }))
    }
}

/// The text of the first `<tag>…</tag>` in `xml` (S3 responses carry no prefixes or entities
/// in these values).
fn xml_text<'a>(xml: &'a str, tag: &str) -> Option<&'a str> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = xml.find(&open)? + open.len();
    let end = start + xml[start..].find(&close)?;
    Some(xml[start..end].trim())
}

/// `Checksum/ChecksumSHA256` of a GetObjectAttributes response.
pub(crate) fn parse_attributes_checksum(xml: &str) -> Option<String> {
    xml_text(xml_text(xml, "Checksum")?, "ChecksumSHA256").map(str::to_owned)
}

/// `Mode` and `RetainUntilDate` of a GetObjectRetention response.
pub(crate) fn parse_retention(xml: &str) -> (Option<String>, Option<OffsetDateTime>) {
    let mode = xml_text(xml, "Mode").map(str::to_owned);
    let until =
        xml_text(xml, "RetainUntilDate").and_then(|s| sigillr_model::format::parse_rfc3339(s).ok());
    (mode, until)
}

#[cfg(test)]
mod tests {
    use super::*;
    use secrecy::SecretString;
    use sigillr_model::FixedClock;
    use std::path::PathBuf;
    use time::macros::datetime;

    fn cfg() -> AuditConfig {
        AuditConfig {
            endpoint: Url::parse("https://s3.example.test").unwrap(),
            bucket: "audit".into(),
            region: "us-east-1".into(),
            access_key_id: "writer".into(),
            secret_access_key: SecretString::from("s3cr3t".to_owned()),
            retention: Duration::from_secs(2557 * 86_400),
            spool_dir: PathBuf::from("/nonexistent"),
            spool_max_bytes: 1 << 30,
            batch_max_bytes: 1 << 20,
            batch_max_age: Duration::from_secs(5),
        }
    }

    #[test]
    fn put_carries_lock_and_no_overwrite_headers() {
        let now = datetime!(2026-11-22 10:00:00.250 UTC);
        let clock = FixedClock::new(now);
        let w = S3Writer::new(&cfg(), clock).unwrap();
        let until = retain_until(now, cfg().retention).unwrap();
        assert_eq!(until, datetime!(2033-11-22 10:00:00 UTC));
        let key = object_key(now, "6f0c", 1042);
        assert_eq!(key, "events/2026/11/22/6f0c/000000001042.jsonl");
        let sum = checksum_sha256(b"line\n");
        let req = w.put_request(&key, &sum, until);

        assert_eq!(req.method, "PUT");
        let h = |name: &str| {
            req.headers
                .iter()
                .find(|(k, _)| k == name)
                .map(|(_, v)| v.as_str())
        };
        assert_eq!(h("x-amz-object-lock-mode"), Some("COMPLIANCE"));
        assert_eq!(
            h("x-amz-object-lock-retain-until-date"),
            Some("2033-11-22T10:00:00Z")
        );
        assert_eq!(h("x-amz-checksum-sha256"), Some(sum.as_str()));
        assert_eq!(h("if-none-match"), Some("*"));
        assert_eq!(h("content-type"), Some("application/x-ndjson"));

        assert!(
            req.url
                .path()
                .ends_with("/audit/events/2026/11/22/6f0c/000000001042.jsonl")
        );
        let signed = req
            .url
            .query_pairs()
            .find(|(k, _)| k == "X-Amz-SignedHeaders")
            .map(|(_, v)| v.into_owned())
            .expect("presigned");
        for name in [
            "if-none-match",
            "x-amz-checksum-sha256",
            "x-amz-object-lock-mode",
            "x-amz-object-lock-retain-until-date",
        ] {
            assert!(
                signed.split(';').any(|s| s == name),
                "{name} not signed: {signed}"
            );
        }
        assert!(
            !req.url.as_str().contains("s3cr3t"),
            "the secret never appears in a request"
        );
    }

    #[test]
    fn upload_check_uses_attributes_and_retention_not_head_or_get() {
        let clock = FixedClock::new(datetime!(2026-11-22 10:00:00 UTC));
        let w = S3Writer::new(&cfg(), clock).unwrap();
        let key = "events/2026/11/22/6f0c/000000000001.jsonl";
        let a = w.attributes_request(key);
        assert_eq!(a.method, "GET");
        assert!(
            a.url.query_pairs().any(|(k, _)| k == "attributes"),
            "{}",
            a.url
        );
        let signed = a
            .url
            .query_pairs()
            .find(|(k, _)| k == "X-Amz-SignedHeaders")
            .map(|(_, v)| v.into_owned())
            .unwrap();
        assert!(signed.split(';').any(|s| s == "x-amz-object-attributes"));
        let r = w.retention_request(key);
        assert_eq!(r.method, "GET");
        assert!(
            r.url.query_pairs().any(|(k, _)| k == "retention"),
            "{}",
            r.url
        );

        let attrs = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<GetObjectAttributesResponse xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"><Checksum><ChecksumSHA256>47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=</ChecksumSHA256><ChecksumType>FULL_OBJECT</ChecksumType></Checksum><ObjectSize>0</ObjectSize></GetObjectAttributesResponse>";
        assert_eq!(
            parse_attributes_checksum(attrs).as_deref(),
            Some("47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=")
        );
        assert_eq!(
            parse_attributes_checksum(
                "<GetObjectAttributesResponse><ObjectSize>3</ObjectSize></GetObjectAttributesResponse>"
            ),
            None
        );
        let ret = "<Retention xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"><Mode>COMPLIANCE</Mode><RetainUntilDate>2033-11-22T10:00:00.000Z</RetainUntilDate></Retention>";
        assert_eq!(
            parse_retention(ret),
            (
                Some("COMPLIANCE".to_owned()),
                Some(datetime!(2033-11-22 10:00:00 UTC))
            )
        );
    }

    #[test]
    fn writer_policy_grants_no_read_delete_or_retention_change() {
        let actions = |policy: &str| -> Vec<String> {
            let v: serde_json::Value = serde_json::from_str(policy).unwrap();
            let mut out = Vec::new();
            for st in v["Statement"].as_array().unwrap() {
                assert_eq!(st["Effect"], "Allow");
                for a in st["Action"].as_array().unwrap() {
                    out.push(a.as_str().unwrap().to_owned());
                }
            }
            out.sort();
            out
        };
        assert_eq!(
            actions(WRITER_POLICY),
            [
                "s3:GetObjectAttributes",
                "s3:GetObjectRetention",
                "s3:PutObject",
                "s3:PutObjectRetention"
            ]
        );
        assert_eq!(actions(AUDITOR_POLICY), ["s3:GetObject", "s3:ListBucket"]);
    }

    #[test]
    fn base64_matches_the_standard_alphabet() {
        assert_eq!(base64(b""), "");
        assert_eq!(base64(b"f"), "Zg==");
        assert_eq!(base64(b"fo"), "Zm8=");
        assert_eq!(base64(b"foo"), "Zm9v");
        assert_eq!(base64(b"foobar"), "Zm9vYmFy");
        assert_eq!(
            checksum_sha256(b""),
            "47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU="
        );
    }
}
