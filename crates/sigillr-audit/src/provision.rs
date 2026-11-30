//! Making the audit bucket (`sigillr audit init-bucket`): object lock, a compliance-mode default
//! retention that is never shortened, versioning checked, and the bucket policy that grants the
//! writer and the audit role their policy files (`policy/writer.json`, `policy/auditor.json`).
//!
//! Runs with the store's root credential (the bucket's owner), never in the serving process.

use std::time::Duration;

use reqwest::StatusCode;
use rusty_s3::{Bucket, Credentials, S3Action, UrlStyle};
use secrecy::{ExposeSecret, SecretString};
use url::Url;

use crate::s3::{AUDITOR_POLICY, LOCK_MODE, WRITER_POLICY, checksum_sha256, xml_texts};
use crate::{AuditError, S3Error};

const PRESIGN_FOR: Duration = Duration::from_secs(300);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(60);
const SECONDS_PER_DAY: u64 = 86_400;

/// The bucket policy: the statements of `WRITER_POLICY` granted to `writer` and those of
/// `AUDITOR_POLICY` granted to `auditor`, on `bucket`.
pub fn bucket_policy(bucket: &str, writer: &str, auditor: &str) -> String {
    let mut statements = Vec::new();
    for (policy, user) in [(WRITER_POLICY, writer), (AUDITOR_POLICY, auditor)] {
        let v: serde_json::Value = serde_json::from_str(&policy.replace("BUCKET", bucket))
            .expect("the policy files are JSON");
        if let Some(sts) = v["Statement"].as_array() {
            for st in sts {
                let mut st = st.clone();
                st["Principal"] = serde_json::json!({ "AWS": [user] });
                statements.push(st);
            }
        }
    }
    serde_json::json!({ "Version": "2012-10-17", "Statement": statements }).to_string()
}

/// The retention in whole days, rounded up.
pub fn wanted_days(retention: Duration) -> u32 {
    u32::try_from(retention.as_secs().div_ceil(SECONDS_PER_DAY)).unwrap_or(u32::MAX)
}

/// What `init` did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InitReport {
    /// The bucket was created by this run (false: it existed).
    pub created: bool,
    /// The compliance-mode default retention in force afterwards, in days.
    pub default_days: u32,
    /// This run wrote the default retention (false: a long enough one was kept).
    pub retention_set: bool,
}

/// Why `init` failed. Never carries a credential.
#[derive(Debug, thiserror::Error)]
pub enum ProvisionError {
    /// A request failed, or the store answered an unexpected status.
    #[error("{step}: {source}{}", code_suffix(code.as_deref()))]
    Store {
        /// The step that failed.
        step: &'static str,
        /// The failure.
        source: S3Error,
        /// The S3 error code of the answer, when it had one.
        code: Option<String>,
    },
    /// The bucket exists without object lock (S3 cannot turn it on later).
    #[error("the bucket exists without object lock; make a new bucket")]
    NoObjectLock,
    /// The bucket is not versioned.
    #[error("the bucket's versioning is not enabled")]
    NotVersioned,
    /// The policy read back differs from the one written.
    #[error("the bucket policy read back differs from the one written")]
    PolicyMismatch,
}

fn code_suffix(code: Option<&str>) -> String {
    code.map(|c| format!(" ({c})")).unwrap_or_default()
}

/// The bucket owner's side of the audit bucket.
pub struct BucketAdmin {
    bucket: Bucket,
    creds: Credentials,
    http: reqwest::Client,
}

impl std::fmt::Debug for BucketAdmin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BucketAdmin")
            .field("bucket", &self.bucket.name())
            .finish_non_exhaustive()
    }
}

/// An answer: status, S3 error code (if any) and body.
struct Answer {
    status: StatusCode,
    body: String,
}

impl Answer {
    fn code(&self) -> Option<String> {
        xml_texts(&self.body, "Code")
            .first()
            .map(|c| (*c).to_owned())
    }

    fn fail(&self, step: &'static str) -> ProvisionError {
        ProvisionError::Store {
            step,
            source: S3Error::Status(self.status.as_u16()),
            code: self.code(),
        }
    }
}

fn first<'a>(xml: &'a str, tag: &str) -> Option<&'a str> {
    xml_texts(xml, tag).first().copied()
}

impl BucketAdmin {
    /// An admin of `bucket` at `endpoint` (path-style) with the bucket owner's credential.
    pub fn new(
        endpoint: Url,
        bucket: &str,
        region: &str,
        key_id: &str,
        secret: &SecretString,
    ) -> Result<BucketAdmin, AuditError> {
        let bucket = Bucket::new(
            endpoint,
            UrlStyle::Path,
            bucket.to_owned(),
            region.to_owned(),
        )
        .map_err(|e| AuditError::Config(format!("audit bucket: {e}")))?;
        let creds = Credentials::new(key_id.to_owned(), secret.expose_secret().to_owned());
        sigillr_pki::crypto::install_default_provider();
        let http = reqwest::Client::builder()
            .timeout(REQUEST_TIMEOUT)
            .build()
            .map_err(|e| AuditError::Config(format!("audit HTTP client: {e}")))?;
        Ok(BucketAdmin {
            bucket,
            creds,
            http,
        })
    }

    async fn send(
        &self,
        step: &'static str,
        b: reqwest::RequestBuilder,
    ) -> Result<Answer, ProvisionError> {
        let transport = |e: reqwest::Error| ProvisionError::Store {
            step,
            source: S3Error::Transport(e.without_url().to_string()),
            code: None,
        };
        let r = b.send().await.map_err(transport)?;
        let status = r.status();
        let body = r.bytes().await.map_err(transport)?;
        Ok(Answer {
            status,
            body: String::from_utf8_lossy(&body).into_owned(),
        })
    }

    /// A bucket-level `PUT` (`?<sub>` when given) with `headers` and `body` and its checksum.
    async fn put(
        &self,
        step: &'static str,
        sub: Option<&str>,
        headers: &[(&str, &str)],
        body: &str,
    ) -> Result<Answer, ProvisionError> {
        let sum = checksum_sha256(body.as_bytes());
        let mut a = self.bucket.create_bucket(&self.creds);
        if let Some(sub) = sub {
            a.query_mut().insert(sub.to_owned(), "");
        }
        a.headers_mut().insert("x-amz-checksum-sha256", sum.clone());
        for (k, v) in headers {
            a.headers_mut().insert((*k).to_owned(), (*v).to_owned());
        }
        let url = a.sign(PRESIGN_FOR);
        let mut b = self.http.put(url).header("x-amz-checksum-sha256", sum);
        for (k, v) in headers {
            b = b.header(*k, *v);
        }
        self.send(step, b.body(body.to_owned())).await
    }

    /// A bucket-level `GET ?<sub>`.
    async fn get(&self, step: &'static str, sub: &str) -> Result<Answer, ProvisionError> {
        let mut a = self.bucket.get_object(Some(&self.creds), "");
        a.query_mut().insert(sub.to_owned(), "");
        let url = a.sign(PRESIGN_FOR);
        self.send(step, self.http.get(url)).await
    }

    /// Creates the bucket with object lock, or finds it; keeps or sets a compliance-mode
    /// default retention of at least `retention`; checks versioning; puts and checks the
    /// policy granting `writer` and `auditor` their rights. Never deletes or weakens anything.
    pub async fn init(
        &self,
        retention: Duration,
        writer: &str,
        auditor: &str,
    ) -> Result<InitReport, ProvisionError> {
        // 1. The bucket, with object lock.
        let r = self
            .put(
                "create the bucket",
                None,
                &[("x-amz-bucket-object-lock-enabled", "true")],
                "",
            )
            .await?;
        let created = if r.status.is_success() {
            true
        } else if r.status == StatusCode::CONFLICT
            && r.code().as_deref() == Some("BucketAlreadyOwnedByYou")
        {
            false
        } else {
            return Err(r.fail("create the bucket"));
        };

        // 2. Object lock must be on.
        let r = self.get("read object lock", "object-lock").await?;
        if r.status == StatusCode::NOT_FOUND && r.code().as_deref() != Some("NoSuchBucket") {
            return Err(ProvisionError::NoObjectLock);
        }
        if !r.status.is_success() {
            return Err(r.fail("read object lock"));
        }
        if first(&r.body, "ObjectLockEnabled") != Some("Enabled") {
            return Err(ProvisionError::NoObjectLock);
        }

        // 3. The default retention: kept when compliance and long enough, else set.
        let wanted = wanted_days(retention);
        let existing = existing_compliance_days(&r.body);
        let (default_days, retention_set) = match existing {
            Some(n) if n >= wanted => (n, false),
            _ => {
                let lock = format!(
                    "<ObjectLockConfiguration xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"><ObjectLockEnabled>Enabled</ObjectLockEnabled><Rule><DefaultRetention><Mode>{LOCK_MODE}</Mode><Days>{wanted}</Days></DefaultRetention></Rule></ObjectLockConfiguration>"
                );
                let r = self
                    .put("set the default retention", Some("object-lock"), &[], &lock)
                    .await?;
                if !r.status.is_success() {
                    return Err(r.fail("set the default retention"));
                }
                (wanted, true)
            }
        };

        // 4. Versioning (a lock-enabled bucket is versioned).
        let r = self.get("read versioning", "versioning").await?;
        if !r.status.is_success() {
            return Err(r.fail("read versioning"));
        }
        if first(&r.body, "Status") != Some("Enabled") {
            return Err(ProvisionError::NotVersioned);
        }

        // 5. The policy, then read it back.
        let policy = bucket_policy(self.bucket.name(), writer, auditor);
        let r = self
            .put("put the policy", Some("policy"), &[], &policy)
            .await?;
        if !r.status.is_success() {
            return Err(r.fail("put the policy"));
        }
        let r = self.get("read the policy", "policy").await?;
        if !r.status.is_success() {
            return Err(r.fail("read the policy"));
        }
        let wrote: serde_json::Value =
            serde_json::from_str(&policy).map_err(|_| ProvisionError::PolicyMismatch)?;
        let read: serde_json::Value =
            serde_json::from_str(&r.body).map_err(|_| ProvisionError::PolicyMismatch)?;
        if wrote != read {
            return Err(ProvisionError::PolicyMismatch);
        }

        Ok(InitReport {
            created,
            default_days,
            retention_set,
        })
    }
}

/// The days of a compliance-mode default retention in an `ObjectLockConfiguration`
/// (`Years` counted as 365 days), or `None` when there is none or it is not compliance.
fn existing_compliance_days(xml: &str) -> Option<u32> {
    let rule = first(xml, "DefaultRetention")?;
    if first(rule, "Mode")? != LOCK_MODE {
        return None;
    }
    if let Some(d) = first(rule, "Days").and_then(|d| d.parse::<u32>().ok()) {
        return Some(d);
    }
    first(rule, "Years")
        .and_then(|y| y.parse::<u32>().ok())
        .map(|y| y.saturating_mul(365))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bucket_policy_grants_each_principal_its_file() {
        let p: serde_json::Value =
            serde_json::from_str(&bucket_policy("audit-b", "w-key", "a-key")).unwrap();
        let sts = p["Statement"].as_array().unwrap();
        let mut writer_actions = Vec::new();
        let mut auditor_actions = Vec::new();
        for st in sts {
            let principals = st["Principal"]["AWS"].as_array().unwrap();
            assert_eq!(principals.len(), 1, "one principal per statement: {st}");
            let actions: Vec<String> = st["Action"]
                .as_array()
                .unwrap()
                .iter()
                .map(|a| a.as_str().unwrap().to_owned())
                .collect();
            for r in st["Resource"].as_array().unwrap() {
                let r = r.as_str().unwrap();
                assert!(
                    r == "arn:aws:s3:::audit-b" || r.starts_with("arn:aws:s3:::audit-b/"),
                    "resource {r}"
                );
            }
            match principals[0].as_str().unwrap() {
                "w-key" => writer_actions.extend(actions),
                "a-key" => auditor_actions.extend(actions),
                other => panic!("unexpected principal {other}"),
            }
        }
        writer_actions.sort();
        auditor_actions.sort();
        assert_eq!(
            writer_actions,
            [
                "s3:GetObjectRetention",
                "s3:PutObject",
                "s3:PutObjectRetention"
            ]
        );
        assert_eq!(auditor_actions, ["s3:GetObject", "s3:ListBucket"]);
        assert!(!bucket_policy("audit-b", "w-key", "a-key").contains("BUCKET"));
    }

    #[test]
    fn wanted_days_round_up() {
        assert_eq!(
            wanted_days(Duration::from_secs(2557 * SECONDS_PER_DAY)),
            2557
        );
        assert_eq!(wanted_days(Duration::from_secs(1)), 1);
        assert_eq!(wanted_days(Duration::from_secs(SECONDS_PER_DAY + 1)), 2);
    }

    #[test]
    fn existing_days_read_from_configuration() {
        let c = |inner: &str| {
            format!(
                "<ObjectLockConfiguration><ObjectLockEnabled>Enabled</ObjectLockEnabled><Rule><DefaultRetention>{inner}</DefaultRetention></Rule></ObjectLockConfiguration>"
            )
        };
        assert_eq!(
            existing_compliance_days(&c("<Mode>COMPLIANCE</Mode><Days>3000</Days>")),
            Some(3000)
        );
        assert_eq!(
            existing_compliance_days(&c("<Mode>COMPLIANCE</Mode><Years>8</Years>")),
            Some(2920)
        );
        assert_eq!(
            existing_compliance_days(&c("<Mode>GOVERNANCE</Mode><Days>3000</Days>")),
            None
        );
        assert_eq!(
            existing_compliance_days(
                "<ObjectLockConfiguration><ObjectLockEnabled>Enabled</ObjectLockEnabled></ObjectLockConfiguration>"
            ),
            None
        );
    }
}
