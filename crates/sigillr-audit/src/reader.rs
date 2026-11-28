//! The audit role's side (`sigillr audit verify`): list an instance's objects and read them in
//! order, with the audit role's credential (`s3:ListBucket` and `s3:GetObject` only).

use std::time::Duration;

use reqwest::StatusCode;
use rusty_s3::{Bucket, Credentials, S3Action, UrlStyle};
use secrecy::{ExposeSecret, SecretString};
use url::Url;

use crate::s3::xml_texts;
use crate::verify::verify_chain;
use crate::{AuditError, ChainError, S3Error};

const PRESIGN_FOR: Duration = Duration::from_secs(300);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(60);

/// Reads audit objects with the audit role's credential.
#[derive(Debug)]
pub struct S3Reader {
    bucket: Bucket,
    creds: Credentials,
    http: reqwest::Client,
}

/// Why verification failed.
#[derive(Debug, thiserror::Error)]
pub enum VerifyError {
    /// The store could not be read.
    #[error("{0}")]
    Store(#[from] S3Error),
    /// The chain is broken.
    #[error("{0}")]
    Chain(#[from] ChainError),
}

/// What a verification found: the number of events and the last seq.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Verified {
    /// Events checked.
    pub events: u64,
    /// The last sequence number (0 when there are none).
    pub last_seq: u64,
}

impl S3Reader {
    /// A reader of `bucket` at `endpoint` (path-style) with the audit role's credential.
    pub fn new(
        endpoint: Url,
        bucket: &str,
        region: &str,
        access_key_id: &str,
        secret_access_key: &SecretString,
    ) -> Result<S3Reader, AuditError> {
        let bucket = Bucket::new(
            endpoint,
            UrlStyle::Path,
            bucket.to_owned(),
            region.to_owned(),
        )
        .map_err(|e| AuditError::Config(format!("audit bucket: {e}")))?;
        let creds = Credentials::new(
            access_key_id.to_owned(),
            secret_access_key.expose_secret().to_owned(),
        );
        sigillr_pki::crypto::install_default_provider();
        let http = reqwest::Client::builder()
            .timeout(REQUEST_TIMEOUT)
            .build()
            .map_err(|e| AuditError::Config(format!("audit HTTP client: {e}")))?;
        Ok(S3Reader {
            bucket,
            creds,
            http,
        })
    }

    async fn get_text(&self, url: Url) -> Result<(StatusCode, Vec<u8>), S3Error> {
        let resp = self
            .http
            .get(url)
            .send()
            .await
            .map_err(|e| S3Error::Transport(e.without_url().to_string()))?;
        let status = resp.status();
        let body = resp
            .bytes()
            .await
            .map_err(|e| S3Error::Transport(e.without_url().to_string()))?;
        Ok((status, body.to_vec()))
    }

    /// Every key under `events/` that belongs to `instance`, in sequence order.
    pub async fn instance_keys(&self, instance: &str) -> Result<Vec<String>, S3Error> {
        let marker = format!("/{instance}/");
        let mut keys = Vec::new();
        let mut token: Option<String> = None;
        loop {
            // ListObjectsV2 is `GET /<bucket>/?list-type=2`: the object URL of the empty key
            // (rusty-s3's own list action needs its XML feature, which this crate does not use).
            let mut action = self.bucket.get_object(Some(&self.creds), "");
            let q = action.query_mut();
            q.insert("list-type", "2");
            q.insert("prefix", "events/");
            if let Some(t) = &token {
                q.insert("continuation-token", t.clone());
            }
            let url = action.sign(PRESIGN_FOR);
            let (status, body) = self.get_text(url).await?;
            if !status.is_success() {
                return Err(S3Error::Status(status.as_u16()));
            }
            let xml = String::from_utf8_lossy(&body);
            keys.extend(
                xml_texts(&xml, "Key")
                    .into_iter()
                    .filter(|k| k.contains(&marker))
                    .map(str::to_owned),
            );
            let truncated = xml_texts(&xml, "IsTruncated").first() == Some(&"true");
            token = xml_texts(&xml, "NextContinuationToken")
                .first()
                .map(|t| (*t).to_owned());
            if !truncated || token.is_none() {
                break;
            }
        }
        // `…/<first seq:012>.jsonl`: the zero-padded seq sorts as text.
        keys.sort_by(|a, b| a.rsplit('/').next().cmp(&b.rsplit('/').next()));
        Ok(keys)
    }

    /// The object `key`'s bytes.
    pub async fn get(&self, key: &str) -> Result<Vec<u8>, S3Error> {
        let url = self
            .bucket
            .get_object(Some(&self.creds), key)
            .sign(PRESIGN_FOR);
        match self.get_text(url).await? {
            (s, body) if s.is_success() => Ok(body),
            (s, _) => Err(S3Error::Status(s.as_u16())),
        }
    }

    /// Reads every object of `instance` in order and verifies its chain from seq 1 (R-5).
    pub async fn verify_instance(&self, instance: &str) -> Result<Verified, VerifyError> {
        let mut lines = Vec::new();
        for key in self.instance_keys(instance).await? {
            let body = self.get(&key).await?;
            lines.extend(body.split_inclusive(|b| *b == b'\n').map(<[u8]>::to_vec));
        }
        let events = lines.len() as u64;
        let last_seq = verify_chain(lines.into_iter())?;
        Ok(Verified { events, last_seq })
    }
}
