//! A [`Sealer`] backed by an OpenBao or Vault Transit engine over HTTPS (FEAT-032, Q-10).
//!
//! The Transit key is created with `derived=true`, so every value is sealed under a key derived
//! from its context. The context is `b64(purpose name || 0x00 || context)`, the same purpose name
//! the [`LocalSealer`](crate::seal::LocalSealer) binds into its AAD, so a TOTP secret sealed for one
//! user id never opens for another. The KMS key never leaves the KMS: a database dump alone opens
//! nothing.
//!
//! - seal: `POST {addr}/v1/{mount}/encrypt/{key}` with `{"plaintext": b64, "context": b64}`; the
//!   returned `vault:vN:…` ciphertext is kept as the sealed bytes, scheme [`TRANSIT_SCHEME`].
//! - open: `POST {addr}/v1/{mount}/decrypt/{key}` with `{"ciphertext": …, "context": b64}`.
//! - the token is read from a file (`SIGILLR_TRANSIT_TOKEN_FILE`, written by the platform's agent)
//!   and re-read whenever the file's modification time changes.
//! - TLS through rustls with the graviola provider ([`crate::crypto::rustls_provider`]); the roots
//!   are the CA file when one is given (`SIGILLR_TRANSIT_CA_FILE`), otherwise the system roots.
//!
//! Neither the plaintext, the token nor the KMS's answer body is ever logged or put in an error.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use async_trait::async_trait;
use base64::Engine as _;
use rustls::pki_types::CertificateDer;
use rustls::pki_types::pem::PemObject as _;
use url::Url;
use zeroize::{Zeroize as _, Zeroizing};

use crate::seal::{SealError, SealPurpose, Sealed, Sealer, SealerKind};

/// The scheme [`TransitSealer`] writes and opens.
pub const TRANSIT_SCHEME: &str = "transit-v1";

/// The default request timeout (`SIGILLR_TRANSIT_TIMEOUT`).
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(2);

/// Where the Transit engine is and how to reach it.
#[derive(Debug, Clone)]
pub struct TransitConfig {
    /// The KMS address, `https://…` (`SIGILLR_TRANSIT_ADDR`).
    pub addr: Url,
    /// The Transit mount (`SIGILLR_TRANSIT_MOUNT`, default `transit`).
    pub mount: String,
    /// The Transit key name (`SIGILLR_TRANSIT_TOTP_KEY`, default `sigillr-totp`).
    pub key: String,
    /// The file holding the KMS token (`SIGILLR_TRANSIT_TOKEN_FILE`).
    pub token_file: PathBuf,
    /// A PEM file of the CA certificates the KMS's server certificate chains to
    /// (`SIGILLR_TRANSIT_CA_FILE`); `None` uses the system roots.
    pub ca_file: Option<PathBuf>,
    /// The request timeout (`SIGILLR_TRANSIT_TIMEOUT`, default 2 s).
    pub timeout: Duration,
}

impl TransitConfig {
    /// A configuration with the default mount (`transit`), key (`sigillr-totp`), system roots and
    /// timeout.
    pub fn new(addr: Url, token_file: PathBuf) -> Self {
        Self {
            addr,
            mount: "transit".to_owned(),
            key: "sigillr-totp".to_owned(),
            token_file,
            ca_file: None,
            timeout: DEFAULT_TIMEOUT,
        }
    }
}

/// Why a [`TransitSealer`] could not be built.
#[derive(Debug, thiserror::Error)]
pub enum TransitConfigError {
    /// The address is not `https`.
    #[error("the Transit address must be https")]
    NotHttps,
    /// The mount or key name is empty or holds a character outside `[A-Za-z0-9_.-/]`.
    #[error("the Transit mount and key must be non-empty path segments")]
    BadName,
    /// The CA file cannot be read or holds no certificate.
    #[error("the Transit CA file {0} cannot be read or holds no certificate")]
    CaFile(PathBuf),
    /// No system root certificate could be loaded.
    #[error("no system root certificate could be loaded")]
    NoRoots,
    /// The HTTP client could not be built.
    #[error("the Transit HTTP client could not be built")]
    Client,
}

/// The token read from the token file, with the modification time it was read at.
struct CachedToken {
    modified: Option<SystemTime>,
    token: Zeroizing<String>,
}

/// Seals through an OpenBao or Vault Transit engine (kind [`SealerKind::Kms`]).
pub struct TransitSealer {
    encrypt_url: Url,
    decrypt_url: Url,
    key_ref: String,
    token_file: PathBuf,
    token: Arc<Mutex<Option<CachedToken>>>,
    http: reqwest::Client,
}

impl std::fmt::Debug for TransitSealer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TransitSealer")
            .field("key_ref", &self.key_ref)
            .finish_non_exhaustive()
    }
}

fn valid_name(s: &str) -> bool {
    !s.is_empty()
        && !s.starts_with('/')
        && !s.ends_with('/')
        && !s
            .split('/')
            .any(|seg| seg.is_empty() || seg == "." || seg == "..")
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | '/'))
}

fn load_roots(ca_file: Option<&Path>) -> Result<rustls::RootCertStore, TransitConfigError> {
    let mut roots = rustls::RootCertStore::empty();
    match ca_file {
        Some(path) => {
            let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(path)
                .map_err(|_| TransitConfigError::CaFile(path.to_owned()))?
                .collect::<Result<_, _>>()
                .map_err(|_| TransitConfigError::CaFile(path.to_owned()))?;
            let (added, _) = roots.add_parsable_certificates(certs);
            if added == 0 {
                return Err(TransitConfigError::CaFile(path.to_owned()));
            }
        }
        None => {
            let (added, _) =
                roots.add_parsable_certificates(rustls_native_certs::load_native_certs().certs);
            if added == 0 {
                return Err(TransitConfigError::NoRoots);
            }
        }
    }
    Ok(roots)
}

/// `b64(purpose name || 0x00 || context)`, the Transit derivation context.
pub fn transit_context(purpose: SealPurpose, context: &[u8]) -> String {
    let name = purpose.name().as_bytes();
    let mut raw = Vec::with_capacity(name.len() + 1 + context.len());
    raw.extend_from_slice(name);
    raw.push(0);
    raw.extend_from_slice(context);
    base64::engine::general_purpose::STANDARD.encode(raw)
}

#[derive(serde::Serialize)]
struct EncryptRequest<'a> {
    plaintext: &'a str,
    context: &'a str,
}

#[derive(serde::Serialize)]
struct DecryptRequest<'a> {
    ciphertext: &'a str,
    context: &'a str,
}

#[derive(serde::Deserialize)]
struct Answer<T> {
    data: T,
}

#[derive(serde::Deserialize)]
struct EncryptData {
    ciphertext: String,
}

#[derive(serde::Deserialize)]
struct DecryptData {
    plaintext: String,
}

impl TransitSealer {
    /// The sealer for `config`; builds the TLS client once.
    pub fn new(config: TransitConfig) -> Result<Self, TransitConfigError> {
        if config.addr.scheme() != "https" {
            return Err(TransitConfigError::NotHttps);
        }
        if !valid_name(&config.mount) || !valid_name(&config.key) || config.key.contains('/') {
            return Err(TransitConfigError::BadName);
        }
        let roots = load_roots(config.ca_file.as_deref())?;
        let tls =
            rustls::ClientConfig::builder_with_provider(Arc::new(crate::crypto::rustls_provider()))
                .with_safe_default_protocol_versions()
                .map_err(|_| TransitConfigError::Client)?
                .with_root_certificates(roots)
                .with_no_client_auth();
        let http = reqwest::Client::builder()
            .use_preconfigured_tls(tls)
            .timeout(config.timeout)
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|_| TransitConfigError::Client)?;
        let mut base = config.addr.clone();
        if !base.path().ends_with('/') {
            let p = format!("{}/", base.path());
            base.set_path(&p);
        }
        let url = |op: &str| {
            base.join(&format!("v1/{}/{op}/{}", config.mount, config.key))
                .map_err(|_| TransitConfigError::BadName)
        };
        Ok(Self {
            encrypt_url: url("encrypt")?,
            decrypt_url: url("decrypt")?,
            key_ref: format!("{}/{}", config.mount, config.key),
            token_file: config.token_file,
            token: Arc::new(Mutex::new(None)),
            http,
        })
    }

    /// `<mount>/<key>`, stored beside the scheme as the key reference (e.g. `transit/sigillr-totp`).
    pub fn key_ref(&self) -> &str {
        &self.key_ref
    }

    /// The token, re-read when the token file's modification time changes.
    fn token(&self) -> Result<Zeroizing<String>, SealError> {
        let modified = std::fs::metadata(&self.token_file)
            .map_err(|_| SealError::Unavailable)?
            .modified()
            .ok();
        let mut cached = self.token.lock().map_err(|_| SealError::Unavailable)?;
        if let Some(c) = cached.as_ref()
            && c.modified.is_some()
            && c.modified == modified
        {
            return Ok(c.token.clone());
        }
        let raw = Zeroizing::new(
            std::fs::read_to_string(&self.token_file).map_err(|_| SealError::Unavailable)?,
        );
        let token = Zeroizing::new(raw.trim().to_owned());
        if token.is_empty() {
            return Err(SealError::Unavailable);
        }
        *cached = Some(CachedToken {
            modified,
            token: token.clone(),
        });
        Ok(token)
    }

    /// POSTs `body` and returns the answer's body, or the status when it is not a success.
    async fn post(
        &self,
        url: &Url,
        body: Zeroizing<Vec<u8>>,
    ) -> Result<Zeroizing<Vec<u8>>, PostError> {
        let token = self.token().map_err(|_| PostError::Unavailable)?;
        let resp = self
            .http
            .post(url.clone())
            .header("X-Vault-Token", token.as_str())
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(body.to_vec())
            .send()
            .await
            .map_err(|_| PostError::Unavailable)?;
        let status = resp.status();
        let bytes = Zeroizing::new(
            resp.bytes()
                .await
                .map_err(|_| PostError::Unavailable)?
                .to_vec(),
        );
        if status.is_success() {
            Ok(bytes)
        } else {
            Err(PostError::Status(status.as_u16()))
        }
    }
}

enum PostError {
    Unavailable,
    Status(u16),
}

#[async_trait]
impl Sealer for TransitSealer {
    fn kind(&self) -> SealerKind {
        SealerKind::Kms
    }

    async fn seal(
        &self,
        purpose: SealPurpose,
        context: &[u8],
        plaintext: &[u8],
    ) -> Result<Sealed, SealError> {
        let b64 = Zeroizing::new(base64::engine::general_purpose::STANDARD.encode(plaintext));
        let ctx = transit_context(purpose, context);
        let body = Zeroizing::new(
            serde_json::to_vec(&EncryptRequest {
                plaintext: &b64,
                context: &ctx,
            })
            .map_err(|_| SealError::Unavailable)?,
        );
        let answer = self
            .post(&self.encrypt_url, body)
            .await
            .map_err(|_| SealError::Unavailable)?;
        let parsed: Answer<EncryptData> =
            serde_json::from_slice(&answer).map_err(|_| SealError::Unavailable)?;
        if !parsed.data.ciphertext.starts_with("vault:v") {
            return Err(SealError::Unavailable);
        }
        Ok(Sealed {
            scheme: TRANSIT_SCHEME.to_owned(),
            bytes: parsed.data.ciphertext.into_bytes(),
        })
    }

    async fn open(
        &self,
        purpose: SealPurpose,
        context: &[u8],
        sealed: &Sealed,
    ) -> Result<Zeroizing<Vec<u8>>, SealError> {
        if sealed.scheme != TRANSIT_SCHEME {
            return Err(SealError::WrongScheme(sealed.scheme.clone()));
        }
        let ciphertext = std::str::from_utf8(&sealed.bytes).map_err(|_| SealError::Open)?;
        if !ciphertext.starts_with("vault:v") {
            return Err(SealError::Open);
        }
        let ctx = transit_context(purpose, context);
        let body = Zeroizing::new(
            serde_json::to_vec(&DecryptRequest {
                ciphertext,
                context: &ctx,
            })
            .map_err(|_| SealError::Unavailable)?,
        );
        let answer = match self.post(&self.decrypt_url, body).await {
            Ok(a) => a,
            // Transit answers 400 when the ciphertext does not authenticate under the derived key.
            Err(PostError::Status(400)) => return Err(SealError::Open),
            Err(_) => return Err(SealError::Unavailable),
        };
        let mut parsed: Answer<DecryptData> =
            serde_json::from_slice(&answer).map_err(|_| SealError::Unavailable)?;
        let plain = base64::engine::general_purpose::STANDARD
            .decode(parsed.data.plaintext.as_bytes())
            .map(Zeroizing::new)
            .map_err(|_| SealError::Open);
        parsed.data.plaintext.zeroize();
        plain
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(addr: &str) -> TransitConfig {
        TransitConfig::new(
            Url::parse(addr).unwrap(),
            PathBuf::from("/nonexistent/token"),
        )
    }

    #[test]
    fn transit_context_binds_purpose_and_user() {
        let ctx = transit_context(SealPurpose::TotpSecret, b"u_abc");
        let raw = base64::engine::general_purpose::STANDARD
            .decode(ctx)
            .unwrap();
        assert_eq!(raw, b"TotpSecret\0u_abc");
        assert_ne!(
            transit_context(SealPurpose::TotpSecret, b"u_abc"),
            transit_context(SealPurpose::TotpSecret, b"u_abd")
        );
        assert_ne!(
            transit_context(SealPurpose::TotpSecret, b"u_abc"),
            transit_context(SealPurpose::SigningKey, b"u_abc")
        );
    }

    #[test]
    fn transit_refuses_plain_http_and_bad_names() {
        assert!(matches!(
            TransitSealer::new(cfg("http://kms.example:8200")),
            Err(TransitConfigError::NotHttps)
        ));
        let mut c = cfg("https://kms.example:8200");
        c.key = "../sys".to_owned();
        assert!(matches!(
            TransitSealer::new(c),
            Err(TransitConfigError::BadName)
        ));
        let mut c = cfg("https://kms.example:8200");
        c.mount = String::new();
        assert!(matches!(
            TransitSealer::new(c),
            Err(TransitConfigError::BadName)
        ));
    }

    #[test]
    fn transit_urls_follow_the_api_shape() {
        let mut c = cfg("https://kms.example:8200");
        c.ca_file = Some(PathBuf::from(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../sigillr/tests/all/fixtures/pki/root.cert.pem"
        )));
        let s = TransitSealer::new(c).unwrap();
        assert_eq!(
            s.encrypt_url.as_str(),
            "https://kms.example:8200/v1/transit/encrypt/sigillr-totp"
        );
        assert_eq!(
            s.decrypt_url.as_str(),
            "https://kms.example:8200/v1/transit/decrypt/sigillr-totp"
        );
        assert_eq!(s.key_ref(), "transit/sigillr-totp");
        assert_eq!(s.kind(), SealerKind::Kms);
    }

    #[tokio::test]
    async fn transit_opens_only_its_own_scheme() {
        let mut c = cfg("https://kms.example:8200");
        c.ca_file = Some(PathBuf::from(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../sigillr/tests/all/fixtures/pki/root.cert.pem"
        )));
        let s = TransitSealer::new(c).unwrap();
        let local = Sealed {
            scheme: crate::seal::LOCAL_SCHEME.to_owned(),
            bytes: vec![0; 40],
        };
        assert!(matches!(
            s.open(SealPurpose::TotpSecret, b"u", &local).await,
            Err(SealError::WrongScheme(_))
        ));
    }
}
