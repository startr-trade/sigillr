//! A fake OpenBao/Vault Transit server for tests (FEAT-032): the same HTTP shape over TLS, with
//! AES-256-GCM under a key derived from a fixed test key and the request's context, as a
//! `derived=true` Transit key does.
//!
//! - `POST /v1/{mount}/encrypt/{key}` `{"plaintext": b64, "context": b64}` answers
//!   `{"data": {"ciphertext": "vault:v1:<b64(nonce || ct || tag)>", "key_version": 1}}`;
//! - `POST /v1/{mount}/decrypt/{key}` `{"ciphertext": …, "context": b64}` answers
//!   `{"data": {"plaintext": b64}}`, or `400` when the value does not open under that context;
//! - a request without the expected `X-Vault-Token` answers `403`; one without a context `400`;
//! - [`FakeTransit::set_down`] makes every request answer `503`.
//!
//! The server certificate is the `server_public` test fixture (SAN `localhost`, `127.0.0.1`); the CA
//! file handed to the sealer is the test root.

#![allow(dead_code)]

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use axum::Json;
use axum::extract::{Path as UrlPath, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::post;
use base64::Engine as _;
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use serde_json::{Value, json};
use sigillr_pki::crypto;
use sigillr_pki::{TransitConfig, TransitSealer};
use url::Url;

const MASTER_KEY: [u8; 32] = [7; 32];
const NONCE_LEN: usize = 12;
const B64: base64::engine::GeneralPurpose = base64::engine::general_purpose::STANDARD;

/// One request the fake answered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Seen {
    /// `encrypt` or `decrypt`.
    pub op: String,
    /// `{mount}/{key}`.
    pub key_ref: String,
    /// The context, base64 as sent.
    pub context: Option<String>,
}

struct Inner {
    token: Mutex<String>,
    down: AtomicBool,
    seen: Mutex<Vec<Seen>>,
}

/// A running fake Transit server.
pub struct FakeTransit {
    /// `https://127.0.0.1:<port>`.
    pub addr: Url,
    /// The test root, for `SIGILLR_TRANSIT_CA_FILE`.
    pub ca_file: PathBuf,
    /// The token file the sealer reads.
    pub token_file: PathBuf,
    inner: Arc<Inner>,
    _dir: tempfile::TempDir,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for FakeTransit {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/all/fixtures/pki")
}

fn derived_key(context: &[u8]) -> [u8; 32] {
    let mut input = MASTER_KEY.to_vec();
    input.extend_from_slice(context);
    crypto::sha256(&input)
}

fn bad(status: StatusCode, msg: &str) -> (StatusCode, Json<Value>) {
    (status, Json(json!({ "errors": [msg] })))
}

async fn handle(
    State(inner): State<Arc<Inner>>,
    UrlPath((mount, op, key)): UrlPath<(String, String, String)>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> (StatusCode, Json<Value>) {
    if inner.down.load(Ordering::SeqCst) {
        return bad(StatusCode::SERVICE_UNAVAILABLE, "sealed");
    }
    let token_ok = headers
        .get("x-vault-token")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|t| *inner.token.lock().unwrap() == t);
    if !token_ok {
        return bad(StatusCode::FORBIDDEN, "permission denied");
    }
    let context = body
        .get("context")
        .and_then(Value::as_str)
        .map(str::to_owned);
    inner.seen.lock().unwrap().push(Seen {
        op: op.clone(),
        key_ref: format!("{mount}/{key}"),
        context: context.clone(),
    });
    let Some(ctx) = context.and_then(|c| B64.decode(c).ok()) else {
        return bad(
            StatusCode::BAD_REQUEST,
            "missing 'context' for key derivation",
        );
    };
    let dk = derived_key(&ctx);
    match op.as_str() {
        "encrypt" => {
            let Some(pt) = body
                .get("plaintext")
                .and_then(Value::as_str)
                .and_then(|p| B64.decode(p).ok())
            else {
                return bad(StatusCode::BAD_REQUEST, "bad plaintext");
            };
            let nonce = crypto::random_bytes::<NONCE_LEN>();
            let mut out = nonce.to_vec();
            out.extend_from_slice(&crypto::aes256gcm_seal(&dk, &nonce, b"", &pt));
            let ct = format!("vault:v1:{}", B64.encode(out));
            (
                StatusCode::OK,
                Json(json!({ "data": { "ciphertext": ct, "key_version": 1 } })),
            )
        }
        "decrypt" => {
            let raw = body
                .get("ciphertext")
                .and_then(Value::as_str)
                .and_then(|c| c.strip_prefix("vault:v1:"))
                .and_then(|c| B64.decode(c).ok());
            let Some(raw) = raw.filter(|r| r.len() > NONCE_LEN) else {
                return bad(StatusCode::BAD_REQUEST, "invalid ciphertext");
            };
            let (nonce, ct) = raw.split_at(NONCE_LEN);
            let nonce: [u8; NONCE_LEN] = nonce.try_into().unwrap();
            match crypto::aes256gcm_open(&dk, &nonce, b"", ct) {
                Ok(pt) => (
                    StatusCode::OK,
                    Json(json!({ "data": { "plaintext": B64.encode(&*pt) } })),
                ),
                Err(_) => bad(
                    StatusCode::BAD_REQUEST,
                    "cipher: message authentication failed",
                ),
            }
        }
        _ => bad(StatusCode::NOT_FOUND, "unsupported path"),
    }
}

impl FakeTransit {
    /// Starts the fake on a free port of 127.0.0.1, with token `test-token-1`.
    pub async fn start() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let token_file = dir.path().join("transit-token");
        std::fs::write(&token_file, "test-token-1\n").unwrap();

        let certs: Vec<CertificateDer<'static>> =
            CertificateDer::pem_file_iter(fixtures().join("server_public.chain.pem"))
                .unwrap()
                .collect::<Result<_, _>>()
                .unwrap();
        let key =
            PrivateKeyDer::from_pem_file(fixtures().join("server_public.test-key.pem")).unwrap();
        let mut tls =
            rustls::ServerConfig::builder_with_provider(Arc::new(crypto::rustls_provider()))
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(certs, key)
                .unwrap();
        tls.alpn_protocols = vec![b"http/1.1".to_vec()];
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(tls));

        let inner = Arc::new(Inner {
            token: Mutex::new("test-token-1".to_owned()),
            down: AtomicBool::new(false),
            seen: Mutex::new(Vec::new()),
        });
        let app = axum::Router::new()
            .route("/v1/{mount}/{op}/{key}", post(handle))
            .with_state(inner.clone());

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let task = tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = listener.accept().await else {
                    continue;
                };
                let acceptor = acceptor.clone();
                let app = app.clone();
                tokio::spawn(async move {
                    let Ok(tls) = acceptor.accept(tcp).await else {
                        return;
                    };
                    let svc = hyper_util::service::TowerToHyperService::new(app);
                    let _ = hyper_util::server::conn::auto::Builder::new(
                        hyper_util::rt::TokioExecutor::new(),
                    )
                    .serve_connection(hyper_util::rt::TokioIo::new(tls), svc)
                    .await;
                });
            }
        });

        Self {
            addr: Url::parse(&format!("https://127.0.0.1:{port}")).unwrap(),
            ca_file: fixtures().join("root.cert.pem"),
            token_file,
            inner,
            _dir: dir,
            task,
        }
    }

    /// The sealer configuration for this fake (mount `transit`, key `sigillr-totp`).
    pub fn config(&self) -> TransitConfig {
        let mut c = TransitConfig::new(self.addr.clone(), self.token_file.clone());
        c.ca_file = Some(self.ca_file.clone());
        c
    }

    /// A [`TransitSealer`] pointed at this fake.
    pub fn sealer(&self) -> TransitSealer {
        TransitSealer::new(self.config()).unwrap()
    }

    /// Changes the token the fake accepts (the token file is not touched).
    pub fn set_token(&self, token: &str) {
        *self.inner.token.lock().unwrap() = token.to_owned();
    }

    /// Makes every request answer `503` (`true`) or work again (`false`).
    pub fn set_down(&self, down: bool) {
        self.inner.down.store(down, Ordering::SeqCst);
    }

    /// Every request answered so far.
    pub fn seen(&self) -> Vec<Seen> {
        self.inner.seen.lock().unwrap().clone()
    }
}
