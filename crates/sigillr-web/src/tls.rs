//! The one-port TLS listener: SNI split between the public host and the certificate host, the
//! client-certificate verifier, server-certificate reload, and the per-connection HTTP service.

use std::fmt;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use axum::Router;
use hyper::body::Incoming;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto;
use hyper_util::server::graceful::GracefulShutdown;
use hyper_util::service::TowerToHyperService;
use rustls::client::danger::HandshakeSignatureValid;
use rustls::crypto::{CryptoProvider, WebPkiSupportedAlgorithms};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::server::{Acceptor, ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls::{
    CertificateError, DigitallySignedStruct, DistinguishedName, ServerConfig, SignatureScheme,
};
use sha2::{Digest as _, Sha256};
use sigillr_pki::{PresentedChain, crypto, provider};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::LazyConfigAcceptor;
use tokio_rustls::server::TlsStream;
use tower::ServiceExt;
use zeroize::Zeroizing;

use crate::conn::{ConnInfo, HostRole};
use crate::host_guard::{ExpectedHost, host_guard};

/// How often server certificate files are checked for a new modification time.
pub const RELOAD_EVERY: Duration = Duration::from_secs(60);
/// How long a client may take to finish the TLS handshake.
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// A server certificate chain and its key, as PEM files.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertFiles {
    /// The chain, leaf first (`SIGILLR_TLS_CERT_FILE` or `SIGILLR_CERT_ORIGIN_TLS_CERT_FILE`).
    pub cert_file: PathBuf,
    /// The private key (`SIGILLR_TLS_KEY_FILE` or `SIGILLR_CERT_ORIGIN_TLS_KEY_FILE`).
    pub key_file: PathBuf,
}

/// What the listener needs, from configuration (FEAT-022's loader).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsSettings {
    /// The host of `SIGILLR_PUBLIC_ORIGIN`.
    pub public_host: String,
    /// The host of `SIGILLR_CERT_ORIGIN`; `None` is single-host development mode.
    pub cert_host: Option<String>,
    /// The public host's server certificate.
    pub public_cert: CertFiles,
    /// The certificate host's own server certificate; required when `cert_host` is set.
    pub cert_host_cert: Option<CertFiles>,
    /// Never ask for a client certificate, even in single-host mode: a mirror (FTR-002) logs no
    /// one in.
    pub public_only: bool,
}

/// Why the listener could not be built or a certificate not loaded.
#[derive(Debug, thiserror::Error)]
pub enum TlsError {
    /// A certificate or key file could not be read.
    #[error("cannot read {path}: {source}")]
    Read {
        /// The file.
        path: PathBuf,
        /// The cause.
        source: std::io::Error,
    },
    /// A file holds no usable PEM certificate or key.
    #[error("{path} holds no usable PEM {what}")]
    Pem {
        /// The file.
        path: PathBuf,
        /// `certificate` or `private key`.
        what: &'static str,
    },
    /// `cert_host` is set without its own server certificate.
    #[error("SIGILLR_CERT_ORIGIN is set without SIGILLR_CERT_ORIGIN_TLS_CERT_FILE and _KEY_FILE")]
    MissingCertHostCert,
    /// rustls refused the key or the configuration.
    #[error("TLS configuration: {0}")]
    Rustls(#[from] rustls::Error),
}

/// Picks the host role for a ClientHello's SNI. Unknown or absent SNI gets the public role;
/// without a certificate host (single-host mode) every connection is a certificate connection.
pub fn select_role(sni: Option<&str>, cert_host: Option<&str>) -> HostRole {
    match cert_host {
        None => HostRole::Certificate,
        Some(cert) if sni.is_some_and(|s| s.eq_ignore_ascii_case(cert)) => HostRole::Certificate,
        Some(_) => HostRole::Public,
    }
}

/// The client-certificate verifier of the certificate host.
///
/// Asks for a certificate without making it mandatory (a missing one gets an explanatory page,
/// not a TLS alert), names no root hints (a list would make browsers hide every self-signed
/// certificate), and accepts any leaf that parses as X.509 v3: validity, issuer and binding are
/// the login check's, so each refusal gets its own page. The handshake signature, the proof of
/// possession, is always verified by the crypto provider.
pub struct OptionalClientCert {
    algs: WebPkiSupportedAlgorithms,
}

impl OptionalClientCert {
    /// A verifier using the provider's signature algorithms.
    pub fn new() -> Self {
        Self {
            algs: crypto::webpki_algorithms(),
        }
    }
}

impl Default for OptionalClientCert {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for OptionalClientCert {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("OptionalClientCert")
    }
}

impl ClientCertVerifier for OptionalClientCert {
    fn offer_client_auth(&self) -> bool {
        true
    }

    fn client_auth_mandatory(&self) -> bool {
        false
    }

    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, rustls::Error> {
        if sigillr_pki::is_x509_v3(end_entity.as_ref()) {
            Ok(ClientCertVerified::assertion())
        } else {
            Err(rustls::Error::InvalidCertificate(
                CertificateError::BadEncoding,
            ))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.algs)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.algs)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algs.supported_schemes()
    }
}

/// A server certificate that is reloaded when its files' content changes (DEF-013: a copy can
/// keep the source's modification time, so times are not compared).
pub struct ReloadingCert {
    paths: CertFiles,
    provider: Arc<CryptoProvider>,
    current: RwLock<Arc<CertifiedKey>>,
    /// SHA-256 over the certificate file's bytes, a zero byte and the key file's bytes, as last
    /// seen; `None` when either file could not be read.
    seen: Mutex<Option<[u8; 32]>>,
}

impl ReloadingCert {
    /// Loads the certificate now; an error here stops the start.
    pub fn load(paths: CertFiles, provider: Arc<CryptoProvider>) -> Result<Self, TlsError> {
        let files = read_files(&paths)?;
        let key = certified_key_from(&paths, &files, &provider)?;
        Ok(Self {
            paths,
            provider,
            current: RwLock::new(Arc::new(key)),
            seen: Mutex::new(Some(files.digest())),
        })
    }

    /// Reloads when either file's content changed. `Ok(true)` when a new certificate is in use.
    /// On an error the previous certificate stays in use, and the new content is recorded, so
    /// a broken file is reported once and not on every tick.
    pub fn reload_if_changed(&self) -> Result<bool, TlsError> {
        let files = read_files(&self.paths);
        let now = files.as_ref().ok().map(CertFileBytes::digest);
        let mut seen = self.seen.lock().unwrap_or_else(|e| e.into_inner());
        if *seen == now {
            return Ok(false);
        }
        *seen = now;
        let key = certified_key_from(&self.paths, &files?, &self.provider)?;
        *self.current.write().unwrap_or_else(|e| e.into_inner()) = Arc::new(key);
        Ok(true)
    }

    /// The certificate in use.
    pub fn current(&self) -> Arc<CertifiedKey> {
        self.current
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }
}

impl fmt::Debug for ReloadingCert {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReloadingCert")
            .field("paths", &self.paths)
            .finish_non_exhaustive()
    }
}

impl ResolvesServerCert for ReloadingCert {
    fn resolve(&self, _hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(self.current())
    }
}

/// The bytes of a certificate file and its key file; the key's are wiped when dropped.
struct CertFileBytes {
    cert: Vec<u8>,
    key: Zeroizing<Vec<u8>>,
}

impl CertFileBytes {
    /// SHA-256 over the certificate's bytes, a zero byte and the key's bytes.
    fn digest(&self) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(&self.cert);
        h.update([0u8]);
        h.update(self.key.as_slice());
        h.finalize().into()
    }
}

/// Reads both files of `paths`.
fn read_files(paths: &CertFiles) -> Result<CertFileBytes, TlsError> {
    let read = |path: &Path| {
        std::fs::read(path).map_err(|source| TlsError::Read {
            path: path.to_owned(),
            source,
        })
    };
    let cert = read(&paths.cert_file)?;
    let key = Zeroizing::new(read(&paths.key_file)?);
    Ok(CertFileBytes { cert, key })
}

/// The certified key parsed from the bytes `files` read from `paths`.
fn certified_key_from(
    paths: &CertFiles,
    files: &CertFileBytes,
    provider: &CryptoProvider,
) -> Result<CertifiedKey, TlsError> {
    let cert_pem = &files.cert;
    let chain: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(cert_pem)
        .collect::<Result<_, _>>()
        .map_err(|_| TlsError::Pem {
            path: paths.cert_file.clone(),
            what: "certificate",
        })?;
    if chain.is_empty() {
        return Err(TlsError::Pem {
            path: paths.cert_file.clone(),
            what: "certificate",
        });
    }
    let key = PrivateKeyDer::from_pem_slice(files.key.as_slice()).map_err(|_| TlsError::Pem {
        path: paths.key_file.clone(),
        what: "private key",
    })?;
    Ok(CertifiedKey::from_der(chain, key, provider)?)
}

/// One server configuration and the certificate it serves.
#[derive(Debug, Clone)]
struct HostConfig {
    config: Arc<ServerConfig>,
    cert: Arc<ReloadingCert>,
}

fn host_config(
    paths: &CertFiles,
    request_cert: bool,
    provider: &Arc<CryptoProvider>,
) -> Result<HostConfig, TlsError> {
    let cert = Arc::new(ReloadingCert::load(paths.clone(), provider.clone())?);
    let builder = ServerConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])?;
    let builder = if request_cert {
        builder.with_client_cert_verifier(Arc::new(OptionalClientCert::new()))
    } else {
        builder.with_no_client_auth()
    };
    let mut config = builder.with_cert_resolver(cert.clone());
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(HostConfig {
        config: Arc::new(config),
        cert,
    })
}

/// The TLS side of the one port: picks the server configuration by SNI and ends TLS.
#[derive(Debug, Clone)]
pub struct TlsListener {
    public_host: String,
    public: HostConfig,
    cert_host: Option<(String, HostConfig)>,
}

impl TlsListener {
    /// Builds both configurations and loads both server certificates.
    pub fn new(settings: &TlsSettings) -> Result<Self, TlsError> {
        let provider = provider::provider();
        let single_host = settings.cert_host.is_none();
        let public = host_config(
            &settings.public_cert,
            single_host && !settings.public_only,
            &provider,
        )?;
        let cert_host = match (&settings.cert_host, &settings.cert_host_cert) {
            (Some(host), Some(files)) => Some((host.clone(), host_config(files, true, &provider)?)),
            (Some(_), None) => return Err(TlsError::MissingCertHostCert),
            (None, _) => None,
        };
        Ok(Self {
            public_host: settings.public_host.clone(),
            public,
            cert_host,
        })
    }

    /// Reloads any server certificate whose files changed. Errors are logged and the old
    /// certificate stays in use.
    pub fn reload_certificates(&self) {
        let hosts = std::iter::once(&self.public).chain(self.cert_host.iter().map(|(_, h)| h));
        for host in hosts {
            match host.cert.reload_if_changed() {
                Ok(true) => tracing::info!(paths = ?host.cert.paths, "server certificate reloaded"),
                Ok(false) => {}
                Err(e) => {
                    tracing::warn!(error = %e, "server certificate not reloaded; the old one stays")
                }
            }
        }
    }

    /// Runs [`Self::reload_certificates`] every [`RELOAD_EVERY`] until the task is aborted.
    pub fn spawn_reload(self: &Arc<Self>) -> tokio::task::JoinHandle<()> {
        let this = self.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(RELOAD_EVERY);
            tick.tick().await;
            loop {
                tick.tick().await;
                this.reload_certificates();
            }
        })
    }

    /// True in single-host mode, where one configuration asks every client for a certificate.
    pub fn single_host(&self) -> bool {
        self.cert_host.is_none()
    }

    /// The host requests on a `role` connection must name; `None` in single-host mode.
    pub fn expected_host(&self, role: HostRole) -> Option<&str> {
        match (&self.cert_host, role) {
            (None, _) => None,
            (Some((name, _)), HostRole::Certificate) => Some(name),
            (Some(_), HostRole::Public) => Some(&self.public_host),
        }
    }

    /// Reads the ClientHello, picks the configuration by SNI, and finishes the handshake.
    pub async fn accept(
        &self,
        tcp: TcpStream,
    ) -> std::io::Result<(TlsStream<TcpStream>, ConnInfo)> {
        let start = LazyConfigAcceptor::new(Acceptor::default(), tcp).await?;
        let sni = start.client_hello().server_name().map(str::to_owned);
        let cert_name = self.cert_host.as_ref().map(|(h, _)| h.as_str());
        let role = select_role(sni.as_deref(), cert_name);
        let config = match (role, &self.cert_host) {
            (HostRole::Certificate, Some((_, c))) => c.config.clone(),
            _ => self.public.config.clone(),
        };
        let stream = start.into_stream(config).await?;
        let chain = stream
            .get_ref()
            .1
            .peer_certificates()
            .and_then(PresentedChain::from_peer_certificates)
            .map(Arc::new);
        Ok((stream, ConnInfo { role, sni, chain }))
    }
}

/// The router as a hyper service that gives every request `info` and the peer's address
/// ([`ClientAddr`](sigillr_api::ratelimit::ClientAddr), FEAT-048) as extensions.
fn connection_service(
    info: ConnInfo,
    peer: std::net::IpAddr,
    router: Router,
) -> TowerToHyperService<
    impl tower::Service<
        http::Request<Incoming>,
        Response = axum::response::Response,
        Error = std::convert::Infallible,
        Future = impl Send,
    > + Clone,
> {
    TowerToHyperService::new(router.map_request(move |mut req: http::Request<Incoming>| {
        req.extensions_mut().insert(info.clone());
        req.extensions_mut()
            .insert(sigillr_api::ratelimit::ClientAddr(peer));
        req
    }))
}

/// How long in-flight requests get after shutdown starts (`SIGILLR_SHUTDOWN_GRACE`'s default).
pub const SHUTDOWN_GRACE: Duration = Duration::from_secs(25);

/// Serves the one port: the public router on public connections, the certificate-host router on
/// certificate connections (in single-host mode, the certificate-host router with the public one
/// as its fallback). Each router answers 421 to a request for the other host. Returns when
/// `shutdown` completes and in-flight requests have had [`SHUTDOWN_GRACE`].
pub async fn serve(
    listener: TcpListener,
    tls: TlsSettings,
    public: Router,
    cert_host: Router,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> std::io::Result<()> {
    serve_with_grace(listener, tls, public, cert_host, shutdown, SHUTDOWN_GRACE).await
}

/// [`serve`] with a configured shutdown grace.
pub async fn serve_with_grace(
    listener: TcpListener,
    tls: TlsSettings,
    public: Router,
    cert_host: Router,
    shutdown: impl Future<Output = ()> + Send + 'static,
    grace: Duration,
) -> std::io::Result<()> {
    let tls = Arc::new(TlsListener::new(&tls).map_err(std::io::Error::other)?);
    let guarded = |router: Router, role| match tls.expected_host(role) {
        Some(host) => router.layer(axum::middleware::from_fn_with_state(
            ExpectedHost(host.into()),
            host_guard,
        )),
        None => router,
    };
    let (public, cert_host) = if tls.single_host() {
        let one = cert_host.fallback_service(public);
        (one.clone(), one)
    } else {
        (
            guarded(public, HostRole::Public),
            guarded(cert_host, HostRole::Certificate),
        )
    };
    let graceful = GracefulShutdown::new();
    let reload = tls.spawn_reload();
    tokio::pin!(shutdown);
    loop {
        tokio::select! {
            () = &mut shutdown => break,
            accepted = listener.accept() => {
                let (tcp, peer) = match accepted {
                    Ok(a) => a,
                    Err(e) => {
                        tracing::warn!(error = %e, "accept failed");
                        continue;
                    }
                };
                // each response goes out at once: with Nagle on, a body written after its
                // headers waits for the client's delayed ACK, about 40 ms a request, which a
                // sync's thousands of small GETs pay in full
                let _ = tcp.set_nodelay(true);
                let tls = tls.clone();
                let (public, cert_host) = (public.clone(), cert_host.clone());
                let watcher = graceful.watcher();
                tokio::spawn(async move {
                    let (stream, info) =
                        match tokio::time::timeout(HANDSHAKE_TIMEOUT, tls.accept(tcp)).await {
                            Ok(Ok(s)) => s,
                            Ok(Err(e)) => {
                                tracing::debug!(error = %e, %peer, "TLS handshake failed");
                                return;
                            }
                            Err(_) => {
                                tracing::debug!(%peer, "TLS handshake timed out");
                                return;
                            }
                        };
                    let router = match info.role {
                        HostRole::Public => public,
                        HostRole::Certificate => cert_host,
                    };
                    let builder = auto::Builder::new(TokioExecutor::new());
                    let conn = builder.serve_connection_with_upgrades(
                        TokioIo::new(stream),
                        connection_service(info, peer.ip(), router),
                    );
                    if let Err(e) = watcher.watch(conn.into_owned()).await {
                        tracing::debug!(error = %e, "connection ended with an error");
                    }
                });
            }
        }
    }
    drop(listener);
    reload.abort();
    if tokio::time::timeout(grace, graceful.shutdown())
        .await
        .is_err()
    {
        tracing::warn!(?grace, "shutdown grace elapsed with connections still open");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture(name: &str) -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../sigillr/tests/all/fixtures/pki")
            .join(name)
    }

    fn paths(name: &str) -> CertFiles {
        CertFiles {
            cert_file: fixture(&format!("{name}.chain.pem")),
            key_file: fixture(&format!("{name}.test-key.pem")),
        }
    }

    #[test]
    fn verifier_sends_no_root_hints() {
        let v = OptionalClientCert::new();
        assert!(v.root_hint_subjects().is_empty());
        assert!(v.offer_client_auth());
        assert!(!v.client_auth_mandatory());
        assert!(!v.supported_verify_schemes().is_empty());
    }

    #[test]
    fn select_role_splits_by_sni() {
        let cert = Some("login.sigillr.test");
        assert_eq!(
            select_role(Some("login.sigillr.test"), cert),
            HostRole::Certificate
        );
        assert_eq!(
            select_role(Some("LOGIN.sigillr.test"), cert),
            HostRole::Certificate
        );
        assert_eq!(select_role(Some("sigillr.test"), cert), HostRole::Public);
        assert_eq!(select_role(Some("other.test"), cert), HostRole::Public);
        assert_eq!(select_role(None, cert), HostRole::Public);
        assert_eq!(
            select_role(Some("sigillr.test"), None),
            HostRole::Certificate
        );
    }

    #[test]
    fn verifier_accepts_any_v3_leaf_and_refuses_junk() {
        let v = OptionalClientCert::new();
        let s1 = CertificateDer::from_pem_file(fixture("s1.cert.pem")).unwrap();
        assert!(v.verify_client_cert(&s1, &[], UnixTime::now()).is_ok());
        let junk = CertificateDer::from(vec![0x30, 0x00]);
        assert!(v.verify_client_cert(&junk, &[], UnixTime::now()).is_err());
    }

    #[test]
    fn server_certificate_reloads_when_files_change() {
        let dir = tempfile::tempdir().unwrap();
        let p = CertFiles {
            cert_file: dir.path().join("tls.crt"),
            key_file: dir.path().join("tls.key"),
        };
        std::fs::copy(fixture("server_public.chain.pem"), &p.cert_file).unwrap();
        std::fs::copy(fixture("server_public.test-key.pem"), &p.key_file).unwrap();
        let cert = ReloadingCert::load(p.clone(), provider::provider()).unwrap();
        assert!(!cert.reload_if_changed().unwrap());
        let before = cert.current().cert[0].clone();

        std::fs::copy(fixture("server_login.chain.pem"), &p.cert_file).unwrap();
        std::fs::copy(fixture("server_login.test-key.pem"), &p.key_file).unwrap();
        assert!(cert.reload_if_changed().unwrap());
        assert_ne!(cert.current().cert[0], before);

        // A broken file keeps the old certificate, and is reported once, not on every tick.
        std::fs::write(&p.key_file, b"not a key").unwrap();
        assert!(cert.reload_if_changed().is_err());
        assert_ne!(cert.current().cert[0], before);
        assert!(!cert.reload_if_changed().unwrap());
        assert_ne!(cert.current().cert[0], before);
    }

    /// DEF-013 R-3: a copy that keeps the source's modification time (Windows' file copy,
    /// `cp -p`) still brings the new certificate in.
    #[test]
    fn certificate_reloads_when_content_changes_and_time_does_not() {
        let dir = tempfile::tempdir().unwrap();
        let p = CertFiles {
            cert_file: dir.path().join("tls.crt"),
            key_file: dir.path().join("tls.key"),
        };
        std::fs::copy(fixture("server_public.chain.pem"), &p.cert_file).unwrap();
        std::fs::copy(fixture("server_public.test-key.pem"), &p.key_file).unwrap();
        let modified = |path: &Path| std::fs::metadata(path).unwrap().modified().unwrap();
        let (cert_time, key_time) = (modified(&p.cert_file), modified(&p.key_file));
        let cert = ReloadingCert::load(p.clone(), provider::provider()).unwrap();
        let before = cert.current().cert[0].clone();

        std::fs::copy(fixture("server_login.chain.pem"), &p.cert_file).unwrap();
        std::fs::copy(fixture("server_login.test-key.pem"), &p.key_file).unwrap();
        for (path, time) in [(&p.cert_file, cert_time), (&p.key_file, key_time)] {
            std::fs::File::options()
                .write(true)
                .open(path)
                .unwrap()
                .set_modified(time)
                .unwrap();
        }
        assert_eq!(modified(&p.cert_file), cert_time);
        assert_eq!(modified(&p.key_file), key_time);
        assert!(cert.reload_if_changed().unwrap());
        assert_ne!(cert.current().cert[0], before);
    }

    async fn handshake(
        tls: Arc<TlsListener>,
        sni: &'static str,
        identity: Option<&str>,
    ) -> ConnInfo {
        use rustls::pki_types::ServerName;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            tls.accept(tcp).await.unwrap().1
        });
        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(CertificateDer::from_pem_file(fixture("root.cert.pem")).unwrap())
            .unwrap();
        let builder = rustls::ClientConfig::builder_with_provider(provider::provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots);
        let config = match identity {
            Some(name) => builder
                .with_client_auth_cert(
                    vec![
                        CertificateDer::from_pem_file(fixture(&format!("{name}.cert.pem")))
                            .unwrap(),
                    ],
                    PrivateKeyDer::from_pem_file(fixture(&format!("{name}.test-key.pem"))).unwrap(),
                )
                .unwrap(),
            None => builder.with_no_client_auth(),
        };
        let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
        let tcp = TcpStream::connect(addr).await.unwrap();
        let _client = connector
            .connect(ServerName::try_from(sni).unwrap(), tcp)
            .await
            .unwrap();
        server.await.unwrap()
    }

    #[tokio::test]
    async fn sni_picks_the_host_and_only_the_cert_host_asks_for_a_certificate() {
        let tls = Arc::new(
            TlsListener::new(&TlsSettings {
                public_host: "sigillr.test".into(),
                cert_host: Some("login.sigillr.test".into()),
                public_cert: paths("server_public"),
                cert_host_cert: Some(paths("server_login")),
                public_only: false,
            })
            .unwrap(),
        );

        let login = handshake(tls.clone(), "login.sigillr.test", Some("s1")).await;
        assert_eq!(login.role, HostRole::Certificate);
        assert_eq!(login.sni.as_deref(), Some("login.sigillr.test"));
        assert_eq!(tls.expected_host(login.role), Some("login.sigillr.test"));
        let chain = login
            .chain
            .expect("the certificate host receives the client certificate");
        assert_eq!(
            chain.leaf,
            CertificateDer::from_pem_file(fixture("s1.cert.pem")).unwrap()
        );

        let none = handshake(tls.clone(), "login.sigillr.test", None).await;
        assert_eq!(none.role, HostRole::Certificate);
        assert!(
            none.chain.is_none(),
            "a missing certificate is not a TLS failure"
        );

        let public = handshake(tls.clone(), "sigillr.test", Some("s1")).await;
        assert_eq!(public.role, HostRole::Public);
        assert_eq!(public.sni.as_deref(), Some("sigillr.test"));
        assert!(
            public.chain.is_none(),
            "the public host never asks for a certificate"
        );
        assert_eq!(tls.expected_host(HostRole::Public), Some("sigillr.test"));
    }

    /// FTR-002 R-4: a public-only listener in single-host mode (a mirror) does not ask for a
    /// client certificate: one offered is never received.
    #[tokio::test]
    async fn public_only_listener_does_not_request_client_certificate() {
        let tls = Arc::new(
            TlsListener::new(&TlsSettings {
                public_host: String::new(),
                cert_host: None,
                public_cert: paths("server_public"),
                cert_host_cert: None,
                public_only: true,
            })
            .unwrap(),
        );
        let conn = handshake(tls, "sigillr.test", Some("s1")).await;
        assert!(
            conn.chain.is_none(),
            "a public-only listener never asks for a certificate"
        );
    }
}
