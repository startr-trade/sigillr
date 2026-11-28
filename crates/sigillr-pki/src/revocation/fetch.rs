//! Reaching OCSP responders and CRL distribution points.
//!
//! [`HttpFetch`] is the real one: `http` and `https` only, no redirects, a per-request timeout,
//! capped bodies, and [`GuardedResolver`], which refuses internal addresses unless the instance
//! allows them. [`FixtureFetch`] (feature `test-support`) serves fixture files in-process.

use std::error::Error as StdError;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use url::{Host, Url};

use super::{NoAnswer, RevocationConfig};

/// Why a fetch gave no body.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum FetchError {
    /// Not http or https, a redirect, or an address the guard refuses.
    #[error("the responder address is refused")]
    Refused,
    /// No connection, or an answer other than 200.
    #[error("the responder could not be reached")]
    Unreachable,
    /// No answer in time.
    #[error("the responder did not answer in time")]
    Timeout,
    /// The body is over the cap.
    #[error("the response is larger than allowed")]
    TooLarge,
}

impl FetchError {
    /// The cause recorded in a check's [`super::Attempt`].
    pub fn no_answer(&self) -> NoAnswer {
        match self {
            FetchError::Refused => NoAnswer::Refused,
            FetchError::Unreachable => NoAnswer::Unreachable,
            FetchError::Timeout => NoAnswer::Timeout,
            FetchError::TooLarge => NoAnswer::TooLarge,
        }
    }
}

/// Where OCSP responses and CRLs come from.
#[async_trait]
pub trait Fetch: Send + Sync {
    /// POSTs a DER OCSPRequest (`application/ocsp-request`) and returns the response body.
    async fn post_ocsp(&self, url: &Url, body: Vec<u8>) -> Result<Vec<u8>, FetchError>;
    /// GETs a CRL and returns its body.
    async fn get_crl(&self, url: &Url) -> Result<Vec<u8>, FetchError>;
}

/// Whether `ip` is an address a CA URL may reach without `allow_private`: not loopback, private
/// (RFC 1918, shared 100.64/10), link-local, unique-local, unspecified, broadcast or multicast,
/// also inside an IPv4-mapped IPv6 address.
pub fn is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_public_v4(v4),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => is_public_v4(v4),
            None => is_public_v6(v6),
        },
    }
}

fn is_public_v4(ip: Ipv4Addr) -> bool {
    let [a, b, ..] = ip.octets();
    let shared = a == 100 && (64..128).contains(&b);
    !(ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_unspecified()
        || ip.is_broadcast()
        || ip.is_multicast()
        || shared
        || a == 0)
}

fn is_public_v6(ip: Ipv6Addr) -> bool {
    let first = ip.segments()[0];
    let unique_local = first & 0xfe00 == 0xfc00;
    let link_local = first & 0xffc0 == 0xfe80;
    !(ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() || unique_local || link_local)
}

/// The error a refused address resolves to, so [`HttpFetch`] can tell it from a failed lookup.
#[derive(Debug)]
struct AddressRefused;

impl fmt::Display for AddressRefused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("every address of the host is refused by the address guard")
    }
}

impl StdError for AddressRefused {}

/// A DNS resolver that drops loopback, private, link-local, unique-local and unspecified
/// addresses unless `allow_private`. FEAT-028's logout delivery reuses it.
#[derive(Debug, Clone, Copy)]
pub struct GuardedResolver {
    allow_private: bool,
}

impl GuardedResolver {
    /// A resolver that refuses internal addresses unless `allow_private`.
    pub fn new(allow_private: bool) -> Self {
        GuardedResolver { allow_private }
    }

    /// Whether `ip` may be reached.
    pub fn allows(&self, ip: IpAddr) -> bool {
        self.allow_private || is_public(ip)
    }

    /// Whether the host of `url` may be reached without a lookup: `Some(false)` for a refused
    /// address literal, `Some(true)` for an allowed one, `None` for a name (decided at resolve).
    pub fn allows_literal(&self, url: &Url) -> Option<bool> {
        match url.host()? {
            Host::Ipv4(v4) => Some(self.allows(IpAddr::V4(v4))),
            Host::Ipv6(v6) => Some(self.allows(IpAddr::V6(v6))),
            Host::Domain(_) => None,
        }
    }
}

impl Resolve for GuardedResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let guard = *self;
        Box::pin(async move {
            let found = tokio::net::lookup_host((name.as_str(), 0)).await?;
            let allowed: Vec<SocketAddr> = found.filter(|a| guard.allows(a.ip())).collect();
            if allowed.is_empty() {
                return Err(Box::new(AddressRefused) as Box<dyn StdError + Send + Sync>);
            }
            Ok(Box::new(allowed.into_iter()) as Addrs)
        })
    }
}

/// The real fetcher: reqwest over rustls with sigillr's provider.
#[derive(Debug, Clone)]
pub struct HttpFetch {
    client: reqwest::Client,
    guard: GuardedResolver,
    fetch_timeout: Duration,
    ocsp_max_bytes: usize,
    crl_max_bytes: usize,
}

/// Why an [`HttpFetch`] could not be built.
#[derive(Debug, thiserror::Error)]
#[error("the revocation HTTP client could not be built: {0}")]
pub struct HttpFetchError(String);

impl HttpFetch {
    /// A fetcher with `cfg`'s timeouts, caps and address rule. HTTPS responders are checked
    /// against the system's root certificates.
    pub fn new(cfg: &RevocationConfig) -> Result<Self, HttpFetchError> {
        let mut roots = rustls::RootCertStore::empty();
        let native = rustls_native_certs::load_native_certs();
        for e in &native.errors {
            tracing::warn!(error = %e, "a system root certificate could not be loaded");
        }
        let (added, _ignored) = roots.add_parsable_certificates(native.certs);
        if added == 0 {
            tracing::warn!("no system root certificates: https revocation sources will fail");
        }
        let tls = rustls::ClientConfig::builder_with_provider(crate::provider::provider())
            .with_safe_default_protocol_versions()
            .map_err(|e| HttpFetchError(e.to_string()))?
            .with_root_certificates(roots)
            .with_no_client_auth();
        let guard = GuardedResolver::new(cfg.allow_private_addresses);
        let client = reqwest::Client::builder()
            .use_preconfigured_tls(tls)
            .https_only(false)
            .redirect(reqwest::redirect::Policy::none())
            .dns_resolver(Arc::new(guard))
            .no_proxy()
            .connect_timeout(cfg.fetch_timeout)
            .timeout(cfg.fetch_timeout)
            .build()
            .map_err(|e| HttpFetchError(e.to_string()))?;
        Ok(HttpFetch {
            client,
            guard,
            fetch_timeout: cfg.fetch_timeout,
            ocsp_max_bytes: cfg.ocsp_max_bytes,
            crl_max_bytes: cfg.crl_max_bytes,
        })
    }

    /// The URL checks made before any request: the scheme, then an address literal's guard.
    fn admit(&self, url: &Url) -> Result<(), FetchError> {
        if !matches!(url.scheme(), "http" | "https") {
            return Err(FetchError::Refused);
        }
        if self.guard.allows_literal(url) == Some(false) {
            return Err(FetchError::Refused);
        }
        Ok(())
    }

    async fn send(&self, req: reqwest::RequestBuilder, cap: usize) -> Result<Vec<u8>, FetchError> {
        let resp = req
            .timeout(self.fetch_timeout)
            .send()
            .await
            .map_err(classify)?;
        if resp.status().is_redirection() {
            return Err(FetchError::Refused);
        }
        if resp.status() != reqwest::StatusCode::OK {
            return Err(FetchError::Unreachable);
        }
        read_capped(resp, cap).await
    }
}

async fn read_capped(mut resp: reqwest::Response, cap: usize) -> Result<Vec<u8>, FetchError> {
    if resp
        .content_length()
        .is_some_and(|n| n > u64::try_from(cap).unwrap_or(u64::MAX))
    {
        return Err(FetchError::TooLarge);
    }
    let mut body = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(classify)? {
        if body.len() + chunk.len() > cap {
            return Err(FetchError::TooLarge);
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

fn classify(e: reqwest::Error) -> FetchError {
    if e.is_timeout() {
        return FetchError::Timeout;
    }
    let mut source = e.source();
    while let Some(s) = source {
        if s.is::<AddressRefused>() {
            return FetchError::Refused;
        }
        source = s.source();
    }
    FetchError::Unreachable
}

#[async_trait]
impl Fetch for HttpFetch {
    async fn post_ocsp(&self, url: &Url, body: Vec<u8>) -> Result<Vec<u8>, FetchError> {
        self.admit(url)?;
        let req = self
            .client
            .post(url.clone())
            .header(reqwest::header::CONTENT_TYPE, "application/ocsp-request")
            .body(body);
        let out = self.send(req, self.ocsp_max_bytes).await;
        log_failure(url, "ocsp", &out);
        out
    }

    async fn get_crl(&self, url: &Url) -> Result<Vec<u8>, FetchError> {
        self.admit(url)?;
        let out = self
            .send(self.client.get(url.clone()), self.crl_max_bytes)
            .await;
        log_failure(url, "crl", &out);
        out
    }
}

/// Fetch errors are logged with the responder host only.
fn log_failure(url: &Url, source: &str, out: &Result<Vec<u8>, FetchError>) {
    if let Err(e) = out {
        tracing::info!(source, host = url.host_str().unwrap_or(""), error = %e, "revocation fetch failed");
    }
}

#[cfg(any(test, feature = "test-support"))]
pub use fixture::{FetchCall, FetchKind, FixtureFetch};

#[cfg(any(test, feature = "test-support"))]
mod fixture {
    use std::collections::{HashMap, HashSet};
    use std::path::Path;
    use std::sync::Mutex;

    use super::*;

    /// Which kind of fetch a [`FetchCall`] was.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum FetchKind {
        /// An OCSP POST.
        Ocsp,
        /// A CRL GET.
        Crl,
    }

    /// One fetch [`FixtureFetch`] was asked for, in order.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct FetchCall {
        /// OCSP or CRL.
        pub kind: FetchKind,
        /// The URL asked for.
        pub url: Url,
    }

    /// Serves fixture bodies by host and path, in-process: never the network. It records each
    /// call in order and can be told a host is down.
    #[derive(Debug, Default)]
    pub struct FixtureFetch {
        routes: Mutex<HashMap<String, Vec<u8>>>,
        down: Mutex<HashSet<String>>,
        calls: Mutex<Vec<FetchCall>>,
    }

    fn key(url: &Url) -> String {
        format!("{}{}", url.host_str().unwrap_or(""), url.path())
    }

    fn serial_key(url: &Url, serial: &[u8]) -> String {
        format!("{}#{}", key(url), sigillr_model::id::to_hex(serial))
    }

    fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
        m.lock().unwrap_or_else(|e| e.into_inner())
    }

    impl FixtureFetch {
        /// A fetcher that serves nothing yet.
        pub fn new() -> Arc<FixtureFetch> {
            Arc::new(FixtureFetch::default())
        }

        /// Serves `body` at `url` (host and path; the scheme and query are ignored), replacing
        /// what was served there.
        pub fn serve(&self, url: &str, body: Vec<u8>) {
            let url = Url::parse(url).expect("fixture URL");
            lock(&self.routes).insert(key(&url), body);
        }

        /// Serves `body` at `url` only to OCSP requests for `serial`, ahead of what [`Self::serve`]
        /// put there (one responder URL answering for several certificates).
        pub fn serve_ocsp_for(&self, url: &str, serial: &[u8], body: Vec<u8>) {
            let url = Url::parse(url).expect("fixture URL");
            lock(&self.routes).insert(serial_key(&url, serial), body);
        }

        /// Stops serving `url` to OCSP requests for `serial`.
        pub fn unserve_ocsp_for(&self, url: &str, serial: &[u8]) {
            let url = Url::parse(url).expect("fixture URL");
            lock(&self.routes).remove(&serial_key(&url, serial));
        }

        /// Serves the file at `path`.
        pub fn serve_file(&self, url: &str, path: &Path) {
            self.serve(url, std::fs::read(path).expect("fixture file"));
        }

        /// Stops serving `url`: it then answers [`FetchError::Unreachable`].
        pub fn unserve(&self, url: &str) {
            let url = Url::parse(url).expect("fixture URL");
            lock(&self.routes).remove(&key(&url));
        }

        /// Marks `host` down (every fetch from it is [`FetchError::Unreachable`]) or up again.
        pub fn set_down(&self, host: &str, down: bool) {
            let mut set = lock(&self.down);
            if down {
                set.insert(host.to_owned());
            } else {
                set.remove(host);
            }
        }

        /// Every call so far, in order.
        pub fn calls(&self) -> Vec<FetchCall> {
            lock(&self.calls).clone()
        }

        /// The kinds of every call so far, in order (`[Ocsp, Crl]`).
        pub fn kinds(&self) -> Vec<FetchKind> {
            lock(&self.calls).iter().map(|c| c.kind).collect()
        }

        /// Forgets the calls so far.
        pub fn clear_calls(&self) {
            lock(&self.calls).clear();
        }

        fn answer(
            &self,
            kind: FetchKind,
            url: &Url,
            serial: Option<Vec<u8>>,
        ) -> Result<Vec<u8>, FetchError> {
            lock(&self.calls).push(FetchCall {
                kind,
                url: url.clone(),
            });
            if lock(&self.down).contains(url.host_str().unwrap_or("")) {
                return Err(FetchError::Unreachable);
            }
            let routes = lock(&self.routes);
            serial
                .and_then(|s| routes.get(&serial_key(url, &s)))
                .or_else(|| routes.get(&key(url)))
                .cloned()
                .ok_or(FetchError::Unreachable)
        }
    }

    #[async_trait]
    impl Fetch for FixtureFetch {
        async fn post_ocsp(&self, url: &Url, body: Vec<u8>) -> Result<Vec<u8>, FetchError> {
            let serial = crate::revocation::ocsp::request_serial(&body);
            self.answer(FetchKind::Ocsp, url, serial)
        }

        async fn get_crl(&self, url: &Url) -> Result<Vec<u8>, FetchError> {
            self.answer(FetchKind::Crl, url, None)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn address_guard_refuses_internal_addresses_unless_allowed() {
        let guard = GuardedResolver::new(false);
        for ip in [
            "127.0.0.1",
            "10.1.2.3",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.0.1",
            "0.0.0.0",
            "::1",
            "::",
            "fc00::1",
            "fd12::1",
            "fe80::1",
            "::ffff:127.0.0.1",
            "::ffff:10.0.0.1",
        ] {
            assert!(!guard.allows(ip.parse().unwrap()), "{ip} must be refused");
            assert!(GuardedResolver::new(true).allows(ip.parse().unwrap()));
        }
        for ip in ["93.184.216.34", "2606:2800:220:1::1", "::ffff:8.8.8.8"] {
            assert!(guard.allows(ip.parse().unwrap()), "{ip} must be allowed");
        }
    }

    #[tokio::test]
    async fn http_fetch_refuses_loopback_unless_allowed() {
        let fetch = HttpFetch::new(&RevocationConfig::default()).unwrap();
        let url = Url::parse("http://127.0.0.1:9/int.crl").unwrap();
        assert_eq!(fetch.get_crl(&url).await, Err(FetchError::Refused));
        let url = Url::parse("http://[::1]:9/").unwrap();
        assert_eq!(
            fetch.post_ocsp(&url, vec![]).await,
            Err(FetchError::Refused)
        );
        let ftp = Url::parse("ftp://crl.example/int.crl").unwrap();
        assert_eq!(fetch.get_crl(&ftp).await, Err(FetchError::Refused));
    }

    #[tokio::test]
    async fn guarded_resolver_refuses_a_name_that_resolves_to_loopback() {
        let r = GuardedResolver::new(false);
        let err = r
            .resolve("localhost".parse::<Name>().unwrap())
            .await
            .err()
            .expect("refused");
        assert!(err.is::<AddressRefused>());
        let ok = GuardedResolver::new(true)
            .resolve("localhost".parse::<Name>().unwrap())
            .await
            .expect("allowed");
        assert!(ok.into_iter().any(|a| a.ip().is_loopback()));
    }

    /// The cap and status handling, against a one-shot HTTP server on loopback (allowed here).
    #[tokio::test]
    async fn http_fetch_caps_bodies_and_follows_no_redirect() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let replies = [
                "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello",
                "HTTP/1.1 200 OK\r\nContent-Length: 100000\r\nConnection: close\r\n\r\n",
                "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:1/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                "HTTP/1.1 500 Oops\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            ];
            for reply in replies {
                let (mut s, _) = listener.accept().await.unwrap();
                let mut buf = [0u8; 4096];
                let _ = s.read(&mut buf).await;
                s.write_all(reply.as_bytes()).await.unwrap();
                let _ = s.shutdown().await;
            }
        });
        let cfg = RevocationConfig {
            allow_private_addresses: true,
            ..RevocationConfig::default()
        };
        let fetch = HttpFetch::new(&cfg).unwrap();
        let url = Url::parse(&format!("http://{addr}/int.crl")).unwrap();
        assert_eq!(fetch.get_crl(&url).await.unwrap(), b"hello");
        assert_eq!(
            fetch.post_ocsp(&url, vec![1]).await,
            Err(FetchError::TooLarge)
        );
        assert_eq!(fetch.get_crl(&url).await, Err(FetchError::Refused));
        assert_eq!(fetch.get_crl(&url).await, Err(FetchError::Unreachable));
    }

    #[tokio::test]
    async fn fixture_fetch_serves_records_and_goes_down() {
        let f = FixtureFetch::new();
        f.serve("http://crl.sigillr-test.invalid/int.crl", b"crl".to_vec());
        let crl = Url::parse("http://crl.sigillr-test.invalid/int.crl").unwrap();
        let ocsp = Url::parse("http://ocsp.sigillr-test.invalid/").unwrap();
        assert_eq!(f.get_crl(&crl).await.unwrap(), b"crl");
        assert_eq!(
            f.post_ocsp(&ocsp, vec![]).await,
            Err(FetchError::Unreachable)
        );
        f.set_down("crl.sigillr-test.invalid", true);
        assert_eq!(f.get_crl(&crl).await, Err(FetchError::Unreachable));
        assert_eq!(
            f.kinds(),
            vec![FetchKind::Crl, FetchKind::Ocsp, FetchKind::Crl]
        );
    }
}
