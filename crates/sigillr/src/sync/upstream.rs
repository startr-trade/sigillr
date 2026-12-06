//! The upstream client: git's dumb HTTP, read only, against the files an instance publishes at
//! `/registry.git` (FTR-008, Wire protocol).
//!
//! The client is the workspace's reqwest 0.12 over rustls with the graviola provider: no
//! redirects, no proxy, no cookie or credential, a connect timeout, and every request bounded by
//! what is left of the sync's deadline and byte budget. Remote paths are built only from
//! validated lowercase hex.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use rustls::pki_types::CertificateDer;
use rustls::pki_types::pem::PemObject as _;
use sigillr_model::CommitId;
use sigillr_store::clone::ObjectId;
use tokio::io::AsyncWriteExt as _;
use url::Url;

use super::{SyncError, SyncOptions};

/// One file under the clone address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RemotePath {
    /// `info/refs`.
    InfoRefs,
    /// `objects/info/packs`.
    InfoPacks,
    /// `objects/<2hex>/<38hex>`.
    Loose(ObjectId),
    /// `objects/pack/pack-<40hex>.idx`.
    PackIdx(String),
    /// `objects/pack/pack-<40hex>.pack`.
    Pack(String),
}

/// Whether `s` is 40 lowercase hex digits.
pub fn is_hex40(s: &str) -> bool {
    s.len() == 40 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Only the lowercase hex digits of `s`, at most 40: nothing else can reach a path.
fn hex_only(s: &str) -> String {
    s.chars()
        .filter(|c| matches!(c, '0'..='9' | 'a'..='f'))
        .take(40)
        .collect()
}

impl RemotePath {
    /// The path under the clone address, e.g. `objects/ab/cdef…`.
    ///
    /// A pack name is rendered from its lowercase hex digits only, so a name that is not 40 hex
    /// digits can never put `/`, `.` or anything else into a request; [`RemotePath::valid`]
    /// tells such a name apart, and [`Upstream`] refuses to request it.
    pub fn rel(&self) -> String {
        match self {
            RemotePath::InfoRefs => "info/refs".to_owned(),
            RemotePath::InfoPacks => "objects/info/packs".to_owned(),
            RemotePath::Loose(id) => {
                let hex = id.to_hex().to_string();
                format!("objects/{}/{}", &hex[..2], &hex[2..])
            }
            RemotePath::PackIdx(h) => format!("objects/pack/pack-{}.idx", hex_only(h)),
            RemotePath::Pack(h) => format!("objects/pack/pack-{}.pack", hex_only(h)),
        }
    }

    /// Whether every name in the path is validated hex.
    pub fn valid(&self) -> bool {
        match self {
            RemotePath::PackIdx(h) | RemotePath::Pack(h) => is_hex40(h),
            _ => true,
        }
    }
}

/// Why one request failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpstreamError {
    /// Nothing answered (before any HTTP response of this sync).
    NoAnswer(String),
    /// The upstream answered, then the transfer failed or hit a limit.
    Transfer(String),
    /// Local I/O.
    Local(String),
}

impl From<UpstreamError> for SyncError {
    fn from(e: UpstreamError) -> SyncError {
        match e {
            UpstreamError::NoAnswer(m) => SyncError::NoAnswer(m),
            UpstreamError::Transfer(m) => SyncError::Transfer(m),
            UpstreamError::Local(m) => SyncError::Local(m),
        }
    }
}

/// The scheme and userinfo rules for a clone address: `https`, or `http` only to a loopback
/// literal or `localhost`; no userinfo, query or fragment.
pub fn check_upstream_url(url: &Url) -> Result<(), String> {
    if !url.username().is_empty() || url.password().is_some() {
        return Err("must not carry user info".into());
    }
    if url.query().is_some() || url.fragment().is_some() {
        return Err("must have no query or fragment".into());
    }
    let loopback = match url.host() {
        Some(url::Host::Domain(d)) => d.eq_ignore_ascii_case("localhost"),
        Some(url::Host::Ipv4(a)) => a.is_loopback(),
        Some(url::Host::Ipv6(a)) => a.is_loopback(),
        None => return Err("has no host".into()),
    };
    match url.scheme() {
        "https" => Ok(()),
        "http" if loopback => Ok(()),
        _ => Err("must be an https:// URL (http:// only to a loopback address)".into()),
    }
}

/// The clone address with no trailing slash on its path.
pub fn trim_base(mut url: Url) -> Url {
    let path = url.path().trim_end_matches('/').to_owned();
    url.set_path(&path);
    url
}

/// Where the trust roots came from.
#[derive(Debug)]
pub enum Roots {
    /// The system's root certificates.
    System(rustls::RootCertStore),
    /// The PEM certificates of `SIGILLR_SYNC_CA_FILE`.
    File(rustls::RootCertStore),
}

/// The trust roots: the PEM certificates in `ca_file` when it holds any, else the system roots.
/// An empty or whitespace-only file counts as none; a non-empty file with no parsable
/// certificate is `Config`.
pub fn roots(ca_file: Option<&Path>) -> Result<Roots, SyncError> {
    const VAR: &str = "SIGILLR_SYNC_CA_FILE";
    if let Some(path) = ca_file {
        let text = std::fs::read(path).map_err(|e| {
            SyncError::Config(format!(
                "{VAR} cannot be read ({}): {}",
                path.display(),
                e.kind()
            ))
        })?;
        if !text.iter().all(u8::is_ascii_whitespace) {
            let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(&text)
                .filter_map(Result::ok)
                .collect();
            let mut store = rustls::RootCertStore::empty();
            let (added, _) = store.add_parsable_certificates(certs);
            if added == 0 {
                return Err(SyncError::Config(format!(
                    "{VAR} ({}) holds no certificate",
                    path.display()
                )));
            }
            return Ok(Roots::File(store));
        }
    }
    let mut store = rustls::RootCertStore::empty();
    let (added, _) =
        store.add_parsable_certificates(rustls_native_certs::load_native_certs().certs);
    if added == 0 {
        tracing::warn!("no system root certificates: an https clone address will fail");
    }
    Ok(Roots::System(store))
}

/// The client, the clone address and the sync's budget.
#[derive(Debug)]
pub struct Upstream {
    client: reqwest::Client,
    base: String,
    deadline: Instant,
    bytes_left: AtomicU64,
    bytes_read: AtomicU64,
    max_bytes: u64,
    /// Whether any HTTP response has arrived in this sync.
    answered: AtomicBool,
}

fn describe(e: &reqwest::Error) -> String {
    use std::error::Error as _;
    let mut s = e.to_string();
    let mut src = e.source();
    while let Some(inner) = src {
        s.push_str(": ");
        s.push_str(&inner.to_string());
        src = inner.source();
    }
    s
}

impl Upstream {
    /// Builds the client: TLS by the graviola provider over [`roots`], no redirects, no proxy,
    /// the connect timeout, and `connect_to` resolved and pinned for the upstream's host.
    pub async fn new(opts: &SyncOptions) -> Result<Upstream, SyncError> {
        check_upstream_url(&opts.upstream)
            .map_err(|e| SyncError::Config(format!("SIGILLR_SYNC_UPSTREAM {e}")))?;
        let store = match roots(opts.ca_file.as_deref())? {
            Roots::System(s) | Roots::File(s) => s,
        };
        let tls = rustls::ClientConfig::builder_with_provider(sigillr_pki::provider::provider())
            .with_safe_default_protocol_versions()
            .map_err(|e| SyncError::Config(format!("TLS: {e}")))?
            .with_root_certificates(store)
            .with_no_client_auth();
        let mut builder = reqwest::Client::builder()
            .use_preconfigured_tls(tls)
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .connect_timeout(opts.connect_timeout)
            .user_agent(concat!("sigillr/", env!("CARGO_PKG_VERSION")));
        if let Some((host, port)) = &opts.connect_to {
            let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host.as_str(), *port))
                .await
                .map_err(|e| SyncError::NoAnswer(format!("cannot resolve {host}:{port}: {e}")))?
                .collect();
            if addrs.is_empty() {
                return Err(SyncError::NoAnswer(format!(
                    "{host}:{port} resolves to no address"
                )));
            }
            let name = opts.upstream.host_str().unwrap_or_default().to_owned();
            builder = builder.resolve_to_addrs(&name, &addrs);
        }
        // reqwest always connects to the URL's own port, so `connect_to`'s port goes into the
        // request URL. The TLS name and the Host header's host stay the public name (the server
        // matches the host, not the port): e.g. an origin on :8443 reached through Service :443.
        let mut base = opts.upstream.clone();
        if let Some((_, port)) = &opts.connect_to {
            base.set_port(Some(*port)).map_err(|()| {
                SyncError::Config("SIGILLR_SYNC_UPSTREAM has no port to set".into())
            })?;
        }
        let client = builder
            .build()
            .map_err(|e| SyncError::Config(format!("HTTP client: {e}")))?;
        Ok(Upstream {
            client,
            base: base.as_str().trim_end_matches('/').to_owned(),
            deadline: Instant::now() + opts.timeout,
            bytes_left: AtomicU64::new(opts.max_bytes),
            bytes_read: AtomicU64::new(0),
            max_bytes: opts.max_bytes,
            answered: AtomicBool::new(false),
        })
    }

    /// Body bytes read so far.
    pub fn bytes_read(&self) -> u64 {
        self.bytes_read.load(Ordering::Relaxed)
    }

    /// The URL of `p`.
    pub fn url(&self, p: &RemotePath) -> String {
        format!("{}/{}", self.base, p.rel())
    }

    fn failure(&self, what: String) -> UpstreamError {
        if self.answered.load(Ordering::SeqCst) {
            UpstreamError::Transfer(what)
        } else {
            UpstreamError::NoAnswer(what)
        }
    }

    fn remaining(&self) -> Result<Duration, UpstreamError> {
        let left = self.deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(
                self.failure("the sync's time limit (SIGILLR_SYNC_TIMEOUT) was reached".to_owned())
            );
        }
        Ok(left)
    }

    /// Charges `n` body bytes against the sync's budget.
    fn charge(&self, p: &RemotePath, n: u64) -> Result<(), UpstreamError> {
        let ok = self
            .bytes_left
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |left| {
                left.checked_sub(n)
            })
            .is_ok();
        if !ok {
            return Err(UpstreamError::Transfer(format!(
                "{} would pass the sync's byte limit of {} (SIGILLR_SYNC_MAX_BYTES)",
                p.rel(),
                self.max_bytes
            )));
        }
        self.bytes_read.fetch_add(n, Ordering::Relaxed);
        Ok(())
    }

    /// Sends the request; `None` on 404. Classifies everything else.
    async fn send(
        &self,
        p: &RemotePath,
        cap: u64,
    ) -> Result<Option<reqwest::Response>, UpstreamError> {
        if !p.valid() {
            return Err(UpstreamError::Transfer(format!(
                "bad remote path {}",
                p.rel()
            )));
        }
        let timeout = self.remaining()?;
        let url = self.url(p);
        let resp = match self.client.get(&url).timeout(timeout).send().await {
            Ok(r) => r,
            Err(e) => {
                let what = if e.is_timeout() && self.remaining().is_err() {
                    "the sync's time limit (SIGILLR_SYNC_TIMEOUT) was reached".to_owned()
                } else {
                    format!("{url}: {}", describe(&e))
                };
                return Err(self.failure(what));
            }
        };
        let status = resp.status().as_u16();
        let first = *p == RemotePath::InfoRefs && !self.answered.swap(true, Ordering::SeqCst);
        if first && matches!(status, 502..=504) {
            self.answered.store(false, Ordering::SeqCst);
            return Err(UpstreamError::NoAnswer(format!("{url} answered {status}")));
        }
        self.answered.store(true, Ordering::SeqCst);
        match status {
            200 => {}
            404 if *p != RemotePath::InfoRefs => return Ok(None),
            300..=399 => {
                return Err(UpstreamError::Transfer(format!(
                    "{url} answered a redirect ({status}); redirects are not followed"
                )));
            }
            _ => return Err(UpstreamError::Transfer(format!("{url} answered {status}"))),
        }
        if let Some(len) = resp.content_length() {
            if len > cap {
                return Err(UpstreamError::Transfer(format!(
                    "{} is {len} bytes, over its cap of {cap}",
                    p.rel()
                )));
            }
            self.charge(p, len)?;
            // the body is charged up front; streaming checks it does not run past the header
        } else {
            // unknown length: charged chunk by chunk
        }
        Ok(Some(resp))
    }

    async fn next_chunk(
        &self,
        p: &RemotePath,
        resp: &mut reqwest::Response,
    ) -> Result<Option<Vec<u8>>, UpstreamError> {
        let timeout = self.remaining()?;
        match tokio::time::timeout(timeout, resp.chunk()).await {
            Err(_) => Err(UpstreamError::Transfer(
                "the sync's time limit (SIGILLR_SYNC_TIMEOUT) was reached".to_owned(),
            )),
            Ok(Err(e)) => Err(UpstreamError::Transfer(format!(
                "{}: {}",
                p.rel(),
                describe(&e)
            ))),
            Ok(Ok(c)) => Ok(c.map(|b| b.to_vec())),
        }
    }

    /// Reads the body of `p`, at most `cap` bytes; `None` on 404.
    pub async fn get(&self, p: &RemotePath, cap: u64) -> Result<Option<Vec<u8>>, UpstreamError> {
        let Some(mut resp) = self.send(p, cap).await? else {
            return Ok(None);
        };
        let declared = resp.content_length();
        let mut body = Vec::with_capacity(declared.unwrap_or(0).min(cap) as usize);
        while let Some(chunk) = self.next_chunk(p, &mut resp).await? {
            let n = chunk.len() as u64;
            self.check_stream(p, cap, declared, body.len() as u64 + n)?;
            if declared.is_none() {
                self.charge(p, n)?;
            }
            body.extend_from_slice(&chunk);
        }
        Ok(Some(body))
    }

    /// Streams the body of `p` into `dest`, at most `cap` bytes; `false` on 404.
    pub async fn get_to_file(
        &self,
        p: &RemotePath,
        cap: u64,
        dest: &Path,
    ) -> Result<bool, UpstreamError> {
        let Some(mut resp) = self.send(p, cap).await? else {
            return Ok(false);
        };
        let declared = resp.content_length();
        let local = |e: std::io::Error| UpstreamError::Local(format!("{}: {e}", dest.display()));
        let mut file = tokio::fs::File::create(dest).await.map_err(local)?;
        let mut total = 0u64;
        while let Some(chunk) = self.next_chunk(p, &mut resp).await? {
            let n = chunk.len() as u64;
            total += n;
            self.check_stream(p, cap, declared, total)?;
            if declared.is_none() {
                self.charge(p, n)?;
            }
            file.write_all(&chunk).await.map_err(local)?;
        }
        file.flush().await.map_err(local)?;
        file.sync_all().await.map_err(local)?;
        Ok(true)
    }

    fn check_stream(
        &self,
        p: &RemotePath,
        cap: u64,
        declared: Option<u64>,
        total: u64,
    ) -> Result<(), UpstreamError> {
        if total > cap {
            return Err(UpstreamError::Transfer(format!(
                "{} is over its cap of {cap} bytes",
                p.rel()
            )));
        }
        if let Some(d) = declared
            && total > d
        {
            return Err(UpstreamError::Transfer(format!(
                "{} runs past its Content-Length",
                p.rel()
            )));
        }
        Ok(())
    }

    /// What is left of the byte budget.
    pub fn bytes_left(&self) -> u64 {
        self.bytes_left.load(Ordering::SeqCst)
    }
}

/// `info/refs`: lines `^[0-9a-f]{40}\t\S+$`, exactly one of them naming `refs/heads/main`.
pub fn parse_info_refs(body: &[u8]) -> Result<CommitId, SyncError> {
    let bad = |why: &str| SyncError::Transfer(format!("not a sigillr registry: {why}"));
    let text = std::str::from_utf8(body).map_err(|_| bad("info/refs is not text"))?;
    let mut main = None;
    for line in text.strip_suffix('\n').unwrap_or(text).split('\n') {
        let (hex, name) = line
            .split_once('\t')
            .ok_or_else(|| bad("a line of info/refs is not `<id>\\t<ref>`"))?;
        if !is_hex40(hex) || name.is_empty() || name.chars().any(char::is_whitespace) {
            return Err(bad("a line of info/refs is not `<id>\\t<ref>`"));
        }
        if name == "refs/heads/main" {
            if main.is_some() {
                return Err(bad("info/refs names refs/heads/main twice"));
            }
            main = Some(hex);
        }
    }
    let hex = main.ok_or_else(|| bad("info/refs has no refs/heads/main"))?;
    hex.parse().map_err(|_| bad("bad commit id in info/refs"))
}

/// `objects/info/packs`: lines `P pack-<40hex>.pack`; a blank line ends the list.
pub fn parse_info_packs(body: &[u8]) -> Result<Vec<String>, SyncError> {
    let bad = || SyncError::Transfer("objects/info/packs is not a pack list".to_owned());
    let text = std::str::from_utf8(body).map_err(|_| bad())?;
    let mut out = Vec::new();
    for line in text.split('\n') {
        if line.is_empty() {
            break;
        }
        let hash = line
            .strip_prefix("P pack-")
            .and_then(|r| r.strip_suffix(".pack"))
            .filter(|h| is_hex40(h))
            .ok_or_else(bad)?;
        out.push(hash.to_owned());
    }
    Ok(out)
}

/// A path for a download under `dir` named only by validated hex.
pub fn download_path(dir: &Path, hash: &str, ext: &str) -> PathBuf {
    dir.join(format!("pack-{}.{ext}", hex_only(hash)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::Router;
    use axum::http::StatusCode;
    use axum::response::IntoResponse;
    use axum::routing::get;

    const H40: &str = "0123456789abcdef0123456789abcdef01234567";

    fn opts(upstream: &str) -> SyncOptions {
        SyncOptions {
            upstream: Url::parse(upstream).expect("url"),
            clone: PathBuf::from("/nonexistent"),
            trusted: sigillr_store::AllowedSigners::new(),
            instance: "https://sigillr.test".into(),
            connect_to: None,
            ca_file: None,
            timeout: Duration::from_secs(10),
            connect_timeout: Duration::from_secs(2),
            max_bytes: 1 << 20,
            max_objects: 100,
            parallel: 2,
            full_check: false,
            full_check_every: Duration::from_secs(24 * 3600),
        }
    }

    async fn serve(app: Router) -> SocketAddr {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        addr
    }

    #[test]
    fn remote_path_renders_only_validated_hex() {
        let id = ObjectId::from_hex(H40.as_bytes()).expect("hex");
        assert_eq!(RemotePath::InfoRefs.rel(), "info/refs");
        assert_eq!(RemotePath::InfoPacks.rel(), "objects/info/packs");
        assert_eq!(
            RemotePath::Loose(id).rel(),
            "objects/01/23456789abcdef0123456789abcdef01234567"
        );
        assert_eq!(
            RemotePath::PackIdx(H40.into()).rel(),
            format!("objects/pack/pack-{H40}.idx")
        );
        assert!(RemotePath::Pack(H40.into()).valid());
        for evil in ["../../etc/passwd", "ABCDEF", "a/b", "", "0123?x=1#y"] {
            let p = RemotePath::Pack(evil.into());
            assert!(!p.valid(), "{evil}");
            let rel = p.rel();
            let name = rel.strip_prefix("objects/pack/pack-").expect("prefix");
            let hex = name.strip_suffix(".pack").expect("suffix");
            assert!(
                hex.chars()
                    .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()),
                "{rel}"
            );
        }
        assert_eq!(
            download_path(Path::new("/q"), "../x", "pack"),
            PathBuf::from("/q/pack-.pack")
        );
    }

    #[test]
    fn parse_info_refs_needs_main() {
        let good = format!("{H40}\trefs/heads/main\n");
        assert_eq!(
            parse_info_refs(good.as_bytes()).expect("main").to_string(),
            H40
        );
        let other = format!("{H40}\trefs/heads/other\n{H40}\trefs/heads/main\n");
        assert!(parse_info_refs(other.as_bytes()).is_ok());
        for bad in [
            String::new(),
            format!("{H40}\trefs/heads/other\n"),
            format!("{H40}\trefs/heads/main\n{H40}\trefs/heads/main\n"),
            format!("{}\trefs/heads/main\n", H40.to_uppercase()),
            format!("{H40} refs/heads/main\n"),
            format!("{H40}\trefs/heads/main x\n"),
            "<html>not found</html>".to_owned(),
        ] {
            match parse_info_refs(bad.as_bytes()) {
                Err(SyncError::Transfer(m)) => {
                    assert!(m.starts_with("not a sigillr registry"), "{m}")
                }
                r => panic!("{bad:?} gave {r:?}"),
            }
        }
        assert_eq!(
            parse_info_packs(format!("P pack-{H40}.pack\n\n").as_bytes()).expect("packs"),
            vec![H40.to_owned()]
        );
        assert!(parse_info_packs(b"P pack-../x.pack\n").is_err());
    }

    #[test]
    fn upstream_url_rules() {
        for ok in [
            "https://sigillr.example/registry.git",
            "http://127.0.0.1:8080/registry.git",
            "http://localhost/registry.git",
            "http://[::1]:9/registry.git",
        ] {
            assert!(
                check_upstream_url(&Url::parse(ok).expect("url")).is_ok(),
                "{ok}"
            );
        }
        for bad in [
            "http://sigillr.example/registry.git",
            "https://u:p@sigillr.example/registry.git",
            "https://u@sigillr.example/registry.git",
            "ftp://sigillr.example/registry.git",
            "https://sigillr.example/registry.git?x=1",
        ] {
            assert!(
                check_upstream_url(&Url::parse(bad).expect("url")).is_err(),
                "{bad}"
            );
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn upstream_refuses_redirect() {
        let app = Router::new()
            .route(
                "/registry.git/info/refs",
                get(|| async { (StatusCode::FOUND, [("location", "/elsewhere")]).into_response() }),
            )
            .route(
                "/registry.git/objects/info/packs",
                get(|| async {
                    (StatusCode::MOVED_PERMANENTLY, [("location", "/elsewhere")]).into_response()
                }),
            )
            .route("/elsewhere", get(|| async { "followed" }));
        let addr = serve(app).await;
        let up = Upstream::new(&opts(&format!("http://{addr}/registry.git")))
            .await
            .expect("client");
        match up.get(&RemotePath::InfoRefs, 1024).await {
            Err(UpstreamError::Transfer(m)) => assert!(m.contains("redirect"), "{m}"),
            r => panic!("expected a refused redirect, got {r:?}"),
        }
        match up.get(&RemotePath::InfoPacks, 1024).await {
            Err(UpstreamError::Transfer(m)) => assert!(m.contains("redirect"), "{m}"),
            r => panic!("expected a refused redirect, got {r:?}"),
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn upstream_caps_body_by_length_and_stream() {
        let app = Router::new().route("/r/info/refs", get(|| async { vec![b'a'; 2048] }));
        let addr = serve(app).await;
        let up = Upstream::new(&opts(&format!("http://{addr}/r")))
            .await
            .expect("client");
        match up.get(&RemotePath::InfoRefs, 1024).await {
            Err(UpstreamError::Transfer(m)) => assert!(m.contains("over its cap"), "{m}"),
            r => panic!("expected a length cap, got {r:?}"),
        }
        // no Content-Length: a chunked body, capped while streaming
        let raw = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let raw_addr = raw.local_addr().expect("addr");
        tokio::spawn(async move {
            use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
            while let Ok((mut tcp, _)) = raw.accept().await {
                // read the request head before answering
                let mut req = Vec::new();
                let mut buf = [0u8; 1024];
                while !req.windows(4).any(|w| w == b"\r\n\r\n") {
                    match tcp.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => req.extend_from_slice(&buf[..n]),
                    }
                }
                let mut head = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
                for _ in 0..8 {
                    head.extend_from_slice(b"200\r\n");
                    head.extend_from_slice(&[b'b'; 512]);
                    head.extend_from_slice(b"\r\n");
                }
                head.extend_from_slice(b"0\r\n\r\n");
                let _ = tcp.write_all(&head).await;
                let _ = tcp.shutdown().await;
            }
        });
        let streamed = Upstream::new(&opts(&format!("http://{raw_addr}/r")))
            .await
            .expect("client");
        match streamed.get(&RemotePath::InfoPacks, 1024).await {
            Err(UpstreamError::Transfer(m)) => assert!(m.contains("over its cap"), "{m}"),
            r => panic!("expected a stream cap, got {r:?}"),
        }
        assert_eq!(
            up.get(&RemotePath::InfoRefs, 4096)
                .await
                .expect("fits")
                .map(|b| b.len()),
            Some(2048)
        );
        // the sync's total budget applies across requests
        let mut o = opts(&format!("http://{addr}/r"));
        o.max_bytes = 3000;
        let up = Upstream::new(&o).await.expect("client");
        assert!(up.get(&RemotePath::InfoRefs, 4096).await.is_ok());
        match up.get(&RemotePath::InfoRefs, 4096).await {
            Err(UpstreamError::Transfer(m)) => assert!(m.contains("SIGILLR_SYNC_MAX_BYTES"), "{m}"),
            r => panic!("expected the byte budget, got {r:?}"),
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn upstream_classifies_no_answer() {
        // a port bound, then closed: connection refused
        let l = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = l.local_addr().expect("addr");
        drop(l);
        let up = Upstream::new(&opts(&format!("http://{addr}/r")))
            .await
            .expect("client");
        assert!(matches!(
            up.get(&RemotePath::InfoRefs, 1024).await,
            Err(UpstreamError::NoAnswer(_))
        ));
        // a connect_to host that does not resolve
        let mut o = opts("https://sigillr.example/registry.git");
        o.connect_to = Some(("no-such-host.invalid".into(), 443));
        assert!(matches!(
            Upstream::new(&o).await,
            Err(SyncError::NoAnswer(_))
        ));
        // 503 on info/refs is no answer; 500 is a transfer failure; 404 on info/refs too
        let app = Router::new()
            .route(
                "/a/info/refs",
                get(|| async { StatusCode::SERVICE_UNAVAILABLE }),
            )
            .route(
                "/b/info/refs",
                get(|| async { StatusCode::INTERNAL_SERVER_ERROR }),
            )
            .route(
                "/c/info/refs",
                get(|| async { format!("{H40}\trefs/heads/main\n") }),
            );
        let addr = serve(app).await;
        let a = Upstream::new(&opts(&format!("http://{addr}/a")))
            .await
            .expect("a");
        assert!(matches!(
            a.get(&RemotePath::InfoRefs, 1024).await,
            Err(UpstreamError::NoAnswer(_))
        ));
        let b = Upstream::new(&opts(&format!("http://{addr}/b")))
            .await
            .expect("b");
        assert!(matches!(
            b.get(&RemotePath::InfoRefs, 1024).await,
            Err(UpstreamError::Transfer(_))
        ));
        let c = Upstream::new(&opts(&format!("http://{addr}/c")))
            .await
            .expect("c");
        assert!(
            c.get(&RemotePath::InfoRefs, 1024)
                .await
                .expect("refs")
                .is_some()
        );
        // after info/refs answered, a loose 404 is "not loose", and a refused connection later
        // is a transfer failure
        let id = ObjectId::from_hex(H40.as_bytes()).expect("hex");
        assert_eq!(
            c.get(&RemotePath::Loose(id), 1024).await.expect("404"),
            None
        );
    }

    #[test]
    fn ca_file_empty_means_system_roots() {
        let dir = tempfile::tempdir().expect("tempdir");
        let empty = dir.path().join("empty.pem");
        std::fs::write(&empty, "  \n\t\n").expect("write");
        assert!(matches!(roots(Some(&empty)), Ok(Roots::System(_))));
        assert!(matches!(roots(None), Ok(Roots::System(_))));
        let junk = dir.path().join("junk.pem");
        std::fs::write(&junk, "not a certificate\n").expect("write");
        assert!(matches!(roots(Some(&junk)), Err(SyncError::Config(_))));
        let file =
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/all/fixtures/pki/root.cert.pem");
        assert!(matches!(roots(Some(&file)), Ok(Roots::File(_))));
    }
}
