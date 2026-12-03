//! The network side of an organisation's domain proof (FTR-030): [`NetDomainChecker`] reads the
//! well-known file over a guarded HTTPS client and the TXT record over DNS.
//!
//! Only two names are ever asked for: `_sigillr.<domain>` (TXT) and
//! `https://<domain>/.well-known/sigillr-verify.txt`, a fixed path with no query. Every name is
//! resolved through FEAT-017's address guard, so a name that resolves only to loopback, private,
//! link-local, unique-local, unspecified or metadata addresses is refused at connect time; no
//! redirect is followed, no proxy or cookie is used, the body is capped at 512 bytes and the
//! whole fetch gives up after 5 seconds.

use std::collections::HashMap;
use std::error::Error as StdError;
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use sigillr_account::domain_proof::{
    BODY_CAP, CHECK_TIMEOUT, CheckFault, DomainChecker, TXT_CAP, WELL_KNOWN_PATH, async_trait,
};
use sigillr_pki::revocation::fetch::GuardedResolver;

/// The checker's settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DomainCheckSettings {
    /// Whether internal addresses may be reached, and `http` used to a `localhost` name
    /// (`SIGILLR_DOMAIN_PROOF_ALLOW_PRIVATE_ADDRESSES`; tests and kind only).
    pub allow_private: bool,
    /// The connect and whole-request timeout of one lookup (5 s).
    pub timeout: Duration,
    /// Tests only: the port the well-known fetch connects to (`None`: the scheme's own).
    pub port: Option<u16>,
    /// Tests only: names answered without DNS, still through the address guard.
    pub hosts: Vec<(String, IpAddr)>,
    /// Tests only: the name servers the TXT lookup asks (`None`: the system's configuration).
    pub name_servers: Option<Vec<SocketAddr>>,
}

impl Default for DomainCheckSettings {
    fn default() -> Self {
        DomainCheckSettings {
            allow_private: false,
            timeout: CHECK_TIMEOUT,
            port: None,
            hosts: Vec::new(),
            name_servers: None,
        }
    }
}

/// Why a [`NetDomainChecker`] could not be built.
#[derive(Debug, thiserror::Error)]
#[error("the domain checker could not be built: {0}")]
pub struct DomainCheckBuildError(String);

/// Every address of the host was refused by the guard.
#[derive(Debug)]
struct GuardRefused;

impl fmt::Display for GuardRefused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("every address of the host is refused by the address guard")
    }
}

impl StdError for GuardRefused {}

/// [`GuardedResolver`]'s rule over the system resolver, or over the test host table.
#[derive(Debug, Clone)]
struct CheckResolver {
    guard: GuardedResolver,
    hosts: Arc<HashMap<String, Vec<IpAddr>>>,
}

impl Resolve for CheckResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let this = self.clone();
        Box::pin(async move {
            let found: Vec<SocketAddr> = match this.hosts.get(name.as_str()) {
                Some(ips) => ips.iter().map(|ip| SocketAddr::new(*ip, 0)).collect(),
                None => tokio::net::lookup_host((name.as_str(), 0)).await?.collect(),
            };
            let allowed: Vec<SocketAddr> = found
                .into_iter()
                .filter(|a| this.guard.allows(a.ip()))
                .collect();
            if allowed.is_empty() {
                return Err(Box::new(GuardRefused) as Box<dyn StdError + Send + Sync>);
            }
            Ok(Box::new(allowed.into_iter()) as Addrs)
        })
    }
}

/// The checker the service uses.
pub struct NetDomainChecker {
    client: reqwest::Client,
    settings: DomainCheckSettings,
    txt: crate::domain_check::txt::TxtLookup,
}

impl fmt::Debug for NetDomainChecker {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NetDomainChecker")
            .field("settings", &self.settings)
            .finish_non_exhaustive()
    }
}

/// Whether `domain` is a `localhost` name (`http` is used to it when private addresses are
/// allowed).
fn is_localhost(domain: &str) -> bool {
    domain == "localhost" || domain.ends_with(".localhost")
}

/// Whether `domain` can only ever be a host name: no character that could start a port, a
/// path, a query, a fragment or user information.
fn plain_host(domain: &str) -> bool {
    !domain.is_empty()
        && domain
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
}

fn has_source<T: StdError + 'static>(e: &(dyn StdError + 'static)) -> bool {
    let mut cur = Some(e);
    while let Some(err) = cur {
        if err.is::<T>() {
            return true;
        }
        cur = err.source();
    }
    false
}

fn fault_of(e: &reqwest::Error) -> CheckFault {
    if e.is_timeout() {
        return CheckFault::Timeout;
    }
    if has_source::<GuardRefused>(e) {
        return CheckFault::Refused;
    }
    if e.is_redirect() {
        return CheckFault::Refused;
    }
    CheckFault::Unreachable
}

impl NetDomainChecker {
    /// A checker with `cfg`'s address rule and timeout; HTTPS servers are checked against the
    /// system's root certificates.
    pub fn new(cfg: &DomainCheckSettings) -> Result<Self, DomainCheckBuildError> {
        let mut roots = rustls::RootCertStore::empty();
        let native = rustls_native_certs::load_native_certs();
        for e in &native.errors {
            tracing::warn!(error = %e, "a system root certificate could not be loaded");
        }
        let (added, _ignored) = roots.add_parsable_certificates(native.certs);
        if added == 0 {
            tracing::warn!("no system root certificates: domain proofs by file will fail");
        }
        let tls = rustls::ClientConfig::builder_with_provider(sigillr_pki::provider::provider())
            .with_safe_default_protocol_versions()
            .map_err(|e| DomainCheckBuildError(e.to_string()))?
            .with_root_certificates(roots)
            .with_no_client_auth();
        let mut hosts: HashMap<String, Vec<IpAddr>> = HashMap::new();
        for (name, ip) in &cfg.hosts {
            hosts.entry(name.clone()).or_default().push(*ip);
        }
        let resolver = CheckResolver {
            guard: GuardedResolver::new(cfg.allow_private),
            hosts: Arc::new(hosts),
        };
        let client = reqwest::Client::builder()
            .use_preconfigured_tls(tls)
            .redirect(reqwest::redirect::Policy::none())
            .dns_resolver(Arc::new(resolver))
            .no_proxy()
            .connect_timeout(cfg.timeout)
            .timeout(cfg.timeout)
            .build()
            .map_err(|e| DomainCheckBuildError(e.to_string()))?;
        Ok(NetDomainChecker {
            client,
            txt: txt::TxtLookup::new(cfg).map_err(DomainCheckBuildError)?,
            settings: cfg.clone(),
        })
    }

    /// The address of the well-known file on `domain`.
    fn url(&self, domain: &str) -> String {
        let scheme = if self.settings.allow_private && is_localhost(domain) {
            "http"
        } else {
            "https"
        };
        match self.settings.port {
            Some(port) => format!("{scheme}://{domain}:{port}{WELL_KNOWN_PATH}"),
            None => format!("{scheme}://{domain}{WELL_KNOWN_PATH}"),
        }
    }

    async fn fetch(&self, domain: &str) -> Result<Vec<u8>, CheckFault> {
        if !plain_host(domain) {
            return Err(CheckFault::Refused);
        }
        let mut res = self
            .client
            .get(self.url(domain))
            .send()
            .await
            .map_err(|e| fault_of(&e))?;
        match res.status().as_u16() {
            200 => {}
            404 | 410 => return Err(CheckFault::NotFound),
            _ => return Err(CheckFault::Refused),
        }
        if res.content_length().is_some_and(|n| n > BODY_CAP as u64) {
            return Err(CheckFault::TooLarge);
        }
        let mut body = Vec::new();
        while let Some(chunk) = res.chunk().await.map_err(|e| fault_of(&e))? {
            if body.len() + chunk.len() > BODY_CAP {
                return Err(CheckFault::TooLarge);
            }
            body.extend_from_slice(&chunk);
        }
        Ok(body)
    }
}

#[async_trait]
impl DomainChecker for NetDomainChecker {
    async fn txt(&self, name: &str) -> Result<Vec<String>, CheckFault> {
        if !plain_host(name.trim_start_matches('_')) {
            return Err(CheckFault::Refused);
        }
        match tokio::time::timeout(self.settings.timeout, self.txt.lookup(name)).await {
            Ok(r) => r.map(|mut v| {
                v.truncate(TXT_CAP);
                v
            }),
            Err(_) => Err(CheckFault::Timeout),
        }
    }

    async fn well_known(&self, domain: &str) -> Result<Vec<u8>, CheckFault> {
        match tokio::time::timeout(self.settings.timeout, self.fetch(domain)).await {
            Ok(r) => r,
            Err(_) => Err(CheckFault::Timeout),
        }
    }
}

/// The TXT lookup over `hickory-resolver`: the system's name servers (or the test's), one
/// attempt under the checker's timeout, no cache beyond the resolver's own.
mod txt {
    use std::time::Duration;

    use hickory_resolver::TokioResolver;
    use hickory_resolver::config::{
        ConnectionConfig, NameServerConfig, ResolverConfig, ResolverOpts,
    };
    use hickory_resolver::net::NetError;
    use hickory_resolver::net::runtime::TokioRuntimeProvider;
    use hickory_resolver::proto::rr::RData;
    use sigillr_account::domain_proof::{CheckFault, TXT_CAP};

    use super::DomainCheckSettings;

    /// The resolver; `None` when the system has no usable configuration (every lookup is then
    /// `Unreachable`).
    pub(super) struct TxtLookup(Option<TokioResolver>);

    impl std::fmt::Debug for TxtLookup {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_tuple("TxtLookup").field(&self.0.is_some()).finish()
        }
    }

    fn options(opts: &mut ResolverOpts, timeout: Duration) {
        opts.timeout = timeout;
        opts.attempts = 1;
    }

    impl TxtLookup {
        pub(super) fn new(cfg: &DomainCheckSettings) -> Result<Self, String> {
            let built = match &cfg.name_servers {
                Some(servers) => {
                    let name_servers = servers
                        .iter()
                        .map(|a| {
                            let mut c = ConnectionConfig::udp();
                            c.port = a.port();
                            NameServerConfig::new(a.ip(), true, vec![c])
                        })
                        .collect();
                    let config = ResolverConfig::from_parts(None, Vec::new(), name_servers);
                    let mut b =
                        TokioResolver::builder_with_config(config, TokioRuntimeProvider::default());
                    options(b.options_mut(), cfg.timeout);
                    b.build()
                }
                None => TokioResolver::builder_tokio().and_then(|mut b| {
                    options(b.options_mut(), cfg.timeout);
                    b.build()
                }),
            };
            match built {
                Ok(r) => Ok(TxtLookup(Some(r))),
                Err(e) => {
                    tracing::warn!(error = %e, "no DNS configuration: domain proofs by TXT record will fail");
                    Ok(TxtLookup(None))
                }
            }
        }

        /// The TXT values at `name` (each record's strings joined), at most 16.
        pub(super) async fn lookup(&self, name: &str) -> Result<Vec<String>, CheckFault> {
            let Some(r) = &self.0 else {
                return Err(CheckFault::Unreachable);
            };
            let fqdn = format!("{}.", name.trim_end_matches('.'));
            match r.txt_lookup(fqdn).await {
                Ok(lookup) => Ok(lookup
                    .answers()
                    .iter()
                    .filter_map(|rec| match rec.data() {
                        RData::TXT(t) => Some(
                            t.txt_data
                                .iter()
                                .map(|part| String::from_utf8_lossy(part))
                                .collect::<String>(),
                        ),
                        _ => None,
                    })
                    .take(TXT_CAP)
                    .collect()),
                Err(e) if e.is_nx_domain() || e.is_no_records_found() => Err(CheckFault::NotFound),
                Err(NetError::Timeout) => Err(CheckFault::Timeout),
                Err(_) => Err(CheckFault::Unreachable),
            }
        }
    }
}
