//! What `sigillr serve` runs after [`Service::start`] (FEAT-016): build the web app's
//! [`AppState`] from the service, bind the one port, serve both hosts on it, and shut down
//! gracefully.
//!
//! The OpenID Connect provider (FEAT-018) mounts its discovery and JWKS on the public host; its
//! signing keys are bootstrapped before the listener accepts, and rotated hourly by the scheduler.
//!
//! The CA revocation check is [`NoCaChecks`] (every CA-issued certificate's status is unknown, so
//! it cannot log in) until the revocation item's checker lands.

use std::fmt;
use std::future::Future;
use std::net::SocketAddr;
use std::sync::Arc;

use axum::Router;
use sigillr_account::{LoginCheck, NoCaChecks, Scheduler};
use sigillr_oidc::{
    ClientRegistry, FlowConfig, KeyPolicy, OidcConfig, Provider, ROTATION_LOCK, SigningKeys,
    TokenLifetimes, rotation_job,
};
use sigillr_pki::{LocalSealer, Sealer, TrustAnchors, TrustError};
use sigillr_web::{AppState, CertFiles, TlsSettings};
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;

use crate::config::{Config, SealerChoice, TlsFiles};
use crate::service::Service;

/// Why the server did not come up.
#[derive(Debug)]
pub enum ServeError {
    /// `SIGILLR_ACCEPTED_ISSUERS` names a bundle that cannot be read or holds no certificate.
    AcceptedIssuers(TrustError),
    /// The listen address could not be bound.
    Bind(SocketAddr, std::io::Error),
    /// The listener failed (a server certificate could not be loaded, for instance).
    Io(std::io::Error),
    /// A provider setting was refused (the sealing key or a key lifetime).
    Oidc(String),
}

impl fmt::Display for ServeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ServeError::AcceptedIssuers(e) => {
                write!(f, "invalid setting SIGILLR_ACCEPTED_ISSUERS: {e}")
            }
            ServeError::Bind(addr, e) => write!(f, "cannot listen on {addr}: {e}"),
            ServeError::Io(e) => write!(f, "the listener stopped: {e}"),
            ServeError::Oidc(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for ServeError {}

/// The process exit code for a serve failure: an unreadable issuer bundle is configuration (78),
/// anything else 1.
pub fn exit_code(e: &ServeError) -> u8 {
    match e {
        ServeError::AcceptedIssuers(_) | ServeError::Oidc(_) => 78,
        ServeError::Bind(..) | ServeError::Io(_) => 1,
    }
}

/// The web app's state over the service: the login check (accepted issuers from
/// `SIGILLR_ACCEPTED_ISSUERS`, none when unset), the account dependencies, the form-token key and
/// the service clock.
pub fn app_state(service: &Service) -> Result<AppState, ServeError> {
    let web = &service.config.web;
    let login = LoginCheck::new(
        service.index.clone(),
        trust_anchors(service)?,
        Arc::new(NoCaChecks),
        Arc::clone(&service.clock),
    );
    Ok(AppState {
        login: Arc::new(login),
        account: Arc::clone(&service.account),
        csrf: Arc::new(web.csrf_key.clone()),
        clock: Arc::clone(&service.clock),
    })
}

/// The accepted certificate issuers (`SIGILLR_ACCEPTED_ISSUERS`); none when unset.
fn trust_anchors(service: &Service) -> Result<Arc<TrustAnchors>, ServeError> {
    Ok(Arc::new(match &service.config.web.accepted_issuers {
        Some(path) => TrustAnchors::from_pem_file(path).map_err(ServeError::AcceptedIssuers)?,
        None => TrustAnchors::empty(),
    }))
}

/// The authorisation code flow's settings (FEAT-019): the lifetimes, refused above their
/// decided bounds, and the screen, DPoP and assertion limits.
pub fn flow_config(config: &Config) -> Result<FlowConfig, ServeError> {
    let d = |env: &str, d: std::time::Duration| {
        time::Duration::try_from(d)
            .map_err(|_| ServeError::Oidc(format!("invalid setting {env}: is too long")))
    };
    let l = &config.lifetimes;
    let lifetimes = TokenLifetimes::new(
        d("SIGILLR_AUTH_CODE_LIFETIME", l.auth_code)?,
        d("SIGILLR_ID_TOKEN_LIFETIME", l.id_token)?,
        d("SIGILLR_ACCESS_TOKEN_LIFETIME", l.access_token)?,
    )
    .map_err(|e| ServeError::Oidc(format!("invalid setting {e}")))?;
    let o = &config.oidc;
    Ok(FlowConfig {
        lifetimes,
        txn_ttl: d("SIGILLR_AUTHORIZE_TXN_TTL", o.authorize_txn_ttl)?,
        dpop_max_age: d("SIGILLR_DPOP_MAX_AGE", o.dpop_max_age)?,
        dpop_skew: d("SIGILLR_DPOP_SKEW", o.dpop_skew)?,
        assertion_max_lifetime: d(
            "SIGILLR_CLIENT_ASSERTION_MAX_LIFETIME",
            o.client_assertion_max_lifetime,
        )?,
    })
}

/// The provider's signing keys in `private`: sealed by the configured sealer
/// (`SIGILLR_SEALER`, `SIGILLR_SEAL_KEY`) under the configured lifetimes. `sigillr oidc keys`
/// uses it too.
pub fn signing_keys(
    config: &Config,
    private: sigillr_private::PrivateStore,
    clock: Arc<dyn sigillr_model::Clock>,
) -> Result<SigningKeys, ServeError> {
    let o = &config.oidc;
    let sealer: Arc<dyn Sealer> = match o.sealer {
        SealerChoice::Local => {
            use secrecy::ExposeSecret;
            let key = o.seal_key.as_ref().ok_or_else(|| {
                ServeError::Oidc("missing required setting SIGILLR_SEAL_KEY (sealing key)".into())
            })?;
            Arc::new(LocalSealer::from_base64(key.expose_secret()).map_err(|_| {
                ServeError::Oidc(
                    "invalid setting SIGILLR_SEAL_KEY: must be 32 bytes in base64".into(),
                )
            })?)
        }
    };
    let lifetime = |env: &str, d: std::time::Duration| {
        time::Duration::try_from(d)
            .map_err(|_| ServeError::Oidc(format!("invalid setting {env}: is too long")))
    };
    let policy = KeyPolicy {
        lifetime: lifetime("SIGILLR_OIDC_KEY_LIFETIME", o.key_lifetime)?,
        prepublish: lifetime("SIGILLR_OIDC_KEY_PREPUBLISH", o.key_prepublish)?,
        overlap: lifetime("SIGILLR_OIDC_KEY_OVERLAP", o.key_overlap)?,
        rsa_bits: o.rsa_bits as usize,
    };
    Ok(SigningKeys::new(private, sealer, clock, policy))
}

/// The OpenID Connect provider over the service: the issuer from `SIGILLR_PUBLIC_ORIGIN`, the
/// certificate host from `SIGILLR_CERT_ORIGIN` (the issuer in single-host mode), and the signing
/// keys in the private store, sealed by the configured sealer under the configured lifetimes,
/// and the clients: the operator's from `SIGILLR_CLIENTS_FILE` (an invalid entry refuses the
/// start) and those registered through DCR in the private store.
pub fn oidc_provider(service: &Service) -> Result<Arc<Provider>, ServeError> {
    let config = &service.config;
    let o = &config.oidc;
    let keys = signing_keys(config, service.private.clone(), Arc::clone(&service.clock))?;
    let operator = match &o.clients_file {
        Some(path) => ClientRegistry::from_file(path)
            .map_err(|e| ServeError::Oidc(format!("invalid setting SIGILLR_CLIENTS_FILE: {e}")))?,
        None => ClientRegistry::empty(),
    };
    let clients = operator.with_store(service.private.clone(), Arc::clone(&service.clock));
    let cfg = OidcConfig {
        dcr_initial_token_hashes: o.dcr_initial_token_hashes.clone(),
        issuer: config.public_origin.clone(),
        cert_origin: config
            .web
            .cert_origin
            .clone()
            .unwrap_or_else(|| config.public_origin.clone()),
        flow: flow_config(config)?,
    };
    Ok(Arc::new(Provider {
        cfg: Arc::new(cfg),
        keys: Arc::new(keys),
        clients: Arc::new(clients),
        account: Arc::clone(&service.account),
        trust: trust_anchors(service)?,
    }))
}

/// Runs one key rotation under the rotation job's own lock, waiting for it: at first start this
/// creates the bootstrap keys, and a second replica starting beside it waits, re-reads and finds
/// them. A failure (the private store unreachable) is logged; the OIDC routes then answer `503`
/// and the hourly job retries.
pub async fn bootstrap_keys(service: &Service, provider: &Provider) {
    let keys = &provider.keys;
    match service
        .private
        .with_advisory_lock(ROTATION_LOCK, || keys.rotate())
        .await
    {
        Ok(Ok(report)) => tracing::info!(
            created = report.created.len(),
            erased = report.erased.len(),
            "OIDC signing keys ready"
        ),
        Ok(Err(e)) => tracing::error!(error = %e, "OIDC signing key rotation failed at start"),
        Err(e) => tracing::error!(error = %e, "OIDC signing key rotation could not take its lock"),
    }
}

/// The listener's settings: the public host from `SIGILLR_PUBLIC_ORIGIN`, the certificate host
/// from `SIGILLR_CERT_ORIGIN` (none: single-host mode), and their server certificates.
pub fn tls_settings(config: &Config) -> TlsSettings {
    let files = |f: &TlsFiles| CertFiles {
        cert_file: f.cert_file.clone(),
        key_file: f.key_file.clone(),
    };
    let web = &config.web;
    TlsSettings {
        public_host: config
            .public_origin
            .host_str()
            .unwrap_or_default()
            .to_owned(),
        cert_host: web
            .cert_origin
            .as_ref()
            .and_then(|o| o.host_str())
            .map(str::to_owned),
        public_cert: files(&web.tls),
        cert_host_cert: web.cert_origin_tls.as_ref().map(files),
    }
}

/// Binds `SIGILLR_LISTEN`.
pub async fn bind(config: &Config) -> Result<TcpListener, ServeError> {
    TcpListener::bind(config.listen)
        .await
        .map_err(|e| ServeError::Bind(config.listen, e))
}

/// Serves both hosts on `listener` until `shutdown` completes, then gives requests in flight
/// `SIGILLR_SHUTDOWN_GRACE`. The public host serves the OIDC discovery and JWKS (the lookup API
/// mounts there too); in single-host mode the certificate host serves both. The signing keys are
/// bootstrapped first, and the scheduler rotates them hourly until shutdown.
pub async fn run(
    service: &Service,
    listener: TcpListener,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> Result<(), ServeError> {
    let state = app_state(service)?;
    let tls = tls_settings(&service.config);
    let provider = oidc_provider(service)?;
    bootstrap_keys(service, &provider).await;
    let jobs_stop = CancellationToken::new();
    let mut scheduler = Scheduler::new(service.private.clone(), Arc::clone(&service.clock));
    scheduler.add(rotation_job(Arc::clone(&provider.keys)));
    scheduler.add(sigillr_oidc::gc_job(
        service.private.clone(),
        Arc::clone(&service.clock),
    ));
    let jobs = scheduler.spawn(jobs_stop.clone());
    let shutdown = {
        let jobs_stop = jobs_stop.clone();
        async move {
            shutdown.await;
            jobs_stop.cancel();
        }
    };
    let public = Router::new().merge(sigillr_oidc::public_routes(Arc::clone(&provider)));
    let cert_host = sigillr_web::cert_host_routes(state)
        .merge(sigillr_oidc::cert_host_routes(Arc::clone(&provider)));
    if let Ok(addr) = listener.local_addr() {
        tracing::info!(%addr, single_host = tls.cert_host.is_none(), "listening");
    }
    let served = sigillr_web::tls::serve_with_grace(
        listener,
        tls,
        public,
        cert_host,
        shutdown,
        service.config.web.shutdown_grace,
    )
    .await
    .map_err(ServeError::Io);
    jobs_stop.cancel();
    if let Err(e) = jobs.await {
        tracing::warn!(error = %e, "the job scheduler did not stop cleanly");
    }
    served
}

/// Completes on SIGTERM or Ctrl-C.
pub async fn shutdown_signal() {
    let ctrl_c = async {
        if let Err(e) = tokio::signal::ctrl_c().await {
            tracing::warn!(error = %e, "cannot listen for Ctrl-C");
            std::future::pending::<()>().await;
        }
    };
    #[cfg(unix)]
    let term = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut s) => {
                s.recv().await;
            }
            Err(e) => {
                tracing::warn!(error = %e, "cannot listen for SIGTERM");
                std::future::pending::<()>().await;
            }
        }
    };
    #[cfg(not(unix))]
    let term = std::future::pending::<()>();
    tokio::select! {
        () = ctrl_c => {},
        () = term => {},
    }
    tracing::info!("shutting down");
}
