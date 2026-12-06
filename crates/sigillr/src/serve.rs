//! What `sigillr serve` runs after [`Service::start`] (FEAT-016): build the web app's
//! [`AppState`] from the service, bind the one port, serve both hosts on it, and shut down
//! gracefully.
//!
//! The OpenID Connect provider (FEAT-018, FEAT-019) mounts its discovery, JWKS, token and
//! userinfo on the public host and the authorisation endpoint and mTLS aliases on the
//! certificate host; its signing keys are bootstrapped before the listener accepts, and the one
//! scheduler rotates them hourly and runs `oidc-gc`.
//!
//! The CA revocation check is [`CaChecks`] over the service's checker (FEAT-017), and the CA
//! revocation sweep runs on the [`Scheduler`] for as long as the server does.

use std::fmt;
use std::future::Future;
use std::net::SocketAddr;
use std::sync::Arc;

use sigillr_account::{CaChecks, LoginCheck, Scheduler, sweep_job};
use sigillr_api::ca::{CaState, CaStatusSource, CaVerdict, async_trait};
use sigillr_model::{Clock, Fingerprint};
use sigillr_oidc::{
    ClientRegistry, FlowConfig, KeyPolicy, OidcConfig, Provider, ROTATION_LOCK, SigningKeys,
    TokenLifetimes, rotation_job,
};
use sigillr_pki::revocation::{CrlReason, RowStatus};
use sigillr_pki::{AnchorOrigin, LocalSealer, Sealer, TrustAnchors, TrustError};
use sigillr_private::CaStatusTable;
use sigillr_telemetry::{HostKind, RouteGroup, StatusClass};
use sigillr_telemetry::{Metrics, Telemetry, TelemetryConfig, TelemetryError};
use sigillr_web::{AppState, CertFiles, Origins, PublicState, TlsSettings};
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;

use crate::config::{Config, SealerChoice, TlsFiles};
use crate::service::Service;

/// Why the server did not come up.
#[derive(Debug)]
pub enum ServeError {
    /// `SIGILLR_ACCEPTED_ISSUERS` names a bundle that cannot be read or holds no certificate.
    AcceptedIssuers(TrustError),
    /// `SIGILLR_PUBLIC_ROOTS_FILE`, or the built-in bundle, cannot be read or holds no usable
    /// certificate (FTR-012).
    PublicRoots(TrustError),
    /// The listen address could not be bound.
    Bind(SocketAddr, std::io::Error),
    /// The listener failed (a server certificate could not be loaded, for instance).
    Io(std::io::Error),
    /// A provider setting was refused (the sealing key or a key lifetime).
    Oidc(String),
    /// `SIGILLR_SIGSTORE_ROOTS` names a bundle that cannot be read or holds no root (FEAT-043).
    Sigstore(String),
}

impl fmt::Display for ServeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ServeError::AcceptedIssuers(e) => {
                write!(f, "invalid setting SIGILLR_ACCEPTED_ISSUERS: {e}")
            }
            ServeError::PublicRoots(e) => write!(
                f,
                "invalid public roots (SIGILLR_PUBLIC_ROOTS_FILE or the built-in bundle): {e}"
            ),
            ServeError::Bind(addr, e) => write!(f, "cannot listen on {addr}: {e}"),
            ServeError::Io(e) => write!(f, "the listener stopped: {e}"),
            ServeError::Oidc(e) => write!(f, "{e}"),
            ServeError::Sigstore(e) => write!(f, "invalid setting SIGILLR_SIGSTORE_ROOTS: {e}"),
        }
    }
}

impl std::error::Error for ServeError {}

/// The process exit code for a serve failure: an unreadable issuer bundle is configuration (78),
/// anything else 1.
pub fn exit_code(e: &ServeError) -> u8 {
    match e {
        ServeError::AcceptedIssuers(_)
        | ServeError::PublicRoots(_)
        | ServeError::Oidc(_)
        | ServeError::Sigstore(_) => 78,
        ServeError::Bind(..) | ServeError::Io(_) => 1,
    }
}

/// The web app's state over the service: the login check over `person` (the login trust set
/// from [`trust_sets`]), the account dependencies, the form-token key and the service clock.
pub fn app_state(service: &Service, person: &Arc<TrustAnchors>) -> Result<AppState, ServeError> {
    let web = &service.config.web;
    let login = LoginCheck::new(
        service.index.clone(),
        Arc::clone(person),
        Arc::new(CaChecks::new(Arc::clone(&service.account))),
        Arc::clone(&service.clock),
    )
    // FTR-022: confirmation at login, parked keys and provisional registrations.
    .with_life(Arc::new(sigillr_account::binding::Life::new(
        Arc::clone(&service.account),
        lifecycle_policy(service),
    )));
    Ok(AppState {
        login: Arc::new(login),
        account: Arc::clone(&service.account),
        csrf: Arc::new(web.csrf_key.clone()),
        clock: Arc::clone(&service.clock),
        metrics: service.metrics.clone(),
        limiter: Arc::clone(&service.limiter),
        origins: origins(&service.config),
        directory_probation: service.config.directory.probation,
        operator: Arc::new(service.config.operator.clone()),
        keeps: Arc::new(service.config.keeps()),
    })
}

/// The two hosts' origins for the pages (FTR-019): `SIGILLR_PUBLIC_ORIGIN` and
/// `SIGILLR_CERT_ORIGIN` (the public origin when unset), each without a trailing `/`.
pub fn origins(config: &Config) -> Origins {
    let text = |u: &url::Url| u.as_str().trim_end_matches('/').to_owned();
    let public = text(&config.public_origin);
    Origins {
        cert: config
            .web
            .cert_origin
            .as_ref()
            .map_or_else(|| public.clone(), text),
        public,
    }
}

/// The lookup API's CA status over the private `ca_status` table (FEAT-017 T10): a fresh row's
/// status; no row, a stale row or the private store down is unknown, never good. A hold
/// (FTR-013) is read in the same query from `ca_holds`: `suspended`, whatever the row's age.
pub struct PrivateCaStatus {
    table: CaStatusTable,
    clock: Arc<dyn Clock>,
}

#[async_trait]
impl CaStatusSource for PrivateCaStatus {
    async fn state(&self, fp: &Fingerprint) -> CaState {
        match self.table.state(fp, self.clock.now()).await {
            Ok(st) => CaState {
                verdict: match st.fresh {
                    Some(row) => match row.status {
                        RowStatus::Good => CaVerdict::Good {
                            checked_at: row.checked_at,
                        },
                        RowStatus::Revoked if row.reason == Some(CrlReason::CertificateHold) => {
                            CaVerdict::Held
                        }
                        RowStatus::Revoked => CaVerdict::Revoked,
                        RowStatus::Unknown => CaVerdict::Unknown,
                    },
                    None => CaVerdict::Unknown,
                },
                suspended: st.suspended,
            },
            Err(e) => {
                tracing::warn!(error = %e, "ca_status unreadable: CA status unknown");
                CaState::UNKNOWN
            }
        }
    }
}

/// The `ApiState.ca_status` of the lookup API mounted on the service.
pub fn ca_status_source(service: &Service) -> Arc<dyn CaStatusSource> {
    Arc::new(PrivateCaStatus {
        table: service.private.ca_status(),
        clock: Arc::clone(&service.clock),
    })
}

/// The trust sets, built once at start (FTR-012), as `(person, client)`:
/// - `person`, for login: the operator's accepted issuers (`SIGILLR_ACCEPTED_ISSUERS`, none when
///   unset) and, when `SIGILLR_PUBLIC_ROOTS` is true, the public roots (the built-in bundle, or
///   `SIGILLR_PUBLIC_ROOTS_FILE`);
/// - `client`, for OIDC `tls_client_auth`: the operator's set only.
pub fn trust_sets(service: &Service) -> Result<(Arc<TrustAnchors>, Arc<TrustAnchors>), ServeError> {
    let web = &service.config.web;
    let operator = match &web.accepted_issuers {
        Some(path) => TrustAnchors::from_pem_file(path).map_err(ServeError::AcceptedIssuers)?,
        None => TrustAnchors::empty(),
    };
    let person = match (web.public_roots, &web.public_roots_file) {
        (true, None) => operator.with_public_roots(),
        (true, Some(path)) => operator.with_public_roots_from(path),
        (false, file) => {
            if file.is_some() {
                tracing::warn!("SIGILLR_PUBLIC_ROOTS_FILE is ignored: public roots are off");
            }
            Ok(operator)
        }
    }
    .map_err(ServeError::PublicRoots)?;
    tracing::info!(
        "accepted issuers: operator={} public={}",
        person.count(AnchorOrigin::Operator),
        person.count(AnchorOrigin::Public)
    );
    let client = person.operator_only();
    Ok((Arc::new(person), Arc::new(client)))
}

/// The authorisation code flow's settings (FEAT-019): the lifetimes and the refresh limits
/// (FEAT-020), refused above their decided bounds, and the screen, DPoP and assertion limits.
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
    let (refresh_idle, refresh_absolute) = sigillr_oidc::refresh::refresh_limits(
        d("SIGILLR_REFRESH_IDLE", l.refresh_idle)?,
        d("SIGILLR_REFRESH_ABSOLUTE", l.refresh_absolute)?,
    )
    .map_err(|e| ServeError::Oidc(format!("invalid setting {e}")))?;
    let o = &config.oidc;
    Ok(FlowConfig {
        lifetimes,
        refresh_idle,
        refresh_absolute,
        txn_ttl: d("SIGILLR_AUTHORIZE_TXN_TTL", o.authorize_txn_ttl)?,
        dpop_max_age: d("SIGILLR_DPOP_MAX_AGE", o.dpop_max_age)?,
        dpop_skew: d("SIGILLR_DPOP_SKEW", o.dpop_skew)?,
        assertion_max_lifetime: d(
            "SIGILLR_CLIENT_ASSERTION_MAX_LIFETIME",
            o.client_assertion_max_lifetime,
        )?,
        par_lifetime: d("SIGILLR_PAR_LIFETIME", o.par_lifetime)?,
        require_par: o.require_par,
        introspection_max_token_bytes: usize::try_from(o.introspection_max_token_bytes)
            .unwrap_or(usize::MAX),
        client_rps: o.client_rps,
    })
}

/// The name of the daily purge job (`sigillr jobs run purge`).
pub const PURGE_JOB: &str = "purge";

/// How often the daily purge runs.
pub const PURGE_EVERY: std::time::Duration = std::time::Duration::from_secs(24 * 60 * 60);

/// The daily purge: [`sigillr_private::PrivateStore::purge`] at the service clock's now (ended
/// grants past their retention, expired passkey challenges and expired second-factor
/// enrolments). A failure is logged and returned; the next tick tries again.
pub fn purge_job(service: &Service) -> sigillr_account::Job {
    let private = service.private.clone();
    let clock = Arc::clone(&service.clock);
    sigillr_account::Job {
        name: PURGE_JOB,
        every: PURGE_EVERY,
        run: Arc::new(move || {
            let private = private.clone();
            let clock = Arc::clone(&clock);
            Box::pin(async move {
                match private.purge(clock.now()).await {
                    Ok(n) => {
                        tracing::info!(deleted = n, "purged ended grants");
                        Ok(())
                    }
                    Err(e) => {
                        tracing::warn!(error = %e, "purge of ended grants failed");
                        Err(sigillr_account::JobError::Failed(format!("purge: {e}")))
                    }
                }
            })
        }),
    }
}

/// The name of the registry packing job (`sigillr jobs run registry-pack`), DEF-026.
pub const REGISTRY_PACK_JOB: &str = "registry-pack";

/// How often the registry packing job runs.
pub const REGISTRY_PACK_EVERY: std::time::Duration = std::time::Duration::from_secs(10 * 60);

/// One registry packing pass ([`sigillr_store::Registry::housekeep`]) on a blocking thread. A
/// pass already running (`busy`) is success; an error is logged at `warn` and returned.
pub fn registry_pack_job(service: &Service) -> sigillr_account::Job {
    let registry = Arc::clone(&service.registry);
    sigillr_account::Job {
        name: REGISTRY_PACK_JOB,
        every: REGISTRY_PACK_EVERY,
        run: Arc::new(move || {
            let registry = Arc::clone(&registry);
            Box::pin(async move {
                let pass = tokio::task::spawn_blocking(move || registry.housekeep()).await;
                match pass {
                    Ok(Ok(_)) => Ok(()),
                    Ok(Err(e)) => {
                        tracing::warn!(error = %e, "registry packing pass failed");
                        Err(sigillr_account::JobError::Failed(format!(
                            "registry-pack: {e}"
                        )))
                    }
                    Err(e) => {
                        tracing::warn!(error = %e, "registry packing pass did not finish");
                        Err(sigillr_account::JobError::Failed(format!(
                            "registry-pack: {e}"
                        )))
                    }
                }
            })
        }),
    }
}

/// The one scheduler of every periodic job, as `serve` runs it and `sigillr jobs run` runs one
/// of its jobs: the CA revocation sweep, key rotation, `oidc-gc`, the recovery finaliser, logout
/// dispatch, the operation outbox and the daily purge.
pub fn scheduler(service: &Service, provider: &Arc<Provider>) -> Scheduler {
    let mut jobs = Scheduler::new(service.private.clone(), Arc::clone(&service.clock));
    jobs.add(sweep_job(
        Arc::clone(&service.account),
        service.config.revocation.sweep_interval,
    ));
    // Under its lock `job:oidc-key-rotation` (ROTATION_LOCK).
    jobs.add(rotation_job(Arc::clone(&provider.keys)));
    jobs.add(sigillr_oidc::gc_job(
        service.private.clone(),
        Arc::clone(&service.clock),
    ));
    jobs.add(sigillr_account::finaliser_job(
        Arc::clone(&service.account),
        service.config.recovery.finaliser_interval,
    ));
    // Completes disables past their deadline (FEAT-036), under `job:disable-finaliser`.
    jobs.add(sigillr_account::disable::completion_job(
        Arc::clone(&service.account),
        service.config.disable.finaliser_interval,
    ));
    jobs.add(sigillr_oidc::logout::dispatch_job(logout_dispatcher(
        service, provider,
    )));
    // Commits queued registry operations, such as renew-2fa (FEAT-034).
    jobs.add(sigillr_account::renewal::outbox_job(Arc::clone(
        &service.account,
    )));
    jobs.add(purge_job(service));
    // Packs the registry's loose objects in-process (DEF-026), under `job:registry-pack`.
    jobs.add(registry_pack_job(service));
    // Reports, appeals and allowances (FEAT-048): the hourly purge, and the audit of decisions
    // the moderation CLI recorded, within a minute.
    jobs.add(sigillr_account::moderation::purge_job(
        Arc::new(sigillr_account::moderation::ModerationDeps::from(
            service.account.as_ref(),
        )),
        std::time::Duration::from_secs(3600),
    ));
    jobs.add(sigillr_account::moderation::audit_job(
        Arc::clone(&service.account),
        std::time::Duration::from_secs(60),
    ));
    // Expired organisation invitations and old invite codes (FEAT-046), hourly.
    jobs.add(sigillr_account::orgs::purge_job(
        Arc::clone(&service.account),
        std::time::Duration::from_secs(3600),
    ));
    // Finishes a user's key revocation that stopped between the registry and the private store
    // (FEAT-030), under `job:key-revocation-resume`.
    jobs.add(sigillr_account::key_revocation::resume_job(Arc::clone(
        &service.account,
    )));
    // FTR-022: parking identities with no valid key, under `job:identity-park`, and purging
    // unconfirmed provisional registrations, under `job:provisional-purge`.
    jobs.add(sigillr_account::park::park_job(Arc::clone(
        &service.account,
    )));
    jobs.add(sigillr_account::provisional::purge_job(Arc::clone(
        &service.account,
    )));
    // FTR-030: re-checking organisations' verified domains, under `job:domain-proof-recheck`.
    jobs.add(sigillr_account::domain_proof::recheck_job(Arc::clone(
        &service.account,
    )));
    jobs
}

/// The registry's lifecycle policy at its head (FTR-022): written once at start, never changed,
/// so it is read once here. `None` when it cannot be read (no binding end is then known).
pub fn lifecycle_policy(service: &Service) -> Option<sigillr_model::LifecyclePolicy> {
    let reader = service.registry.reader();
    match reader
        .snapshot(service.registry.head())
        .and_then(|s| s.lifecycle())
    {
        Ok(p) => p,
        Err(e) => {
            tracing::warn!(error = %e, "lifecycle policy unreadable");
            None
        }
    }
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
///
/// `person` and `client` are the sets from [`trust_sets`]: the refresh re-check uses `person`,
/// `tls_client_auth` only `client` (the operator's issuers).
pub fn oidc_provider(
    service: &Service,
    person: &Arc<TrustAnchors>,
    client: &Arc<TrustAnchors>,
) -> Result<Arc<Provider>, ServeError> {
    let config = &service.config;
    let o = &config.oidc;
    let keys = signing_keys(config, service.private.clone(), Arc::clone(&service.clock))?;
    let operator = match &o.clients_file {
        Some(path) => ClientRegistry::from_file_with(path, config.logout.allow_private_targets)
            .map_err(|e| ServeError::Oidc(format!("invalid setting SIGILLR_CLIENTS_FILE: {e}")))?,
        None => ClientRegistry::empty_with(config.logout.allow_private_targets),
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
    let limiter = Arc::new(sigillr_oidc::ClientLimiter::new(cfg.flow.client_rps));
    Ok(Arc::new(Provider {
        cfg: Arc::new(cfg),
        keys: Arc::new(keys),
        clients: Arc::new(clients),
        account: Arc::clone(&service.account),
        client_trust: Arc::clone(client),
        person_trust: Arc::clone(person),
        limiter,
    }))
}

/// The back-channel logout dispatcher (FEAT-028) over the service's private store, the
/// provider's clients and signing keys, `SIGILLR_LOGOUT_*`, the audit sink and the recorders.
pub fn logout_dispatcher(
    service: &Service,
    provider: &Provider,
) -> Arc<sigillr_oidc::logout::LogoutDispatcher> {
    Arc::new(sigillr_oidc::logout::LogoutDispatcher::new(
        service.private.clone(),
        Arc::clone(&provider.clients),
        Arc::clone(&provider.keys),
        service.config.logout.clone(),
        Arc::clone(&service.account.audit),
        Arc::clone(&service.clock),
        service.config.public_origin.clone(),
        service.metrics.clone(),
    ))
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
        public_only: false,
    }
}

/// Binds `SIGILLR_LISTEN`.
pub async fn bind(config: &Config) -> Result<TcpListener, ServeError> {
    TcpListener::bind(config.listen)
        .await
        .map_err(|e| ServeError::Bind(config.listen, e))
}

/// The public host's routes: `/openapi.json` (the merged contract), then the lookup API's two
/// `/v1` routes, `/docs`, `/healthz` and `/readyz` as the fallback. None asks for a client
/// certificate, and none is mounted on the certificate host.
///
/// The CA status source stays unset until the revocation item (FEAT-017) provides it.
// The read-only `/registry.git` route (the store item) is merged in here.
pub fn public_routes(
    service: &Service,
    sigstore: Option<Arc<sigillr_api::sigstore::SigstoreCfg>>,
) -> axum::Router {
    let api = sigillr_api::router(api_state(service, sigstore));
    crate::contract::contract_router().fallback_service(api)
}

/// The lookup API's state over the service; the public pages (FTR-019) share it, so a page
/// answers as its JSON does.
pub fn api_state(
    service: &Service,
    sigstore: Option<Arc<sigillr_api::sigstore::SigstoreCfg>>,
) -> sigillr_api::ApiState {
    let state = sigillr_api::ApiState::new(
        Arc::new(sigillr_api::IndexSource::new(
            service.index.clone(),
            service.registry.reader().clone(),
            service.config.index.catchup_timeout,
        )),
        service.registry.reader().clone(),
        Arc::new(service.clone()),
    )
    .with_cache_max_age(service.config.lookup_cache_max_age)
    .with_metrics(service.metrics.clone())
    .with_ca_status(ca_status_source(service))
    .with_limiter(service.limiter.clone())
    .with_instance(Arc::new(crate::instance::FileInstanceSource::new(
        service.config.clone(),
    )))
    .with_nip05_source(service.index.clone())
    .with_directory(service.config.directory)
    // FTR-022: provisional registrations answer lookups; a mirror never sets this.
    .with_provisional(Arc::new(
        sigillr_account::provisional::ProvisionalLookups::new(Arc::clone(&service.account)),
    ));
    match sigstore {
        Some(cfg) => state.with_sigstore(cfg),
        None => state,
    }
}

/// The Sigstore resolver's roots and limits (FEAT-043), loaded once at start:
/// `SIGILLR_SIGSTORE_ROOTS` unset is `None` (the resolver answers 501); a bundle that cannot be
/// read or holds no root is [`ServeError::Sigstore`]. Each root's subject and SHA-256 are logged.
pub fn sigstore_cfg(
    service: &Service,
) -> Result<Option<Arc<sigillr_api::sigstore::SigstoreCfg>>, ServeError> {
    let settings = &service.config.sigstore;
    let Some(path) = &settings.roots else {
        return Ok(None);
    };
    let roots = sigillr_api::sigstore::TrustRoots::load(path)
        .map_err(|e| ServeError::Sigstore(e.to_string()))?;
    for der in roots.anchors_der() {
        let subject = sigillr_pki::cert::subject_dn(der).unwrap_or_default();
        let sha256: String = sigillr_model::id::sha256(der)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        tracing::info!(subject = %subject, sha256 = %sha256, "sigstore trust root");
    }
    Ok(Some(Arc::new(sigillr_api::sigstore::SigstoreCfg {
        roots,
        max_cert_bytes: settings.max_cert_bytes,
        max_chain_depth: settings.max_chain_depth,
    })))
}

/// Serves both hosts on `listener` until `shutdown` completes, then gives requests in flight
/// `SIGILLR_SHUTDOWN_GRACE`. The public host serves the merged `/openapi.json`, the lookup API
/// and the OIDC discovery, JWKS, token and userinfo; in single-host mode the certificate host
/// serves both. The signing keys are bootstrapped first, and the one scheduler rotates them
/// hourly until shutdown.
pub async fn run(
    service: &Service,
    listener: TcpListener,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> Result<(), ServeError> {
    let (person, client) = trust_sets(service)?;
    let state = app_state(service, &person)?;
    let tls = tls_settings(&service.config);
    let provider = oidc_provider(service, &person, &client)?;
    bootstrap_keys(service, &provider).await;
    let sigstore = sigstore_cfg(service)?;
    let public = public_routes(service, sigstore.clone())
        .merge(sigillr_oidc::public_routes(Arc::clone(&provider)))
        .merge(sigillr_web::public_page_routes(PublicState {
            api: api_state(service, sigstore),
            origins: state.origins.clone(),
            operator: Arc::clone(&state.operator),
            keeps: Arc::clone(&state.keeps),
            clock: Arc::clone(&state.clock),
        }))
        // FEAT-047: the generated icons, outside the pages' headers and the directory's limiter
        .merge(sigillr_web::icons::router());
    let cert_host = sigillr_web::cert_host_routes(state.clone())
        .merge(sigillr_oidc::cert_host_routes(Arc::clone(&provider), state))
        .merge(crate::contract::contract_router());
    // MNT-008: every request on both hosts is timed, fallbacks and 404s included; the pool and
    // slow-hash gauges are read from the service for as long as it serves.
    let public = timed(public, &service.metrics, HostKind::Public);
    let cert_host = timed(cert_host, &service.metrics, HostKind::Cert);
    let _observers = service.metrics.observe(Arc::new(service.clone()));
    let jobs = scheduler(service, &provider);
    // The daily purge also runs once at start, as it did before it was a scheduler job.
    let first_purge = purge_job(service).run;
    tokio::spawn(async move {
        let _ = first_purge().await;
    });
    let stop_jobs = CancellationToken::new();
    let jobs = jobs.spawn(stop_jobs.clone());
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
    stop_jobs.cancel();
    if let Err(e) = jobs.await {
        tracing::warn!(error = %e, "the job scheduler did not stop cleanly");
    }
    // The audit uploader is its own task (FTR-001's Design); flush what it can.
    service
        .shutdown_audit(service.config.web.shutdown_grace)
        .await;
    served
}

/// `router` with [`request_timer`] around all of it (MNT-008).
pub(crate) fn timed(router: axum::Router, metrics: &Metrics, host: HostKind) -> axum::Router {
    router.layer(axum::middleware::from_fn_with_state(
        (metrics.clone(), host),
        request_timer,
    ))
}

/// Records how long the inner service took to answer, by host, route group (from the path, a
/// closed list: never the path itself) and status class (MNT-008). A panic in the inner service
/// is not timed.
pub async fn request_timer(
    axum::extract::State((metrics, host)): axum::extract::State<(Metrics, HostKind)>,
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    let started = std::time::Instant::now();
    let route = RouteGroup::of(req.uri().path());
    let res = next.run(req).await;
    metrics.http_request(
        host,
        route,
        StatusClass::of(res.status().as_u16()),
        started.elapsed(),
    );
    res
}

/// The exporter behind the service's [`Metrics`] (FEAT-024), kept so shutdown can flush it.
pub struct Exporter {
    /// The recorders to put in `StartOptions.metrics`; `None` when the caller injected its own.
    pub metrics: Option<Metrics>,
    telemetry: Option<Telemetry>,
}

impl Exporter {
    /// Flushes the last metrics (at most five seconds) and stops the exporter. A no-op when
    /// metrics are off or were injected.
    pub async fn shutdown(self) {
        if let Some(t) = self.telemetry {
            t.shutdown().await;
        }
    }
}

/// Starts telemetry from the environment (`OTEL_EXPORTER_OTLP_ENDPOINT`, ...) unless the caller
/// injected its own `Metrics`. With no endpoint set the metrics are off (no-op) and the server
/// still starts; an unparsable setting is an error naming it. Call inside the Tokio runtime.
pub fn start_exporter(
    injected: Option<Metrics>,
    version: &'static str,
) -> Result<Exporter, TelemetryError> {
    start_exporter_with(injected, TelemetryConfig::from_env(version))
}

/// [`start_exporter`] over an already read configuration.
pub fn start_exporter_with(
    injected: Option<Metrics>,
    config: Result<TelemetryConfig, TelemetryError>,
) -> Result<Exporter, TelemetryError> {
    if injected.is_some() {
        return Ok(Exporter {
            metrics: injected,
            telemetry: None,
        });
    }
    let telemetry = Telemetry::start(config?)?;
    Ok(Exporter {
        metrics: Some(telemetry.metrics.clone()),
        telemetry: Some(telemetry),
    })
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

#[cfg(test)]
mod tests {
    use sigillr_account::jobs::ROUTINE_BELOW;

    /// DEF-027 R-5 supporting: the shipped jobs that run every few seconds are routine (their
    /// successful runs log at DEBUG); the daily purge is not.
    #[test]
    fn shipped_frequent_jobs_are_routine() {
        assert!(sigillr_oidc::logout::LogoutConfig::default().poll_every < ROUTINE_BELOW);
        assert!(sigillr_account::renewal::OUTBOX_EVERY < ROUTINE_BELOW);
        assert!(super::PURGE_EVERY >= ROUTINE_BELOW);
    }
}
