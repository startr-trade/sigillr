//! What `sigillr serve` runs after [`Service::start`] (FEAT-016): build the web app's
//! [`AppState`] from the service, bind the one port, serve both hosts on it, and shut down
//! gracefully.
//!
//! The CA revocation check is [`CaChecks`] over the service's checker (FEAT-017), and the CA
//! revocation sweep runs on the [`Scheduler`] for as long as the server does.

use std::fmt;
use std::future::Future;
use std::net::SocketAddr;
use std::sync::Arc;

use sigillr_account::{CaChecks, LoginCheck, Scheduler, sweep_job};
use sigillr_api::ca::{CaStatusSource, CaVerdict, async_trait};
use sigillr_model::{Clock, Fingerprint};
use sigillr_pki::revocation::RowStatus;
use sigillr_pki::{TrustAnchors, TrustError};
use sigillr_private::CaStatusTable;
use sigillr_telemetry::{Metrics, Telemetry, TelemetryConfig, TelemetryError};
use sigillr_web::{AppState, CertFiles, TlsSettings};
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;

use crate::config::{Config, TlsFiles};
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
}

impl fmt::Display for ServeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ServeError::AcceptedIssuers(e) => {
                write!(f, "invalid setting SIGILLR_ACCEPTED_ISSUERS: {e}")
            }
            ServeError::Bind(addr, e) => write!(f, "cannot listen on {addr}: {e}"),
            ServeError::Io(e) => write!(f, "the listener stopped: {e}"),
        }
    }
}

impl std::error::Error for ServeError {}

/// The process exit code for a serve failure: an unreadable issuer bundle is configuration (78),
/// anything else 1.
pub fn exit_code(e: &ServeError) -> u8 {
    match e {
        ServeError::AcceptedIssuers(_) => 78,
        ServeError::Bind(..) | ServeError::Io(_) => 1,
    }
}

/// The web app's state over the service: the login check (accepted issuers from
/// `SIGILLR_ACCEPTED_ISSUERS`, none when unset), the account dependencies, the form-token key and
/// the service clock.
pub fn app_state(service: &Service) -> Result<AppState, ServeError> {
    let web = &service.config.web;
    let trust = match &web.accepted_issuers {
        Some(path) => TrustAnchors::from_pem_file(path).map_err(ServeError::AcceptedIssuers)?,
        None => TrustAnchors::empty(),
    };
    let login = LoginCheck::new(
        service.index.clone(),
        Arc::new(trust),
        Arc::new(CaChecks::new(Arc::clone(&service.account))),
        Arc::clone(&service.clock),
    );
    Ok(AppState {
        login: Arc::new(login),
        account: Arc::clone(&service.account),
        csrf: Arc::new(web.csrf_key.clone()),
        clock: Arc::clone(&service.clock),
        metrics: service.metrics.clone(),
    })
}

/// The lookup API's CA status over the private `ca_status` table (FEAT-017 T10): a fresh row's
/// status; no row, a stale row or the private store down is unknown, never good.
pub struct PrivateCaStatus {
    table: CaStatusTable,
    clock: Arc<dyn Clock>,
}

#[async_trait]
impl CaStatusSource for PrivateCaStatus {
    async fn status(&self, fp: &Fingerprint) -> CaVerdict {
        match self.table.fresh(fp, self.clock.now()).await {
            Ok(Some(row)) => match row.status {
                RowStatus::Good => CaVerdict::Good {
                    checked_at: row.checked_at,
                },
                RowStatus::Revoked => CaVerdict::Revoked,
                RowStatus::Unknown => CaVerdict::Unknown,
            },
            Ok(None) => CaVerdict::Unknown,
            Err(e) => {
                tracing::warn!(error = %e, "ca_status unreadable: CA status unknown");
                CaVerdict::Unknown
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

/// The public host's routes: `/openapi.json` (the merged contract), then the lookup API's two
/// `/v1` routes, `/docs`, `/healthz` and `/readyz` as the fallback. None asks for a client
/// certificate, and none is mounted on the certificate host.
///
/// The CA status source stays unset until the revocation item (FEAT-017) provides it.
// The read-only `/registry.git` route (the store item) is merged in here.
pub fn public_routes(service: &Service) -> axum::Router {
    let api = sigillr_api::router(sigillr_api::ApiState {
        index: service.index.clone(),
        reader: service.registry.reader().clone(),
        cache_max_age: service.config.lookup_cache_max_age,
        catchup_timeout: service.config.index.catchup_timeout,
        metrics: service.metrics.clone(),
        readiness: Arc::new(service.clone()),
        ca_status: Some(ca_status_source(service)),
    });
    sigillr_web::api::contract_router().fallback_service(api)
}

/// Serves both hosts on `listener` until `shutdown` completes, then gives requests in flight
/// `SIGILLR_SHUTDOWN_GRACE`. The public host serves the merged `/openapi.json` and the lookup
/// API (the OIDC discovery mounts there later); in single-host mode the certificate host serves both.
pub async fn run(
    service: &Service,
    listener: TcpListener,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> Result<(), ServeError> {
    let state = app_state(service)?;
    let tls = tls_settings(&service.config);
    let public = public_routes(service);
    let cert_host = sigillr_web::cert_host_routes(state);
    // Periodic jobs are added to this one scheduler.
    let mut jobs = Scheduler::new(service.private.clone(), Arc::clone(&service.clock));
    jobs.add(sweep_job(
        Arc::clone(&service.account),
        service.config.revocation.sweep_interval,
    ));
    jobs.add(sigillr_account::finaliser_job(
        Arc::clone(&service.account),
        service.config.recovery.finaliser_interval,
    ));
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
    served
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
