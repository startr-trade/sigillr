//! The running service's composition (FEAT-022): the registry, the index and the private store,
//! opened from a [`Config`] in order, with the one write path every item mounts on: the
//! [`AccountDeps`] it builds (FEAT-016), which every account function takes.

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use sigillr_account::{AccountConfig, AccountDeps};
use sigillr_api::health::AuditReadiness;
use sigillr_audit::{AuditError, S3AuditSink};
use sigillr_index::{Index, IndexError};
use sigillr_model::{AuditSink, Clock, SystemClock, TracingAuditSink, UserId};
use sigillr_pki::revocation::fetch::{Fetch, HttpFetch, HttpFetchError};
use sigillr_pki::revocation::{RevocationChecker, RevocationConfig};
use sigillr_private::{PrivateError, PrivateStore};
use sigillr_store::{Committed, Edit, Registry, StoreError};
use sigillr_telemetry::Metrics;
use time::OffsetDateTime;

use crate::config::{Config, ConfigError};

/// How often the private store's ended grants are purged.
const PURGE_EVERY: Duration = Duration::from_secs(24 * 60 * 60);

/// How often the audit backlog gauges are refreshed.
const AUDIT_METRICS_EVERY: Duration = Duration::from_secs(15);

/// When the first in-process full rehash of the registry runs after start (DEF-007).
const REHASH_FIRST_AFTER: Duration = Duration::from_secs(600);
/// How often the full rehash runs after the first.
const REHASH_EVERY: Duration = Duration::from_secs(86_400);
/// How often the registry-verified gauge is refreshed from the reader's integrity.
const INTEGRITY_METRICS_EVERY: Duration = Duration::from_secs(15);

/// When the in-process full rehash runs; `None` in [`StartOptions`]: the constants.
#[derive(Clone, Copy, Debug)]
pub struct RehashSchedule {
    /// The wait before the first pass.
    pub first_after: Duration,
    /// The wait between passes.
    pub every: Duration,
}

/// Why the service did not start.
#[derive(Debug)]
pub enum StartError {
    /// The configuration was refused (exit 78).
    Config(ConfigError),
    /// The registry could not be opened, e.g. `Locked` or a foreign commit (exit 1).
    Registry(StoreError),
    /// The index database stayed unreachable, or the index could not be brought up (exit 1).
    Index(IndexError),
    /// The private store's connection settings were refused (exit 1).
    Private(PrivateError),
    /// The CA revocation fetcher could not be built.
    Revocation(HttpFetchError),
    /// The audit spool could not be opened or recovered (locked by another process, a broken
    /// chain, an I/O error) or the audit sink could not be set up.
    Audit(AuditError),
}

impl fmt::Display for StartError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            StartError::Config(e) => write!(f, "{e}"),
            StartError::Registry(e) => write!(f, "cannot open the registry: {e}"),
            StartError::Index(e) => write!(f, "cannot bring up the index: {e}"),
            StartError::Private(e) => write!(f, "cannot reach the private store: {e}"),
            StartError::Revocation(e) => write!(f, "{e}"),
            StartError::Audit(e) => write!(f, "cannot start the audit sink: {e}"),
        }
    }
}

impl std::error::Error for StartError {}

impl From<ConfigError> for StartError {
    fn from(e: ConfigError) -> Self {
        StartError::Config(e)
    }
}

/// The process exit code for a start-up failure: configuration 78 (EX_CONFIG), anything else 1.
pub fn exit_code(e: &StartError) -> i32 {
    match e {
        StartError::Config(_) => 78,
        StartError::Registry(_)
        | StartError::Index(_)
        | StartError::Private(_)
        | StartError::Revocation(_)
        | StartError::Audit(_) => 1,
    }
}

/// Whether the service can answer: the `/readyz` body, defined where the route is.
pub use sigillr_api::health::Readiness;

/// What a caller may inject into [`Service::start_with`]; every field `None` is the production
/// default. Later items add a field, so build it from `StartOptions::default()` and set fields.
#[derive(Default)]
#[non_exhaustive]
pub struct StartOptions {
    /// The clock; `None`: the system clock.
    pub clock: Option<Arc<dyn Clock>>,
    /// The CA revocation fetcher; `None`: over HTTP ([`HttpFetch`]).
    pub fetch: Option<Arc<dyn Fetch>>,
    /// The recorders; `None`: no-op.
    pub metrics: Option<Metrics>,
    /// The audit sink; `None`: from the configuration, the S3 sink when
    /// `SIGILLR_AUDIT_S3_ENDPOINT` is set, else the tracing sink (development only).
    pub audit: Option<Arc<dyn AuditSink>>,
    /// The full-rehash schedule (DEF-007), a test hook; `None`: once 10 minutes after start,
    /// then every 24 hours.
    pub rehash: Option<RehashSchedule>,
}

/// Which audit sink the service writes to.
#[derive(Clone)]
pub enum AuditSinkKind {
    /// Events are only logged: a development instance without object storage.
    Tracing,
    /// The object-locked bucket, through the durable spool (FTR-001).
    S3(Arc<S3AuditSink>),
    /// A sink given in [`StartOptions::audit`].
    Injected,
}

/// The composed service. Cheap to clone.
#[derive(Clone)]
pub struct Service {
    /// The configuration, read once.
    pub config: Arc<Config>,
    /// The registry repository.
    pub registry: Arc<Registry>,
    /// The disposable index.
    pub index: Index,
    /// The private store.
    pub private: PrivateStore,
    /// The clock every account function and the login check read.
    pub clock: Arc<dyn Clock>,
    /// The account dependencies over the same registry, index and private store; its
    /// `commit_and_index` is the one write path.
    pub account: Arc<AccountDeps>,
    /// The recorders (FEAT-024), shared with `account`.
    pub metrics: Metrics,
    /// The audit sink `account.audit` writes to.
    pub audit: AuditSinkKind,
}

impl Service {
    /// Opens the registry (on a blocking thread), connects the index and brings it to the
    /// registry's head, prepares the private store without connecting and checks its migrations (an
    /// unreachable or unmigrated store is logged, not fatal), then spawns the index follower and the daily purge.
    pub async fn start(config: Config) -> Result<Service, StartError> {
        Service::start_with(config, StartOptions::default()).await
    }

    /// [`Service::start`] with the given recorders; the exporter's own start-up
    /// (FEAT-024) hands its `Metrics` in here.
    pub async fn start_with_metrics(
        config: Config,
        clock: Arc<dyn Clock>,
        metrics: Metrics,
    ) -> Result<Service, StartError> {
        let o = StartOptions {
            clock: Some(clock),
            metrics: Some(metrics),
            ..StartOptions::default()
        };
        Service::start_with(config, o).await
    }

    /// [`Service::start`] with the given clock; tests pass a fixed one.
    pub async fn start_with_clock(
        config: Config,
        clock: Arc<dyn Clock>,
    ) -> Result<Service, StartError> {
        let o = StartOptions {
            clock: Some(clock),
            ..StartOptions::default()
        };
        Service::start_with(config, o).await
    }

    /// [`Service::start_with_clock`] with the CA revocation fetcher; `None`: over HTTP
    /// ([`HttpFetch`]). Tests pass a fixture fetcher.
    pub async fn start_with_fetch(
        config: Config,
        clock: Arc<dyn Clock>,
        fetch: Option<Arc<dyn Fetch>>,
    ) -> Result<Service, StartError> {
        let o = StartOptions {
            clock: Some(clock),
            fetch,
            ..StartOptions::default()
        };
        Service::start_with(config, o).await
    }

    /// Both: the given recorders and the CA revocation fetcher.
    pub async fn start_with_metrics_and_fetch(
        config: Config,
        clock: Arc<dyn Clock>,
        metrics: Metrics,
        fetch: Option<Arc<dyn Fetch>>,
    ) -> Result<Service, StartError> {
        let o = StartOptions {
            clock: Some(clock),
            metrics: Some(metrics),
            fetch,
            ..StartOptions::default()
        };
        Service::start_with(config, o).await
    }

    /// The one start-up body; every other constructor fills a field of `opts` and calls this.
    pub async fn start_with(config: Config, opts: StartOptions) -> Result<Service, StartError> {
        let clock: Arc<dyn Clock> = opts.clock.unwrap_or_else(|| Arc::new(SystemClock));
        let fetch = opts.fetch;
        let metrics = opts.metrics.unwrap_or_else(Metrics::noop);
        let reg_cfg = config.registry.clone();
        let registry = tokio::task::spawn_blocking(move || Registry::open(&reg_cfg))
            .await
            .unwrap_or_else(|e| rethrow(e))
            .map_err(|e| {
                if is_integrity(&e) {
                    metrics.registry_verified(false);
                }
                StartError::Registry(e)
            })?;
        let registry = Arc::new(registry);

        let index_cfg = sigillr_index::IndexConfig {
            database_url: config.index.database_url.clone(),
            max_connections: config.index.max_connections,
            follow_interval: config.index.follow_interval,
            catchup_timeout: config.index.catchup_timeout,
        };
        let index = Index::connect(index_cfg)
            .await
            .map_err(StartError::Index)?
            .with_metrics(metrics.clone());
        let state = index
            .ensure(registry.reader(), registry.head())
            .await
            .map_err(|e| {
                if matches!(&e, IndexError::Store(s) if is_integrity(s)) {
                    metrics.registry_verified(false);
                }
                StartError::Index(e)
            })?;
        tracing::info!(commit = %state.commit, "index ready");

        // Lazy: an unreachable private store does not stop start-up (readiness reports it).
        let private =
            PrivateStore::connect_lazy(config.private.clone()).map_err(StartError::Private)?;
        if let Err(e) = private.check_migrated().await {
            tracing::error!(error = %e, "private store not migrated; the OIDC routes answer 503");
        }

        index.follow(Arc::clone(&registry));
        let purger = private.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(PURGE_EVERY);
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                tick.tick().await;
                match purger.purge(OffsetDateTime::now_utc()).await {
                    Ok(n) => tracing::info!(deleted = n, "purged ended grants"),
                    Err(e) => tracing::warn!(error = %e, "purge of ended grants failed"),
                }
            }
        });

        let (audit, audit_kind): (Arc<dyn AuditSink>, AuditSinkKind) = match (
            opts.audit,
            &config.audit,
        ) {
            (Some(sink), _) => (sink, AuditSinkKind::Injected),
            (None, Some(cfg)) => {
                let sink = Arc::new(
                    S3AuditSink::start(cfg.clone(), Arc::clone(&clock))
                        .map_err(StartError::Audit)?,
                );
                tracing::info!(
                    instance = sink.instance(),
                    "audit events go to the object store"
                );
                spawn_audit_metrics(Arc::clone(&sink), Arc::clone(&clock), metrics.clone());
                (sink.clone() as Arc<dyn AuditSink>, AuditSinkKind::S3(sink))
            }
            (None, None) => {
                tracing::warn!(
                    "SIGILLR_AUDIT_S3_ENDPOINT is unset: audit events are only logged (development only)"
                );
                (Arc::new(TracingAuditSink), AuditSinkKind::Tracing)
            }
        };
        let key_ticket_ttl = time::Duration::try_from(config.web.key_ticket_ttl)
            .unwrap_or(sigillr_account::DEFAULT_KEY_TICKET_TTL);
        // FEAT-032: TOTP secrets are sealed by the Transit engine when one is configured; without
        // one the local sealer stands in (with a key that lives only in this process) and
        // enrolment refuses with `KmsRequired`, as only a KMS may seal them.
        let sf = &config.second_factor;
        // A Transit engine that cannot be set up is logged, not fatal: two-factor answers 503
        // and certificate login continues.
        let transit = sf
            .transit
            .clone()
            .map(sigillr_pki::TransitSealer::new)
            .transpose()
            .unwrap_or_else(|e| {
                tracing::error!(error = %e, "the TOTP key service cannot be used; two-factor is unavailable");
                None
            });
        let (sealer, key_ref): (Arc<dyn sigillr_pki::Sealer>, String) = match transit {
            Some(transit) => {
                let key_ref = transit.key_ref().to_owned();
                (Arc::new(transit), key_ref)
            }
            None => {
                let key = sigillr_pki::crypto::random_bytes::<32>();
                let local = sigillr_pki::LocalSealer::from_base64(&base64::Engine::encode(
                    &base64::engine::general_purpose::STANDARD,
                    key,
                ))
                .expect("32 random bytes make a local sealing key");
                (
                    Arc::new(local),
                    sigillr_account::second_factor::DEFAULT_TOTP_KEY_REF.to_owned(),
                )
            }
        };
        let dur = |d: std::time::Duration, dflt: time::Duration| {
            time::Duration::try_from(d).unwrap_or(dflt)
        };
        let second_factor = sigillr_account::SecondFactorConfig {
            policy: sigillr_account::second_factor::AttemptPolicy {
                max_failures: sf.max_failures,
                window: dur(sf.window, sigillr_account::second_factor::DEFAULT_WINDOW),
                lockout: dur(sf.lockout, sigillr_account::second_factor::DEFAULT_LOCKOUT),
            },
            enrol_ttl: dur(
                sf.enrol_ttl,
                sigillr_account::second_factor::DEFAULT_ENROL_TTL,
            ),
            issuer: sf.issuer.clone(),
            hash: sigillr_account::second_factor::RecoveryHashParams {
                m_kib: sf.argon2_m_kib,
                t: sf.argon2_t,
                p: sf.argon2_p,
            },
            key_ref,
        };
        let slow_hash = Arc::new(tokio::sync::Semaphore::new(
            usize::try_from(sf.slow_hash_concurrency)
                .unwrap_or(sigillr_account::second_factor::DEFAULT_SLOW_HASH_CONCURRENCY),
        ));
        let rev = &config.revocation;
        let rev_cfg = RevocationConfig {
            max_cache_age: config.lifetimes.revocation_cache_max,
            skew: rev.skew,
            fetch_timeout: rev.fetch_timeout,
            total_timeout: rev.total_timeout,
            crl_cache_bytes: rev.crl_cache_bytes,
            allow_private_addresses: rev.allow_private_addresses,
            ..RevocationConfig::default()
        };
        let fetch: Arc<dyn Fetch> = match fetch {
            Some(f) => f,
            None => Arc::new(HttpFetch::new(&rev_cfg).map_err(StartError::Revocation)?),
        };
        let ca_checks = Arc::new(RevocationChecker::new(
            rev_cfg,
            fetch,
            Arc::new(private.ca_status()),
            Arc::clone(&clock),
        ));
        let account = Arc::new(AccountDeps {
            reader: registry.reader().clone(),
            registry: Arc::clone(&registry),
            index: index.clone(),
            private: private.clone(),
            clock: Arc::clone(&clock),
            audit,
            metrics: metrics.clone(),
            cfg: Arc::new(AccountConfig {
                key_ticket_ttl,
                second_factor,
                recovery: sigillr_account::RecoveryConfig {
                    waiting_window: time::Duration::try_from(config.lifetimes.waiting_window)
                        .unwrap_or(sigillr_account::recovery::DEFAULT_WAITING_WINDOW),
                    finaliser_interval: config.recovery.finaliser_interval,
                    max_failures_per_day: config.recovery.max_failures_per_day,
                },
                renewal: sigillr_account::RenewalConfig {
                    pending_ttl: time::Duration::seconds(i64::from(
                        config.second_factor.renew_pending_ttl_secs,
                    )),
                    per_hour: config.second_factor.renew_per_hour,
                },
                passkey: passkey_config(config.web.cert_origin.as_ref(), &config.public_origin),
            }),
            sealer,
            slow_hash,
            ca_checks: Some(ca_checks),
        });

        metrics.registry_verified(true);
        spawn_integrity_metrics(registry.reader().clone(), metrics.clone());
        spawn_rehash(
            Arc::clone(&registry),
            metrics.clone(),
            opts.rehash.unwrap_or(RehashSchedule {
                first_after: REHASH_FIRST_AFTER,
                every: REHASH_EVERY,
            }),
        );

        Ok(Service {
            config: Arc::new(config),
            registry,
            index,
            private,
            clock,
            account,
            metrics,
            audit: audit_kind,
        })
    }

    /// Flushes the audit sink at shutdown: closes the open segment and uploads what it can
    /// within `grace`; the rest stays spooled for the next start.
    pub async fn shutdown_audit(&self, grace: Duration) {
        if let AuditSinkKind::S3(sink) = &self.audit {
            sink.shutdown(grace).await;
        }
    }

    /// The audit detail of `/readyz`, and a problem line when audited actions are refused or
    /// uploading has stopped. It never makes the service unready.
    fn audit_readiness(&self, problems: &mut Vec<String>) -> AuditReadiness {
        match &self.audit {
            AuditSinkKind::Tracing => AuditReadiness::tracing(),
            AuditSinkKind::Injected => AuditReadiness::s3(self.account.audit.accepting(), false),
            AuditSinkKind::S3(sink) => {
                let h = sink.health();
                if !h.accepting {
                    problems.push(
                        "audit: the spool is short of room; audited actions are refused".to_owned(),
                    );
                }
                if h.upload_halted {
                    problems.push(
                        "audit: upload stopped, an object with other contents holds a segment's key"
                            .to_owned(),
                    );
                }
                AuditReadiness::s3(h.accepting, h.upload_halted)
            }
        }
    }

    /// The one write path: commits `f`'s edit for `user_id` on a blocking thread at the
    /// service clock's time, then applies the new head to the index. An apply failure is logged
    /// and left to the follower. Delegates to [`AccountDeps::commit_and_index`].
    pub async fn commit_and_index<F>(&self, user_id: &UserId, f: F) -> Result<Committed, StoreError>
    where
        F: FnOnce(&mut Edit<'_>) -> Result<(), StoreError> + Send + 'static,
    {
        self.account.commit_and_index(user_id, f).await
    }

    /// The registry open and readable; the index reachable and no more than the catch-up
    /// timeout behind its head; the private store reported but not required.
    pub async fn readiness(&self) -> Readiness {
        let mut problems = Vec::new();
        let not_verified = self.registry.reader().integrity().not_verified();
        let registry = match (not_verified, self.registry.reader().head()) {
            (Some(id), _) => {
                problems.push(format!(
                    "registry: not verified: object {id} does not match its content"
                ));
                false
            }
            (None, Ok(_)) => true,
            (None, Err(e)) => {
                problems.push(format!("registry: {e}"));
                false
            }
        };
        let head = self.registry.head();
        let index = match self.index.state().await {
            Ok(s) if s.commit == head => true,
            // nothing more is read from a registry that is not verified: no catch-up
            Ok(_) if not_verified.is_some() => {
                problems.push("index: not updated while the registry is not verified".into());
                false
            }
            Ok(_) => match self.index.catch_up(self.registry.reader(), head).await {
                Ok(_) => true,
                Err(e) => {
                    problems.push(format!("index: {e}"));
                    false
                }
            },
            Err(e) => {
                problems.push(format!("index: {e}"));
                false
            }
        };
        let private = match self.private.check_migrated().await {
            Ok(()) => true,
            Err(e) => {
                problems.push(format!("private store: {e}"));
                false
            }
        };
        let audit = self.audit_readiness(&mut problems);
        Readiness::new(registry, index, private, problems).with_audit(audit)
    }
}

/// Refreshes the audit backlog gauges (`sigillr.audit.spool_bytes`,
/// `sigillr.audit.oldest_unuploaded_age`) every [`AUDIT_METRICS_EVERY`] while the sink lives.
fn spawn_audit_metrics(sink: Arc<S3AuditSink>, clock: Arc<dyn Clock>, metrics: Metrics) {
    let sink = Arc::downgrade(&sink);
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(AUDIT_METRICS_EVERY);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tick.tick().await;
            let Some(sink) = sink.upgrade() else { return };
            let h = sink.health();
            let age = h
                .oldest_unuploaded_at
                .and_then(|t| Duration::try_from(clock.now() - t).ok());
            metrics.audit_backlog(h.spooled_bytes, age);
        }
    });
}

/// Whether `e` says the registry's content does not match its names (DEF-007).
fn is_integrity(e: &StoreError) -> bool {
    matches!(
        e,
        StoreError::ObjectMismatch { .. } | StoreError::NotVerified { .. }
    )
}

/// Refreshes `sigillr.registry.verified` from the reader's integrity every
/// [`INTEGRITY_METRICS_EVERY`].
fn spawn_integrity_metrics(reader: sigillr_store::Reader, metrics: Metrics) {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(INTEGRITY_METRICS_EVERY);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tick.tick().await;
            metrics.registry_verified(reader.integrity().not_verified().is_none());
        }
    });
}

/// The full rehash (DEF-007): after `first_after`, then every `every`, every object reachable
/// from the head is read and checked, on a blocking thread and with no lock. A mismatch is
/// recorded (and logged) by the reader's integrity, and the task stops. A missing object gets
/// one retry after 1 s (a concurrent `git gc` may be packing it); a second one, or any other
/// error, is logged at warn and the next pass is awaited.
fn spawn_rehash(registry: Arc<Registry>, metrics: Metrics, schedule: RehashSchedule) {
    tokio::spawn(async move {
        tokio::time::sleep(schedule.first_after).await;
        loop {
            let mut retried = false;
            loop {
                let reader = registry.reader().clone();
                let head = registry.head();
                let started = std::time::Instant::now();
                let res = tokio::task::spawn_blocking(move || reader.rehash_all(head))
                    .await
                    .unwrap_or_else(|e| rethrow(e));
                match res {
                    Ok(n) => {
                        let took = started.elapsed();
                        metrics.registry_rehash_finished(took, std::time::SystemTime::now());
                        tracing::info!(
                            objects = n,
                            seconds = took.as_secs_f64(),
                            "registry rehash passed"
                        );
                    }
                    Err(StoreError::ObjectMismatch { .. } | StoreError::NotVerified { .. }) => {
                        return;
                    }
                    Err(StoreError::MissingObject { .. }) if !retried => {
                        retried = true;
                        tokio::time::sleep(Duration::from_secs(1)).await;
                        continue;
                    }
                    Err(e) => {
                        tracing::warn!(error = %e, "registry rehash did not finish; next pass as scheduled");
                    }
                }
                break;
            }
            tokio::time::sleep(schedule.every).await;
        }
    });
}

/// Re-raises a blocking task's panic on the caller.
fn rethrow(e: tokio::task::JoinError) -> ! {
    match e.try_into_panic() {
        Ok(p) => std::panic::resume_unwind(p),
        Err(e) => panic!("blocking task did not finish: {e}"),
    }
}

/// The passkeys' relying party (FTR-010 §1): the certificate host, which serves `/recover` and
/// `/me/passkeys` (`SIGILLR_CERT_ORIGIN`; in single-host mode `SIGILLR_PUBLIC_ORIGIN`). The RP
/// ID is its host name and the origin its ASCII serialisation, compared exactly. No setting of
/// its own: renaming the certificate host orphans every passkey.
fn passkey_config(
    cert_origin: Option<&url::Url>,
    public_origin: &url::Url,
) -> sigillr_account::PasskeyConfig {
    let url = cert_origin.unwrap_or(public_origin);
    sigillr_account::PasskeyConfig {
        rp_id: url.host_str().unwrap_or_default().to_owned(),
        origin: url.origin().ascii_serialization(),
    }
}
