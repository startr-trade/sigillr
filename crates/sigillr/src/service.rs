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
use sigillr_model::{
    Actor, AuditEvent, AuditSink, Clock, CommitId, Subject, SystemClock, TracingAuditSink, UserId,
};
use sigillr_pki::revocation::fetch::{Fetch, HttpFetch, HttpFetchError};
use sigillr_pki::revocation::{RevocationChecker, RevocationConfig};
use sigillr_private::{HeadEvent, PrivateError, PrivateStore, RecordedHead};
use sigillr_store::{AllowedSigners, Committed, Edit, Fault, Reader, Registry, StoreError};
use sigillr_telemetry::Metrics;
use time::OffsetDateTime;

use crate::config::{Config, ConfigError};

/// How often the audit backlog gauges are refreshed.
const AUDIT_METRICS_EVERY: Duration = Duration::from_secs(15);

/// When the first in-process full rehash of the registry runs after start (DEF-007).
const REHASH_FIRST_AFTER: Duration = Duration::from_secs(600);
/// How often the full rehash runs after the first.
const REHASH_EVERY: Duration = Duration::from_secs(86_400);
/// How often the registry-verified gauge is refreshed from the reader's integrity.
const INTEGRITY_METRICS_EVERY: Duration = Duration::from_secs(15);

/// The first wait of the record task after the private store failed (DEF-008); it doubles.
const RECORD_RETRY_FIRST: Duration = Duration::from_secs(1);
/// The longest wait of the record task between attempts.
const RECORD_RETRY_MAX: Duration = Duration::from_secs(60);
/// The first wait between attempts to read the recorded head at start; it doubles while the wait
/// stays within [`START_RETRY_MAX`] (the index's schedule).
const START_RETRY_FIRST: Duration = Duration::from_millis(100);
/// The longest wait between attempts to read the recorded head at start.
const START_RETRY_MAX: Duration = Duration::from_secs(10);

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
    /// The rate limiter's monotonic clock (FEAT-048); `None`: `Instant::now`.
    pub monotonic: Option<Arc<dyn sigillr_api::ratelimit::MonotonicClock>>,
    /// The start's progress counter (FTR-024), which the registry's chain verification and the
    /// index build bump; `None`: a counter nobody reads. `sigillr serve` reads it into the start
    /// file.
    pub progress: Option<sigillr_telemetry::Progress>,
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
    /// The one rate limiter of the process (FEAT-048), shared by both hosts' limited routes.
    pub limiter: Arc<sigillr_api::ratelimit::RateLimiter>,
    /// The slow-hash permits there are (MNT-008); the semaphore is `account.slow_hash`.
    pub slow_hash_limit: u64,
}

/// MNT-008: the pool and slow-hash gauges read the service's two pools and its slow-hash
/// semaphore; each reading is a few atomics and never blocks.
impl sigillr_telemetry::GaugeSource for Service {
    fn pools(&self) -> Vec<sigillr_telemetry::PoolReading> {
        [
            (
                sigillr_telemetry::PoolDatabase::Index,
                self.index.pool_status(),
            ),
            (
                sigillr_telemetry::PoolDatabase::Private,
                self.private.pool_status(),
            ),
        ]
        .into_iter()
        .map(|(database, s)| sigillr_telemetry::PoolReading {
            database,
            max: s.max_size as u64,
            size: s.size as u64,
            available: s.available as u64,
            waiting: s.waiting as u64,
        })
        .collect()
    }

    fn slow_hash(&self) -> sigillr_telemetry::SlowHashReading {
        let available = self.account.slow_hash.available_permits() as u64;
        sigillr_telemetry::SlowHashReading {
            in_use: self.slow_hash_limit.saturating_sub(available),
            limit: self.slow_hash_limit,
        }
    }
}

impl Service {
    /// Connects the index, reads the last verified registry head from the private store (which
    /// is required at start: unreachable, unmigrated or holding no record, the start is refused),
    /// opens the registry (on a blocking thread) only if its head descends from that record and
    /// from the index's commit (DEF-008), brings the index to the head, then spawns the record
    /// task and the index follower. The daily purge is the scheduler's job `purge` (`serve`).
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
        let progress = opts.progress.unwrap_or_default();
        progress.enter(sigillr_telemetry::StartPhase::Starting);
        let monotonic: Arc<dyn sigillr_api::ratelimit::MonotonicClock> = opts
            .monotonic
            .unwrap_or_else(|| Arc::new(sigillr_api::ratelimit::SystemMonotonic));
        let limiter = Arc::new(sigillr_api::ratelimit::RateLimiter::new(
            config.limits.clone(),
            monotonic,
            metrics.clone(),
        ));
        let index_cfg = sigillr_index::IndexConfig {
            database_url: config.index.database_url.clone(),
            tls: config.index.tls.clone(),
            max_connections: config.index.max_connections,
            follow_interval: config.index.follow_interval,
            catchup_timeout: config.index.catchup_timeout,
        };
        // 1. the index, and its commit: a floor the head must descend from
        let index = Index::connect(index_cfg)
            .await
            .map_err(StartError::Index)?
            .with_metrics(metrics.clone())
            .with_progress(progress.clone());
        let index_floor = index.floor().await.map_err(StartError::Index)?;

        // 2. the private store is required: migrated, and its record read
        let private =
            PrivateStore::connect_lazy(config.private.clone()).map_err(StartError::Private)?;
        let record = read_record(&private).await.map_err(StartError::Private)?;
        let recorded = match record {
            Some(r) if r.origin != config.registry.origin => {
                return Err(StartError::Private(PrivateError::Conflict(format!(
                    "the private store belongs to {}",
                    r.origin
                ))));
            }
            Some(r) => r,
            // 3. no record: refused, naming the commands that write one
            None => {
                metrics.registry_verified(false);
                let head = Reader::open(&config.registry.path, &AllowedSigners::new())
                    .and_then(|r| r.head())
                    .map_err(StartError::Registry)?;
                return Err(StartError::Registry(StoreError::NotRecorded { head }));
            }
        };

        // 4. the registry, anchored at the record and the index's commit
        let mut floors = vec![recorded.head];
        floors.extend(index_floor);
        let reg_cfg = config.registry.clone();
        progress.enter(sigillr_telemetry::StartPhase::Registry);
        let open_progress = progress.clone();
        let registry = tokio::task::spawn_blocking(move || {
            Registry::open_at_with(&reg_cfg, &floors, open_progress)
        })
        .await
        .unwrap_or_else(|e| rethrow(e))
        .map_err(|e| {
            if is_integrity(&e) {
                metrics.registry_verified(false);
            }
            StartError::Registry(e)
        })?;
        // the registry records its packing and commit metrics (DEF-026) through the service's
        let mut registry = registry;
        registry.set_metrics(metrics.clone());
        let registry = Arc::new(registry);

        // 4b. the lifecycle policy (FTR-022), once, on a registry without it: every key bound
        // before it gets the same first confirmation date. Under the private store's advisory
        // lock, so two replicas starting at once write it once. Before the index, so the index
        // (whose schema changed with it) is built with the policy.
        write_lifecycle_policy(&config, &private, &registry, clock.now()).await?;

        // 5. the index at the head
        progress.enter(sigillr_telemetry::StartPhase::Index);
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

        // 6. the record catches up with the index
        if recorded.head != state.commit {
            private
                .registry_head()
                .advance(recorded.head, state.commit)
                .await
                .map_err(StartError::Private)?;
        }

        // 7. the record task, then the follower
        spawn_record(
            registry.reader().clone(),
            &index,
            private.clone(),
            state.commit,
        );
        index.follow(Arc::clone(&registry));
        // The daily purge is the scheduler's job `purge` (`crate::serve::purge_job`).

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
        // 8. the event the last change of the record still owes (at least once)
        if let Some(pending) = &recorded.pending {
            audit.emit(head_event(pending, recorded.head, clock.now()));
            if let Err(e) = private.registry_head().clear_pending().await {
                tracing::warn!(error = %e, "the registry head's pending event is not cleared; it is emitted again at the next start");
            }
        }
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
        // DEF-027: say once at start which way two-factor went (the engine's host only, never the
        // token or its file's contents).
        match (&transit, &sf.transit) {
            (Some(_), Some(tc)) => tracing::info!(
                host = %tc.addr.host_str().unwrap_or(""),
                mount = %tc.mount,
                key = %tc.key,
                "two-factor available: TOTP secrets and passkeys are sealed by the Transit engine"
            ),
            _ => tracing::warn!(
                "two-factor, recovery codes and passkeys are unavailable: no Transit engine (set SIGILLR_TRANSIT_ADDR)"
            ),
        }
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
        let slow_hash_permits = usize::try_from(sf.slow_hash_concurrency)
            .unwrap_or(sigillr_account::second_factor::DEFAULT_SLOW_HASH_CONCURRENCY);
        let slow_hash = Arc::new(tokio::sync::Semaphore::new(slow_hash_permits));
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
        // FTR-030: the domain checker of organisations' domain proofs; without it the feature
        // answers `Unavailable`.
        let domain_checker: Option<Arc<dyn sigillr_account::domain_proof::DomainChecker>> =
            match crate::domain_check::NetDomainChecker::new(&config.domain_check) {
                Ok(c) => Some(Arc::new(c)),
                Err(e) => {
                    tracing::warn!(error = %e, "domain proofs are unavailable");
                    None
                }
            };
        // The operator's name is also a reserved user_id when it passes the user_id rules.
        let reserved_user_ids: Vec<String> = config
            .operator
            .name
            .as_deref()
            .map(str::to_lowercase)
            .filter(|n| sigillr_model::names::check_user_id(n).is_ok())
            .into_iter()
            .collect();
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
                disable: sigillr_account::disable::DisableConfig {
                    finaliser_interval: config.disable.finaliser_interval,
                    logout_wait: time::Duration::try_from(config.disable.logout_wait)
                        .unwrap_or(sigillr_account::disable::DEFAULT_LOGOUT_WAIT),
                    cooldown: time::Duration::try_from(config.disable.cooldown)
                        .unwrap_or(sigillr_account::disable::DEFAULT_COOLDOWN),
                },
                renewal: sigillr_account::RenewalConfig {
                    pending_ttl: time::Duration::seconds(i64::from(
                        config.second_factor.renew_pending_ttl_secs,
                    )),
                    per_hour: config.second_factor.renew_per_hour,
                },
                passkey: passkey_config(config.web.cert_origin.as_ref(), &config.public_origin),
                signing_keys: signing_keys_config(&config.web, &config.public_origin),
                moderation: config.moderation.clone(),
                orgs: config.orgs.clone(),
                lifecycle: config.lifecycle.clone(),
                domain_proof: config.domain_proof.clone(),
            }),
            sealer: Arc::new(sigillr_account::second_factor::MeteredSealer::new(
                sealer,
                metrics.clone(),
            )),
            slow_hash,
            ca_checks: Some(ca_checks),
            domain_checker,
            reserved_user_ids,
        });

        metrics.registry_verified(true);
        spawn_integrity_metrics(
            registry.reader().clone(),
            metrics.clone(),
            Arc::clone(&account.audit),
            Arc::clone(&clock),
        );
        spawn_rehash(
            Arc::clone(&registry),
            metrics.clone(),
            opts.rehash.unwrap_or(RehashSchedule {
                first_after: REHASH_FIRST_AFTER,
                every: REHASH_EVERY,
            }),
        );
        // packs what is loose at start, such as a registry an earlier release left unpacked
        registry.housekeep_in_background();

        Ok(Service {
            config: Arc::new(config),
            registry,
            index,
            private,
            clock,
            account,
            metrics,
            audit: audit_kind,
            limiter,
            slow_hash_limit: slow_hash_permits as u64,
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

    /// The registry open, readable and verified (its head read through the floor, DEF-008); the
    /// index reachable and no more than the catch-up timeout behind its head; the private store
    /// reported. The private store is required at start, not for ready: a running server keeps
    /// answering through its outage and the record catches up afterwards.
    pub async fn readiness(&self) -> Readiness {
        let mut problems = Vec::new();
        let head_read = self.registry.reader().head();
        let not_verified = self.registry.reader().integrity().not_verified();
        let registry = match (&not_verified, head_read) {
            (Some(fault), _) => {
                problems.push(format!("registry: not verified: {fault}"));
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

/// Whether `e` says the registry is not verified: its content does not match its names
/// (DEF-007), or its head went back (DEF-008).
fn is_integrity(e: &StoreError) -> bool {
    matches!(
        e,
        StoreError::ObjectMismatch { .. }
            | StoreError::NotVerified { .. }
            | StoreError::RolledBack { .. }
    )
}

/// Refreshes `sigillr.registry.verified` from the reader's integrity every
/// [`INTEGRITY_METRICS_EVERY`]. Each tick first reads the head through the floor (DEF-008), so a
/// ref moved back on the volume is found within one interval; the first tick that sees the
/// `RolledBack` fault emits `registry.rollback_refused`, once.
fn spawn_integrity_metrics(
    reader: sigillr_store::Reader,
    metrics: Metrics,
    audit: Arc<dyn AuditSink>,
    clock: Arc<dyn Clock>,
) {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(INTEGRITY_METRICS_EVERY);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut said_rollback = false;
        loop {
            tick.tick().await;
            let r = reader.clone();
            // a walk over new commits reads objects: off the async threads
            let _ = tokio::task::spawn_blocking(move || r.head()).await;
            let fault = reader.integrity().not_verified();
            if let Some(Fault::RolledBack { recorded, head }) = &fault
                && !said_rollback
            {
                said_rollback = true;
                audit.emit(AuditEvent {
                    kind: "registry.rollback_refused",
                    at: clock.now(),
                    actor: Actor::Service,
                    subjects: vec![
                        Subject::Commit(*head),
                        Subject::Other("recorded_head", recorded.to_string()),
                    ],
                    correlation_id: None,
                });
            }
            metrics.registry_verified(fault.is_none());
        }
    });
}

/// The recorded head at start: the private store migrated (else `NotMigrated`), then its row,
/// retried from 100 ms, doubling while the wait stays within 10 s, while it is unreachable.
async fn read_record(private: &PrivateStore) -> Result<Option<RecordedHead>, PrivateError> {
    let mut wait = START_RETRY_FIRST;
    loop {
        let res = match private.check_migrated().await {
            Ok(()) => private.registry_head().get().await,
            Err(e) => Err(e),
        };
        match res {
            Err(PrivateError::Unavailable(e)) if wait <= START_RETRY_MAX => {
                tracing::warn!(error = %e, "private store unavailable; retrying");
                tokio::time::sleep(wait).await;
                wait *= 2;
            }
            other => return other,
        }
    }
}

/// The audit event of a pending record change (DEF-008).
fn head_event(pending: &HeadEvent, head: CommitId, at: OffsetDateTime) -> AuditEvent {
    let (kind, subjects) = match pending {
        HeadEvent::Initialised => ("registry.initialised", vec![Subject::Commit(head)]),
        HeadEvent::Adopted => ("registry.adopted", vec![Subject::Commit(head)]),
        HeadEvent::Restored { from, to } => (
            "registry.restored",
            vec![
                Subject::Commit(head),
                Subject::Other("restored_to", to.to_string()),
                Subject::Other("discarded_head", from.to_string()),
            ],
        ),
    };
    AuditEvent {
        kind,
        at,
        actor: Actor::Operator,
        subjects,
        correlation_id: None,
    }
}

/// The record task (DEF-008): after each change of the index's applied commit, advances the
/// recorded head to it by compare-and-set. While the private store is unavailable it warns once
/// per outage and retries, from 1 s doubling to 60 s, with the newest commit. A conflict it
/// cannot explain (the row holds neither the expected head nor the new one) is a rollback: it
/// is refused through the reader's integrity, and the task stops.
fn spawn_record(reader: Reader, index: &Index, private: PrivateStore, start: CommitId) {
    let mut rx = index.watch_applied();
    tokio::spawn(async move {
        let mut last = start;
        while rx.changed().await.is_ok() {
            let mut wait = RECORD_RETRY_FIRST;
            let mut warned = false;
            loop {
                let Some(c) = *rx.borrow_and_update() else {
                    break;
                };
                if c == last {
                    break;
                }
                match private.registry_head().advance(last, c).await {
                    Ok(()) => {
                        last = c;
                        break;
                    }
                    Err(PrivateError::Conflict(_)) => match private.registry_head().get().await {
                        Ok(Some(r)) if r.head == c => {
                            last = c;
                            break;
                        }
                        Ok(r) => {
                            let recorded = r.map_or(last, |r| r.head);
                            tracing::error!(%recorded, head = %c, "the recorded registry head is neither the last nor the new head; the registry is not verified");
                            reader.refuse_rollback(recorded, c);
                            return;
                        }
                        Err(e) => {
                            if !warned {
                                warned = true;
                                tracing::warn!(error = %e, "the registry head is not recorded yet; retrying");
                            }
                        }
                    },
                    Err(e) => {
                        if !warned {
                            warned = true;
                            tracing::warn!(error = %e, head = %c, "the registry head is not recorded yet; retrying");
                        }
                    }
                }
                tokio::time::sleep(wait).await;
                wait = (wait * 2).min(RECORD_RETRY_MAX);
            }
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
/// The signing-key settings (FEAT-041); the challenge names the public origin as its instance.
fn signing_keys_config(
    web: &crate::config::WebSettings,
    public_origin: &url::Url,
) -> sigillr_account::signing_keys::SigningKeysConfig {
    use sigillr_account::signing_keys::{DEFAULT_CHALLENGE_TTL, KeyPolicy, SigningKeysConfig};
    SigningKeysConfig {
        instance: public_origin.origin().ascii_serialization(),
        challenge_ttl: time::Duration::try_from(web.key_challenge_ttl)
            .unwrap_or(DEFAULT_CHALLENGE_TTL),
        challenges_per_hour: web.key_challenges_per_hour,
        max_keys: web.max_keys_per_identity as usize,
        policy: KeyPolicy {
            min_rsa_bits: web.key_min_rsa_bits,
            max_key_bytes: web.key_max_bytes as usize,
            max_sig_bytes: web.sig_max_bytes as usize,
        },
    }
}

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

/// Commits `.sigillr/lifecycle.yaml` if the registry has none (FTR-022): `legacy_binding_until`
/// is `now` plus the binding life. A failure refuses the start: statuses cannot be computed
/// without it.
async fn write_lifecycle_policy(
    config: &Config,
    private: &PrivateStore,
    registry: &Arc<Registry>,
    now: time::OffsetDateTime,
) -> Result<(), StartError> {
    let cfg = &config.lifecycle;
    let days = |d: time::Duration| u32::try_from(d.whole_days()).unwrap_or(u32::MAX);
    let policy = sigillr_model::LifecyclePolicy {
        legacy_binding_until: now + cfg.binding_life,
        binding_life_days: days(cfg.binding_life),
        confirm_window_days: days(cfg.confirm_window),
        park_after_days: days(cfg.park_after),
        written: now,
    };
    let reg = Arc::clone(registry);
    let written = private
        .with_advisory_lock("lifecycle-policy", || async move {
            tokio::task::spawn_blocking(move || reg.write_lifecycle_policy(&policy, now))
                .await
                .unwrap_or_else(|e| rethrow(e))
        })
        .await
        .map_err(StartError::Private)?
        .map_err(StartError::Registry)?;
    if let Some(c) = written {
        tracing::info!(commit = %c.commit, "lifecycle policy written");
    }
    Ok(())
}
