//! `sigillr serve --mirror` (FTR-002): a read-only instance that serves the lookups from a
//! verified copy of a registry, which `sigillr sync` (or the mirror's own sync task) keeps
//! current. It never writes, never logs anyone in and holds no secret.

pub mod serve;

use std::net::SocketAddr;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use sigillr_api::{ApiState, MirrorServed, SnapshotSource};
use sigillr_model::SystemClock;
use sigillr_store::clone::LocalCopy;
use sigillr_telemetry::{HostKind, Metrics};
use sigillr_web::{CertFiles, TlsSettings};
use time::OffsetDateTime;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use crate::config::settings::{Default as SettingDefault, setting};
use crate::config::{LogConfig, LogFormat, parse};
use crate::sync::state::{self, MirrorState};
use crate::sync::{SyncError, SyncFlags, SyncOptions};

pub use serve::{MirrorReadiness, router};

/// How often the mirror re-reads `sigillr-mirror.json` for a sync run outside it.
pub const STATE_POLL: Duration = Duration::from_secs(5);

/// Everything a mirror needs, from the flags and the environment.
#[derive(Debug, Clone)]
pub struct MirrorOptions {
    /// The copy, its upstream and the pins (FTR-008's `SIGILLR_SYNC_*` rows).
    pub sync: SyncOptions,
    /// `SIGILLR_LISTEN`.
    pub listen: SocketAddr,
    /// `SIGILLR_TLS_CERT_FILE` and `SIGILLR_TLS_KEY_FILE`.
    pub tls: CertFiles,
    /// `SIGILLR_MIRROR_STALE_AFTER`: answers are marked stale past this age of the last sync.
    pub stale_after: Duration,
    /// `SIGILLR_MIRROR_SYNC_INTERVAL`: how often the mirror syncs itself; zero turns it off.
    pub sync_interval: Duration,
    /// `SIGILLR_LOOKUP_CACHE_MAX_AGE`.
    pub cache_max_age: Duration,
    /// `SIGILLR_SHUTDOWN_GRACE`.
    pub shutdown_grace: Duration,
    /// How often the state file is re-read ([`STATE_POLL`]; tests set it shorter).
    pub state_poll: Duration,
    /// `SIGILLR_LOG` and `SIGILLR_LOG_FORMAT`.
    pub log: LogConfig,
}

/// Why a mirror cannot start or stopped.
#[derive(Debug)]
pub enum MirrorError {
    /// A setting is missing or bad (exit 78).
    Config(String),
    /// The copy or its state file is missing, corrupt or fails its check (exit 6).
    CopyInvalid(String),
    /// The listen address cannot be bound (exit 1).
    Bind(SocketAddr, std::io::Error),
    /// Serving failed (exit 1).
    Io(String),
}

impl std::fmt::Display for MirrorError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            MirrorError::Config(m) => write!(f, "{m}"),
            MirrorError::CopyInvalid(m) => write!(
                f,
                "the registry copy cannot be served: {m}; run `sigillr sync` first"
            ),
            MirrorError::Bind(addr, e) => write!(f, "cannot listen on {addr}: {e}"),
            MirrorError::Io(m) => write!(f, "serving failed: {m}"),
        }
    }
}

impl std::error::Error for MirrorError {}

impl MirrorError {
    /// The process exit code of this failure.
    pub fn exit_code(&self) -> u8 {
        match self {
            MirrorError::Config(_) => crate::cli::EXIT_CONFIG,
            MirrorError::CopyInvalid(_) => SyncError::CopyInvalid(String::new()).exit_code(),
            MirrorError::Bind(..) | MirrorError::Io(_) => 1,
        }
    }
}

/// What `sigillr serve` runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MirrorMode {
    /// The online service.
    Service,
    /// A read-only mirror.
    Mirror,
}

const MODE: &str = "SIGILLR_MODE";

fn env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.trim().is_empty())
}

/// `--mirror` or `SIGILLR_MODE`; any other value is `MirrorError::Config` (exit 78).
pub fn mode(flag: bool) -> Result<MirrorMode, MirrorError> {
    mode_from(flag, env(MODE).as_deref())
}

/// [`mode`] over the flag and the value of `SIGILLR_MODE` (`None`: unset).
pub fn mode_from(flag: bool, value: Option<&str>) -> Result<MirrorMode, MirrorError> {
    let set = match value.map(str::trim) {
        None | Some("" | "service") => MirrorMode::Service,
        Some("mirror") => MirrorMode::Mirror,
        Some(_) => {
            return Err(MirrorError::Config(format!(
                "{MODE} must be service or mirror"
            )));
        }
    };
    Ok(if flag { MirrorMode::Mirror } else { set })
}

/// The variable's value, else its row's default; a required row with no value names it.
fn text(name: &str) -> Result<String, MirrorError> {
    if let Some(v) = env(name) {
        return Ok(v);
    }
    match setting(name).map(|s| &s.default) {
        Some(SettingDefault::Value(v)) => Ok((*v).to_owned()),
        _ => Err(MirrorError::Config(format!(
            "{name} is not set; a mirror requires it"
        ))),
    }
}

fn parsed<T>(name: &str, f: impl Fn(&str) -> Result<T, String>) -> Result<T, MirrorError> {
    f(&text(name)?).map_err(|e| MirrorError::Config(format!("{name} {e}")))
}

impl MirrorOptions {
    /// Flags and the environment: the four sync rows and the two TLS rows are required; names
    /// the variable of a missing or bad one. None of the service's other required settings is
    /// read.
    pub fn resolve(mirror_flag: bool) -> Result<MirrorOptions, MirrorError> {
        if mode(mirror_flag)? != MirrorMode::Mirror {
            return Err(MirrorError::Config(format!(
                "{MODE} is not mirror and --mirror is not given"
            )));
        }
        let sync = SyncOptions::resolve(SyncFlags::default()).map_err(|e| match e {
            SyncError::Config(m) => MirrorError::Config(m),
            other => MirrorError::Config(other.to_string()),
        })?;
        let tls = CertFiles {
            cert_file: text("SIGILLR_TLS_CERT_FILE")?.into(),
            key_file: text("SIGILLR_TLS_KEY_FILE")?.into(),
        };
        let format = match env("SIGILLR_LOG_FORMAT").as_deref().map(str::trim) {
            None => None,
            Some("json") => Some(LogFormat::Json),
            Some("text") => Some(LogFormat::Text),
            Some(_) => {
                return Err(MirrorError::Config(
                    "SIGILLR_LOG_FORMAT must be json or text".into(),
                ));
            }
        };
        Ok(MirrorOptions {
            sync,
            listen: parsed("SIGILLR_LISTEN", parse::socket_addr)?,
            tls,
            stale_after: parsed("SIGILLR_MIRROR_STALE_AFTER", parse::duration)?,
            sync_interval: parsed("SIGILLR_MIRROR_SYNC_INTERVAL", parse::duration_or_zero)?,
            cache_max_age: parsed("SIGILLR_LOOKUP_CACHE_MAX_AGE", parse::duration)?,
            shutdown_grace: parsed("SIGILLR_SHUTDOWN_GRACE", parse::duration)?,
            state_poll: STATE_POLL,
            log: LogConfig {
                filter: text("SIGILLR_LOG")?,
                format,
            },
        })
    }
}

/// The served values of a state file, or why they cannot be read.
fn served_of(st: &MirrorState) -> Result<MirrorServed, String> {
    let synced_at = OffsetDateTime::parse(
        &st.synced_at,
        &time::format_description::well_known::Rfc3339,
    )
    .map_err(|e| format!("synced_at {:?} is not an RFC 3339 time: {e}", st.synced_at))?;
    Ok(MirrorServed {
        upstream: st.upstream.clone(),
        synced_at,
    })
}

/// A mirror ready to serve: its router, and the tasks that keep its served state current.
pub struct Mirror {
    router: axum::Router,
    source: Arc<SnapshotSource>,
    stop: CancellationToken,
    tasks: Vec<JoinHandle<()>>,
}

impl Mirror {
    /// Reads the state file, checks the copy against the pins (every object rehashed, the
    /// whole chain verified, the origin compared), and builds the router; then starts the
    /// state poll and, with a sync interval above zero, the in-process sync. Call inside the
    /// Tokio runtime. A missing or corrupt state file or a copy that fails its check is
    /// `CopyInvalid`.
    pub fn start(opts: &MirrorOptions, metrics: Metrics) -> Result<Mirror, MirrorError> {
        let clone = &opts.sync.clone;
        let st = state::read(clone)
            .map_err(|e| MirrorError::CopyInvalid(e.to_string()))?
            .ok_or_else(|| {
                MirrorError::CopyInvalid(format!(
                    "{} holds no {}",
                    clone.display(),
                    sigillr_store::clone::STATE_FILE
                ))
            })?;
        let served = served_of(&st).map_err(MirrorError::CopyInvalid)?;
        let copy =
            LocalCopy::open_or_init(clone).map_err(|e| MirrorError::CopyInvalid(e.to_string()))?;
        copy.check(&opts.sync.trusted, &opts.sync.instance, st.head)
            .map_err(|e| MirrorError::CopyInvalid(e.to_string()))?;
        let reader = copy
            .reader(&opts.sync.trusted)
            .map_err(|e| MirrorError::CopyInvalid(e.to_string()))?;
        // the checked head is the floor (DEF-008): a head that does not descend from it is
        // refused until a restart checks the copy again
        reader
            .floor()
            .map_or(Ok(0), |_| reader.check_descends(&[st.head], st.head))
            .map_err(|e| MirrorError::CopyInvalid(e.to_string()))?;
        let source = Arc::new(SnapshotSource::new(
            reader.clone(),
            Arc::new(SystemClock),
            served,
            opts.stale_after,
        ));
        let state = ApiState::new(
            source.clone(),
            reader.clone(),
            Arc::new(MirrorReadiness::new(reader)),
        )
        .with_cache_max_age(opts.cache_max_age)
        .with_metrics(metrics.clone());
        let router = crate::serve::timed(router(state), &metrics, HostKind::Public);

        let stop = CancellationToken::new();
        let mut tasks = vec![tokio::spawn(poll_state(
            clone.clone(),
            st,
            source.clone(),
            opts.state_poll,
            stop.clone(),
        ))];
        if !opts.sync_interval.is_zero() {
            tasks.push(tokio::spawn(sync_loop(
                opts.sync.clone(),
                opts.sync_interval,
                metrics,
                stop.clone(),
            )));
        }
        Ok(Mirror {
            router,
            source,
            stop,
            tasks,
        })
    }

    /// The mirror's router (every request timed, MNT-008).
    pub fn router(&self) -> axum::Router {
        self.router.clone()
    }

    /// The lookup source, whose served state the poll replaces.
    pub fn source(&self) -> &Arc<SnapshotSource> {
        &self.source
    }

    /// Stops the state poll and the sync task.
    pub async fn stop(self) {
        self.stop.cancel();
        for t in self.tasks {
            let _ = t.await;
        }
    }
}

/// Re-reads the state file every `every`; a changed one replaces the served upstream and sync
/// time. An unreadable file is logged and the previous values stay, so answers go stale by the
/// clock.
async fn poll_state(
    clone: std::path::PathBuf,
    mut last: MirrorState,
    source: Arc<SnapshotSource>,
    every: Duration,
    stop: CancellationToken,
) {
    loop {
        tokio::select! {
            () = stop.cancelled() => return,
            () = tokio::time::sleep(every) => {}
        }
        match state::read(&clone) {
            Ok(Some(st)) if st != last => match served_of(&st) {
                Ok(served) => {
                    source.set_served(served);
                    tracing::info!(head = %st.head, "mirror state changed");
                    last = st;
                }
                Err(e) => tracing::warn!(error = %e, "mirror state file unusable; kept the last"),
            },
            Ok(Some(_)) => {}
            Ok(None) => tracing::warn!("mirror state file missing; kept the last"),
            Err(e) => tracing::warn!(error = %e, "mirror state file unreadable; kept the last"),
        }
    }
}

/// Syncs the copy every `every` with the same function and lock `sigillr sync` uses; a failure
/// (busy included) is logged and counted, and the copy keeps serving.
async fn sync_loop(opts: SyncOptions, every: Duration, metrics: Metrics, stop: CancellationToken) {
    loop {
        tokio::select! {
            () = stop.cancelled() => return,
            () = tokio::time::sleep(every) => {}
        }
        match crate::sync::sync(&opts).await {
            Ok(r) => tracing::info!(head = %r.head, new_commits = r.new_commits, "mirror synced"),
            Err(e) => {
                tracing::warn!(error = %e, "mirror sync failed; serving the last good head");
                metrics.mirror_sync_failure();
            }
        }
    }
}

/// Checks the copy, builds the state and serves until shutdown.
pub fn run(opts: MirrorOptions) -> ExitCode {
    crate::cli::init_logging(&opts.log);
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(r) => r,
        Err(e) => {
            eprintln!("cannot start the async runtime: {e}");
            return ExitCode::FAILURE;
        }
    };
    runtime.block_on(async {
        let exporter = match crate::serve::start_exporter(None, env!("CARGO_PKG_VERSION")) {
            Ok(x) => x,
            Err(e) => {
                eprintln!("{e}");
                return ExitCode::from(crate::cli::EXIT_CONFIG);
            }
        };
        let code = match serve_mirror(
            &opts,
            exporter.metrics.clone().unwrap_or_else(Metrics::noop),
        )
        .await
        {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("{e}");
                ExitCode::from(e.exit_code())
            }
        };
        exporter.shutdown().await;
        code
    })
}

async fn serve_mirror(opts: &MirrorOptions, metrics: Metrics) -> Result<(), MirrorError> {
    let mirror = Mirror::start(opts, metrics)?;
    let listener = tokio::net::TcpListener::bind(opts.listen)
        .await
        .map_err(|e| MirrorError::Bind(opts.listen, e))?;
    if let Ok(addr) = listener.local_addr() {
        tracing::info!(%addr, mirror = true, "listening");
    }
    let tls = TlsSettings {
        public_host: String::new(),
        cert_host: None,
        public_cert: opts.tls.clone(),
        cert_host_cert: None,
        public_only: true,
    };
    let served = sigillr_web::tls::serve_with_grace(
        listener,
        tls,
        mirror.router(),
        axum::Router::new(),
        crate::serve::shutdown_signal(),
        opts.shutdown_grace,
    )
    .await
    .map_err(|e| MirrorError::Io(e.to_string()));
    mirror.stop().await;
    served
}
