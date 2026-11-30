//! `sigillr registry init` and `sigillr registry verify` (FEAT-011), and the operator commands
//! that record or move back the last verified head (DEF-008): `adopt` and `restore`.
//!
//! The last verified head lives in the private store. `init` records the root of the registry it
//! creates; `adopt` records the head of a registry that has no record; `restore` moves the record
//! back to an older backup and writes a signed restore notice. Each refuses with exit 1 and
//! changes nothing; a missing setting is exit 78.

use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use secrecy::SecretString;
use sigillr_index::{Index, IndexConfig};
use sigillr_model::CommitId;
use sigillr_private::{HeadEvent, PrivateConfig, PrivateError, PrivateStore};
use sigillr_store::notice::{restore_notice, restore_notices};
use sigillr_store::{AllowedSigners, Reader, Registry, RegistryConfig, StoreError, layout};
use time::OffsetDateTime;

use crate::cli::EXIT_CONFIG;
use sigillr_pg::DbTls;

use crate::config::{Config, Database, database_from_env};

/// The private store's address setting.
const PRIVATE_URL: &str = "SIGILLR_PRIVATE_DATABASE_URL";

/// The `registry` subcommands.
#[derive(clap::Subcommand)]
pub enum RegistryCommand {
    /// Create the registry repository: an empty or missing directory gets a bare repository and
    /// a signed root commit. Prints the root commit.
    Init {
        /// The repository directory (default `SIGILLR_REGISTRY_PATH`).
        #[arg(long)]
        path: Option<PathBuf>,
        /// The OpenSSH Ed25519 signing key (default `SIGILLR_REGISTRY_SIGNING_KEY_FILE`).
        #[arg(long)]
        signing_key: Option<PathBuf>,
        /// The instance origin (default `SIGILLR_PUBLIC_ORIGIN`).
        #[arg(long)]
        origin: Option<String>,
        /// When the path already holds a registry, print its root commit and exit 0. A folder
        /// that is not empty and holds no registry still fails.
        #[arg(long)]
        if_absent: bool,
    },
    /// Records the first verified head of an existing registry (an upgrade, or a private store
    /// restored empty). The service must be stopped.
    Adopt {
        /// The repository directory (default `SIGILLR_REGISTRY_PATH`).
        #[arg(long)]
        path: Option<PathBuf>,
        /// The volume's head: 40 hex digits.
        #[arg(long)]
        head: String,
        /// Only when the index has seen a later head: that head, 40 hex digits, as the refusal
        /// printed it.
        #[arg(long)]
        from: Option<String>,
    },
    /// Accepts an older backup deliberately: moves the recorded head back and writes a signed
    /// restore notice. The service must be stopped.
    Restore {
        /// The repository directory (default `SIGILLR_REGISTRY_PATH`).
        #[arg(long)]
        path: Option<PathBuf>,
        /// The restored volume's head: 40 hex digits.
        #[arg(long)]
        to: String,
        /// The recorded head being discarded: 40 hex digits.
        #[arg(long)]
        from: String,
    },
    /// Verify every commit of a registry or any clone of it, from head to the root. Prints
    /// `verified <n> commits up to <head>`; exits 1 with the failing commit on any failure.
    Verify {
        /// The repository directory (default `SIGILLR_REGISTRY_PATH`).
        #[arg(long)]
        path: Option<PathBuf>,
        /// An allowed-signers file to trust (default: the one in the root commit).
        #[arg(long)]
        signers: Option<PathBuf>,
    },
}

/// Runs a `registry` subcommand.
pub fn run(cmd: RegistryCommand) -> ExitCode {
    match cmd {
        RegistryCommand::Init {
            path,
            signing_key,
            origin,
            if_absent,
        } => init(path, signing_key, origin, if_absent),
        RegistryCommand::Adopt { path, head, from } => adopt(path, &head, from.as_deref()),
        RegistryCommand::Restore { path, to, from } => restore(path, &to, &from),
        RegistryCommand::Verify { path, signers } => verify(path, signers),
    }
}

fn env_path(arg: Option<PathBuf>, var: &str) -> Result<PathBuf, String> {
    arg.or_else(|| std::env::var_os(var).map(PathBuf::from))
        .ok_or_else(|| format!("{var} is not set (or pass the flag)"))
}

fn init(
    path: Option<PathBuf>,
    signing_key: Option<PathBuf>,
    origin: Option<String>,
    if_absent: bool,
) -> ExitCode {
    let cfg = (|| {
        let path = env_path(path, "SIGILLR_REGISTRY_PATH")?;
        let signing_key = env_path(signing_key, "SIGILLR_REGISTRY_SIGNING_KEY_FILE")?;
        let origin = origin
            .or_else(|| std::env::var("SIGILLR_PUBLIC_ORIGIN").ok())
            .ok_or("SIGILLR_PUBLIC_ORIGIN is not set (or pass --origin)")?;
        let origin = origin.trim_end_matches('/').to_owned();
        let host = url::Url::parse(&origin)
            .ok()
            .and_then(|u| u.host_str().map(str::to_owned))
            .ok_or_else(|| format!("origin `{origin}` is not a URL with a host"))?;
        Ok::<_, String>(RegistryConfig {
            path,
            signing_key,
            extra_signers: None,
            origin,
            committer_host: host,
            gc_every: 1000,
            pack: sigillr_store::PackPolicy::default(),
        })
    })();
    let cfg = match cfg {
        Ok(c) => c,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(EXIT_CONFIG);
        }
    };
    let db = match database_from_env(Database::Private) {
        Ok(db) => db,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(EXIT_CONFIG);
        }
    };
    finish(on_runtime(
        async move { init_with(&cfg, db, if_absent).await },
    ))
}

/// `init`'s decision (DEF-008's table): the volume, the record, and the flag.
async fn init_with(
    cfg: &RegistryConfig,
    db: (SecretString, DbTls),
    if_absent: bool,
) -> Result<String, String> {
    let private = connect_private(db).await?;
    private.migrate().await.map_err(|e| e.to_string())?;
    let recorded = private
        .registry_head()
        .get()
        .await
        .map_err(|e| e.to_string())?;
    if !is_non_empty_dir(&cfg.path) {
        if let Some(r) = recorded {
            return Err(format!(
                "the private store records head {} for {}: restore the registry from a backup or \
                 a mirror (docs/guide/backup-and-restore.md); never init in its place",
                r.head, r.origin
            ));
        }
        let root = Registry::init(cfg).map_err(|e| e.to_string())?;
        private
            .registry_head()
            .record_first(&cfg.origin, root, Some(HeadEvent::Initialised))
            .await
            .map_err(|e| e.to_string())?;
        return Ok(root.to_string());
    }
    let existing = Reader::open(&cfg.path, &AllowedSigners::new()).and_then(|r| {
        let head = r.head()?;
        Ok((head, r.root(head)?))
    });
    let (head, root) = match existing {
        Ok(x) => x,
        Err(e) if if_absent => {
            return Err(format!(
                "{} is not empty and holds no registry: {e}",
                cfg.path.display()
            ));
        }
        Err(_) => return Err(StoreError::AlreadyInitialised.to_string()),
    };
    match recorded {
        Some(r) if r.origin != cfg.origin => {
            Err(format!("the private store belongs to {}", r.origin))
        }
        Some(_) if if_absent => Ok(root.to_string()),
        None if if_absent => Err(format!(
            "the registry exists but no verified head is recorded: run sigillr registry adopt \
             --head {head}"
        )),
        _ => Err(StoreError::AlreadyInitialised.to_string()),
    }
}

/// Runs `f` on a runtime built for this command.
fn on_runtime<F: std::future::Future<Output = Result<String, String>>>(
    f: F,
) -> Result<String, String> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("cannot start the async runtime: {e}"))?
        .block_on(f)
}

/// Prints the outcome: stdout and exit 0, or stderr and exit 1.
fn finish(r: Result<String, String>) -> ExitCode {
    match r {
        Ok(out) => {
            println!("{out}");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("{e}");
            ExitCode::FAILURE
        }
    }
}

/// The first wait between attempts to reach the private store; it doubles while it stays within
/// [`CONNECT_RETRY_MAX`] (the index's schedule).
const CONNECT_RETRY_FIRST: Duration = Duration::from_millis(100);
/// The longest wait between attempts.
const CONNECT_RETRY_MAX: Duration = Duration::from_secs(10);

/// Connects to the private store at `url` under `tls`, retrying while it is unreachable.
async fn connect_private((url, tls): (SecretString, DbTls)) -> Result<PrivateStore, String> {
    let mut wait = CONNECT_RETRY_FIRST;
    loop {
        let cfg = PrivateConfig::new(url.clone(), tls.clone());
        match PrivateStore::connect(cfg).await {
            Ok(p) => return Ok(p),
            Err(PrivateError::Unavailable(e)) if wait <= CONNECT_RETRY_MAX => {
                tracing::warn!(error = %e, "private store unavailable; retrying");
                tokio::time::sleep(wait).await;
                wait *= 2;
            }
            Err(e) => return Err(format!("cannot reach the private store: {e}")),
        }
    }
}

/// A commit id typed in full: 40 lowercase hex digits.
fn full_id(what: &str, s: &str) -> Result<CommitId, String> {
    if s.len() != 40 || !s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return Err(format!(
            "{what} must be a full commit id: 40 lowercase hex digits"
        ));
    }
    s.parse().map_err(|_| format!("{what} is not a commit id"))
}

/// What `adopt` and `restore` work on: the settings `serve` reads, the registry opened with
/// the lock and its whole chain verified and rehashed, the private store migrated, the index.
struct Opened {
    cfg: RegistryConfig,
    registry: Registry,
    head: CommitId,
    private: PrivateStore,
    index: Index,
}

/// Opens everything for `adopt` and `restore`. `Err` carries the exit code.
async fn open_for_operator(path: Option<PathBuf>) -> Result<Opened, (u8, String)> {
    let config = Config::from_env().map_err(|e| (EXIT_CONFIG, e.to_string()))?;
    let mut cfg = config.registry.clone();
    if let Some(p) = path {
        cfg.path = p;
    }
    let fail = |e: String| (1u8, e);
    let registry = match Registry::open_at(&cfg, &[]) {
        Ok(r) => r,
        Err(StoreError::Locked) => {
            return Err(fail(
                "the registry is locked by another writer: stop the service first".into(),
            ));
        }
        Err(e) => return Err(fail(format!("cannot open the registry: {e}"))),
    };
    let head = registry.head();
    registry
        .reader()
        .rehash_all(head)
        .map_err(|e| fail(format!("cannot open the registry: {e}")))?;
    let private = PrivateStore::connect(config.private.clone())
        .await
        .map_err(|e| fail(format!("cannot reach the private store: {e}")))?;
    private
        .check_migrated()
        .await
        .map_err(|e| fail(format!("cannot reach the private store: {e}")))?;
    let index = Index::connect(IndexConfig::new(
        config.index.database_url.clone(),
        config.index.tls.clone(),
    ))
    .await
    .map_err(|e| fail(format!("cannot bring up the index: {e}")))?;
    Ok(Opened {
        cfg,
        registry,
        head,
        private,
        index,
    })
}

/// Runs an operator command body, mapping its refusal to an exit code.
fn operator<F>(f: F) -> ExitCode
where
    F: std::future::Future<Output = Result<String, (u8, String)>>,
{
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(r) => r,
        Err(e) => {
            eprintln!("cannot start the async runtime: {e}");
            return ExitCode::FAILURE;
        }
    };
    match runtime.block_on(f) {
        Ok(out) => {
            println!("{out}");
            ExitCode::SUCCESS
        }
        Err((code, e)) => {
            eprintln!("{e}");
            ExitCode::from(code)
        }
    }
}

fn adopt(path: Option<PathBuf>, head: &str, from: Option<&str>) -> ExitCode {
    let ids = (|| {
        let h = full_id("--head", head)?;
        let f = from.map(|f| full_id("--from", f)).transpose()?;
        Ok::<_, String>((h, f))
    })();
    let (h, from) = match ids {
        Ok(x) => x,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::FAILURE;
        }
    };
    operator(async move {
        let o = open_for_operator(path).await?;
        let fail = |e: String| (1u8, e);
        if o.head != h {
            return Err(fail(format!("the volume's head is {}", o.head)));
        }
        if let Some(a) = o
            .private
            .registry_head()
            .get()
            .await
            .map_err(|e| fail(e.to_string()))?
        {
            return Err(fail(format!(
                "a head is already recorded ({}); if the volume is older, use sigillr registry \
                 restore",
                a.head
            )));
        }
        let i0 = o.index.floor().await.map_err(|e| fail(e.to_string()))?;
        let behind = match i0 {
            Some(i) => match o.registry.reader().verify_chain(Some(i), h) {
                Ok(_) => None,
                Err(StoreError::NotFastForward { .. }) => Some(i),
                Err(e) => return Err(fail(format!("cannot check the index's head: {e}"))),
            },
            None => None,
        };
        let recorded = match (behind, from) {
            (None, None) => {
                o.private
                    .registry_head()
                    .record_first(&o.cfg.origin, h, Some(HeadEvent::Adopted))
                    .await
                    .map_err(|e| fail(e.to_string()))?;
                h
            }
            (Some(i), None) => {
                return Err(fail(format!(
                    "the index has seen head {i}, which {h} does not descend from; to adopt this \
                     older registry deliberately, add --from {i}"
                )));
            }
            (Some(i), Some(f)) if f == i => {
                let now = OffsetDateTime::now_utc();
                o.index.discard().await.map_err(|e| fail(e.to_string()))?;
                let n = o
                    .registry
                    .write_restore_notice(i, now)
                    .map_err(|e| fail(e.to_string()))?
                    .commit;
                o.private
                    .registry_head()
                    .adopt_restored(&o.cfg.origin, i, h, n, now)
                    .await
                    .map_err(|e| fail(e.to_string()))?;
                n
            }
            (i, Some(f)) => {
                return Err(fail(match i {
                    Some(i) => format!("--from {f} is not the index's head {i}"),
                    None => format!("--from {f}: the index has seen no later head"),
                }));
            }
        };
        Ok(format!("adopted: the recorded head is {recorded}"))
    })
}

/// Whether the test build was told to stop `restore` after `step` (`test-hooks` only).
#[cfg(feature = "test-hooks")]
fn stop_after(step: &str) -> bool {
    std::env::var("SIGILLR_TEST_RESTORE_STOP_AFTER").is_ok_and(|v| v == step)
}

#[cfg(not(feature = "test-hooks"))]
fn stop_after(_step: &str) -> bool {
    false
}

fn restore(path: Option<PathBuf>, to: &str, from: &str) -> ExitCode {
    let ids = (|| Ok::<_, String>((full_id("--to", to)?, full_id("--from", from)?)))();
    let (t, f) = match ids {
        Ok(x) => x,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::FAILURE;
        }
    };
    operator(async move {
        let o = open_for_operator(path).await?;
        let fail = |e: String| (1u8, e);
        // 2. the volume is at T, or at the notice a crashed run of this restore wrote
        let h = o.head;
        let resumed = if h == t {
            None
        } else {
            match restore_notice(o.registry.reader(), h) {
                Ok(Some(n)) if n.from == f && n.to == t => Some(h),
                _ => return Err(fail(format!("the volume's head is {h}, not {t}"))),
            }
        };
        // 3. the record
        let a = match o
            .private
            .registry_head()
            .get()
            .await
            .map_err(|e| fail(e.to_string()))?
        {
            Some(a) => a,
            None => {
                return Err(fail(
                    "nothing is recorded: use sigillr registry adopt".into(),
                ));
            }
        };
        if a.head != f {
            return Err(fail(format!("the recorded head is {}, not {f}", a.head)));
        }
        // 4. a volume that descends from the record needs no restore
        match o.registry.reader().verify_chain(Some(a.head), t) {
            Ok(_) => {
                return Err(fail(
                    "the volume's head descends from the recorded head; no restore is needed"
                        .into(),
                ));
            }
            Err(StoreError::NotFastForward { .. }) => {}
            Err(e) => return Err(fail(format!("cannot check the restored head: {e}"))),
        }
        let now = OffsetDateTime::now_utc();
        let n = match resumed {
            Some(n) => n,
            None => {
                // 5. the index has seen the discarded heads
                o.index.discard().await.map_err(|e| fail(e.to_string()))?;
                if stop_after("discard") {
                    return Err(fail(
                        "stopped after discarding the index (test hook)".into(),
                    ));
                }
                // 6. the signed public notice
                let n = o
                    .registry
                    .write_restore_notice(f, now)
                    .map_err(|e| fail(e.to_string()))?
                    .commit;
                if stop_after("notice") {
                    return Err(fail("stopped after the restore notice (test hook)".into()));
                }
                n
            }
        };
        // 7. the record and the history
        o.private
            .registry_head()
            .restore(f, t, n, now)
            .await
            .map_err(|e| fail(e.to_string()))?;
        let mut out = format!(
            "restored: the recorded head moves back from {f} to {t}; restore notice {n}. \
             Commits after {t} are no longer served; the index is rebuilt at the next start."
        );
        for (from, to, notice, at) in o
            .private
            .registry_head()
            .restores()
            .await
            .map_err(|e| fail(e.to_string()))?
        {
            let at = sigillr_model::format::rfc3339(at).unwrap_or_else(|_| at.to_string());
            out.push_str(&format!("\nrestore {notice}: from {from} to {to} at {at}"));
        }
        Ok(out)
    })
}

fn is_non_empty_dir(path: &std::path::Path) -> bool {
    std::fs::read_dir(path).is_ok_and(|mut d| d.next().is_some())
}

fn verify(path: Option<PathBuf>, signers: Option<PathBuf>) -> ExitCode {
    let path = match env_path(path, "SIGILLR_REGISTRY_PATH") {
        Ok(p) => p,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(EXIT_CONFIG);
        }
    };
    let (reader, head) = match verify_all(&path, signers.as_deref()) {
        Ok((n, m, head, reader)) => {
            println!("verified {n} commits up to {head}; {m} objects rehashed");
            (reader, head)
        }
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::FAILURE;
        }
    };
    // DEF-008: every restore notice on the chain is valid, and listed
    match restore_notices(&reader, head) {
        Ok(notices) => {
            for (c, n) in notices {
                let at = sigillr_model::format::rfc3339(n.at).unwrap_or_else(|_| n.at.to_string());
                println!("restore notice {c}: from {} to {} at {at}", n.from, n.to);
            }
        }
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::FAILURE;
        }
    }
    // and the head descends from the recorded one, when the private store is named
    let named = std::env::var_os(PRIVATE_URL).is_some()
        || std::env::var_os(format!("{PRIVATE_URL}_FILE")).is_some();
    if !named {
        println!("recorded head not checked: {PRIVATE_URL} is not set");
        return ExitCode::SUCCESS;
    }
    let db = match database_from_env(Database::Private) {
        Ok(db) => db,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(EXIT_CONFIG);
        }
    };
    finish(on_runtime(async move {
        let private = connect_private(db).await?;
        match private
            .registry_head()
            .get()
            .await
            .map_err(|e| e.to_string())?
        {
            None => Err(format!(
                "no head is recorded: run sigillr registry adopt --head {head}"
            )),
            Some(a) => match reader.verify_chain(Some(a.head), head) {
                Ok(_) => Ok(format!("head descends from the recorded head {}", a.head)),
                Err(StoreError::NotFastForward { .. }) => Err(format!(
                    "the registry head {head} does not descend from the last verified head {}",
                    a.head
                )),
                Err(e) => Err(e.to_string()),
            },
        }
    }))
}

fn verify_all(
    path: &std::path::Path,
    signers: Option<&std::path::Path>,
) -> Result<(u64, u64, sigillr_model::CommitId, Reader), StoreError> {
    let trusted = match signers {
        Some(f) => {
            let text = std::fs::read_to_string(f)?;
            AllowedSigners::parse(&text).map_err(|e| StoreError::Git(e.to_string()))?
        }
        None => {
            // Trust the list the root commit carries: a later commit cannot widen it.
            let bootstrap = Reader::open(path, &AllowedSigners::new())?;
            let root = bootstrap.root(bootstrap.head()?)?;
            let text = bootstrap
                .snapshot(root)?
                .read(layout::ALLOWED_SIGNERS)?
                .ok_or_else(|| StoreError::Git("the root commit has no allowed_signers".into()))?;
            let text = String::from_utf8_lossy(&text).into_owned();
            AllowedSigners::parse(&text).map_err(|e| StoreError::Git(e.to_string()))?
        }
    };
    let reader = Reader::open(path, &trusted)?;
    let head = reader.head()?;
    // every object first, so a substituted commit is named as an object mismatch, not as a bad
    // signature (DEF-007)
    let m = reader.rehash_all(head)?;
    let n = reader.verify_chain(None, head)?;
    Ok((n, m, head, reader))
}
