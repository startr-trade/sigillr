//! `sigillr sync`: fetch a registry from an instance's clone address, verify its signed history
//! against pinned signers and the pinned origin, and advance a local copy fast-forward only
//! (FTR-008).
//!
//! Nothing fetched is used before it is verified: every object is hash-checked in a quarantine
//! beside the copy ([`sigillr_store::clone::Incoming`]), the signed chain is checked against the
//! operator's pins before any tree or blob is downloaded, and only then are objects promoted and
//! `refs/heads/main` moved by compare-and-swap.

use std::path::PathBuf;
use std::time::Duration;

use sigillr_model::CommitId;
use sigillr_store::AllowedSigners;
use url::Url;

use crate::config::parse;

pub mod state;
pub mod upstream;
mod walk;

pub use walk::sync;

/// Object GETs in flight during the content walk (a constant until the bench says otherwise).
pub const SYNC_PARALLEL: u32 = 8;
/// A loose object's body cap.
pub const MAX_LOOSE_BYTES: u64 = 1 << 20;
/// A pack index's body cap.
pub const MAX_IDX_BYTES: u64 = 64 << 20;
/// An inflated object's size cap, checked from its header before inflating.
pub const MAX_OBJECT_BYTES: u64 = 16 << 20;
/// The cap of `info/refs` and `objects/info/packs`.
pub const MAX_LIST_BYTES: u64 = 64 << 10;

/// The defaults of the `SIGILLR_SYNC_*` rows.
pub const DEFAULT_TIMEOUT: &str = "120s";
/// Default connect timeout.
pub const DEFAULT_CONNECT_TIMEOUT: &str = "5s";
/// Default byte limit of one sync.
pub const DEFAULT_MAX_BYTES: &str = "512MiB";
/// Default new-object limit of one sync.
pub const DEFAULT_MAX_OBJECTS: &str = "5000000";
/// `SIGILLR_SYNC_FULL_CHECK_EVERY`'s default (DEF-044).
pub const DEFAULT_FULL_CHECK_EVERY: &str = "24h";

/// The command-line values; each overrides its `SIGILLR_SYNC_*` variable.
#[derive(Debug, Clone, Default)]
pub struct SyncFlags {
    /// `--upstream`.
    pub upstream: Option<String>,
    /// `--clone`.
    pub clone: Option<PathBuf>,
    /// `--trusted-signers`.
    pub trusted_signers: Option<PathBuf>,
    /// `--instance`.
    pub instance: Option<String>,
    /// `--full-check`: re-hash every object of the copy before this sync (DEF-044).
    pub full_check: bool,
}

/// Everything one sync needs.
#[derive(Debug, Clone)]
pub struct SyncOptions {
    /// The clone address, e.g. `https://sigillr.example.org/registry.git` (no trailing slash).
    pub upstream: Url,
    /// The local copy's directory.
    pub clone: PathBuf,
    /// The pinned signers (non-empty).
    pub trusted: AllowedSigners,
    /// The pinned origin, compared with `.sigillr/format`'s `origin:`.
    pub instance: String,
    /// `host:port` to connect to while verifying the upstream's public name.
    pub connect_to: Option<(String, u16)>,
    /// PEM certificates replacing the system roots.
    pub ca_file: Option<PathBuf>,
    /// The whole sync's time limit.
    pub timeout: Duration,
    /// Each connection's connect timeout.
    pub connect_timeout: Duration,
    /// All bodies of one sync together.
    pub max_bytes: u64,
    /// New objects in one sync.
    pub max_objects: u32,
    /// Object GETs in flight.
    pub parallel: u32,
    /// Re-hash every object of an existing copy before this sync, whenever it was last done
    /// (`--full-check`; DEF-044).
    pub full_check: bool,
    /// How old the last full check of an existing copy may be before a sync runs one again
    /// (`SIGILLR_SYNC_FULL_CHECK_EVERY`; zero: before every sync). Between full checks a sync
    /// verifies only the objects it fetches (DEF-044).
    pub full_check_every: Duration,
}

/// What one sync did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncReport {
    /// The copy's head afterwards.
    pub head: CommitId,
    /// The upstream was at the copy's head already.
    pub up_to_date: bool,
    /// The copy had no head before.
    pub full_clone: bool,
    /// Commits verified and added.
    pub new_commits: u64,
    /// Objects fetched.
    pub objects: u64,
    /// Body bytes read.
    pub bytes: u64,
    /// The restore this sync followed, if its head did not descend from the copy's (DEF-008).
    pub restore: Option<state::FollowedRestore>,
}

/// Why a sync failed; each kind has its exit code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SyncError {
    /// Nothing answered at the clone address (exit 2).
    NoAnswer(String),
    /// Fetched data failed verification (exit 3); names the commit or object.
    Refused(String),
    /// Another sync holds the copy's lock (exit 4).
    Busy,
    /// The upstream answered, then the transfer failed or hit a limit (exit 5).
    Transfer(String),
    /// The local copy fails its check, or its state file is missing or corrupt (exit 6).
    CopyInvalid(String),
    /// A setting is missing or bad (exit 78).
    Config(String),
    /// Local I/O failed (exit 1).
    Local(String),
}

impl std::fmt::Display for SyncError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SyncError::NoAnswer(m) => write!(f, "no answer: {m}"),
            SyncError::Refused(m) => write!(f, "refused: {m}"),
            SyncError::Busy => write!(f, "the copy is in use by another sync"),
            SyncError::Transfer(m) => write!(f, "transfer failed: {m}"),
            SyncError::CopyInvalid(m) => write!(f, "the local copy is invalid: {m}"),
            SyncError::Config(m) => write!(f, "{m}"),
            SyncError::Local(m) => write!(f, "local error: {m}"),
        }
    }
}

impl std::error::Error for SyncError {}

impl SyncError {
    /// The process exit code of this failure.
    pub fn exit_code(&self) -> u8 {
        match self {
            SyncError::NoAnswer(_) => 2,
            SyncError::Refused(_) => 3,
            SyncError::Busy => 4,
            SyncError::Transfer(_) => 5,
            SyncError::CopyInvalid(_) => 6,
            SyncError::Config(_) => crate::cli::EXIT_CONFIG,
            SyncError::Local(_) => 1,
        }
    }
}

fn env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.trim().is_empty())
}

fn bad(name: &str, why: impl std::fmt::Display) -> SyncError {
    SyncError::Config(format!("{name} {why}"))
}

/// `host:port`, the port required.
pub fn parse_connect_to(text: &str) -> Result<(String, u16), String> {
    let (host, port) = text.trim().rsplit_once(':').ok_or("must be host:port")?;
    let host = host.trim_start_matches('[').trim_end_matches(']');
    if host.is_empty() {
        return Err("must be host:port".into());
    }
    let port: u16 = port.parse().map_err(|_| "must be host:port")?;
    Ok((host.to_owned(), port))
}

impl SyncOptions {
    /// Flags first, then the `SIGILLR_SYNC_*` environment, then the rows' defaults. A missing
    /// upstream, signers file or instance, an empty signers file, or a bad value is
    /// `SyncError::Config` naming the variable. `clone` comes from the caller when the variable
    /// is unset (`sigillr sync` requires it; `migrate` passes a scratch directory).
    pub fn resolve(flags: SyncFlags) -> Result<SyncOptions, SyncError> {
        const UP: &str = "SIGILLR_SYNC_UPSTREAM";
        const INST: &str = "SIGILLR_SYNC_INSTANCE";
        const SIGNERS: &str = "SIGILLR_SYNC_TRUSTED_SIGNERS";
        const CLONE: &str = "SIGILLR_SYNC_CLONE";
        let up_text = flags
            .upstream
            .or_else(|| env(UP))
            .ok_or_else(|| bad(UP, "is not set"))?;
        let upstream = parse::url(&up_text).map_err(|e| bad(UP, e))?;
        upstream::check_upstream_url(&upstream).map_err(|e| bad(UP, e))?;
        let inst_text = flags
            .instance
            .or_else(|| env(INST))
            .ok_or_else(|| bad(INST, format!("is not set; it is required with {UP}")))?;
        let instance = parse::origin_text(&parse::origin(&inst_text).map_err(|e| bad(INST, e))?);
        let signers_path = flags
            .trusted_signers
            .or_else(|| env(SIGNERS).map(PathBuf::from))
            .ok_or_else(|| bad(SIGNERS, format!("is not set; it is required with {UP}")))?;
        let text = std::fs::read_to_string(&signers_path).map_err(|e| {
            bad(
                SIGNERS,
                format!("cannot be read ({}): {}", signers_path.display(), e.kind()),
            )
        })?;
        let trusted = AllowedSigners::parse(&text).map_err(|e| bad(SIGNERS, e))?;
        if trusted.entries().is_empty() {
            return Err(bad(SIGNERS, "names no signer"));
        }
        let clone = flags
            .clone
            .or_else(|| env(CLONE).map(PathBuf::from))
            .ok_or_else(|| bad(CLONE, "is not set"))?;
        let connect_to = env("SIGILLR_SYNC_CONNECT_TO")
            .map(|t| parse_connect_to(&t).map_err(|e| bad("SIGILLR_SYNC_CONNECT_TO", e)))
            .transpose()?;
        let ca_file = env("SIGILLR_SYNC_CA_FILE").map(PathBuf::from);
        let dur = |name: &str, default: &str| {
            parse::duration(&env(name).unwrap_or_else(|| default.to_owned()))
                .map_err(|e| bad(name, e))
        };
        let timeout = dur("SIGILLR_SYNC_TIMEOUT", DEFAULT_TIMEOUT)?;
        let connect_timeout = dur("SIGILLR_SYNC_CONNECT_TIMEOUT", DEFAULT_CONNECT_TIMEOUT)?;
        let full_check_every = parse::duration_or_zero(
            &env("SIGILLR_SYNC_FULL_CHECK_EVERY")
                .unwrap_or_else(|| DEFAULT_FULL_CHECK_EVERY.to_owned()),
        )
        .map_err(|e| bad("SIGILLR_SYNC_FULL_CHECK_EVERY", e))?;
        let max_bytes = parse::bytes(
            &env("SIGILLR_SYNC_MAX_BYTES").unwrap_or_else(|| DEFAULT_MAX_BYTES.to_owned()),
        )
        .map_err(|e| bad("SIGILLR_SYNC_MAX_BYTES", e))?;
        let max_objects = parse::count(
            &env("SIGILLR_SYNC_MAX_OBJECTS").unwrap_or_else(|| DEFAULT_MAX_OBJECTS.to_owned()),
        )
        .map_err(|e| bad("SIGILLR_SYNC_MAX_OBJECTS", e))?;
        Ok(SyncOptions {
            upstream: upstream::trim_base(upstream),
            clone,
            trusted,
            instance,
            connect_to,
            ca_file,
            timeout,
            connect_timeout,
            max_bytes,
            max_objects,
            parallel: SYNC_PARALLEL,
            full_check: flags.full_check,
            full_check_every,
        })
    }
}
