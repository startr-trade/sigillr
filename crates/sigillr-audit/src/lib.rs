//! sigillr-audit: the durable audit sink (FTR-001, ADR-0032, B-078, B-079).
//!
//! Every event goes first to an append-only local spool ([`spool`]), chained per instance by
//! sequence number and hash ([`verify`]), and is then uploaded to an S3-compatible bucket under
//! compliance-mode object lock.

use std::collections::VecDeque;
use std::io;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use secrecy::SecretString;
use sigillr_model::{AuditEvent, AuditSink, Clock};
use time::OffsetDateTime;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use url::Url;

pub mod provision;
pub mod reader;
pub mod s3;
pub mod spool;
mod uploader;
pub mod verify;

pub use reader::{S3Reader, Verified, VerifyError};
pub use s3::{ObjectRetention, PutOutcome, S3Error, S3Writer, SignedRequest};
pub use spool::{Segment, Spool};
pub use verify::{ChainError, verify_chain};

/// The audit sink's settings (the `SIGILLR_AUDIT_*` rows). `Debug` redacts the secret key.
#[derive(Debug, Clone)]
pub struct AuditConfig {
    /// The S3-compatible endpoint (`SIGILLR_AUDIT_S3_ENDPOINT`).
    pub endpoint: Url,
    /// The object-locked bucket.
    pub bucket: String,
    /// The SigV4 region (`us-east-1` by default).
    pub region: String,
    /// The writer credential's key id; it can only put objects (R-4).
    pub access_key_id: String,
    /// The writer credential's secret; never logged.
    pub secret_access_key: SecretString,
    /// How long each object is locked from upload (7 years by default).
    pub retention: Duration,
    /// The spool directory on the writer's volume.
    pub spool_dir: PathBuf,
    /// The most the spool may hold.
    pub spool_max_bytes: u64,
    /// A segment is closed at this size ...
    pub batch_max_bytes: u64,
    /// ... or at this age.
    pub batch_max_age: Duration,
}

/// The sink's state, for `/readyz`, `sigillr audit status` and the backlog metrics.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditHealth {
    /// Bytes waiting in the spool (`sigillr.audit.spool_bytes`).
    pub spooled_bytes: u64,
    /// The time of the oldest event not yet uploaded (`sigillr.audit.oldest_unuploaded_age`).
    pub oldest_unuploaded_at: Option<OffsetDateTime>,
    /// When an upload last succeeded.
    pub last_upload_ok_at: Option<OffsetDateTime>,
    /// Uploading stopped because an object with other contents holds a segment's key (R-3).
    pub upload_halted: bool,
    /// New audited actions may start; when false they are refused with 503 until the spool
    /// drains (Q-6 (a)). Events are still written, into the reserve.
    pub accepting: bool,
    /// Events written while the spool was over even its hard limit (never dropped, B-079).
    pub over_limit_events: u64,
}

/// The part of `SIGILLR_AUDIT_SPOOL_MAX` kept back for the events of actions already past the
/// [`AuditSink::accepting`] check: one sixteenth. At the 1 GiB default that is 64 MiB, about
/// 160 000 events of 400 B, far more than the requests that can be in flight at once, while the
/// soft limit keeps 15/16 of the Design's sizing (about 2.8 of its 3 days of backlog).
pub fn spool_reserve(spool_max_bytes: u64) -> u64 {
    spool_max_bytes / 16
}

pub(crate) fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// State shared by the sink and its uploader.
#[derive(Debug)]
pub(crate) struct Shared {
    /// Events the spool could not take yet, in order; appended before any newer event.
    pending: Mutex<VecDeque<AuditEvent>>,
    /// No event is held in memory.
    accepting: AtomicBool,
    /// New audited actions stop when the spool holds this many bytes.
    soft_limit: u64,
    over_limit_events: AtomicU64,
    pub(crate) halted: AtomicBool,
    pub(crate) last_upload_ok_at: Mutex<Option<OffsetDateTime>>,
}

impl Shared {
    fn new(spool_max_bytes: u64) -> Shared {
        Shared {
            pending: Mutex::new(VecDeque::new()),
            accepting: AtomicBool::new(true),
            soft_limit: spool_max_bytes - spool_reserve(spool_max_bytes),
            over_limit_events: AtomicU64::new(0),
            halted: AtomicBool::new(false),
            last_upload_ok_at: Mutex::new(None),
        }
    }

    fn drain_locked(&self, spool: &Spool, pending: &mut VecDeque<AuditEvent>) {
        while let Some(e) = pending.front() {
            if spool.append(e).is_err() {
                break;
            }
            pending.pop_front();
        }
        self.accepting.store(pending.is_empty(), Ordering::SeqCst);
    }

    /// No event is held in memory and the spool is below its soft limit (its limit less the
    /// [`spool_reserve`]).
    fn accepting(&self, spool: &Spool) -> bool {
        self.accepting.load(Ordering::SeqCst) && spool.spooled_bytes() < self.soft_limit
    }

    /// Appends the events held back while the spool could not take them.
    pub(crate) fn drain_pending(&self, spool: &Spool) {
        let mut pending = lock(&self.pending);
        if !pending.is_empty() {
            self.drain_locked(spool, &mut pending);
        }
    }

    fn emit(&self, spool: &Spool, e: AuditEvent) {
        let mut pending = lock(&self.pending);
        self.drain_locked(spool, &mut pending);
        if pending.is_empty() {
            match spool.append(&e) {
                Ok(_) => {
                    if spool.over_limit() {
                        self.over_limit_events.fetch_add(1, Ordering::SeqCst);
                        tracing::error!(
                            target: "sigillr::audit",
                            kind = e.kind,
                            spooled_bytes = spool.spooled_bytes(),
                            max_bytes = spool.max_bytes(),
                            "the audit spool is over its limit; the event is kept anyway"
                        );
                    }
                    return;
                }
                Err(err) => tracing::error!(
                    target: "sigillr::audit",
                    kind = e.kind,
                    error = %err,
                    "the audit spool cannot take an event; it is held in memory and new audited actions are refused"
                ),
            }
        }
        pending.push_back(e);
        self.accepting.store(false, Ordering::SeqCst);
    }
}

/// The durable audit sink: every event is fsynced to the local spool before `emit` returns and
/// uploaded to the object-locked bucket in the background.
pub struct S3AuditSink {
    spool: Arc<Spool>,
    shared: Arc<Shared>,
    uploader: Mutex<Option<JoinHandle<()>>>,
    stop: watch::Sender<bool>,
    #[allow(dead_code)]
    clock: Arc<dyn Clock>,
}

impl std::fmt::Debug for S3AuditSink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("S3AuditSink")
            .field("instance", &self.spool.instance())
            .finish_non_exhaustive()
    }
}

impl S3AuditSink {
    /// Opens or recovers the spool and spawns the uploader on the current tokio runtime.
    pub fn start(cfg: AuditConfig, clock: Arc<dyn Clock>) -> Result<S3AuditSink, AuditError> {
        if cfg.bucket.is_empty() {
            return Err(AuditError::Config("the audit bucket is empty".into()));
        }
        if cfg.access_key_id.is_empty() {
            return Err(AuditError::Config(
                "the audit access key id is empty".into(),
            ));
        }
        if cfg.spool_max_bytes == 0 || cfg.batch_max_bytes == 0 {
            return Err(AuditError::Config(
                "the audit spool limits must be positive".into(),
            ));
        }
        let rt = tokio::runtime::Handle::try_current()
            .map_err(|_| AuditError::Config("the audit sink needs a tokio runtime".into()))?;
        let spool = Arc::new(Spool::open(&cfg.spool_dir, cfg.spool_max_bytes)?);
        spool.set_batch_max_bytes(cfg.batch_max_bytes);
        let writer = S3Writer::new(&cfg, clock.clone())?;
        let shared = Arc::new(Shared::new(cfg.spool_max_bytes));
        let (stop, stop_rx) = watch::channel(false);
        let up = uploader::Uploader {
            spool: spool.clone(),
            writer,
            clock: clock.clone(),
            retention: cfg.retention,
            batch_max_bytes: cfg.batch_max_bytes,
            batch_max_age: cfg.batch_max_age,
            shared: shared.clone(),
        };
        let uploader = rt.spawn(up.run(stop_rx));
        Ok(S3AuditSink {
            spool,
            shared,
            uploader: Mutex::new(Some(uploader)),
            stop,
            clock,
        })
    }

    /// Closes the open segment and uploads what it can within `grace`; the rest stays spooled
    /// for the next start. Takes `&self`, as the sink is shared with every account function; a
    /// second call does nothing more.
    pub async fn shutdown(&self, grace: Duration) {
        let _ = self.stop.send(true);
        let handle = lock(&self.uploader).take();
        if let Some(mut h) = handle
            && tokio::time::timeout(grace, &mut h).await.is_err()
        {
            h.abort();
            tracing::warn!(
                target: "sigillr::audit",
                spooled_bytes = self.spool.spooled_bytes(),
                "audit upload did not finish within the shutdown grace; the rest stays spooled"
            );
        }
        self.spool.release();
    }

    /// The sink's state.
    pub fn health(&self) -> AuditHealth {
        AuditHealth {
            spooled_bytes: self.spool.spooled_bytes(),
            oldest_unuploaded_at: self.spool.oldest_unuploaded_at(),
            last_upload_ok_at: *lock(&self.shared.last_upload_ok_at),
            upload_halted: self.shared.halted.load(Ordering::SeqCst),
            accepting: self.accepting(),
            over_limit_events: self.shared.over_limit_events.load(Ordering::SeqCst),
        }
    }

    /// Whether the spool takes events. When false, new audited actions are refused with 503
    /// `audit_unavailable` until it drains (Q-6 (a)); no event is ever dropped (B-079).
    pub fn accepting(&self) -> bool {
        self.shared.accepting(&self.spool)
    }

    /// This instance's id, which names its objects.
    pub fn instance(&self) -> &str {
        self.spool.instance()
    }
}

impl AuditSink for S3AuditSink {
    /// Appends the event to the spool and fsyncs it before returning. Never fails and never
    /// panics: an event the spool cannot take is held in memory, in order, and `accepting`
    /// turns false.
    fn emit(&self, e: AuditEvent) {
        self.shared.emit(&self.spool, e);
    }

    fn accepting(&self) -> bool {
        S3AuditSink::accepting(self)
    }
}

impl Drop for S3AuditSink {
    /// Without `shutdown` (as in a crash) the uploader stops and the spool is released at
    /// once; what was spooled is uploaded by the next start.
    fn drop(&mut self) {
        if let Some(h) = lock(&self.uploader).take() {
            h.abort();
        }
        self.spool.release();
    }
}

/// What can go wrong while starting or running the audit sink.
#[derive(Debug, thiserror::Error)]
pub enum AuditError {
    /// The configuration is incomplete or invalid.
    #[error("audit configuration: {0}")]
    Config(String),
    /// The local spool cannot be read or written (disk full, I/O error, spool over its limit,
    /// or locked by another process).
    #[error("audit spool: {0}")]
    Spool(#[from] io::Error),
    /// The chain of the spooled events is broken at `seq`.
    #[error("audit spool chain broken at seq {seq}")]
    Chain {
        /// The first sequence number that does not follow the chain.
        seq: u64,
    },
}

/// Lower-case hex of `bytes`.
pub(crate) fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push(DIGITS[(b >> 4) as usize] as char);
        s.push(DIGITS[(b & 0x0f) as usize] as char);
    }
    s
}

/// SHA-256 of `bytes`.
pub(crate) fn sha256(bytes: &[u8]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    Sha256::digest(bytes).into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use sigillr_model::{Actor, Subject, UserId};

    fn ev() -> AuditEvent {
        AuditEvent {
            kind: "authorisation.revoked",
            at: OffsetDateTime::UNIX_EPOCH,
            actor: Actor::User(UserId::from_registry("alice").unwrap()),
            subjects: vec![Subject::Client("koshr".into())],
            correlation_id: None,
        }
    }

    /// Q-6: once the spool reaches its soft limit new audited actions are refused, but an
    /// event emitted after that (an action already past the check) is still written, into the
    /// reserve, and so is one past even the hard limit (counted, never dropped).
    #[test]
    fn event_after_refusal_is_spooled_in_reserve() {
        let dir = tempfile::tempdir().unwrap();
        // About 16 lines of room; the reserve is one sixteenth.
        let max = 16 * 300;
        let spool = Spool::open(dir.path(), max).unwrap();
        let shared = Shared::new(max);
        let mut n = 0;
        while shared.accepting(&spool) {
            shared.emit(&spool, ev());
            n += 1;
            assert!(n < 100, "the soft limit is reached");
        }
        assert!(spool.spooled_bytes() >= max - spool_reserve(max));
        assert!(!spool.over_limit());
        shared.emit(&spool, ev());
        assert_eq!(
            spool.head_seq(),
            n + 1,
            "the event past the check is in the spool"
        );
        while !spool.over_limit() {
            shared.emit(&spool, ev());
        }
        assert_eq!(shared.over_limit_events.load(Ordering::SeqCst), 1);
        assert!(
            spool.over_limit() && spool.head_seq() > n,
            "past the hard limit it is still kept"
        );
        assert!(!shared.accepting(&spool));
    }
}
