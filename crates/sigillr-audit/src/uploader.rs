//! The background upload loop: closed segments go up in order; a segment is deleted locally only
//! once GetObjectRetention confirms its object's lock; nothing is ever dropped (R-2) or replaced (R-3).

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use sigillr_model::Clock;
use tokio::sync::watch;

use crate::s3::{self, LOCK_MODE, PutOutcome, S3Writer};
use crate::spool::{Segment, Spool};
use crate::{Shared, lock};

/// How often the loop wakes.
pub(crate) const TICK: Duration = Duration::from_secs(1);
/// The first backoff after a failure.
const BACKOFF_MIN: Duration = Duration::from_secs(1);
/// The longest backoff.
const BACKOFF_MAX: Duration = Duration::from_secs(300);

/// What one segment's upload came to.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Step {
    /// The object is confirmed and the local segment deleted.
    Done,
    /// Try again after a backoff; the segment stays spooled.
    Retry(String),
    /// Stop uploading (fail closed); the segment stays spooled and the operator investigates.
    Halt(String),
}

pub(crate) struct Uploader {
    pub(crate) spool: Arc<Spool>,
    pub(crate) writer: S3Writer,
    pub(crate) clock: Arc<dyn Clock>,
    pub(crate) retention: Duration,
    pub(crate) batch_max_bytes: u64,
    pub(crate) batch_max_age: Duration,
    pub(crate) shared: Arc<Shared>,
}

/// The next backoff after `d`: doubled, from 1 s up to 5 min.
pub(crate) fn next_backoff(d: Duration) -> Duration {
    if d.is_zero() {
        BACKOFF_MIN
    } else {
        (d * 2).min(BACKOFF_MAX)
    }
}

/// `d` plus up to a quarter of it, so instances do not retry in step.
fn jitter(d: Duration) -> Duration {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|t| t.subsec_nanos())
        .unwrap_or(0);
    let quarter = d.as_millis() as u64 / 4;
    if quarter == 0 {
        return d;
    }
    d + Duration::from_millis(u64::from(nanos) % quarter)
}

impl Uploader {
    /// Runs until `stop` turns true (then closes the open segment and uploads what it can) or
    /// the sender goes.
    pub(crate) async fn run(self, mut stop: watch::Receiver<bool>) {
        let mut backoff = Duration::ZERO;
        let mut next_try = Instant::now();
        loop {
            let stopping = tokio::select! {
                () = tokio::time::sleep(TICK) => false,
                r = stop.changed() => r.is_err() || *stop.borrow(),
            };
            if stopping {
                self.spool.close_open();
                self.shared.drain_pending(&self.spool);
                self.spool.close_open();
                if !self.shared.halted.load(Ordering::SeqCst) {
                    let _ = self.pass().await;
                }
                return;
            }
            self.spool
                .close_if_due(self.batch_max_bytes, self.batch_max_age);
            self.shared.drain_pending(&self.spool);
            if self.shared.halted.load(Ordering::SeqCst) || Instant::now() < next_try {
                continue;
            }
            match self.pass().await {
                Ok(()) => backoff = Duration::ZERO,
                Err(()) => {
                    backoff = next_backoff(backoff);
                    next_try = Instant::now() + jitter(backoff);
                }
            }
        }
    }

    /// Uploads every closed segment in order, stopping at the first that does not go up.
    async fn pass(&self) -> Result<(), ()> {
        for seg in self.spool.closed_segments() {
            match self.upload_one(&seg).await {
                Step::Done => {
                    *lock(&self.shared.last_upload_ok_at) = Some(self.clock.now());
                    self.shared.drain_pending(&self.spool);
                }
                Step::Retry(why) => {
                    tracing::warn!(
                        target: "sigillr::audit",
                        segment = seg.first_seq,
                        reason = %why,
                        "audit upload deferred"
                    );
                    return Err(());
                }
                Step::Halt(why) => {
                    tracing::error!(
                        target: "sigillr::audit",
                        segment = seg.first_seq,
                        reason = %why,
                        "audit upload halted: the segment is kept; investigate the bucket"
                    );
                    self.shared.halted.store(true, Ordering::SeqCst);
                    return Err(());
                }
            }
        }
        Ok(())
    }

    /// Uploads one segment and deletes it locally once its object is confirmed.
    pub(crate) async fn upload_one(&self, seg: &Segment) -> Step {
        let body = match tokio::fs::read(&seg.path).await {
            Ok(b) => b,
            Err(e) => return Step::Retry(format!("cannot read the segment: {e}")),
        };
        let key = s3::object_key(seg.first_at, self.spool.instance(), seg.first_seq);
        let until = match s3::retain_until(self.clock.now(), self.retention) {
            Ok(t) => t,
            Err(e) => return Step::Halt(e.to_string()),
        };
        match self.writer.put(&key, body, until).await {
            // The store checked `x-amz-checksum-sha256` before answering 2xx; confirm the lock.
            Ok(PutOutcome::Stored) => match self.writer.retention(&key).await {
                Ok(Some(r))
                    if r.lock_mode.as_deref() == Some(LOCK_MODE)
                        && r.retain_until.is_some_and(|t| t >= until) =>
                {
                    self.remove(seg)
                }
                Ok(Some(r)) => Step::Retry(format!(
                    "the stored object's retention does not confirm the upload (lock {:?}, retain until {:?})",
                    r.lock_mode, r.retain_until
                )),
                Ok(None) => Step::Retry("the object's retention is not visible yet".into()),
                Err(e) => Step::Retry(e.to_string()),
            },
            // The writer cannot read objects (R-4), so it cannot tell a lost response from a
            // foreign object: fail closed and let an operator compare with the audit role (R-3).
            Ok(PutOutcome::Exists) => Step::Halt(format!(
                "an object already exists as {key}; compare it with the local segment as the audit role (R-3)"
            )),
            Err(e) => Step::Retry(e.to_string()),
        }
    }

    fn remove(&self, seg: &Segment) -> Step {
        match self.spool.remove(seg) {
            Ok(()) => Step::Done,
            Err(e) => Step::Retry(format!("uploaded, but the local segment stays: {e}")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backoff_doubles_from_one_second_to_five_minutes() {
        let mut d = Duration::ZERO;
        let mut seen = Vec::new();
        for _ in 0..12 {
            d = next_backoff(d);
            seen.push(d.as_secs());
        }
        assert_eq!(seen, [1, 2, 4, 8, 16, 32, 64, 128, 256, 300, 300, 300]);
        let j = jitter(Duration::from_secs(8));
        assert!(j >= Duration::from_secs(8) && j < Duration::from_secs(10));
    }
}
