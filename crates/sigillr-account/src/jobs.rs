//! The one runner for every periodic job of the account group (FEAT-017 T1): the CA revocation
//! sweep, key rotation (FEAT-018) and the recovery finaliser (FEAT-033).
//!
//! Each job runs in its own task: it sleeps `every` (±10 % jitter, so replicas started together
//! drift apart), then runs under the cluster-wide advisory lock `job:<name>`. When another replica
//! holds the lock, that replica is running the job and this one skips the tick.

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use futures::future::BoxFuture;
use sigillr_model::Clock;
use sigillr_private::{AdvisoryGuard, PrivateError, PrivateStore};
use tokio::task::{JoinHandle, JoinSet};
use tokio_util::sync::CancellationToken;

/// What a job's run returns.
pub type JobFuture = BoxFuture<'static, Result<(), JobError>>;

/// One periodic job.
#[derive(Clone)]
pub struct Job {
    /// The job's name, as `sigillr jobs run <name>` names it; its lock is `job:<name>`.
    pub name: &'static str,
    /// How often it runs (each wait is jittered by ±10 %).
    pub every: Duration,
    /// One run of the job.
    pub run: Arc<dyn Fn() -> JobFuture + Send + Sync>,
}

impl fmt::Debug for Job {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Job")
            .field("name", &self.name)
            .field("every", &self.every)
            .finish_non_exhaustive()
    }
}

/// Why a job did not run, or failed.
#[derive(Debug, thiserror::Error)]
pub enum JobError {
    /// No job of that name was added.
    #[error("no job named {0:?}")]
    UnknownJob(String),
    /// The advisory lock could not be asked for (the private store is down).
    #[error("the job lock is unavailable: {0}")]
    Lock(#[from] PrivateError),
    /// The job ran and failed; it is tried again on its next tick.
    #[error("the job failed: {0}")]
    Failed(String),
}

/// A held job lock.
pub(crate) trait HeldLock: Send {
    /// Unlocks, and waits for it.
    fn release(self: Box<Self>) -> BoxFuture<'static, ()>;
}

/// Where job locks come from: the private store's advisory locks, or a fake in unit tests.
pub(crate) trait JobLock: Send + Sync {
    /// `Some` holding the lock `name`, `None` when it is held elsewhere.
    fn try_lock<'a>(
        &'a self,
        name: &'a str,
    ) -> BoxFuture<'a, Result<Option<Box<dyn HeldLock>>, PrivateError>>;
}

impl HeldLock for AdvisoryGuard {
    fn release(self: Box<Self>) -> BoxFuture<'static, ()> {
        Box::pin(async move {
            let name = self.name().to_owned();
            if let Err(e) = (*self).release().await {
                tracing::warn!(lock = %name, error = %e, "job lock release failed; connection closed");
            }
        })
    }
}

impl JobLock for PrivateStore {
    fn try_lock<'a>(
        &'a self,
        name: &'a str,
    ) -> BoxFuture<'a, Result<Option<Box<dyn HeldLock>>, PrivateError>> {
        Box::pin(async move {
            Ok(self
                .try_advisory_lock(name)
                .await?
                .map(|g| Box::new(g) as Box<dyn HeldLock>))
        })
    }
}

/// Runs the periodic jobs, one task each.
pub struct Scheduler {
    jobs: Vec<Job>,
    lock: Arc<dyn JobLock>,
    clock: Arc<dyn Clock>,
}

impl fmt::Debug for Scheduler {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Scheduler")
            .field("jobs", &self.jobs)
            .finish_non_exhaustive()
    }
}

impl Scheduler {
    /// A scheduler whose jobs run under `private`'s advisory locks.
    pub fn new(private: PrivateStore, clock: Arc<dyn Clock>) -> Self {
        Self::with_lock(Arc::new(private), clock)
    }

    pub(crate) fn with_lock(lock: Arc<dyn JobLock>, clock: Arc<dyn Clock>) -> Self {
        Scheduler {
            jobs: Vec::new(),
            lock,
            clock,
        }
    }

    /// Adds a job. A later job with the same name replaces the earlier one.
    pub fn add(&mut self, job: Job) {
        self.jobs.retain(|j| j.name != job.name);
        self.jobs.push(job);
    }

    /// Starts one task per job. Each waits `every` (jittered), runs, and repeats until
    /// `shutdown` is cancelled; a run in progress is finished first. The handle ends when every
    /// job task has ended.
    pub fn spawn(self, shutdown: CancellationToken) -> JoinHandle<()> {
        let this = Arc::new(self);
        tokio::spawn(async move {
            let mut tasks = JoinSet::new();
            for i in 0..this.jobs.len() {
                let this = Arc::clone(&this);
                let shutdown = shutdown.clone();
                tasks.spawn(async move {
                    let job = &this.jobs[i];
                    loop {
                        let wait = jittered(job.every, random_u32());
                        tokio::select! {
                            () = shutdown.cancelled() => break,
                            () = tokio::time::sleep(wait) => {}
                        }
                        if let Err(e) = this.run_job(job).await {
                            tracing::warn!(job = job.name, error = %e, "job run failed; retried next tick");
                        }
                    }
                });
            }
            while tasks.join_next().await.is_some() {}
        })
    }

    /// The names of the jobs added, in the order they were added (`sigillr jobs run` lists
    /// them for an unknown name).
    pub fn names(&self) -> Vec<&'static str> {
        self.jobs.iter().map(|j| j.name).collect()
    }

    /// Runs the job `name` once now, under its lock (for tests and `sigillr jobs run <name>`).
    /// `Ok` also when another replica holds the lock and this run was skipped.
    pub async fn run_once(&self, name: &str) -> Result<(), JobError> {
        let job = self
            .jobs
            .iter()
            .find(|j| j.name == name)
            .ok_or_else(|| JobError::UnknownJob(name.to_owned()))?;
        self.run_job(job).await
    }

    async fn run_job(&self, job: &Job) -> Result<(), JobError> {
        let lock_name = lock_name(job.name);
        let Some(held) = self.lock.try_lock(&lock_name).await? else {
            tracing::debug!(job = job.name, "job lock held by another replica; skipped");
            return Ok(());
        };
        let started = self.clock.now();
        let result = (job.run)().await;
        held.release().await;
        let took = self.clock.now() - started;
        match &result {
            Ok(()) => {
                let took_std = Duration::try_from(took).unwrap_or(Duration::ZERO);
                let took_ms = took.whole_milliseconds();
                if run_level(job.every, took_std) == tracing::Level::DEBUG {
                    tracing::debug!(job = job.name, took_ms, "job ran");
                } else {
                    tracing::info!(job = job.name, took_ms, "job ran");
                }
            }
            Err(e) => tracing::warn!(job = job.name, error = %e, "job failed"),
        }
        result
    }
}

/// Runs of a job this frequent are routine: a successful one logs at DEBUG.
pub const ROUTINE_BELOW: Duration = Duration::from_secs(300);
/// A successful run that took this long logs at INFO whatever the interval.
pub(crate) const SLOW_RUN: Duration = Duration::from_secs(1);

/// The level of a successful run's "job ran" line.
pub(crate) fn run_level(every: Duration, took: Duration) -> tracing::Level {
    if every < ROUTINE_BELOW && took < SLOW_RUN {
        tracing::Level::DEBUG
    } else {
        tracing::Level::INFO
    }
}

/// The advisory lock a job runs under.
pub(crate) fn lock_name(job: &str) -> String {
    format!("job:{job}")
}

/// `every` scaled into [0.9, 1.1) by `r` (uniform over `u32`).
pub(crate) fn jittered(every: Duration, r: u32) -> Duration {
    let frac = 0.9 + 0.2 * (f64::from(r) / (f64::from(u32::MAX) + 1.0));
    every.mul_f64(frac)
}

fn random_u32() -> u32 {
    u32::from_le_bytes(sigillr_pki::crypto::random_bytes::<4>())
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use sigillr_model::FixedClock;
    use time::macros::datetime;

    use super::*;

    /// A fake lock table: names held "by another replica", plus the names this scheduler took.
    #[derive(Default)]
    struct FakeLock {
        held_elsewhere: Mutex<HashSet<String>>,
        held_here: Arc<Mutex<HashSet<String>>>,
        asked: Mutex<Vec<String>>,
        down: bool,
    }

    struct FakeHeld {
        name: String,
        table: Arc<Mutex<HashSet<String>>>,
    }

    impl HeldLock for FakeHeld {
        fn release(self: Box<Self>) -> BoxFuture<'static, ()> {
            Box::pin(async move {
                self.table.lock().unwrap().remove(&self.name);
            })
        }
    }

    impl JobLock for FakeLock {
        fn try_lock<'a>(
            &'a self,
            name: &'a str,
        ) -> BoxFuture<'a, Result<Option<Box<dyn HeldLock>>, PrivateError>> {
            Box::pin(async move {
                self.asked.lock().unwrap().push(name.to_owned());
                if self.down {
                    return Err(PrivateError::Conflict("down".into()));
                }
                if self.held_elsewhere.lock().unwrap().contains(name) {
                    return Ok(None);
                }
                if !self.held_here.lock().unwrap().insert(name.to_owned()) {
                    return Ok(None);
                }
                Ok(Some(Box::new(FakeHeld {
                    name: name.to_owned(),
                    table: Arc::clone(&self.held_here),
                }) as Box<dyn HeldLock>))
            })
        }
    }

    fn counting_job(name: &'static str, every: Duration, count: Arc<AtomicUsize>) -> Job {
        Job {
            name,
            every,
            run: Arc::new(move || {
                let count = Arc::clone(&count);
                Box::pin(async move {
                    count.fetch_add(1, Ordering::SeqCst);
                    Ok(())
                })
            }),
        }
    }

    fn scheduler(lock: Arc<FakeLock>) -> Scheduler {
        Scheduler::with_lock(lock, FixedClock::new(datetime!(2026-11-22 10:00 UTC)))
    }

    #[tokio::test]
    async fn run_once_runs_the_job_under_its_lock() {
        let lock = Arc::new(FakeLock::default());
        let count = Arc::new(AtomicUsize::new(0));
        let mut s = scheduler(Arc::clone(&lock));
        s.add(counting_job(
            "ca-revocation-sweep",
            Duration::from_secs(3600),
            Arc::clone(&count),
        ));
        s.run_once("ca-revocation-sweep").await.unwrap();
        s.run_once("ca-revocation-sweep").await.unwrap();
        assert_eq!(count.load(Ordering::SeqCst), 2);
        assert_eq!(
            *lock.asked.lock().unwrap(),
            vec!["job:ca-revocation-sweep", "job:ca-revocation-sweep"]
        );
        assert!(
            lock.held_here.lock().unwrap().is_empty(),
            "the lock is released"
        );
    }

    #[tokio::test]
    async fn run_once_skips_when_another_replica_holds_the_lock() {
        let lock = Arc::new(FakeLock::default());
        lock.held_elsewhere
            .lock()
            .unwrap()
            .insert("job:ca-revocation-sweep".into());
        let count = Arc::new(AtomicUsize::new(0));
        let mut s = scheduler(Arc::clone(&lock));
        s.add(counting_job(
            "ca-revocation-sweep",
            Duration::from_secs(3600),
            Arc::clone(&count),
        ));
        s.run_once("ca-revocation-sweep").await.unwrap();
        assert_eq!(count.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn run_once_names_an_unknown_job() {
        let s = scheduler(Arc::new(FakeLock::default()));
        assert!(matches!(
            s.run_once("nope").await,
            Err(JobError::UnknownJob(n)) if n == "nope"
        ));
    }

    #[tokio::test]
    async fn run_once_reports_a_lock_failure_and_does_not_run() {
        let lock = Arc::new(FakeLock {
            down: true,
            ..FakeLock::default()
        });
        let count = Arc::new(AtomicUsize::new(0));
        let mut s = scheduler(lock);
        s.add(counting_job(
            "j",
            Duration::from_secs(1),
            Arc::clone(&count),
        ));
        assert!(matches!(s.run_once("j").await, Err(JobError::Lock(_))));
        assert_eq!(count.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn run_once_returns_the_job_error_and_releases_the_lock() {
        let lock = Arc::new(FakeLock::default());
        let mut s = scheduler(Arc::clone(&lock));
        s.add(Job {
            name: "fails",
            every: Duration::from_secs(1),
            run: Arc::new(|| Box::pin(async { Err(JobError::Failed("writer down".into())) })),
        });
        assert!(matches!(
            s.run_once("fails").await,
            Err(JobError::Failed(_))
        ));
        assert!(lock.held_here.lock().unwrap().is_empty());
    }

    #[test]
    fn add_replaces_a_job_of_the_same_name() {
        let mut s = scheduler(Arc::new(FakeLock::default()));
        let c = Arc::new(AtomicUsize::new(0));
        s.add(counting_job("j", Duration::from_secs(1), Arc::clone(&c)));
        s.add(counting_job("j", Duration::from_secs(2), c));
        assert_eq!(s.jobs.len(), 1);
        assert_eq!(s.jobs[0].every, Duration::from_secs(2));
    }

    #[test]
    fn jitter_stays_within_ten_percent() {
        let every = Duration::from_secs(3600);
        assert_eq!(jittered(every, 0), every.mul_f64(0.9));
        assert!(jittered(every, u32::MAX) < every.mul_f64(1.1));
        assert!(jittered(every, u32::MAX) > every.mul_f64(1.099));
        for r in [1, 1 << 16, 1 << 31, u32::MAX / 3] {
            let d = jittered(every, r);
            assert!(d >= every.mul_f64(0.9) && d < every.mul_f64(1.1), "{d:?}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn spawn_runs_each_job_on_its_interval_and_stops_on_shutdown() {
        let lock = Arc::new(FakeLock::default());
        let a = Arc::new(AtomicUsize::new(0));
        let b = Arc::new(AtomicUsize::new(0));
        let mut s = scheduler(lock);
        s.add(counting_job("a", Duration::from_secs(10), Arc::clone(&a)));
        s.add(counting_job("b", Duration::from_secs(100), Arc::clone(&b)));
        let shutdown = CancellationToken::new();
        let handle = s.spawn(shutdown.clone());
        // Runs of `a` fall in [9, 11), [18, 22), [27, 33) and from 36 s on.
        tokio::time::sleep(Duration::from_secs(35)).await;
        assert_eq!(a.load(Ordering::SeqCst), 3);
        assert_eq!(b.load(Ordering::SeqCst), 0);
        shutdown.cancel();
        handle.await.unwrap();
        tokio::time::sleep(Duration::from_secs(100)).await;
        assert_eq!(a.load(Ordering::SeqCst), 3, "no run after shutdown");
    }

    /// DEF-027 R-5: a successful run of a job under five minutes that took under a second logs
    /// at DEBUG; a slower job or a slow run logs at INFO.
    #[test]
    fn frequent_job_runs_log_at_debug() {
        use tracing::Level;
        let s = Duration::from_secs;
        let ms = Duration::from_millis;
        assert_eq!(run_level(s(1), ms(5)), Level::DEBUG);
        assert_eq!(run_level(s(60), ms(5)), Level::DEBUG);
        assert_eq!(run_level(s(1), ms(1500)), Level::INFO);
        assert_eq!(run_level(s(300), ms(5)), Level::INFO);
        assert_eq!(run_level(s(3600), ms(5)), Level::INFO);
    }
}
