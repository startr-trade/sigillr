//! The progress of a service start: which phase it is in and how many items it has done of how
//! many. The registry's chain verification and the index build bump it; `sigillr serve` writes it
//! to a start file, which the live check of the health probe reads. It holds no metric.

use std::sync::Arc;
use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};
use std::time::Duration;

/// How long one silent step may keep a [`Pulse`] beating. A database statement that hangs past
/// this stops beating, so the start ends as a stall.
pub const PULSE_MAX: Duration = Duration::from_secs(30 * 60);

/// The phase of a service start.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StartPhase {
    /// Before the registry opens.
    Starting,
    /// The registry's chain is being verified.
    Registry,
    /// The index is being checked or built.
    Index,
}

impl StartPhase {
    /// The phase's name in the start file and in messages.
    pub fn as_str(self) -> &'static str {
        match self {
            StartPhase::Starting => "starting",
            StartPhase::Registry => "registry",
            StartPhase::Index => "index",
        }
    }

    fn from_u8(n: u8) -> StartPhase {
        match n {
            1 => StartPhase::Registry,
            2 => StartPhase::Index,
            _ => StartPhase::Starting,
        }
    }

    fn to_u8(self) -> u8 {
        match self {
            StartPhase::Starting => 0,
            StartPhase::Registry => 1,
            StartPhase::Index => 2,
        }
    }
}

#[derive(Default, Debug)]
struct Inner {
    phase: AtomicU8,
    done: AtomicU64,
    total: AtomicU64,
    beats: AtomicU64,
}

/// A reading of a [`Progress`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProgressSnapshot {
    /// The phase.
    pub phase: StartPhase,
    /// Items done in this phase.
    pub done: u64,
    /// Items to do in this phase; 0 when unknown.
    pub total: u64,
    /// Beats so far, which move while a step writes no item.
    pub beats: u64,
}

/// A shared progress counter. Cloning shares it.
#[derive(Clone, Default, Debug)]
pub struct Progress(Arc<Inner>);

impl Progress {
    /// A counter in the `Starting` phase at zero.
    pub fn new() -> Progress {
        Progress::default()
    }

    /// Enters a phase: the counts start again from zero.
    pub fn enter(&self, phase: StartPhase) {
        self.0.done.store(0, Ordering::Relaxed);
        self.0.total.store(0, Ordering::Relaxed);
        self.0.phase.store(phase.to_u8(), Ordering::Relaxed);
        self.beat();
    }

    /// Adds `n` finished items.
    pub fn add(&self, n: u64) {
        self.0.done.fetch_add(n, Ordering::Relaxed);
    }

    /// Sets the number of items to do; 0 means unknown.
    pub fn set_total(&self, n: u64) {
        self.0.total.store(n, Ordering::Relaxed);
    }

    /// Records that the start is alive although no item finished.
    pub fn beat(&self) {
        self.0.beats.fetch_add(1, Ordering::Relaxed);
    }

    /// Beats every `every` until the returned guard is dropped or [`PULSE_MAX`] has passed. Needs
    /// a tokio runtime.
    pub fn pulse(&self, every: Duration) -> Pulse {
        let progress = self.clone();
        let task = tokio::spawn(async move {
            let started = tokio::time::Instant::now();
            let mut tick = tokio::time::interval(every);
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            tick.tick().await;
            while started.elapsed() < PULSE_MAX {
                tick.tick().await;
                progress.beat();
            }
        });
        Pulse { task }
    }

    /// Reads the counter.
    pub fn snapshot(&self) -> ProgressSnapshot {
        ProgressSnapshot {
            phase: StartPhase::from_u8(self.0.phase.load(Ordering::Relaxed)),
            done: self.0.done.load(Ordering::Relaxed),
            total: self.0.total.load(Ordering::Relaxed),
            beats: self.0.beats.load(Ordering::Relaxed),
        }
    }
}

/// A running beat; dropping it stops the beat.
#[derive(Debug)]
pub struct Pulse {
    task: tokio::task::JoinHandle<()>,
}

impl Drop for Pulse {
    fn drop(&mut self) {
        self.task.abort();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// FTR-024 R-2. Entering a phase restarts the counts; adding and the total show in the reading.
    #[test]
    fn progress_phase_resets_counts() {
        let p = Progress::new();
        assert_eq!(p.snapshot().phase, StartPhase::Starting);
        p.enter(StartPhase::Registry);
        p.set_total(10);
        p.add(4);
        let s = p.snapshot();
        assert_eq!((s.phase, s.done, s.total), (StartPhase::Registry, 4, 10));
        let beats = s.beats;
        p.enter(StartPhase::Index);
        let s = p.snapshot();
        assert_eq!((s.phase, s.done, s.total), (StartPhase::Index, 0, 0));
        assert!(s.beats > beats, "a phase change counts as movement");
        assert_eq!(s.phase.as_str(), "index");
    }

    /// FTR-024 R-2. A pulse beats while held and stops when dropped.
    #[tokio::test]
    async fn pulse_beats_until_dropped() {
        let p = Progress::new();
        let pulse = p.pulse(Duration::from_millis(20));
        let before = p.snapshot().beats;
        tokio::time::sleep(Duration::from_millis(200)).await;
        let during = p.snapshot().beats;
        assert!(during >= before + 3, "{before} -> {during}");
        drop(pulse);
        tokio::task::yield_now().await;
        let after = p.snapshot().beats;
        tokio::time::sleep(Duration::from_millis(120)).await;
        assert_eq!(p.snapshot().beats, after);
    }
}
