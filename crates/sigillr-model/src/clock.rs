//! The one clock of the workspace. Every other crate takes time from a [`Clock`] and defines no
//! clock trait of its own.

use std::sync::{Arc, Mutex};

use time::{Duration, OffsetDateTime};

/// A source of the current time.
pub trait Clock: Send + Sync + 'static {
    /// The current time.
    fn now(&self) -> OffsetDateTime;
}

/// The system clock, in UTC.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> OffsetDateTime {
        OffsetDateTime::now_utc()
    }
}

/// A clock for tests: it moves only when told.
#[derive(Debug)]
pub struct FixedClock {
    now: Mutex<OffsetDateTime>,
}

impl FixedClock {
    /// A clock stopped at `t`.
    pub fn new(t: OffsetDateTime) -> Arc<FixedClock> {
        Arc::new(FixedClock { now: Mutex::new(t) })
    }

    /// Sets the time to `t`.
    pub fn set(&self, t: OffsetDateTime) {
        *self.now.lock().unwrap_or_else(|e| e.into_inner()) = t;
    }

    /// Moves the time on by `d`.
    pub fn advance(&self, d: Duration) {
        let mut now = self.now.lock().unwrap_or_else(|e| e.into_inner());
        *now += d;
    }
}

impl Clock for FixedClock {
    fn now(&self) -> OffsetDateTime {
        *self.now.lock().unwrap_or_else(|e| e.into_inner())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use time::macros::datetime;

    #[test]
    fn fixed_clock_advances() {
        let t = datetime!(2026-11-22 10:00:00 UTC);
        let c = FixedClock::new(t);
        assert_eq!(c.now(), t);
        assert_eq!(c.now(), t, "a fixed clock does not move by itself");
        c.advance(Duration::seconds(90));
        assert_eq!(c.now(), datetime!(2026-11-22 10:01:30 UTC));
        c.set(t);
        assert_eq!(c.now(), t);
        let dynamic: Arc<dyn Clock> = c;
        assert_eq!(dynamic.now(), t);
        assert!(SystemClock.now() > t - Duration::days(365 * 10));
    }
}
