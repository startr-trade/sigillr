//! The per-client request limiter of the revocation and introspection endpoints (FEAT-029): a
//! token bucket per authenticated client id, std only. It holds a client only after it
//! authenticated, so its size is bounded by the registered clients. It lives in the process,
//! so the limit is per replica.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// One client's bucket.
#[derive(Debug, Clone, Copy)]
struct Bucket {
    /// Requests that may be made now (fractional while refilling).
    tokens: f64,
    /// When `tokens` was last brought up to date.
    at: Instant,
}

/// A token bucket per client id: capacity and refill rate both `per_second`.
#[derive(Debug)]
pub struct ClientLimiter {
    per_second: u32,
    buckets: Mutex<HashMap<String, Bucket>>,
}

impl ClientLimiter {
    /// A limiter allowing `per_second` requests a second to each client, in bursts of up to
    /// `per_second`. Zero is taken as one.
    pub fn new(per_second: u32) -> Self {
        ClientLimiter {
            per_second: per_second.max(1),
            buckets: Mutex::new(HashMap::new()),
        }
    }

    /// Takes one request of `client_id` at `now`; over the rate, how long until the next
    /// request is allowed.
    pub fn check(&self, client_id: &str, now: Instant) -> Result<(), Duration> {
        let rate = f64::from(self.per_second);
        let mut buckets = self
            .buckets
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let b = buckets.entry(client_id.to_owned()).or_insert(Bucket {
            tokens: rate,
            at: now,
        });
        let elapsed = now.saturating_duration_since(b.at).as_secs_f64();
        b.tokens = (b.tokens + elapsed * rate).min(rate);
        b.at = b.at.max(now);
        if b.tokens >= 1.0 {
            b.tokens -= 1.0;
            Ok(())
        } else {
            Err(Duration::from_secs_f64((1.0 - b.tokens) / rate))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// R-1 support: a client may make `per_second` requests at once, the next is refused
    /// with how long to wait, a refill lets it go on; another client has its own bucket.
    #[test]
    fn limiter_refuses_over_the_rate() {
        let l = ClientLimiter::new(5);
        let t0 = Instant::now();
        for i in 0..5 {
            assert_eq!(l.check("a", t0), Ok(()), "request {i} within the burst");
        }
        let wait = l.check("a", t0).expect_err("the sixth is over the rate");
        assert!(
            wait > Duration::ZERO && wait <= Duration::from_millis(200),
            "retry after {wait:?}"
        );
        assert_eq!(l.check("b", t0), Ok(()), "another client is not limited");
        let later = t0 + Duration::from_millis(250);
        assert_eq!(
            l.check("a", later),
            Ok(()),
            "one request refilled after 1/4 s"
        );
        assert!(l.check("a", later).is_err(), "and only one");
        let much_later = t0 + Duration::from_secs(60);
        for i in 0..5 {
            assert_eq!(
                l.check("a", much_later),
                Ok(()),
                "refilled to the burst: {i}"
            );
        }
        assert!(l.check("a", much_later).is_err(), "never above the burst");
        assert_eq!(ClientLimiter::new(0).check("c", t0), Ok(()), "zero is one");
    }
}
