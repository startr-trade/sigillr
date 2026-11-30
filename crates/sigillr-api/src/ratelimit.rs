//! Per-client rate limits (FEAT-048): fixed windows counted in process memory, keyed by the
//! masked peer address or a hashed name. Nothing here is stored or logged; a lost limiter only
//! resets its windows.
//!
//! Both routers use it: the public API's directory routes and the certificate host's sign-up,
//! report, appeal and invite routes.

use std::collections::HashMap;
use std::collections::hash_map::RandomState;
use std::fmt;
use std::future::Future;
use std::hash::BuildHasher;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use axum::response::{IntoResponse, Response};
use http::{HeaderValue, Request, header};
use sigillr_telemetry::{Metrics, RateClass};

use crate::answer::Problem;

/// Every this many calls to [`RateLimiter::check`], ended windows are swept.
const SWEEP_EVERY: u64 = 1024;

/// What is being limited.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Class {
    /// Sign-up attempts.
    Signup,
    /// Impersonation reports.
    Report,
    /// Refusal appeals.
    Appeal,
    /// Organisation invitations.
    Invite,
    /// Directory listings.
    Directory,
}

impl Class {
    /// Every class.
    pub const ALL: [Class; 5] = [
        Class::Signup,
        Class::Report,
        Class::Appeal,
        Class::Invite,
        Class::Directory,
    ];

    fn label(self) -> RateClass {
        match self {
            Class::Signup => RateClass::Signup,
            Class::Report => RateClass::Report,
            Class::Appeal => RateClass::Appeal,
            Class::Invite => RateClass::Invite,
            Class::Directory => RateClass::Directory,
        }
    }
}

/// Whose requests are counted.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Key {
    /// A client, by its peer address (masked to the configured prefix).
    Client(IpAddr),
    /// A name, such as an organisation's user_id (only its hash is kept).
    Name(String),
}

/// At most `max` requests per `window`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limit {
    /// Requests allowed in one window; at least 1.
    pub max: u32,
    /// The window; at least one second.
    pub window: Duration,
}

/// A limit setting that cannot be read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LimitSpecError(String);

impl fmt::Display for LimitSpecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for LimitSpecError {}

/// Reads a limit written `<max>/<seconds>`, such as `5/3600`. `max` and `seconds` are at
/// least 1.
pub fn parse_limit(spec: &str) -> Result<Limit, LimitSpecError> {
    let bad = |why: &str| LimitSpecError(format!("{spec:?} is not <max>/<seconds>: {why}"));
    let (max, secs) = spec.trim().split_once('/').ok_or_else(|| bad("no '/'"))?;
    let max: u32 = max
        .trim()
        .parse()
        .map_err(|_| bad("max is not a whole number"))?;
    let secs: u64 = secs
        .trim()
        .parse()
        .map_err(|_| bad("seconds is not a whole number"))?;
    if max == 0 {
        return Err(bad("max must be at least 1"));
    }
    if secs == 0 {
        return Err(bad("the window must be at least one second"));
    }
    Ok(Limit {
        max,
        window: Duration::from_secs(secs),
    })
}

/// The limits and how clients are grouped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RateLimitConfig {
    /// The limit of each class; a class without one is not limited.
    pub limits: HashMap<Class, Limit>,
    /// IPv4 clients are grouped by this many leading bits.
    pub v4_prefix: u8,
    /// IPv6 clients are grouped by this many leading bits.
    pub v6_prefix: u8,
    /// The most live windows held; past it a new key is refused for its class's window.
    pub max_entries: usize,
}

/// Monotonic time for windows. Not `sigillr_model::clock::Clock` (wall time): a window must not
/// stretch or shrink when the wall clock is stepped, so the limiter reads [`Instant`].
pub trait MonotonicClock: Send + Sync + 'static {
    /// Now.
    fn now(&self) -> Instant;
}

/// [`Instant::now`].
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemMonotonic;

impl MonotonicClock for SystemMonotonic {
    fn now(&self) -> Instant {
        Instant::now()
    }
}

/// A clock tests move by hand.
#[derive(Debug)]
pub struct ManualMonotonic {
    now: Mutex<Instant>,
}

impl ManualMonotonic {
    /// A clock standing at the moment it was made.
    pub fn new() -> Arc<ManualMonotonic> {
        Arc::new(ManualMonotonic {
            now: Mutex::new(Instant::now()),
        })
    }

    /// Moves the clock forward by `d`.
    pub fn advance(&self, d: Duration) {
        let mut n = self.now.lock().unwrap_or_else(PoisonError::into_inner);
        *n += d;
    }
}

impl MonotonicClock for ManualMonotonic {
    fn now(&self) -> Instant {
        *self.now.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// What [`RateLimiter::check`] decided.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// Go on; the request was counted.
    Allow,
    /// Over the limit; the window ends after `retry_after`.
    Refuse {
        /// The time left in the window.
        retry_after: Duration,
    },
}

#[derive(Debug, Clone, Copy)]
struct Window {
    end: Instant,
    count: u32,
}

#[derive(Debug, Default)]
struct Table {
    windows: HashMap<(Class, u128), Window>,
    calls: u64,
}

impl Table {
    fn sweep(&mut self, now: Instant) {
        self.windows.retain(|_, w| w.end > now);
    }
}

/// The limiter: one per process, shared by every route it guards.
pub struct RateLimiter {
    cfg: RateLimitConfig,
    clock: Arc<dyn MonotonicClock>,
    metrics: Metrics,
    names: RandomState,
    table: Mutex<Table>,
}

impl fmt::Debug for RateLimiter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RateLimiter")
            .field("cfg", &self.cfg)
            .finish_non_exhaustive()
    }
}

/// Keeps the leading `bits` of a `width`-bit value.
fn mask(value: u128, width: u32, bits: u8) -> u128 {
    let bits = u32::from(bits).min(width);
    if bits == 0 {
        return 0;
    }
    let keep = if width == 128 {
        u128::MAX << (128 - bits)
    } else {
        ((1u128 << width) - 1) & !((1u128 << (width - bits)) - 1)
    };
    value & keep
}

impl RateLimiter {
    /// A limiter for `cfg`, reading `clock`, counting refusals on `metrics`.
    pub fn new(cfg: RateLimitConfig, clock: Arc<dyn MonotonicClock>, metrics: Metrics) -> Self {
        RateLimiter {
            cfg,
            clock,
            metrics,
            names: RandomState::new(),
            table: Mutex::new(Table::default()),
        }
    }

    /// A limiter that never refuses: every class at `u32::MAX` per hour and no table bound.
    /// For tests and tools that build an `ApiState` or `AppState` by hand.
    pub fn unlimited() -> Arc<RateLimiter> {
        let limits = Class::ALL
            .iter()
            .map(|c| {
                (
                    *c,
                    Limit {
                        max: u32::MAX,
                        window: Duration::from_secs(3600),
                    },
                )
            })
            .collect();
        Arc::new(RateLimiter::new(
            RateLimitConfig {
                limits,
                v4_prefix: 32,
                v6_prefix: 128,
                max_entries: usize::MAX,
            },
            Arc::new(SystemMonotonic),
            Metrics::noop(),
        ))
    }

    fn slot(&self, key: &Key) -> u128 {
        match key {
            Key::Client(ip) => match ip.to_canonical() {
                IpAddr::V4(v4) => {
                    // IPv4 in the IPv4-mapped range, so it cannot meet a native IPv6 key.
                    let bits = mask(u128::from(u32::from(v4)), 32, self.cfg.v4_prefix);
                    (0xffffu128 << 32) | bits
                }
                IpAddr::V6(v6) => mask(u128::from(v6), 128, self.cfg.v6_prefix),
            },
            Key::Name(name) => {
                let h = self.names.hash_one(name.as_str());
                (1u128 << 127) | (1u128 << 64) | u128::from(h)
            }
        }
    }

    /// Counts one request of `class` from `key`, or refuses it for the rest of its window.
    pub fn check(&self, class: Class, key: &Key) -> Verdict {
        let Some(limit) = self.cfg.limits.get(&class).copied() else {
            return Verdict::Allow;
        };
        let slot = self.slot(key);
        let now = self.clock.now();
        let verdict = {
            let mut t = self.table.lock().unwrap_or_else(PoisonError::into_inner);
            t.calls = t.calls.wrapping_add(1);
            if t.calls.is_multiple_of(SWEEP_EVERY) {
                t.sweep(now);
            }
            let full = t.windows.len() >= self.cfg.max_entries;
            match t.windows.get_mut(&(class, slot)) {
                Some(w) if w.end > now => {
                    if w.count < limit.max {
                        w.count += 1;
                        Verdict::Allow
                    } else {
                        Verdict::Refuse {
                            retry_after: w.end - now,
                        }
                    }
                }
                Some(w) => {
                    *w = Window {
                        end: now + limit.window,
                        count: 1,
                    };
                    Verdict::Allow
                }
                None => {
                    if full {
                        t.sweep(now);
                    }
                    if t.windows.len() >= self.cfg.max_entries {
                        Verdict::Refuse {
                            retry_after: limit.window,
                        }
                    } else {
                        t.windows.insert(
                            (class, slot),
                            Window {
                                end: now + limit.window,
                                count: 1,
                            },
                        );
                        Verdict::Allow
                    }
                }
            }
        };
        if matches!(verdict, Verdict::Refuse { .. }) {
            self.metrics.ratelimit_refused(class.label());
        }
        verdict
    }

    /// Live and ended windows held now (for tests and the memory bench).
    pub fn entries(&self) -> usize {
        self.table
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .windows
            .len()
    }
}

/// The peer address of the connection, put in every request's extensions by the listener
/// (`sigillr-web::tls`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClientAddr(pub IpAddr);

/// The answer to a refused request: `429` with `Retry-After` (whole seconds, rounded up) and
/// the `rate_limited` problem body. The address is never logged.
pub fn refusal(retry_after: Duration) -> Response {
    let secs = retry_after
        .as_secs()
        .saturating_add(u64::from(retry_after.subsec_nanos() > 0))
        .max(1);
    let mut r = Problem::rate_limited(secs).into_response();
    let h = r.headers_mut();
    h.insert(header::RETRY_AFTER, HeaderValue::from(secs));
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    r
}

/// A tower layer for `Router::layer`, `MethodRouter::layer` and `Handler::layer`: counts each
/// request under `class`, keyed on its [`ClientAddr`] (a request without one is counted under
/// `0.0.0.0`), and answers a refusal with [`refusal`].
pub fn layer(limiter: Arc<RateLimiter>, class: Class) -> RateLimitLayer {
    RateLimitLayer { limiter, class }
}

/// See [`layer`].
#[derive(Clone)]
pub struct RateLimitLayer {
    limiter: Arc<RateLimiter>,
    class: Class,
}

impl<S> tower::Layer<S> for RateLimitLayer {
    type Service = RateLimitService<S>;

    fn layer(&self, inner: S) -> Self::Service {
        RateLimitService {
            inner,
            limiter: self.limiter.clone(),
            class: self.class,
        }
    }
}

/// The service [`RateLimitLayer`] wraps around a route.
#[derive(Clone)]
pub struct RateLimitService<S> {
    inner: S,
    limiter: Arc<RateLimiter>,
    class: Class,
}

impl<S, B> tower::Service<Request<B>> for RateLimitService<S>
where
    S: tower::Service<Request<B>, Response = Response> + Send + 'static,
    S::Future: Send + 'static,
{
    type Response = Response;
    type Error = S::Error;
    type Future = Pin<Box<dyn Future<Output = Result<Response, S::Error>> + Send>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, req: Request<B>) -> Self::Future {
        let ip = req
            .extensions()
            .get::<ClientAddr>()
            .map_or(IpAddr::from([0, 0, 0, 0]), |c| c.0);
        match self.limiter.check(self.class, &Key::Client(ip)) {
            Verdict::Allow => Box::pin(self.inner.call(req)),
            Verdict::Refuse { retry_after } => {
                let r = refusal(retry_after);
                Box::pin(async move { Ok(r) })
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use super::*;

    fn limiter(max: u32, window: u64, max_entries: usize) -> (RateLimiter, Arc<ManualMonotonic>) {
        let clock = ManualMonotonic::new();
        let limits = [(
            Class::Signup,
            Limit {
                max,
                window: Duration::from_secs(window),
            },
        )]
        .into_iter()
        .collect();
        let l = RateLimiter::new(
            RateLimitConfig {
                limits,
                v4_prefix: 32,
                v6_prefix: 64,
                max_entries,
            },
            clock.clone(),
            Metrics::noop(),
        );
        (l, clock)
    }

    fn v4(a: u8, b: u8, c: u8, d: u8) -> Key {
        Key::Client(IpAddr::V4(Ipv4Addr::new(a, b, c, d)))
    }

    #[test]
    fn window_resets_after_period() {
        let (l, clock) = limiter(2, 3600, 100);
        let k = v4(192, 0, 2, 1);
        assert_eq!(l.check(Class::Signup, &k), Verdict::Allow);
        assert_eq!(l.check(Class::Signup, &k), Verdict::Allow);
        clock.advance(Duration::from_secs(600));
        assert_eq!(
            l.check(Class::Signup, &k),
            Verdict::Refuse {
                retry_after: Duration::from_secs(3000)
            }
        );
        // Another class is not limited by this one.
        assert_eq!(l.check(Class::Report, &k), Verdict::Allow);
        clock.advance(Duration::from_secs(2999));
        assert!(matches!(l.check(Class::Signup, &k), Verdict::Refuse { .. }));
        clock.advance(Duration::from_secs(1));
        assert_eq!(l.check(Class::Signup, &k), Verdict::Allow);
        assert_eq!(l.check(Class::Signup, &k), Verdict::Allow);
        assert!(matches!(l.check(Class::Signup, &k), Verdict::Refuse { .. }));
    }

    #[test]
    fn prefix_groups_v6_clients() {
        let (l, _) = limiter(1, 60, 100);
        let a = Key::Client(IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 1, 2, 0, 0, 0, 1)));
        let same_64 = Key::Client(IpAddr::V6(Ipv6Addr::new(
            0x2001, 0xdb8, 1, 2, 0xffff, 1, 2, 3,
        )));
        let other_64 = Key::Client(IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 1, 3, 0, 0, 0, 1)));
        assert_eq!(l.check(Class::Signup, &a), Verdict::Allow);
        assert!(matches!(
            l.check(Class::Signup, &same_64),
            Verdict::Refuse { .. }
        ));
        assert_eq!(l.check(Class::Signup, &other_64), Verdict::Allow);
        // IPv4 clients are whole addresses at /32; an IPv4-mapped peer is the same client.
        assert_eq!(l.check(Class::Signup, &v4(192, 0, 2, 1)), Verdict::Allow);
        assert_eq!(l.check(Class::Signup, &v4(192, 0, 2, 2)), Verdict::Allow);
        let mapped = Key::Client(IpAddr::V6(Ipv4Addr::new(192, 0, 2, 1).to_ipv6_mapped()));
        assert!(matches!(
            l.check(Class::Signup, &mapped),
            Verdict::Refuse { .. }
        ));
        // Names are keys of their own.
        assert_eq!(
            l.check(Class::Signup, &Key::Name("acme".into())),
            Verdict::Allow
        );
        assert!(matches!(
            l.check(Class::Signup, &Key::Name("acme".into())),
            Verdict::Refuse { .. }
        ));
    }

    #[test]
    fn full_table_refuses_new_keys() {
        let (l, _) = limiter(5, 60, 3);
        for i in 1..=3 {
            assert_eq!(l.check(Class::Signup, &v4(10, 0, 0, i)), Verdict::Allow);
        }
        assert_eq!(
            l.check(Class::Signup, &v4(10, 0, 0, 4)),
            Verdict::Refuse {
                retry_after: Duration::from_secs(60)
            }
        );
        assert_eq!(l.entries(), 3);
        // Keys already held still count.
        assert_eq!(l.check(Class::Signup, &v4(10, 0, 0, 1)), Verdict::Allow);
    }

    #[test]
    fn sweep_drops_ended_windows() {
        let (l, clock) = limiter(5, 60, 1_000_000);
        for i in 0..100u8 {
            l.check(Class::Signup, &v4(10, 0, 1, i));
        }
        assert_eq!(l.entries(), 100);
        clock.advance(Duration::from_secs(61));
        // The 1024th call sweeps the ended windows.
        let k = v4(10, 0, 2, 1);
        for _ in 100..SWEEP_EVERY {
            l.check(Class::Signup, &k);
        }
        assert_eq!(l.entries(), 1);
        // A full table sweeps before it refuses a new key.
        let (l, clock) = limiter(5, 60, 2);
        l.check(Class::Signup, &v4(10, 0, 3, 1));
        l.check(Class::Signup, &v4(10, 0, 3, 2));
        clock.advance(Duration::from_secs(61));
        assert_eq!(l.check(Class::Signup, &v4(10, 0, 3, 3)), Verdict::Allow);
        assert_eq!(l.entries(), 1);
    }

    #[test]
    fn masks_keep_leading_bits() {
        assert_eq!(mask(0xc000_0201, 32, 24), 0xc000_0200);
        assert_eq!(mask(0xc000_0201, 32, 32), 0xc000_0201);
        assert_eq!(mask(0xc000_0201, 32, 0), 0);
        assert_eq!(mask(u128::MAX, 128, 64), u128::MAX << 64);
        assert_eq!(mask(u128::MAX, 128, 200), u128::MAX);
    }
}
