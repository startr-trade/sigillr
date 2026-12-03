//! FEAT-048's limiter budgets (placeholders until measured on the production node class):
//!
//! - `ratelimit`: `RateLimiter::check` p95 <= 2 microseconds with 100,000 live entries;
//! - `ratelimit_memory`: 100,000 live entries take about 6 MB (about 64 bytes each), which
//!   sets `SIGILLR_LIMIT_MAX_ENTRIES`.
//!
//! In-process, no database. Compile under `heavy compile`, run outside it with `nice -n 19` and
//! a `timeout`. The memory figure is the resident-set growth read from `/proc/self/statm`
//! (Linux only; elsewhere it prints nothing).

use std::hint::black_box;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::time::Duration;

use criterion::{BatchSize, Criterion, criterion_group, criterion_main};
use sigillr_api::ratelimit::{
    Class, Key, Limit, RateLimitConfig, RateLimiter, SystemMonotonic, Verdict,
};
use sigillr_telemetry::Metrics;

const ENTRIES: u32 = 100_000;

fn limiter() -> RateLimiter {
    let limits = Class::ALL
        .iter()
        .map(|c| {
            (
                *c,
                Limit {
                    max: 5,
                    window: Duration::from_secs(3600),
                },
            )
        })
        .collect();
    RateLimiter::new(
        RateLimitConfig {
            limits,
            v4_prefix: 32,
            v6_prefix: 64,
            max_entries: ENTRIES as usize + 1,
        },
        Arc::new(SystemMonotonic),
        Metrics::noop(),
    )
}

fn v4(i: u32) -> Key {
    Key::Client(IpAddr::V4(Ipv4Addr::from(0x0a00_0000 + i)))
}

fn filled() -> RateLimiter {
    let l = limiter();
    for i in 0..ENTRIES {
        assert_eq!(l.check(Class::Signup, &v4(i)), Verdict::Allow);
    }
    l
}

fn resident_bytes() -> Option<u64> {
    let statm = std::fs::read_to_string("/proc/self/statm").ok()?;
    let pages: u64 = statm.split_whitespace().nth(1)?.parse().ok()?;
    Some(pages * 4096)
}

fn ratelimit(c: &mut Criterion) {
    let l = filled();
    let mut i = 0u32;
    c.bench_function("ratelimit_check_100k_live", |b| {
        b.iter(|| {
            i = (i + 7919) % ENTRIES;
            black_box(l.check(Class::Signup, &v4(i)))
        })
    });
    let mut n = 0u64;
    c.bench_function("ratelimit_check_v6_new_key", |b| {
        b.iter(|| {
            n += 1;
            let ip = Ipv6Addr::from((0x2001_0db8_u128 << 96) | (u128::from(n) << 64));
            black_box(l.check(Class::Directory, &Key::Client(IpAddr::V6(ip))))
        })
    });
    // FTR-033: an allowed IPv6 sign-up counted by the /64 limit and then the /48 limit; budget
    // under 2 times `ratelimit_check_v6_new_key`. A fresh table each iteration, so every call
    // is allowed, from rotating /64s inside rotating /48s.
    let mut m = 0u64;
    c.bench_function("check_signup_v6_with_outer", |b| {
        b.iter_batched(
            limiter,
            |l| {
                m += 1;
                let ip = Ipv6Addr::from(
                    (0x2001_0db8_u128 << 96) | (u128::from(m % 4096) << 80) | (u128::from(m) << 64),
                );
                black_box(l.check_with_outer(Class::Signup, &Key::Client(IpAddr::V6(ip))))
            },
            BatchSize::SmallInput,
        )
    });
}

fn ratelimit_memory(c: &mut Criterion) {
    let before = resident_bytes();
    let l = filled();
    let after = resident_bytes();
    if let (Some(a), Some(b)) = (before, after) {
        let grown = b.saturating_sub(a);
        println!(
            "ratelimit_memory: {} live entries, resident growth {grown} bytes ({} bytes an entry)",
            l.entries(),
            grown / u64::from(ENTRIES)
        );
    }
    c.bench_function("ratelimit_fill_100k", |b| {
        b.iter(|| black_box(filled().entries()))
    });
}

criterion_group!(benches, ratelimit, ratelimit_memory);
criterion_main!(benches);
