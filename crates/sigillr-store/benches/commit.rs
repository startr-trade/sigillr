//! Registry write and verification cost by registry size (FEAT-010 sets the real budgets).
//!
//! - `register_one_at_size`: one registration commit on a registry of N identities
//!   (budget: p95 <= 250 ms at 10^6);
//! - `verify_chain_at_size`: verifying the whole chain of N commits (budget: <= 120 s at 10^6);
//! - `rehash_at_size` (DEF-007): `Reader::rehash_all(head)`, every object reachable from the head
//!   of a registry of N registrations read and checked (budget: <= 300 s at 10^6, a placeholder:
//!   it runs off the request path, once a day); reported in objects per second.
//!
//! Sizes come from `SIGILLR_BENCH_SIZES` (comma-separated, default `100,1000`): filling a
//! registry of 10^6 identities takes hours, so that run is a separate, deliberate measurement.

use std::hint::black_box;

use criterion::{BenchmarkId, Criterion, Throughput, criterion_group, criterion_main};
use sigillr_testkit::TempRegistry;
use sigillr_testkit::fixtures::{register_n, register_request};
use time::OffsetDateTime;

fn sizes() -> Vec<usize> {
    std::env::var("SIGILLR_BENCH_SIZES")
        .ok()
        .map(|s| s.split(',').filter_map(|n| n.trim().parse().ok()).collect())
        .filter(|v: &Vec<usize>| !v.is_empty())
        .unwrap_or_else(|| vec![100, 1000])
}

fn register_one_at_size(c: &mut Criterion) {
    let now = OffsetDateTime::now_utc();
    let mut group = c.benchmark_group("register_one_at_size");
    group.sample_size(10);
    for n in sizes() {
        let tr = TempRegistry::new();
        register_n(tr.registry(), n, now);
        let mut next = n;
        group.bench_with_input(BenchmarkId::from_parameter(n), &n, |b, _| {
            b.iter(|| {
                next += 1;
                black_box(
                    tr.registry()
                        .register(register_request(next, now), now)
                        .unwrap(),
                )
            })
        });
    }
    group.finish();
}

fn verify_chain_at_size(c: &mut Criterion) {
    let now = OffsetDateTime::now_utc();
    let mut group = c.benchmark_group("verify_chain_at_size");
    group.sample_size(10);
    for n in sizes() {
        let tr = TempRegistry::new();
        register_n(tr.registry(), n, now);
        let head = tr.registry().head();
        group.bench_with_input(BenchmarkId::from_parameter(n), &n, |b, _| {
            b.iter(|| black_box(tr.registry().reader().verify_chain(None, head).unwrap()))
        });
    }
    group.finish();
}

fn rehash_at_size(c: &mut Criterion) {
    let now = OffsetDateTime::now_utc();
    let mut group = c.benchmark_group("rehash_at_size");
    group.sample_size(10);
    for n in sizes() {
        let tr = TempRegistry::new();
        register_n(tr.registry(), n, now);
        let head = tr.registry().head();
        let reader = tr.registry().reader();
        let objects = reader.rehash_all(head).unwrap();
        group.throughput(Throughput::Elements(objects));
        group.bench_with_input(BenchmarkId::from_parameter(n), &n, |b, _| {
            b.iter(|| black_box(reader.rehash_all(head).unwrap()))
        });
    }
    group.finish();
}

criterion_group!(
    benches,
    register_one_at_size,
    verify_chain_at_size,
    rehash_at_size
);
criterion_main!(benches);
