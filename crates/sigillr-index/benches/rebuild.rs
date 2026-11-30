//! Index cost against PostgreSQL 17 (FEAT-012). Needs a `SIGILLR_TEST_DATABASE_URL` server or a
//! container through `sigillr-testkit::pg::TestDb`; compile it under `heavy`, run it outside it
//! with `nice -n 19` and a `timeout`.
//!
//! - `rebuild_at_size`: a full build of N identities (budget: <= 10 min at 10^6);
//! - `apply_one_commit`: applying one registration commit (budget: p95 <= 50 ms).
//!
//! Sizes come from `SIGILLR_BENCH_SIZES` (comma-separated, default `100,1000`): filling a
//! registry of 10^6 identities takes hours, so that run is a separate, deliberate measurement.

use std::hint::black_box;

use criterion::{BenchmarkId, Criterion, criterion_group, criterion_main};
use secrecy::SecretString;
use sigillr_index::{Index, IndexConfig};
use sigillr_testkit::TempRegistry;
use sigillr_testkit::fixtures::{register_n, register_request};
use sigillr_testkit::pg::TestDb;
use time::OffsetDateTime;

fn sizes() -> Vec<usize> {
    std::env::var("SIGILLR_BENCH_SIZES")
        .ok()
        .map(|s| s.split(',').filter_map(|n| n.trim().parse().ok()).collect())
        .filter(|v: &Vec<usize>| !v.is_empty())
        .unwrap_or_else(|| vec![100, 1000])
}

fn rebuild_at_size(c: &mut Criterion) {
    let now = OffsetDateTime::now_utc();
    let rt = tokio::runtime::Runtime::new().expect("a tokio runtime");
    let _in_rt = rt.enter();
    let mut group = c.benchmark_group("rebuild_at_size");
    group.sample_size(10);
    for n in sizes() {
        let tr = TempRegistry::new();
        register_n(tr.registry(), n, now);
        let db = TestDb::new();
        let ix = rt
            .block_on(Index::connect(IndexConfig::new(
                SecretString::from(db.url().to_owned()),
                db.tls(),
            )))
            .expect("connect");
        let head = tr.registry().head();
        group.bench_with_input(BenchmarkId::from_parameter(n), &n, |b, _| {
            b.iter(|| {
                black_box(
                    rt.block_on(ix.rebuild(tr.registry().reader(), head))
                        .expect("rebuild"),
                )
            })
        });
    }
    group.finish();
}

fn apply_one_commit(c: &mut Criterion) {
    let now = OffsetDateTime::now_utc();
    let rt = tokio::runtime::Runtime::new().expect("a tokio runtime");
    let _in_rt = rt.enter();
    let mut group = c.benchmark_group("apply_one_commit");
    group.sample_size(10);
    for n in sizes() {
        let tr = TempRegistry::new();
        register_n(tr.registry(), n, now);
        let db = TestDb::new();
        let ix = rt
            .block_on(Index::connect(IndexConfig::new(
                SecretString::from(db.url().to_owned()),
                db.tls(),
            )))
            .expect("connect");
        rt.block_on(ix.ensure(tr.registry().reader(), tr.registry().head()))
            .expect("ensure");
        let mut next = n;
        group.bench_with_input(BenchmarkId::from_parameter(n), &n, |b, _| {
            b.iter(|| {
                next += 1;
                let c = tr
                    .registry()
                    .register(register_request(next, now), now)
                    .expect("register");
                black_box(
                    rt.block_on(ix.apply(tr.registry().reader(), c.commit))
                        .expect("apply"),
                )
            })
        });
    }
    group.finish();
}

criterion_group!(benches, rebuild_at_size, apply_one_commit);
criterion_main!(benches);
