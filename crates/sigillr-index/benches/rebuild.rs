//! Index cost against PostgreSQL 17 (FEAT-012). Needs a `SIGILLR_TEST_DATABASE_URL` server or a
//! container through `sigillr-testkit::pg::TestDb`; compile it under `heavy`, run it outside it
//! with `nice -n 19` and a `timeout`.
//!
//! - `rebuild_at_size`: a full build of N identities (budget: <= 10 min at 10^6);
//! - `apply_one_commit`: applying one registration commit (budget: p95 <= 50 ms).
//! - `park_candidates` (FTR-022): the park job's candidate query over `identities_park`
//!   (target: p95 <= 50 ms at 10^7 identities).
//!
//! With `SIGILLR_BENCH_REGISTRY=<dir>` (a registry `fill_registry` made) it runs one build of that
//! registry outside criterion and prints one `bench rebuild_at_size` line, which is how the
//! build at 10^6 identities is measured (FTR-024): `n`, `seconds`, `per_identity_ms`, `threads`,
//! `waited_for_reads_s` (the time the database side waited for the readers) and `peak_rss_mib`.
//! The sized runs print the same line once per size before criterion times the build.
//!
//! Sizes come from `SIGILLR_BENCH_SIZES` (comma-separated, default `100,1000`): filling a
//! registry of 10^6 identities takes hours, so that run is a separate, deliberate measurement.

use std::hint::black_box;

use criterion::{BenchmarkId, Criterion, criterion_group};
use secrecy::SecretString;
use sigillr_index::{BuildOptions, Index, IndexConfig};
use sigillr_model::CommitId;
use sigillr_store::Reader;
use sigillr_testkit::fixtures::{register_n, register_request};
use sigillr_testkit::pg::TestDb;
use sigillr_testkit::{BenchRegistry, TempRegistry};
use time::OffsetDateTime;

fn sizes() -> Vec<usize> {
    std::env::var("SIGILLR_BENCH_SIZES")
        .ok()
        .map(|s| s.split(',').filter_map(|n| n.trim().parse().ok()).collect())
        .filter(|v: &Vec<usize>| !v.is_empty())
        .unwrap_or_else(|| vec![100, 1000])
}

/// This process's peak resident memory, in MiB (`VmHWM`); 0 where it is not reported.
fn peak_rss_mib() -> f64 {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| {
            s.lines()
                .find(|l| l.starts_with("VmHWM:"))
                .and_then(|l| l.split_whitespace().nth(1))
                .and_then(|v| v.parse::<f64>().ok())
        })
        .map_or(0.0, |kib| kib / 1024.0)
}

/// One full build outside criterion; prints the `bench rebuild_at_size` line.
fn one_build(rt: &tokio::runtime::Runtime, ix: &Index, reader: &Reader, head: CommitId, n: u64) {
    let opts = BuildOptions::default();
    let threads = opts.threads.unwrap_or_else(|| {
        std::thread::available_parallelism()
            .map_or(1, std::num::NonZero::get)
            .min(4)
    });
    let started = std::time::Instant::now();
    let report = rt
        .block_on(ix.rebuild_with(reader, head, opts))
        .expect("rebuild");
    let seconds = started.elapsed().as_secs_f64();
    println!(
        "bench rebuild_at_size n={n} seconds={seconds:.1} per_identity_ms={:.3} threads={threads} \
         waited_for_reads_s={:.1} peak_rss_mib={:.0}",
        seconds * 1000.0 / n.max(1) as f64,
        report.waited_for_reads_seconds,
        peak_rss_mib()
    );
}

/// `SIGILLR_BENCH_REGISTRY`: the build of a filled registry, run once.
fn registry_build(dir: &str) {
    let rt = tokio::runtime::Runtime::new().expect("a tokio runtime");
    let _in_rt = rt.enter();
    let dir = std::path::Path::new(dir);
    let n = BenchRegistry::recorded(dir).identities;
    let reg = BenchRegistry::open(dir);
    let db = TestDb::new();
    let ix = rt
        .block_on(Index::connect(IndexConfig::new(
            SecretString::from(db.url().to_owned()),
            db.tls(),
        )))
        .expect("connect");
    one_build(&rt, &ix, reg.reader(), reg.head(), n);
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
        one_build(&rt, &ix, tr.registry().reader(), head, n as u64);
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

fn park_candidates(c: &mut Criterion) {
    let now = OffsetDateTime::now_utc();
    let rt = tokio::runtime::Runtime::new().expect("a tokio runtime");
    let _in_rt = rt.enter();
    let mut group = c.benchmark_group("park_candidates");
    group.sample_size(10);
    for n in sizes() {
        let tr = TempRegistry::new();
        let policy = sigillr_model::LifecyclePolicy {
            legacy_binding_until: now + time::Duration::days(395),
            binding_life_days: 395,
            confirm_window_days: 60,
            park_after_days: 365,
            written: now,
        };
        tr.registry()
            .write_lifecycle_policy(&policy, now)
            .expect("policy");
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
        let cutoff = now + time::Duration::days(400);
        group.bench_with_input(BenchmarkId::from_parameter(n), &n, |b, _| {
            b.iter(|| black_box(rt.block_on(ix.park_candidates(cutoff, 100)).expect("query")))
        });
    }
    group.finish();
}

criterion_group!(benches, rebuild_at_size, apply_one_commit, park_candidates);

fn main() {
    if let Some(dir) = std::env::var("SIGILLR_BENCH_REGISTRY")
        .ok()
        .filter(|d| !d.is_empty())
    {
        registry_build(&dir);
        return;
    }
    benches();
    Criterion::default().configure_from_args().final_summary();
}
