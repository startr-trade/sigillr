//! FTR-001's spool budget (B-064, a placeholder until measured on the production node class):
//!
//! - `append_fsync`: one `Spool::append` (one write and `fdatasync`), p95 <= 2 ms.
//!
//! `upload_batch` (a 1 MiB segment, p95 <= 500 ms on the operator's network) needs the real store and is
//! not measured here: no network in benches. Besides criterion's estimate it prints the p95 over
//! `SIGILLR_BENCH_SAMPLES` (default 2000) timed appends, on the file system of `TMPDIR`, which
//! should be the same kind of volume as the spool's. Compile under `heavy compile`; run outside
//! it (`nice -n 19`, with a `timeout`).

use std::hint::black_box;
use std::time::{Duration, Instant};

use criterion::{Criterion, criterion_group, criterion_main};
use sigillr_audit::Spool;
use sigillr_model::{Actor, AuditEvent, Subject, UserId};
use time::OffsetDateTime;

fn event() -> AuditEvent {
    AuditEvent {
        kind: "authorisation.revoked",
        at: OffsetDateTime::now_utc(),
        actor: Actor::User(UserId::from_registry("alice").expect("a user id")),
        subjects: vec![Subject::Client("koshr".into())],
        correlation_id: Some("01JBENCHCORRELATION0000000".into()),
    }
}

fn p95(mut v: Vec<Duration>) -> Duration {
    v.sort_unstable();
    v[(v.len() * 95 / 100).min(v.len() - 1)]
}

fn append_fsync(c: &mut Criterion) {
    let dir = tempfile::tempdir().expect("temp dir");
    let spool = Spool::open(dir.path(), u64::MAX).expect("spool");
    spool.set_batch_max_bytes(1 << 20);
    let e = event();
    c.bench_function("append_fsync", |b| {
        b.iter(|| black_box(spool.append(&e).expect("append")))
    });
    let n: usize = std::env::var("SIGILLR_BENCH_SAMPLES")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(2000);
    let mut times = Vec::with_capacity(n);
    for _ in 0..n {
        let t = Instant::now();
        black_box(spool.append(&e).expect("append"));
        times.push(t.elapsed());
    }
    println!(
        "append_fsync p95 over {n} appends: {:?} (budget 2 ms)",
        p95(times)
    );
}

criterion_group!(benches, append_fsync);
criterion_main!(benches);
