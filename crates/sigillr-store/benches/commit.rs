//! Registry write and verification cost by registry size (FEAT-010 sets the real budgets).
//!
//! - `register_one_at_size`: one registration commit on a registry of N identities
//!   (budget: p95 <= 250 ms at 10^6);
//! - `verify_chain_at_size`: verifying the whole chain of N commits (budget: <= 120 s at 10^6);
//! - `rehash_at_size` (DEF-007): `Reader::rehash_all(head)`, every object reachable from the head
//!   of a registry of N registrations read and checked (budget: <= 300 s at 10^6, a placeholder:
//!   it runs off the request path, once a day); reported in objects per second.
//! - `confirm_one_at_size` (FTR-022): one `confirm` commit (the op and the rewritten key record)
//!   on a registry of N identities (target: p95 <= 250 ms, as a registration);
//! - `park_one_at_size` (FTR-022): one park commit (tombstone, park op, the removals) on a
//!   registry of N identities (target: p95 <= 250 ms on the production shape; it sets
//!   `SIGILLR_PARK_BATCH`);
//! - `confirm_growth_packed` (FTR-022): the packed bytes one confirmation adds, measured once
//!   per size and printed (estimate: about 1.45 KB).
//!
//! Sizes come from `SIGILLR_BENCH_SIZES` (comma-separated, default `100,1000`): filling a
//! registry of 10^6 identities takes hours, so that run is a separate, deliberate measurement.

use std::hint::black_box;

use criterion::{BenchmarkId, Criterion, Throughput, criterion_group, criterion_main};
use sigillr_model::{By, EffectiveKeyStatus, Mapping, OpKind, ParkedKey, ParkedRecord};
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

/// One `confirm` op and the key record it rewrites, on identity `id`.
fn confirm(tr: &TempRegistry, id: &sigillr_model::UserId, now: OffsetDateTime) {
    tr.registry()
        .commit(id, now, |e| {
            let mut k = e.keys().next().expect("a key").clone();
            k.binding_until = Some(now + time::Duration::days(395));
            let mut detail = Mapping::new();
            detail.insert("binding_until", "2027-12-31T00:00:00Z");
            e.push_op(OpKind::CONFIRM, By::User, Some(k.fingerprint), detail)?;
            e.put_key(k)
        })
        .expect("confirm");
}

fn confirm_one_at_size(c: &mut Criterion) {
    let now = OffsetDateTime::now_utc();
    let mut group = c.benchmark_group("confirm_one_at_size");
    group.sample_size(10);
    for n in sizes() {
        let tr = TempRegistry::new();
        let ids = register_n(tr.registry(), n, now);
        let mut i = 0usize;
        group.bench_with_input(BenchmarkId::from_parameter(n), &n, |b, _| {
            b.iter(|| {
                i += 1;
                confirm(&tr, &ids[i % ids.len()], now);
            })
        });
    }
    group.finish();
}

fn park_one_at_size(c: &mut Criterion) {
    let now = OffsetDateTime::now_utc();
    let mut group = c.benchmark_group("park_one_at_size");
    group.sample_size(10);
    for n in sizes() {
        let tr = TempRegistry::new();
        let ids = register_n(tr.registry(), n, now);
        let mut next = 0usize;
        group.bench_with_input(BenchmarkId::from_parameter(n), &n, |b, _| {
            b.iter(|| {
                // each sample parks a fresh identity; the registry grows past n by one per park
                next += 1;
                let id = if next <= ids.len() {
                    ids[next - 1].clone()
                } else {
                    let req = register_request(n + next, now);
                    let id = req.user_id.clone();
                    tr.registry().register(req, now).expect("register");
                    id
                };
                tr.registry()
                    .commit(&id, now, |e| {
                        let rec = {
                            let r = e.identity().expect("identity");
                            ParkedRecord {
                                user_id: r.user_id.clone(),
                                kind: r.kind,
                                proofing: r.proofing,
                                parked_at: now,
                                no_valid_key_since: now,
                                parked_from: e.snapshot().commit,
                                last_op: sigillr_model::OpSeq::FIRST,
                                keys: e
                                    .keys()
                                    .map(|k| ParkedKey {
                                        fingerprint: k.fingerprint,
                                        key_type: k.key_type,
                                        usage: k.usage,
                                        algorithm: k.algorithm.clone(),
                                        public_key: k.public_key.clone(),
                                        not_before: k.not_before,
                                        not_after: k.not_after,
                                        binding_until: k.binding_until,
                                        issuer: k.issuer.clone(),
                                        status: EffectiveKeyStatus::Lapsed,
                                        revoked: None,
                                    })
                                    .collect(),
                            }
                        };
                        e.park(rec).map(|_| ())
                    })
                    .expect("park")
            })
        });
    }
    group.finish();
}

/// The bytes of the repository's object store under `path`.
fn objects_bytes(path: &std::path::Path) -> u64 {
    fn walk(p: &std::path::Path) -> u64 {
        std::fs::read_dir(p).map_or(0, |rd| {
            rd.filter_map(Result::ok)
                .map(|e| {
                    let m = e
                        .metadata()
                        .map(|m| (m.is_dir(), m.len()))
                        .unwrap_or((false, 0));
                    if m.0 { walk(&e.path()) } else { m.1 }
                })
                .sum()
        })
    }
    walk(&path.join("objects"))
}

fn confirm_growth_packed(c: &mut Criterion) {
    let now = OffsetDateTime::now_utc();
    let mut group = c.benchmark_group("confirm_growth_packed");
    group.sample_size(10);
    for n in sizes() {
        let tr = TempRegistry::new();
        let ids = register_n(tr.registry(), n, now);
        tr.registry().housekeep().expect("pack");
        let before = objects_bytes(tr.path());
        for id in &ids {
            confirm(&tr, id, now);
        }
        tr.registry().housekeep().expect("pack");
        let per = (objects_bytes(tr.path()).saturating_sub(before)) / ids.len().max(1) as u64;
        eprintln!("confirm_growth_packed/{n}: {per} bytes per confirmation");
        group.bench_with_input(BenchmarkId::from_parameter(n), &n, |b, _| {
            b.iter(|| black_box(per))
        });
    }
    group.finish();
}

criterion_group!(
    benches,
    register_one_at_size,
    verify_chain_at_size,
    rehash_at_size,
    confirm_one_at_size,
    park_one_at_size,
    confirm_growth_packed
);
criterion_main!(benches);
