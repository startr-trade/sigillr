//! Lookup with memberships against PostgreSQL 17 (FEAT-046). Needs a
//! `SIGILLR_TEST_DATABASE_URL` server or a container through `sigillr-testkit::pg::TestDb`;
//! compile it under `heavy`, run it outside it with `nice -n 19` and a `timeout`.
//!
//! - `lookup_with_memberships`: a key lookup and the member's memberships, as the lookup route
//!   answers them (budget: p95 <= 50 ms at 10^6 keys).
//!
//! Sizes come from `SIGILLR_BENCH_SIZES` (comma-separated, default `100,1000`); every tenth
//! identity is listed by one of ten organisations.

use std::hint::black_box;

use criterion::{BenchmarkId, Criterion, criterion_group, criterion_main};
use secrecy::SecretString;
use sigillr_index::{Index, IndexConfig};
use sigillr_model::{By, Kind, Mapping, OpKind, UserId};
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

fn lookup_with_memberships(c: &mut Criterion) {
    let now = OffsetDateTime::now_utc();
    let rt = tokio::runtime::Runtime::new().expect("a tokio runtime");
    let _in_rt = rt.enter();
    let mut group = c.benchmark_group("lookup_with_memberships");
    group.sample_size(20);
    for n in sizes() {
        let tr = TempRegistry::new();
        let reg = tr.registry();
        let people = register_n(reg, n, now);
        for o in 0..10usize {
            let mut req = register_request(n + 1 + o, now);
            req.kind = Kind::Organisation;
            let org = req.user_id.clone();
            reg.register(req, now).expect("register organisation");
            let mut members: Vec<UserId> = people.iter().skip(o).step_by(10).cloned().collect();
            members.sort();
            reg.commit(&org, now, move |e| {
                let mut r = e.identity().expect("organisation").clone();
                r.members = members.clone();
                e.put_identity(r)?;
                for m in &members {
                    let mut detail = Mapping::new();
                    detail.insert("member", m.as_str());
                    e.push_op(OpKind::new_static("member-add"), By::User, None, detail)?;
                }
                Ok(())
            })
            .expect("list members");
        }
        let db = TestDb::new();
        let ix = rt
            .block_on(Index::connect(IndexConfig::new(
                SecretString::from(db.url().to_owned()),
                db.tls(),
            )))
            .expect("connect");
        rt.block_on(ix.ensure(reg.reader(), reg.head()))
            .expect("ensure");
        let snap = reg.reader().snapshot(reg.head()).expect("snapshot");
        let probes: Vec<_> = people
            .iter()
            .step_by((n / 50).max(1))
            .map(|id| {
                let fp = snap.identity(id).expect("read").expect("exists").keys[0].fingerprint;
                (id.clone(), fp)
            })
            .collect();
        let mut i = 0usize;
        group.bench_with_input(BenchmarkId::from_parameter(n), &n, |b, _| {
            b.iter(|| {
                let (id, fp) = &probes[i % probes.len()];
                i += 1;
                let key = rt.block_on(ix.key(fp)).expect("key");
                let of = rt.block_on(ix.memberships_of(id)).expect("memberships");
                black_box((key, of))
            })
        });
    }
    group.finish();
}

criterion_group!(benches, lookup_with_memberships);
criterion_main!(benches);
