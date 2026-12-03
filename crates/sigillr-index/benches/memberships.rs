//! Lookup with memberships against PostgreSQL 17 (FEAT-046). Needs a
//! `SIGILLR_TEST_DATABASE_URL` server or a container through `sigillr-testkit::pg::TestDb`;
//! compile it under `heavy`, run it outside it with `nice -n 19` and a `timeout`.
//!
//! - `lookup_with_memberships`: a key lookup and the member's memberships, as the lookup route
//!   answers them (budget: p95 <= 50 ms at 10^6 keys).
//!
//! - `former_members_page` (FTR-034 R-6): a page of 100 former members at the ops cap's bound
//!   (budget: p95 <= 50 ms).
//! - `member_lifecycle_queries` (FTR-034 R-13): member search, former drill-down (years,
//!   months, a month's page), current members by role, the organisation and person timelines,
//!   on 2,000 members and up to 17,500 spans (`SIGILLR_BENCH_SPANS`; budget: p95 <= 50 ms). Written, measured once at
//!   the release's consolidation on ARM.
//! - `membership_spans_bench` (FTR-036 R-15): one identity's membership spans in an organisation
//!   holding at least 10,000 spans (the same organisation; budget: p95 <= 20 ms). Written, not
//!   run per item; measured once at the release's consolidation on ARM.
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

/// The history spans of the bench organisation: `SIGILLR_BENCH_SPANS` (default 17,500), in
/// rounds of 500. R-6's bound is the ops cap (20,000 spans); with the 2,000 current members'
/// adds and one batch op per round, 17,500 spans is the most the cap holds beside them.
fn span_rounds() -> usize {
    std::env::var("SIGILLR_BENCH_SPANS")
        .ok()
        .and_then(|s| s.trim().parse::<usize>().ok())
        .unwrap_or(17_500)
        .div_ceil(500)
}

/// An organisation with 2,000 current members (registered persons) and the history spans of
/// [`span_rounds`] (adds of unregistered ids removed 500 at a time by batch ops, spread over
/// three years), indexed (FTR-034).
fn big_org(
    rt: &tokio::runtime::Runtime,
    now: OffsetDateTime,
) -> (TempRegistry, TestDb, Index, UserId) {
    let tr = TempRegistry::new();
    let reg = tr.registry();
    let people = register_n(reg, 2000, now);
    let mut req = register_request(5000, now);
    req.kind = Kind::Organisation;
    let org = req.user_id.clone();
    reg.register(req, now).expect("register organisation");
    let start = now - time::Duration::days(3 * 365);
    let rounds = span_rounds();
    for round in 0..rounds {
        let day = round * 3 * 365 / rounds.max(1);
        let at = start + time::Duration::days(i64::try_from(day).unwrap_or(0));
        let ids: Vec<String> = (0..500).map(|i| format!("gone{round:02}{i:03}")).collect();
        reg.commit(&org, at, move |e| {
            for m in &ids {
                let mut d = Mapping::new();
                d.insert("member", m.as_str());
                e.push_op(OpKind::new_static("member-add"), By::User, None, d)?;
            }
            let mut d = Mapping::new();
            d.insert(
                "members",
                sigillr_model::Value::Seq(
                    ids.iter()
                        .map(|m| sigillr_model::Value::from(m.as_str()))
                        .collect(),
                ),
            );
            d.insert("count", 500_u64);
            e.push_op(OpKind::new_static("member-remove-batch"), By::User, None, d)?;
            Ok(())
        })
        .expect("history round");
    }
    let mut members = people.clone();
    members.sort();
    reg.commit(&org, now, move |e| {
        let mut r = e.identity().expect("organisation").clone();
        r.members = members.clone();
        r.admins = members.iter().take(50).cloned().collect();
        e.put_identity(r)?;
        for m in &members {
            let mut d = Mapping::new();
            d.insert("member", m.as_str());
            e.push_op(OpKind::new_static("member-add"), By::User, None, d)?;
        }
        Ok(())
    })
    .expect("current members");
    let db = TestDb::new();
    let ix = rt
        .block_on(Index::connect(IndexConfig::new(
            SecretString::from(db.url()),
            db.tls(),
        )))
        .expect("connect");
    rt.block_on(ix.ensure(reg.reader(), reg.head()))
        .expect("build");
    (tr, db, ix, org)
}

/// FTR-034 R-6: a page of 100 former members at the most spans the ops cap allows beside 2,000
/// members (budget: p95 <= 50 ms).
fn former_members_page(c: &mut Criterion) {
    let now = OffsetDateTime::now_utc();
    let rt = tokio::runtime::Runtime::new().expect("a tokio runtime");
    let (_tr, _db, ix, org) = big_org(&rt, now);
    let mut group = c.benchmark_group("former_members_page");
    group.sample_size(20);
    group.bench_function("page_of_100", |b| {
        b.iter(|| {
            black_box(
                rt.block_on(ix.former_members(&org, None, 100))
                    .expect("page"),
            )
        })
    });
    group.finish();
}

/// FTR-034 R-13: the member search, the drill-down levels, current members by role and the
/// timelines on 2,000 members and the most spans the cap allows (budget: p95 <= 50 ms each).
fn new_queries(c: &mut Criterion) {
    use sigillr_index::{Filters, Scope};
    let now = OffsetDateTime::now_utc();
    let rt = tokio::runtime::Runtime::new().expect("a tokio runtime");
    let (_tr, _db, ix, org) = big_org(&rt, now);
    let f = Filters::default();
    let year = now.year() - 1;
    let person = sigillr_testkit::fixtures::user_id(1);
    let mut group = c.benchmark_group("member_lifecycle_queries");
    group.sample_size(20);
    group.bench_function("member_search", |b| {
        b.iter(|| {
            black_box(rt.block_on(ix.search_members(&org, "user", Scope::Both, None, 50, None)))
        })
    });
    group.bench_function("former_drilldown_years", |b| {
        b.iter(|| black_box(rt.block_on(ix.former_years(&org, &f))))
    });
    group.bench_function("former_drilldown_months", |b| {
        b.iter(|| black_box(rt.block_on(ix.former_months(&org, year, &f))))
    });
    group.bench_function("former_drilldown_month_page", |b| {
        b.iter(|| black_box(rt.block_on(ix.former_month_page(&org, year, 6, &f, None, 50))))
    });
    group.bench_function("current_members_page", |b| {
        b.iter(|| black_box(rt.block_on(ix.members_by_role(&org, None, None, 100))))
    });
    group.bench_function("timeline_org", |b| {
        b.iter(|| black_box(rt.block_on(ix.org_timeline(&org, now))))
    });
    group.bench_function("timeline_person", |b| {
        b.iter(|| black_box(rt.block_on(ix.person_timeline(&person))))
    });
    group.finish();
}

/// FTR-036 R-15: the spans of a current member and of a former member, one statement each, in
/// an organisation of 2,000 members and at least 10,000 spans (budget: p95 <= 20 ms).
fn membership_spans_bench(c: &mut Criterion) {
    let now = OffsetDateTime::now_utc();
    let rt = tokio::runtime::Runtime::new().expect("a tokio runtime");
    let (_tr, _db, ix, org) = big_org(&rt, now);
    let current = sigillr_testkit::fixtures::user_id(1);
    let former = UserId::from_registry("gone00000").expect("a user_id");
    let mut group = c.benchmark_group("membership_spans_bench");
    group.sample_size(20);
    group.bench_function("current_member", |b| {
        b.iter(|| black_box(rt.block_on(ix.membership_spans(&org, &current))))
    });
    group.bench_function("former_member", |b| {
        b.iter(|| black_box(rt.block_on(ix.membership_spans(&org, &former))))
    });
    group.finish();
}

criterion_group!(
    benches,
    lookup_with_memberships,
    former_members_page,
    new_queries,
    membership_spans_bench
);
criterion_main!(benches);
