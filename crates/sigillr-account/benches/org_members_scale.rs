//! One membership commit against a growing member list (FEAT-046): the signed commit that
//! rewrites an organisation's `identity.yaml` with N members and adds one `member-add` op,
//! through `Registry::commit` with `put_identity`. It sets `SIGILLR_ORG_MAX_MEMBERS` (accept
//! budget: p95 <= 1 s). Sizes come from `SIGILLR_BENCH_SIZES` (default `1000,2000`; 2,000 is the record cap on members, FTR-032). Compile
//! it under `heavy`; run it outside it with `nice -n 19` and a `timeout`.

use std::hint::black_box;

use criterion::{BenchmarkId, Criterion, criterion_group, criterion_main};
use sigillr_model::{By, Kind, Mapping, OpKind, UserId};
use sigillr_testkit::TempRegistry;
use sigillr_testkit::fixtures::{register_request, user_id};
use time::OffsetDateTime;

fn sizes() -> Vec<usize> {
    std::env::var("SIGILLR_BENCH_SIZES")
        .ok()
        .map(|s| s.split(',').filter_map(|n| n.trim().parse().ok()).collect())
        .filter(|v: &Vec<usize>| !v.is_empty())
        .unwrap_or_else(|| vec![1000, 2000])
}

fn org_members_scale(c: &mut Criterion) {
    let now = OffsetDateTime::now_utc();
    let mut group = c.benchmark_group("org_members_scale");
    group.sample_size(10);
    for n in sizes() {
        let tr = TempRegistry::new();
        let reg = tr.registry();
        let mut req = register_request(1, now);
        req.kind = Kind::Organisation;
        let org = req.user_id.clone();
        reg.register(req, now).expect("register organisation");
        let mut members: Vec<UserId> = (10..10 + n).map(user_id).collect();
        members.sort();
        reg.commit(&org, now, move |e| {
            let mut r = e.identity().expect("organisation").clone();
            r.members = members;
            e.put_identity(r)
        })
        .expect("fill the member list");
        let mut next = 10 + n;
        group.bench_with_input(BenchmarkId::from_parameter(n), &n, |b, _| {
            b.iter(|| {
                next += 1;
                let m = user_id(next);
                let c = reg
                    .commit(&org, now, move |e| {
                        let mut r = e.identity().expect("organisation").clone();
                        let at = r.members.binary_search(&m).unwrap_or_else(|at| at);
                        r.members.insert(at, m.clone());
                        e.put_identity(r)?;
                        let mut detail = Mapping::new();
                        detail.insert("member", m.as_str());
                        e.push_op(OpKind::new_static("member-add"), By::User, None, detail)?;
                        Ok(())
                    })
                    .expect("commit");
                black_box(c)
            })
        });
    }
    group.finish();
}

/// FTR-034 R-13: one `member-remove-batch` commit of 500 members out of 2,000, the record
/// rewritten (budget: p95 <= 2 s at the account layer). Written, measured at consolidation.
fn batch_removal_of_500(c: &mut Criterion) {
    let now = OffsetDateTime::now_utc();
    let mut group = c.benchmark_group("batch_removal_of_500");
    group.sample_size(10);
    let tr = TempRegistry::new();
    let reg = tr.registry();
    let mut req = register_request(1, now);
    req.kind = Kind::Organisation;
    let org = req.user_id.clone();
    reg.register(req, now).expect("register organisation");
    let mut next = 10usize;
    group.bench_function("500_of_2000", |b| {
        b.iter_batched(
            || {
                // refill the list to 2,000
                let members: Vec<UserId> = (next..next + 2000).map(user_id).collect();
                next += 2000;
                let mut sorted = members.clone();
                sorted.sort();
                reg.commit(&org, now, move |e| {
                    let mut r = e.identity().expect("organisation").clone();
                    r.members = sorted;
                    e.put_identity(r)
                })
                .expect("fill");
                members
            },
            |members| {
                let gone: Vec<UserId> = members.iter().take(500).cloned().collect();
                let c = reg
                    .commit(&org, now, move |e| {
                        let mut r = e.identity().expect("organisation").clone();
                        let planned =
                            sigillr_account::orgs::plan_remove_batch(&r, &gone).expect("plan");
                        r = planned;
                        e.put_identity(r)?;
                        let mut detail = Mapping::new();
                        detail.insert(
                            "members",
                            sigillr_model::Value::Seq(
                                gone.iter()
                                    .map(|m| sigillr_model::Value::from(m.as_str()))
                                    .collect(),
                            ),
                        );
                        detail.insert("count", 500_u64);
                        e.push_op(
                            OpKind::new_static("member-remove-batch"),
                            By::User,
                            None,
                            detail,
                        )?;
                        Ok(())
                    })
                    .expect("commit");
                black_box(c)
            },
            criterion::BatchSize::PerIteration,
        )
    });
    group.finish();
}

criterion_group!(benches, org_members_scale, batch_removal_of_500);
criterion_main!(benches);
