//! FEAT-042's did:web budget (B-064, a placeholder until measured on the production node class):
//! `GET /u/{user_id}/did.json` p95 <= 30 ms for an identity with 10 keys, from the index.
//!
//! Drives `router` in-process against PostgreSQL 17 (a `SIGILLR_TEST_DATABASE_URL` server or the
//! container of `sigillr-testkit::pg::TestDb`), as `benches/lookup.rs` does: compile under
//! `heavy compile`, run outside it with `nice -n 19` and a `timeout`. It runs once per release.
//! Besides criterion's estimate it prints the p95 over `SIGILLR_BENCH_SECONDS` (default 10) of
//! paced requests at `SIGILLR_BENCH_RATE` per second (default 500).

use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::Router;
use axum::body::Body;
use criterion::{Criterion, criterion_group, criterion_main};
use http::{Request, StatusCode};
use secrecy::SecretString;
use sigillr_api::{ApiState, router};
use sigillr_index::{Index, IndexConfig};
use sigillr_model::{Bound, By, KeyRecord, KeyStatus, Kind, Mapping, OpKind, Pseudonym, UserId};
use sigillr_store::Register;
use sigillr_testkit::TempRegistry;
use sigillr_testkit::keys::{Alg, new_key};
use sigillr_testkit::pg::TestDb;
use time::OffsetDateTime;
use tower::ServiceExt;

const PATH: &str = "/u/alice/did.json";

fn env_num(name: &str, default: u64) -> u64 {
    std::env::var(name)
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(default)
}

struct Fixture {
    app: Router,
    _tr: TempRegistry,
    _db: TestDb,
}

/// alice with 10 X.509 keys, indexed; the router built with `ApiState::new`.
fn setup(rt: &tokio::runtime::Runtime) -> Fixture {
    let now = OffsetDateTime::now_utc()
        .replace_nanosecond(0)
        .expect("whole seconds");
    let tr = TempRegistry::new();
    let alice = UserId::from_registry("alice").expect("user_id");
    tr.registry()
        .register(
            Register {
                user_id: alice.clone(),
                kind: Kind::Person,
                pseudonym: Some(Pseudonym::from_registry("Alice").expect("pseudonym")),
                tags: Vec::new(),
                key: new_key(Alg::P256, now),
                notice_version: None,
                binding_until: None,
            },
            now,
        )
        .expect("register");
    for _ in 0..9 {
        let key = new_key(Alg::P256, now);
        tr.registry()
            .commit(&alice, now, move |ed| {
                let seq = ed.push_op(
                    OpKind::BIND,
                    By::User,
                    Some(key.fingerprint),
                    Mapping::new(),
                )?;
                ed.put_key(KeyRecord {
                    fingerprint: key.fingerprint,
                    key_type: key.key_type,
                    usage: key.usage,
                    algorithm: key.algorithm,
                    public_key: key.public_key,
                    not_before: key.not_before,
                    not_after: key.not_after,
                    issuer: key.issuer,
                    status: KeyStatus::Active,
                    bound: Bound { at: now, op: seq },
                    binding_until: None,
                    revoked: None,
                    subkeys: key.subkeys,
                })
            })
            .expect("bind");
    }
    let db = TestDb::new();
    let ix = rt
        .block_on(Index::connect(IndexConfig::new(
            SecretString::from(db.url().to_owned()),
            db.tls(),
        )))
        .expect("connect");
    let reader = tr.registry().reader().clone();
    rt.block_on(ix.ensure(&reader, tr.registry().head()))
        .expect("ensure");
    let app = router(ApiState::new(
        Arc::new(sigillr_api::IndexSource::new(
            ix,
            reader.clone(),
            Duration::from_secs(2),
        )),
        reader,
        Arc::new(sigillr_api::health::AlwaysReady),
    ));
    Fixture {
        app,
        _tr: tr,
        _db: db,
    }
}

async fn get(app: &Router) -> StatusCode {
    let req = Request::get(PATH).body(Body::empty()).expect("request");
    app.clone().oneshot(req).await.expect("response").status()
}

fn p95(mut v: Vec<Duration>) -> Duration {
    v.sort_unstable();
    v[(v.len() * 95 / 100).min(v.len() - 1)]
}

/// `rate` requests per second for `secs` seconds, started on schedule; the p95 of their latencies.
async fn paced(app: &Router, rate: u64, secs: u64) -> (Duration, usize) {
    let total = rate * secs;
    let start = Instant::now();
    let mut tasks = tokio::task::JoinSet::new();
    for n in 0..total {
        let due = start + Duration::from_micros(n * 1_000_000 / rate);
        tokio::time::sleep_until(due.into()).await;
        let app = app.clone();
        tasks.spawn(async move {
            let t = Instant::now();
            let st = get(&app).await;
            (t.elapsed(), st)
        });
    }
    let mut times = Vec::new();
    let mut bad = 0;
    while let Some(r) = tasks.join_next().await {
        let (d, st) = r.expect("task");
        if st != StatusCode::OK {
            bad += 1;
        }
        times.push(d);
    }
    (p95(times), bad)
}

fn did_p95(c: &mut Criterion) {
    let rate = env_num("SIGILLR_BENCH_RATE", 500);
    let secs = env_num("SIGILLR_BENCH_SECONDS", 10);
    let rt = tokio::runtime::Runtime::new().expect("a tokio runtime");
    let _in_rt = rt.enter();
    let f = setup(&rt);
    assert_eq!(rt.block_on(get(&f.app)), StatusCode::OK);

    c.bench_function("get_did_document", |b| b.iter(|| rt.block_on(get(&f.app))));

    let (p, bad) = rt.block_on(paced(&f.app, rate, secs));
    println!(
        "GET /u/{{user_id}}/did.json p95 at {rate}/s over {secs} s, 10 keys: {p:?} (budget 30 ms), non-200: {bad}"
    );
}

criterion_group!(benches, did_p95);
criterion_main!(benches);
