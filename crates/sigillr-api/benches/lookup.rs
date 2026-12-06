//! FEAT-021's lookup budgets (B-064, placeholders until measured on the production node class):
//!
//! - `GET /v1/keys/{fingerprint}`: server-side p95 <= 25 ms at 500 requests/s with 10^6 keys;
//! - `GET /v1/identities/{user_id}`: p95 <= 30 ms;
//! - `lookup_parked_key` (FTR-022): a parked identity's key, one more indexed query than a found
//!   key; target p95 <= 25 ms with as many parked keys as keys.
//!
//! Drives `router` in-process against PostgreSQL 17 (a `SIGILLR_TEST_DATABASE_URL` server or the
//! container of `sigillr-testkit::pg::TestDb`), so it needs `heavy excl` for its first run only
//! when it starts that container; compile under `heavy compile`, run outside it with
//! `nice -n 19` and a `timeout`. It runs once per release and sets the index connection count
//! (FEAT-012).
//!
//! A few real identities are registered, then the index tables are filled to
//! `SIGILLR_BENCH_KEYS` keys (default 10000; the budget is stated at 1000000) with one SQL
//! statement, because a registry of 10^6 identities takes hours to write. Besides criterion's
//! estimates it prints the p95 over `SIGILLR_BENCH_SECONDS` (default 10) of paced requests at
//! `SIGILLR_BENCH_RATE` per second (default 500), each route in turn.

use std::time::{Duration, Instant};

use axum::Router;
use axum::body::Body;
use criterion::{Criterion, criterion_group, criterion_main};
use http::{Request, StatusCode};
use secrecy::SecretString;
use sha2::{Digest, Sha256};
use sigillr_api::{ApiState, router};
use sigillr_index::{Index, IndexConfig};
use sigillr_model::{Kind, Pseudonym, UserId};
use sigillr_store::Register;
use sigillr_testkit::TempRegistry;
use sigillr_testkit::keys::{Alg, new_key};
use sigillr_testkit::pg::TestDb;
use time::OffsetDateTime;
use tower::ServiceExt;

fn env_num(name: &str, default: u64) -> u64 {
    std::env::var(name)
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(default)
}

struct Fixture {
    app: Router,
    /// Paths of keys and identities that exist, spread over the filled index.
    key_paths: Vec<String>,
    identity_paths: Vec<String>,
    _tr: TempRegistry,
    _db: TestDb,
}

fn setup(rt: &tokio::runtime::Runtime, keys: u64) -> Fixture {
    let now = OffsetDateTime::now_utc();
    let tr = TempRegistry::new();
    // One real identity, so the registry has an origin and a head.
    tr.registry()
        .register(
            Register {
                user_id: UserId::from_registry("alice").expect("user_id"),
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
    db.run_sql(&format!(
        "INSERT INTO sigillr_index.identities \
           (user_id, kind, pseudonym, tags, proofing, status, nip05, members, created) \
         SELECT 'bulk' || i, 'person', 'Bulk ' || i, '{{}}', 'self-asserted', 'active', false, \
                '{{}}', now() FROM generate_series(1, {keys}) i; \
         INSERT INTO sigillr_index.keys \
           (fingerprint, user_id, key_type, usage, algorithm, public_key, not_before, \
            not_after, subkeys, issuer, status, bound_at, bound_op) \
         SELECT 'sha256:' || encode(sha256(i::text::bytea), 'hex'), 'bulk' || i, 'x509', 'login', \
                'ecdsa-p256', 'AA', now() - interval '1 day', now() + interval '1 year', '{{}}', \
                '\"self-signed\"'::jsonb, 'active', now(), 1 \
         FROM generate_series(1, {keys}) i; \
         INSERT INTO sigillr_index.parked \
           (user_id, kind, proofing, parked_at, no_valid_key_since, parked_from, last_op) \
         SELECT 'parked' || i, 'person', 'self-asserted', now(), now() - interval '1 year', \
                repeat('0', 40), 2 FROM generate_series(1, {keys}) i; \
         INSERT INTO sigillr_index.parked_keys \
           (fingerprint, user_id, key_type, usage, algorithm, not_before, not_after, \
            binding_until, issuer, status, revoked, public_key) \
         SELECT 'sha256:' || encode(sha256(('p' || i)::bytea), 'hex'), 'parked' || i, 'x509', \
                'login', 'ecdsa-p256', now() - interval '2 years', now() + interval '1 year', \
                now() - interval '1 year', '\"self-signed\"'::jsonb, 'lapsed', NULL, '' \
         FROM generate_series(1, {keys}) i; \
         ANALYZE sigillr_index.keys; ANALYZE sigillr_index.identities; \
         ANALYZE sigillr_index.parked; ANALYZE sigillr_index.parked_keys;"
    ));
    let app = router(ApiState::new(
        std::sync::Arc::new(sigillr_api::IndexSource::new(
            ix,
            reader.clone(),
            Duration::from_secs(2),
        )),
        reader,
        std::sync::Arc::new(sigillr_api::health::AlwaysReady),
    ));
    let samples = keys.min(1000);
    let step = (keys / samples).max(1);
    let picks = (0..samples).map(|n| 1 + n * step);
    let key_paths = picks
        .clone()
        .map(|i| format!("/v1/keys/sha256:{}", hex(&Sha256::digest(i.to_string()))))
        .collect();
    let identity_paths = picks.map(|i| format!("/v1/identities/bulk{i}")).collect();
    Fixture {
        app,
        key_paths,
        identity_paths,
        _tr: tr,
        _db: db,
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

async fn get(app: &Router, path: &str) -> StatusCode {
    let req = Request::get(path).body(Body::empty()).expect("request");
    app.clone().oneshot(req).await.expect("response").status()
}

fn p95(mut v: Vec<Duration>) -> Duration {
    v.sort_unstable();
    v[(v.len() * 95 / 100).min(v.len() - 1)]
}

/// `rate` requests per second for `secs` seconds, started on schedule whether or not earlier ones
/// have finished; the p95 of their latencies.
async fn paced(app: &Router, paths: &[String], rate: u64, secs: u64) -> (Duration, usize) {
    let total = rate * secs;
    let start = Instant::now();
    let mut tasks = tokio::task::JoinSet::new();
    for n in 0..total {
        let due = start + Duration::from_micros(n * 1_000_000 / rate);
        tokio::time::sleep_until(due.into()).await;
        let app = app.clone();
        let path = paths[(n as usize) % paths.len()].clone();
        tasks.spawn(async move {
            let t = Instant::now();
            let st = get(&app, &path).await;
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
    // DEF-044: how long the last request took to finish, so a figure above the budget shows
    // whether the route kept up with the rate (served per second) or queued
    let drained = start.elapsed();
    let mut sorted = times.clone();
    sorted.sort_unstable();
    eprintln!(
        "paced {} requests at {rate}/s: done in {:.2} s ({:.0}/s served), p50 {:?}, max {:?}",
        total,
        drained.as_secs_f64(),
        total as f64 / drained.as_secs_f64(),
        sorted[sorted.len() / 2],
        sorted[sorted.len() - 1],
    );
    (p95(times), bad)
}

fn lookup_p95(c: &mut Criterion) {
    let keys = env_num("SIGILLR_BENCH_KEYS", 10_000);
    let rate = env_num("SIGILLR_BENCH_RATE", 500);
    let secs = env_num("SIGILLR_BENCH_SECONDS", 10);
    let rt = tokio::runtime::Runtime::new().expect("a tokio runtime");
    let _in_rt = rt.enter();
    let f = setup(&rt, keys);

    let mut i = 0usize;
    c.bench_function("get_key", |b| {
        b.iter(|| {
            i += 1;
            rt.block_on(get(&f.app, &f.key_paths[i % f.key_paths.len()]))
        })
    });
    c.bench_function("get_identity", |b| {
        b.iter(|| {
            i += 1;
            rt.block_on(get(&f.app, &f.identity_paths[i % f.identity_paths.len()]))
        })
    });
    // DEF-027: a key that is not found, as a bare 64-digit digest (three candidate forms, each
    // as key and as subkey), costs one statement, as a found key does.
    let missing: Vec<String> = (0..1000u32)
        .map(|n| format!("/v1/keys/{}", hex(&Sha256::digest(format!("missing{n}")))))
        .collect();
    // FTR-022: a parked identity's key: not found among the keys, then found among the parked.
    let parked: Vec<String> = (0..1000u64)
        .map(|n| {
            let i = 1 + n * (keys / 1000).max(1);
            format!("/v1/keys/sha256:{}", hex(&Sha256::digest(format!("p{i}"))))
        })
        .collect();
    c.bench_function("lookup_parked_key", |b| {
        b.iter(|| {
            i += 1;
            rt.block_on(get(&f.app, &parked[i % parked.len()]))
        })
    });
    c.bench_function("lookup_not_found_bare_digest", |b| {
        b.iter(|| {
            i += 1;
            rt.block_on(get(&f.app, &missing[i % missing.len()]))
        })
    });

    let (k, kbad) = rt.block_on(paced(&f.app, &f.key_paths, rate, secs));
    println!(
        "GET /v1/keys/{{fingerprint}} p95 at {rate}/s over {secs} s, {keys} keys: {k:?} (budget 25 ms), non-200: {kbad}"
    );
    let (n, nbad) = rt.block_on(paced(&f.app, &f.identity_paths, rate, secs));
    println!(
        "GET /v1/identities/{{user_id}} p95 at {rate}/s over {secs} s, {keys} keys: {n:?} (budget 30 ms), non-200: {nbad}"
    );
}

criterion_group!(benches, lookup_p95);
criterion_main!(benches);
