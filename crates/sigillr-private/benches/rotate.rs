//! `rotate_p95`: one refresh-token rotation against PostgreSQL 17 (FEAT-014).
//!
//! Budget: p95 <= 20 ms (a placeholder). Needs PostgreSQL like the `make test-pg` suite (a
//! `SIGILLR_TEST_DATABASE_URL` server or a container through `sigillr-testkit::pg::TestDb`);
//! run it under `heavy docker`. Besides criterion's estimate it prints the p95 of
//! `SIGILLR_BENCH_ROTATIONS` (default 1000) timed rotations.

use std::hint::black_box;
use std::time::{Duration as StdDuration, Instant};

use criterion::{Criterion, criterion_group, criterion_main};
use secrecy::SecretString;
use sigillr_model::Fingerprint;
use sigillr_private::{
    NewGrant, PrivateConfig, PrivateStore, RefreshPolicy, RefreshToken, RotateOutcome,
};
use sigillr_testkit::fixtures::user_id;
use sigillr_testkit::keys::{Alg, random_spki};
use sigillr_testkit::pg::TestDb;
use time::{Duration, OffsetDateTime};

const POLICY: RefreshPolicy = RefreshPolicy {
    idle: Duration::days(7),
};

fn rotations() -> usize {
    std::env::var("SIGILLR_BENCH_ROTATIONS")
        .ok()
        .and_then(|s| s.trim().parse().ok())
        .filter(|n| *n > 0)
        .unwrap_or(1000)
}

async fn rotate_once(store: &PrivateStore, token: RefreshToken) -> RefreshToken {
    match store
        .refresh_tokens()
        .rotate(token.expose(), &POLICY, OffsetDateTime::now_utc())
        .await
        .expect("rotate")
    {
        RotateOutcome::Rotated { token, .. } => token,
        other => panic!("expected Rotated, got {other:?}"),
    }
}

fn rotate_p95(c: &mut Criterion) {
    let db = TestDb::new();
    let rt = tokio::runtime::Runtime::new().expect("a tokio runtime");
    // The pool is dropped at the end, inside the runtime's context.
    let _in_rt = rt.enter();
    let store = rt.block_on(async {
        let s = PrivateStore::connect(PrivateConfig::new(
            SecretString::from(db.url().to_owned()),
            db.tls(),
        ))
        .await
        .expect("connect");
        s.migrate().await.expect("migrate");
        s
    });
    let now = OffsetDateTime::now_utc();
    let grant = rt
        .block_on(store.grants().create(
            NewGrant {
                user_id: user_id(1),
                client_id: "client-bench".to_owned(),
                scopes: vec!["openid".to_owned()],
                login_key: Fingerprint::of_spki(&random_spki(Alg::P256)),
                expires_at: now + Duration::days(30),
                resource: None,
            },
            now,
        ))
        .expect("create");
    let mut token = Some(
        rt.block_on(store.refresh_tokens().issue(grant.id, now))
            .expect("issue"),
    );

    let n = rotations();
    let mut samples: Vec<StdDuration> = Vec::with_capacity(n);
    for _ in 0..n {
        let start = Instant::now();
        token = Some(rt.block_on(rotate_once(&store, token.take().expect("a token"))));
        samples.push(start.elapsed());
    }
    samples.sort();
    let p95 = samples[(n * 95).div_ceil(100).saturating_sub(1)];
    println!("rotate_p95: {p95:?} over {n} rotations (budget 20 ms)");

    c.bench_function("rotate_p95", |b| {
        b.iter(|| {
            let next = rt.block_on(rotate_once(&store, token.take().expect("a token")));
            token = Some(black_box(next));
        })
    });
}

criterion_group!(benches, rotate_p95);
criterion_main!(benches);
