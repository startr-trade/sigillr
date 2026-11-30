//! `revoke_p95`: `Grants::revoke_for_client` against PostgreSQL 17 (FEAT-027).
//!
//! Budget: p95 < 50 ms (a placeholder) for a user with 100 grants and 1 000 refresh tokens on one
//! vCPU. Needs PostgreSQL like the `make test-pg` suite (a `SIGILLR_TEST_DATABASE_URL` server or
//! a container through `sigillr-testkit::pg::TestDb`); run it under `heavy docker`. Besides
//! criterion's estimate it prints the p95 of revoking each of the user's 100 clients once.

use std::hint::black_box;
use std::time::{Duration as StdDuration, Instant};

use criterion::{BatchSize, Criterion, criterion_group, criterion_main};
use secrecy::SecretString;
use sigillr_model::{Fingerprint, UserId};
use sigillr_private::{NewGrant, PrivateConfig, PrivateStore, RevokeReason};
use sigillr_testkit::fixtures::user_id;
use sigillr_testkit::keys::{Alg, random_spki};
use sigillr_testkit::pg::TestDb;
use time::{Duration, OffsetDateTime};

/// The user's grants, one per client.
const GRANTS: usize = 100;
/// Refresh tokens per grant (1 000 in all).
const TOKENS_PER_GRANT: usize = 10;

/// A live grant of (`user`, `client`) with its refresh tokens.
async fn seed(store: &PrivateStore, user: &UserId, client: &str, fp: Fingerprint) {
    let now = OffsetDateTime::now_utc();
    let g = store
        .grants()
        .create(
            NewGrant {
                user_id: user.clone(),
                client_id: client.to_owned(),
                scopes: vec!["openid".to_owned(), "offline_access".to_owned()],
                login_key: fp,
                expires_at: now + Duration::days(30),
                resource: None,
            },
            now,
        )
        .await
        .expect("create");
    for _ in 0..TOKENS_PER_GRANT {
        store
            .refresh_tokens()
            .issue(g.id, now)
            .await
            .expect("issue");
    }
}

async fn revoke(store: &PrivateStore, user: &UserId, client: &str) -> usize {
    store
        .grants()
        .revoke_for_client(user, client, RevokeReason::User, OffsetDateTime::now_utc())
        .await
        .expect("revoke")
        .len()
}

fn revoke_p95(c: &mut Criterion) {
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
    let user = user_id(1);
    let fp = Fingerprint::of_spki(&random_spki(Alg::P256));
    let clients: Vec<String> = (0..GRANTS).map(|i| format!("client-{i}")).collect();
    for client in &clients {
        rt.block_on(seed(&store, &user, client, fp));
    }

    let mut samples: Vec<StdDuration> = Vec::with_capacity(GRANTS);
    for client in &clients {
        let start = Instant::now();
        let ended = rt.block_on(revoke(&store, &user, client));
        samples.push(start.elapsed());
        assert_eq!(ended, 1, "one live grant of {client}");
        // Keep the user at 100 grants and 1 000 refresh tokens.
        rt.block_on(seed(&store, &user, client, fp));
    }
    samples.sort();
    let p95 = samples[(GRANTS * 95).div_ceil(100).saturating_sub(1)];
    println!(
        "revoke_p95: {p95:?} over {GRANTS} revocations, {GRANTS} grants and {} refresh tokens (budget 50 ms)",
        GRANTS * TOKENS_PER_GRANT
    );

    let mut next = 0usize;
    c.bench_function("revoke_p95", |b| {
        b.iter_batched(
            || {
                // The client the previous iteration revoked gets a live grant again, untimed.
                if next > 0 {
                    let revoked = &clients[(next - 1) % GRANTS];
                    rt.block_on(seed(&store, &user, revoked, fp));
                }
                let client = clients[next % GRANTS].clone();
                next += 1;
                client
            },
            |client| black_box(rt.block_on(revoke(&store, &user, &client))),
            BatchSize::PerIteration,
        )
    });
}

criterion_group!(benches, revoke_p95);
criterion_main!(benches);
