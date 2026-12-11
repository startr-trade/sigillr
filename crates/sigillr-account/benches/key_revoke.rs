//! A user's key revocation (FEAT-030), in-process over a temporary registry of 1 000 identities
//! and a PostgreSQL index and private store: `revoke_key` runs the checks from the index, the
//! intent row, the one signed commit through the publishing gate (git write, signature, index
//! apply) and the grant step. Budget: p95 < 500 ms on one vCPU, dominated by the signed commit.
//!
//! Each iteration revokes the login key of an identity registered (untimed) just before it, so
//! the registry grows past 1 000 by the number of iterations. Needs PostgreSQL
//! (`SIGILLR_TEST_DATABASE_URL` or a container runtime). Compile under `heavy`, run outside it,
//! pinned to one CPU:
//! `nice -n 19 timeout 30m taskset -c 0 cargo bench -p sigillr-account --bench key_revoke`.
//!
//! Measured 2026-12-01 on an Intel i7-10750H (a developer laptop, not the production node class,
//! not pinned to one CPU: a short run through the shared build worktree), PostgreSQL in the
//! shared local test server, 1 s warm-up, 10 samples, 20 iterations (criterion's 95 % interval of
//! the mean):
//!
//! | step | mean | interval | budget |
//! |---|---|---|---|
//! | `key_revoke` | 143 ms | 140–147 ms | p95 < 500 ms: met |

use std::hint::black_box;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use criterion::{BatchSize, Criterion, criterion_group, criterion_main};
use secrecy::SecretString;
use sigillr_account::key_revocation::{HolderReason, revoke_key};
use sigillr_account::{AccountConfig, AccountDeps, LoggedIn};
use sigillr_index::{Index, IndexConfig};
use sigillr_model::{FixedClock, MemoryAuditSink, Proofing};
use sigillr_private::{PrivateConfig, PrivateStore};
use sigillr_store::Registry;
use sigillr_testkit::TempRegistry;
use sigillr_testkit::fixtures::{register_n, register_request};
use sigillr_testkit::pg::TestDb;
use time::macros::datetime;

const IDENTITIES: usize = 1_000;

fn bench_key_revoke(c: &mut Criterion) {
    let now = datetime!(2026-06-01 00:00 UTC);
    let rt = tokio::runtime::Runtime::new().expect("runtime");
    let mut tr = TempRegistry::new();
    tr.close();
    let registry = Arc::new(Registry::open(tr.config()).expect("open"));
    register_n(&registry, IDENTITIES, now);
    let db = TestDb::new();
    let clock = FixedClock::new(now);
    let d = rt.block_on(async {
        let index = Index::connect(IndexConfig::new(SecretString::from(db.url()), db.tls()))
            .await
            .expect("index");
        index
            .ensure(registry.reader(), registry.head())
            .await
            .expect("ensure");
        let private =
            PrivateStore::connect(PrivateConfig::new(SecretString::from(db.url()), db.tls()))
                .await
                .expect("private");
        private.migrate().await.expect("migrate");
        AccountDeps {
            reader: registry.reader().clone(),
            registry: Arc::clone(&registry),
            index,
            private,
            clock: clock.clone(),
            audit: Arc::new(MemoryAuditSink::new()),
            metrics: sigillr_telemetry::Metrics::noop(),
            cfg: Arc::new(AccountConfig::default()),
            sealer: Arc::new(
                sigillr_pki::LocalSealer::from_base64(
                    "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=",
                )
                .unwrap(),
            ),
            slow_hash: Arc::new(tokio::sync::Semaphore::new(1)),
            ca_checks: None,
            domain_checker: None,
            reserved_user_ids: Vec::new(),
        }
    });
    let next = AtomicUsize::new(IDENTITIES + 1);
    // An identity that acknowledged the notice, registered and indexed; its session.
    let fresh = || {
        let mut req = register_request(next.fetch_add(1, Ordering::SeqCst), now);
        req.notice_version = Some(sigillr_account::notice::CURRENT.version);
        let who = LoggedIn {
            user_id: req.user_id.clone(),
            key_fingerprint: req.key.fingerprint,
            cert_der_sha256: [0; 32],
            cert_not_after: now + time::Duration::days(365),
            proofing: Proofing::SelfAsserted,
            auth_time: now,
            notices: Vec::new(),
        };
        let commit = registry.register(req, now).expect("register").commit;
        rt.block_on(d.index.apply(registry.reader(), commit))
            .expect("apply");
        who
    };

    let mut group = c.benchmark_group("key_revocation");
    group.sample_size(10);
    group.bench_function("key_revoke", |b| {
        b.iter_batched(
            &fresh,
            |who| {
                black_box(
                    rt.block_on(revoke_key(
                        &d,
                        &who,
                        &who.key_fingerprint,
                        HolderReason::NoLongerUsed,
                        true,
                        None,
                    ))
                    .expect("revoked"),
                )
            },
            BatchSize::PerIteration,
        )
    });
    group.finish();
    drop(tr);
}

criterion_group!(benches, bench_key_revoke);
criterion_main!(benches);
