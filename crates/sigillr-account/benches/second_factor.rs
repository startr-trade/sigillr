//! Second-factor renewal cost (FEAT-034, B-064), in-process over a temporary registry and a
//! PostgreSQL private store:
//!
//! - `begin_renewal`: dominated by the Argon2id hashes of the ten new recovery codes (FEAT-032's
//!   cost, `SIGILLR_ARGON2_M_KIB`, `_T`, `_P`); budget p95 < 1.5 s on one vCPU;
//! - `complete_renewal`: open the pending secret, match the code, the one swap transaction and
//!   the inline commit of the `renew-2fa` op; budget p95 < 100 ms.
//!
//! The sealer is a local AES-GCM sealer reporting itself as a KMS, so the Transit round trip is
//! not in the numbers. Needs PostgreSQL (`SIGILLR_TEST_DATABASE_URL` or a container runtime).
//! Compile under `heavy`, run outside it, pinned to one CPU:
//! `nice -n 19 timeout 30m taskset -c 0 cargo bench -p sigillr-account --bench second_factor`.
//!
//! Measured 2026-11-28 on one core of an Intel i7-10750H (a developer laptop, not the production
//! node class), default Argon2id cost (19456 KiB, t=2, p=1), PostgreSQL 17 in a local container,
//! 10 samples (criterion's 95 % interval of the mean):
//!
//! | step | mean | interval | budget |
//! |---|---|---|---|
//! | `begin_renewal` | 251 ms | 244–258 ms | p95 < 1.5 s: met |
//! | `complete_renewal` | 134 ms | 132–137 ms | p95 < 100 ms: **not met** |
//!
//! `complete_renewal`'s time includes the inline registry commit of the `renew-2fa` op (git
//! write, signature, index apply), which the Design keeps in the confirm request; the split
//! between that and the swap transaction was not measured.

use std::hint::black_box;
use std::sync::Arc;

use async_trait::async_trait;
use criterion::{BatchSize, Criterion, criterion_group, criterion_main};
use secrecy::SecretString;
use sigillr_account::renewal::{RenewalConfig, begin_renewal, complete_renewal};
use sigillr_account::second_factor::{RecoveryHashParams, SecondFactor};
use sigillr_account::totp::{hotp, step};
use sigillr_account::{AccountConfig, AccountDeps, LoggedIn};
use sigillr_index::{Index, IndexConfig};
use sigillr_model::{Fingerprint, FixedClock, MemoryAuditSink, Proofing};
use sigillr_pki::{LocalSealer, SealError, SealPurpose, Sealed, Sealer, SealerKind};
use sigillr_private::{PrivateConfig, PrivateStore};
use sigillr_store::Registry;
use sigillr_testkit::TempRegistry;
use sigillr_testkit::fixtures::register_request;
use sigillr_testkit::pg::TestDb;
use time::macros::datetime;
use zeroize::Zeroizing;

/// A local sealer reporting itself as a KMS.
struct TestKms(LocalSealer);

#[async_trait]
impl Sealer for TestKms {
    fn kind(&self) -> SealerKind {
        SealerKind::Kms
    }
    async fn seal(&self, p: SealPurpose, c: &[u8], pt: &[u8]) -> Result<Sealed, SealError> {
        self.0.seal(p, c, pt).await
    }
    async fn open(
        &self,
        p: SealPurpose,
        c: &[u8],
        s: &Sealed,
    ) -> Result<Zeroizing<Vec<u8>>, SealError> {
        self.0.open(p, c, s).await
    }
}

fn env_u32(name: &str, default: u32) -> u32 {
    std::env::var(name)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

fn secret_of(uri: &str) -> Vec<u8> {
    let b32 = uri
        .split_once('?')
        .and_then(|(_, q)| q.split('&').find_map(|kv| kv.strip_prefix("secret=")))
        .expect("secret parameter");
    data_encoding::BASE32_NOPAD
        .decode(b32.as_bytes())
        .expect("base32")
}

fn bench_renewal(c: &mut Criterion) {
    let now = datetime!(2026-06-01 00:00 UTC);
    let rt = tokio::runtime::Runtime::new().expect("runtime");
    let mut tr = TempRegistry::new();
    tr.close();
    let registry = Arc::new(Registry::open(tr.config()).expect("open"));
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
        let mut req = register_request(1, now);
        req.notice_version = Some(sigillr_account::notice::CURRENT.version);
        let commit = registry.register(req, now).expect("register").commit;
        index.apply(registry.reader(), commit).await.expect("apply");
        let d = RecoveryHashParams::default();
        let mut cfg = AccountConfig {
            renewal: RenewalConfig {
                per_hour: u32::MAX,
                ..RenewalConfig::default()
            },
            ..AccountConfig::default()
        };
        cfg.second_factor.hash = RecoveryHashParams {
            m_kib: env_u32("SIGILLR_ARGON2_M_KIB", d.m_kib),
            t: env_u32("SIGILLR_ARGON2_T", d.t),
            p: env_u32("SIGILLR_ARGON2_P", d.p),
        };
        AccountDeps {
            reader: registry.reader().clone(),
            registry: Arc::clone(&registry),
            index,
            private,
            clock: clock.clone(),
            audit: Arc::new(MemoryAuditSink::new()),
            metrics: sigillr_telemetry::Metrics::noop(),
            cfg: Arc::new(cfg),
            sealer: Arc::new(TestKms(
                LocalSealer::from_base64("AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=").unwrap(),
            )),
            slow_hash: Arc::new(tokio::sync::Semaphore::new(1)),
            ca_checks: None,
            domain_checker: None,
            reserved_user_ids: Vec::new(),
        }
    });
    let user = register_request(1, now).user_id;
    let who = LoggedIn {
        user_id: user.clone(),
        key_fingerprint: Fingerprint::of_spki(b"bench key"),
        cert_der_sha256: [0; 32],
        cert_not_after: now + time::Duration::days(365),
        proofing: Proofing::SelfAsserted,
        auth_time: now,
        notices: Vec::new(),
    };
    // Enrol once.
    rt.block_on(async {
        let sf = SecondFactor::of(&d);
        let e = sf.begin_enrolment(&user).await.expect("enrol");
        let secret = data_encoding::BASE32_NOPAD
            .decode(e.secret_b32.as_bytes())
            .unwrap();
        let code = format!("{:06}", hotp(&secret, step(now)));
        sf.confirm_enrolment(&user, &code).await.expect("confirm");
    });

    let mut group = c.benchmark_group("second_factor");
    group.sample_size(10);
    group.bench_function("begin_renewal", |b| {
        b.iter(|| black_box(rt.block_on(begin_renewal(&d, &who)).expect("begin")))
    });
    group.bench_function("complete_renewal", |b| {
        b.iter_batched(
            || {
                let f = rt.block_on(begin_renewal(&d, &who)).expect("begin");
                format!("{:06}", hotp(&secret_of(&f.totp_uri), step(now)))
            },
            |code| {
                black_box(
                    rt.block_on(complete_renewal(&d, &who, &code, None))
                        .expect("complete"),
                )
            },
            BatchSize::PerIteration,
        )
    });
    group.finish();
    drop(tr);
}

criterion_group!(benches, bench_renewal);
criterion_main!(benches);
