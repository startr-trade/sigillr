//! An organisation's domain proof (FTR-030): `probe_fake`, one probe against a checker that
//! answers at once (the module's own cost: two lookups in parallel, the comparison), and
//! `tick_50_rows`, one re-check tick over 50 verified organisations (the batch) with 8 probes in
//! flight, in-process over a temporary registry and a PostgreSQL private store. Budgets: a probe
//! at most 6 s and a tick at most 60 s with the network's timeouts; here the network is a fake,
//! so the numbers are the service's own share.
//!
//! Written, not run per item: measured once at the release's consolidation. Needs PostgreSQL
//! (`SIGILLR_TEST_DATABASE_URL` or a container runtime). Compile under `heavy`, run outside it:
//! `nice -n 19 timeout 30m cargo bench -p sigillr-account --bench domain_proof`.

use std::hint::black_box;
use std::sync::Arc;

use criterion::{Criterion, criterion_group, criterion_main};
use secrecy::SecretString;
use sigillr_account::domain_proof::{self, CheckFault, DomainChecker, async_trait};
use sigillr_account::{AccountConfig, AccountDeps};
use sigillr_index::{Index, IndexConfig};
use sigillr_model::{FixedClock, Kind, MemoryAuditSink, Proof, ProofBasis, Proofing};
use sigillr_private::{PrivateConfig, PrivateStore};
use sigillr_store::Registry;
use sigillr_testkit::TempRegistry;
use sigillr_testkit::fixtures::register_request;
use sigillr_testkit::pg::TestDb;
use time::Duration;
use time::macros::datetime;

const ORGS: usize = 50;

/// Answers every TXT lookup with the one challenge value of the bench.
struct FakeChecker;

const TOKEN: &str = "abcdefghijklmnopqrstuvwxyz";

#[async_trait]
impl DomainChecker for FakeChecker {
    async fn txt(&self, _name: &str) -> Result<Vec<String>, CheckFault> {
        Ok(vec![format!("sigillr-verify={TOKEN}")])
    }
    async fn well_known(&self, _domain: &str) -> Result<Vec<u8>, CheckFault> {
        Err(CheckFault::NotFound)
    }
}

fn bench_domain_proof(c: &mut Criterion) {
    let now = datetime!(2026-06-01 00:00 UTC);
    let rt = tokio::runtime::Runtime::new().expect("runtime");
    let mut group = c.benchmark_group("domain_proof");

    group.bench_function("probe_fake", |b| {
        b.iter(|| black_box(rt.block_on(domain_proof::probe(&FakeChecker, "example.org", TOKEN))));
    });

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
        for i in 1..=ORGS {
            let mut req = register_request(i, now);
            req.kind = Kind::Organisation;
            let org = req.user_id.clone();
            let domain = format!("org{i}.example.org");
            registry.register(req, now).expect("register");
            let (dom, until) = (domain.clone(), now + Duration::days(90));
            registry
                .commit(&org, now, move |e| {
                    let mut r = e.identity().expect("org").clone();
                    r.proofing = Proofing::Verified;
                    r.proof = Some(Proof {
                        basis: ProofBasis::Domain,
                        basis_ref: dom,
                        verified_at: now,
                        expires_at: until,
                    });
                    e.put_identity(r)
                })
                .expect("verify");
            let rows = private.domain_proofs();
            rows.put_pending(&org, &domain, TOKEN, now)
                .await
                .expect("pending");
            rows.mark_verified(&org, now, until, |_| async {
                Ok::<(), std::convert::Infallible>(())
            })
            .await
            .expect("verified");
        }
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
                .expect("sealer"),
            ),
            slow_hash: Arc::new(tokio::sync::Semaphore::new(1)),
            ca_checks: None,
            domain_checker: Some(Arc::new(FakeChecker)),
            reserved_user_ids: Vec::new(),
        }
    });

    // Each iteration moves the clock a day on, so all 50 rows are due again.
    group.sample_size(10);
    group.bench_function("tick_50_rows", |b| {
        b.iter(|| {
            clock.advance(Duration::days(1));
            black_box(rt.block_on(domain_proof::tick(&d)).expect("tick"))
        });
    });
    group.finish();
}

criterion_group!(benches, bench_domain_proof);
criterion_main!(benches);
