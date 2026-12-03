//! Login check cost, in-process, warm index (FEAT-016 performance budgets, B-064).
//!
//! - `certificate_self_signed`: [`LoginCheck::certificate`] for the self-signed fixture `s1`
//!   (parse, classify, validity; no index);
//! - `login_self_signed`: [`LoginCheck::login`] for `s1` bound in a PostgreSQL index
//!   (budget: p95 <= 5 ms). Needs PostgreSQL, as `make test-pg` does
//!   (`SIGILLR_TEST_DATABASE_URL` or a container runtime);
//! - FTR-012 (budget: the public set adds at most 1 ms p95 to a CA-issued certificate; building
//!   the sets stays under 50 ms), with a fixed `CaStatus::Good` so the revocation check is out:
//!   - `certificate_public_ca`: [`LoginCheck::certificate`] for `pub_person` under the built-in
//!     bundle plus the fixture public root;
//!   - `certificate_operator_ca_with_public_set`: the same for `ca_good` (operator first) with
//!     the public set loaded;
//!   - `trust_sets_build`: `TrustAnchors::empty().with_public_roots()`.
//!
//! - `login_due_check` (FTR-022): [`LoginCheck::login`] for `s1` with a binding life whose policy
//!   exists and whose key is not due (the common path; budget: within `login_self_signed`'s p95
//!   <= 5 ms: the due test reads only the index answer the login has).
//!
//! Run on the production node class, outside the `heavy` lock:
//! `nice -n 19 cargo bench -p sigillr-account --bench login`.

use std::hint::black_box;
use std::path::PathBuf;
use std::sync::Arc;

use async_trait::async_trait;
use criterion::{Criterion, criterion_group, criterion_main};
use rustls::pki_types::CertificateDer;
use rustls::pki_types::pem::PemObject;
use secrecy::SecretString;
use sigillr_account::{LoginCheck, NoCaChecks, RevocationCheck};
use sigillr_index::{Index, IndexConfig};
use sigillr_model::{Fingerprint, FixedClock};
use sigillr_pki::revocation::{CaStatus, Source};
use sigillr_pki::{
    ClientCert, PUBLIC_ROOTS_PEM, PresentedChain, TrustAnchors, VerifiedIssuer, parse_client_cert,
};
use sigillr_testkit::TempRegistry;
use sigillr_testkit::fixtures::register_request;
use sigillr_testkit::keys::{Alg, new_key_from_spki};
use sigillr_testkit::pg::TestDb;
use time::macros::datetime;

fn fixture(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../sigillr/tests/all/fixtures/pki")
        .join(name)
}

fn s1() -> PresentedChain {
    PresentedChain {
        leaf: CertificateDer::from_pem_file(fixture("s1.cert.pem")).expect("fixture s1"),
        intermediates: Vec::new(),
    }
}

/// Fixture `name`'s leaf with intermediate `int`.
fn ca_chain(name: &str, int: &str) -> PresentedChain {
    PresentedChain {
        leaf: CertificateDer::from_pem_file(fixture(&format!("{name}.cert.pem"))).expect("leaf"),
        intermediates: vec![
            CertificateDer::from_pem_file(fixture(&format!("{int}.cert.pem"))).expect("int"),
        ],
    }
}

/// A revocation check that always answers good: the bench measures the path, not revocation.
struct AlwaysGood;

#[async_trait]
impl RevocationCheck for AlwaysGood {
    async fn check_presented(
        &self,
        _: &ClientCert,
        _: &VerifiedIssuer,
        _: Option<&[u8]>,
    ) -> CaStatus {
        CaStatus::Good {
            source: Source::Ocsp,
            fresh_until: None,
        }
    }

    async fn check_bound(&self, _: &Fingerprint) -> CaStatus {
        CaStatus::Good {
            source: Source::Ocsp,
            fresh_until: None,
        }
    }

    async fn suspended(&self, _: &Fingerprint) -> Result<bool, ()> {
        Ok(false)
    }
}

fn bench_login(c: &mut Criterion) {
    let now = datetime!(2026-06-01 00:00 UTC);
    let rt = tokio::runtime::Runtime::new().expect("runtime");
    let chain = s1();

    let tr = TempRegistry::new();
    let reg = tr.registry();
    let db = TestDb::new();
    let index = rt.block_on(async {
        let ix = Index::connect(IndexConfig::new(SecretString::from(db.url()), db.tls()))
            .await
            .expect("connect");
        ix.ensure(reg.reader(), reg.head()).await.expect("ensure");
        let mut req = register_request(1, now);
        let spki = parse_client_cert(&chain).expect("s1 parses").spki_der;
        req.key = new_key_from_spki(&spki, Alg::P256, now);
        let commit = reg.register(req, now).expect("register s1").commit;
        ix.apply(reg.reader(), commit).await.expect("apply");
        ix
    });
    let check = LoginCheck::new(
        index.clone(),
        Arc::new(TrustAnchors::empty()),
        Arc::new(NoCaChecks),
        FixedClock::new(now),
    );
    rt.block_on(check.login(Some(&chain), None))
        .expect("s1 logs in");

    c.bench_function("certificate_self_signed", |b| {
        b.iter(|| rt.block_on(check.certificate(black_box(Some(&chain)), None)))
    });
    c.bench_function("login_self_signed", |b| {
        b.iter(|| rt.block_on(check.login(black_box(Some(&chain)), None)))
    });

    // FTR-012: the public set (the built-in bundle plus the fixture public root).
    c.bench_function("trust_sets_build", |b| {
        b.iter(|| TrustAnchors::empty().with_public_roots().expect("bundle"))
    });
    let mut bundle = PUBLIC_ROOTS_PEM.to_vec();
    bundle.extend_from_slice(&std::fs::read(fixture("pub_root.cert.pem")).expect("pub_root"));
    let dir = std::env::temp_dir().join(format!("sigillr-bench-login-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("temp dir");
    let public_file = dir.join("public-roots.pem");
    std::fs::write(&public_file, bundle).expect("public roots file");
    let with_public = TrustAnchors::from_pem_file(&fixture("root.cert.pem"))
        .expect("operator root")
        .with_public_roots_from(&public_file)
        .expect("bundle plus the fixture public root");
    std::fs::remove_dir_all(&dir).ok();
    let ca_check = LoginCheck::new(
        index,
        Arc::new(with_public),
        Arc::new(AlwaysGood),
        FixedClock::new(now),
    );
    let pub_person = ca_chain("pub_person", "pub_int");
    let ca_good = ca_chain("ca_good", "int");
    rt.block_on(ca_check.certificate(Some(&pub_person), None))
        .expect("pub_person accepted");
    rt.block_on(ca_check.certificate(Some(&ca_good), None))
        .expect("ca_good accepted");
    c.bench_function("certificate_public_ca", |b| {
        b.iter(|| rt.block_on(ca_check.certificate(black_box(Some(&pub_person)), None)))
    });
    c.bench_function("certificate_operator_ca_with_public_set", |b| {
        b.iter(|| rt.block_on(ca_check.certificate(black_box(Some(&ca_good)), None)))
    });
}

/// A binding life with a policy and nothing due: it never confirms and knows no parked or
/// provisional key.
struct NotDue;

#[async_trait]
impl sigillr_account::binding::BindingLife for NotDue {
    fn policy(&self) -> Option<sigillr_model::LifecyclePolicy> {
        Some(sigillr_model::LifecyclePolicy {
            legacy_binding_until: datetime!(2030-01-01 00:00 UTC),
            binding_life_days: 395,
            confirm_window_days: 60,
            park_after_days: 365,
            written: datetime!(2026-01-01 00:00 UTC),
        })
    }
    fn window(&self) -> time::Duration {
        time::Duration::days(60)
    }
    async fn confirm(
        &self,
        _: &sigillr_model::UserId,
        _: &Fingerprint,
    ) -> Result<Option<time::OffsetDateTime>, ()> {
        Ok(None)
    }
    async fn parked(&self, _: &Fingerprint) -> Result<Option<sigillr_index::ParkedKeyAnswer>, ()> {
        Ok(None)
    }
    async fn provisional(
        &self,
        _: &Fingerprint,
    ) -> Result<Option<sigillr_account::binding::ProvisionalKey>, ()> {
        Ok(None)
    }
    async fn publish_provisional(&self, _: &Fingerprint) -> Result<(), ()> {
        Ok(())
    }
    async fn mark_used(&self, _: &sigillr_model::UserId) {}
}

fn login_due_check(c: &mut Criterion) {
    let now = datetime!(2026-06-01 00:00 UTC);
    let rt = tokio::runtime::Runtime::new().expect("runtime");
    let chain = s1();
    let tr = TempRegistry::new();
    let reg = tr.registry();
    let db = TestDb::new();
    let index = rt.block_on(async {
        let ix = Index::connect(IndexConfig::new(SecretString::from(db.url()), db.tls()))
            .await
            .expect("connect");
        ix.ensure(reg.reader(), reg.head()).await.expect("ensure");
        let mut req = register_request(1, now);
        let spki = parse_client_cert(&chain).expect("s1 parses").spki_der;
        req.key = new_key_from_spki(&spki, Alg::P256, now);
        let commit = reg.register(req, now).expect("register s1").commit;
        ix.apply(reg.reader(), commit).await.expect("apply");
        ix
    });
    let check = LoginCheck::new(
        index,
        Arc::new(TrustAnchors::empty()),
        Arc::new(NoCaChecks),
        FixedClock::new(now),
    )
    .with_life(Arc::new(NotDue));
    rt.block_on(check.login(Some(&chain), None))
        .expect("s1 logs in");
    c.bench_function("login_due_check", |b| {
        b.iter(|| rt.block_on(check.login(black_box(Some(&chain)), None)))
    });
}

criterion_group!(benches, bench_login, login_due_check);
criterion_main!(benches);
