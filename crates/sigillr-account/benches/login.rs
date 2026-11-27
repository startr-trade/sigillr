//! Login check cost, in-process, warm index (FEAT-016 performance budgets, B-064).
//!
//! - `certificate_self_signed`: [`LoginCheck::certificate`] for the self-signed fixture `s1`
//!   (parse, classify, validity; no index);
//! - `login_self_signed`: [`LoginCheck::login`] for `s1` bound in a PostgreSQL index
//!   (budget: p95 <= 5 ms). Needs PostgreSQL, as `make test-pg` does
//!   (`SIGILLR_TEST_DATABASE_URL` or a container runtime).
//!
//! Run on the production node class, outside the `heavy` lock:
//! `nice -n 19 cargo bench -p sigillr-account --bench login`.

use std::hint::black_box;
use std::path::PathBuf;
use std::sync::Arc;

use criterion::{Criterion, criterion_group, criterion_main};
use rustls::pki_types::CertificateDer;
use rustls::pki_types::pem::PemObject;
use secrecy::SecretString;
use sigillr_account::{LoginCheck, NoCaChecks};
use sigillr_index::{Index, IndexConfig};
use sigillr_model::FixedClock;
use sigillr_pki::{PresentedChain, TrustAnchors, parse_client_cert};
use sigillr_testkit::TempRegistry;
use sigillr_testkit::fixtures::register_request;
use sigillr_testkit::keys::{Alg, new_key_from_spki};
use sigillr_testkit::pg::TestDb;
use time::macros::datetime;

fn s1() -> PresentedChain {
    let path =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../sigillr/tests/fixtures/pki/s1.cert.pem");
    PresentedChain {
        leaf: CertificateDer::from_pem_file(path).expect("fixture s1"),
        intermediates: Vec::new(),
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
        let ix = Index::connect(IndexConfig::new(SecretString::from(db.url())))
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
    );
    rt.block_on(check.login(Some(&chain), None))
        .expect("s1 logs in");

    c.bench_function("certificate_self_signed", |b| {
        b.iter(|| rt.block_on(check.certificate(black_box(Some(&chain)), None)))
    });
    c.bench_function("login_self_signed", |b| {
        b.iter(|| rt.block_on(check.login(black_box(Some(&chain)), None)))
    });
}

criterion_group!(benches, bench_login);
criterion_main!(benches);
