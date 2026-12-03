//! FEAT-017's revocation budgets (B-064, placeholders until measured here):
//!
//! - `cached_check_p95`: a check answered from the memory cache, p95 <= 50 µs;
//! - `ocsp_verify_p95`: verifying one OCSP response (`ocsp_good_ca_good.der`), p95 <= 1 ms;
//! - `crl_lookup_p95`: looking a serial up in a parsed CRL of about 1 MiB of entries, p95 <= 10 µs.
//!
//! A cold check is bounded by the 6 s total timeout, not measured here. Everything runs
//! in-process over the fixture PKI and `FixtureFetch`: no network, no database. Besides
//! criterion's estimates it prints each p95 over `SIGILLR_BENCH_SAMPLES` (default 10000) timed
//! runs. Compile under `heavy compile`; run outside it (`nice -n 19`, with a `timeout`).

use std::hint::black_box;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use criterion::{Criterion, criterion_group, criterion_main};
use rustls::pki_types::CertificateDer;
use rustls::pki_types::pem::PemObject;
use sigillr_model::{Clock, FixedClock};
use sigillr_pki::revocation::crl::{ParsedCrl, RevokedEntry};
use sigillr_pki::revocation::fetch::FixtureFetch;
use sigillr_pki::revocation::ocsp::{self, Freshness};
use sigillr_pki::revocation::{
    CaStatus, CrlReason, Issuer, NoSharedStatus, RevocationChecker, RevocationConfig,
    RevocationSubject,
};
use sigillr_pki::{AnchorOrigin, PresentedChain, VerifiedIssuer, parse_client_cert};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

const OCSP_URL: &str = "http://ocsp.sigillr-test.invalid/";
/// Entries in the synthetic CRL: 16-byte serials at about 45 DER bytes an entry, about 1 MiB.
const CRL_ENTRIES: usize = 23_000;

fn fixture(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../sigillr/tests/all/fixtures/pki")
        .join(name)
}

fn cert_der(name: &str) -> Vec<u8> {
    CertificateDer::from_pem_file(fixture(&format!("{name}.cert.pem")))
        .expect("fixture")
        .to_vec()
}

fn epoch() -> OffsetDateTime {
    let text = std::fs::read_to_string(fixture("revocation.epoch")).expect("epoch");
    OffsetDateTime::parse(text.trim(), &Rfc3339).expect("RFC 3339 epoch")
}

fn samples() -> usize {
    std::env::var("SIGILLR_BENCH_SAMPLES")
        .ok()
        .and_then(|s| s.trim().parse().ok())
        .filter(|n| *n > 0)
        .unwrap_or(10_000)
}

/// The p95 of `n` timed runs of `f`, printed with its budget.
fn p95(name: &str, budget: &str, mut f: impl FnMut()) {
    let n = samples();
    let mut times: Vec<Duration> = Vec::with_capacity(n);
    for _ in 0..n {
        let start = Instant::now();
        f();
        times.push(start.elapsed());
    }
    times.sort();
    let p = times[(n * 95).div_ceil(100).saturating_sub(1)];
    println!("{name}: {p:?} over {n} runs (budget {budget})");
}

fn subject(leaf: &str) -> RevocationSubject {
    let chain = PresentedChain {
        leaf: CertificateDer::from(cert_der(leaf)),
        intermediates: Vec::new(),
    };
    let cert = parse_client_cert(&chain).expect("leaf parses");
    let issuer = VerifiedIssuer {
        issuer_der: cert_der("int"),
        path_der: vec![cert_der("int"), cert_der("root")],
        origin: AnchorOrigin::Operator,
    };
    RevocationSubject::from_presented(&cert, &issuer)
}

fn cached_check_p95(c: &mut Criterion) {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a tokio runtime");
    let subject = subject("ca_good");
    let fetch = FixtureFetch::new();
    fetch.serve_ocsp_for(
        OCSP_URL,
        &subject.serial,
        std::fs::read(fixture("ocsp_good_ca_good.der")).expect("fixture"),
    );
    let clock = FixedClock::new(epoch() + time::Duration::minutes(1));
    let checker = RevocationChecker::new(
        RevocationConfig::default(),
        fetch,
        Arc::new(NoSharedStatus),
        clock as Arc<dyn Clock>,
    );
    // The first check fetches and fills the memory cache.
    let first = rt.block_on(checker.check(&subject, None));
    assert!(matches!(first, CaStatus::Good { .. }), "{first:?}");
    p95("cached_check_p95", "50 µs", || {
        black_box(rt.block_on(checker.check(black_box(&subject), None)));
    });
    c.bench_function("cached_check_p95", |b| {
        b.iter(|| black_box(rt.block_on(checker.check(black_box(&subject), None))))
    });
}

fn ocsp_verify_p95(c: &mut Criterion) {
    let subject = subject("ca_good");
    let issuer = Issuer::parse(&cert_der("int")).expect("int parses");
    let der = std::fs::read(fixture("ocsp_good_ca_good.der")).expect("fixture");
    let fresh = Freshness {
        now: epoch() + time::Duration::minutes(1),
        skew: Duration::from_secs(300),
        max_age: Duration::from_secs(3600),
    };
    ocsp::verify(&der, &issuer, &subject.serial, fresh).expect("the fixture verifies");
    p95("ocsp_verify_p95", "1 ms", || {
        let _ = black_box(ocsp::verify(
            black_box(&der),
            &issuer,
            &subject.serial,
            fresh,
        ));
    });
    c.bench_function("ocsp_verify_p95", |b| {
        b.iter(|| {
            black_box(ocsp::verify(
                black_box(&der),
                &issuer,
                &subject.serial,
                fresh,
            ))
        })
    });
}

fn crl_lookup_p95(c: &mut Criterion) {
    let at = epoch();
    let serial = |i: usize| -> Vec<u8> {
        let mut s = vec![0x01; 8];
        s.extend_from_slice(&(i as u64).to_be_bytes());
        s
    };
    let crl = ParsedCrl::from_entries(
        (0..CRL_ENTRIES).map(|i| {
            (
                serial(i),
                RevokedEntry {
                    revoked_at: at,
                    reason: Some(CrlReason::KeyCompromise),
                },
            )
        }),
        at,
        at + time::Duration::days(7),
    );
    let listed = serial(CRL_ENTRIES / 2);
    let absent = serial(CRL_ENTRIES + 1);
    assert!(crl.lookup(&listed).is_some() && crl.lookup(&absent).is_none());
    p95("crl_lookup_p95", "10 µs", || {
        black_box(crl.lookup(black_box(&listed)));
        black_box(crl.lookup(black_box(&absent)));
    });
    c.bench_function("crl_lookup_p95", |b| {
        b.iter(|| black_box(crl.lookup(black_box(&absent))))
    });
}

criterion_group!(benches, cached_check_p95, ocsp_verify_p95, crl_lookup_p95);
criterion_main!(benches);
