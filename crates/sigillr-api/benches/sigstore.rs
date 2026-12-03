//! FEAT-043's resolver budget (B-064, a placeholder until measured on the ARM nodes): the chain
//! check of a Fulcio leaf with a two-link chain (an intermediate and a root), p95 <= 15 ms.
//!
//! In-process, no database: `check_certificate` (parse, path, issuer, SAN) over the fixtures of
//! `scripts/gen-sigstore-fixture.sh`. Compile under `heavy compile`, run outside it with
//! `nice -n 19` and a `timeout`.

use std::hint::black_box;
use std::path::PathBuf;

use criterion::{Criterion, criterion_group, criterion_main};
use sigillr_api::sigstore::{SigstoreCfg, TrustRoots, check_certificate};

fn fixtures() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../sigillr/tests/all/fixtures/sigstore")
}

fn bench(c: &mut Criterion) {
    let cfg = SigstoreCfg {
        roots: TrustRoots::load(&fixtures().join("roots.pem")).expect("roots.pem"),
        max_cert_bytes: 16384,
        max_chain_depth: 4,
    };
    let leaf = std::fs::read_to_string(fixtures().join("alice.pem")).expect("alice.pem");
    c.bench_function("sigstore_check_certificate", |b| {
        b.iter(|| {
            check_certificate(black_box("https://sigillr.test"), black_box(&leaf), &cfg)
                .expect("accepted")
        });
    });
}

criterion_group!(benches, bench);
criterion_main!(benches);
