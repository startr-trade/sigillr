//! The cost of signing one ID-token-sized JWS (FEAT-018 performance budget, placeholders: ES256
//! p95 at most 0.2 ms, RS256-2048 p95 at most 3 ms). RSA-3072 is measured beside it, since it is
//! the alternative to `SIGILLR_OIDC_RSA_BITS=2048` if the budget allows.

use std::hint::black_box;

use criterion::{Criterion, criterion_group, criterion_main};
use serde_json::json;
use sigillr_oidc::{Alg, sign_compact};
use sigillr_pki::crypto::PrivateKey;

fn claims() -> serde_json::Value {
    json!({
        "iss": "https://sigillr.example.org",
        "sub": "alice",
        "aud": "koshr",
        "exp": 1_800_000_300,
        "iat": 1_800_000_000,
        "auth_time": 1_800_000_000,
        "nonce": "n-0S6_WzA2Mj",
        "acr": "urn:sigillr:acr:self-asserted",
        "amr": ["mtls"],
        "azp": "koshr",
    })
}

fn sign(c: &mut Criterion) {
    let claims = claims();
    let keys = [
        (
            "es256",
            Alg::ES256,
            PrivateKey::generate_p256().expect("P-256"),
        ),
        (
            "rs256_2048",
            Alg::RS256,
            PrivateKey::generate_rsa(2048).expect("RSA-2048"),
        ),
        (
            "rs256_3072",
            Alg::RS256,
            PrivateKey::generate_rsa(3072).expect("RSA-3072"),
        ),
    ];
    let mut group = c.benchmark_group("sign_compact");
    for (name, alg, key) in &keys {
        group.bench_function(*name, |b| {
            b.iter(|| {
                sign_compact(*alg, "kid", Some("JWT"), black_box(&claims), key).expect("signs")
            })
        });
    }
    group.finish();
}

criterion_group!(benches, sign);
criterion_main!(benches);
