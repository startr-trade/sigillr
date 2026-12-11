//! The CPU cost of token introspection and revocation (FEAT-029 performance budget, B-064,
//! placeholders: introspection p95 under 20 ms and revocation p95 under 30 ms at 200 requests
//! a second on 2 vCPU, for a self-signed login key; `SIGILLR_OIDC_CLIENT_RPS` 50 until
//! measured).
//!
//! This measures the work each request does outside the private store and the index: for an
//! access token, classifying it (its signature against the JWKS, `typ`, `iss` and `exp`) and
//! building the answer; for a refresh token, its hash; and the per-client limiter's check. The
//! store reads (`token_state`), the revoke's transaction and `LoginCheck::recheck_key` are
//! round trips, so the end-to-end budgets are measured with `oha` against `TestServer`
//! (`POST /oauth2/introspect` and `/oauth2/revoke` on the certificate host's alias).
//!
//! Run: `nice -n 19 cargo bench -p sigillr-oidc --bench introspection`. Not yet measured.

use std::hint::black_box;
use std::time::Instant;

use criterion::{Criterion, criterion_group, criterion_main};
use sigillr_oidc::token_lookup::{TokenTypeHint, classify_with};
use sigillr_oidc::{Alg, ClientLimiter, Jwk, JwkSet, sign_compact};
use sigillr_pki::crypto::PrivateKey;
use sigillr_private::RefreshToken;
use time::{Duration, OffsetDateTime};

const ISS: &str = "https://sigillr.example.org";

fn introspection(c: &mut Criterion) {
    let now = OffsetDateTime::from_unix_timestamp(1_800_000_000).expect("time");
    let key = PrivateKey::generate_p256().expect("key");
    let jwk = Jwk::from_public(&key.public_key().expect("public key"), Alg::ES256);
    let kid = jwk.kid.clone().expect("kid");
    let jwks = JwkSet { keys: vec![jwk] };
    let claims = serde_json::json!({
        "iss": ISS, "sub": "alice", "aud": ISS, "client_id": "koshr",
        "scope": "openid offline_access", "jti": "bench-jti",
        "exp": (now + Duration::minutes(10)).unix_timestamp(), "iat": now.unix_timestamp(),
        "cnf": { "x5t#S256": "bench" },
    });
    let at = sign_compact(Alg::ES256, &kid, Some("at+jwt"), &claims, &key).expect("signs");
    let rt = RefreshToken::generate();
    let limiter = ClientLimiter::new(u32::MAX);

    let mut group = c.benchmark_group("introspection");
    group.bench_function("access_token", |b| {
        b.iter(|| {
            limiter
                .check("koshr", Instant::now())
                .expect("under the rate");
            let found = classify_with(black_box(&at), None, 8192, Some(&jwks), ISS, now);
            let body = serde_json::to_vec(&found.is_some()).expect("json");
            black_box((found, body))
        })
    });
    group.bench_function("refresh_token", |b| {
        b.iter(|| {
            limiter
                .check("koshr", Instant::now())
                .expect("under the rate");
            black_box(classify_with(
                black_box(rt.expose()),
                Some(TokenTypeHint::RefreshToken),
                8192,
                Some(&jwks),
                ISS,
                now,
            ))
        })
    });
    group.bench_function("over_the_cap", |b| {
        let long = "x".repeat(8193);
        b.iter(|| {
            black_box(classify_with(
                black_box(&long),
                None,
                8192,
                Some(&jwks),
                ISS,
                now,
            ))
        })
    });
    group.finish();
}

criterion_group!(benches, introspection);
criterion_main!(benches);
