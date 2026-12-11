//! The CPU cost of the token endpoint and of userinfo (FEAT-019 performance budget, B-064,
//! placeholders: code exchange p95 at most 40 ms at 50 requests/s, userinfo p95 at most 10 ms at
//! 200 requests/s, authorize with the screen skipped p95 at most 50 ms; FEAT-020: a refresh of a
//! self-signed login key p95 at most 40 ms at 50 requests/s, a CA key with a cached answer at
//! most 45 ms).
//!
//! This measures the work each request does outside the private store: for a code exchange, the
//! PKCE check, the DPoP proof's checks, and signing the ID token and the access token; for
//! userinfo, verifying the access token against the JWKS and the DPoP proof with its `ath`; for
//! a refresh, the DPoP proof's checks and its key against the grant's, the next refresh token
//! and its hash, and signing the access token (the re-check and the rotation are store and CA
//! round trips). The
//! end-to-end budgets, store round trips included, are measured with `oha` against `TestServer`.

use std::collections::BTreeSet;
use std::hint::black_box;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use criterion::{Criterion, criterion_group, criterion_main};
use http::{HeaderValue, Method};
use sigillr_model::UserId;
use sigillr_oidc::client_auth::Binding;
use sigillr_oidc::dpop::{ath_of, check_proof};
use sigillr_oidc::pkce;
use sigillr_oidc::tokens::{Acr, Amr, Scope, TokenLifetimes, access_token_claims, id_token_claims};
use sigillr_oidc::{Alg, ClientId, Jwk, JwkSet, sign_compact, verify_compact};
use sigillr_pki::crypto::PrivateKey;
use sigillr_private::RefreshToken;
use time::{Duration, OffsetDateTime};
use url::Url;

const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";

/// A DPoP proof for `method` `htu` made with `key`, as a client would send it.
fn proof(key: &PrivateKey, method: &str, htu: &str, at: Option<&str>, iat: i64) -> String {
    let mut jwk = Jwk::from_public(&key.public_key().expect("public key"), Alg::ES256);
    jwk.kid = None;
    let header = serde_json::json!({"typ": "dpop+jwt", "alg": "ES256", "jwk": jwk});
    let mut claims =
        serde_json::json!({"jti": "bench-proof", "htm": method, "htu": htu, "iat": iat});
    if let Some(at) = at {
        claims["ath"] = ath_of(at).into();
    }
    let b = |v: &serde_json::Value| URL_SAFE_NO_PAD.encode(serde_json::to_vec(v).expect("json"));
    let input = format!("{}.{}", b(&header), b(&claims));
    let sig = URL_SAFE_NO_PAD.encode(key.sign(input.as_bytes()).expect("signs"));
    format!("{input}.{sig}")
}

fn token(c: &mut Criterion) {
    let now = OffsetDateTime::from_unix_timestamp(1_800_000_000).expect("time");
    let iss = Url::parse("https://sigillr.example.org").expect("url");
    let token_ep = Url::parse("https://sigillr.example.org/oauth2/token").expect("url");
    let userinfo_ep = Url::parse("https://sigillr.example.org/oauth2/userinfo").expect("url");
    let sub = UserId::from_registry("alice").expect("user id");
    let client = ClientId("koshr".to_owned());
    let life = TokenLifetimes::default();
    let scopes: BTreeSet<Scope> = [Scope::OpenId].into_iter().collect();
    let challenge = pkce::challenge_of(VERIFIER);

    let signer = PrivateKey::generate_p256().expect("P-256");
    let client_key = PrivateKey::generate_p256().expect("P-256");
    let mut signer_jwk = Jwk::from_public(&signer.public_key().expect("public"), Alg::ES256);
    signer_jwk.kid = Some("kid".to_owned());
    let jwks = JwkSet {
        keys: vec![signer_jwk],
    };
    let jkt = {
        let mut j = Jwk::from_public(&client_key.public_key().expect("public"), Alg::ES256);
        j.kid = None;
        j.thumbprint()
    };
    let binding = Binding::Dpop { jkt: jkt.clone() };
    let (max_age, skew) = (Duration::seconds(60), Duration::seconds(5));

    let exchange_proof = HeaderValue::from_str(&proof(
        &client_key,
        "POST",
        token_ep.as_str(),
        None,
        now.unix_timestamp(),
    ))
    .expect("header");

    let mut group = c.benchmark_group("oidc");
    group.bench_function("code_exchange_cpu", |b| {
        b.iter(|| {
            assert!(pkce::verify(black_box(VERIFIER), &challenge));
            check_proof(
                Some(&exchange_proof),
                &Method::POST,
                &token_ep,
                None,
                now,
                max_age,
                skew,
            )
            .expect("proof");
            let id = id_token_claims(
                &iss,
                &sub,
                &client,
                now,
                &life,
                now,
                Some("n-0S6_WzA2Mj"),
                Acr::SelfAsserted,
                &[Amr::Mtls],
            );
            let at = access_token_claims(
                &iss, &sub, &iss, &client, &scopes, "jti", now, &life, &binding,
            );
            let id = sign_compact(Alg::ES256, "kid", Some("JWT"), &id, &signer).expect("signs");
            let at = sign_compact(Alg::ES256, "kid", Some("at+jwt"), &at, &signer).expect("signs");
            black_box((id, at))
        })
    });

    let at_claims = access_token_claims(
        &iss, &sub, &iss, &client, &scopes, "jti", now, &life, &binding,
    );
    let at = sign_compact(Alg::ES256, "kid", Some("at+jwt"), &at_claims, &signer).expect("signs");
    let userinfo_proof = HeaderValue::from_str(&proof(
        &client_key,
        "GET",
        userinfo_ep.as_str(),
        Some(&at),
        now.unix_timestamp(),
    ))
    .expect("header");
    group.bench_function("userinfo_cpu", |b| {
        b.iter(|| {
            verify_compact(black_box(&at), &jwks, &[Alg::ES256], Some("at+jwt")).expect("verifies");
            check_proof(
                Some(&userinfo_proof),
                &Method::GET,
                &userinfo_ep,
                Some(&at),
                now,
                max_age,
                skew,
            )
            .expect("proof")
        })
    });
    let offline: BTreeSet<Scope> = [Scope::OpenId, Scope::OfflineAccess].into_iter().collect();
    group.bench_function("refresh_cpu", |b| {
        b.iter(|| {
            let proof = check_proof(
                Some(&exchange_proof),
                &Method::POST,
                &token_ep,
                None,
                now,
                max_age,
                skew,
            )
            .expect("proof");
            assert_eq!(black_box(&proof.jkt), &jkt);
            let next = RefreshToken::generate();
            let hash = next.hash();
            let at = access_token_claims(
                &iss, &sub, &iss, &client, &offline, "jti", now, &life, &binding,
            );
            let at = sign_compact(Alg::ES256, "kid", Some("at+jwt"), &at, &signer).expect("signs");
            black_box((at, hash, next))
        })
    });
    group.finish();
}

criterion_group!(benches, token);
criterion_main!(benches);
