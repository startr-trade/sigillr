//! The CPU cost of a pushed authorisation request and of the end-session hint check (FTR-009
//! performance budget, B-064):
//!
//! | Path | Budget | Measured by |
//! |---|---|---|
//! | PAR, public client with DPoP, store round trip included | p95 ≤ 30 ms at 50 requests/s | `oha` against `TestServer` |
//! | PAR CPU outside the store (DPoP check, `validate`, mint, hash, JSON) | p95 ≤ 2 ms | `par_push_cpu` |
//! | Authorise with a reference (take, plus the built flow, screen skipped) | p95 ≤ 55 ms | `oha` against `TestServer` |
//! | End-session hint check (ES256 against a 4-key set) | p95 ≤ 1 ms | `end_session_hint_cpu` |
//! | End-session confirm page, certificate login with a cached revocation answer | p95 ≤ 50 ms | `oha` against `TestServer` |
//!
//! `par_push_cpu` is the work a push does outside the private store: the DPoP proof's checks
//! (not the replay insert), `validate`, `mint_reference` and its hash, and the JSON of the stored
//! parameters and of the answer. `end_session_hint_cpu` is `check_hint`: `verify_compact` of an
//! ES256 hint against a set of four keys, and its claim checks.
//!
//! Not yet measured: the budgets are measured once, at the release's consolidation.
//! Run: `nice -n 19 cargo bench -p sigillr-oidc --bench par`.

use std::collections::HashMap;
use std::hint::black_box;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use criterion::{Criterion, criterion_group, criterion_main};
use http::{HeaderValue, Method};
use sigillr_oidc::authorize::validate;
use sigillr_oidc::clients::{ClientMetadata, ClientSource};
use sigillr_oidc::dpop::check_proof;
use sigillr_oidc::end_session::check_hint;
use sigillr_oidc::par::{ParResponse, REQUEST_URI_PREFIX, mint_reference};
use sigillr_oidc::pkce;
use sigillr_oidc::{Alg, Jwk, JwkSet, sign_compact};
use sigillr_pki::crypto::PrivateKey;
use time::{Duration, OffsetDateTime};
use url::Url;

const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const ISS: &str = "https://sigillr.example.org";

/// A DPoP proof for `POST htu` made with `key`, as a client would send it.
fn proof(key: &PrivateKey, htu: &str, iat: i64) -> String {
    let mut jwk = Jwk::from_public(&key.public_key().expect("public key"), Alg::ES256);
    jwk.kid = None;
    let header = serde_json::json!({"typ": "dpop+jwt", "alg": "ES256", "jwk": jwk});
    let claims = serde_json::json!({"jti": "bench-proof", "htm": "POST", "htu": htu, "iat": iat});
    let b = |v: &serde_json::Value| URL_SAFE_NO_PAD.encode(serde_json::to_vec(v).expect("json"));
    let input = format!("{}.{}", b(&header), b(&claims));
    let sig = URL_SAFE_NO_PAD.encode(key.sign(input.as_bytes()).expect("signs"));
    format!("{input}.{sig}")
}

fn par_push_cpu(c: &mut Criterion) {
    let client = sigillr_oidc::clients::validate(
        ClientMetadata {
            client_id: Some("spa".into()),
            client_name: Some("Bench".into()),
            token_endpoint_auth_method: Some("none".into()),
            redirect_uris: Some(vec!["https://rp.example/cb".into()]),
            ..ClientMetadata::default()
        },
        ClientSource::Operator,
    )
    .expect("a client");
    let key = PrivateKey::generate_p256().expect("key");
    let now = OffsetDateTime::now_utc();
    let ep: Url = "https://sigillr.example.org/oauth2/par"
        .parse()
        .expect("url");
    let header =
        HeaderValue::from_str(&proof(&key, ep.as_str(), now.unix_timestamp())).expect("header");
    let challenge = pkce::challenge_of(VERIFIER);
    let form: HashMap<String, String> = [
        ("client_id", "spa"),
        ("response_type", "code"),
        ("redirect_uri", "https://rp.example/cb"),
        ("scope", "openid"),
        ("state", "st"),
        ("nonce", "nn"),
        ("code_challenge", challenge.as_str()),
        ("code_challenge_method", "S256"),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_owned(), v.to_owned()))
    .collect();
    c.bench_function("par_push_cpu", |b| {
        b.iter(|| {
            let d = check_proof(
                Some(&header),
                &Method::POST,
                &ep,
                None,
                now,
                Duration::seconds(60),
                Duration::seconds(5),
            )
            .expect("a valid proof");
            let mut params = form.clone();
            params.insert("dpop_jkt".into(), d.jkt.clone());
            validate(&params, &client).expect("valid");
            let (value, hash) = mint_reference();
            let stored = serde_json::to_value(&params).expect("json");
            let answer = serde_json::to_vec(&ParResponse {
                request_uri: format!("{REQUEST_URI_PREFIX}{value}"),
                expires_in: 60,
            })
            .expect("json");
            black_box((hash, stored, answer))
        })
    });
}

fn end_session_hint_cpu(c: &mut Criterion) {
    let keys: Vec<PrivateKey> = (0..4)
        .map(|_| PrivateKey::generate_p256().expect("key"))
        .collect();
    let set = JwkSet {
        keys: keys
            .iter()
            .map(|k| Jwk::from_public(&k.public_key().expect("public"), Alg::ES256))
            .collect(),
    };
    let signer = &set.keys[2];
    let hint = sign_compact(
        Alg::ES256,
        signer.kid.as_deref().expect("kid"),
        Some("JWT"),
        &serde_json::json!({"iss": ISS, "aud": "spa", "sub": "alice", "iat": 1, "exp": 2}),
        &keys[2],
    )
    .expect("sign");
    c.bench_function("end_session_hint_cpu", |b| {
        b.iter(|| black_box(check_hint(&hint, &set, ISS, Some("spa")).expect("a good hint")))
    });
}

criterion_group!(benches, par_push_cpu, end_session_hint_cpu);
criterion_main!(benches);
