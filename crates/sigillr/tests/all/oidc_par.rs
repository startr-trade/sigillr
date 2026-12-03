//! FTR-009: Pushed Authorisation Requests (RFC 9126), over the real listener and the binary's
//! service. Needs PostgreSQL: `make test-pg`.

mod support;

use serde_json::json;
use sigillr_model::{Clock as _, UserId};
use sigillr_oidc::par::{PENDING_PER_CLIENT_MAX, REQUEST_URI_PREFIX, reference_hash};
use sigillr_private::PushedRequest;
use support::oidc::{
    CONFIDENTIAL_CLIENT, OidcAnswer, OidcTestClient, PUBLIC_CLIENT, REDIRECT, RpKind, clients_file,
    jwks_of, redirect_params, verifier,
};
use support::{CertClient, Options, TestServer};
use time::Duration;

async fn sign_up(client: &CertClient, user_id: &str) {
    let res = client
        .post_json("/signup", support::with_ack(json!({ "user_id": user_id })))
        .await;
    assert_eq!(res.status, 201, "sign-up of {user_id}: {}", res.body);
}

fn user(id: &str) -> UserId {
    UserId::from_registry(id).expect("user id")
}

fn now_of(s: &TestServer) -> i64 {
    s.clock.now().unix_timestamp()
}

async fn codes_of(s: &TestServer, id: &str) -> i64 {
    s.service
        .private
        .codes()
        .count_for_user(&user(id))
        .await
        .expect("codes readable")
}

/// A server with the public client `spa` and the confidential client `server` (fixture `s3`),
/// and the extra settings `env`.
async fn server_env(env: &[(&str, &str)]) -> (TestServer, tempfile::TempDir) {
    let jwks = jwks_of("s3");
    let (dir, file) = clients_file(Some(&jwks));
    let mut all = vec![("SIGILLR_CLIENTS_FILE", file.to_str().expect("utf-8"))];
    all.extend_from_slice(env);
    let s = TestServer::start_with_env(Options::default(), &all).await;
    (s, dir)
}

/// The `request_uri` of a `201` push.
fn reference(res: &OidcAnswer) -> String {
    assert_eq!(res.status, 201, "{}", res.body);
    res.json()["request_uri"]
        .as_str()
        .expect("request_uri")
        .to_owned()
}

fn assert_error(res: &OidcAnswer, status: u16, error: &str) {
    assert_eq!(res.status, status, "{}", res.body);
    assert_eq!(res.json()["error"], error, "{}", res.body);
}

/// The stored pushed parameters of `request_uri`, consuming it.
async fn stored(s: &TestServer, request_uri: &str, client: &str) -> serde_json::Value {
    let hash = reference_hash(request_uri).expect("a reference");
    s.service
        .private
        .pushed_requests()
        .take(&hash, client, s.clock.now())
        .await
        .expect("store")
        .expect("a pushed row")
        .params
}

async fn pending(s: &TestServer, client: &str) -> i64 {
    s.service
        .private
        .pushed_requests()
        .pending_for_client(client, s.clock.now())
        .await
        .expect("store")
}

/// R-1: a pushed request is accepted with a single-use reference, validated as the
/// authorisation endpoint would, and expires after 60 s.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn pushed_request_is_accepted_and_single_use() {
    let (s, _dir) = server_env(&[]).await;
    let person = s.client(Some("s1"));
    sign_up(&person, "par-person").await;
    let rp = OidcTestClient::new(s.addr, RpKind::Public).await;
    let v = verifier(1);

    let res = rp.push(&v, &[], true, now_of(&s)).await;
    let uri = reference(&res);
    let value = uri
        .strip_prefix(REQUEST_URI_PREFIX)
        .expect("the URN prefix");
    assert_eq!(value.len(), 43, "{uri}");
    assert_eq!(res.json()["expires_in"], 60);
    assert_eq!(res.cache_control.as_deref(), Some("no-store"));

    // First use: a code, redeemable with the same DPoP key.
    let ans = rp.authorize_with_reference(&person, &uri, &[]).await;
    assert_eq!(ans.status, 303, "{}", ans.body);
    let q = redirect_params(ans.location.as_deref().expect("Location"));
    let code = q.get("code").expect("a code").clone();
    let ex = rp.exchange(&code, &v, now_of(&s)).await;
    assert_eq!(ex.status, 200, "{}", ex.body);
    let codes = codes_of(&s, "par-person").await;

    // Second use: refused, and no code row is written.
    let again = person.get_json(&rp.reference_path(&uri, &[])).await;
    assert_eq!(again.status, 400, "{}", again.body);
    assert_eq!(again.json()["error"], "invalid_request_uri");
    assert!(again.location.is_none());
    assert_eq!(codes_of(&s, "par-person").await, codes);

    // A push without PKCE is refused and stores nothing.
    let before = pending(&s, PUBLIC_CLIENT).await;
    let res = rp
        .push(&v, &[("code_challenge", "")], true, now_of(&s))
        .await;
    assert_error(&res, 400, "invalid_request");
    assert_eq!(pending(&s, PUBLIC_CLIENT).await, before);

    // A pushed request_uri is refused.
    let res = rp
        .push(&v, &[("request_uri", uri.as_str())], true, now_of(&s))
        .await;
    assert_error(&res, 400, "invalid_request");

    // Lifetime: taken at 59 s it works; at 61 s a fresh one is refused.
    let early = reference(&rp.push(&v, &[], true, now_of(&s)).await);
    let late = reference(&rp.push(&v, &[], true, now_of(&s)).await);
    s.clock.advance(Duration::seconds(59));
    let ans = rp.authorize_with_reference(&person, &early, &[]).await;
    assert_eq!(ans.status, 303, "taken at 59 s: {}", ans.body);
    s.clock.advance(Duration::seconds(2));
    let res = person.get_json(&rp.reference_path(&late, &[])).await;
    assert_eq!(res.status, 400, "taken at 61 s: {}", res.body);
    assert_eq!(res.json()["error"], "invalid_request_uri");
}

/// R-2: the authorisation endpoint uses only the pushed parameters, bound to the pushing
/// client, and refuses an unknown, expired, used or other client's reference with a page.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn authorize_uses_pushed_request_and_refuses_bad_reference() {
    let (s, _dir) = server_env(&[]).await;
    let person = s.client(Some("s1"));
    sign_up(&person, "par-r2").await;
    let rp = OidcTestClient::new(s.addr, RpKind::Public).await;
    let v = verifier(2);

    // Front-channel parameters other than client_id and request_uri are ignored.
    let uri = reference(&rp.push(&v, &[], true, now_of(&s)).await);
    let ans = rp
        .authorize_with_reference(
            &person,
            &uri,
            &[
                ("scope", "openid offline_access"),
                ("redirect_uri", "https://evil.example/cb"),
                ("state", "front"),
            ],
        )
        .await;
    assert_eq!(ans.status, 303, "{}", ans.body);
    let location = ans.location.as_deref().expect("Location");
    assert!(location.starts_with(REDIRECT), "{location}");
    let q = redirect_params(location);
    assert_eq!(q["state"], "st", "the pushed state");
    assert!(q.contains_key("code"));
    let codes = codes_of(&s, "par-r2").await;

    // Bad references: random, expired, used, another client's. Pages, no redirect, no code.
    let random = format!("{REQUEST_URI_PREFIX}{}", "A".repeat(43));
    let expired = reference(&rp.push(&v, &[], true, now_of(&s)).await);
    s.clock.advance(Duration::seconds(61));
    let a_ref = reference(&rp.push(&v, &[], true, now_of(&s)).await);
    let confidential = OidcTestClient::new(s.addr, RpKind::Confidential("s3")).await;
    for (case, path) in [
        ("random", rp.reference_path(&random, &[])),
        ("expired", rp.reference_path(&expired, &[])),
        ("used", rp.reference_path(&uri, &[])),
        ("another client's", confidential.reference_path(&a_ref, &[])),
        (
            "not a reference",
            rp.reference_path("https://rp.example/req", &[]),
        ),
    ] {
        let res = person.get(&path).await;
        assert_eq!(res.status, 400, "({case}) {}", res.body);
        assert!(res.location.is_none(), "({case}) no redirect");
    }
    assert_eq!(codes_of(&s, "par-r2").await, codes);
    // Client B did not consume A's reference: it works once.
    let ans = rp.authorize_with_reference(&person, &a_ref, &[]).await;
    assert_eq!(ans.status, 303, "{}", ans.body);

    // A confidential client pushes on the certificate host's alias; the public host refuses it.
    let alias = confidential.par_endpoint();
    assert!(alias.contains("login."), "{alias}");
    let res = confidential.push(&v, &[], false, now_of(&s)).await;
    reference(&res);
    let public = rp.par_endpoint();
    let res = confidential
        .push_to(&public, &confidential.request_form(&v, &[]), None)
        .await;
    assert_error(&res, 400, "invalid_request");

    // With SIGILLR_REQUIRE_PAR=true a request that was not pushed is redirected.
    drop(s);
    let (s, _dir2) = server_env(&[("SIGILLR_REQUIRE_PAR", "true")]).await;
    let person = s.client(Some("s1"));
    let rp = OidcTestClient::new(s.addr, RpKind::Public).await;
    let res = person.get(&rp.authorize_path(&v, "nn", &[])).await;
    assert_eq!(res.status, 303, "{}", res.body);
    let q = redirect_params(res.location.as_deref().expect("Location"));
    assert_eq!(q["error"], "invalid_request");
    assert_eq!(
        q["error_description"],
        "this client must push its authorisation requests"
    );
}

/// The pushed `dpop_jkt` is the proof's thumbprint, or the one given; both must agree.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn pushed_dpop_jkt_must_match_the_proof() {
    let (s, _dir) = server_env(&[]).await;
    let rp = OidcTestClient::new(s.addr, RpKind::Public).await;
    let v = verifier(3);
    let other = "0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I";

    let res = rp.push(&v, &[("dpop_jkt", other)], true, now_of(&s)).await;
    assert_error(&res, 400, "invalid_request");

    let header_only = reference(&rp.push(&v, &[], true, now_of(&s)).await);
    let params = stored(&s, &header_only, PUBLIC_CLIENT).await;
    let jkt = params["dpop_jkt"]
        .as_str()
        .expect("the proof's jkt")
        .to_owned();
    assert_eq!(jkt.len(), 43);
    assert_ne!(jkt, other);

    let body_only = reference(&rp.push(&v, &[("dpop_jkt", other)], false, now_of(&s)).await);
    assert_eq!(
        stored(&s, &body_only, PUBLIC_CLIENT).await["dpop_jkt"],
        other
    );

    let both = reference(
        &rp.push(&v, &[("dpop_jkt", jkt.as_str())], true, now_of(&s))
            .await,
    );
    assert_eq!(stored(&s, &both, PUBLIC_CLIENT).await["dpop_jkt"], jkt);
}

/// A confidential client's tokens are bound to its certificate: a DPoP header is refused.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn par_refuses_a_confidential_client_dpop_header() {
    let (s, _dir) = server_env(&[]).await;
    let rp = OidcTestClient::new(s.addr, RpKind::Confidential("s3")).await;
    let v = verifier(4);
    let ep = rp.par_endpoint();
    let proof = rp.proof("POST", &ep, None, None, now_of(&s));
    let res = rp
        .push_to(&ep, &rp.request_form(&v, &[]), Some(proof))
        .await;
    assert_error(&res, 400, "invalid_request");
    assert_eq!(pending(&s, CONFIDENTIAL_CLIENT).await, 0);
}

/// A body over 16 KiB is `413`.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn par_body_over_16_kib_is_413() {
    let (s, _dir) = server_env(&[]).await;
    let rp = OidcTestClient::new(s.addr, RpKind::Public).await;
    let big = "x".repeat(17 * 1024);
    let res = rp
        .push(&verifier(5), &[("state", big.as_str())], false, now_of(&s))
        .await;
    assert_eq!(res.status, 413, "{}", res.body);
}

/// A client holding 1000 unused references gets `429 slow_down` with `Retry-After`.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn par_pending_cap_answers_429() {
    let (s, _dir) = server_env(&[]).await;
    let rp = OidcTestClient::new(s.addr, RpKind::Public).await;
    let now = s.clock.now();
    let store = s.service.private.pushed_requests();
    for i in 0..PENDING_PER_CLIENT_MAX {
        let mut ref_hash = [0u8; 32];
        ref_hash[..8].copy_from_slice(&i.to_be_bytes());
        store
            .insert(&PushedRequest {
                ref_hash,
                client_id: PUBLIC_CLIENT.into(),
                params: json!({}),
                created_at: now,
                expires_at: now + Duration::seconds(60),
                used_at: None,
            })
            .await
            .expect("insert");
    }
    let res = rp.push(&verifier(6), &[], true, now_of(&s)).await;
    assert_error(&res, 429, "slow_down");
    assert_eq!(res.retry_after.as_deref(), Some("60"));
}
