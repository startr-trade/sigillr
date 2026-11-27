//! FEAT-019: the authorisation code flow with PKCE, over the real listener and the binary's
//! service. Needs PostgreSQL: `make test-pg`.

mod support;

use serde_json::json;
use sigillr_account::record_revocation_inputs;
use sigillr_model::UserId;
use support::oidc::{
    OidcTestClient, PUBLIC_CLIENT, RpKind, authorize_path, clients_file, redirect_params, verifier,
};
use support::{CertClient, Options, TestCa, TestServer};
use time::Duration;
use time::macros::datetime;

async fn sign_up(client: &CertClient, user_id: &str) {
    let res = client
        .post_json("/signup", json!({ "user_id": user_id }))
        .await;
    assert_eq!(res.status, 201, "sign-up of {user_id}: {}", res.body);
}

fn user(id: &str) -> UserId {
    UserId::from_registry(id).expect("user id")
}

async fn codes_of(s: &TestServer, id: &str) -> i64 {
    s.service
        .private
        .codes()
        .count_for_user(&user(id))
        .await
        .expect("codes readable")
}

/// A server with the test clients file and `opts`.
async fn server_with(opts: Options) -> (TestServer, tempfile::TempDir) {
    let (dir, file) = clients_file(None);
    let s = TestServer::start_with_env(
        opts,
        &[("SIGILLR_CLIENTS_FILE", file.to_str().expect("utf-8"))],
    )
    .await;
    (s, dir)
}

/// R-2: no `code_challenge`, or `code_challenge_method=plain`, is redirected with
/// `invalid_request` (with `state` and `iss`), and no code row is written.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn missing_pkce_refused() {
    let (s, _dir) = server_with(Options::default()).await;
    let rp = s.client(Some("s1"));
    sign_up(&rp, "pkce-person").await;
    let v = verifier(1);
    for (case, extra) in [
        ("no challenge", vec![("code_challenge", "")]),
        ("plain", vec![("code_challenge_method", "plain")]),
        ("no method", vec![("code_challenge_method", "")]),
    ] {
        let res = rp.get(&authorize_path(PUBLIC_CLIENT, &v, &extra)).await;
        assert_eq!(res.status, 303, "({case}) {}", res.body);
        let q = redirect_params(res.location.as_deref().expect("Location"));
        assert_eq!(q["error"], "invalid_request", "({case})");
        assert_eq!(q["error_description"], "PKCE with S256 is required");
        assert_eq!(q["state"], "st");
        assert!(q.contains_key("iss"), "({case}) RFC 9207 iss");
        assert!(!q.contains_key("code"), "({case})");
    }
    assert_eq!(codes_of(&s, "pkce-person").await, 0);

    // With PKCE S256 the request goes on: the consent screen (no grant yet).
    let res = rp.get(&authorize_path(PUBLIC_CLIENT, &v, &[])).await;
    assert_eq!(res.status, 200, "{}", res.body);
    assert!(
        res.body.contains("know your Sigillr user_id"),
        "{}",
        res.body
    );
}

/// R-5: no certificate `403`, an unbound one `403 not_registered`, an expired bound one
/// `403 certificate_expired`, a CA one with both responders down `503
/// certificate_status_unknown`; with `prompt=none` the same cases redirect with
/// `login_required` or `temporarily_unavailable`. No code row in any case.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn login_refused_without_bound_valid_cert() {
    let v = verifier(2);
    let path = authorize_path(PUBLIC_CLIENT, &v, &[]);
    let silent = authorize_path(PUBLIC_CLIENT, &v, &[("prompt", "none")]);
    let check = |res: support::client::Answer, status: u16, error: &str| {
        assert_eq!(res.status, status, "{}", res.body);
        assert_eq!(res.error(), error);
    };
    let silent_error = |res: support::client::Answer| {
        assert_eq!(res.status, 303, "{}", res.body);
        redirect_params(res.location.as_deref().expect("Location"))["error"].clone()
    };

    // The CA case and the certificate-less and unbound cases, on a server accepting the root.
    let (s, _dir) = server_with(Options {
        accepted_issuers: Some(TestCa::root_path()),
        start: Some(TestCa::epoch() + Duration::minutes(1)),
        ..Options::default()
    })
    .await;
    let none = s.client(None);
    check(none.get_json(&path).await, 403, "no_certificate");
    assert_eq!(silent_error(none.get(&silent).await), "login_required");
    let unbound = s.client(Some("s2"));
    check(unbound.get_json(&path).await, 403, "not_registered");
    assert_eq!(silent_error(unbound.get(&silent).await), "login_required");
    // The page carries a link back to the client with error=access_denied.
    let page = unbound.get(&path).await;
    assert_eq!(page.status, 403);
    assert!(page.body.contains("error=access_denied"), "{}", page.body);

    TestCa::serve_all(&s.fetch);
    let ca = s.client(Some("ca_good"));
    sign_up(&ca, "ca-person").await;
    let checked = TestCa::checked("ca_good", s.service.clock.now());
    record_revocation_inputs(
        &s.service.account,
        &user("ca-person"),
        &checked.cert,
        checked.issuer.as_ref().expect("CA-issued"),
    )
    .await
    .expect("inputs stored");
    s.clock.advance(Duration::minutes(61));
    s.fetch.set_down(TestCa::OCSP_HOST, true);
    s.fetch.set_down(TestCa::CRL_HOST, true);
    check(ca.get_json(&path).await, 503, "certificate_status_unknown");
    assert_eq!(
        silent_error(ca.get(&silent).await),
        "temporarily_unavailable"
    );
    assert_eq!(codes_of(&s, "ca-person").await, 0);

    // The expired case: `expired` is valid from 2026-01-01 to 2026-02-01.
    let (s, _dir) = server_with(Options {
        start: Some(datetime!(2026-01-15 00:00 UTC)),
        ..Options::default()
    })
    .await;
    let expired = s.client(Some("expired"));
    sign_up(&expired, "expired-person").await;
    s.clock.set(datetime!(2026-03-01 00:00 UTC));
    check(expired.get_json(&path).await, 403, "certificate_expired");
    assert_eq!(silent_error(expired.get(&silent).await), "login_required");
    assert_eq!(codes_of(&s, "expired-person").await, 0);
}

/// The server clock's now, in seconds (for DPoP `iat`).
fn now_of(s: &TestServer) -> i64 {
    sigillr_model::Clock::now(&*s.clock).unix_timestamp()
}

/// R-2: a code exchanged 61 s after it was issued is `invalid_grant`; another exchanged at
/// +59 s succeeds.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn code_older_than_60s_refused() {
    let (s, _dir) = server_with(Options::default()).await;
    let person = s.client(Some("s1"));
    sign_up(&person, "slow-person").await;
    let rp = OidcTestClient::new(s.addr, RpKind::Public).await;

    let v = verifier(3);
    let code = rp.authorize(&person, &v, "n1").await;
    s.clock.advance(Duration::seconds(61));
    let res = rp.exchange(&code, &v, now_of(&s)).await;
    assert_eq!(res.status, 400, "{}", res.body);
    assert_eq!(res.json()["error"], "invalid_grant");

    let code = rp.authorize(&person, &v, "n2").await;
    s.clock.advance(Duration::seconds(59));
    let res = rp.exchange(&code, &v, now_of(&s)).await;
    assert_eq!(res.status, 200, "{}", res.body);
    assert_eq!(res.json()["token_type"], "DPoP");
}

/// R-4: userinfo answers a JSON object whose only member is `sub`, the user_id.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn userinfo_returns_only_sub() {
    let (s, _dir) = server_with(Options::default()).await;
    let person = s.client(Some("s1"));
    sign_up(&person, "info-person").await;
    let rp = OidcTestClient::new(s.addr, RpKind::Public).await;
    let v = verifier(4);
    let code = rp.authorize(&person, &v, "n").await;
    let tokens = rp.exchange(&code, &v, now_of(&s)).await;
    assert_eq!(tokens.status, 200, "{}", tokens.body);
    let at = tokens.json()["access_token"].as_str().unwrap().to_owned();

    let ep = rp.userinfo_endpoint();
    let proof = rp.proof("GET", &ep, Some(&at), None, now_of(&s));
    let res = rp.call(&ep, &format!("DPoP {at}"), Some(&proof)).await;
    assert_eq!(res.status, 200, "{}", res.body);
    let body = res.json();
    let members: Vec<&String> = body.as_object().expect("an object").keys().collect();
    assert_eq!(members, vec!["sub"]);
    assert_eq!(body["sub"], "info-person");
}
