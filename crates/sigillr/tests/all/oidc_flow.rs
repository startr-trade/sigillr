//! FEAT-019: the authorisation code flow with PKCE, over the real listener and the binary's
//! service. Needs PostgreSQL: `make test-pg`.

mod support;

use serde_json::json;
use sigillr_account::record_revocation_inputs;
use sigillr_model::{Clock as _, UserId};
use support::oidc::{
    OidcTestClient, PUBLIC_CLIENT, RpKind, authorize_path, clients_file, redirect_params, verifier,
};
use support::{CertClient, Options, TestCa, TestServer};
use time::Duration;
use time::macros::datetime;

async fn sign_up(client: &CertClient, user_id: &str) {
    let res = client
        .post_json("/signup", support::with_ack(json!({ "user_id": user_id })))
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

/// Q-29 (a): a request asking for `amr` `otp` as essential shows the 6-digit field; a wrong code
/// is refused on the same screen (counted by FEAT-032), the right one issues a code whose ID
/// token's `amr` is `["mtls", "otp"]`.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn second_factor_at_decision_adds_otp() {
    use sigillr_account::totp::{hotp, matching_step, step};
    use support::client::csrf_for;
    use support::oidc::hidden;
    use support::transit::FakeTransit;

    let kms = FakeTransit::start().await;
    let (_dir, file) = clients_file(None);
    let env = vec![
        (
            "SIGILLR_CLIENTS_FILE",
            file.to_str().expect("utf-8").to_owned(),
        ),
        ("SIGILLR_TRANSIT_ADDR", kms.addr.to_string()),
        (
            "SIGILLR_TRANSIT_TOKEN_FILE",
            kms.token_file.to_str().expect("utf-8").to_owned(),
        ),
        (
            "SIGILLR_TRANSIT_CA_FILE",
            kms.ca_file.to_str().expect("utf-8").to_owned(),
        ),
    ];
    let s = TestServer::start_with_env(Options::default(), &env).await;
    let person = s.client(Some("s1"));
    sign_up(&person, "otp-person").await;

    // Enrol (FEAT-032's pages).
    let page = person.get("/me/2fa").await;
    let token = csrf_for(&page.body, "/me/2fa/enrol");
    let shown = person
        .post_form("/me/2fa/enrol", &format!("csrf={token}"), false)
        .await;
    assert_eq!(shown.status, 200, "{}", shown.body);
    let at = shown
        .body
        .find("Or enter this secret by hand")
        .expect("secret");
    let rest = &shown.body[at..];
    let start = rest.find("font-mono\">").expect("secret") + 11;
    let b32 = rest[start..].split('<').next().expect("secret");
    let secret = data_encoding::BASE32_NOPAD
        .decode(b32.as_bytes())
        .expect("base32");
    let code_at = |t: time::OffsetDateTime| format!("{:06}", hotp(&secret, step(t)));
    let token = csrf_for(&shown.body, "/me/2fa/confirm");
    let done = person
        .post_form(
            "/me/2fa/confirm",
            &format!("csrf={token}&code={}", code_at(s.clock.now())),
            false,
        )
        .await;
    assert_eq!(done.status, 200, "{}", done.body);
    s.clock.advance(Duration::seconds(31));

    let rp = OidcTestClient::new(s.addr, RpKind::Public).await;
    let v = verifier(9);
    let claims = r#"{"id_token":{"amr":{"essential":true,"values":["otp"]}}}"#;
    let screen = person
        .get(&rp.authorize_path(&v, "n-otp", &[("claims", claims)]))
        .await;
    assert_eq!(screen.status, 200, "{}", screen.body);
    assert!(screen.body.contains("name=\"otp\""), "the 6-digit field");
    let (txn, csrf) = (hidden(&screen.body, "txn"), hidden(&screen.body, "csrf"));
    let now = s.clock.now();
    let wrong = (0u32..)
        .map(|n| format!("{n:06}"))
        .find(|c| matching_step(&secret, c, now).is_none())
        .expect("a wrong code");
    let post = |otp: String| {
        let form = format!("txn={txn}&csrf={csrf}&decision=approve&otp={otp}");
        let person = &person;
        async move {
            person
                .post_form("/oauth2/authorize/decision", &form, false)
                .await
        }
    };
    let refused = post(wrong).await;
    assert_eq!(refused.status, 400, "{}", refused.body);
    let ok = post(code_at(now)).await;
    assert_eq!(ok.status, 303, "{}", ok.body);
    let q = redirect_params(ok.location.as_deref().expect("Location"));
    let tokens = rp.exchange(&q["code"], &v, now_of(&s)).await;
    assert_eq!(tokens.status, 200, "{}", tokens.body);
    let id = rp
        .validate_id_token(
            tokens.json()["id_token"].as_str().unwrap(),
            "n-otp",
            now_of(&s),
        )
        .await;
    assert_eq!(id["amr"], json!(["mtls", "otp"]));
}

/// The person's decision of 2026-11-28: a request asking for `amr` `otp` as essential, from a
/// person with no second factor, shows a screen that says the application requires one and
/// links to `/me/2fa`, with no Approve control; no code is issued.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn second_factor_required_but_not_enrolled_offers_setup() {
    let (s, _dir) = server_with(Options::default()).await;
    let person = s.client(Some("s1"));
    sign_up(&person, "no-otp-person").await;
    let rp = OidcTestClient::new(s.addr, RpKind::Public).await;
    let v = verifier(10);
    let claims = r#"{"id_token":{"amr":{"essential":true,"values":["otp"]}}}"#;
    let screen = person
        .get(&rp.authorize_path(&v, "n-setup", &[("claims", claims)]))
        .await;
    assert_eq!(screen.status, 200, "{}", screen.body);
    assert!(
        screen.body.contains("requires a second factor"),
        "{}",
        screen.body
    );
    assert!(screen.body.contains("href=\"/me/2fa\""), "the setup link");
    assert!(!screen.body.contains("value=\"approve\""), "no Approve");
    assert!(!screen.body.contains("Approve"), "no Approve");
    assert!(!screen.body.contains("name=\"txn\""), "no decision form");
    assert_eq!(codes_of(&s, "no-otp-person").await, 0);
}

/// The person's decision of 2026-11-28: the same request with `prompt=none` is redirected with
/// `interaction_required`, and no code is issued.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn prompt_none_without_second_factor_is_interaction_required() {
    let (s, _dir) = server_with(Options::default()).await;
    let person = s.client(Some("s1"));
    sign_up(&person, "silent-otp-person").await;
    let rp = OidcTestClient::new(s.addr, RpKind::Public).await;
    let v = verifier(11);
    let claims = r#"{"id_token":{"amr":{"essential":true,"values":["otp"]}}}"#;
    let res = person
        .get(&rp.authorize_path(&v, "n-silent", &[("claims", claims), ("prompt", "none")]))
        .await;
    assert_eq!(res.status, 303, "{}", res.body);
    let q = redirect_params(res.location.as_deref().expect("Location"));
    assert_eq!(q["error"], "interaction_required");
    assert!(!q.contains_key("code"));
    assert_eq!(codes_of(&s, "silent-otp-person").await, 0);
}

/// A server with both test clients (the confidential one keyed by fixture `s3`).
async fn server_with_both() -> (TestServer, tempfile::TempDir) {
    let jwks = support::oidc::jwks_of("s3");
    let (dir, file) = clients_file(Some(&jwks));
    let s = TestServer::start_with_env(
        Options::default(),
        &[("SIGILLR_CLIENTS_FILE", file.to_str().expect("utf-8"))],
    )
    .await;
    (s, dir)
}

/// R-1: for a public (DPoP) and a confidential (mTLS on the alias) client, the ID token's claim
/// names are exactly `{iss, sub, aud, exp, iat, auth_time, nonce, acr, amr}`, `sub` is the
/// user_id, `acr` self-asserted, `amr` `["mtls"]`; the access token's claim names are within
/// RFC 9068's; with `scope=openid profile email` the unoffered values are ignored (DEF-046) and
/// the tokens are the same.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn conformance_client_login_gets_only_iss_and_sub() {
    use std::collections::BTreeSet;
    let (s, _dir) = server_with_both().await;
    let person = s.client(Some("s1"));
    sign_up(&person, "conformance-person").await;
    for kind in [RpKind::Public, RpKind::Confidential("s3")] {
        let rp = OidcTestClient::new(s.addr, kind).await;
        let v = verifier(5);
        let code = rp.authorize(&person, &v, "n-conf").await;
        let tokens = rp.exchange(&code, &v, now_of(&s)).await;
        assert_eq!(tokens.status, 200, "({kind:?}) {}", tokens.body);
        let t = tokens.json();
        let expected_type = match kind {
            RpKind::Public => "DPoP",
            RpKind::Confidential(_) => "Bearer",
        };
        assert_eq!(t["token_type"], expected_type);
        assert_eq!(t["expires_in"], 600);
        let id = rp
            .validate_id_token(t["id_token"].as_str().unwrap(), "n-conf", now_of(&s))
            .await;
        let names: BTreeSet<&str> = id.as_object().unwrap().keys().map(String::as_str).collect();
        assert_eq!(
            names,
            BTreeSet::from([
                "iss",
                "sub",
                "aud",
                "exp",
                "iat",
                "auth_time",
                "nonce",
                "acr",
                "amr"
            ]),
            "({kind:?})"
        );
        assert_eq!(id["sub"], "conformance-person");
        assert_eq!(id["iss"], rp.discovery["issuer"]);
        assert_eq!(id["acr"], "urn:sigillr:acr:self-asserted");
        assert_eq!(id["amr"], json!(["mtls"]));
        assert_eq!(
            id["exp"].as_i64().unwrap() - id["iat"].as_i64().unwrap(),
            300
        );
        let at = support::oidc::jwt_claims(t["access_token"].as_str().unwrap());
        let allowed = BTreeSet::from([
            "iss",
            "sub",
            "aud",
            "client_id",
            "scope",
            "jti",
            "exp",
            "iat",
            "cnf",
        ]);
        for name in at.as_object().unwrap().keys() {
            assert!(
                allowed.contains(name.as_str()),
                "({kind:?}) access token claim {name}"
            );
        }
        // DEF-046: scope values not offered are ignored; nothing beyond openid is granted and
        // the ID token's claims stay the same.
        let v = verifier(6);
        let code = rp
            .authorize_with(&person, &v, "n-more", &[("scope", "openid profile email")])
            .await;
        let tokens = rp.exchange(&code, &v, now_of(&s)).await;
        assert_eq!(tokens.status, 200, "({kind:?}) {}", tokens.body);
        let t = tokens.json();
        assert_eq!(t["scope"], "openid", "({kind:?})");
        let id = rp
            .validate_id_token(t["id_token"].as_str().unwrap(), "n-more", now_of(&s))
            .await;
        let more: BTreeSet<&str> = id.as_object().unwrap().keys().map(String::as_str).collect();
        assert_eq!(more, names, "({kind:?})");
    }
}

/// R-2: a second exchange of a code is `invalid_grant`, and the grant made by the first is
/// revoked as `token_reuse`.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn code_reuse_refused() {
    let (s, _dir) = server_with(Options::default()).await;
    let person = s.client(Some("s1"));
    sign_up(&person, "reuse-person").await;
    let rp = OidcTestClient::new(s.addr, RpKind::Public).await;
    let v = verifier(6);
    let code = rp.authorize(&person, &v, "n").await;
    let first = rp.exchange(&code, &v, now_of(&s)).await;
    assert_eq!(first.status, 200, "{}", first.body);
    let second = rp.exchange(&code, &v, now_of(&s)).await;
    assert_eq!(second.status, 400, "{}", second.body);
    assert_eq!(second.json()["error"], "invalid_grant");

    let at = first.json()["access_token"].as_str().unwrap().to_owned();
    let jti = support::oidc::jwt_claims(&at)["jti"]
        .as_str()
        .unwrap()
        .to_owned();
    let row = s
        .service
        .private
        .access_tokens()
        .get(&jti)
        .await
        .expect("readable")
        .expect("the access token's row");
    assert!(row.grant_revoked);
    let grant = s
        .service
        .private
        .grants()
        .get(row.grant_id)
        .await
        .expect("readable")
        .expect("the grant");
    assert_eq!(
        grant.revoked.map(|(_, r)| r),
        Some(sigillr_private::RevokeReason::TokenReuse)
    );
}

/// MNT-006 T14: discovery's `claims_supported` is exactly the claim names of a freshly issued ID
/// token (requested with a nonce), so it advertises nothing a token does not carry.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn discovery_claims_match_the_id_token() {
    let (s, _dir) = server_with(Options::default()).await;
    let person = s.client(Some("s1"));
    sign_up(&person, "claims-person").await;
    let rp = OidcTestClient::new(s.addr, RpKind::Public).await;
    let v = verifier(9);
    let code = rp.authorize(&person, &v, "n-claims").await;
    let res = rp.exchange(&code, &v, now_of(&s)).await;
    assert_eq!(res.status, 200, "{}", res.body);
    let id_token = res.json()["id_token"]
        .as_str()
        .expect("id_token")
        .to_owned();
    let carried: std::collections::BTreeSet<String> = support::oidc::jwt_claims(&id_token)
        .as_object()
        .expect("claims object")
        .keys()
        .cloned()
        .collect();

    let d = s
        .public()
        .get_json("/.well-known/openid-configuration")
        .await
        .json();
    let advertised: std::collections::BTreeSet<String> = d["claims_supported"]
        .as_array()
        .expect("claims_supported")
        .iter()
        .map(|c| c.as_str().expect("a name").to_owned())
        .collect();
    assert_eq!(
        advertised, carried,
        "claims_supported and the ID token differ"
    );
}
