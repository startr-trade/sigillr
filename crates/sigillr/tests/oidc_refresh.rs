//! FEAT-020: refresh token rotation and the re-checks made at every refresh, over the real
//! listener and the binary's service. Needs PostgreSQL: `make test-pg`.

mod support;

use serde_json::json;
use sigillr_account::record_revocation_inputs;
use sigillr_model::{By, Clock as _, UserId};
use sigillr_pki::PrivateKey;
use sigillr_private::{Grant, RevokeReason};
use support::oidc::{OidcAnswer, OidcTestClient, PUBLIC_CLIENT, REDIRECT, RpKind, verifier};
use support::{CertClient, Options, TestCa, TestServer};
use time::Duration;
use time::macros::datetime;

const OFFLINE: &str = "openid offline_access";

async fn sign_up(client: &CertClient, user_id: &str) {
    let res = client
        .post_json("/signup", support::with_ack(json!({ "user_id": user_id })))
        .await;
    assert_eq!(res.status, 201, "sign-up of {user_id}: {}", res.body);
}

fn user(id: &str) -> UserId {
    UserId::from_registry(id).expect("user id")
}

/// The server clock's now, in seconds (for DPoP `iat`).
fn now_of(s: &TestServer) -> i64 {
    s.clock.now().unix_timestamp()
}

/// A clients file whose public client `spa` may use the refresh grant.
fn refresh_clients_file() -> (tempfile::TempDir, std::path::PathBuf) {
    let dir = tempfile::tempdir().expect("temp dir");
    let file = dir.path().join("clients.yaml");
    let yaml = format!(
        "clients:\n\
         \x20 - client_id: {PUBLIC_CLIENT}\n\
         \x20   client_name: Single page app\n\
         \x20   client_type: public\n\
         \x20   token_endpoint_auth_method: none\n\
         \x20   grant_types: [authorization_code, refresh_token]\n\
         \x20   redirect_uris: [{REDIRECT}]\n"
    );
    std::fs::write(&file, yaml).expect("clients file");
    (dir, file)
}

/// A server with the refresh clients file and `opts`.
async fn server_with(opts: Options) -> (TestServer, tempfile::TempDir) {
    let (dir, file) = refresh_clients_file();
    let s = TestServer::start_with_env(
        opts,
        &[("SIGILLR_CLIENTS_FILE", file.to_str().expect("utf-8"))],
    )
    .await;
    (s, dir)
}

/// Logs `person` in to the public client with `offline_access`; returns the first refresh
/// token.
async fn login(s: &TestServer, rp: &OidcTestClient, person: &CertClient, n: u8) -> String {
    let v = verifier(n);
    let code = rp
        .authorize_with(person, &v, "nn", &[("scope", OFFLINE)])
        .await;
    let res = rp.exchange(&code, &v, now_of(s)).await;
    assert_eq!(res.status, 200, "{}", res.body);
    let body = res.json();
    assert!(body["id_token"].is_string());
    let rt = body["refresh_token"]
        .as_str()
        .unwrap_or_else(|| panic!("no refresh_token: {body}"))
        .to_owned();
    assert!(rt.starts_with("srt_"));
    rt
}

async fn refresh(s: &TestServer, rp: &OidcTestClient, rt: &str) -> OidcAnswer {
    rp.refresh(rt, None, None, now_of(s)).await
}

/// The next refresh token from a `200` refresh answer.
fn rotated(res: &OidcAnswer) -> String {
    assert_eq!(res.status, 200, "{}", res.body);
    let body = res.json();
    assert!(body["access_token"].is_string());
    assert_eq!(body["token_type"], "DPoP");
    assert!(
        body.get("id_token").is_none(),
        "no ID token on refresh: {body}"
    );
    body["refresh_token"]
        .as_str()
        .expect("refresh_token")
        .to_owned()
}

fn assert_invalid_grant(res: &OidcAnswer) {
    assert_eq!(res.status, 400, "{}", res.body);
    assert_eq!(res.json()["error"], "invalid_grant", "{}", res.body);
}

/// The person's newest grant.
async fn grant_of(s: &TestServer, id: &str) -> Grant {
    s.service
        .private
        .grants()
        .list_for_user(&user(id))
        .await
        .expect("grants readable")
        .into_iter()
        .next()
        .expect("a grant")
}

fn reason(g: &Grant) -> Option<RevokeReason> {
    g.revoked.map(|(_, r)| r)
}

/// R-1: a refresh with `rt1` returns `rt2 ≠ rt1` and a new access token; `rt1`'s row is kept
/// (used, replaced by `rt2`); `rt2` refreshes again.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn refresh_rotates_token() {
    let (s, _dir) = server_with(Options::default()).await;
    let person = s.client(Some("s1"));
    sign_up(&person, "rotate-person").await;
    let rp = OidcTestClient::new(s.addr, RpKind::Public).await;
    let rt1 = login(&s, &rp, &person, 1).await;
    let g = grant_of(&s, "rotate-person").await;
    assert!(
        g.dpop_jkt.is_some(),
        "a public client's grant has its DPoP key"
    );

    s.clock.advance(Duration::minutes(1));
    let res = refresh(&s, &rp, &rt1).await;
    let rt2 = rotated(&res);
    assert_ne!(rt1, rt2);
    assert_eq!(res.json()["scope"], OFFLINE);
    let tokens = s.service.private.refresh_tokens();
    assert_eq!(
        tokens.grant_of(&rt1).await.expect("readable").map(|g| g.id),
        Some(g.id),
        "the used token's row is kept, for reuse detection"
    );
    assert_eq!(
        tokens.grant_of(&rt2).await.expect("readable").map(|g| g.id),
        Some(g.id)
    );

    s.clock.advance(Duration::minutes(1));
    let rt3 = rotated(&refresh(&s, &rp, &rt2).await);
    assert_ne!(rt3, rt2);
    assert!(grant_of(&s, "rotate-person").await.is_live(s.clock.now()));
}

/// R-2: after the rotation, `rt1` again gets `invalid_grant`; the grant is revoked as
/// `token_reuse`; `rt2` is now refused too.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn refresh_reuse_revokes_grant() {
    let (s, _dir) = server_with(Options::default()).await;
    let person = s.client(Some("s1"));
    sign_up(&person, "reuse-person").await;
    let rp = OidcTestClient::new(s.addr, RpKind::Public).await;
    let rt1 = login(&s, &rp, &person, 2).await;
    let rt2 = rotated(&refresh(&s, &rp, &rt1).await);

    assert_invalid_grant(&refresh(&s, &rp, &rt1).await);
    let g = grant_of(&s, "reuse-person").await;
    assert_eq!(reason(&g), Some(RevokeReason::TokenReuse));
    assert_invalid_grant(&refresh(&s, &rp, &rt2).await);
}

/// R-3: no refresh for 7 days and 1 second is `invalid_grant` (the grant revoked as `idle`); a
/// second grant refreshed after 6 days 23 hours succeeds.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn grant_idle_7d_refused() {
    let (s, _dir) = server_with(Options::default()).await;
    let person = s.client(Some("s1"));
    sign_up(&person, "idle-person").await;
    let rp = OidcTestClient::new(s.addr, RpKind::Public).await;

    let rt = login(&s, &rp, &person, 3).await;
    s.clock.advance(Duration::days(7) + Duration::seconds(1));
    let res = refresh(&s, &rp, &rt).await;
    assert_invalid_grant(&res);
    assert_eq!(
        res.json()["error_description"],
        "the authorisation has ended; log in again"
    );
    assert_eq!(
        reason(&grant_of(&s, "idle-person").await),
        Some(RevokeReason::Idle)
    );

    let rt = login(&s, &rp, &person, 4).await;
    s.clock.advance(Duration::days(6) + Duration::hours(23));
    rotated(&refresh(&s, &rp, &rt).await);
}

/// R-3: refreshing every 6 days succeeds until day 30, where it is `invalid_grant`.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn grant_absolute_30d_refused() {
    let (s, _dir) = server_with(Options::default()).await;
    let person = s.client(Some("s1"));
    sign_up(&person, "absolute-person").await;
    let rp = OidcTestClient::new(s.addr, RpKind::Public).await;

    let mut rt = login(&s, &rp, &person, 5).await;
    for day in [6, 12, 18, 24] {
        s.clock.advance(Duration::days(6));
        let res = refresh(&s, &rp, &rt).await;
        assert_eq!(res.status, 200, "day {day}: {}", res.body);
        rt = rotated(&res);
    }
    s.clock.advance(Duration::days(6));
    assert_invalid_grant(&refresh(&s, &rp, &rt).await);
}

/// R-3: logged in with `s_short` (valid 31 May to 20 June 2026), a refresh 1 second after its
/// `not_after` is `invalid_grant`, inside both other limits.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn grant_past_cert_expiry_refused() {
    let (s, _dir) = server_with(Options::default()).await;
    let person = s.client(Some("s_short"));
    sign_up(&person, "short-person").await;
    let rp = OidcTestClient::new(s.addr, RpKind::Public).await;

    let mut rt = login(&s, &rp, &person, 6).await;
    let g = grant_of(&s, "short-person").await;
    assert_eq!(g.expires_at, datetime!(2026-06-20 00:00 UTC));
    // A refresh on 19 June, so the next one is inside the idle limit.
    s.clock.set(datetime!(2026-06-07 00:00 UTC));
    rt = rotated(&refresh(&s, &rp, &rt).await);
    s.clock.set(datetime!(2026-06-13 00:00 UTC));
    rt = rotated(&refresh(&s, &rp, &rt).await);
    s.clock.set(datetime!(2026-06-19 00:00 UTC));
    rt = rotated(&refresh(&s, &rp, &rt).await);

    s.clock.set(datetime!(2026-06-20 00:00:01 UTC));
    assert_invalid_grant(&refresh(&s, &rp, &rt).await);
    assert!(!grant_of(&s, "short-person").await.is_live(s.clock.now()));
}

/// R-4: the login key revoked in the registry makes the next refresh `invalid_grant`, with the
/// grant revoked as `key_revoked`.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn refresh_refused_after_key_revoked() {
    let (s, _dir) = server_with(Options::default()).await;
    let person = s.client(Some("s1"));
    sign_up(&person, "revoked-person").await;
    let rp = OidcTestClient::new(s.addr, RpKind::Public).await;
    let rt = login(&s, &rp, &person, 7).await;
    let rt = rotated(&refresh(&s, &rp, &rt).await);

    let account = &s.service.account;
    let c = account
        .registry
        .revoke_key(
            &user("revoked-person"),
            &TestCa::fingerprint("s1"),
            By::User,
            "user",
            None,
            s.clock.now(),
        )
        .expect("revoke");
    account
        .index
        .apply(&account.reader, c.commit)
        .await
        .expect("index applied");

    assert_invalid_grant(&refresh(&s, &rp, &rt).await);
    assert_eq!(
        reason(&grant_of(&s, "revoked-person").await),
        Some(RevokeReason::KeyRevoked)
    );
}

/// R-4: logged in with `ca_good`, both responders down and the clock 61 minutes on, a refresh is
/// `503 temporarily_unavailable` and the grant stays live. With the responders back, the same
/// refresh token refreshes.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn refresh_refused_without_fresh_ca_answer() {
    let (s, _dir) = server_with(Options {
        accepted_issuers: Some(TestCa::root_path()),
        start: Some(TestCa::epoch() + Duration::minutes(1)),
        ..Options::default()
    })
    .await;
    TestCa::serve_all(&s.fetch);
    let person = s.client(Some("ca_good"));
    sign_up(&person, "ca-person").await;
    let checked = TestCa::checked("ca_good", s.service.clock.now());
    record_revocation_inputs(
        &s.service.account,
        &user("ca-person"),
        &checked.cert,
        checked.issuer.as_ref().expect("CA-issued"),
    )
    .await
    .expect("inputs stored");
    let rp = OidcTestClient::new(s.addr, RpKind::Public).await;
    let rt = login(&s, &rp, &person, 8).await;

    s.clock.advance(Duration::minutes(61));
    s.fetch.set_down(TestCa::OCSP_HOST, true);
    s.fetch.set_down(TestCa::CRL_HOST, true);
    let res = refresh(&s, &rp, &rt).await;
    assert_eq!(res.status, 503, "{}", res.body);
    assert_eq!(res.json()["error"], "temporarily_unavailable");
    let g = grant_of(&s, "ca-person").await;
    assert!(g.is_live(s.clock.now()), "the grant stays live: {g:?}");

    s.fetch.set_down(TestCa::OCSP_HOST, false);
    s.fetch.set_down(TestCa::CRL_HOST, false);
    rotated(&refresh(&s, &rp, &rt).await);
}

/// Supporting: a refresh by the public client with a proof from another key is `invalid_grant`,
/// and changes nothing.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn refresh_public_client_needs_its_dpop_key() {
    let (s, _dir) = server_with(Options::default()).await;
    let person = s.client(Some("s1"));
    sign_up(&person, "dpop-person").await;
    let rp = OidcTestClient::new(s.addr, RpKind::Public).await;
    let rt = login(&s, &rp, &person, 9).await;

    let other = PrivateKey::generate_p256().expect("key");
    let res = rp.refresh(&rt, None, Some(&other), now_of(&s)).await;
    assert_invalid_grant(&res);
    assert!(grant_of(&s, "dpop-person").await.is_live(s.clock.now()));
    rotated(&refresh(&s, &rp, &rt).await);
}

/// MNT-006 T11 (corrects FEAT-020): a client allowed two resources logs in for the second; the
/// exchange and two refreshes each give an access token whose `aud` is the second, and a refresh
/// that names the first is refused as `invalid_target`.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn refresh_keeps_the_audience_chosen_at_login() {
    const FIRST: &str = "https://api.example/one";
    const SECOND: &str = "https://api.example/two";
    let dir = tempfile::tempdir().expect("temp dir");
    let file = dir.path().join("clients.yaml");
    let yaml = format!(
        "clients:\n\
         \x20 - client_id: {PUBLIC_CLIENT}\n\
         \x20   client_name: Single page app\n\
         \x20   client_type: public\n\
         \x20   token_endpoint_auth_method: none\n\
         \x20   grant_types: [authorization_code, refresh_token]\n\
         \x20   redirect_uris: [{REDIRECT}]\n\
         \x20   allowed_resources: [{FIRST}, {SECOND}]\n"
    );
    std::fs::write(&file, yaml).expect("clients file");
    let s = TestServer::start_with_env(
        Options::default(),
        &[("SIGILLR_CLIENTS_FILE", file.to_str().expect("utf-8"))],
    )
    .await;
    let person = s.client(Some("s1"));
    sign_up(&person, "audience-person").await;
    let rp = OidcTestClient::new(s.addr, RpKind::Public).await;

    let v = verifier(7);
    let code = rp
        .authorize_with(
            &person,
            &v,
            "nn",
            &[("scope", OFFLINE), ("resource", SECOND)],
        )
        .await;
    let res = rp.exchange(&code, &v, now_of(&s)).await;
    assert_eq!(res.status, 200, "{}", res.body);
    let aud = |res: &OidcAnswer| {
        let at = res.json()["access_token"]
            .as_str()
            .expect("access_token")
            .to_owned();
        support::oidc::jwt_claims(&at)["aud"].clone()
    };
    assert_eq!(aud(&res), SECOND, "the exchange");
    assert_eq!(
        grant_of(&s, "audience-person").await.resource.as_deref(),
        Some(SECOND)
    );
    let mut rt = res.json()["refresh_token"]
        .as_str()
        .expect("refresh_token")
        .to_owned();
    for n in 1..=2 {
        s.clock.advance(Duration::minutes(1));
        let res = refresh(&s, &rp, &rt).await;
        assert_eq!(aud(&res), SECOND, "refresh {n}");
        rt = rotated(&res);
    }

    s.clock.advance(Duration::minutes(1));
    let other = rp.refresh_for_resource(&rt, FIRST, now_of(&s)).await;
    assert_eq!(other.status, 400, "{}", other.body);
    assert_eq!(other.json()["error"], "invalid_target");
    let same = rp.refresh_for_resource(&rt, SECOND, now_of(&s)).await;
    assert_eq!(aud(&same), SECOND, "naming the grant's own resource");
}
