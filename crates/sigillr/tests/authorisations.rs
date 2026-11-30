//! FEAT-027: the user's authorisations on the certificate host, listed and revoked on the site
//! and through `/v1/me/authorisations`, over the real listener and the binary's service.
//! Needs PostgreSQL: `make test-pg`.

mod support;

use std::sync::Arc;

use secrecy::SecretString;
use serde_json::json;
use sigillr_model::{AuditSink, Clock as _, MemoryAuditSink, UserId};
use sigillr_oidc::authorisations::{self, AUTHORISATION_REVOKED, AuthorisationError};
use sigillr_oidc::rs::{Presented, verify_bound_token};
use sigillr_oidc::{Alg, JwkSet, verify_compact};
use sigillr_pg::{DbTls, PoolOptions, SearchPath};
use sigillr_private::{Grant, RevokeReason};
use support::client::csrf_for;
use support::oidc::{
    CONFIDENTIAL_CLIENT, OidcAnswer, OidcTestClient, PUBLIC_CLIENT, REDIRECT, RpKind, jwks_of,
    jwt_claims, verifier,
};
use support::{CertClient, Options, TestCa, TestServer};
use time::format_description::well_known::Rfc3339;
use time::{Duration, OffsetDateTime};
use url::Url;

const OFFLINE: &str = "openid offline_access";
const LIST: &str = "/me/authorisations";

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

/// "2026-11-30 12:00 UTC", as the list prints a time.
fn shown(t: OffsetDateTime) -> String {
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02} UTC",
        t.year(),
        u8::from(t.month()),
        t.day(),
        t.hour(),
        t.minute()
    )
}

/// A clients file with the public client `spa` and the confidential client `server`
/// (`self_signed_tls_client_auth` with fixture `s3`), both allowed the refresh grant.
fn clients_file() -> (tempfile::TempDir, std::path::PathBuf) {
    let dir = tempfile::tempdir().expect("temp dir");
    let file = dir.path().join("clients.yaml");
    let jwks = jwks_of("s3");
    let yaml = format!(
        "clients:\n\
         \x20 - client_id: {PUBLIC_CLIENT}\n\
         \x20   client_name: Single page app\n\
         \x20   client_type: public\n\
         \x20   token_endpoint_auth_method: none\n\
         \x20   grant_types: [authorization_code, refresh_token]\n\
         \x20   redirect_uris: [{REDIRECT}]\n\
         \x20 - client_id: {CONFIDENTIAL_CLIENT}\n\
         \x20   client_name: Server app\n\
         \x20   client_type: confidential\n\
         \x20   token_endpoint_auth_method: self_signed_tls_client_auth\n\
         \x20   grant_types: [authorization_code, refresh_token]\n\
         \x20   redirect_uris: [{REDIRECT}]\n\
         \x20   jwks: {jwks}\n"
    );
    std::fs::write(&file, yaml).expect("clients file");
    (dir, file)
}

async fn server_with(opts: Options) -> (TestServer, tempfile::TempDir) {
    let (dir, file) = clients_file();
    let s = TestServer::start_with_env(
        opts,
        &[("SIGILLR_CLIENTS_FILE", file.to_str().expect("utf-8"))],
    )
    .await;
    (s, dir)
}

async fn server() -> (TestServer, tempfile::TempDir) {
    server_with(Options::default()).await
}

/// The tokens of one login.
struct Tokens {
    refresh: String,
    access: String,
}

/// Logs `person` in to `rp` with `offline_access` (approving the consent screen if shown).
async fn login(s: &TestServer, rp: &OidcTestClient, person: &CertClient, n: u8) -> Tokens {
    let v = verifier(n);
    let code = rp
        .authorize_with(person, &v, "nn", &[("scope", OFFLINE)])
        .await;
    let res = rp.exchange(&code, &v, now_of(s)).await;
    assert_eq!(res.status, 200, "{}", res.body);
    let body = res.json();
    Tokens {
        refresh: body["refresh_token"]
            .as_str()
            .unwrap_or_else(|| panic!("no refresh_token: {body}"))
            .to_owned(),
        access: body["access_token"]
            .as_str()
            .expect("access_token")
            .to_owned(),
    }
}

async fn refresh(s: &TestServer, rp: &OidcTestClient, rt: &str) -> OidcAnswer {
    rp.refresh(rt, None, None, now_of(s)).await
}

/// The person's newest grant of `client`.
async fn grant_of(s: &TestServer, id: &str, client: &str) -> Grant {
    s.service
        .private
        .grants()
        .list_for_user(&user(id))
        .await
        .expect("grants readable")
        .into_iter()
        .find(|g| g.client_id == client)
        .expect("a grant")
}

/// `revoked_at` of the access token `jti`'s row.
async fn access_token_revoked_at(s: &TestServer, jti: &str) -> Option<OffsetDateTime> {
    let pool = sigillr_pg::pool(
        &SecretString::from(s.db().url().to_owned()),
        &DbTls::Off,
        PoolOptions {
            name: "private store",
            max_size: 1,
            search_path: SearchPath::Startup("sigillr_private,pg_catalog"),
        },
    )
    .expect("pool");
    let c = pool.get().await.expect("connection");
    c.query_one(
        "SELECT revoked_at FROM access_tokens WHERE jti = $1",
        &[&jti],
    )
    .await
    .expect("the access token's row")
    .get(0)
}

/// The published key set.
async fn jwks(s: &TestServer) -> JwkSet {
    let res = s.public().get_json("/oauth2/jwks.json").await;
    assert_eq!(res.status, 200, "{}", res.body);
    serde_json::from_str(&res.body).expect("a JWK set")
}

/// The revoke confirmation's form token for `client`.
async fn revoke_csrf(person: &CertClient, client: &str) -> String {
    let path = format!("{LIST}/{client}/revoke");
    let res = person.get(&path).await;
    assert_eq!(res.status, 200, "{}", res.body);
    assert_eq!(res.cache_control.as_deref(), Some("no-store"));
    csrf_for(&res.body, &path)
}

/// R-1: a user with two live grants sees both, with consent time, scopes in words and last
/// use; another user's grants are absent; no certificate is refused (`403 no_certificate`, as
/// every certificate-host route answers it).
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn site_lists_authorisations() {
    let (s, _dir) = server().await;
    let alice = s.client(Some("s1"));
    sign_up(&alice, "list-alice").await;
    let bob = s.client(Some("s2"));
    sign_up(&bob, "list-bob").await;
    let spa = OidcTestClient::new(s.addr, RpKind::Public).await;
    let srv = OidcTestClient::new(s.addr, RpKind::Confidential("s3")).await;
    let consented = s.clock.now();
    login(&s, &spa, &alice, 1).await;
    login(&s, &srv, &alice, 2).await;
    login(&s, &spa, &bob, 3).await;

    let res = alice.get(LIST).await;
    assert_eq!(res.status, 200, "{}", res.body);
    assert_eq!(res.cache_control.as_deref(), Some("no-store"));
    for want in [
        "Single page app",
        "Server app",
        "rp.example",
        "sign you in",
        "keep you signed in",
        "Revoke access for Server app",
        &shown(consented),
    ] {
        assert!(res.body.contains(want), "{want} missing: {}", res.body);
    }
    assert!(res.body.contains(&format!("{LIST}/{PUBLIC_CLIENT}/revoke")));
    assert!(
        res.body
            .contains(&format!("{LIST}/{CONFIDENTIAL_CLIENT}/revoke"))
    );

    let res = alice.get_json("/v1/me/authorisations").await;
    assert_eq!(res.status, 200, "{}", res.body);
    let list = res.json()["authorisations"].clone();
    assert_eq!(list.as_array().map(Vec::len), Some(2), "{list}");
    for a in list.as_array().unwrap() {
        assert_eq!(a["scopes"], json!(["openid", "offline_access"]));
        assert!(a["consented_at"].is_string() && a["last_used_at"].is_string());
    }

    let res = bob.get(LIST).await;
    assert_eq!(res.status, 200, "{}", res.body);
    assert!(res.body.contains("Single page app"));
    assert!(
        !res.body.contains("Server app"),
        "another user's grant is shown: {}",
        res.body
    );

    let nobody = s.client(None);
    assert_eq!(nobody.get(LIST).await.status, 403);
    let res = nobody.get_json("/v1/me/authorisations").await;
    assert_eq!(res.status, 403, "{}", res.body);
    assert_eq!(res.error(), "no_certificate");
}

/// R-2 support: `authorisations::revoke` ends the grant once; a second call ends nothing and
/// answers `NotFound`; one audit event per ended grant.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn revoke_is_idempotent() {
    let sink = Arc::new(MemoryAuditSink::new());
    let (s, _dir) = server_with(Options {
        audit: Some(Arc::clone(&sink) as Arc<dyn AuditSink>),
        ..Options::default()
    })
    .await;
    let alice = s.client(Some("s1"));
    sign_up(&alice, "idem-alice").await;
    let spa = OidcTestClient::new(s.addr, RpKind::Public).await;
    login(&s, &spa, &alice, 1).await;

    let who = user("idem-alice");
    let ended = authorisations::revoke(&s.service.account, &who, PUBLIC_CLIENT)
        .await
        .expect("revoked");
    assert_eq!(ended.len(), 1);
    assert!(matches!(
        authorisations::revoke(&s.service.account, &who, PUBLIC_CLIENT).await,
        Err(AuthorisationError::NotFound)
    ));
    let events: Vec<_> = sink
        .events()
        .into_iter()
        .filter(|e| e.kind == AUTHORISATION_REVOKED)
        .collect();
    assert_eq!(events.len(), 1, "{events:?}");
    let g = grant_of(&s, "idem-alice", PUBLIC_CLIENT).await;
    assert_eq!(g.revoked.map(|(_, r)| r), Some(RevokeReason::User));
}

/// R-2: after the POST the refresh token is refused and its row gone, the grant is revoked
/// with reason `user`, an access token already issued is still accepted by the offline check
/// until `exp` and its `access_tokens` row is marked revoked.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn revoke_authorisation_invalidates_refresh_tokens() {
    let (s, _dir) = server().await;
    let alice = s.client(Some("s1"));
    sign_up(&alice, "revoke-alice").await;
    let srv = OidcTestClient::new(s.addr, RpKind::Confidential("s3")).await;
    let t = login(&s, &srv, &alice, 1).await;
    let jti = jwt_claims(&t.access)["jti"]
        .as_str()
        .expect("jti")
        .to_owned();
    assert_eq!(access_token_revoked_at(&s, &jti).await, None);

    let path = format!("{LIST}/{CONFIDENTIAL_CLIENT}/revoke");
    let csrf = revoke_csrf(&alice, CONFIDENTIAL_CLIENT).await;
    let res = alice
        .post_form_from(&path, &format!("csrf={csrf}"), alice.origin())
        .await;
    assert_eq!(res.status, 303, "{}", res.body);
    let to = res.location.expect("Location");
    assert!(to.starts_with(LIST), "{to}");
    let res = alice.get(&to).await;
    assert_eq!(res.status, 200, "{}", res.body);
    assert!(res.body.contains("Access revoked"), "{}", res.body);
    assert!(!res.body.contains("Server app"), "{}", res.body);

    let g = grant_of(&s, "revoke-alice", CONFIDENTIAL_CLIENT).await;
    assert_eq!(g.revoked.map(|(_, r)| r), Some(RevokeReason::User));
    assert!(
        s.service
            .private
            .refresh_tokens()
            .grant_of(&t.refresh)
            .await
            .expect("readable")
            .is_none(),
        "the refresh token's row is gone"
    );
    let res = refresh(&s, &srv, &t.refresh).await;
    assert_eq!(res.status, 400, "{}", res.body);
    assert_eq!(res.json()["error"], "invalid_grant", "{}", res.body);

    // The access token is still accepted offline until it expires.
    let keys = jwks(&s).await;
    let claims = jwt_claims(&t.access);
    let aud = Url::parse(claims["aud"].as_str().expect("one audience")).expect("aud");
    let iss = Url::parse(claims["iss"].as_str().expect("iss")).expect("iss");
    let cert = sigillr_pki::crypto::sha256(TestCa::leaf("s3").as_ref());
    let accepted = verify_bound_token(
        &t.access,
        &keys,
        &iss,
        &aud,
        Presented::Bearer {
            tls_cert_sha256: Some(cert),
        },
        s.clock.now(),
    )
    .expect("accepted offline until exp");
    assert!(accepted.exp > s.clock.now());
    assert!(verify_compact(&t.access, &keys, &[Alg::ES256, Alg::RS256], Some("at+jwt")).is_ok());
    assert_eq!(
        access_token_revoked_at(&s, &jti).await,
        g.revoked.map(|(at, _)| at),
        "the access token's row is marked revoked with the grant"
    );
}

/// R-2 support: a POST with no form token, or a wrong one, is refused and changes nothing.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn revoke_without_csrf_refused() {
    let (s, _dir) = server().await;
    let alice = s.client(Some("s1"));
    sign_up(&alice, "csrf-alice").await;
    let spa = OidcTestClient::new(s.addr, RpKind::Public).await;
    login(&s, &spa, &alice, 1).await;
    let path = format!("{LIST}/{PUBLIC_CLIENT}/revoke");
    for form in ["", "csrf=", "csrf=not-a-token"] {
        let res = alice.post_form_from(&path, form, alice.origin()).await;
        assert_eq!(res.status, 403, "{form}: {}", res.body);
    }
    // A form token from another identity is refused too.
    let bob = s.client(Some("s2"));
    sign_up(&bob, "csrf-bob").await;
    login(&s, &spa, &bob, 2).await;
    let bobs = revoke_csrf(&bob, PUBLIC_CLIENT).await;
    let res = alice
        .post_form_from(&path, &format!("csrf={bobs}"), alice.origin())
        .await;
    assert_eq!(res.status, 403, "{}", res.body);
    let g = grant_of(&s, "csrf-alice", PUBLIC_CLIENT).await;
    assert!(g.is_live(s.clock.now()), "the grant is still live");
}

/// R-2: after a revoke, the same client's next authorisation request shows the consent page,
/// not a code.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn next_login_asks_consent_again() {
    let (s, _dir) = server().await;
    let alice = s.client(Some("s1"));
    sign_up(&alice, "again-alice").await;
    let spa = OidcTestClient::new(s.addr, RpKind::Public).await;
    login(&s, &spa, &alice, 1).await;

    // With a live grant, the request answers with a code at once.
    let v = verifier(2);
    let res = alice
        .get(&spa.authorize_path(&v, "nn", &[("scope", OFFLINE)]))
        .await;
    assert_eq!(
        res.status, 303,
        "no consent screen while live: {}",
        res.body
    );

    let path = format!("{LIST}/{PUBLIC_CLIENT}/revoke");
    let csrf = revoke_csrf(&alice, PUBLIC_CLIENT).await;
    let res = alice
        .post_form_from(&path, &format!("csrf={csrf}"), alice.origin())
        .await;
    assert_eq!(res.status, 303, "{}", res.body);

    let v = verifier(3);
    let res = alice
        .get(&spa.authorize_path(&v, "nn", &[("scope", OFFLINE)]))
        .await;
    assert_eq!(res.status, 200, "the consent page: {}", res.body);
    assert!(
        res.body.contains("/oauth2/authorize/decision") && res.body.contains("name=\"txn\""),
        "the consent page: {}",
        res.body
    );
    assert!(res.location.is_none());
}

/// R-2: `DELETE /v1/me/authorisations/{client_id}` answers `204`, then `404`; a cross-origin
/// `DELETE` is refused by the same-origin guard and changes nothing.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn rest_revoke_returns_204_then_404() {
    let (s, _dir) = server().await;
    let alice = s.client(Some("s1"));
    sign_up(&alice, "rest-alice").await;
    let spa = OidcTestClient::new(s.addr, RpKind::Public).await;
    let t = login(&s, &spa, &alice, 1).await;
    let path = format!("/v1/me/authorisations/{PUBLIC_CLIENT}");

    let res = alice
        .delete_with(
            &path,
            &[
                ("origin", "https://evil.example"),
                ("sec-fetch-site", "cross-site"),
            ],
        )
        .await;
    assert_eq!(res.status, 403, "{}", res.body);
    assert!(
        grant_of(&s, "rest-alice", PUBLIC_CLIENT)
            .await
            .is_live(s.clock.now())
    );

    let res = s.client(None).delete_with(&path, &[]).await;
    assert_eq!(res.status, 403, "{}", res.body);
    assert_eq!(res.error(), "no_certificate");

    let res = alice.delete_with(&path, &[]).await;
    assert_eq!(res.status, 204, "{}", res.body);
    let res = alice.delete_with(&path, &[]).await;
    assert_eq!(res.status, 404, "{}", res.body);
    assert_eq!(res.json()["error"], "not_found");

    let res = refresh(&s, &spa, &t.refresh).await;
    assert_eq!(res.status, 400, "{}", res.body);
    let g = grant_of(&s, "rest-alice", PUBLIC_CLIENT).await;
    assert_eq!(g.revoked.map(|(_, r)| r), Some(RevokeReason::User));
}

/// R-1: a refresh moves the grant's last use, and the list shows it; the consent time stays.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn last_use_updates_on_refresh() {
    let (s, _dir) = server().await;
    let alice = s.client(Some("s1"));
    sign_up(&alice, "used-alice").await;
    let spa = OidcTestClient::new(s.addr, RpKind::Public).await;
    let consented = s.clock.now();
    let t = login(&s, &spa, &alice, 1).await;

    s.clock.advance(Duration::hours(2));
    let refreshed = s.clock.now();
    let res = refresh(&s, &spa, &t.refresh).await;
    assert_eq!(res.status, 200, "{}", res.body);

    let res = alice.get(LIST).await;
    assert_eq!(res.status, 200, "{}", res.body);
    assert!(res.body.contains(&shown(consented)), "{}", res.body);
    assert!(res.body.contains(&shown(refreshed)), "{}", res.body);

    let res = alice.get_json("/v1/me/authorisations").await;
    assert_eq!(res.status, 200, "{}", res.body);
    let a = res.json()["authorisations"][0].clone();
    let at = |name: &str| {
        OffsetDateTime::parse(a[name].as_str().expect(name), &Rfc3339)
            .expect("RFC 3339")
            .unix_timestamp()
    };
    assert_eq!(at("last_used_at"), refreshed.unix_timestamp(), "{a}");
    assert_eq!(at("consented_at"), consented.unix_timestamp(), "{a}");
}

/// R-2: a refresh racing a revoke is either refused, or commits first and has its new token
/// deleted by the revoke; either way no refresh token of the grant works afterwards.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn refresh_during_revoke_is_refused() {
    let (s, _dir) = server().await;
    let alice = s.client(Some("s1"));
    sign_up(&alice, "race-alice").await;
    let spa = OidcTestClient::new(s.addr, RpKind::Public).await;
    let who = user("race-alice");
    for round in 0..3u8 {
        let t = login(&s, &spa, &alice, 10 + round).await;
        s.clock.advance(Duration::minutes(1));
        let (res, revoked) = tokio::join!(
            refresh(&s, &spa, &t.refresh),
            authorisations::revoke(&s.service.account, &who, PUBLIC_CLIENT),
        );
        assert_eq!(revoked.expect("revoked").len(), 1, "round {round}");
        match res.status {
            200 => {
                let next = res.json()["refresh_token"]
                    .as_str()
                    .expect("refresh_token")
                    .to_owned();
                let again = refresh(&s, &spa, &next).await;
                assert_eq!(again.status, 400, "round {round}: {}", again.body);
                assert!(
                    s.service
                        .private
                        .refresh_tokens()
                        .grant_of(&next)
                        .await
                        .expect("readable")
                        .is_none(),
                    "round {round}: the new token was deleted by the revoke"
                );
            }
            400 => assert_eq!(res.json()["error"], "invalid_grant", "round {round}"),
            other => panic!("round {round}: {other} {}", res.body),
        }
        let g = grant_of(&s, "race-alice", PUBLIC_CLIENT).await;
        assert_eq!(g.revoked.map(|(_, r)| r), Some(RevokeReason::User));
    }
}
