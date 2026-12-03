//! FEAT-019 R-3: access tokens are sender-constrained, by mTLS for confidential clients and by
//! DPoP for public ones, as userinfo checks them. Needs PostgreSQL: `make test-pg`.

mod support;

use serde_json::json;
use sigillr_model::Clock as _;
use sigillr_pki::PrivateKey;
use support::oidc::{OidcTestClient, RpKind, clients_file, jwks_of, verifier};
use support::{CertClient, Options, TestServer};

async fn sign_up(client: &CertClient, user_id: &str) {
    let res = client
        .post_json("/signup", support::with_ack(json!({ "user_id": user_id })))
        .await;
    assert_eq!(res.status, 201, "sign-up of {user_id}: {}", res.body);
}

async fn server() -> (TestServer, tempfile::TempDir) {
    let jwks = jwks_of("s3");
    let (dir, file) = clients_file(Some(&jwks));
    let s = TestServer::start_with_env(
        Options::default(),
        &[("SIGILLR_CLIENTS_FILE", file.to_str().expect("utf-8"))],
    )
    .await;
    (s, dir)
}

fn now_of(s: &TestServer) -> i64 {
    s.clock.now().unix_timestamp()
}

/// A token for `kind`, after `person` approves.
async fn token_for(s: &TestServer, rp: &OidcTestClient, person: &CertClient) -> String {
    let v = verifier(7);
    let code = rp.authorize(person, &v, "n").await;
    let res = rp.exchange(&code, &v, now_of(s)).await;
    assert_eq!(res.status, 200, "{}", res.body);
    res.json()["access_token"].as_str().unwrap().to_owned()
}

/// A confidential client's token at userinfo on the alias with the same TLS certificate is
/// `200`; with another certificate `401`; on the public host with no certificate `401`.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn access_token_bound_to_client_cert() {
    let (s, _dir) = server().await;
    let person = s.client(Some("s1"));
    sign_up(&person, "mtls-person").await;
    let rp = OidcTestClient::new(s.addr, RpKind::Confidential("s3")).await;
    let at = token_for(&s, &rp, &person).await;
    let alias = rp.userinfo_endpoint();
    assert!(
        alias.contains("login."),
        "the alias is on the certificate host: {alias}"
    );
    let bearer = format!("Bearer {at}");

    let res = rp.call(&alias, &bearer, None).await;
    assert_eq!(res.status, 200, "{}", res.body);
    assert_eq!(res.json()["sub"], "mtls-person");

    let other = OidcTestClient::new(s.addr, RpKind::Confidential("s4")).await;
    let res = other.call(&alias, &bearer, None).await;
    assert_eq!(res.status, 401, "{}", res.body);
    assert!(
        res.www_authenticate
            .unwrap_or_default()
            .contains("invalid_token")
    );

    let public = OidcTestClient::new(s.addr, RpKind::Public).await;
    let ep = public.discovery["userinfo_endpoint"]
        .as_str()
        .unwrap()
        .to_owned();
    let res = public.call(&ep, &bearer, None).await;
    assert_eq!(res.status, 401, "{}", res.body);
}

/// A public client's token with a proof from its key is `200`; a proof from another key `401`;
/// `Authorization: Bearer` with no proof `401`; a replayed proof `401`; a proof whose `ath` is
/// for another token `401`.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn access_token_bound_to_dpop_key() {
    let (s, _dir) = server().await;
    let person = s.client(Some("s1"));
    sign_up(&person, "dpop-person").await;
    let rp = OidcTestClient::new(s.addr, RpKind::Public).await;
    let at = token_for(&s, &rp, &person).await;
    let ep = rp.userinfo_endpoint();
    let auth = format!("DPoP {at}");

    let proof = rp.proof("GET", &ep, Some(&at), None, now_of(&s));
    let res = rp.call(&ep, &auth, Some(&proof)).await;
    assert_eq!(res.status, 200, "{}", res.body);

    let other = PrivateKey::generate_p256().expect("key");
    let wrong_key = rp.proof("GET", &ep, Some(&at), Some(&other), now_of(&s));
    let res = rp.call(&ep, &auth, Some(&wrong_key)).await;
    assert_eq!(res.status, 401, "another key: {}", res.body);
    assert!(res.www_authenticate.unwrap_or_default().starts_with("DPoP"));

    let res = rp.call(&ep, &format!("Bearer {at}"), None).await;
    assert_eq!(res.status, 401, "bearer: {}", res.body);

    let res = rp.call(&ep, &auth, Some(&proof)).await;
    assert_eq!(res.status, 401, "replayed: {}", res.body);

    let other_ath = rp.proof("GET", &ep, Some("another-token"), None, now_of(&s));
    let res = rp.call(&ep, &auth, Some(&other_ath)).await;
    assert_eq!(res.status, 401, "ath: {}", res.body);
}
