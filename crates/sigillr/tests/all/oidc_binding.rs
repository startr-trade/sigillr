//! FEAT-019 R-3: access tokens are sender-constrained, by mTLS for confidential clients and by
//! DPoP for public ones, as userinfo checks them. DEF-046: a public client the operator marks
//! `dpop_exempt` may exchange a code without a proof and gets an unbound access token that every
//! resource server refuses. Needs PostgreSQL: `make test-pg`.

mod support;

use serde_json::json;
use sigillr_model::Clock as _;
use sigillr_pki::PrivateKey;
use support::oidc::{
    OidcTestClient, RpKind, clients_file, id_token_of, jwks_of, jwt_claims, verifier,
};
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

/// The operator's `dpop_exempt` public client (DEF-046, ADR-0047).
const EXEMPT_CLIENT: &str = "exempt";

/// A server whose clients file also holds the `dpop_exempt` public client [`EXEMPT_CLIENT`].
async fn server_with_exempt() -> (TestServer, tempfile::TempDir) {
    let (dir, file) = clients_file(None);
    let mut yaml = std::fs::read_to_string(&file).expect("clients file");
    yaml.push_str(&format!(
        "\x20 - client_id: {EXEMPT_CLIENT}\n\
         \x20   client_name: Exempt\n\
         \x20   client_type: public\n\
         \x20   token_endpoint_auth_method: none\n\
         \x20   redirect_uris: [{}]\n\
         \x20   grant_types: [authorization_code]\n\
         \x20   dpop_exempt: true\n",
        support::oidc::REDIRECT
    ));
    std::fs::write(&file, yaml).expect("clients file");
    let s = TestServer::start_with_env(
        Options::default(),
        &[("SIGILLR_CLIENTS_FILE", file.to_str().expect("utf-8"))],
    )
    .await;
    (s, dir)
}

/// The exempt relying party.
async fn exempt_rp(s: &TestServer) -> OidcTestClient {
    let mut rp = OidcTestClient::new(s.addr, RpKind::Public).await;
    rp.client_id = EXEMPT_CLIENT;
    rp
}

/// DEF-046 R-2: the exempt client exchanges its code with no DPoP proof and gets the ID token
/// and a `Bearer` access token without `cnf`, and no refresh token; the plain public client is
/// still refused without a proof.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn exempt_client_exchanges_code_without_dpop() {
    let (s, _dir) = server_with_exempt().await;
    let person = s.client(Some("s1"));
    sign_up(&person, "exempt-person").await;
    let rp = exempt_rp(&s).await;
    let v = verifier(11);
    let code = rp.authorize(&person, &v, "n").await;
    let res = rp.exchange_with(&code, &v, None).await;
    let id_token = id_token_of(&res);
    let body = res.json();
    assert_eq!(body["token_type"], "Bearer", "{body}");
    assert!(body.get("refresh_token").is_none(), "{body}");
    let id = jwt_claims(&id_token);
    assert_eq!(id["sub"], "exempt-person");
    assert_eq!(id["aud"], EXEMPT_CLIENT);
    assert_eq!(id["nonce"], "n");
    let at = jwt_claims(body["access_token"].as_str().expect("access_token"));
    assert!(at.get("cnf").is_none(), "{at}");
    assert_eq!(at["client_id"], EXEMPT_CLIENT);

    let spa = OidcTestClient::new(s.addr, RpKind::Public).await;
    let v = verifier(12);
    let code = spa.authorize(&person, &v, "n").await;
    let res = spa.exchange_with(&code, &v, None).await;
    assert_eq!(res.status, 400, "{}", res.body);
    assert_eq!(res.json()["error"], "invalid_dpop_proof");
}

/// DEF-046 R-3: the exempt client's unbound access token is refused at userinfo, as `Bearer`
/// and as `DPoP` with a proof.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn exempt_client_access_token_refused_at_userinfo() {
    let (s, _dir) = server_with_exempt().await;
    let person = s.client(Some("s1"));
    sign_up(&person, "unbound-person").await;
    let rp = exempt_rp(&s).await;
    let v = verifier(13);
    let code = rp.authorize(&person, &v, "n").await;
    let res = rp.exchange_with(&code, &v, None).await;
    assert_eq!(res.status, 200, "{}", res.body);
    let at = res.json()["access_token"].as_str().unwrap().to_owned();
    let ep = rp.userinfo_endpoint();

    let res = rp.call(&ep, &format!("Bearer {at}"), None).await;
    assert_eq!(res.status, 401, "bearer: {}", res.body);
    let proof = rp.proof("GET", &ep, Some(&at), None, now_of(&s));
    let res = rp.call(&ep, &format!("DPoP {at}"), Some(&proof)).await;
    assert_eq!(res.status, 401, "dpop: {}", res.body);
}

/// DEF-046 R-5: an exempt client that sends a proof gets a `DPoP` access token bound to it
/// (`cnf.jkt`), which userinfo accepts with a proof by that key.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn exempt_client_with_proof_is_bound() {
    let (s, _dir) = server_with_exempt().await;
    let person = s.client(Some("s1"));
    sign_up(&person, "bound-person").await;
    let rp = exempt_rp(&s).await;
    let v = verifier(14);
    let code = rp.authorize(&person, &v, "n").await;
    let res = rp.exchange(&code, &v, now_of(&s)).await;
    assert_eq!(res.status, 200, "{}", res.body);
    let body = res.json();
    assert_eq!(body["token_type"], "DPoP", "{body}");
    let at = body["access_token"].as_str().unwrap().to_owned();
    let jkt = jwt_claims(&at)["cnf"]["jkt"].clone();
    assert!(jkt.is_string(), "{body}");
    let ep = rp.userinfo_endpoint();
    let proof = rp.proof("GET", &ep, Some(&at), None, now_of(&s));
    let res = rp.call(&ep, &format!("DPoP {at}"), Some(&proof)).await;
    assert_eq!(res.status, 200, "{}", res.body);
    assert_eq!(res.json()["sub"], "bound-person");
}

/// DEF-046 R-5: an exempt client's code bound with `dpop_jkt` is redeemed only with a proof by
/// that key: without a proof, or with another key's, it is `invalid_grant`.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn exempt_client_code_bound_to_dpop_jkt_needs_proof() {
    let (s, _dir) = server_with_exempt().await;
    let person = s.client(Some("s1"));
    sign_up(&person, "jkt-person").await;
    let rp = exempt_rp(&s).await;
    let jkt = "0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I";

    let v = verifier(15);
    let code = rp
        .authorize_with(&person, &v, "n", &[("dpop_jkt", jkt)])
        .await;
    let res = rp.exchange_with(&code, &v, None).await;
    assert_eq!(res.status, 400, "{}", res.body);
    assert_eq!(res.json()["error"], "invalid_grant");
    assert_eq!(
        res.json()["error_description"],
        "the code is bound to another DPoP key"
    );

    let v = verifier(16);
    let code = rp
        .authorize_with(&person, &v, "n", &[("dpop_jkt", jkt)])
        .await;
    let res = rp.exchange(&code, &v, now_of(&s)).await;
    assert_eq!(res.status, 400, "{}", res.body);
    assert_eq!(res.json()["error"], "invalid_grant");
}
