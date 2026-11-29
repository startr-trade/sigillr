//! FEAT-018 R-2: a registered client is recorded as confidential or public and gets its client
//! id, from the operator's clients file and through Dynamic Client Registration. Over the real
//! listener and the binary's service. Needs PostgreSQL: `make test-pg`.

mod support;

use serde_json::json;
use sigillr_oidc::{ClientId, ClientType, Jwk, JwkSet, new_initial_token};
use sigillr_pki::crypto::PrivateKey;
use support::{Options, TestServer};

/// A fresh P-256 public key as a JWK set.
fn p256_jwks() -> serde_json::Value {
    let key = PrivateKey::generate_p256().expect("P-256 key");
    let jwk = Jwk::from_public(
        &key.public_key().expect("public key"),
        sigillr_oidc::Alg::ES256,
    );
    serde_json::to_value(JwkSet { keys: vec![jwk] }).expect("JWK set")
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn client_registration_records_type() {
    let dir = tempfile::tempdir().expect("temp dir");
    let file = dir.path().join("clients.yaml");
    let jwks = p256_jwks();
    let yaml = format!(
        "clients:\n\
         \x20 - client_id: koshr\n\
         \x20   client_name: Koshr\n\
         \x20   client_type: confidential\n\
         \x20   token_endpoint_auth_method: self_signed_tls_client_auth\n\
         \x20   redirect_uris: [https://koshr.example/oidc/callback]\n\
         \x20   jwks: {jwks}\n\
         \x20   grant_types: [authorization_code, refresh_token]\n\
         \x20   allowed_resources: [https://koshr.example]\n\
         \x20 - client_id: cli\n\
         \x20   client_name: Command line\n\
         \x20   client_type: public\n\
         \x20   token_endpoint_auth_method: none\n\
         \x20   redirect_uris: [http://127.0.0.1/callback]\n"
    );
    std::fs::write(&file, yaml).expect("clients file");
    let (token, hash) = new_initial_token();
    let server = TestServer::start_with_env(
        Options::default(),
        &[
            ("SIGILLR_CLIENTS_FILE", file.to_str().expect("utf-8")),
            ("SIGILLR_DCR_INITIAL_TOKEN_HASHES", &hash),
        ],
    )
    .await;

    // (a) The clients file: one confidential, one public client.
    let (person, client) = sigillr::serve::trust_sets(&server.service).expect("trust sets");
    let provider =
        sigillr::serve::oidc_provider(&server.service, &person, &client).expect("provider");
    let koshr = provider
        .clients
        .get(&ClientId("koshr".into()))
        .await
        .expect("get")
        .expect("koshr registered");
    assert_eq!(koshr.client_type, ClientType::Confidential);
    let cli = provider
        .clients
        .get(&ClientId("cli".into()))
        .await
        .expect("get")
        .expect("cli registered");
    assert_eq!(cli.client_type, ClientType::Public);

    let client = server.public();

    // (b) DCR with a valid initial token: `none` is public, `private_key_jwt` confidential.
    let res = client
        .post_json(
            "/oauth2/register",
            Some(&token),
            json!({
                "client_name": "Browser app",
                "token_endpoint_auth_method": "none",
                "redirect_uris": ["https://app.example/cb"],
                "logo_uri": "https://app.example/logo.png",
            }),
        )
        .await;
    assert_eq!(res.status, 201, "{}", res.body);
    let body = res.json();
    let id = body["client_id"].as_str().expect("client_id").to_owned();
    assert!(id.starts_with("dcr_"), "{id}");
    assert!(body["client_id_issued_at"].is_i64(), "{body}");
    assert!(body.get("client_secret").is_none(), "{body}");
    assert!(
        body.get("logo_uri").is_none(),
        "unknown members dropped: {body}"
    );
    let row = server
        .service
        .private
        .oidc_clients()
        .get(&id)
        .await
        .expect("read")
        .expect("stored");
    assert_eq!(row.client_type, "public");
    assert_eq!(row.initial_token_id, &hash[..8]);
    let stored = provider
        .clients
        .get(&ClientId(id))
        .await
        .expect("get")
        .expect("DCR client found");
    assert_eq!(stored.client_type, ClientType::Public);

    let res = client
        .post_json(
            "/oauth2/register",
            Some(&token),
            json!({
                "client_name": "Backend",
                "token_endpoint_auth_method": "private_key_jwt",
                "redirect_uris": ["https://backend.example/cb"],
                "jwks": p256_jwks(),
            }),
        )
        .await;
    assert_eq!(res.status, 201, "{}", res.body);
    let id = res.json()["client_id"]
        .as_str()
        .expect("client_id")
        .to_owned();
    let row = server
        .service
        .private
        .oidc_clients()
        .get(&id)
        .await
        .expect("read")
        .expect("stored");
    assert_eq!(row.client_type, "confidential");

    // (c) A shared secret, a wildcard redirect, and no token are refused.
    let res = client
        .post_json(
            "/oauth2/register",
            Some(&token),
            json!({
                "client_name": "Secret",
                "token_endpoint_auth_method": "client_secret_basic",
                "redirect_uris": ["https://secret.example/cb"],
            }),
        )
        .await;
    assert_eq!(res.status, 400, "{}", res.body);
    assert_eq!(res.json()["error"], "invalid_client_metadata");

    let res = client
        .post_json(
            "/oauth2/register",
            Some(&token),
            json!({
                "client_name": "Wild",
                "token_endpoint_auth_method": "none",
                "redirect_uris": ["https://*.example/cb"],
            }),
        )
        .await;
    assert_eq!(res.status, 400, "{}", res.body);
    assert_eq!(res.json()["error"], "invalid_redirect_uri");

    let res = client
        .post_json(
            "/oauth2/register",
            None,
            json!({
                "client_name": "No token",
                "token_endpoint_auth_method": "none",
                "redirect_uris": ["https://app.example/cb"],
            }),
        )
        .await;
    assert_eq!(res.status, 401, "{}", res.body);
    assert_eq!(
        res.header("www-authenticate"),
        Some("Bearer error=\"invalid_token\"")
    );
}

/// FTR-012 (decision of 2026-11-28): `tls_client_auth` trusts only the operator's issuers. A
/// client registered with `pub_client`'s subject DN is refused `invalid_client` when it presents
/// `pub_client`, although the public roots are on and the same chain logs a person in.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn tls_client_auth_ignores_public_roots() {
    use support::TestCa;
    use support::oidc::{CONFIDENTIAL_CLIENT, OidcTestClient, REDIRECT, RpKind};

    let dn = sigillr_pki::subject_dn(TestCa::leaf("pub_client").as_ref()).expect("DN");
    let dir = tempfile::tempdir().expect("temp dir");
    let file = dir.path().join("clients.yaml");
    let yaml = format!(
        "clients:\n\
         \x20 - client_id: {CONFIDENTIAL_CLIENT}\n\
         \x20   client_name: Server app\n\
         \x20   client_type: confidential\n\
         \x20   token_endpoint_auth_method: tls_client_auth\n\
         \x20   tls_client_auth_subject_dn: {}\n\
         \x20   redirect_uris: [{REDIRECT}]\n",
        serde_json::Value::String(dn.clone())
    );
    std::fs::write(&file, yaml).expect("clients file");
    let server = TestServer::start_with_env(
        Options {
            accepted_issuers: Some(TestCa::root_path()),
            public_roots_file: Some(TestCa::pub_root_path()),
            ..Options::default()
        },
        &[("SIGILLR_CLIENTS_FILE", file.to_str().expect("utf-8"))],
    )
    .await;

    // The provider's two sets: the login set holds the public root, the client set does not.
    let (person, client) = sigillr::serve::trust_sets(&server.service).expect("trust sets");
    let provider =
        sigillr::serve::oidc_provider(&server.service, &person, &client).expect("provider");
    let chain = TestCa::presented("pub_client");
    let now = server.service.clock.now();
    assert!(provider.person_trust.verify(&chain, now).is_ok());
    assert_eq!(
        provider.client_trust.verify(&chain, now).err(),
        Some(sigillr_pki::TrustError::NotAccepted)
    );

    // Over the wire: the token endpoint refuses the client before it looks at the code.
    let rp = OidcTestClient::new(server.addr, RpKind::Confidential("pub_client")).await;
    let res = rp
        .exchange("not-a-code", &support::oidc::verifier(1), 0)
        .await;
    assert_eq!(res.json()["error"], "invalid_client", "{}", res.body);
}
