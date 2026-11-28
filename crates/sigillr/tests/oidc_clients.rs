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
    let provider = sigillr::serve::oidc_provider(&server.service).expect("provider");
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
