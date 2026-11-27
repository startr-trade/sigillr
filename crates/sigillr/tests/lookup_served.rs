//! FEAT-021 T9: the lookup API on the running server's public host, reached with no client
//! certificate. Needs PostgreSQL: `make test-pg`.

mod support;

use rustls::{ClientConfig, RootCertStore};
use serde_json::{Value, json};
use support::client::PUBLIC_HOST;
use support::{TestCa, TestServer};

/// A client of the public host that presents no certificate.
fn anonymous(server: &TestServer) -> reqwest::Client {
    let mut roots = RootCertStore::empty();
    roots.add(TestCa::root()).expect("root");
    let tls = ClientConfig::builder_with_provider(sigillr_pki::provider::provider())
        .with_safe_default_protocol_versions()
        .expect("protocol versions")
        .with_root_certificates(roots)
        .with_no_client_auth();
    reqwest::Client::builder()
        .use_preconfigured_tls(tls)
        .resolve(PUBLIC_HOST, server.addr)
        .build()
        .expect("client")
}

async fn get(c: &reqwest::Client, server: &TestServer, path: &str) -> (u16, String) {
    let res = c
        .get(format!(
            "https://{PUBLIC_HOST}:{}{path}",
            server.addr.port()
        ))
        .send()
        .await
        .expect("request");
    let status = res.status().as_u16();
    (status, res.text().await.expect("body"))
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn served_lookup_finds_registered_key() {
    let server = TestServer::start().await;
    let res = server
        .client(Some("s1"))
        .post_json("/signup", support::with_ack(json!({"user_id": "alice-1"})))
        .await;
    assert_eq!(res.status, 201, "{}", res.body);

    let c = anonymous(&server);
    let fp = TestCa::fingerprint("s1");

    let (status, body) = get(&c, &server, &format!("/v1/keys/{fp}")).await;
    assert_eq!(status, 200, "{body}");
    let key: Value = serde_json::from_str(&body).expect("json");
    assert_eq!(key["user_id"], "alice-1", "{body}");
    assert_eq!(key["status"], "active", "{body}");
    assert_eq!(key["registry_commit"], server.head().to_string(), "{body}");

    let (status, body) = get(&c, &server, "/v1/identities/alice-1").await;
    assert_eq!(status, 200, "{body}");
    let id: Value = serde_json::from_str(&body).expect("json");
    assert_eq!(id["identity"]["user_id"], "alice-1", "{body}");
    assert!(body.contains("active"), "{body}");
    assert_eq!(id["registry_commit"], server.head().to_string(), "{body}");

    let (status, body) = get(&c, &server, "/readyz").await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(get(&c, &server, "/healthz").await.0, 200);

    // not on the certificate host
    let on_cert = server
        .client(Some("s1"))
        .get_json(&format!("/v1/keys/{fp}"))
        .await;
    assert_ne!(on_cert.status, 200, "{}", on_cert.body);
}

/// T10 over the running server: a CA-issued key shows its CA status in the lookup answer, `good`
/// while the OCSP answer recorded at registration is fresh and `unknown` once it is not and the
/// fixtures give no new one.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn served_lookup_reports_ca_status() {
    let server = TestServer::start_with(support::Options {
        accepted_issuers: Some(TestCa::root_path()),
        start: Some(TestCa::epoch() + time::Duration::minutes(1)),
        ..support::Options::default()
    })
    .await;
    TestCa::serve_all(&server.fetch);
    let fp = TestCa::fingerprint("ca_good");
    let res = server
        .client(Some("ca_good"))
        .post_json("/signup", support::with_ack(json!({"user_id": "erika-ca"})))
        .await;
    assert_eq!(res.status, 201, "{}", res.body);
    // The sign-up check ran before the key had its revocation inputs, so it left no `ca_status`
    // row (the login item stores the inputs at sign-up; here they are stored by hand); the next
    // login's check writes it.
    let checked = TestCa::checked("ca_good", server.service.clock.now());
    let issuer = checked.issuer.expect("CA-issued");
    let user = sigillr_model::UserId::from_registry("erika-ca").expect("user id");
    sigillr_account::record_revocation_inputs(
        &server.service.account,
        &user,
        &checked.cert,
        &issuer,
    )
    .await
    .expect("inputs stored");
    server.clock.advance(time::Duration::minutes(61));
    let me = server.client(Some("ca_good")).get("/me").await;
    assert_eq!(me.status, 200, "{}", me.body);
    let c = anonymous(&server);
    let (status, body) = get(&c, &server, &format!("/v1/keys/{fp}")).await;
    assert_eq!(status, 200, "{body}");
    let key: Value = serde_json::from_str(&body).expect("json");
    assert_eq!(key["ca_status"], "good", "{body}");

    // Past every cached answer's freshness, with nothing new to fetch.
    server.clock.advance(time::Duration::minutes(61));
    let (status, body) = get(&c, &server, &format!("/v1/keys/{fp}")).await;
    assert_eq!(status, 200, "{body}");
    let key: Value = serde_json::from_str(&body).expect("json");
    assert_eq!(key["ca_status"], "unknown", "{body}");
}
