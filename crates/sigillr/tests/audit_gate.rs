//! FTR-001, Q-6: while the audit sink cannot take events, audited actions on the certificate
//! host are refused 503 `audit_unavailable` and nothing is committed; logins and the public
//! lookups (REST and gRPC) keep answering; once the sink accepts again, actions go through.
//! The sink is a test sink behind `StartOptions::audit`. Needs PostgreSQL: `make test-pg`.

mod support;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use rustls::{ClientConfig, RootCertStore};
use serde_json::json;
use sigillr_model::{AuditEvent, AuditSink};
use support::client::PUBLIC_HOST;
use support::{Options, TestCa, TestServer};

/// A sink whose `accepting` the test sets.
struct Switch(AtomicBool);

impl AuditSink for Switch {
    fn emit(&self, _: AuditEvent) {}
    fn accepting(&self) -> bool {
        self.0.load(Ordering::SeqCst)
    }
}

/// An HTTP/2 client of the public host with no certificate (gRPC needs HTTP/2).
fn anonymous(server: &TestServer) -> reqwest::Client {
    let mut roots = RootCertStore::empty();
    roots.add(TestCa::root()).expect("root");
    let mut tls = ClientConfig::builder_with_provider(sigillr_pki::provider::provider())
        .with_safe_default_protocol_versions()
        .expect("protocol versions")
        .with_root_certificates(roots)
        .with_no_client_auth();
    tls.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    reqwest::Client::builder()
        .use_preconfigured_tls(tls)
        .resolve(PUBLIC_HOST, server.addr)
        .build()
        .expect("client")
}

/// The gRPC `GetIdentity` of `user_id` (protobuf field 1), framed: status, `grpc-status`
/// (absent on success until the trailers) and the body length.
async fn grpc_get_identity(
    c: &reqwest::Client,
    server: &TestServer,
    user_id: &str,
) -> (u16, Option<String>, usize) {
    let mut msg = vec![0x0a, u8::try_from(user_id.len()).expect("short id")];
    msg.extend_from_slice(user_id.as_bytes());
    let mut frame = vec![0u8];
    frame.extend_from_slice(&u32::try_from(msg.len()).expect("len").to_be_bytes());
    frame.extend_from_slice(&msg);
    let res = c
        .post(format!(
            "https://{PUBLIC_HOST}:{}/sigillr.lookup.v1.Lookup/GetIdentity",
            server.addr.port()
        ))
        .header("content-type", "application/grpc")
        .header("te", "trailers")
        .body(frame)
        .send()
        .await
        .expect("gRPC request");
    let status = res.status().as_u16();
    let grpc = res
        .headers()
        .get("grpc-status")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let body = res.bytes().await.expect("body");
    (status, grpc, body.len())
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn audited_actions_refused_while_audit_unavailable() {
    let sink = Arc::new(Switch(AtomicBool::new(true)));
    let server = TestServer::start_with(Options {
        audit: Some(sink.clone()),
        ..Options::default()
    })
    .await;
    let s1 = server.client(Some("s1"));
    let res = s1
        .post_json("/signup", support::with_ack(json!({"user_id": "alice-1"})))
        .await;
    assert_eq!(res.status, 201, "{}", res.body);

    // The spool is short of room: sign-up is refused before any handler, nothing committed.
    sink.0.store(false, Ordering::SeqCst);
    let head = server.head();
    let s2 = server.client(Some("s2"));
    let res = s2
        .post_json("/signup", support::with_ack(json!({"user_id": "bob-2"})))
        .await;
    assert_eq!(res.status, 503, "{}", res.body);
    assert_eq!(res.error(), "audit_unavailable");
    assert_eq!(res.retry_after.as_deref(), Some("60"));
    assert_eq!(server.head(), head, "nothing is committed");

    // A login (GET with the certificate) still answers.
    let me = s1.get("/me").await;
    assert_eq!(me.status, 200, "{}", me.body);
    assert!(me.body.contains("alice-1"), "{}", me.body);

    // The public lookups still answer: REST and gRPC (POST).
    let c = anonymous(&server);
    let rest = c
        .get(format!(
            "https://{PUBLIC_HOST}:{}/v1/identities/alice-1",
            server.addr.port()
        ))
        .send()
        .await
        .expect("REST lookup");
    assert_eq!(rest.status().as_u16(), 200);
    let (status, grpc, len) = grpc_get_identity(&c, &server, "alice-1").await;
    assert_eq!(status, 200);
    assert!(
        grpc.is_none() || grpc.as_deref() == Some("0"),
        "gRPC status {grpc:?}"
    );
    assert!(len > 5, "a framed answer");

    // The spool drained: sign-up goes through.
    sink.0.store(true, Ordering::SeqCst);
    let res = s2
        .post_json("/signup", support::with_ack(json!({"user_id": "bob-2"})))
        .await;
    assert_eq!(res.status, 201, "{}", res.body);
    assert_ne!(server.head(), head);
}

/// FTR-011: the renew POST is an audited action. While the sink is not accepting it is refused
/// 503 `audit_unavailable` and nothing is committed; the renew page (a GET) still answers; once
/// the sink accepts again the renewal goes through.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn renew_page_is_refused_while_audit_unavailable() {
    let sink = Arc::new(Switch(AtomicBool::new(true)));
    let server = TestServer::start_with(Options {
        audit: Some(sink.clone()),
        ..Options::default()
    })
    .await;
    let s1 = server.client(Some("s1"));
    let res = s1
        .post_json("/signup", support::with_ack(json!({"user_id": "alice-1"})))
        .await;
    assert_eq!(res.status, 201, "{}", res.body);

    // s1_remade: s1's key, self-signed again with a later end.
    let remade = server.client(Some("s1_remade"));
    let body = json!({ "fingerprint": TestCa::fingerprint("s1").to_string() });
    sink.0.store(false, Ordering::SeqCst);
    let head = server.head();
    let page = remade.get("/keys/renew").await;
    assert_eq!(page.status, 200, "{}", page.body);
    let res = remade.post_json("/keys/renew", body.clone()).await;
    assert_eq!(res.status, 503, "{}", res.body);
    assert_eq!(res.error(), "audit_unavailable");
    assert_eq!(server.head(), head, "nothing is committed");

    sink.0.store(true, Ordering::SeqCst);
    let res = remade.post_json("/keys/renew", body).await;
    assert_eq!(res.status, 200, "{}", res.body);
    assert!(res.json()["commit"].is_string(), "{}", res.body);
    assert_ne!(server.head(), head);
}
