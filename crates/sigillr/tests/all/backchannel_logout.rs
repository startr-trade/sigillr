//! FEAT-028: OpenID Connect Back-Channel Logout, over the binary's service and its scheduler
//! (the job `logout-dispatch` runs every second), with a local receiver on 127.0.0.1
//! (`SIGILLR_LOGOUT_ALLOW_PRIVATE_TARGETS=true`). Needs PostgreSQL: `make test-pg`.

mod support;

use std::sync::{Arc, Mutex};
use std::time::Duration as StdDuration;

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use sigillr_model::{Clock as _, Fingerprint, MemoryAuditSink, Subject, UserId};
use sigillr_oidc::logout::{LOGOUT_FAILED, LOGOUT_SENT};
use sigillr_oidc::logout_token::{BACKCHANNEL_LOGOUT_EVENT, LOGOUT_TYP};
use sigillr_oidc::{Alg, JwkSet, verify_compact};
use sigillr_private::{NewGrant, RevokeReason};
use sigillr_testkit::keys::{Alg as KeyAlg, random_spki};
use support::{Options, TestServer};
use time::Duration;

/// One POST the receiver got.
#[derive(Debug, Clone)]
struct Received {
    content_type: String,
    cache_control: String,
    body: String,
}

/// A back-channel logout receiver answering every POST with `status`.
#[derive(Clone)]
struct Receiver {
    got: Arc<Mutex<Vec<Received>>>,
    status: Arc<Mutex<u16>>,
    /// When set, each answer waits for a permit the test gives with `release`.
    gate: Option<Arc<tokio::sync::Semaphore>>,
    port: u16,
}

impl Receiver {
    async fn start(status: u16) -> Receiver {
        Receiver::start_with(status, None).await
    }

    /// Like `start`, but each POST is recorded and then held until the test calls `release`:
    /// the test, not a sleep, decides when the dispatcher gets its answer.
    async fn start_gated(status: u16) -> Receiver {
        Receiver::start_with(status, Some(Arc::new(tokio::sync::Semaphore::new(0)))).await
    }

    /// Lets one held answer go.
    fn release(&self) {
        self.gate.as_ref().expect("a gated receiver").add_permits(1);
    }

    async fn start_with(status: u16, gate: Option<Arc<tokio::sync::Semaphore>>) -> Receiver {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let r = Receiver {
            got: Arc::default(),
            status: Arc::new(Mutex::new(status)),
            gate,
            port: listener.local_addr().expect("addr").port(),
        };
        async fn logout(State(r): State<Receiver>, headers: HeaderMap, body: String) -> StatusCode {
            let h = |n: &str| {
                headers
                    .get(n)
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .to_owned()
            };
            r.got.lock().unwrap().push(Received {
                content_type: h("content-type"),
                cache_control: h("cache-control"),
                body,
            });
            if let Some(gate) = &r.gate {
                gate.acquire().await.expect("the gate stays open").forget();
            }
            StatusCode::from_u16(*r.status.lock().unwrap()).unwrap()
        }
        let app = axum::Router::new()
            .route("/logout", axum::routing::post(logout))
            .with_state(r.clone());
        tokio::spawn(async move {
            axum::serve(listener, app).await.expect("receiver");
        });
        r
    }

    fn uri(&self) -> String {
        format!("http://127.0.0.1:{}/logout", self.port)
    }

    fn got(&self) -> Vec<Received> {
        self.got.lock().unwrap().clone()
    }
}

/// A clients file: each `(client_id, Some(uri))` registers that back-channel logout URI.
fn clients_file(clients: &[(&str, Option<String>)]) -> (tempfile::TempDir, String) {
    let dir = tempfile::tempdir().expect("temp dir");
    let file = dir.path().join("clients.yaml");
    let mut yaml = String::from("clients:\n");
    for (id, uri) in clients {
        yaml.push_str(&format!(
            "  - client_id: {id}\n    client_name: RP {id}\n    token_endpoint_auth_method: none\n    redirect_uris: [https://{id}.example/cb]\n"
        ));
        if let Some(u) = uri {
            yaml.push_str(&format!("    backchannel_logout_uri: {u}\n"));
        }
    }
    std::fs::write(&file, yaml).expect("clients file");
    let path = file.to_str().expect("utf-8").to_owned();
    (dir, path)
}

async fn server(
    clients: &[(&str, Option<String>)],
    audit: Arc<MemoryAuditSink>,
) -> (TestServer, tempfile::TempDir) {
    let (dir, path) = clients_file(clients);
    let s = TestServer::start_with_env(
        Options {
            audit: Some(audit),
            ..Options::default()
        },
        &[
            ("SIGILLR_CLIENTS_FILE", path.as_str()),
            ("SIGILLR_LOGOUT_ALLOW_PRIVATE_TARGETS", "true"),
        ],
    )
    .await;
    (s, dir)
}

fn user(id: &str) -> UserId {
    UserId::from_registry(id).expect("user id")
}

fn key() -> Fingerprint {
    Fingerprint::of_spki(&random_spki(KeyAlg::P256))
}

/// Creates a live grant of `who` to `client`, logged in with `login_key`.
async fn grant(s: &TestServer, who: &UserId, client: &str, login_key: &Fingerprint) {
    let now = s.clock.now();
    s.service
        .private
        .grants()
        .create(
            NewGrant {
                user_id: who.clone(),
                client_id: client.to_owned(),
                scopes: vec!["openid".to_owned()],
                login_key: *login_key,
                expires_at: now + Duration::days(30),
                resource: None,
            },
            now,
        )
        .await
        .expect("grant");
}

/// Waits (at most 20 s) until `f` holds.
async fn eventually(what: &str, mut f: impl FnMut() -> bool) {
    for _ in 0..200 {
        if f() {
            return;
        }
        tokio::time::sleep(StdDuration::from_millis(100)).await;
    }
    panic!("timed out waiting until {what}");
}

/// Waits (at most 20 s) until `who`'s single pending logout row shows `attempts` attempts: the
/// outcome of the last one is recorded, and with it the time of the next.
async fn settled(s: &TestServer, who: &UserId, attempts: usize) {
    let want = vec![i32::try_from(attempts).expect("a small count")];
    let mut last = Vec::new();
    for _ in 0..400 {
        last = s
            .service
            .private
            .logout_outbox()
            .attempts_for_user(who)
            .await
            .expect("attempts");
        if last == want {
            return;
        }
        tokio::time::sleep(StdDuration::from_millis(50)).await;
    }
    panic!("timed out waiting until {attempts} attempts are recorded; the rows show {last:?}");
}

/// The published key set.
async fn jwks(s: &TestServer) -> JwkSet {
    let res = s.public().get_json("/oauth2/jwks.json").await;
    assert_eq!(res.status, 200, "{}", res.body);
    serde_json::from_str(&res.body).expect("a JWK set")
}

/// Checks one POST: the form, the headers, and a token that verifies against the JWKS with
/// `typ logout+jwt`, carrying `iss`, `sub` = `who`, `aud` = `client`, `events`, and no
/// `nonce`. Returns the claims.
fn check_post(
    r: &Received,
    keys: &JwkSet,
    issuer: &str,
    who: &UserId,
    client: &str,
) -> serde_json::Value {
    assert_eq!(r.content_type, "application/x-www-form-urlencoded");
    assert_eq!(r.cache_control, "no-store");
    let token = r
        .body
        .strip_prefix("logout_token=")
        .unwrap_or_else(|| panic!("not a logout_token form: {}", r.body));
    let (header, claims) = verify_compact(token, keys, &[Alg::ES256, Alg::RS256], Some(LOGOUT_TYP))
        .expect("the logout token verifies against the JWKS");
    assert_eq!(header.typ.as_deref(), Some(LOGOUT_TYP));
    assert_eq!(claims["iss"], issuer);
    assert_eq!(claims["sub"], who.as_str());
    assert_eq!(claims["aud"], client);
    assert_eq!(
        claims["events"],
        serde_json::json!({ BACKCHANNEL_LOGOUT_EVENT: {} })
    );
    assert!(claims.get("nonce").is_none() && claims.get("sid").is_none());
    claims
}

fn issuer(s: &TestServer) -> String {
    s.service
        .config
        .public_origin
        .origin()
        .ascii_serialization()
}

/// R-1: the user revokes an authorisation; the client's receiver gets one POST whose logout
/// token verifies; a client without a URI gets nothing.
#[tokio::test]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn revoked_authorisation_sends_logout_token() {
    let rx = Receiver::start(200).await;
    let audit = Arc::new(MemoryAuditSink::new());
    let (s, _dir) = server(
        &[("rp-a", Some(rx.uri())), ("rp-quiet", None)],
        Arc::clone(&audit),
    )
    .await;
    let alice = user("logout-alice");
    let fp = key();
    grant(&s, &alice, "rp-a", &fp).await;
    grant(&s, &alice, "rp-quiet", &fp).await;
    let grants = s
        .service
        .private
        .grants()
        .list_for_user(&alice)
        .await
        .expect("list");
    assert_eq!(grants.len(), 2);
    for g in &grants {
        assert!(
            s.service
                .private
                .grants()
                .revoke(g.id, RevokeReason::User, s.clock.now())
                .await
                .expect("revoke")
        );
    }

    eventually("the receiver got the logout", || rx.got().len() == 1).await;
    eventually("both rows are settled", || {
        audit.events().iter().any(|e| e.kind == LOGOUT_SENT)
    })
    .await;
    let out = s.service.private.logout_outbox();
    for _ in 0..50 {
        if out.pending_for_user(&alice).await.expect("pending") == 0 {
            break;
        }
        tokio::time::sleep(StdDuration::from_millis(100)).await;
    }
    assert_eq!(out.pending_for_user(&alice).await.expect("pending"), 0);
    tokio::time::sleep(StdDuration::from_millis(1500)).await;
    let got = rx.got();
    assert_eq!(
        got.len(),
        1,
        "one POST, and none for the client without a URI"
    );
    let keys = jwks(&s).await;
    check_post(&got[0], &keys, &issuer(&s), &alice, "rp-a");
    let sent: Vec<_> = audit
        .events()
        .into_iter()
        .filter(|e| e.kind == LOGOUT_SENT)
        .collect();
    assert_eq!(sent.len(), 1);
    assert!(sent[0].subjects.contains(&Subject::Client("rp-a".into())));
}

/// R-2: two clients hold grants made with one certificate; revoking that key (as a CA
/// revocation does) sends one token to each; a grant made with another key sends nothing.
#[tokio::test]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn revoked_cert_sends_logout_for_its_grants() {
    let rx_a = Receiver::start(204).await;
    let rx_b = Receiver::start(200).await;
    let rx_other = Receiver::start(200).await;
    let audit = Arc::new(MemoryAuditSink::new());
    let (s, _dir) = server(
        &[
            ("rp-a", Some(rx_a.uri())),
            ("rp-b", Some(rx_b.uri())),
            ("rp-other", Some(rx_other.uri())),
        ],
        Arc::clone(&audit),
    )
    .await;
    let bob = user("logout-bob");
    let (cert, other_key) = (key(), key());
    grant(&s, &bob, "rp-a", &cert).await;
    grant(&s, &bob, "rp-b", &cert).await;
    grant(&s, &bob, "rp-other", &other_key).await;

    let ended = s
        .service
        .private
        .grants()
        .revoke_for_key(&cert, RevokeReason::CaRevoked, s.clock.now())
        .await
        .expect("revoke for key");
    assert_eq!(ended.len(), 2);

    eventually("both receivers got a logout", || {
        rx_a.got().len() == 1 && rx_b.got().len() == 1
    })
    .await;
    tokio::time::sleep(StdDuration::from_millis(1500)).await;
    let keys = jwks(&s).await;
    let iss = issuer(&s);
    let a = check_post(&rx_a.got()[0], &keys, &iss, &bob, "rp-a");
    let b = check_post(&rx_b.got()[0], &keys, &iss, &bob, "rp-b");
    assert_ne!(a["jti"], b["jti"], "each token has its own jti");
    assert_eq!(rx_a.got().len(), 1);
    assert_eq!(rx_b.got().len(), 1);
    assert!(
        rx_other.got().is_empty(),
        "the grant made with another key is untouched"
    );
}

/// DEF-034 R-3: a failed attempt's retry is due one backoff wait after its outcome is recorded,
/// not after the POST was sent. The receiver holds its answer while the clock moves 8 s; the
/// retry is then due 10 s after the moved clock.
#[tokio::test]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn logout_retry_is_due_one_wait_after_the_outcome_is_recorded() {
    let rx = Receiver::start_gated(503).await;
    let audit = Arc::new(MemoryAuditSink::new());
    let (s, _dir) = server(&[("rp-held", Some(rx.uri()))], Arc::clone(&audit)).await;
    let dora = user("logout-dora");
    grant(&s, &dora, "rp-held", &key()).await;
    let ended = s
        .service
        .private
        .grants()
        .revoke_for_user(&dora, RevokeReason::KeyRevoked, s.clock.now())
        .await
        .expect("revoke");
    assert_eq!(ended.len(), 1);

    eventually("the first attempt", || rx.got().len() == 1).await;
    s.clock.advance(Duration::seconds(8));
    rx.release();
    settled(&s, &dora, 1).await;
    s.clock.advance(Duration::seconds(3));
    tokio::time::sleep(StdDuration::from_millis(1500)).await;
    assert_eq!(rx.got().len(), 1, "the retry is still 7 s away");
    s.clock.advance(Duration::seconds(8));
    eventually("the retry", || rx.got().len() == 2).await;
    rx.release();
}

/// R-1 support: a receiver that keeps failing is retried after each backoff wait (10 s, 60 s,
/// 300 s, 1800 s, 7200 s), six attempts in all, then given up with `logout.failed`; each
/// attempt carries a fresh token.
#[tokio::test]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn logout_retries_then_fails() {
    let rx = Receiver::start_gated(503).await;
    let audit = Arc::new(MemoryAuditSink::new());
    let (s, _dir) = server(&[("rp-down", Some(rx.uri()))], Arc::clone(&audit)).await;
    let carol = user("logout-carol");
    grant(&s, &carol, "rp-down", &key()).await;
    let ended = s
        .service
        .private
        .grants()
        .revoke_for_user(&carol, RevokeReason::KeyRevoked, s.clock.now())
        .await
        .expect("revoke");
    assert_eq!(ended.len(), 1);

    eventually("the first attempt", || rx.got().len() == 1).await;
    let waits = sigillr_oidc::logout::DEFAULT_BACKOFF_SECS;
    for (i, wait) in waits.iter().enumerate() {
        // The attempt's outcome is recorded before the clock moves: the retry is due one wait
        // after it.
        rx.release();
        settled(&s, &carol, i + 1).await;
        // Not before the wait is over.
        s.clock
            .advance(Duration::seconds(i64::try_from(*wait).unwrap() - 2));
        tokio::time::sleep(StdDuration::from_millis(1500)).await;
        assert_eq!(
            rx.got().len(),
            i + 1,
            "no retry before the {wait} s wait ends"
        );
        s.clock.advance(Duration::seconds(3));
        eventually("the next attempt", || rx.got().len() == i + 2).await;
    }
    rx.release();
    eventually("the row is given up", || {
        audit.events().iter().any(|e| e.kind == LOGOUT_FAILED)
    })
    .await;
    assert_eq!(
        s.service
            .private
            .logout_outbox()
            .pending_for_user(&carol)
            .await
            .expect("pending"),
        0
    );
    // Nothing more, however long.
    s.clock.advance(Duration::days(1));
    tokio::time::sleep(StdDuration::from_millis(1500)).await;
    let got = rx.got();
    assert_eq!(got.len(), 6, "a first try and five retries");
    let keys = jwks(&s).await;
    let iss = issuer(&s);
    let mut jtis: Vec<String> = got
        .iter()
        .map(|r| check_post(r, &keys, &iss, &carol, "rp-down")["jti"].to_string())
        .collect();
    jtis.sort();
    jtis.dedup();
    assert_eq!(jtis.len(), 6, "a fresh token at each attempt");
    assert!(audit.events().iter().all(|e| e.kind != LOGOUT_SENT));
}
