//! FEAT-033: recovery after the waiting window, over the real listener, with the fake Transit
//! server as the KMS and a fixed clock. Needs PostgreSQL: `make test-pg`.

mod support;

use serde_json::json;
use sigillr_account::totp::{hotp, matching_step, step};
use sigillr_model::{Clock as _, CommitId, OpRecord, UserId};
use support::client::{Answer, CertClient, csrf_for};
use support::oidc::{OidcTestClient, RpKind};
use support::transit::FakeTransit;
use support::{Options, TestCa, TestServer};
use time::macros::datetime;
use time::{Duration, OffsetDateTime};

/// While the fixture `expired` is still valid (it ends 2026-02-01).
const EARLY: OffsetDateTime = datetime!(2026-01-15 00:00 UTC);
/// The default `SIGILLR_WAITING_WINDOW`.
const WINDOW: Duration = Duration::hours(48);

/// The fake KMS, the OIDC clients file's directory (kept while the server runs) and the server.
type Started = (FakeTransit, tempfile::TempDir, TestServer);

async fn server(start: Option<OffsetDateTime>) -> Started {
    server_with(Options {
        start,
        ..Options::default()
    })
    .await
}

async fn server_with(options: Options) -> Started {
    let kms = FakeTransit::start().await;
    let (clients, clients_file) = support::oidc::clients_file(None);
    let env = vec![
        (
            "SIGILLR_CLIENTS_FILE",
            clients_file.to_str().expect("utf-8").to_owned(),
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
    let server = TestServer::start_with_env(options, &env).await;
    (kms, clients, server)
}

async fn sign_up(c: &CertClient, user_id: &str) -> UserId {
    let res = c
        .post_json("/signup", support::with_ack(json!({ "user_id": user_id })))
        .await;
    assert_eq!(res.status, 201, "{}", res.body);
    UserId::from_registry(user_id).expect("user id")
}

/// Enrols TOTP for `c`'s identity; the secret and the ten recovery codes.
async fn enrol(server: &TestServer, c: &CertClient) -> (Vec<u8>, Vec<String>) {
    let page = c.get("/me/2fa").await;
    assert_eq!(page.status, 200, "{}", page.body);
    let token = csrf_for(&page.body, "/me/2fa/enrol");
    let shown = c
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
    let token = csrf_for(&shown.body, "/me/2fa/confirm");
    let code = code_at(&secret, server.clock.now());
    let done = c
        .post_form(
            "/me/2fa/confirm",
            &format!("csrf={token}&code={code}"),
            false,
        )
        .await;
    assert_eq!(done.status, 200, "{}", done.body);
    let codes = done
        .body
        .split("<code class=\"font-mono\">")
        .skip(1)
        .map(|s| s.split('<').next().expect("code").to_owned())
        .collect::<Vec<_>>();
    assert_eq!(codes.len(), 10);
    (secret, codes)
}

fn code_at(secret: &[u8], now: OffsetDateTime) -> String {
    format!("{:06}", hotp(secret, step(now)))
}

/// `POST /recover` with the new certificate `c`.
async fn recover(c: &CertClient, user_id: &str, factor: &str, code: &str) -> Answer {
    let page = c.get("/recover").await;
    assert_eq!(page.status, 200, "{}", page.body);
    let token = csrf_for(&page.body, "/recover");
    c.post_form(
        "/recover",
        &format!("csrf={token}&user_id={user_id}&factor={factor}&code={code}"),
        false,
    )
    .await
}

/// The identity's last op at the registry's head.
fn last_op(server: &TestServer, user: &UserId) -> OpRecord {
    let reader = server.service.registry.reader();
    let dir = reader
        .snapshot(server.head())
        .expect("snapshot")
        .identity(user)
        .expect("read")
        .expect("identity");
    dir.ops.last().expect("an op").clone()
}

fn text<'a>(op: &'a OpRecord, k: &str) -> &'a str {
    op.detail
        .get(k)
        .and_then(sigillr_model::Value::as_str)
        .unwrap_or_default()
}

fn new_key_fp(op: &OpRecord) -> String {
    match op.detail.get("new_key") {
        Some(sigillr_model::Value::Map(m)) => m
            .get("fingerprint")
            .and_then(sigillr_model::Value::as_str)
            .unwrap_or_default()
            .to_owned(),
        _ => String::new(),
    }
}

/// An identity registered with `expired` while it was valid, with TOTP, and the clock moved to
/// when its only key has expired; the TOTP secret and recovery codes.
async fn expired_identity(server: &TestServer, user_id: &str) -> (UserId, Vec<u8>, Vec<String>) {
    let old = server.client(Some("expired"));
    let user = sign_up(&old, user_id).await;
    let (secret, codes) = enrol(server, &old).await;
    server.clock.set(support::server::START);
    assert_eq!(
        old.get_json("/me").await.error(),
        "certificate_expired",
        "the identity's only key has expired"
    );
    (user, secret, codes)
}

/// R-1: a TOTP or recovery code with a new certificate commits a pending recovery operation;
/// the new key is not bound, and a wrong code commits nothing.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn recovery_commits_pending_op() {
    let (_kms, _clients, server) = server(Some(EARLY)).await;
    let (x, secret, _) = expired_identity(&server, "xavier-1").await;
    let s2 = server.client(Some("s2"));
    let now = server.clock.now();

    // A wrong code: 403, no commit.
    let head = server.head();
    let wrong = (0u32..)
        .map(|n| format!("{n:06}"))
        .find(|c| matching_step(&secret, c, now).is_none())
        .expect("a wrong code");
    let refused = recover(&s2, "xavier-1", "totp", &wrong).await;
    assert_eq!(refused.status, 403, "{}", refused.body);
    assert_eq!(server.head(), head, "no commit for a wrong code");

    let done = recover(&s2, "xavier-1", "totp", &code_at(&secret, now)).await;
    assert_eq!(done.status, 200, "{}", done.body);
    assert!(done.body.contains("Recovery requested"), "{}", done.body);
    let op = last_op(&server, &x);
    assert_eq!(op.op.as_str(), "recovery");
    assert_eq!(text(&op, "state"), "pending");
    assert_eq!(new_key_fp(&op), TestCa::fingerprint("s2").to_string());
    assert_eq!(text(&op, "authorised_by"), "totp");
    assert_eq!(
        text(&op, "effective_after"),
        sigillr_model::format::rfc3339(now + WINDOW).unwrap()
    );
    assert_eq!(
        server.owner_of(&TestCa::fingerprint("s2")),
        None,
        "not bound"
    );
    assert_eq!(s2.get_json("/me").await.error(), "not_registered");

    // A recovery code on a second identity.
    let s3 = server.client(Some("s3"));
    let y = sign_up(&s3, "yvonne-1").await;
    let (_, codes) = enrol(&server, &s3).await;
    let s4 = server.client(Some("s4"));
    let done = recover(&s4, "yvonne-1", "recovery_code", &codes[0]).await;
    assert_eq!(done.status, 200, "{}", done.body);
    let op = last_op(&server, &y);
    assert_eq!(text(&op, "state"), "pending");
    assert_eq!(text(&op, "authorised_by"), "recovery_code");
    assert_eq!(new_key_fp(&op), TestCa::fingerprint("s4").to_string());
    assert!(
        !server
            .history_blobs()
            .iter()
            .any(|b| b.windows(codes[0].len()).any(|w| w == codes[0].as_bytes())),
        "the code is never published"
    );
}

/// R-2: the finaliser binds the new key after the window, not before, and only once.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn recovery_effective_after_48h() {
    let (_kms, _clients, server) = server(Some(EARLY)).await;
    let (x, secret, _) = expired_identity(&server, "xavier-1").await;
    let s2 = server.client(Some("s2"));
    let requested = server.clock.now();
    let done = recover(&s2, "xavier-1", "totp", &code_at(&secret, requested)).await;
    assert_eq!(done.status, 200, "{}", done.body);

    server.clock.set(requested + WINDOW - Duration::minutes(1));
    let head = server.head();
    server.run_finaliser().await.expect("finaliser");
    assert_eq!(server.head(), head, "nothing before the deadline");
    assert_eq!(s2.get_json("/me").await.error(), "not_registered");

    server.clock.set(requested + WINDOW + Duration::minutes(1));
    server.run_finaliser().await.expect("finaliser");
    let effective: CommitId = server.head();
    assert_ne!(effective, head, "the effective commit");
    let reader = server.service.registry.reader();
    let ops = reader
        .snapshot(effective)
        .unwrap()
        .identity(&x)
        .unwrap()
        .unwrap()
        .ops;
    let n = ops.len();
    assert_eq!(ops[n - 2].op.as_str(), "recovery");
    assert_eq!(text(&ops[n - 2], "state"), "effective");
    assert_eq!(ops[n - 1].op.as_str(), "bind");
    assert_eq!(ops[n - 1].key, Some(TestCa::fingerprint("s2")));
    assert_eq!(text(&ops[n - 1], "authorised_by"), "totp");
    assert_eq!(server.owner_of(&TestCa::fingerprint("s2")), Some(x));
    let me = s2.get("/me").await;
    assert_eq!(me.status, 200, "{}", me.body);

    server.run_finaliser().await.expect("finaliser");
    assert_eq!(server.head(), effective, "a second run commits nothing");
}

/// R-3: a still-valid bound key cancels; the new key stays unbound; another identity's key
/// cannot cancel.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn bound_key_cancels_recovery() {
    let (_kms, _clients, server) = server(None).await;
    let s1 = server.client(Some("s1"));
    let x = sign_up(&s1, "xavier-1").await;
    let (secret, _) = enrol(&server, &s1).await;
    server.clock.advance(Duration::minutes(1));
    let s3 = server.client(Some("s3"));
    sign_up(&s3, "zora-1").await;

    let s2 = server.client(Some("s2"));
    let requested = server.clock.now();
    let done = recover(&s2, "xavier-1", "totp", &code_at(&secret, requested)).await;
    assert_eq!(done.status, 200, "{}", done.body);
    let id = text(&last_op(&server, &x), "recovery_id").to_owned();

    // Another identity's key: 403, nothing committed.
    let head = server.head();
    let other = s3
        .post_form(
            &format!("/me/recoveries/{id}/cancel"),
            &format!("csrf={}", server.csrf_token("s3", "recovery_cancel")),
            false,
        )
        .await;
    assert_eq!(other.status, 403, "{}", other.body);
    assert_eq!(server.head(), head);

    let me = s1.get("/me").await;
    let token = csrf_for(&me.body, &format!("/me/recoveries/{id}/cancel"));
    let cancelled = s1
        .post_form(
            &format!("/me/recoveries/{id}/cancel"),
            &format!("csrf={token}"),
            false,
        )
        .await;
    assert_eq!(cancelled.status, 303, "{}", cancelled.body);
    let op = last_op(&server, &x);
    assert_eq!(text(&op, "state"), "cancelled");
    assert_eq!(text(&op, "recovery_id"), id);
    assert_eq!(
        text(&op, "cancelled_by"),
        TestCa::fingerprint("s1").to_string()
    );

    // A second cancel: no longer pending.
    let again = s1
        .post_form(
            &format!("/me/recoveries/{id}/cancel"),
            &format!("csrf={}", server.csrf_token("s1", "recovery_cancel")),
            false,
        )
        .await;
    assert_eq!(again.status, 409, "{}", again.body);

    server.clock.set(requested + WINDOW + Duration::minutes(1));
    let head = server.head();
    server.run_finaliser().await.expect("finaliser");
    assert_eq!(server.head(), head, "nothing to finalise");
    assert_eq!(server.owner_of(&TestCa::fingerprint("s2")), None);
    assert_eq!(s2.get_json("/me").await.error(), "not_registered");
}

/// R-4: while pending, every login of a bound key shows the recovery, and the lookup answers
/// carry it.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn pending_recovery_shown_and_reported() {
    let (_kms, _clients, server) = server(None).await;
    let s1 = server.client(Some("s1"));
    let x = sign_up(&s1, "xavier-1").await;
    let (secret, _) = enrol(&server, &s1).await;
    // A live grant: before the recovery, a second authorisation skips the screen.
    let rp = OidcTestClient::new(server.addr, RpKind::Public).await;
    let v = support::oidc::verifier(1);
    let code = rp.authorize(&s1, &v, "n").await;
    let tokens = rp
        .exchange(&code, &v, server.clock.now().unix_timestamp())
        .await;
    assert_eq!(tokens.status, 200, "{}", tokens.body);
    let skipped = s1.get(&rp.authorize_path(&v, "n", &[])).await;
    assert_eq!(skipped.status, 303, "the live grant skips the screen");
    server.clock.advance(Duration::minutes(1));
    let s2 = server.client(Some("s2"));
    let requested = server.clock.now();
    let done = recover(&s2, "xavier-1", "totp", &code_at(&secret, requested)).await;
    assert_eq!(done.status, 200, "{}", done.body);
    let id = text(&last_op(&server, &x), "recovery_id").to_owned();
    let deadline = requested + WINDOW;

    let me = s1.get("/me").await;
    assert_eq!(me.status, 200, "{}", me.body);
    let short = sigillr_pki::fingerprint::short(&TestCa::fingerprint("s2"));
    assert!(me.body.contains("A recovery was requested"), "{}", me.body);
    assert!(me.body.contains(&short), "{}", me.body);
    assert!(me.body.contains("2026-06-03 00:01 UTC"), "{}", me.body);
    assert!(me.body.contains(&format!("/me/recoveries/{id}/cancel")));
    // Every logged-in page.
    let tf = s1.get("/me/2fa").await;
    assert!(tf.body.contains("A recovery was requested"), "{}", tf.body);
    // The OIDC screen is never skipped while it is pending, and shows the same notice.
    let screen = s1.get(&rp.authorize_path(&v, "n", &[])).await;
    assert_eq!(screen.status, 200, "{}", screen.body);
    assert!(screen.body.contains("Log in to"), "{}", screen.body);
    assert!(
        screen.body.contains("A recovery was requested"),
        "{}",
        screen.body
    );
    assert!(screen.body.contains(&short), "{}", screen.body);
    assert!(screen.body.contains(&format!("/me/recoveries/{id}/cancel")));

    // FEAT-021's lookups, served on the public host, by user_id and by s1's fingerprint.
    let c = anonymous(&server);
    let by_user = lookup(&c, &server, "/v1/identities/xavier-1").await;
    let by_key = lookup(
        &c,
        &server,
        &format!("/v1/keys/{}", TestCa::fingerprint("s1")),
    )
    .await;
    for wire in [&by_user, &by_key] {
        let p = &wire["identity"]["pending_recovery"];
        assert_eq!(p["recovery_id"], id.as_str(), "{wire}");
        assert_eq!(
            p["new_key"],
            TestCa::fingerprint("s2").to_string(),
            "{wire}"
        );
        assert_eq!(p["authorised_by"], "totp", "{wire}");
        assert_eq!(
            p["effective_after"],
            sigillr_model::format::rfc3339(deadline).unwrap(),
            "{wire}"
        );
    }
}

/// T8: cancelling a recovery, or its lapsing at the deadline, deletes the revocation inputs
/// stored for its CA-issued new key, which stays unbound.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn cancelled_recovery_leaves_no_revocation_inputs() {
    let (_kms, _clients, server) = server_with(Options {
        start: Some(TestCa::epoch() + Duration::minutes(1)),
        accepted_issuers: Some(TestCa::root_path()),
        ..Options::default()
    })
    .await;
    TestCa::serve_all(&server.fetch);
    let inputs = || server.service.private.revocation_inputs();

    // Cancelled by the owner's bound key.
    let s1 = server.client(Some("s1"));
    let x = sign_up(&s1, "xavier-1").await;
    let (secret, _) = enrol(&server, &s1).await;
    server.clock.advance(Duration::minutes(1));
    let good = TestCa::fingerprint("ca_good");
    let ca = server.client(Some("ca_good"));
    let done = recover(
        &ca,
        "xavier-1",
        "totp",
        &code_at(&secret, server.clock.now()),
    )
    .await;
    assert_eq!(done.status, 200, "{}", done.body);
    assert!(inputs().get(&good).await.expect("read").is_some(), "stored");
    let id = text(&last_op(&server, &x), "recovery_id").to_owned();
    let me = s1.get("/me").await;
    let token = csrf_for(&me.body, &format!("/me/recoveries/{id}/cancel"));
    let cancelled = s1
        .post_form(
            &format!("/me/recoveries/{id}/cancel"),
            &format!("csrf={token}"),
            false,
        )
        .await;
    assert_eq!(cancelled.status, 303, "{}", cancelled.body);
    assert_eq!(text(&last_op(&server, &x), "state"), "cancelled");
    assert_eq!(inputs().get(&good).await.expect("read"), None, "deleted");
    assert_eq!(server.owner_of(&good), None);

    // Lapsed: the new key's CA revoked it before the deadline.
    let s3 = server.client(Some("s3"));
    let y = sign_up(&s3, "yara-1").await;
    let (secret, _) = enrol(&server, &s3).await;
    server.clock.advance(Duration::minutes(1));
    let revoked = TestCa::fingerprint("ca_revoked");
    let now = server.clock.now();
    sigillr_account::recovery::request(
        &server.service.account,
        TestCa::checked("ca_revoked", now),
        sigillr_account::RecoveryRequest {
            user_id: "yara-1".to_owned(),
            factor: Some(sigillr_account::Factor::Totp(code_at(&secret, now))),
            notice: None,
            session: String::new(),
        },
    )
    .await
    .expect("requested");
    assert!(
        inputs().get(&revoked).await.expect("read").is_some(),
        "stored"
    );
    server.clock.set(now + WINDOW + Duration::minutes(1));
    server.run_finaliser().await.expect("finaliser");
    let op = last_op(&server, &y);
    assert_eq!(text(&op, "state"), "cancelled");
    assert_eq!(text(&op, "cancelled_by"), "lapsed");
    assert_eq!(inputs().get(&revoked).await.expect("read"), None, "deleted");
    assert_eq!(server.owner_of(&revoked), None);
}

/// A client of the public host that presents no certificate.
fn anonymous(server: &TestServer) -> reqwest::Client {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(TestCa::root()).expect("root");
    let tls = rustls::ClientConfig::builder_with_provider(sigillr_pki::provider::provider())
        .with_safe_default_protocol_versions()
        .expect("protocol versions")
        .with_root_certificates(roots)
        .with_no_client_auth();
    reqwest::Client::builder()
        .use_preconfigured_tls(tls)
        .resolve(support::client::PUBLIC_HOST, server.addr)
        .build()
        .expect("client")
}

/// `GET path` on the public host: 200 and its JSON.
async fn lookup(c: &reqwest::Client, server: &TestServer, path: &str) -> serde_json::Value {
    let res = c
        .get(format!(
            "https://{}:{}{path}",
            support::client::PUBLIC_HOST,
            server.addr.port()
        ))
        .send()
        .await
        .expect("request");
    assert_eq!(res.status().as_u16(), 200, "GET {path}");
    serde_json::from_str(&res.text().await.expect("body")).expect("json")
}

/// FTR-022 R-9: a parked identity is recovered with its second factor. It stays parked, and
/// lookups never show it active, while the recovery waits; when the recovery completes with the
/// new valid key, the identity is restored and the new key bound, in one commit.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn recovery_of_parked_identity_restores_it() {
    let (_kms, _clients, server) = server(None).await;
    let s1 = server.client(Some("s1"));
    let user = sign_up(&s1, "parked-rec").await;
    let (secret, _) = enrol(&server, &s1).await;
    let fp1 = TestCa::fingerprint("s1");
    let end = server
        .service
        .index
        .key(&fp1)
        .await
        .expect("index")
        .0
        .expect("bound")
        .key
        .binding_until
        .expect("a binding end");
    server.clock.set(end + Duration::days(366));
    server.run_identity_park().await.expect("park run");
    let parked_file = sigillr_store::layout::parked_file(&user);
    assert!(server.read(&parked_file).is_some(), "parked");

    let s2 = server.client(Some("s2"));
    let requested = server.clock.now();
    let done = recover(&s2, "parked-rec", "totp", &code_at(&secret, requested)).await;
    assert_eq!(done.status, 200, "{}", done.body);
    assert!(
        server.read(&parked_file).is_some(),
        "still parked while it waits"
    );
    let id = server.public().get_json("/v1/identities/parked-rec").await;
    assert_eq!(id.json()["identity"]["status"], "parked", "{}", id.body);
    server.clock.set(requested + WINDOW - Duration::minutes(1));
    server.run_finaliser().await.expect("finaliser");
    assert!(
        server.read(&parked_file).is_some(),
        "not before the deadline"
    );

    server.clock.set(requested + WINDOW + Duration::minutes(1));
    server.run_finaliser().await.expect("finaliser");
    assert!(server.read(&parked_file).is_none(), "restored");
    assert!(
        server
            .read(&sigillr_store::layout::identity_file(&user))
            .is_some()
    );
    assert_eq!(
        server.owner_of(&TestCa::fingerprint("s2")),
        Some(user.clone())
    );
    let id = server.public().get_json("/v1/identities/parked-rec").await;
    assert_eq!(id.json()["identity"]["status"], "active", "{}", id.body);
    assert_eq!(s2.get("/me").await.status, 200);
}
