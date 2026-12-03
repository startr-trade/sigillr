//! FEAT-036: voluntary, irrevocable disable with a cancellation window, over the real listener,
//! with the fake Transit server as the KMS and a fixed clock. Needs PostgreSQL: `make test-pg`.

mod support;

use std::sync::{Arc, Mutex};
use std::time::Duration as StdDuration;

use axum::extract::State;
use axum::http::StatusCode;
use serde_json::json;
use sigillr_account::disable::{
    self, CancelBy, CompletionStep, DisableCancelled, DisableError, DisableRequested,
};
use sigillr_account::totp::{hotp, matching_step, step};
use sigillr_api::grpc::pb;
use sigillr_api::grpc::pb::lookup_client::LookupClient;
use sigillr_model::format::rfc3339;
use sigillr_model::{
    Bound, By, Clock as _, IdentityStatus, KeyRecord, KeyStatus, Mapping, OpKind, OpRecord, UserId,
};
use sigillr_private::NewGrant;
use sigillr_store::IdentityDir;
use support::client::{Answer, CertClient, csrf_for};
use support::transit::FakeTransit;
use support::{Options, TestCa, TestServer};
use time::{Duration, OffsetDateTime};

/// The default `SIGILLR_WAITING_WINDOW`.
const WINDOW: Duration = Duration::hours(48);
/// The default `SIGILLR_DISABLE_COOLDOWN`.
const COOLDOWN: Duration = Duration::hours(24);

/// The fake KMS, the OIDC clients file's directory (kept while the server runs) and the server.
type Started = (FakeTransit, tempfile::TempDir, TestServer);

/// A server with the fake KMS (for TOTP) and `clients_yaml` as its OIDC clients file (`None`:
/// the harness's default clients).
async fn server_with(clients_yaml: Option<String>) -> Started {
    server_opts(clients_yaml, Options::default()).await
}

/// [`server_with`] and `options`.
async fn server_opts(clients_yaml: Option<String>, options: Options) -> Started {
    let kms = FakeTransit::start().await;
    let (clients, clients_file) = match clients_yaml {
        None => support::oidc::clients_file(None),
        Some(yaml) => {
            let dir = tempfile::tempdir().expect("temp dir");
            let file = dir.path().join("clients.yaml");
            std::fs::write(&file, yaml).expect("clients file");
            (dir, file)
        }
    };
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
        ("SIGILLR_LOGOUT_ALLOW_PRIVATE_TARGETS", "true".to_owned()),
    ];
    let server = TestServer::start_with_env(options, &env).await;
    (kms, clients, server)
}

async fn server() -> Started {
    server_with(None).await
}

async fn sign_up(c: &CertClient, user_id: &str) -> UserId {
    let res = c
        .post_json("/signup", support::with_ack(json!({ "user_id": user_id })))
        .await;
    assert_eq!(res.status, 201, "{}", res.body);
    UserId::from_registry(user_id).expect("user id")
}

/// Enrols TOTP for `c`'s identity; the secret and the ten recovery codes. The clock then moves
/// on a minute, so the enrolment's code is not replayed.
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
    server.clock.advance(Duration::minutes(1));
    (secret, codes)
}

fn code_at(secret: &[u8], now: OffsetDateTime) -> String {
    format!("{:06}", hotp(secret, step(now)))
}

/// A six-digit code that no step around `now` accepts.
fn wrong_code(secret: &[u8], now: OffsetDateTime) -> String {
    (0..1_000_000u32)
        .map(|n| format!("{:06}", (n * 7919 + 12345) % 1_000_000))
        .find(|c| matching_step(secret, c, now).is_none())
        .expect("a wrong code")
}

/// The identity's directory at the registry's head.
fn dir(server: &TestServer, user: &UserId) -> IdentityDir {
    let reader = server.service.registry.reader();
    reader
        .snapshot(server.head())
        .expect("snapshot")
        .identity(user)
        .expect("read")
        .expect("identity")
}

fn last_op(server: &TestServer, user: &UserId) -> OpRecord {
    dir(server, user).ops.last().expect("an op").clone()
}

fn status(server: &TestServer, user: &UserId) -> IdentityStatus {
    dir(server, user).identity.status
}

/// Binds the self-signed fixture `name` to `user` as a second login key, as a confirmed key
/// ticket would.
async fn bind_fixture(server: &TestServer, user: &UserId, name: &str) {
    let cert = sigillr_pki::cert::parse_client_cert(&TestCa::presented(name)).expect("parses");
    let key = sigillr_account::new_key(&cert);
    let now = server.clock.now();
    server
        .service
        .account
        .commit_and_index(user, move |e| {
            let seq = e.push_op(
                OpKind::BIND,
                By::User,
                Some(key.fingerprint),
                Mapping::new(),
            )?;
            e.put_key(KeyRecord {
                fingerprint: key.fingerprint,
                key_type: key.key_type,
                usage: key.usage,
                algorithm: key.algorithm,
                public_key: key.public_key,
                not_before: key.not_before,
                not_after: key.not_after,
                issuer: key.issuer,
                status: KeyStatus::Active,
                bound: Bound { at: now, op: seq },
                binding_until: None,
                revoked: None,
                subkeys: key.subkeys,
            })
        })
        .await
        .expect("bind");
}

/// `POST /me/disable` from `c`, confirming with `typed`.
async fn request(c: &CertClient, typed: &str) -> Answer {
    let page = c.get("/me/disable").await;
    assert_eq!(page.status, 200, "{}", page.body);
    let token = csrf_for(&page.body, "/me/disable");
    c.post_form(
        "/me/disable",
        &format!("csrf={token}&user_id={typed}"),
        false,
    )
    .await
}

/// `POST /me/disable/cancel` from `c`, with the token of its account page's banner.
async fn cancel_with_key(c: &CertClient) -> Answer {
    let me = c.get("/me").await;
    assert_eq!(me.status, 200, "{}", me.body);
    let token = csrf_for(&me.body, "/me/disable/cancel");
    c.post_form("/me/disable/cancel", &format!("csrf={token}"), false)
        .await
}

/// `POST /disable/cancel` without a certificate.
async fn cancel_with_code(server: &TestServer, user_id: &str, code: &str) -> Answer {
    server
        .client(None)
        .post_form(
            "/disable/cancel",
            &format!("user_id={user_id}&code={code}"),
            false,
        )
        .await
}

/// `when` in the pages' words.
fn shown(t: OffsetDateTime) -> String {
    t.format(time::macros::format_description!(
        "[year]-[month]-[day] [hour]:[minute] UTC"
    ))
    .expect("format")
}

fn ts(t: OffsetDateTime) -> String {
    rfc3339(t).expect("rfc3339")
}

/// R-1: `/me` links to `/me/disable`; a confirmed request commits `status: disabling` and one
/// `disable_requested` op with its deadline; every login shows the deadline; the lookup answer
/// carries it over REST and gRPC; the identity still works.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn disable_commits_pending_op_and_shows_deadline() {
    let (_kms, _clients, server) = server().await;
    let s1 = server.client(Some("s1"));
    let user = sign_up(&s1, "dana-1").await;
    let me = s1.get("/me").await;
    assert!(me.body.contains("href=\"/me/disable\""), "{}", me.body);
    assert!(me.body.contains("Disable this identity"), "{}", me.body);

    let now = server.clock.now();
    let done = request(&s1, "dana-1").await;
    assert_eq!(done.status, 303, "{}", done.body);
    assert_eq!(done.location.as_deref(), Some("/me"));
    let op = last_op(&server, &user);
    assert_eq!(op.op, disable::DISABLE_REQUESTED);
    assert_eq!(op.by, By::User);
    assert_eq!(op.key, Some(TestCa::fingerprint("s1")));
    let d = DisableRequested::from_detail(&op.detail).expect("detail");
    assert_eq!(d.effective_at, now + WINDOW);
    assert_eq!(status(&server, &user), IdentityStatus::Disabling);

    // A fresh login lands on the deadline, and the identity still works.
    let me = server.client(Some("s1")).get("/me").await;
    assert_eq!(me.status, 200, "{}", me.body);
    assert!(
        me.body.contains(&format!(
            "This identity will be disabled for good on {}",
            shown(now + WINDOW)
        )),
        "{}",
        me.body
    );
    assert!(me.body.contains("action=\"/me/disable/cancel\""));
    assert_eq!(s1.get("/me/disable").await.status, 303);

    // The lookup answer, over REST and gRPC.
    let rest = server.public().get_json("/v1/identities/dana-1").await;
    assert_eq!(rest.status, 200, "{}", rest.body);
    let rest = rest.json();
    assert_eq!(rest["identity"]["status"], "disabling");
    assert_eq!(
        rest["identity"]["pending_disable"]["effective_at"],
        ts(now + WINDOW)
    );
    assert_eq!(
        rest["identity"]["pending_disable"]["requested_at"],
        ts(op.at)
    );
    let mut grpc = LookupClient::new(sigillr_api::router(sigillr::serve::api_state(
        &server.service,
        None,
    )));
    let answer = grpc
        .get_identity(pb::GetIdentityRequest {
            user_id: "dana-1".into(),
        })
        .await
        .expect("GetIdentity")
        .into_inner();
    let pending = answer
        .identity
        .expect("identity")
        .pending_disable
        .expect("pending_disable");
    assert_eq!(
        pending.effective_at.expect("effective_at").seconds,
        (now + WINDOW).unix_timestamp()
    );
}

/// R-1: a second request while one is pending answers `303` and commits nothing.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn second_request_does_not_commit_again() {
    let (_kms, _clients, server) = server().await;
    let s1 = server.client(Some("s1"));
    let user = sign_up(&s1, "dana-2").await;
    assert_eq!(request(&s1, "dana-2").await.status, 303);
    let head = server.head();
    let token = server.csrf_token("s1", "disable");
    let again = s1
        .post_form(
            "/me/disable",
            &format!("csrf={token}&user_id=dana-2"),
            false,
        )
        .await;
    assert_eq!(again.status, 303, "{}", again.body);
    assert_eq!(server.head(), head, "no second commit");
    assert_eq!(last_op(&server, &user).op, disable::DISABLE_REQUESTED);
}

/// R-1: a typed user_id that is not the identity's is refused before anything is read.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn disable_requires_typed_user_id() {
    let (_kms, _clients, server) = server().await;
    let s1 = server.client(Some("s1"));
    let user = sign_up(&s1, "dana-3").await;
    let head = server.head();
    let refused = request(&s1, "dana-30").await;
    assert_eq!(refused.status, 422, "{}", refused.body);
    assert!(refused.body.contains("Type your User ID exactly as shown"));
    assert_eq!(server.head(), head);
    // Case and surrounding spaces are the stored form's.
    assert_eq!(request(&s1, "%20DANA-3%20").await.status, 303);
    assert_eq!(status(&server, &user), IdentityStatus::Disabling);
}

/// R-2: another bound key cancels from its account page: `disable_cancelled` by that key, the
/// identity active again.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn disable_cancelled_by_bound_key() {
    let (_kms, _clients, server) = server().await;
    let s1 = server.client(Some("s1"));
    let user = sign_up(&s1, "erin-1").await;
    bind_fixture(&server, &user, "s2").await;
    assert_eq!(request(&s1, "erin-1").await.status, 303);

    let s2 = server.client(Some("s2"));
    let done = cancel_with_key(&s2).await;
    assert_eq!(done.status, 303, "{}", done.body);
    let op = last_op(&server, &user);
    assert_eq!(op.op, disable::DISABLE_CANCELLED);
    assert_eq!(op.key, Some(TestCa::fingerprint("s2")));
    assert_eq!(
        DisableCancelled::from_detail(&op.detail)
            .expect("detail")
            .via,
        "bound_key"
    );
    assert_eq!(status(&server, &user), IdentityStatus::Active);
    let me = s1.get("/me").await;
    assert!(
        !me.body.contains("will be disabled for good"),
        "{}",
        me.body
    );
}

/// R-2: the TOTP code cancels on the open form, without a certificate.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn disable_cancelled_by_totp() {
    let (_kms, _clients, server) = server().await;
    let s1 = server.client(Some("s1"));
    let user = sign_up(&s1, "erin-2").await;
    let (secret, _) = enrol(&server, &s1).await;
    assert_eq!(request(&s1, "erin-2").await.status, 303);

    let form = server.client(None).get("/disable/cancel").await;
    assert_eq!(form.status, 200, "{}", form.body);
    let done = cancel_with_code(&server, "erin-2", &code_at(&secret, server.clock.now())).await;
    assert_eq!(done.status, 200, "{}", done.body);
    assert!(
        done.body
            .contains("The disable is cancelled. Your identity stays active.")
    );
    let op = last_op(&server, &user);
    assert_eq!(op.op, disable::DISABLE_CANCELLED);
    assert_eq!(op.key, None);
    assert_eq!(
        DisableCancelled::from_detail(&op.detail)
            .expect("detail")
            .via,
        "totp"
    );
    assert_eq!(status(&server, &user), IdentityStatus::Active);
}

/// R-2: a recovery code cancels, and is spent.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn disable_cancelled_by_recovery_code() {
    let (_kms, _clients, server) = server().await;
    let s1 = server.client(Some("s1"));
    let user = sign_up(&s1, "erin-3").await;
    let (_, codes) = enrol(&server, &s1).await;
    assert_eq!(request(&s1, "erin-3").await.status, 303);

    let done = cancel_with_code(&server, "erin-3", &codes[0]).await;
    assert_eq!(done.status, 200, "{}", done.body);
    let op = last_op(&server, &user);
    assert_eq!(op.op, disable::DISABLE_CANCELLED);
    assert_eq!(
        DisableCancelled::from_detail(&op.detail)
            .expect("detail")
            .via,
        "recovery_code"
    );
    assert_eq!(status(&server, &user), IdentityStatus::Active);

    // After the cooldown, a new request: the spent code no longer cancels it, another does.
    server.clock.advance(COOLDOWN + Duration::minutes(1));
    assert_eq!(request(&s1, "erin-3").await.status, 303);
    let head = server.head();
    let spent = cancel_with_code(&server, "erin-3", &codes[0]).await;
    assert_eq!(spent.status, 403, "{}", spent.body);
    assert!(
        spent
            .body
            .contains("Not accepted: check the user_id and the code.")
    );
    assert_eq!(server.head(), head);
    assert_eq!(
        cancel_with_code(&server, "erin-3", &codes[1]).await.status,
        200
    );
}

/// R-2: a new request within the cooldown after a cancel is refused with `409` and commits
/// nothing; after it, a request is accepted.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn request_within_cooldown_refused() {
    let (_kms, _clients, server) = server().await;
    let s1 = server.client(Some("s1"));
    let user = sign_up(&s1, "erin-4").await;
    assert_eq!(request(&s1, "erin-4").await.status, 303);
    let cancelled_at = server.clock.now();
    assert_eq!(cancel_with_key(&s1).await.status, 303);

    server.clock.advance(Duration::hours(2));
    let head = server.head();
    let refused = request(&s1, "erin-4").await;
    assert_eq!(refused.status, 409, "{}", refused.body);
    assert!(
        refused.body.contains(&format!(
            "You can start another after {}",
            shown(cancelled_at + COOLDOWN)
        )),
        "{}",
        refused.body
    );
    assert_eq!(server.head(), head, "nothing committed");

    server
        .clock
        .set(cancelled_at + COOLDOWN + Duration::minutes(1));
    assert_eq!(request(&s1, "erin-4").await.status, 303);
    assert_eq!(status(&server, &user), IdentityStatus::Disabling);
}

/// R-2: 20 wrong codes lock the code form (`429`) on its own counter; the recovery form's
/// counter is untouched, and a bound key still cancels.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn code_cancel_lockout_does_not_block_bound_key_cancel() {
    let (_kms, _clients, server) = server().await;
    let s1 = server.client(Some("s1"));
    let user = sign_up(&s1, "erin-5").await;
    let (secret, _) = enrol(&server, &s1).await;
    assert_eq!(request(&s1, "erin-5").await.status, 303);
    let wrong = wrong_code(&secret, server.clock.now());
    let mut last = StatusCode::OK;
    for _ in 0..20 {
        let a = cancel_with_code(&server, "erin-5", &wrong).await;
        last = a.status;
    }
    assert_eq!(last, StatusCode::TOO_MANY_REQUESTS);
    let locked = cancel_with_code(&server, "erin-5", &code_at(&secret, server.clock.now())).await;
    assert_eq!(locked.status, 429, "{}", locked.body);
    assert!(
        locked
            .body
            .contains("A bound key still cancels from your account page.")
    );
    assert_eq!(status(&server, &user), IdentityStatus::Disabling);

    let db = server.db().client().await;
    let count = |subject: String| {
        let db = &db;
        async move {
            db.query_one(
                "SELECT count(*) FROM sigillr_private.second_factor_attempts WHERE subject = $1",
                &[&subject],
            )
            .await
            .expect("count")
            .get::<_, i64>(0)
        }
    };
    assert_eq!(count(format!("disable-cancel:{}", user.as_str())).await, 1);
    assert_eq!(count(format!("recovery:{}", user.as_str())).await, 0);

    assert_eq!(cancel_with_key(&s1).await.status, 303);
    assert_eq!(status(&server, &user), IdentityStatus::Active);
}

/// Every private table with a `user_id` column, and how many rows of `user` each holds.
async fn private_rows(server: &TestServer, user: &UserId) -> Vec<(String, i64)> {
    let db = server.db().client().await;
    let tables: Vec<String> = db
        .query(
            "SELECT table_name::text FROM information_schema.columns \
             WHERE table_schema = 'sigillr_private' AND column_name = 'user_id'",
            &[],
        )
        .await
        .expect("tables")
        .iter()
        .map(|r| r.get(0))
        .collect();
    let mut out = Vec::new();
    for t in tables {
        let sql = format!("SELECT count(*) FROM sigillr_private.\"{t}\" WHERE user_id = $1");
        let n: i64 = db
            .query_one(sql.as_str(), &[&user.as_str()])
            .await
            .expect("count")
            .get(0);
        out.push((t, n));
    }
    out
}

/// A live grant of `user` to `client`, logged in with `s1`.
async fn grant(server: &TestServer, user: &UserId, client: &str) {
    let now = server.clock.now();
    server
        .service
        .private
        .grants()
        .create(
            NewGrant {
                user_id: user.clone(),
                client_id: client.to_owned(),
                scopes: vec!["openid".to_owned()],
                login_key: TestCa::fingerprint("s1"),
                expires_at: now + Duration::days(30),
                resource: None,
            },
            now,
        )
        .await
        .expect("grant");
}

/// R-3: past the window, one completion run revokes every key and commits `disabled` in one
/// commit, and leaves no private row of the person.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn disable_completes_revokes_keys_and_deletes_private_data() {
    let (_kms, _clients, server) = server().await;
    let s1 = server.client(Some("s1"));
    let user = sign_up(&s1, "fay-1").await;
    enrol(&server, &s1).await;
    bind_fixture(&server, &user, "s2").await;
    grant(&server, &user, "rp-a").await;
    assert_eq!(request(&s1, "fay-1").await.status, 303);
    assert!(
        private_rows(&server, &user)
            .await
            .iter()
            .any(|(_, n)| *n > 0)
    );

    // Not yet due: nothing happens.
    server.clock.advance(WINDOW - Duration::minutes(1));
    let head = server.head();
    server.run_disable_completion().await.expect("run");
    assert_eq!(server.head(), head);

    server.clock.advance(Duration::minutes(2));
    let ops_before = dir(&server, &user).ops.len();
    server.run_disable_completion().await.expect("run");
    let reader = server.service.registry.reader();
    assert_eq!(
        reader
            .verify_chain(Some(head), server.head())
            .expect("chain"),
        1,
        "one commit"
    );
    let d = dir(&server, &user);
    assert_eq!(d.ops.len(), ops_before + 1);
    let op = d.ops.last().expect("op");
    assert_eq!(
        (op.op.clone(), op.by),
        (disable::DISABLE_EFFECTIVE, By::Service)
    );
    assert_eq!(d.keys.len(), 2);
    for k in &d.keys {
        assert_eq!(k.status, KeyStatus::Revoked, "{}", k.fingerprint);
        let r = k.revoked.as_ref().expect("revocation");
        assert_eq!((r.reason.as_str(), r.op), ("identity_disabled", op.seq));
    }
    assert_eq!(d.identity.status, IdentityStatus::Disabled);
    assert_eq!(d.identity.pseudonym, None);
    // The grant's logout waits for delivery at most SIGILLR_DISABLE_LOGOUT_WAIT (60 s); then the
    // next run purges, with no further commit.
    let disabled_in = server.head();
    server.clock.advance(Duration::seconds(61));
    server.run_disable_completion().await.expect("run");
    assert_eq!(server.head(), disabled_in);
    for (table, n) in private_rows(&server, &user).await {
        assert_eq!(n, 0, "{table} still holds rows of the disabled identity");
    }
    // No login, and nothing left to do.
    assert_ne!(s1.get("/me").await.status, 200);
    let head = server.head();
    server.run_disable_completion().await.expect("run");
    assert_eq!(server.head(), head);
}

/// A back-channel logout receiver recording each POST's body.
#[derive(Clone, Default)]
struct Receiver {
    got: Arc<Mutex<Vec<String>>>,
}

impl Receiver {
    async fn start() -> (Receiver, String) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let r = Receiver::default();
        async fn logout(State(r): State<Receiver>, body: String) -> StatusCode {
            r.got.lock().unwrap().push(body);
            StatusCode::OK
        }
        let app = axum::Router::new()
            .route("/logout", axum::routing::post(logout))
            .with_state(r.clone());
        tokio::spawn(async move {
            axum::serve(listener, app).await.expect("receiver");
        });
        (r, format!("http://127.0.0.1:{port}/logout"))
    }

    fn got(&self) -> Vec<String> {
        self.got.lock().unwrap().clone()
    }
}

/// R-3: a client with a back-channel logout URI receives a logout token for the identity after
/// the logout is queued and before the purge removes the outbox rows; the purge then finds no
/// undelivered row and deletes.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn disable_sends_backchannel_logout() {
    let (rx, uri) = Receiver::start().await;
    let yaml = format!(
        "clients:\n  - client_id: rp-a\n    client_name: RP a\n    token_endpoint_auth_method: none\n    redirect_uris: [https://rp-a.example/cb]\n    backchannel_logout_uri: {uri}\n"
    );
    let (_kms, _clients, server) = server_with(Some(yaml)).await;
    let s1 = server.client(Some("s1"));
    let user = sign_up(&s1, "fay-2").await;
    grant(&server, &user, "rp-a").await;
    assert_eq!(request(&s1, "fay-2").await.status, 303);
    server.clock.advance(WINDOW + Duration::minutes(1));
    let d = &server.service.account;
    let now = server.clock.now();

    assert_eq!(
        disable::complete_public(d, &user, now)
            .await
            .expect("public"),
        CompletionStep::Done
    );
    disable::complete_logout(d, &user, now)
        .await
        .expect("logout");
    let out = server.service.private.logout_outbox();
    assert_eq!(out.pending_for_user(&user).await.expect("pending"), 1);
    // The logout waits: within SIGILLR_DISABLE_LOGOUT_WAIT, the purge does not run yet.
    assert_eq!(
        disable::complete_purge(d, &user, now).await.expect("purge"),
        CompletionStep::Waiting
    );

    // The service's dispatcher (`logout-dispatch`) delivers it.
    for _ in 0..200 {
        if !rx.got().is_empty() && out.pending_for_user(&user).await.expect("pending") == 0 {
            break;
        }
        tokio::time::sleep(StdDuration::from_millis(100)).await;
    }
    let got = rx.got();
    assert_eq!(got.len(), 1, "{got:?}");
    let token = got[0]
        .strip_prefix("logout_token=")
        .expect("a logout token");
    let payload = token.split('.').nth(1).expect("a JWT");
    let claims: serde_json::Value = serde_json::from_slice(
        &data_encoding::BASE64URL_NOPAD
            .decode(payload.as_bytes())
            .expect("base64url"),
    )
    .expect("claims");
    assert_eq!(claims["sub"], user.as_str());
    assert_eq!(claims["aud"], "rp-a");
    assert_eq!(
        claims["iss"],
        server
            .service
            .config
            .public_origin
            .origin()
            .ascii_serialization()
    );

    assert_eq!(
        disable::complete_purge(d, &user, now).await.expect("purge"),
        CompletionStep::Done
    );
    for (table, n) in private_rows(&server, &user).await {
        assert_eq!(n, 0, "{table}");
    }
}

/// R-3: a crash after the public commit leaves the intent row; the next completion runs the
/// logout and the purge and makes no second commit.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn completion_resumes_after_crash_between_steps() {
    let (_kms, _clients, server) = server().await;
    let s1 = server.client(Some("s1"));
    let user = sign_up(&s1, "fay-3").await;
    grant(&server, &user, "rp-a").await;
    assert_eq!(request(&s1, "fay-3").await.status, 303);
    server.clock.advance(WINDOW + Duration::minutes(1));
    let d = &server.service.account;
    let intents = server.service.private.disable_completion();

    // The public step alone, as a crash right after it would leave things.
    assert_eq!(
        disable::complete_public(d, &user, server.clock.now())
            .await
            .expect("public"),
        CompletionStep::Done
    );
    let head = server.head();
    assert_eq!(status(&server, &user), IdentityStatus::Disabled);
    let row = intents
        .get(&user)
        .await
        .expect("get")
        .expect("the intent row");
    assert!(row.public_done && row.logout_enqueued_at.is_none());
    let live = server
        .service
        .private
        .grants()
        .list_for_user(&user)
        .await
        .expect("grants");
    assert_eq!(live.len(), 1, "the grant is still there");

    // The next run picks it up from the intent row: it queues the logout, and once the wait for
    // its delivery (SIGILLR_DISABLE_LOGOUT_WAIT, 60 s) has passed, a run purges.
    server.run_disable_completion().await.expect("run");
    let row = intents
        .get(&user)
        .await
        .expect("get")
        .expect("waiting for the logout");
    assert!(row.logout_enqueued_at.is_some());
    server.clock.advance(Duration::seconds(61));
    server.run_disable_completion().await.expect("run");
    assert_eq!(server.head(), head, "no second commit");
    assert!(intents.get(&user).await.expect("get").is_none());
    for (table, n) in private_rows(&server, &user).await {
        assert_eq!(n, 0, "{table}");
    }
}

/// R-3: a cancel and the completion race after the deadline; exactly one of them commits.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn cancel_racing_completion_has_one_winner() {
    let (_kms, _clients, server) = server().await;
    let s1 = server.client(Some("s1"));
    let user = sign_up(&s1, "fay-4").await;
    assert_eq!(request(&s1, "fay-4").await.status, 303);
    let requested = dir(&server, &user).ops.len();
    server.clock.advance(WINDOW + Duration::minutes(1));
    let d = &server.service.account;
    let (completed, cancelled) = tokio::join!(
        disable::complete_if_due(d, &user),
        disable::cancel(d, &user, CancelBy::BoundKey(TestCa::fingerprint("s1"))),
    );
    let after = dir(&server, &user);
    let later: Vec<_> = after.ops[requested..]
        .iter()
        .map(|o| o.op.clone())
        .collect();
    assert_eq!(later.len(), 1, "one commit after the request: {later:?}");
    if later[0] == disable::DISABLE_EFFECTIVE {
        assert!(
            matches!(completed, Ok(CompletionStep::Done)),
            "{completed:?}"
        );
        assert!(
            matches!(cancelled, Err(DisableError::AlreadyDisabled)),
            "{cancelled:?}"
        );
        assert_eq!(after.identity.status, IdentityStatus::Disabled);
    } else {
        assert_eq!(later[0], disable::DISABLE_CANCELLED);
        assert!(cancelled.is_ok(), "{cancelled:?}");
        assert!(
            matches!(completed, Ok(CompletionStep::CancelledFirst)),
            "{completed:?}"
        );
        assert_eq!(after.identity.status, IdentityStatus::Active);
        let intents = server.service.private.disable_completion();
        assert!(intents.get(&user).await.expect("get").is_none());
    }
}

/// R-3: an unrelated op (a key revoke) lands between the completion's read and its commit; the
/// completion reads again and still commits `disabled` in the same run, and the intent row is
/// not taken for a cancel.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn completion_retries_after_unrelated_op() {
    let (_kms, _clients, server) = server().await;
    let s1 = server.client(Some("s1"));
    let user = sign_up(&s1, "fay-5").await;
    bind_fixture(&server, &user, "s2").await;
    assert_eq!(request(&s1, "fay-5").await.status, 303);
    server.clock.advance(WINDOW + Duration::minutes(1));
    let registry = Arc::clone(&server.service.registry);
    let (u, now) = (user.clone(), server.clock.now());
    let landed = Arc::new(Mutex::new(false));
    let flag = Arc::clone(&landed);
    disable::seam::before_complete_commit(&user, move || {
        registry
            .revoke_key(&u, &TestCa::fingerprint("s2"), By::User, "user", None, now)
            .expect("an unrelated revoke");
        *flag.lock().unwrap() = true;
    });
    let d = &server.service.account;
    assert_eq!(
        disable::complete_public(d, &user, now)
            .await
            .expect("public"),
        CompletionStep::Done
    );
    assert!(*landed.lock().unwrap(), "the revoke landed in between");
    let after = dir(&server, &user);
    let kinds: Vec<&str> = after.ops.iter().map(|o| o.op.as_str()).collect();
    assert_eq!(
        kinds[kinds.len() - 3..],
        ["disable_requested", "revoke", "disable_effective"]
    );
    assert_eq!(after.identity.status, IdentityStatus::Disabled);
    let row = server
        .service
        .private
        .disable_completion()
        .get(&user)
        .await
        .expect("get")
        .expect("the intent row stays");
    assert!(row.public_done);
}

/// `POST /recover` with the new certificate `c`.
async fn recover(c: &CertClient, user_id: &str, code: &str) -> Answer {
    let page = c.get("/recover").await;
    assert_eq!(page.status, 200, "{}", page.body);
    let token = csrf_for(&page.body, "/recover");
    c.post_form(
        "/recover",
        &format!("csrf={token}&user_id={user_id}&factor=totp&code={code}"),
        false,
    )
    .await
}

/// Requests a disable with `c` and runs the completion past the window.
async fn disabled(server: &TestServer, c: &CertClient, user_id: &str) {
    assert_eq!(request(c, user_id).await.status, 303);
    server.clock.advance(WINDOW + Duration::minutes(1));
    server.run_disable_completion().await.expect("run");
}

/// R-4: a disabled identity cannot be recovered, even with a valid TOTP code, and its user_id
/// cannot be registered again.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn disabled_identity_not_recoverable() {
    let (_kms, _clients, server) = server().await;
    let s1 = server.client(Some("s1"));
    let user = sign_up(&s1, "gil-1").await;
    let (secret, _) = enrol(&server, &s1).await;
    disabled(&server, &s1, "gil-1").await;
    assert_eq!(status(&server, &user), IdentityStatus::Disabled);

    let head = server.head();
    let s2 = server.client(Some("s2"));
    let refused = recover(&s2, "gil-1", &code_at(&secret, server.clock.now())).await;
    assert_eq!(refused.status, 403, "{}", refused.body);
    assert!(
        refused.body.contains("This identity is disabled"),
        "{}",
        refused.body
    );
    assert_eq!(server.head(), head);
    assert_eq!(server.owner_of(&TestCa::fingerprint("s2")), None);

    let s3 = server.client(Some("s3"));
    let again = s3
        .post_json("/signup", support::with_ack(json!({ "user_id": "gil-1" })))
        .await;
    assert_ne!(again.status, 201, "{}", again.body);
    assert_eq!(again.error(), "user_id_taken", "{}", again.body);
    assert_eq!(server.head(), head);
}

/// R-4: a recovery pending when the disable takes effect is void: the recovery finaliser binds
/// nothing to the disabled identity.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn recovery_finaliser_skips_disabled_identity() {
    let (_kms, _clients, server) = server().await;
    let s1 = server.client(Some("s1"));
    let user = sign_up(&s1, "gil-2").await;
    let (secret, _) = enrol(&server, &s1).await;
    assert_eq!(request(&s1, "gil-2").await.status, 303);
    let s2 = server.client(Some("s2"));
    let pending = recover(&s2, "gil-2", &code_at(&secret, server.clock.now())).await;
    assert_eq!(pending.status, 200, "{}", pending.body);

    server.clock.advance(WINDOW + Duration::minutes(2));
    server.run_disable_completion().await.expect("run");
    assert_eq!(status(&server, &user), IdentityStatus::Disabled);
    let head = server.head();
    server.run_finaliser().await.expect("finaliser");
    assert_eq!(server.head(), head, "nothing committed");
    assert_eq!(server.owner_of(&TestCa::fingerprint("s2")), None);
}

/// The last exported value of `name`: a counter summed over the points whose `event` is
/// `event` (all when `None`), or a gauge.
fn metric(
    provider: &opentelemetry_sdk::metrics::SdkMeterProvider,
    exporter: &opentelemetry_sdk::metrics::InMemoryMetricExporter,
    name: &str,
    event: Option<&str>,
) -> u64 {
    use opentelemetry_sdk::metrics::data::{AggregatedMetrics, MetricData};
    provider.force_flush().expect("flush");
    let Some(last) = exporter.get_finished_metrics().expect("metrics").pop() else {
        return 0;
    };
    let mut total = 0;
    for m in last
        .scope_metrics()
        .flat_map(|s| s.metrics())
        .filter(|m| m.name() == name)
    {
        match m.data() {
            AggregatedMetrics::U64(MetricData::Sum(sum)) => {
                for p in sum.data_points() {
                    let ok = event.is_none_or(|e| {
                        p.attributes()
                            .any(|kv| kv.key.as_str() == "event" && kv.value.as_str() == e)
                    });
                    if ok {
                        total += p.value();
                    }
                }
            }
            AggregatedMetrics::U64(MetricData::Gauge(g)) => {
                if let Some(p) = g.data_points().last() {
                    total = p.value();
                }
            }
            _ => panic!("{name}: unexpected kind"),
        }
    }
    total
}

/// R-3: each step counts in `sigillr.disable.events` and is audited with the identity and the
/// commit; the finaliser sets the pending and overdue gauges.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn disable_events_emit_metrics_and_audit() {
    use opentelemetry::metrics::MeterProvider as _;
    use opentelemetry_sdk::metrics::{InMemoryMetricExporter, PeriodicReader, SdkMeterProvider};
    use sigillr_model::{Actor, MemoryAuditSink, Subject};
    use sigillr_telemetry::{DISABLE_EVENTS, DISABLE_OVERDUE, DISABLE_PENDING, Metrics};

    let exporter = InMemoryMetricExporter::default();
    let reader = PeriodicReader::builder(exporter.clone())
        .with_interval(StdDuration::from_secs(3600))
        .build();
    let provider = SdkMeterProvider::builder().with_reader(reader).build();
    let audit = Arc::new(MemoryAuditSink::new());
    let (_kms, _clients, server) = server_opts(
        None,
        Options {
            metrics: Some(Metrics::new(&provider.meter("sigillr"))),
            audit: Some(audit.clone()),
            ..Options::default()
        },
    )
    .await;
    let events = |e| metric(&provider, &exporter, DISABLE_EVENTS, Some(e));
    let disable_audit = || {
        audit
            .events()
            .into_iter()
            .filter(|e| e.kind.starts_with("identity.disable."))
            .collect::<Vec<_>>()
    };

    let s1 = server.client(Some("s1"));
    let user = sign_up(&s1, "hal-1").await;
    assert_eq!(request(&s1, "hal-1").await.status, 303);
    let requested_in = server.head();
    assert_eq!(events("requested"), 1);
    assert_eq!(cancel_with_key(&s1).await.status, 303);
    let cancelled_in = server.head();
    assert_eq!(events("cancelled"), 1);

    server.clock.advance(COOLDOWN + Duration::minutes(1));
    assert_eq!(request(&s1, "hal-1").await.status, 303);
    server.run_disable_completion().await.expect("run");
    assert_eq!(metric(&provider, &exporter, DISABLE_PENDING, None), 1);
    assert_eq!(metric(&provider, &exporter, DISABLE_OVERDUE, None), 0);

    server.clock.advance(WINDOW + Duration::minutes(1));
    server.run_disable_completion().await.expect("run");
    let completed_in = server.head();
    assert_eq!(events("completed"), 1);
    assert_eq!(events("requested"), 2);
    assert_eq!(metric(&provider, &exporter, DISABLE_PENDING, None), 0);
    assert_eq!(metric(&provider, &exporter, DISABLE_OVERDUE, None), 0);

    let got = disable_audit();
    let kinds: Vec<&str> = got.iter().map(|e| e.kind).collect();
    assert_eq!(
        kinds,
        [
            "identity.disable.requested",
            "identity.disable.cancelled",
            "identity.disable.requested",
            "identity.disable.completed",
        ]
    );
    assert_eq!(got[0].actor, Actor::User(user.clone()));
    assert_eq!(got[3].actor, Actor::Service);
    for (e, commit) in [
        (&got[0], requested_in),
        (&got[1], cancelled_in),
        (&got[3], completed_in),
    ] {
        assert_eq!(
            e.subjects,
            vec![Subject::User(user.clone()), Subject::Commit(commit)],
            "{}",
            e.kind
        );
    }
}
