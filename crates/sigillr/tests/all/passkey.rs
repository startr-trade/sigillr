//! FTR-010: passkeys as a recovery factor, over the real listener, with the fake Transit server
//! as the KMS, a fixed clock and the software authenticator answering the options the pages
//! render (read from their `data-passkey-options` attribute). Needs PostgreSQL: `make test-pg`.

mod support;

use std::sync::{Arc, Mutex, OnceLock};

use serde_json::json;
use sigillr_account::second_factor::AttemptScope;
use sigillr_account::totp::{hotp, matching_step, step};
use sigillr_account::{FactorInput, prove_second_factor};
use sigillr_model::{Clock as _, MemoryAuditSink, OpRecord, UserId};
use sigillr_testkit::webauthn::SoftAuthenticator;
use support::client::{Answer, CertClient, csrf_for};
use support::transit::FakeTransit;
use support::{Options, TestCa, TestServer};
use time::macros::datetime;
use time::{Duration, OffsetDateTime};

/// While the fixture `expired` is still valid (it ends 2026-02-01).
const EARLY: OffsetDateTime = datetime!(2026-01-15 00:00 UTC);
/// The default `SIGILLR_WAITING_WINDOW`.
const WINDOW: Duration = Duration::hours(48);
/// The default `SIGILLR_RECOVERY_MAX_FAILURES_PER_DAY`.
const LIMIT: u32 = sigillr_account::recovery::DEFAULT_MAX_FAILURES_PER_DAY;
const NOT_ACCEPTED: &str = "The passkey was not accepted.";

// ---- logs ----

struct Capture(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for Capture {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Every log line any test of this binary writes, captured at `trace`.
fn captured_logs() -> Arc<Mutex<Vec<u8>>> {
    static LOGS: OnceLock<Arc<Mutex<Vec<u8>>>> = OnceLock::new();
    LOGS.get_or_init(|| {
        // MNT-005: one buffer per process, shared with the other files of tests/all.rs.
        let buf = sigillr_testkit::log_buffer();
        let sink = Arc::clone(&buf);
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::TRACE)
            .with_ansi(false)
            .with_writer(move || Capture(Arc::clone(&sink)))
            .finish();
        // Another file of the same program may have installed its capture already: it writes
        // to the same buffer.
        let _ = tracing::subscriber::set_global_default(subscriber);
        buf
    })
    .clone()
}

// ---- the server and the pages ----

struct Site {
    _kms: FakeTransit,
    server: TestServer,
    audit: Arc<MemoryAuditSink>,
}

async fn site(start: Option<OffsetDateTime>) -> Site {
    let kms = FakeTransit::start().await;
    let audit = Arc::new(MemoryAuditSink::new());
    let env = vec![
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
    let server = TestServer::start_with_env(
        Options {
            start,
            audit: Some(audit.clone() as Arc<dyn sigillr_model::AuditSink>),
            ..Options::default()
        },
        &env,
    )
    .await;
    Site {
        _kms: kms,
        server,
        audit,
    }
}

async fn sign_up(c: &CertClient, user_id: &str) -> UserId {
    let res = c
        .post_json("/signup", support::with_ack(json!({ "user_id": user_id })))
        .await;
    assert_eq!(res.status, 201, "{}", res.body);
    UserId::from_registry(user_id).expect("user id")
}

fn code_at(secret: &[u8], now: OffsetDateTime) -> String {
    format!("{:06}", hotp(secret, step(now)))
}

fn wrong_code(secret: &[u8], now: OffsetDateTime) -> String {
    (0u32..)
        .map(|n| format!("{n:06}"))
        .find(|c| matching_step(secret, c, now).is_none())
        .expect("a wrong code")
}

/// Moves the fixed clock one TOTP step on, so a fresh code is not a replay.
fn next_step(server: &TestServer) {
    server.clock.advance(Duration::seconds(30));
}

/// Enrols TOTP for `c`'s identity through the pages; the secret.
async fn totp(server: &TestServer, c: &CertClient) -> Vec<u8> {
    let page = c.get("/me/2fa").await;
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
    secret
}

/// The HTML attribute value as askama escaped it, unescaped.
fn unescape(s: &str) -> String {
    s.replace("&#34;", "\"")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&amp;", "&")
}

/// The options of the page's passkey form.
fn options_of(html: &str) -> String {
    let at = html
        .find("data-passkey-options=\"")
        .unwrap_or_else(|| panic!("no passkey options: {html}"))
        + 22;
    unescape(html[at..].split('"').next().expect("options"))
}

fn enc(s: &str) -> String {
    url::form_urlencoded::byte_serialize(s.as_bytes()).collect()
}

/// A software authenticator answering for this server's certificate origin.
fn authenticator(server: &TestServer, mut a: SoftAuthenticator) -> SoftAuthenticator {
    a.origin(&server.service.account.cfg.passkey.origin);
    a
}

/// `POST /me/passkeys` with `a`'s answer to the page's options (or `bend` of it).
async fn add_passkey(
    c: &CertClient,
    a: &SoftAuthenticator,
    bend: impl FnOnce(String) -> String,
) -> Answer {
    let page = c.get("/me/passkeys").await;
    assert_eq!(page.status, 200, "{}", page.body);
    let token = csrf_for(&page.body, "/me/passkeys");
    let answer = bend(a.create(&options_of(&page.body)));
    c.post_form(
        "/me/passkeys",
        &format!("csrf={token}&passkey={}", enc(&answer)),
        false,
    )
    .await
}

/// The recovery page for `c`: its form token and its passkey options.
async fn recover_page(c: &CertClient) -> (String, String) {
    let page = c.get("/recover").await;
    assert_eq!(page.status, 200, "{}", page.body);
    (csrf_for(&page.body, "/recover"), options_of(&page.body))
}

/// `POST /recover` with the passkey `answer`.
async fn recover_with(c: &CertClient, token: &str, user_id: &str, answer: &str) -> Answer {
    c.post_form(
        "/recover",
        &format!(
            "csrf={token}&user_id={user_id}&factor=passkey&code=&passkey={}",
            enc(answer)
        ),
        false,
    )
    .await
}

async fn handle(server: &TestServer, user: &UserId) -> Vec<u8> {
    server
        .service
        .private
        .passkeys()
        .handle(user)
        .await
        .expect("store")
        .expect("a handle")
}

/// The session word a passkey challenge of fixture `name` is bound to.
fn session(name: &str) -> String {
    sigillr_model::id::to_hex(&TestCa::session(name).cert_der_sha256)
}

/// Panics unless `cond` (SQL over the schema `sigillr_private`) holds.
fn sql_holds(server: &TestServer, cond: &str, what: &str) {
    server.db().run_sql(&format!(
        "DO $$ BEGIN IF NOT ({cond}) THEN RAISE EXCEPTION 'does not hold: {what}'; END IF; END $$"
    ));
}

/// The recovery counter of `user` is `n`.
fn failures_are(server: &TestServer, user: &UserId, n: u32) {
    sql_holds(
        server,
        &format!(
            "COALESCE((SELECT failures FROM sigillr_private.second_factor_attempts \
             WHERE subject = 'recovery:{}'), 0) = {n}",
            user.as_str()
        ),
        &format!("{n} recovery failures"),
    );
}

fn rows(server: &TestServer, table: &str, user: &UserId, n: u32) {
    sql_holds(
        server,
        &format!(
            "(SELECT count(*) FROM sigillr_private.{table} WHERE user_id = '{}') = {n}",
            user.as_str()
        ),
        &format!("{n} rows in {table}"),
    );
}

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

fn forms(bytes: &[u8]) -> Vec<String> {
    vec![
        data_encoding::HEXLOWER.encode(bytes),
        data_encoding::BASE64URL_NOPAD.encode(bytes),
        data_encoding::BASE64.encode(bytes),
    ]
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

/// R-1: a person with an authenticator app enrols a passkey; only the private store holds it
/// (the key sealed), and nothing reaches the registry.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn passkey_enrols_and_stays_out_of_registry() {
    let s = site(None).await;
    let server = &s.server;
    let c = server.client(Some("s1"));
    let u = sign_up(&c, "pk-enrol-1").await;

    // No authenticator app yet: the page says so and has no form; a forged POST stores nothing.
    let page = c.get("/me/passkeys").await;
    assert_eq!(page.status, 200, "{}", page.body);
    assert!(
        page.body
            .contains("Set up an authenticator app first; a passkey is added beside it.")
    );
    assert!(!page.body.contains("data-passkey=\"create\""));
    let a = authenticator(server, SoftAuthenticator::new_es256());
    let forged = c
        .post_form(
            "/me/passkeys",
            &format!(
                "csrf={}&passkey={}",
                server.csrf_token("s1", "passkey_add"),
                enc("{}")
            ),
            false,
        )
        .await;
    assert_eq!(forged.status, 403, "{}", forged.body);
    assert!(forged.body.contains("Set up an authenticator app first"));
    assert_eq!(
        server.service.private.passkeys().count(&u).await.unwrap(),
        0
    );
    assert_eq!(
        server.service.private.passkeys().handle(&u).await.unwrap(),
        None
    );

    totp(server, &c).await;
    let head = server.head();
    let added = add_passkey(&c, &a, |r| r).await;
    assert_eq!(added.status, 303, "{}", added.body);
    let list = c.get("/me/passkeys").await;
    assert_eq!(list.body.matches("/remove\"").count(), 1, "{}", list.body);
    assert_eq!(server.head(), head, "no registry commit");

    let row = server
        .service
        .private
        .passkeys()
        .by_credential(&u, &a.credential_id())
        .await
        .unwrap()
        .expect("the row");
    let key = a.public_key_bytes();
    assert_eq!(row.sign_count, 0);
    assert_ne!(row.public_key_ct, key);
    assert!(
        !contains(&row.public_key_ct, &key),
        "the key is stored sealed"
    );
    assert!(
        row.public_key_scheme.starts_with("transit-v1:"),
        "{}",
        row.public_key_scheme
    );
    assert_eq!(handle(server, &u).await.len(), 32);

    let blobs = server.history_blobs();
    for secret in [a.credential_id(), key.clone()] {
        for b in &blobs {
            assert!(
                !contains(b, &secret),
                "a registry object holds a passkey value"
            );
            for f in forms(&secret) {
                assert!(!contains(b, f.as_bytes()), "a registry object holds {f}");
            }
        }
    }

    let events = s.audit.events();
    let enrolled: Vec<_> = events
        .iter()
        .filter(|e| e.kind == "passkey.enrolled")
        .collect();
    assert_eq!(enrolled.len(), 1);
    assert_eq!(enrolled[0].subjects.len(), 1);
    assert!(format!("{:?}", enrolled[0].subjects).contains(u.as_str()));
    let dbg = format!("{:?}", enrolled[0]);
    for f in forms(&a.credential_id()) {
        assert!(!dbg.contains(&f), "the audit event names the credential");
    }

    // A second, EdDSA passkey.
    let b = authenticator(server, SoftAuthenticator::new_ed25519());
    let added = add_passkey(&c, &b, |r| r).await;
    assert_eq!(added.status, 303, "{}", added.body);
    assert_eq!(
        server.service.private.passkeys().count(&u).await.unwrap(),
        2
    );

    // Attestation other than none is refused, and stores nothing.
    let mut packed = authenticator(server, SoftAuthenticator::new_es256());
    packed.fmt("packed");
    let refused = add_passkey(&c, &packed, |r| r).await;
    assert_eq!(refused.status, 422, "{}", refused.body);
    assert!(refused.body.contains("The passkey was not added."));
    assert_eq!(
        server.service.private.passkeys().count(&u).await.unwrap(),
        2
    );
}

/// R-2: a passkey recovers an identity whose certificate expired, under the same waiting window
/// and the same lockout as a code.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn recovery_accepts_passkey_assertion() {
    let s = site(Some(EARLY)).await;
    let server = &s.server;
    let old = server.client(Some("expired"));
    let x = sign_up(&old, "pk-recover-1").await;
    totp(server, &old).await;
    let mut a = authenticator(server, SoftAuthenticator::new_es256().with_counter(4));
    assert_eq!(add_passkey(&old, &a, |r| r).await.status, 303);
    server.clock.set(support::server::START);
    assert_eq!(old.get_json("/me").await.error(), "certificate_expired");

    let s2 = server.client(Some("s2"));
    let (token, opts) = recover_page(&s2).await;
    let page = s2.get("/recover").await;
    assert!(
        page.body.contains("value=\"passkey\""),
        "the passkey option"
    );
    let requested = server.clock.now();
    let answer = a.get(&opts, &handle(server, &x).await);
    let done = recover_with(&s2, &token, "pk-recover-1", &answer).await;
    assert_eq!(done.status, 200, "{}", done.body);
    assert!(done.body.contains("Recovery requested"), "{}", done.body);
    let deadline = (requested + WINDOW)
        .format(time::macros::format_description!(
            "[year]-[month]-[day] [hour]:[minute] UTC"
        ))
        .unwrap();
    assert!(done.body.contains(&deadline), "the deadline is shown");
    let op = last_op(server, &x);
    assert_eq!(text(&op, "state"), "pending");
    assert_eq!(text(&op, "authorised_by"), "passkey");
    assert_eq!(
        text(&op, "effective_after"),
        sigillr_model::format::rfc3339(requested + WINDOW).unwrap()
    );
    let row = server
        .service
        .private
        .passkeys()
        .by_credential(&x, &a.credential_id())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(row.sign_count, 5);

    server.clock.set(requested + WINDOW + Duration::minutes(1));
    server.run_finaliser().await.expect("finaliser");
    assert_eq!(server.owner_of(&TestCa::fingerprint("s2")), Some(x));

    // The same lockout: an identity locked by wrong codes refuses a correct passkey.
    let s3 = server.client(Some("s3"));
    let y = sign_up(&s3, "pk-recover-2").await;
    let secret = totp(server, &s3).await;
    let b = authenticator(server, SoftAuthenticator::new_ed25519());
    assert_eq!(add_passkey(&s3, &b, |r| r).await.status, 303);
    let wrong = wrong_code(&secret, server.clock.now());
    for _ in 0..LIMIT {
        let r = prove_second_factor(
            &server.service.account,
            &y,
            AttemptScope::Recovery,
            FactorInput::Code(&wrong),
        )
        .await;
        assert!(r.is_err());
    }
    let mut b = b;
    let s4 = server.client(Some("s4"));
    let (token, opts) = recover_page(&s4).await;
    let locked = recover_with(
        &s4,
        &token,
        "pk-recover-2",
        &b.get(&opts, &handle(server, &y).await),
    )
    .await;
    assert_eq!(locked.status, 429, "{}", locked.body);
    assert!(locked.body.contains("locked until"), "{}", locked.body);
}

/// R-3: every well-formed wrong passkey answer counts once on the recovery counter, and the one
/// reaching the limit locks; an answer that cannot be parsed is refused with the same page
/// without counting, and leaves the page's challenge takeable.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn passkey_assertion_refused_and_counted() {
    let logs = captured_logs();
    let s = site(None).await;
    let server = &s.server;
    let s1 = server.client(Some("s1"));
    let x = sign_up(&s1, "pk-refuse-1").await;
    totp(server, &s1).await;
    let mut a = authenticator(server, SoftAuthenticator::new_es256());
    assert_eq!(add_passkey(&s1, &a, |r| r).await.status, 303);
    let mut k = authenticator(server, SoftAuthenticator::new_es256().with_counter(10));
    assert_eq!(add_passkey(&s1, &k, |r| r).await.status, 303);
    let s3 = server.client(Some("s3"));
    let y = sign_up(&s3, "pk-refuse-2").await;
    totp(server, &s3).await;
    let mut b = authenticator(server, SoftAuthenticator::new_es256());
    assert_eq!(add_passkey(&s3, &b, |r| r).await.status, 303);
    let hx = handle(server, &x).await;
    let hy = handle(server, &y).await;
    let s2 = server.client(Some("s2"));
    let user = "pk-refuse-1";

    // Not counted: not JSON, over 16 KiB, a 10-byte authenticatorData; and an empty field.
    let (token, opts) = recover_page(&s2).await;
    let good = a.get(&opts, &hx);
    let mut v: serde_json::Value = serde_json::from_str(&good).unwrap();
    v["response"]["authenticatorData"] = json!(data_encoding::BASE64URL_NOPAD.encode(&[1u8; 10]));
    let short = v.to_string();
    let big = format!("{good}{}", " ".repeat(16_385));
    for bad in ["not json", big.as_str(), short.as_str()] {
        let r = recover_with(&s2, &token, user, bad).await;
        assert_eq!(r.status, 403, "{}", r.body);
        assert!(r.body.contains(NOT_ACCEPTED), "{}", r.body);
        failures_are(server, &x, 0);
    }
    let empty = recover_with(&s2, &token, user, "").await;
    assert_eq!(empty.status, 403, "{}", empty.body);
    assert!(
        empty.body.contains("needs your second factor"),
        "{}",
        empty.body
    );
    failures_are(server, &x, 0);
    // The page's challenge is still takeable: the correct answer on it is accepted (proved
    // directly, so that no recovery is published and the counted cases can follow).
    prove_second_factor(
        &server.service.account,
        &x,
        AttemptScope::Recovery,
        FactorInput::Passkey {
            response: &good,
            session: &session("s2"),
        },
    )
    .await
    .expect("the untouched challenge takes the correct answer");

    // Counted, each well-formed.
    let mut n = 0;
    let counted = |n: &mut u32, r: Answer, what: &str| {
        *n += 1;
        assert_eq!(r.status, 403, "{what}: {}", r.body);
        assert!(r.body.contains(NOT_ACCEPTED), "{what}: {}", r.body);
        failures_are(server, &x, *n);
    };
    let (t, o) = recover_page(&s2).await;
    let r = a.origin("https://evil.example").get(&o, &hx);
    a.origin(&server.service.account.cfg.passkey.origin);
    counted(
        &mut n,
        recover_with(&s2, &t, user, &r).await,
        "another origin",
    );
    let (t, o) = recover_page(&s2).await;
    let r = a.rp_id("evil.example").get(&o, &hx);
    a.rp_id(&server.service.account.cfg.passkey.rp_id);
    counted(
        &mut n,
        recover_with(&s2, &t, user, &r).await,
        "another RP ID",
    );
    let (t, o) = recover_page(&s2).await;
    counted(
        &mut n,
        recover_with(&s2, &t, user, &b.get(&o, &hy)).await,
        "another identity's credential",
    );
    let (t, o) = recover_page(&s2).await;
    let mut unknown = authenticator(server, SoftAuthenticator::new_es256());
    counted(
        &mut n,
        recover_with(&s2, &t, user, &unknown.get(&o, &hx)).await,
        "an unknown credential",
    );
    let (t, _) = recover_page(&s2).await;
    counted(&mut n, recover_with(&s2, &t, user, &good).await, "a replay");
    let (t, _) = recover_page(&s2).await;
    let (_, other) = recover_page(&server.client(Some("s4"))).await;
    counted(
        &mut n,
        recover_with(&s2, &t, user, &a.get(&other, &hx)).await,
        "another session's challenge",
    );
    let (t, o) = recover_page(&s2).await;
    let r = a.get(&o, &hx);
    server.clock.advance(Duration::minutes(6));
    counted(
        &mut n,
        recover_with(&s2, &t, user, &r).await,
        "an expired challenge",
    );
    let (t, o) = recover_page(&s2).await;
    counted(
        &mut n,
        recover_with(&s2, &t, user, &a.tamper_signature().get(&o, &hx)).await,
        "a flipped signature byte",
    );
    let (t, o) = recover_page(&s2).await;
    let r = a.flags(true, false, false, false).get(&o, &hx);
    a.flags(true, true, false, false);
    counted(&mut n, recover_with(&s2, &t, user, &r).await, "UV clear");
    server.db().run_sql(&format!(
        "UPDATE sigillr_private.passkeys SET sign_count = 11 WHERE user_id = '{}' AND sign_count = 10",
        x.as_str()
    ));
    let (t, o) = recover_page(&s2).await;
    counted(
        &mut n,
        recover_with(&s2, &t, user, &k.get(&o, &hx)).await,
        "a counter equal to the stored one",
    );

    // The attempt reaching the limit locks.
    while n + 1 < LIMIT {
        let (t, o) = recover_page(&s2).await;
        counted(
            &mut n,
            recover_with(&s2, &t, user, &a.tamper_signature().get(&o, &hx)).await,
            "a bad signature",
        );
    }
    let (t, o) = recover_page(&s2).await;
    let r = recover_with(&s2, &t, user, &a.tamper_signature().get(&o, &hx)).await;
    assert_eq!(r.status, 429, "{}", r.body);
    failures_are(server, &x, LIMIT);
    assert!(
        s.audit
            .events()
            .iter()
            .any(|e| e.kind == "second_factor.locked")
    );

    let text = String::from_utf8(logs.lock().unwrap().clone()).expect("utf-8 logs");
    assert!(text.contains("passkey"), "the checks are logged by kind");
    for cred in [a.credential_id(), b.credential_id(), k.credential_id()] {
        for f in forms(&cred) {
            assert!(!text.contains(&f), "a credential id was logged: {f}");
        }
    }
}

/// R-4: renewing the authenticator app keeps the passkeys; the TOTP row cannot be deleted while
/// they exist; removal deletes the row; disabling (the private store's `delete_user`) deletes
/// every passkey row of the identity.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn passkey_removed_with_factor_or_identity() {
    let s = site(None).await;
    let server = &s.server;
    let c = server.client(Some("s1"));
    let x = sign_up(&c, "pk-remove-1").await;
    totp(server, &c).await;
    let mut p1 = authenticator(server, SoftAuthenticator::new_es256());
    let mut p2 = authenticator(server, SoftAuthenticator::new_ed25519());
    assert_eq!(add_passkey(&c, &p1, |r| r).await.status, 303);
    assert_eq!(add_passkey(&c, &p2, |r| r).await.status, 303);

    // Renewal through the pages: both passkeys stay, and one still recovers.
    next_step(server);
    let state = c.get("/me/2fa").await;
    assert!(state.body.contains("your passkeys stay"), "{}", state.body);
    let token = csrf_for(&state.body, "/me/2fa/renew");
    let shown = c
        .post_form("/me/2fa/renew", &format!("csrf={token}"), false)
        .await;
    assert_eq!(shown.status, 200, "{}", shown.body);
    let uri_at = shown.body.find("otpauth://totp/").expect("otpauth text");
    let uri = shown.body[uri_at..]
        .split('<')
        .next()
        .unwrap()
        .replace("&amp;", "&");
    let b32 = uri
        .split("secret=")
        .nth(1)
        .unwrap()
        .split('&')
        .next()
        .unwrap();
    let secret = data_encoding::BASE32_NOPAD.decode(b32.as_bytes()).unwrap();
    let token = csrf_for(&shown.body, "/me/2fa/renew/confirm");
    let done = c
        .post_form(
            "/me/2fa/renew/confirm",
            &format!("csrf={token}&code={}", code_at(&secret, server.clock.now())),
            false,
        )
        .await;
    assert_eq!(done.status, 200, "{}", done.body);
    let list = c.get("/me/passkeys").await;
    assert_eq!(list.body.matches("/remove\"").count(), 2, "{}", list.body);
    let opts = sigillr_account::passkey::begin_recovery(&server.service.account, "direct")
        .await
        .unwrap()
        .json;
    let hx = handle(server, &x).await;
    let answer = p1.get(&opts, &hx);
    prove_second_factor(
        &server.service.account,
        &x,
        AttemptScope::Recovery,
        FactorInput::Passkey {
            response: &answer,
            session: "direct",
        },
    )
    .await
    .expect("a passkey still recovers after renewal");

    // The database refuses to delete the TOTP row while passkeys exist.
    let delete = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        server.db().run_sql(&format!(
            "DELETE FROM sigillr_private.second_factor WHERE user_id = '{}'",
            x.as_str()
        ))
    }));
    assert!(delete.is_err(), "the foreign key refuses it");
    rows(server, "second_factor", &x, 1);

    // Removal of p2 through the page.
    let short = sigillr_private::passkey_short_id(&p2.credential_id());
    let li = list.body.find(&short).expect("p2 listed");
    let rest = &list.body[li..];
    let at = rest.find("action=\"/me/passkeys/").expect("its form") + 21;
    let id = rest[at..].split('/').next().unwrap().to_owned();
    let token = csrf_for(&list.body, &format!("/me/passkeys/{id}/remove"));
    let removed = c
        .post_form(
            &format!("/me/passkeys/{id}/remove"),
            &format!("csrf={token}"),
            false,
        )
        .await;
    assert_eq!(removed.status, 303, "{}", removed.body);
    assert!(
        server
            .service
            .private
            .passkeys()
            .by_credential(&x, &p2.credential_id())
            .await
            .unwrap()
            .is_none()
    );
    assert!(s.audit.events().iter().any(|e| e.kind == "passkey.removed"));
    let opts = sigillr_account::passkey::begin_recovery(&server.service.account, "direct")
        .await
        .unwrap()
        .json;
    failures_are(server, &x, 0);
    let refused = prove_second_factor(
        &server.service.account,
        &x,
        AttemptScope::Recovery,
        FactorInput::Passkey {
            response: &p2.get(&opts, &hx),
            session: "direct",
        },
    )
    .await;
    assert!(refused.is_err(), "a removed passkey no longer recovers");
    failures_are(server, &x, 1);

    // Another identity cannot remove it: 404.
    let other = server.client(Some("s3"));
    let y = sign_up(&other, "pk-remove-2").await;
    totp(server, &other).await;
    let list = c.get("/me/passkeys").await;
    let li = list
        .body
        .find(&sigillr_private::passkey_short_id(&p1.credential_id()))
        .unwrap();
    let rest = &list.body[li..];
    let at = rest.find("action=\"/me/passkeys/").unwrap() + 21;
    let p1_id = rest[at..].split('/').next().unwrap().to_owned();
    let not_theirs = other
        .post_form(
            &format!("/me/passkeys/{p1_id}/remove"),
            &format!("csrf={}", server.csrf_token("s3", "passkey_remove")),
            false,
        )
        .await;
    assert_eq!(not_theirs.status, 404, "{}", not_theirs.body);
    rows(server, "passkeys", &x, 1);

    // Disable: identity 2 has two passkeys and a challenge row; delete_user removes all of it.
    for q in [
        SoftAuthenticator::new_es256(),
        SoftAuthenticator::new_ed25519(),
    ] {
        assert_eq!(
            add_passkey(&other, &authenticator(server, q), |r| r)
                .await
                .status,
            303
        );
    }
    let _ = other.get("/me/passkeys").await; // leaves a register challenge for identity 2
    rows(server, "passkeys", &y, 2);
    rows(server, "passkey_challenges", &y, 1);
    server
        .service
        .private
        .delete_user(&y)
        .await
        .expect("delete_user");
    for table in ["passkeys", "passkey_user_handles", "passkey_challenges"] {
        rows(server, table, &y, 0);
    }
    rows(server, "passkeys", &x, 1);
}
