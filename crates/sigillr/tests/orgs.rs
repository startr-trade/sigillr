//! FEAT-046: organisations and their members, over the real listener, the binary's service, a
//! temporary registry and PostgreSQL. Needs PostgreSQL: `make test-pg`.

mod support;

use std::sync::{Arc, Mutex, OnceLock};

use serde_json::json;
use sigillr_account::LoggedIn;
use sigillr_account::orgs::{self, OrgCode};
use sigillr_model::{AuditSink, IdentityStatus, MemoryAuditSink, Proofing, UserId};
use sigillr_store::layout;
use support::{Options, TestCa, TestServer};
use time::Duration;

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
        let buf = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&buf);
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::TRACE)
            .with_ansi(false)
            .with_writer(move || Capture(Arc::clone(&sink)))
            .finish();
        tracing::subscriber::set_global_default(subscriber).expect("one subscriber");
        buf
    })
    .clone()
}

// ---- helpers ----

fn user(s: &str) -> UserId {
    UserId::from_registry(s).expect("user_id")
}

/// The login of `identity`'s certificate for `user_id`, as the extractor builds it.
fn login_of(server: &TestServer, identity: &str, user_id: &str) -> LoggedIn {
    let now = server.clock.now();
    LoggedIn {
        user_id: user(user_id),
        key_fingerprint: TestCa::fingerprint(identity),
        cert_der_sha256: [0; 32],
        cert_not_after: now + Duration::days(365),
        proofing: Proofing::SelfAsserted,
        auth_time: now,
        notices: vec![],
    }
}

/// Registers `user_id` as a person with `identity`'s certificate.
async fn sign_up(server: &TestServer, identity: &str, user_id: &str) {
    let res = server
        .client(Some(identity))
        .post_json("/signup", support::with_ack(json!({ "user_id": user_id })))
        .await;
    assert_eq!(res.status, 201, "{user_id}: {}", res.body);
}

/// Registers `user_id` as an organisation with `identity`'s certificate and `code`.
async fn sign_up_org(
    server: &TestServer,
    identity: &str,
    user_id: &str,
    code: Option<&str>,
) -> support::client::Answer {
    let mut body = json!({ "user_id": user_id, "kind": "organisation" });
    if let Some(c) = code {
        body["org_code"] = c.into();
    }
    server
        .client(Some(identity))
        .post_json("/signup", support::with_ack(body))
        .await
}

/// A code issued by `issuer` (logged in with `identity`), grouped for showing.
async fn issue(server: &TestServer, identity: &str, issuer: &str) -> OrgCode {
    orgs::issue_code(&server.service.account, &login_of(server, identity, issuer))
        .await
        .expect("issue a code")
        .code
}

/// Sets `id`'s status by a fixture commit, and brings the index to it.
async fn set_status(server: &TestServer, id: &str, status: IdentityStatus) {
    server
        .service
        .account
        .commit_and_index(&user(id), move |e| {
            let mut r = e.identity().expect("identity").clone();
            r.status = status;
            e.put_identity(r)
        })
        .await
        .expect("status commit");
}

async fn revocation_rows(server: &TestServer, id: &str) -> i64 {
    server
        .db()
        .client()
        .await
        .query_one(
            "SELECT count(*) FROM sigillr_private.revocation_inputs WHERE user_id = $1",
            &[&id],
        )
        .await
        .expect("count")
        .get(0)
}

/// Nothing of `id` reached the registry: the head is `head` and no identity.yaml exists.
fn nothing_published(server: &TestServer, head: sigillr_model::CommitId, id: &str) {
    assert_eq!(server.head(), head, "{id}: nothing committed");
    assert!(
        server.read(&layout::identity_file(&user(id))).is_none(),
        "{id}: no identity.yaml"
    );
}

async fn ca_server(audit: Option<Arc<dyn AuditSink>>) -> TestServer {
    let server = TestServer::start_with(Options {
        accepted_issuers: Some(TestCa::root_path()),
        audit,
        ..Options::default()
    })
    .await;
    TestCa::serve_all(&server.fetch);
    server
}

// ---- T9: registering an organisation ----

/// R-1 (T9): an organisation registers with a code; its identity.yaml says so and the code is
/// spent.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn signup_registers_organisation() {
    let server = TestServer::start().await;
    sign_up(&server, "s1", "issuer-one").await;
    let code = issue(&server, "s1", "issuer-one").await;

    let res = sign_up_org(&server, "s2", "acme-org", Some(&code.display())).await;
    assert_eq!(res.status, 201, "{}", res.body);
    assert_eq!(res.json()["commit"], server.head().to_string());
    let yaml = String::from_utf8(
        server
            .read(&layout::identity_file(&user("acme-org")))
            .expect("identity.yaml"),
    )
    .unwrap();
    assert!(yaml.contains("kind: organisation"), "{yaml}");

    let codes = orgs::codes_of(
        &server.service.account,
        &login_of(&server, "s1", "issuer-one"),
    )
    .await
    .expect("codes");
    assert_eq!(codes.len(), 1);
    assert_eq!(codes[0].used_by, Some(user("acme-org")));
    // Nothing about the code reaches git.
    assert!(server.files_containing(code.as_str()).is_empty());
    assert!(server.files_containing(&code.display()).is_empty());
}

/// R-4: an organisation without a valid code from an active identity is refused, and nothing
/// is published or stored for it.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn organisation_signup_needs_invite_code() {
    let server = ca_server(None).await;
    sign_up(&server, "s1", "issuer-two").await;
    sign_up(&server, "s3", "issuer-gone").await;
    let account = &server.service.account;
    let now = server.clock.now();

    let refused = |res: &support::client::Answer, code: &str| {
        assert_eq!(res.status, 422, "{}", res.body);
        assert_eq!(res.json()["error"], code, "{}", res.body);
    };

    // No code, also from a CA-issued certificate: no revocation inputs are kept.
    let head = server.head();
    refused(
        &sign_up_org(&server, "s2", "no-code", None).await,
        "org_code_required",
    );
    nothing_published(&server, head, "no-code");
    refused(
        &sign_up_org(&server, "ca_good", "no-code-ca", None).await,
        "org_code_required",
    );
    nothing_published(&server, head, "no-code-ca");
    assert_eq!(revocation_rows(&server, "no-code-ca").await, 0);

    // Malformed and unknown codes.
    refused(
        &sign_up_org(&server, "s2", "bad-code", Some("abc")).await,
        "org_code_invalid",
    );
    nothing_published(&server, head, "bad-code");
    let unknown = OrgCode::random().expect("random");
    refused(
        &sign_up_org(&server, "s2", "unknown-code", Some(unknown.as_str())).await,
        "org_code_invalid",
    );
    nothing_published(&server, head, "unknown-code");

    // An expired code and a used one.
    let expired = OrgCode::random().expect("random");
    account
        .private
        .org_codes()
        .issue(
            &user("issuer-two"),
            expired.hash(),
            now - Duration::days(20),
            now - Duration::days(6),
            5,
            orgs::CODE_WINDOW,
        )
        .await
        .expect("an expired code");
    refused(
        &sign_up_org(&server, "s2", "late-code", Some(&expired.display())).await,
        "org_code_invalid",
    );
    nothing_published(&server, head, "late-code");
    let used = issue(&server, "s1", "issuer-two").await;
    account
        .private
        .org_codes()
        .take(used.hash(), &user("someone-else"), now)
        .await
        .expect("take")
        .expect("spent");
    refused(
        &sign_up_org(&server, "s2", "used-code", Some(used.as_str())).await,
        "org_code_invalid",
    );
    nothing_published(&server, head, "used-code");

    // A code whose issuer is no longer active.
    let orphan = issue(&server, "s3", "issuer-gone").await;
    set_status(&server, "issuer-gone", IdentityStatus::Disabled).await;
    let head = server.head();
    refused(
        &sign_up_org(&server, "s2", "orphan-code", Some(&orphan.display())).await,
        "org_code_invalid",
    );
    nothing_published(&server, head, "orphan-code");
    // ...and the refusal released it, so it is not spent.
    let rows = account
        .private
        .org_codes()
        .issued_by(&user("issuer-gone"), now - Duration::days(1))
        .await
        .expect("rows");
    assert!(rows.iter().all(|r| r.used_by.is_none()), "{rows:?}");

    // A valid code commits once.
    let good = issue(&server, "s1", "issuer-two").await;
    let res = sign_up_org(&server, "s2", "good-org", Some(&good.display())).await;
    assert_eq!(res.status, 201, "{}", res.body);
    assert!(
        server
            .read(&layout::identity_file(&user("good-org")))
            .is_some()
    );
    let head = server.head();
    refused(
        &sign_up_org(&server, "s4", "second-org", Some(&good.display())).await,
        "org_code_invalid",
    );
    nothing_published(&server, head, "second-org");

    // A person's sign-up ignores a code it is sent.
    let res = server
        .client(Some("s4"))
        .post_json(
            "/signup",
            support::with_ack(json!({"user_id": "plain-person", "org_code": "nonsense"})),
        )
        .await;
    assert_eq!(res.status, 201, "{}", res.body);
    // A kind that is neither is refused.
    let res = server
        .client(Some("s_short"))
        .post_json(
            "/signup",
            support::with_ack(json!({"user_id": "odd-kind", "kind": "robot"})),
        )
        .await;
    refused(&res, "invalid_kind");
}

/// R-4: a code never reaches a log line or an audit event, in any form.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn org_code_never_logged_or_audited() {
    let logs = captured_logs();
    let sink = Arc::new(MemoryAuditSink::new());
    let server = TestServer::start_with(Options {
        audit: Some(Arc::clone(&sink) as Arc<dyn AuditSink>),
        ..Options::default()
    })
    .await;
    sign_up(&server, "s1", "issuer-three").await;
    let code = issue(&server, "s1", "issuer-three").await;
    let res = sign_up_org(&server, "s2", "logged-org", Some(&code.display())).await;
    assert_eq!(res.status, 201, "{}", res.body);
    // Refused once more (now used), and with a typed form of it.
    let res = sign_up_org(
        &server,
        "s3",
        "again-org",
        Some(&code.as_str().to_lowercase()),
    )
    .await;
    assert_eq!(res.status, 422, "{}", res.body);

    let events = sink.events();
    let kinds: Vec<&str> = events.iter().map(|e| e.kind).collect();
    assert!(kinds.contains(&orgs::ORG_CODE_ISSUED), "{kinds:?}");
    assert!(kinds.contains(&orgs::ORG_CODE_USED), "{kinds:?}");
    let forms = [
        code.as_str().to_owned(),
        code.display(),
        code.as_str().to_lowercase(),
        code.display().to_lowercase(),
    ];
    let audited = format!("{events:?}");
    let logged = String::from_utf8_lossy(&logs.lock().unwrap()).into_owned();
    for f in &forms {
        assert!(
            !audited.contains(f.as_str()),
            "an audit event holds the code"
        );
        assert!(!logged.contains(f.as_str()), "a log line holds the code");
    }
    // The debug form of a code is redacted.
    assert_eq!(format!("{code:?}"), "OrgCode(..)");
}
