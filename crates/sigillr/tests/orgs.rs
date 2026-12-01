//! FEAT-046: organisations and their members, over the real listener, the binary's service, a
//! temporary registry and PostgreSQL. Needs PostgreSQL: `make test-pg`.

mod support;

use std::sync::{Arc, Mutex, OnceLock};

use serde_json::json;
use sigillr_account::LoggedIn;
use sigillr_account::orgs::{self, OrgCode};
use sigillr_model::{AuditSink, Clock as _, IdentityStatus, MemoryAuditSink, Proofing, UserId};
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

// ---- T4 and T5: invitations, acceptance, admins, removal, lookups ----

/// The acknowledgement of the current permanence notice, as an accept or a removal sends it.
fn ack() -> serde_json::Value {
    use sigillr_account::notice::{CURRENT, sha256_hex};
    json!({ "notice": { "version": CURRENT.version, "sha256": sha256_hex(&CURRENT) } })
}

/// An organisation `org` registered with `org_identity`'s certificate, with a code from `s1`'s
/// identity `issuer-x`, and persons registered with the other certificates.
async fn org_with_people(server: &TestServer, org: &str, people: &[(&str, &str)]) {
    sign_up(server, "s1", "issuer-x").await;
    let code = issue(server, "s1", "issuer-x").await;
    let res = sign_up_org(server, "s2", org, Some(&code.display())).await;
    assert_eq!(res.status, 201, "{}", res.body);
    for (identity, id) in people {
        sign_up(server, identity, id).await;
    }
}

/// `who` (with `identity`'s certificate) invites `member` into `org`; the invitation's id.
async fn invite(server: &TestServer, identity: &str, org: &str, member: &str) -> String {
    let res = server
        .client(Some(identity))
        .post_json(
            &format!("/v1/me/orgs/{org}/invites"),
            json!({ "member": member }),
        )
        .await;
    assert_eq!(res.status, 201, "{}", res.body);
    res.json()["invite_id"]
        .as_str()
        .expect("invite_id")
        .to_owned()
}

async fn accept(server: &TestServer, identity: &str, invite: &str) -> support::client::Answer {
    server
        .client(Some(identity))
        .post_json(&format!("/v1/me/invites/{invite}/accept"), ack())
        .await
}

fn identity_yaml(server: &TestServer, id: &str) -> String {
    String::from_utf8(
        server
            .read(&layout::identity_file(&user(id)))
            .expect("identity.yaml"),
    )
    .unwrap()
}

/// The ops the head commit added under `id`'s directory.
fn head_ops(server: &TestServer, id: &str) -> Vec<String> {
    let dir = format!("{}/", layout::ops_dir(&user(id)));
    let mut ops: Vec<String> = server
        .changed_by_head()
        .into_iter()
        .filter(|p| p.starts_with(&dir) && p.ends_with(".yaml"))
        .collect();
    ops.sort();
    ops.iter()
        .map(|p| String::from_utf8(server.read(p).expect("op")).unwrap())
        .collect()
}

/// R-1 (T4): pending invitations never reach git, and an expired invitation and another
/// person's are refused `404 invite_not_found`.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn invites_expire_and_wrong_member_refused() {
    let server = TestServer::start().await;
    org_with_people(
        &server,
        "inv-org",
        &[("s3", "inv-alice"), ("s4", "inv-bob")],
    )
    .await;
    let head = server.head();

    let for_alice = invite(&server, "s2", "inv-org", "inv-alice").await;
    // The same invitation again answers the pending one.
    assert_eq!(
        invite(&server, "s2", "inv-org", "inv-alice").await,
        for_alice
    );
    let for_bob = invite(&server, "s2", "inv-org", "inv-bob").await;
    assert_eq!(server.head(), head, "an invitation is not published");
    let sent = server
        .client(Some("s2"))
        .get_json("/v1/me/orgs/inv-org/invites")
        .await;
    assert_eq!(sent.json()["invites"].as_array().map(Vec::len), Some(2));
    let mine = server.client(Some("s3")).get_json("/v1/me/invites").await;
    assert_eq!(mine.json()["invites"][0]["org"], "inv-org", "{}", mine.body);

    // Bob cannot accept Alice's invitation.
    let res = accept(&server, "s4", &for_alice).await;
    assert_eq!(res.status, 404, "{}", res.body);
    assert_eq!(res.error(), "invite_not_found");
    assert_eq!(server.head(), head);
    // Bob declines his: nothing is published.
    let res = server
        .client(Some("s4"))
        .post_json(&format!("/v1/me/invites/{for_bob}/decline"), json!({}))
        .await;
    assert_eq!(res.status, 204, "{}", res.body);
    let res = accept(&server, "s4", &for_bob).await;
    assert_eq!(res.error(), "invite_not_found");
    assert_eq!(server.head(), head);

    // An expired invitation is refused.
    let account = &server.service.account;
    account
        .private
        .org_invites()
        .purge_expired(server.clock.now() + Duration::days(365))
        .await
        .expect("purge");
    let expired = account
        .private
        .org_invites()
        .create(
            &user("inv-org"),
            &user("inv-alice"),
            server.clock.now() - Duration::seconds(1),
        )
        .await
        .expect("an expired invitation");
    let res = accept(&server, "s3", &expired.id.to_string()).await;
    assert_eq!(res.status, 404, "{}", res.body);
    assert_eq!(res.error(), "invite_not_found");
    // An unknown id and a malformed one.
    for id in [orgs::Uuid::new_v4().to_string(), "nonsense".to_owned()] {
        let res = accept(&server, "s3", &id).await;
        assert_eq!(res.error(), "invite_not_found", "{id}");
    }
    assert_eq!(server.head(), head, "no refusal reaches git");
    assert!(
        server
            .files_containing("inv-bob")
            .iter()
            .all(|p| !p.contains("inv-org"))
    );
}

/// R-4 (T4): an identity that is not active issues no code.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn issue_code_refuses_inactive_identity() {
    let server = TestServer::start().await;
    sign_up(&server, "s1", "code-active").await;
    let res = server
        .client(Some("s1"))
        .post_json("/v1/me/org-codes", json!({}))
        .await;
    assert_eq!(res.status, 201, "{}", res.body);
    let code = res.json()["code"].as_str().expect("code").to_owned();
    assert_eq!(code.len(), 19, "{code}");
    let list = server.client(Some("s1")).get_json("/v1/me/org-codes").await;
    assert_eq!(list.json()["codes"].as_array().map(Vec::len), Some(1));
    assert!(!list.body.contains(&code), "the list never shows a code");

    // Set to a status that still logs in but is not active: refused.
    sign_up(&server, "s3", "code-leaving").await;
    set_status(&server, "code-leaving", IdentityStatus::Disabling).await;
    let res = server
        .client(Some("s3"))
        .post_json("/v1/me/org-codes", json!({}))
        .await;
    assert_eq!(res.status, 403, "{}", res.body);
    assert_eq!(res.error(), "identity_not_active");
    // A disabled identity is refused too (at the login already).
    set_status(&server, "code-active", IdentityStatus::Disabled).await;
    let res = server
        .client(Some("s1"))
        .post_json("/v1/me/org-codes", json!({}))
        .await;
    assert_eq!(res.status, 403, "{}", res.body);
    // The account rule itself refuses it whatever the login says.
    let err = orgs::issue_code(
        &server.service.account,
        &login_of(&server, "s1", "code-active"),
    )
    .await
    .expect_err("not active");
    assert!(matches!(err, orgs::OrgError::NotActive), "{err:?}");
}

/// R-1: an admin's invitation, accepted by the member logged in with their bound key, commits
/// the membership: the organisation's identity.yaml lists them and a member-add op records the
/// key they accepted with.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn member_added_on_acceptance() {
    let server = TestServer::start().await;
    org_with_people(&server, "add-org", &[("s3", "add-alice")]).await;
    let id = invite(&server, "s2", "add-org", "add-alice").await;
    let res = accept(&server, "s3", &id).await;
    assert_eq!(res.status, 200, "{}", res.body);
    let body = res.json();
    assert_eq!(body["commit"], server.head().to_string());
    assert_eq!(body["org"], "add-org");
    assert_eq!(body["member"], "add-alice");

    let yaml = identity_yaml(&server, "add-org");
    assert!(yaml.contains("members:"), "{yaml}");
    assert!(yaml.contains("add-alice"), "{yaml}");
    let ops = head_ops(&server, "add-org");
    assert_eq!(ops.len(), 1, "{ops:?}");
    assert!(ops[0].contains("op: member-add"), "{}", ops[0]);
    assert!(ops[0].contains("member: add-alice"), "{}", ops[0]);
    let fp = TestCa::fingerprint("s3").to_string();
    assert!(ops[0].contains(&fp), "accepted_with: {}", ops[0]);
    // The commit is signed like every registry commit, and the invitation is gone.
    assert!(
        server
            .service
            .account
            .private
            .org_invites()
            .pending_for(&user("add-alice"), server.clock.now())
            .await
            .expect("pending")
            .is_empty()
    );
    // Accepting again: the invitation is spent.
    assert_eq!(accept(&server, "s3", &id).await.error(), "invite_not_found");
}

/// R-1: a member given the admin role by the organisation's login invites and removes with
/// their own key, and after the role is taken away is refused.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn admin_member_invites_and_removes() {
    let server = TestServer::start().await;
    org_with_people(
        &server,
        "adm-org",
        &[
            ("s3", "adm-alice"),
            ("s4", "adm-bob"),
            ("s_short", "adm-carol"),
        ],
    )
    .await;
    for (identity, who) in [("s3", "adm-alice"), ("s4", "adm-bob")] {
        let id = invite(&server, "s2", "adm-org", who).await;
        assert_eq!(accept(&server, identity, &id).await.status, 200);
    }
    // A member without the role has no powers.
    let res = server
        .client(Some("s3"))
        .post_json(
            "/v1/me/orgs/adm-org/invites",
            json!({ "member": "adm-carol" }),
        )
        .await;
    assert_eq!(res.status, 403, "{}", res.body);
    assert_eq!(res.error(), "not_admin");

    // The organisation's login gives Alice the role.
    let mut body = ack();
    body["admin"] = true.into();
    let res = server
        .client(Some("s2"))
        .send_json("PUT", "/v1/me/orgs/adm-org/admins/adm-alice", body.clone())
        .await;
    assert_eq!(res.status, 200, "{}", res.body);
    assert!(res.json()["commit"].is_string());
    assert!(identity_yaml(&server, "adm-org").contains("admins:"));
    // Again: nothing changes.
    let res = server
        .client(Some("s2"))
        .send_json("PUT", "/v1/me/orgs/adm-org/admins/adm-alice", body)
        .await;
    assert_eq!(
        res.json()["commit"],
        serde_json::Value::Null,
        "{}",
        res.body
    );

    // Alice invites Carol and removes Bob with her own key.
    let id = invite(&server, "s3", "adm-org", "adm-carol").await;
    assert_eq!(accept(&server, "s_short", &id).await.status, 200);
    let res = server
        .client(Some("s3"))
        .send_json("DELETE", "/v1/me/orgs/adm-org/members/adm-bob", ack())
        .await;
    assert_eq!(res.status, 200, "{}", res.body);
    let ops = head_ops(&server, "adm-org");
    let removal = ops.last().expect("an op");
    assert!(removal.contains("op: member-remove"), "{removal}");
    assert!(removal.contains("acting: adm-alice"), "{removal}");
    assert!(!identity_yaml(&server, "adm-org").contains("adm-bob"));
    // Removing a non-member.
    let res = server
        .client(Some("s3"))
        .send_json("DELETE", "/v1/me/orgs/adm-org/members/adm-bob", ack())
        .await;
    assert_eq!(res.error(), "not_a_member");

    // The organisation's login takes the role away: Alice is refused.
    let mut body = ack();
    body["admin"] = false.into();
    let res = server
        .client(Some("s2"))
        .send_json("PUT", "/v1/me/orgs/adm-org/admins/adm-alice", body)
        .await;
    assert_eq!(res.status, 200, "{}", res.body);
    let res = server
        .client(Some("s3"))
        .post_json(
            "/v1/me/orgs/adm-org/invites",
            json!({ "member": "adm-bob" }),
        )
        .await;
    assert_eq!(res.status, 403, "{}", res.body);
    assert_eq!(res.error(), "not_admin");
}

/// R-1: admin rights are read from the registry head, never from the index: a role taken away
/// by a commit the index has not seen yet stops working at once.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn admin_rights_read_from_registry_head() {
    let server = TestServer::start_with_env(
        Options::default(),
        &[("SIGILLR_INDEX_FOLLOW_INTERVAL", "1h")],
    )
    .await;
    org_with_people(
        &server,
        "head-org",
        &[("s3", "head-alice"), ("s4", "head-bob")],
    )
    .await;
    let id = invite(&server, "s2", "head-org", "head-alice").await;
    assert_eq!(accept(&server, "s3", &id).await.status, 200);
    let mut body = ack();
    body["admin"] = true.into();
    let res = server
        .client(Some("s2"))
        .send_json("PUT", "/v1/me/orgs/head-org/admins/head-alice", body)
        .await;
    assert_eq!(res.status, 200, "{}", res.body);

    // A fixture commit takes the role, and the index is not told.
    let account = &server.service.account;
    account
        .registry
        .commit(&user("head-org"), server.clock.now(), |e| {
            let mut r = e.identity().expect("org").clone();
            r.admins.clear();
            e.put_identity(r)
        })
        .expect("fixture commit");
    let (refs, _) = account
        .index
        .memberships_of(&user("head-alice"))
        .await
        .expect("index");
    assert!(refs[0].admin, "the index still lists the role");

    let res = server
        .client(Some("s3"))
        .post_json(
            "/v1/me/orgs/head-org/invites",
            json!({ "member": "head-bob" }),
        )
        .await;
    assert_eq!(res.status, 403, "{}", res.body);
    assert_eq!(res.error(), "not_admin");
}

/// The invitations open for `who`.
async fn pending(server: &TestServer, who: &str) -> Vec<sigillr_private::Invite> {
    server
        .service
        .account
        .private
        .org_invites()
        .pending_for(&user(who), server.clock.now())
        .await
        .expect("pending")
}

/// R-1: what accept answers for each failure, and whether it puts the invitation back.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn accept_failure_mapping() {
    let server = TestServer::start().await;
    org_with_people(&server, "map-org", &[("s3", "map-alice")]).await;
    let account = &server.service.account;

    // The notice not acknowledged: 422, the invitation is back. An identity registered before
    // any acknowledgement (straight through the registry) has none.
    let key = sigillr_testkit::keys::new_key(sigillr_testkit::keys::Alg::P256, server.clock.now());
    let key_fp = key.fingerprint;
    let c = account
        .registry
        .register(
            sigillr_store::Register {
                user_id: user("map-noack"),
                kind: sigillr_model::Kind::Person,
                pseudonym: None,
                tags: Vec::new(),
                key,
                notice_version: None,
                binding_until: None,
            },
            server.clock.now(),
        )
        .expect("register");
    account
        .index
        .apply(account.registry.reader(), c.commit)
        .await
        .expect("apply");
    let mut noack = login_of(&server, "s1", "map-noack");
    noack.key_fingerprint = key_fp;
    let inv = orgs::invite(
        account,
        &login_of(&server, "s2", "map-org"),
        &user("map-org"),
        &user("map-noack"),
    )
    .await
    .expect("invite");
    let stale = sigillr_account::NoticeAck {
        version: 0,
        sha256: String::new(),
    };
    let err = orgs::accept(account, &noack, inv.id, &stale)
        .await
        .expect_err("notice required");
    assert_eq!(
        sigillr_web::api::orgs::org_error(&err).status().as_u16(),
        422,
        "{err:?}"
    );
    assert_eq!(pending(&server, "map-noack").await.len(), 1, "restored");

    // The member has no identity.yaml at head: 403 identity_not_active, the invitation is back.
    let ghost = account
        .private
        .org_invites()
        .create(
            &user("map-org"),
            &user("map-ghost"),
            server.clock.now() + Duration::days(1),
        )
        .await
        .expect("an invitation");
    let err = orgs::accept(
        account,
        &login_of(&server, "s4", "map-ghost"),
        ghost.id,
        &stale,
    )
    .await
    .expect_err("no identity");
    assert!(matches!(err, orgs::OrgError::NotActive), "{err:?}");
    assert_eq!(
        sigillr_web::api::orgs::org_error(&err).status().as_u16(),
        403
    );
    assert_eq!(pending(&server, "map-ghost").await.len(), 1, "restored");

    // A second accept of one invitation at once: one of them gets 404 from the take.
    let id = invite(&server, "s2", "map-org", "map-alice").await;
    let (a, b) = tokio::join!(accept(&server, "s3", &id), accept(&server, "s3", &id));
    let mut statuses = [a.status, b.status];
    statuses.sort_unstable();
    assert_eq!(statuses, [200, 404], "{} / {}", a.body, b.body);

    // The organisation is not active any more: 404 not_an_organisation, and the invitation is
    // not put back (it can never be accepted).
    let again = account
        .private
        .org_invites()
        .create(
            &user("map-org"),
            &user("map-noack"),
            server.clock.now() + Duration::days(1),
        )
        .await
        .expect("an invitation");
    set_status(&server, "map-org", IdentityStatus::Disabling).await;
    let err = orgs::accept(account, &noack, again.id, &stale)
        .await
        .expect_err("organisation not active");
    assert!(matches!(err, orgs::OrgError::NotAnOrganisation), "{err:?}");
    assert_eq!(
        sigillr_web::api::orgs::org_error(&err).status().as_u16(),
        404
    );
    assert!(
        pending(&server, "map-noack").await.is_empty(),
        "not restored"
    );
}

/// R-2: after acceptance, a lookup of the member's key lists the organisation.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn lookup_reports_memberships() {
    let server = TestServer::start().await;
    org_with_people(&server, "look-org", &[("s3", "look-alice")]).await;
    let fp = TestCa::fingerprint("s3");
    let before = server.public().get_json(&format!("/v1/keys/{fp}")).await;
    assert_eq!(before.json()["memberships"], json!([]), "{}", before.body);
    let id = invite(&server, "s2", "look-org", "look-alice").await;
    assert_eq!(accept(&server, "s3", &id).await.status, 200);

    let res = server.public().get_json(&format!("/v1/keys/{fp}")).await;
    assert_eq!(res.status, 200, "{}", res.body);
    let m = res.json()["memberships"].clone();
    assert_eq!(m.as_array().map(Vec::len), Some(1), "{m}");
    assert_eq!(m[0]["org_user_id"], "look-org");
    assert_eq!(m[0]["admin"], false);
    let id = server.public().get_json("/v1/identities/look-alice").await;
    assert_eq!(id.json()["memberships"], m);
    let members = server.public().get_json("/v1/orgs/look-org/members").await;
    assert_eq!(
        members.json()["members"][0]["user_id"],
        "look-alice",
        "{}",
        members.body
    );
}

/// R-3: a removal commits a member-remove op, the member leaves `members` (and `admins`), and
/// the next lookup no longer reports the organisation.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn member_removed_stops_reporting() {
    let server = TestServer::start().await;
    org_with_people(&server, "rm-org", &[("s3", "rm-alice")]).await;
    let id = invite(&server, "s2", "rm-org", "rm-alice").await;
    assert_eq!(accept(&server, "s3", &id).await.status, 200);
    let mut body = ack();
    body["admin"] = true.into();
    let res = server
        .client(Some("s2"))
        .send_json("PUT", "/v1/me/orgs/rm-org/admins/rm-alice", body)
        .await;
    assert_eq!(res.status, 200, "{}", res.body);

    let res = server
        .client(Some("s2"))
        .send_json("DELETE", "/v1/me/orgs/rm-org/members/rm-alice", ack())
        .await;
    assert_eq!(res.status, 200, "{}", res.body);
    assert_eq!(res.json()["commit"], server.head().to_string());
    let ops = head_ops(&server, "rm-org");
    assert!(
        ops.iter().any(|o| o.contains("op: member-remove")),
        "{ops:?}"
    );
    let yaml = identity_yaml(&server, "rm-org");
    assert!(!yaml.contains("rm-alice"), "members and admins: {yaml}");

    let fp = TestCa::fingerprint("s3");
    let res = server.public().get_json(&format!("/v1/keys/{fp}")).await;
    assert_eq!(res.json()["memberships"], json!([]), "{}", res.body);
    let members = server.public().get_json("/v1/orgs/rm-org/members").await;
    assert_eq!(members.json()["members"], json!([]), "{}", members.body);
}
