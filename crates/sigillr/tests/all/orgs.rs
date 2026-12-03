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
    let res = support::sign_up_published(
        &server.client(Some(identity)),
        json!({ "user_id": user_id }),
    )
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
    support::sign_up_published(&server.client(Some(identity)), body).await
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
    assert_eq!(res.json()["status"], "provisional");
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

// ---- FTR-034: leave, the last admin, batch removal, the account notices ----

fn ack_now() -> sigillr_account::NoticeAck {
    sigillr_account::NoticeAck::of(&sigillr_account::notice::CURRENT)
}

/// `org` (registered with `s2`) with each of `people` (certificate, user_id) a member, by
/// invitation and acceptance.
async fn org_with_members(server: &TestServer, org: &str, people: &[(&str, &str)]) {
    org_with_people(server, org, people).await;
    for (identity, id) in people {
        let inv = invite(server, "s2", org, id).await;
        assert_eq!(accept(server, identity, &inv).await.status, 200);
    }
}

/// Gives `member` of `org` the admin role, as the organisation's login.
async fn make_admin(server: &TestServer, org: &str, member: &str) {
    orgs::set_admin(
        &server.service.account,
        &login_of(server, "s2", org),
        &user(org),
        &user(member),
        true,
        &ack_now(),
    )
    .await
    .expect("admin role");
}

/// Revokes every login key of `id` by a fixture commit.
fn revoke_keys(server: &TestServer, id: &str) {
    let at = server.clock.now();
    server
        .service
        .account
        .registry
        .commit(&user(id), at, |e| {
            let keys: Vec<sigillr_model::KeyRecord> = e.keys().cloned().collect();
            for mut k in keys {
                let seq = e.push_op(
                    sigillr_model::OpKind::REVOKE,
                    sigillr_model::By::User,
                    Some(k.fingerprint),
                    sigillr_model::Mapping::new(),
                )?;
                k.status = sigillr_model::KeyStatus::Revoked;
                k.revoked = Some(sigillr_model::Revocation {
                    at,
                    by: sigillr_model::By::User,
                    reason: "user".into(),
                    op: seq,
                });
                e.put_key(k)?;
            }
            Ok(())
        })
        .expect("revoke");
}

/// A hook that commits an unrelated op on `org` on the attempts in `on`.
fn race_on(
    server: &TestServer,
    org: &str,
    on: &'static [usize],
) -> Arc<dyn Fn(usize) + Send + Sync> {
    let reg = Arc::clone(&server.service.account.registry);
    let org = user(org);
    let clock = Arc::clone(&server.service.account.clock);
    Arc::new(move |attempt| {
        if on.contains(&attempt) {
            reg.commit(&org, clock.now(), |e| {
                e.push_op(
                    sigillr_model::OpKind::new_static("profile_edit"),
                    sigillr_model::By::User,
                    None,
                    sigillr_model::Mapping::new(),
                )?;
                Ok(())
            })
            .expect("racing commit");
        }
    })
}

/// FTR-034 R-1.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn member_leaves_with_own_key() {
    let server = TestServer::start().await;
    org_with_members(&server, "lv-org", &[("s3", "lv-alice"), ("s4", "lv-bob")]).await;
    make_admin(&server, "lv-org", "lv-alice").await;
    let c = orgs::leave(
        &server.service.account,
        &login_of(&server, "s3", "lv-alice"),
        &user("lv-org"),
        &ack_now(),
    )
    .await
    .expect("left");
    assert_eq!(server.head(), c.commit);
    let yaml = identity_yaml(&server, "lv-org");
    assert!(
        !yaml.contains("lv-alice"),
        "member and admin role gone: {yaml}"
    );
    assert!(yaml.contains("lv-bob"), "{yaml}");
}

/// FTR-034 R-1.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn member_leave_op_names_member_and_key() {
    let server = TestServer::start().await;
    org_with_members(&server, "lk-org", &[("s3", "lk-alice")]).await;
    let res = server
        .client(Some("s3"))
        .send_json("DELETE", "/v1/me/orgs/lk-org/membership", ack())
        .await;
    assert_eq!(res.status, 200, "{}", res.body);
    let ops = head_ops(&server, "lk-org");
    let op = ops.last().expect("an op");
    let fp = TestCa::fingerprint("s3").to_string();
    assert!(op.contains("op: member-leave"), "{op}");
    assert!(op.contains("by: user"), "{op}");
    assert!(op.contains("member: lk-alice"), "{op}");
    assert!(op.contains(&format!("left_with: {fp}")), "{op}");
    assert!(op.contains(&format!("key: {fp}")), "{op}");
    assert!(!op.contains("acting:"), "{op}");
}

/// FTR-034 R-1.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn leave_needs_the_permanence_ack() {
    let server = TestServer::start().await;
    org_with_people(&server, "la-org", &[]).await;
    let account = &server.service.account;
    // A member registered straight through the registry has acknowledged nothing.
    let key = sigillr_testkit::keys::new_key(sigillr_testkit::keys::Alg::P256, server.clock.now());
    let key_fp = key.fingerprint;
    let c = account
        .registry
        .register(
            sigillr_store::Register {
                user_id: user("la-noack"),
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
    account
        .commit_and_index(&user("la-org"), |e| {
            let mut r = e.identity().expect("org").clone();
            r.members = vec![user("la-noack")];
            e.put_identity(r)?;
            let mut d = sigillr_model::Mapping::new();
            d.insert("member", "la-noack");
            e.push_op(orgs::MEMBER_ADD, sigillr_model::By::User, None, d)?;
            Ok(())
        })
        .await
        .expect("listed");
    let mut who = login_of(&server, "s1", "la-noack");
    who.key_fingerprint = key_fp;
    let head = server.head();
    let stale = sigillr_account::NoticeAck {
        version: 0,
        sha256: String::new(),
    };
    let err = orgs::leave(account, &who, &user("la-org"), &stale)
        .await
        .expect_err("notice required");
    assert!(matches!(err, orgs::OrgError::Notice(_)), "{err:?}");
    assert_eq!(server.head(), head, "nothing committed");
    orgs::leave(account, &who, &user("la-org"), &ack_now())
        .await
        .expect("left with the acknowledgement");
}

/// FTR-034 R-1.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn leave_by_a_non_member_is_refused() {
    let server = TestServer::start().await;
    org_with_members(&server, "ln-org", &[("s3", "ln-alice")]).await;
    sign_up(&server, "s4", "ln-bob").await;
    let account = &server.service.account;
    let head = server.head();
    for (identity, who) in [("s4", "ln-bob"), ("s2", "ln-org")] {
        let err = orgs::leave(
            account,
            &login_of(&server, identity, who),
            &user("ln-org"),
            &ack_now(),
        )
        .await
        .expect_err("not a member");
        assert!(matches!(err, orgs::OrgError::NotAMember), "{who}: {err:?}");
    }
    assert_eq!(server.head(), head);
    // Leaving twice: the second time is NotAMember and writes nothing.
    let alice = login_of(&server, "s3", "ln-alice");
    orgs::leave(account, &alice, &user("ln-org"), &ack_now())
        .await
        .expect("left");
    let head = server.head();
    let err = orgs::leave(account, &alice, &user("ln-org"), &ack_now())
        .await
        .expect_err("again");
    assert!(matches!(err, orgs::OrgError::NotAMember), "{err:?}");
    assert_eq!(server.head(), head);
    // No route takes a member name: the JSON route leaves for the login only.
    let res = server
        .client(Some("s4"))
        .send_json("DELETE", "/v1/me/orgs/ln-org/membership", ack())
        .await;
    assert_eq!(res.status, 404, "{}", res.body);
    assert_eq!(res.error(), "not_a_member");
}

/// FTR-034 R-1.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn leave_retries_once_on_a_concurrent_change() {
    let server = TestServer::start().await;
    org_with_members(&server, "lr-org", &[("s3", "lr-alice"), ("s4", "lr-bob")]).await;
    let account = &server.service.account;
    orgs::testing::leave_racing(
        account,
        &login_of(&server, "s3", "lr-alice"),
        &user("lr-org"),
        &ack_now(),
        race_on(&server, "lr-org", &[0]),
    )
    .await
    .expect("one retry, then left");
    assert!(head_ops(&server, "lr-org")[0].contains("op: member-leave"));
    assert!(!identity_yaml(&server, "lr-org").contains("lr-alice"));
    let err = orgs::testing::leave_racing(
        account,
        &login_of(&server, "s4", "lr-bob"),
        &user("lr-org"),
        &ack_now(),
        race_on(&server, "lr-org", &[0, 1]),
    )
    .await
    .expect_err("two concurrent changes");
    assert!(matches!(err, orgs::OrgError::Conflict), "{err:?}");
    assert!(identity_yaml(&server, "lr-org").contains("lr-bob"));
}

/// FTR-034 R-3: a removal that read a valid organisation key and lost the race to the key's
/// revocation retries and is refused.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn org_key_revocation_races_the_removal() {
    let server = TestServer::start().await;
    org_with_members(&server, "rk-org", &[("s3", "rk-alice"), ("s4", "rk-bob")]).await;
    make_admin(&server, "rk-org", "rk-alice").await;
    let account = &server.service.account;
    let reg = Arc::clone(&account.registry);
    let clock = Arc::clone(&account.clock);
    let race: Arc<dyn Fn(usize) + Send + Sync> = Arc::new(move |attempt| {
        if attempt == 0 {
            let at = clock.now();
            reg.commit(&user("rk-org"), at, |e| {
                let keys: Vec<sigillr_model::KeyRecord> = e.keys().cloned().collect();
                for mut k in keys {
                    let seq = e.push_op(
                        sigillr_model::OpKind::REVOKE,
                        sigillr_model::By::User,
                        Some(k.fingerprint),
                        sigillr_model::Mapping::new(),
                    )?;
                    k.status = sigillr_model::KeyStatus::Revoked;
                    k.revoked = Some(sigillr_model::Revocation {
                        at,
                        by: sigillr_model::By::User,
                        reason: "user".into(),
                        op: seq,
                    });
                    e.put_key(k)?;
                }
                Ok(())
            })
            .expect("revoke");
        }
    });
    let err = orgs::testing::remove_member_racing(
        account,
        &login_of(&server, "s3", "rk-alice"),
        &user("rk-org"),
        &user("rk-alice"),
        &ack_now(),
        race,
    )
    .await
    .expect_err("the only admin without a valid key");
    assert!(matches!(err, orgs::OrgError::LastAdmin), "{err:?}");
    assert!(identity_yaml(&server, "rk-org").contains("rk-alice"));
    // Another member may still go.
    orgs::remove_member(
        account,
        &login_of(&server, "s3", "rk-alice"),
        &user("rk-org"),
        &user("rk-bob"),
        orgs::RemovalInput::default(),
        &ack_now(),
    )
    .await
    .expect("not an admin");
    // And the JSON route answers 409 last_admin with its text.
    let res = server
        .client(Some("s3"))
        .send_json("DELETE", "/v1/me/orgs/rk-org/membership", ack())
        .await;
    assert_eq!(res.status, 409, "{}", res.body);
    assert_eq!(res.error(), "last_admin");
    assert!(res.body.contains("renew the organisation"), "{}", res.body);
}

fn batch_ids(ids: &[&str]) -> Vec<UserId> {
    ids.iter().map(|i| user(i)).collect()
}

/// FTR-034 R-11.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn batch_refuses_unknown_and_non_members() {
    let server = TestServer::start().await;
    org_with_members(&server, "bu-org", &[("s3", "bu-alice")]).await;
    sign_up(&server, "s4", "bu-bob").await;
    let account = &server.service.account;
    let head = server.head();
    let err = orgs::remove_members(
        account,
        &login_of(&server, "s2", "bu-org"),
        &user("bu-org"),
        &batch_ids(&["bu-alice", "bu-bob", "bu-nobody"]),
        orgs::RemovalInput::default(),
        &ack_now(),
    )
    .await
    .expect_err("not members");
    match err {
        orgs::OrgError::BatchNotMembers(ids) => {
            assert_eq!(ids, batch_ids(&["bu-bob", "bu-nobody"]))
        }
        e => panic!("{e:?}"),
    }
    assert_eq!(server.head(), head, "nothing written");
    // A member who is not an admin may not remove anybody.
    let err = orgs::remove_members(
        account,
        &login_of(&server, "s3", "bu-alice"),
        &user("bu-org"),
        &batch_ids(&["bu-alice"]),
        orgs::RemovalInput::default(),
        &ack_now(),
    )
    .await
    .expect_err("not an admin");
    assert!(matches!(err, orgs::OrgError::NotAdmin), "{err:?}");
}

/// FTR-034 R-11.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn batch_removal_publishes_one_op_naming_every_member() {
    let server = TestServer::start().await;
    org_with_members(
        &server,
        "bp-org",
        &[
            ("s3", "bp-alice"),
            ("s4", "bp-bob"),
            ("s_short", "bp-carol"),
        ],
    )
    .await;
    make_admin(&server, "bp-org", "bp-alice").await;
    let account = &server.service.account;
    let preview = orgs::preview_batch(
        account,
        &login_of(&server, "s3", "bp-alice"),
        &user("bp-org"),
        b"user_id\r\nbp-carol\r\nbp-bob\r\n",
    )
    .await
    .expect("preview");
    assert_eq!(preview.members, batch_ids(&["bp-bob", "bp-carol"]));
    assert_eq!(preview.admins_among, 0);
    orgs::remove_members(
        account,
        &login_of(&server, "s3", "bp-alice"),
        &user("bp-org"),
        &preview.members,
        orgs::RemovalInput::default(),
        &ack_now(),
    )
    .await
    .expect("removed");
    let ops = head_ops(&server, "bp-org");
    assert_eq!(ops.len(), 1, "{ops:?}");
    let op = &ops[0];
    assert!(op.contains("op: member-remove-batch"), "{op}");
    assert!(op.contains("- bp-bob"), "{op}");
    assert!(op.contains("- bp-carol"), "{op}");
    assert!(op.contains("count: 2"), "{op}");
    assert!(op.contains("acting: bp-alice"), "{op}");
    assert!(
        op.contains(&format!("key: {}", TestCa::fingerprint("s3"))),
        "{op}"
    );
    let yaml = identity_yaml(&server, "bp-org");
    assert!(
        !yaml.contains("bp-bob") && !yaml.contains("bp-carol"),
        "{yaml}"
    );
    assert!(yaml.contains("bp-alice"), "{yaml}");
}

/// FTR-034 R-11.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn batch_removal_retries_once_on_a_concurrent_change() {
    let server = TestServer::start().await;
    org_with_members(
        &server,
        "br-org",
        &[
            ("s3", "br-alice"),
            ("s4", "br-bob"),
            ("s_short", "br-carol"),
        ],
    )
    .await;
    let account = &server.service.account;
    let org_login = login_of(&server, "s2", "br-org");
    orgs::testing::remove_members_racing(
        account,
        &org_login,
        &user("br-org"),
        &batch_ids(&["br-alice"]),
        &ack_now(),
        race_on(&server, "br-org", &[0]),
    )
    .await
    .expect("one retry, then removed");
    let err = orgs::testing::remove_members_racing(
        account,
        &org_login,
        &user("br-org"),
        &batch_ids(&["br-bob"]),
        &ack_now(),
        race_on(&server, "br-org", &[0, 1]),
    )
    .await
    .expect_err("two concurrent changes");
    assert!(matches!(err, orgs::OrgError::Conflict), "{err:?}");
    // A member who leaves between the read and the write: the re-read refuses the batch.
    let reg = Arc::clone(&account.registry);
    let clock = Arc::clone(&account.clock);
    let leaves: Arc<dyn Fn(usize) + Send + Sync> = Arc::new(move |attempt| {
        if attempt == 0 {
            reg.commit(&user("br-org"), clock.now(), |e| {
                let mut r = e.identity().expect("org").clone();
                r.members.retain(|m| m.as_str() != "br-carol");
                e.put_identity(r)?;
                let mut d = sigillr_model::Mapping::new();
                d.insert("member", "br-carol");
                e.push_op(orgs::MEMBER_LEAVE, sigillr_model::By::User, None, d)?;
                Ok(())
            })
            .expect("leave");
        }
    });
    let head = server.head();
    let err = orgs::testing::remove_members_racing(
        account,
        &org_login,
        &user("br-org"),
        &batch_ids(&["br-bob", "br-carol"]),
        &ack_now(),
        leaves,
    )
    .await
    .expect_err("carol left meanwhile");
    assert!(matches!(err, orgs::OrgError::BatchNotMembers(_)), "{err:?}");
    assert_ne!(server.head(), head, "only the racing commit");
    assert!(identity_yaml(&server, "br-org").contains("br-bob"));
}

/// FTR-034 R-11.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn batch_removal_audits_each_member() {
    let sink = Arc::new(MemoryAuditSink::new());
    let server = TestServer::start_with(Options {
        audit: Some(Arc::clone(&sink) as Arc<dyn AuditSink>),
        ..Options::default()
    })
    .await;
    org_with_members(&server, "ba-org", &[("s3", "ba-alice"), ("s4", "ba-bob")]).await;
    let before = sink.events().len();
    orgs::remove_members(
        &server.service.account,
        &login_of(&server, "s2", "ba-org"),
        &user("ba-org"),
        &batch_ids(&["ba-alice", "ba-bob"]),
        orgs::RemovalInput::default(),
        &ack_now(),
    )
    .await
    .expect("removed");
    let events = sink.events();
    let removed: Vec<_> = events[before..]
        .iter()
        .filter(|e| e.kind == orgs::ORG_MEMBER_REMOVED)
        .collect();
    assert_eq!(removed.len(), 2);
    let named = format!("{removed:?}");
    assert!(
        named.contains("ba-alice") && named.contains("ba-bob"),
        "{named}"
    );
    assert!(named.contains("ba-org"), "{named}");
}

/// FTR-034 R-11: the ordinary reader (signature and chain checks included) reads the batch op.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn batch_op_is_read_back_by_the_ordinary_reader() {
    let server = TestServer::start().await;
    org_with_members(&server, "bo-org", &[("s3", "bo-alice"), ("s4", "bo-bob")]).await;
    let account = &server.service.account;
    orgs::remove_members(
        account,
        &login_of(&server, "s2", "bo-org"),
        &user("bo-org"),
        &batch_ids(&["bo-alice", "bo-bob"]),
        orgs::RemovalInput::default(),
        &ack_now(),
    )
    .await
    .expect("removed");
    let reader = account.registry.reader();
    let snap = reader
        .snapshot(reader.head().expect("head"))
        .expect("snapshot");
    let dir = snap.identity(&user("bo-org")).expect("read").expect("org");
    let op = dir.ops.last().expect("op");
    assert_eq!(op.op, orgs::MEMBER_REMOVE_BATCH);
    match op.detail.get("members") {
        Some(sigillr_model::Value::Seq(v)) => {
            let names: Vec<&str> = v.iter().filter_map(|x| x.as_str()).collect();
            assert_eq!(names, ["bo-alice", "bo-bob"]);
        }
        other => panic!("{other:?}"),
    }
    // The index follows it: two removed spans.
    account
        .index
        .apply(reader, reader.head().expect("head"))
        .await
        .expect("apply");
    let page = account
        .index
        .former_members(&user("bo-org"), None, 50)
        .await
        .expect("former");
    assert_eq!(page.former.len(), 2);
}

/// FTR-034 R-4: the account page of a member of a parked organisation has the tile.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn me_page_shows_the_organisations_tile() {
    let server = TestServer::start().await;
    org_with_members(&server, "mp-org", &[("s3", "mp-alice")]).await;
    let me = server.client(Some("s3")).get("/me").await;
    assert!(
        !me.body.contains("data-tile=\"organisations\""),
        "{}",
        me.body
    );
    let now = server.clock.now();
    server
        .service
        .account
        .commit_and_index(&user("mp-org"), move |e| {
            let r = e.identity().expect("org").clone();
            let from = e.snapshot().commit;
            e.park(sigillr_model::ParkedRecord {
                user_id: r.user_id,
                kind: r.kind,
                proofing: r.proofing,
                parked_at: now,
                no_valid_key_since: now,
                parked_from: from,
                last_op: sigillr_model::OpSeq::FIRST,
                keys: vec![],
            })
            .map(|_| ())
        })
        .await
        .expect("park");
    let me = server.client(Some("s3")).get("/me").await;
    assert_eq!(me.status, 200);
    assert!(
        me.body.contains("data-tile=\"organisations\""),
        "{}",
        me.body
    );
    assert!(me.body.contains("was parked on"), "{}", me.body);
}

/// FTR-034 R-12: a member an admin removed sees the removal on their account page.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn me_page_shows_the_removal_notice() {
    let server = TestServer::start().await;
    org_with_members(&server, "mr-org", &[("s3", "mr-alice")]).await;
    let res = server
        .client(Some("s2"))
        .send_json("DELETE", "/v1/me/orgs/mr-org/members/mr-alice", ack())
        .await;
    assert_eq!(res.status, 200, "{}", res.body);
    let account = &server.service.account;
    let reader = account.registry.reader();
    account
        .index
        .apply(reader, reader.head().expect("head"))
        .await
        .expect("apply");
    let me = server.client(Some("s3")).get("/me").await;
    assert_eq!(me.status, 200);
    assert!(
        me.body.contains("data-tile=\"organisations\""),
        "{}",
        me.body
    );
    assert!(me.body.contains("removed you on"), "{}", me.body);
}

/// FTR-034 R-1: `DELETE /v1/me/orgs/{org}/membership` publishes the leave and answers the
/// commit; without the acknowledgement it is 422 and nothing is published.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn leave_json_route_publishes_and_answers_changed() {
    let server = TestServer::start().await;
    org_with_members(&server, "lj-org", &[("s3", "lj-alice")]).await;
    let res = server
        .client(Some("s3"))
        .send_json("DELETE", "/v1/me/orgs/lj-org/membership", ack())
        .await;
    assert_eq!(res.status, 200, "{}", res.body);
    assert_eq!(res.json()["commit"], server.head().to_string());
    assert!(!identity_yaml(&server, "lj-org").contains("lj-alice"));
    let res = server
        .client(Some("s3"))
        .send_json("DELETE", "/v1/me/orgs/lj-org/membership", ack())
        .await;
    assert_eq!(res.status, 404, "{}", res.body);
    assert_eq!(res.error(), "not_a_member");
    let res = server
        .client(Some("s3"))
        .send_json("DELETE", "/v1/me/orgs/nobody-org/membership", ack())
        .await;
    assert_eq!(res.status, 404, "{}", res.body);
    assert_eq!(res.error(), "not_an_organisation");
}

/// FTR-034 R-3: the three routes that can take the only admin away answer 409 `last_admin`
/// with its text while the organisation has no valid key of its own.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn last_admin_refusal_is_409_last_admin() {
    let server = TestServer::start().await;
    org_with_members(
        &server,
        "la9-org",
        &[("s3", "la9-alice"), ("s4", "la9-bob")],
    )
    .await;
    make_admin(&server, "la9-org", "la9-alice").await;
    revoke_keys(&server, "la9-org");
    let head = server.head();
    let mut demote = ack();
    demote["admin"] = false.into();
    for (method, path, body) in [
        ("DELETE", "/v1/me/orgs/la9-org/members/la9-alice", ack()),
        ("PUT", "/v1/me/orgs/la9-org/admins/la9-alice", demote),
        ("DELETE", "/v1/me/orgs/la9-org/membership", ack()),
    ] {
        let res = server
            .client(Some("s3"))
            .send_json(method, path, body)
            .await;
        assert_eq!(res.status, 409, "{path}: {}", res.body);
        assert_eq!(res.error(), "last_admin", "{path}");
        assert!(
            res.body
                .contains("Give another member the admin role first"),
            "{}",
            res.body
        );
    }
    assert_eq!(server.head(), head, "nothing published");
}

/// A `multipart/form-data` body with `csrf`, the file `file` and the pasted `ids`.
fn batch_upload(csrf: &str, file: &[u8], ids: &str) -> (String, Vec<u8>) {
    let b = "sigillrbatchboundary";
    let mut body = Vec::new();
    body.extend_from_slice(
        format!("--{b}\r\nContent-Disposition: form-data; name=\"csrf\"\r\n\r\n{csrf}\r\n")
            .as_bytes(),
    );
    body.extend_from_slice(
        format!(
            "--{b}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"../../x.csv\"\r\n\
             Content-Type: text/csv\r\n\r\n"
        )
        .as_bytes(),
    );
    body.extend_from_slice(file);
    body.extend_from_slice(
        format!(
            "\r\n--{b}\r\nContent-Disposition: form-data; name=\"ids\"\r\n\r\n{ids}\r\n--{b}--\r\n"
        )
        .as_bytes(),
    );
    (format!("multipart/form-data; boundary={b}"), body)
}

/// The batch form's CSRF token for `org`, as `identity` sees it.
async fn batch_csrf(server: &TestServer, identity: &str, org: &str) -> String {
    let form = server
        .client(Some(identity))
        .get(&format!("/o/{org}/admin/members/batch"))
        .await;
    assert_eq!(form.status, 200, "{}", form.body);
    support::client::csrf_for(&form.body, &format!("/o/{org}/admin/members/batch/preview"))
}

/// FTR-034 R-11: a clean file previews its members and offers Confirm; a bad one lists its
/// problem lines and offers none; nothing is written.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn batch_preview_lists_members_and_problems() {
    let server = TestServer::start().await;
    org_with_members(&server, "bv-org", &[("s3", "bv-alice"), ("s4", "bv-bob")]).await;
    make_admin(&server, "bv-org", "bv-alice").await;
    let head = server.head();
    let csrf = batch_csrf(&server, "s2", "bv-org").await;
    let (ct, body) = batch_upload(&csrf, b"user_id\r\nbv-bob\r\nbv-alice\r\n", "");
    let res = server
        .client(Some("s2"))
        .post_body("/o/bv-org/admin/members/batch/preview", &ct, body)
        .await;
    assert_eq!(res.status, 200, "{}", res.body);
    assert_eq!(
        res.body.matches("data-batch-row").count(),
        2,
        "{}",
        res.body
    );
    assert!(res.body.contains("1 of them are admins"), "{}", res.body);
    assert!(
        res.body
            .contains("action=\"/o/bv-org/admin/members/batch/confirm\""),
        "{}",
        res.body
    );
    assert!(res.body.contains("name=\"notice_ack\""), "{}", res.body);
    // Pasted ids work too.
    let csrf = batch_csrf(&server, "s2", "bv-org").await;
    let (ct, body) = batch_upload(&csrf, b"", "bv-bob");
    let res = server
        .client(Some("s2"))
        .post_body("/o/bv-org/admin/members/batch/preview", &ct, body)
        .await;
    assert_eq!(res.status, 200, "{}", res.body);
    assert_eq!(
        res.body.matches("data-batch-row").count(),
        1,
        "{}",
        res.body
    );
    // A bad file: its lines, and no Confirm.
    let csrf = batch_csrf(&server, "s2", "bv-org").await;
    let (ct, body) = batch_upload(&csrf, b"bv-bob\nBV-ALICE\nbv-bob\nbv-x,y\n", "");
    let res = server
        .client(Some("s2"))
        .post_body("/o/bv-org/admin/members/batch/preview", &ct, body)
        .await;
    assert_eq!(res.status, 422, "{}", res.body);
    assert_eq!(res.body.matches("data-problem").count(), 3, "{}", res.body);
    assert!(!res.body.contains("batch/confirm"), "{}", res.body);
    // Unknown ids: refused, no Confirm.
    let csrf = batch_csrf(&server, "s2", "bv-org").await;
    let (ct, body) = batch_upload(&csrf, b"bv-nobody\n", "");
    let res = server
        .client(Some("s2"))
        .post_body("/o/bv-org/admin/members/batch/preview", &ct, body)
        .await;
    assert_eq!(res.status, 422, "{}", res.body);
    assert!(res.body.contains("bv-nobody"), "{}", res.body);
    assert!(!res.body.contains("batch/confirm"), "{}", res.body);
    assert_eq!(server.head(), head, "a preview writes nothing");
}

/// FTR-034 R-11: confirm needs the CSRF token and the permanence acknowledgement; with both
/// it removes the members and the admin page says so.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn batch_confirm_needs_the_permanence_ack_and_csrf() {
    use sigillr_account::notice::{CURRENT, sha256_hex};
    let server = TestServer::start().await;
    org_with_members(&server, "bc-org", &[("s3", "bc-alice"), ("s4", "bc-bob")]).await;
    let head = server.head();
    let c = server.client(Some("s2"));
    let csrf = batch_csrf(&server, "s2", "bc-org").await;
    let ack = format!(
        "notice_ack=yes&notice_version={}&notice_sha256={}",
        CURRENT.version,
        sha256_hex(&CURRENT)
    );
    let res = c
        .post_form(
            "/o/bc-org/admin/members/batch/confirm",
            &format!("csrf=nope&ids=bc-alice%0Abc-bob&{ack}"),
            false,
        )
        .await;
    assert_eq!(res.status, 403, "{}", res.body);
    assert_eq!(server.head(), head);
    // The organisation acknowledged the notice at sign-up, so an empty ack still publishes for
    // it; a member registered without one is refused (leave_needs_the_permanence_ack). Here
    // the token and the ack are both given.
    let res = c
        .post_form(
            "/o/bc-org/admin/members/batch/confirm",
            &format!("csrf={csrf}&ids=bc-alice%0Abc-bob&{ack}"),
            false,
        )
        .await;
    assert_eq!(res.status, 303, "{}", res.body);
    assert_eq!(res.location.as_deref(), Some("/o/bc-org/admin?removed=2"));
    let page = c.get("/o/bc-org/admin?removed=2").await;
    assert!(page.body.contains("Removed 2 members"), "{}", page.body);
    assert!(head_ops(&server, "bc-org")[0].contains("op: member-remove-batch"));
    // Confirm again: the members are gone.
    let res = c
        .post_form(
            "/o/bc-org/admin/members/batch/confirm",
            &format!("csrf={csrf}&ids=bc-alice%0Abc-bob&{ack}"),
            false,
        )
        .await;
    assert_eq!(res.status, 409, "{}", res.body);
    assert!(res.body.contains("already removed"), "{}", res.body);
}

/// FTR-034 R-11.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn batch_routes_need_an_admin() {
    let server = TestServer::start().await;
    org_with_members(&server, "bn-org", &[("s3", "bn-alice")]).await;
    let res = server
        .client(Some("s3"))
        .get("/o/bn-org/admin/members/batch")
        .await;
    assert_eq!(res.status, 403, "{}", res.body);
    // A member's own token for the form cannot be had; a forged preview is refused.
    let (ct, body) = batch_upload("x", b"bn-alice\n", "");
    let res = server
        .client(Some("s3"))
        .post_body("/o/bn-org/admin/members/batch/preview", &ct, body)
        .await;
    assert_eq!(res.status, 403, "{}", res.body);
}

/// FTR-034 R-11: the 21st preview or confirmation of the day for one organisation is 429.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn batch_is_rate_limited_per_organisation() {
    let server = TestServer::start().await;
    org_with_members(&server, "bl-org", &[("s3", "bl-alice")]).await;
    let csrf = batch_csrf(&server, "s2", "bl-org").await;
    for n in 0..20 {
        let (ct, body) = batch_upload(&csrf, b"BAD\n", "");
        let res = server
            .client(Some("s2"))
            .post_body("/o/bl-org/admin/members/batch/preview", &ct, body)
            .await;
        assert_eq!(res.status, 422, "call {n}: {}", res.body);
    }
    let (ct, body) = batch_upload(&csrf, b"BAD\n", "");
    let res = server
        .client(Some("s2"))
        .post_body("/o/bl-org/admin/members/batch/preview", &ct, body)
        .await;
    assert_eq!(res.status, 429, "{}", res.body);
    assert!(res.retry_after.is_some());
}

/// FTR-034 R-13: an upload over 32 KiB is refused with 413 before it is read.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn batch_file_over_32_kib_is_refused() {
    let server = TestServer::start().await;
    org_with_members(&server, "bk-org", &[("s3", "bk-alice")]).await;
    let csrf = batch_csrf(&server, "s2", "bk-org").await;
    let big = "bk-alice\n".repeat(33 * 1024 / 9 + 10);
    let (ct, body) = batch_upload(&csrf, big.as_bytes(), "");
    assert!(body.len() > 33 * 1024);
    let res = server
        .client(Some("s2"))
        .post_body("/o/bk-org/admin/members/batch/preview", &ct, body)
        .await;
    assert_eq!(res.status, 413, "{}", res.body);
}

// ---- FTR-036: removal reasons, the for-cause effective time, forge keys ----

/// FTR-036 R-1: a batch removal records one reason for every member it names.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn batch_removal_records_one_reason() {
    let server = TestServer::start().await;
    org_with_members(
        &server,
        "br-org",
        &[
            ("s3", "br-alice"),
            ("s4", "br-bob"),
            ("s_short", "br-carol"),
        ],
    )
    .await;
    orgs::remove_members(
        &server.service.account,
        &login_of(&server, "s2", "br-org"),
        &user("br-org"),
        &batch_ids(&["br-alice", "br-bob"]),
        orgs::RemovalInput {
            reason: sigillr_model::RemovalReason::Left,
            effective_from: None,
        },
        &ack_now(),
    )
    .await
    .expect("removed");
    let ops = head_ops(&server, "br-org");
    assert_eq!(ops.len(), 1, "{ops:?}");
    assert!(ops[0].contains("op: member-remove-batch"), "{}", ops[0]);
    assert_eq!(ops[0].matches("reason: left").count(), 1, "{}", ops[0]);
    assert!(!ops[0].contains("effective_from"), "{}", ops[0]);
    // A single removal writes the default reason too.
    orgs::remove_member(
        &server.service.account,
        &login_of(&server, "s2", "br-org"),
        &user("br-org"),
        &user("br-carol"),
        orgs::RemovalInput::default(),
        &ack_now(),
    )
    .await
    .expect("removed");
    let ops = head_ops(&server, "br-org");
    assert!(ops[0].contains("reason: removed"), "{}", ops[0]);
}

/// FTR-036 R-2: a removal for cause publishes its reason and an effective time earlier than the
/// removal; a time before the member joined or after the removal is refused and nothing is
/// written.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn for_cause_removal_is_published_with_effective_time() {
    let server = TestServer::start().await;
    org_with_members(&server, "fc-org", &[("s3", "fc-alice")]).await;
    let joined = server.clock.now();
    server.clock.advance(Duration::days(20));
    let account = &server.service.account;
    let org_login = login_of(&server, "s2", "fc-org");
    let cause = |t| orgs::RemovalInput {
        reason: sigillr_model::RemovalReason::ForCause,
        effective_from: Some(t),
    };
    let head = server.head();
    for (t, want_before) in [
        (joined - Duration::seconds(1), true),
        (server.clock.now() + Duration::seconds(1), false),
    ] {
        let err = orgs::remove_member(
            account,
            &org_login,
            &user("fc-org"),
            &user("fc-alice"),
            cause(t),
            &ack_now(),
        )
        .await
        .expect_err("refused");
        match err {
            orgs::OrgError::EffectiveTime(sigillr_model::EffectiveTimeError::BeforeJoin {
                ..
            }) => assert!(want_before),
            orgs::OrgError::EffectiveTime(sigillr_model::EffectiveTimeError::AfterRemoval) => {
                assert!(!want_before)
            }
            e => panic!("{e:?}"),
        }
    }
    let err = orgs::remove_member(
        account,
        &org_login,
        &user("fc-org"),
        &user("fc-alice"),
        orgs::RemovalInput {
            reason: sigillr_model::RemovalReason::Removed,
            effective_from: Some(joined),
        },
        &ack_now(),
    )
    .await
    .expect_err("only for cause");
    assert!(
        matches!(
            err,
            orgs::OrgError::EffectiveTime(sigillr_model::EffectiveTimeError::OnlyForCause)
        ),
        "{err:?}"
    );
    assert_eq!(server.head(), head, "nothing written");
    let t = joined + Duration::days(5);
    orgs::remove_member(
        account,
        &org_login,
        &user("fc-org"),
        &user("fc-alice"),
        cause(t),
        &ack_now(),
    )
    .await
    .expect("removed for cause");
    let ops = head_ops(&server, "fc-org");
    assert_eq!(ops.len(), 1, "{ops:?}");
    let op = &ops[0];
    assert!(op.contains("op: member-remove"), "{op}");
    assert!(op.contains("reason: for_cause"), "{op}");
    let want = sigillr_model::format::rfc3339(t).unwrap();
    assert!(want.ends_with('Z'), "{want}");
    assert!(op.contains(&format!("effective_from: \"{want}\"")), "{op}");
    assert!(!identity_yaml(&server, "fc-org").contains("fc-alice"));
}

/// Binds an SSH signing key to `id` by a fixture commit; returns its fingerprint.
fn bind_ssh_signing(server: &TestServer, id: &str, seed: &[u8]) -> sigillr_model::Fingerprint {
    use sigillr_model::{Bound, By, Issuer, KeyRecord, KeyStatus, KeyType, KeyUsage, OpKind};
    let mut blob = b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20".to_vec();
    let mut body = [b'k'; 32];
    body[..seed.len().min(32)].copy_from_slice(&seed[..seed.len().min(32)]);
    blob.extend_from_slice(&body);
    let fp = sigillr_model::Fingerprint::of_ssh_blob(&blob);
    let t = server.clock.now();
    server
        .service
        .account
        .registry
        .commit(&user(id), t, move |e| {
            let seq = e.push_op(
                OpKind::BIND,
                By::User,
                Some(fp),
                sigillr_model::Mapping::new(),
            )?;
            e.put_key(KeyRecord {
                fingerprint: fp,
                key_type: KeyType::Ssh,
                usage: KeyUsage::Signing,
                algorithm: "ssh-ed25519".into(),
                public_key: "ssh-ed25519 AAAA".into(),
                not_before: t,
                not_after: None,
                issuer: Issuer::SelfSigned,
                status: KeyStatus::Active,
                bound: Bound { at: t, op: seq },
                binding_until: None,
                revoked: None,
                subkeys: Vec::new(),
            })
        })
        .expect("bind");
    fp
}

/// FTR-036 R-11: the organisation's login designates its SSH signing key for its forge with a
/// signed `forge-key-set` op; designating it again changes nothing; a login key is refused;
/// an admin member may withdraw it.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn admin_designates_forge_key() {
    let server = TestServer::start().await;
    org_with_members(&server, "fk-org", &[("s3", "fk-alice")]).await;
    make_admin(&server, "fk-org", "fk-alice").await;
    let fp = bind_ssh_signing(&server, "fk-org", b"fk-org forge key");
    let account = &server.service.account;
    let org_login = login_of(&server, "s2", "fk-org");
    let c = orgs::set_forge_key(account, &org_login, &user("fk-org"), &fp, true, &ack_now())
        .await
        .expect("designated");
    assert!(c.is_some());
    let ops = head_ops(&server, "fk-org");
    assert_eq!(ops.len(), 1, "{ops:?}");
    let op = &ops[0];
    assert!(op.contains("op: forge-key-set"), "{op}");
    assert!(op.contains(&format!("forge_key: {fp}")), "{op}");
    assert!(op.contains("forge: true"), "{op}");
    assert!(
        op.contains(&format!("key: {}", TestCa::fingerprint("s2"))),
        "{op}"
    );
    let head = server.head();
    let again = orgs::set_forge_key(account, &org_login, &user("fk-org"), &fp, true, &ack_now())
        .await
        .expect("no change");
    assert!(again.is_none());
    assert_eq!(server.head(), head);
    let err = orgs::set_forge_key(
        account,
        &org_login,
        &user("fk-org"),
        &TestCa::fingerprint("s2"),
        true,
        &ack_now(),
    )
    .await
    .expect_err("a login key");
    assert!(matches!(err, orgs::OrgError::NotAForgeKey), "{err:?}");
    let alice = login_of(&server, "s3", "fk-alice");
    orgs::set_forge_key(account, &alice, &user("fk-org"), &fp, false, &ack_now())
        .await
        .expect("withdrawn")
        .expect("changed");
    let ops = head_ops(&server, "fk-org");
    assert!(ops[0].contains("forge: false"), "{}", ops[0]);
    assert!(ops[0].contains("acting: fk-alice"), "{}", ops[0]);
}
