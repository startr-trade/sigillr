//! FEAT-037 R-1, R-2: nothing is published before the permanence notice is acknowledged, and
//! the acknowledgement is committed first, recording the notice version. Over the real
//! listener, the binary's service and a fixed clock. Needs PostgreSQL: `make test-pg`.

mod support;

use serde_json::json;
use sigillr_account::new_key;
use sigillr_account::notice::{CURRENT, sha256_hex};
use sigillr_model::{Kind, UserId};
use sigillr_pki::PresentedChain;
use sigillr_store::{Register, layout};
use support::client::{csrf_for, first_csrf};
use support::{CertClient, TestCa, TestServer};

/// The form fields acknowledging the current notice.
fn ack_form() -> String {
    format!(
        "notice_ack=yes&notice_version={}&notice_sha256={}",
        CURRENT.version,
        sha256_hex(&CURRENT)
    )
}

/// The ops files the head commit added for `user`, by seq.
fn head_ops(server: &TestServer, user: &UserId) -> Vec<String> {
    let dir = format!("{}/", layout::ops_dir(user));
    let mut ops: Vec<String> = server
        .changed_by_head()
        .into_iter()
        .filter(|p| p.starts_with(&dir) && p.ends_with(".yaml"))
        .collect();
    ops.sort();
    ops.into_iter()
        .map(|p| String::from_utf8(server.read(&p).expect("op")).expect("utf-8"))
        .collect()
}

/// An identity written by the registry writer directly, with no acknowledgement, as identities
/// created before FEAT-037 are; the index is brought up to it.
async fn pre_notice_identity(server: &TestServer, cert: &str, user_id: &str) -> UserId {
    identity_at_notice(server, cert, user_id, None).await
}

/// An identity written by the registry writer directly, its last acknowledgement for notice
/// `version` (none when `None`); the index is brought up to it.
async fn identity_at_notice(
    server: &TestServer,
    cert: &str,
    user_id: &str,
    version: Option<u32>,
) -> UserId {
    let chain = PresentedChain {
        leaf: TestCa::leaf(cert),
        intermediates: Vec::new(),
    };
    let parsed = sigillr_pki::cert::parse_client_cert(&chain).expect("parses");
    let user = UserId::from_registry(user_id).expect("user id");
    let req = Register {
        user_id: user.clone(),
        kind: Kind::Person,
        pseudonym: None,
        tags: Vec::new(),
        key: new_key(&parsed),
        notice_version: version,
        binding_until: None,
    };
    let deps = &server.service.account;
    let done = deps
        .registry
        .register(req, server.service.clock.now())
        .expect("registered");
    deps.index
        .apply(&deps.reader, done.commit)
        .await
        .expect("indexed");
    user
}

/// `owner` (logged in with its certificate) opens a ticket and `claimer` claims it; returns
/// the confirm form's action.
async fn claimed_ticket(owner: &CertClient, claimer: &CertClient) -> String {
    let me = owner.get("/me").await;
    assert_eq!(me.status, 200, "{}", me.body);
    let token = csrf_for(&me.body, "/me/keys/tickets");
    let opened = owner
        .post_form("/me/keys/tickets", &format!("csrf={token}"), false)
        .await;
    assert_eq!(opened.status, 200, "{}", opened.body);
    let after = |marker: &str| -> String {
        let at = opened.body.find(marker).expect("marker") + marker.len();
        opened.body[at..]
            .split('<')
            .next()
            .expect("text")
            .trim()
            .to_owned()
    };
    let ticket =
        after("<dt class=\"text-sm font-semibold\">Ticket</dt> <dd><span class=\"font-mono\">");
    let code = after("<dd class=\"font-mono text-2xl tracking-widest\">");
    let form = claimer.get(&format!("/keys/claim?ticket={ticket}")).await;
    let token = first_csrf(&form.body);
    let claimed = claimer
        .post_form(
            "/keys/claim",
            &format!("ticket={ticket}&code={code}&csrf={token}"),
            false,
        )
        .await;
    assert_eq!(claimed.status, 200, "{}", claimed.body);
    format!("/me/keys/tickets/{ticket}/confirm")
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn nothing_published_before_acknowledgement() {
    let server = TestServer::start().await;
    let head = server.head();
    let s1 = server.client(Some("s1"));

    // The form: no acknowledgement, one for version 0, one with a wrong hash.
    let page = s1.get("/signup").await;
    assert_eq!(page.status, 200, "{}", page.body);
    assert!(page.body.contains(&sha256_hex(&CURRENT)), "{}", page.body);
    for extra in [
        String::new(),
        format!(
            "&notice_ack=yes&notice_version=0&notice_sha256={}",
            sha256_hex(&CURRENT)
        ),
        format!(
            "&notice_ack=yes&notice_version={}&notice_sha256={}",
            CURRENT.version,
            "0".repeat(64)
        ),
    ] {
        let token = csrf_for(&s1.get("/signup").await.body, "/signup");
        let res = s1
            .post_form(
                "/signup",
                &format!("user_id=alice-1&csrf={token}{extra}"),
                false,
            )
            .await;
        assert_eq!(res.status, 422, "{extra}: {}", res.body);
        assert!(res.body.contains("role=\"alert\""), "{}", res.body);
        assert_eq!(server.head(), head, "nothing committed ({extra})");
    }

    // JSON: no acknowledgement, and a stale one.
    for body in [
        json!({"user_id": "alice-1"}),
        json!({"user_id": "alice-1", "notice_version": 0, "notice_sha256": sha256_hex(&CURRENT)}),
    ] {
        let res = s1.post_json("/signup", body.clone()).await;
        assert_eq!(res.status, 422, "{body}: {}", res.body);
        let v = res.json();
        assert_eq!(v["error"], "notice_required");
        assert_eq!(v["notice"]["name"], "permanence");
        assert_eq!(v["notice"]["version"], CURRENT.version);
        assert_eq!(v["notice"]["sha256"], sha256_hex(&CURRENT));
        assert_eq!(v["notice"]["url"], "/notice/permanence");
        assert_eq!(server.head(), head, "nothing committed ({body})");
    }

    // An identity from before the notice confirming a key without the acknowledgement.
    let s3 = server.client(Some("s3"));
    pre_notice_identity(&server, "s1", "old-1").await;
    let confirm = claimed_ticket(&s1, &s3).await;
    let me = s1.get("/me").await;
    assert!(
        me.body.contains("notice_sha256"),
        "the notice is offered: {}",
        me.body
    );
    let head = server.head();
    let token = csrf_for(&me.body, &confirm);
    let res = s1
        .post_form(&confirm, &format!("csrf={token}"), false)
        .await;
    assert_eq!(res.status, 422, "{}", res.body);
    assert_eq!(server.head(), head, "nothing committed");
    assert_eq!(server.owner_of(&TestCa::fingerprint("s3")), None);
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn acknowledgement_op_records_notice_version() {
    let server = TestServer::start().await;

    // A sign-up with the acknowledgement: acknowledge (seq 1), then bind, in one commit.
    let s1 = server.client(Some("s1"));
    let res = s1
        .post_json("/signup", support::with_ack(json!({"user_id": "alice-1"})))
        .await;
    assert_eq!(res.status, 201, "{}", res.body);
    let alice = UserId::from_registry("alice-1").expect("user id");
    let ops = head_ops(&server, &alice);
    assert_eq!(ops.len(), 2, "{ops:?}");
    assert!(ops[0].contains("op: acknowledge"), "{}", ops[0]);
    assert!(ops[0].contains("seq: 1"), "{}", ops[0]);
    assert!(
        ops[0].contains(&format!("notice_version: {}", CURRENT.version)),
        "{}",
        ops[0]
    );
    assert!(ops[1].contains("op: bind"), "{}", ops[1]);

    // An identity from before the notice confirms a key with the acknowledgement: the
    // acknowledgement is the commit's first op, then the bind.
    let (s2, s3, s4) = (
        server.client(Some("s2")),
        server.client(Some("s3")),
        server.client(Some("s4")),
    );
    let old = pre_notice_identity(&server, "s2", "old-2").await;
    let confirm = claimed_ticket(&s2, &s3).await;
    let me = s2.get("/me").await;
    let token = csrf_for(&me.body, &confirm);
    let res = s2
        .post_form(&confirm, &format!("csrf={token}&{}", ack_form()), false)
        .await;
    assert_eq!(res.status, 303, "{}", res.body);
    let ops = head_ops(&server, &old);
    assert_eq!(ops.len(), 2, "{ops:?}");
    assert!(ops[0].contains("op: acknowledge"), "{}", ops[0]);
    assert!(
        ops[0].contains(&format!("notice_version: {}", CURRENT.version)),
        "{}",
        ops[0]
    );
    assert!(ops[1].contains("op: bind"), "{}", ops[1]);
    assert_eq!(
        server.owner_of(&TestCa::fingerprint("s3")),
        Some(old.clone())
    );

    // A further publish by that identity carries no second acknowledgement, and needs no form.
    let confirm = claimed_ticket(&s2, &s4).await;
    let me = s2.get("/me").await;
    assert!(
        !me.body.contains("notice_sha256"),
        "no notice once acknowledged"
    );
    let token = csrf_for(&me.body, &confirm);
    let res = s2
        .post_form(&confirm, &format!("csrf={token}"), false)
        .await;
    assert_eq!(res.status, 303, "{}", res.body);
    let ops = head_ops(&server, &old);
    assert_eq!(ops.len(), 1, "{ops:?}");
    assert!(ops[0].contains("op: bind"), "{}", ops[0]);
}

/// FTR-012 R-4 supporting (Q-39 (a)): an identity whose last acknowledgement is version 1 is asked
/// once for version 2 before its next publish, and not again after acknowledging it.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn existing_identity_acknowledges_v2_once() {
    const { assert!(CURRENT.version >= 2, "a version after 1 is current") };
    let server = TestServer::start().await;
    let (s2, s3, s4) = (
        server.client(Some("s2")),
        server.client(Some("s3")),
        server.client(Some("s4")),
    );
    let old = identity_at_notice(&server, "s2", "old-v1", Some(1)).await;

    // Adding a key: the publish is refused with the notice naming version 2, nothing committed.
    let confirm = claimed_ticket(&s2, &s3).await;
    let me = s2.get("/me").await;
    assert!(me.body.contains(&sha256_hex(&CURRENT)), "v2 is asked for");
    let head = server.head();
    let token = csrf_for(&me.body, &confirm);
    let res = s2
        .post_form(&confirm, &format!("csrf={token}"), false)
        .await;
    assert_eq!(res.status, 422, "{}", res.body);
    assert!(
        res.body.contains(&format!(
            "name=\"notice_version\" value=\"{}\"",
            CURRENT.version
        )),
        "the refusal names version 2: {}",
        res.body
    );
    assert_eq!(server.head(), head, "nothing committed");

    // Acknowledging v2, the publish goes through: the acknowledgement first, then the bind.
    let me = s2.get("/me").await;
    let token = csrf_for(&me.body, &confirm);
    let res = s2
        .post_form(&confirm, &format!("csrf={token}&{}", ack_form()), false)
        .await;
    assert_eq!(res.status, 303, "{}", res.body);
    let ops = head_ops(&server, &old);
    assert_eq!(ops.len(), 2, "{ops:?}");
    assert!(ops[0].contains("op: acknowledge"), "{}", ops[0]);
    assert!(
        ops[0].contains(&format!("notice_version: {}", CURRENT.version)),
        "{}",
        ops[0]
    );
    assert!(ops[1].contains("op: bind"), "{}", ops[1]);

    // A second publish needs no acknowledgement.
    let confirm = claimed_ticket(&s2, &s4).await;
    let me = s2.get("/me").await;
    assert!(!me.body.contains("notice_sha256"), "not asked again");
    let token = csrf_for(&me.body, &confirm);
    let res = s2
        .post_form(&confirm, &format!("csrf={token}"), false)
        .await;
    assert_eq!(res.status, 303, "{}", res.body);
    let ops = head_ops(&server, &old);
    assert_eq!(ops.len(), 1, "{ops:?}");
    assert!(ops[0].contains("op: bind"), "{}", ops[0]);
}

/// FTR-022 R-11: `/signup` and `GET /notice/permanence` carry the binding-life line, the frozen
/// text of `notices/binding/1.line.txt`.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn signup_shows_binding_life_line() {
    let server = TestServer::start().await;
    let line = sigillr_account::notice::BINDING_LINE;
    let page = server.client(Some("s1")).get("/signup").await;
    assert_eq!(page.status, 200, "{}", page.body);
    assert!(
        page.body.contains("A key stays bound for about 13 months"),
        "{}",
        page.body
    );
    let notice = server.client(None).get_json("/notice/permanence").await;
    assert_eq!(notice.json()["binding_line"], line, "{}", notice.body);
}
