//! FTR-012: certificates that public CAs issue to persons. The fixture "public" PKI
//! (`pub_root`, `pub_int`, `pub_server_int`) is made public with `SIGILLR_PUBLIC_ROOTS_FILE`, and
//! its responders are served in-process (`TestCa::serve_public`). Over the real listener and the
//! binary's service. Needs PostgreSQL: `make test-pg`.

mod support;

use std::sync::{Arc, Mutex, OnceLock};

use serde_json::json;
use sigillr_account::{CheckedCert, SignUp, record_revocation_inputs, register_published};
use sigillr_model::{Fingerprint, MemoryAuditSink, UserId};
use sigillr_pki::TrustAnchors;
use sigillr_store::layout;
use support::{CertClient, Options, TestCa, TestServer};
use time::Duration;

/// The SHA-256 of the shipped permanence notice version 1 (`notices/permanence/1.md`).
const NOTICE_V1_SHA256: &str = "4e6a94ccf03ec2045edda6071f500d3f1646f86dee66edcfcc3fabe7bd878636";

/// Everything every test of this binary logs, at TRACE: one global subscriber, set once.
#[derive(Clone, Default)]
struct Captured(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for Captured {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.lock().expect("lock").extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn logs() -> &'static Captured {
    static LOGS: OnceLock<Captured> = OnceLock::new();
    LOGS.get_or_init(|| {
        // MNT-005: one buffer per process, shared with the other files of tests/all.rs.
        let out = Captured(sigillr_testkit::log_buffer());
        let sink = out.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::TRACE)
            .with_ansi(false)
            .with_writer(move || sink.clone())
            .finish();
        // Another file of the same program may have installed its capture already: it writes
        // to the same buffer.
        let _ = tracing::subscriber::set_global_default(subscriber);
        out
    })
}

fn log_text() -> String {
    String::from_utf8_lossy(&logs().0.lock().expect("lock")).into_owned()
}

/// Waits until the captured log holds `needle`: the server logs its start lines inside its own
/// task, which may run after the harness has returned.
async fn wait_for_log(needle: &str) {
    for _ in 0..400 {
        if log_text().contains(needle) {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    panic!("the log never held {needle:?}");
}

/// A server with the fixture public root as its public set and, when `operator`, the operator's
/// test root as its accepted issuers; the public responders are served.
async fn server_with(operator: bool, opts: Options) -> TestServer {
    logs();
    let s = TestServer::start_with(Options {
        accepted_issuers: operator.then(TestCa::root_path),
        public_roots_file: Some(TestCa::pub_root_path()),
        ..opts
    })
    .await;
    TestCa::serve_public(&s.fetch);
    TestCa::serve_all(&s.fetch);
    s
}

async fn sign_up(client: &CertClient, user_id: &str) -> support::client::Answer {
    client
        .post_json("/signup", support::with_ack(json!({ "user_id": user_id })))
        .await
}

/// Fixture `name` checked against the fixture public root, as the login check accepts it.
fn checked_public(name: &str, now: time::OffsetDateTime) -> CheckedCert {
    let chain = TestCa::presented(name);
    let cert = sigillr_pki::cert::parse_client_cert(&chain).expect("parses");
    let trust = TrustAnchors::empty()
        .with_public_roots_from(&TestCa::pub_root_path())
        .expect("public root");
    let issuer = trust
        .verify(&chain, now)
        .expect("chains to the public root");
    CheckedCert {
        cert,
        issuer: Some(issuer),
    }
}

/// Binds fixture `name` (under the public root) to `user_id` directly, with its revocation
/// inputs, as a sign-up while the public roots were on left it.
async fn bind_public(s: &TestServer, name: &str, user_id: &str) -> (UserId, Fingerprint) {
    let deps = &s.service.account;
    let checked = checked_public(name, s.service.clock.now());
    let (cert, issuer) = (
        checked.cert.clone(),
        checked.issuer.clone().expect("CA-issued"),
    );
    let form = SignUp {
        user_id: user_id.to_owned(),
        pseudonym: None,
        notice: Some(sigillr_account::NoticeAck::of(
            &sigillr_account::notice::CURRENT,
        )),
    };
    let done = register_published(deps, checked, form)
        .await
        .expect("registered");
    record_revocation_inputs(deps, &done.user_id, &cert, &issuer)
        .await
        .expect("inputs stored");
    (done.user_id, cert.fingerprint)
}

/// The text of the op file the head commit added.
fn head_op(s: &TestServer) -> String {
    let op = s
        .changed_by_head()
        .into_iter()
        .find(|p| p.contains("/ops/") && p.ends_with(".yaml"))
        .expect("the head commit adds an op");
    String::from_utf8(s.read(&op).expect("op file")).expect("utf-8")
}

/// The private `revocation_inputs` rows naming `fp`.
fn inputs_rows(s: &TestServer, fp: &Fingerprint) -> Vec<String> {
    s.db()
        .rows_containing(&fp.hex())
        .into_iter()
        .filter(|r| r.contains("revocation_inputs"))
        .collect()
}

/// R-1: a certificate under a public root marked for email protection or client authentication
/// signs up and logs in; one with no EKU is refused and nothing is committed.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn public_ca_person_certificate_is_accepted() {
    let s = server_with(false, Options::default()).await;
    for (name, user_id) in [("pub_person", "petra-pub"), ("pub_client", "paul-pub")] {
        let client = s.client(Some(name));
        let res = sign_up(&client, user_id).await;
        assert_eq!(res.status, 201, "{name}: {}", res.body);
        let user = UserId::from_registry(user_id).expect("user id");
        let fp = TestCa::fingerprint(name);
        let key = String::from_utf8(s.read(&layout::key_file(&user, &fp)).expect("key file"))
            .expect("utf-8");
        assert!(key.contains("Example Public Personal CA"), "{key}");
        assert_eq!(inputs_rows(&s, &fp).len(), 1, "{name}: revocation inputs");
        let me = client.get("/me").await;
        assert_eq!(me.status, 200, "{name} logs in: {}", me.body);
    }

    let head = s.head();
    let res = sign_up(&s.client(Some("pub_noeku")), "nora-pub").await;
    assert_eq!(res.status, 403, "{}", res.body);
    assert_eq!(res.json()["error"], "issuer_not_accepted");
    assert_eq!(s.head(), head, "nothing committed");
}

/// R-2: a certificate under a public root marked for server authentication, alone or with client
/// authentication, is refused on sign-up and login; an operator CA's dual-use certificate is not.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn public_ca_server_certificate_is_refused() {
    let s = server_with(true, Options::default()).await;
    let head = s.head();
    for name in ["pub_dual", "pub_server"] {
        let client = s.client(Some(name));
        let res = sign_up(&client, "server-pub").await;
        assert_eq!(res.status, 403, "{name}: {}", res.body);
        assert_eq!(res.json()["error"], "server_certificate", "{name}");
        let page = client.get("/signup").await;
        assert_eq!(page.status, 403, "{name}: {}", page.body);
        assert!(page.body.contains("Server certificate"), "{}", page.body);
        let me = client.get("/me").await;
        assert_eq!(me.status, 403, "{name} login: {}", me.body);
        assert!(me.body.contains("Server certificate"), "{}", me.body);
        let me = client.get_json("/me").await;
        assert_eq!(me.json()["error"], "server_certificate", "{name} login");
    }
    assert_eq!(s.head(), head, "nothing committed");

    // Control: the operator's CA keeps its built rule (serverAuth + clientAuth accepted).
    let res = sign_up(&s.client(Some("ca_dual")), "erika-dual").await;
    assert_eq!(res.status, 201, "{}", res.body);
}

/// R-3: neither the subject nor the alternative names of a presented certificate reach the
/// registry's history, the database, the logs or the audit sink.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn certificate_subject_is_never_stored_or_published() {
    let audit = Arc::new(MemoryAuditSink::new());
    let s = server_with(
        false,
        Options {
            audit: Some(audit.clone()),
            ..Options::default()
        },
    )
    .await;
    let petra = s.client(Some("pub_person"));
    let res = sign_up(&petra, "petra-r3").await;
    assert_eq!(res.status, 201, "{}", res.body);
    let me = petra.get("/me").await;
    assert_eq!(me.status, 200, "{}", me.body);
    let token = support::client::csrf_for(&me.body, "/me/keys/tickets");
    let opened = petra
        .post_form("/me/keys/tickets", &format!("csrf={token}"), false)
        .await;
    assert_eq!(opened.status, 200, "{}", opened.body);
    s.clock.advance(Duration::minutes(61));
    s.run_sweep().await.expect("sweep runs");

    let dn = sigillr_pki::subject_dn(TestCa::leaf("pub_person").as_ref()).expect("DN");
    let blobs = s.history_blobs();
    let logged = log_text();
    assert!(
        logged.contains("accepted issuers:"),
        "the capture saw the server start"
    );
    let events: Vec<String> = audit
        .events()
        .iter()
        .map(|e| String::from_utf8_lossy(&e.to_json_line()).into_owned())
        .collect();
    // Whatever the flow audited (sign-up itself emits no event today) carries none of them.
    for needle in [
        "Petra Publicperson",
        "petra.publicperson@example.invalid",
        dn.as_str(),
    ] {
        let lower = needle.to_lowercase();
        assert!(
            !blobs
                .iter()
                .any(|b| String::from_utf8_lossy(b).to_lowercase().contains(&lower)),
            "a registry blob holds {needle:?}"
        );
        assert_eq!(
            s.db().rows_containing(needle),
            Vec::<String>::new(),
            "{needle:?} in the database"
        );
        assert!(
            !logged.to_lowercase().contains(&lower),
            "the logs hold {needle:?}"
        );
        assert!(
            !events.iter().any(|e| e.to_lowercase().contains(&lower)),
            "an audit event holds {needle:?}"
        );
    }
}

/// R-4: the sign-up page of a public-CA certificate shows the highlighted line and the notice's
/// paragraph about the certificate before the submit button; only the current version (2 or later) is accepted.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn signup_warns_about_public_ca_certificate() {
    let s = server_with(false, Options::default()).await;
    let line = "This certificate was issued by a public certificate authority.";
    let paragraph = "public key is published with your user_id.";

    let petra = s.client(Some("pub_person"));
    let page = petra.get("/signup").await;
    assert_eq!(page.status, 200, "{}", page.body);
    let submit = page.body.find("type=\"submit\"").expect("a submit button");
    let at_line = page.body.find(line).expect("the public-CA line");
    let at_paragraph = page.body.find(paragraph).expect("the v2 paragraph");
    assert!(at_line < at_paragraph && at_paragraph < submit, "order");

    let s1 = s.client(Some("s1"));
    let page = s1.get("/signup").await;
    assert_eq!(page.status, 200, "{}", page.body);
    assert!(!page.body.contains(line), "no public-CA line for s1");
    assert!(page.body.contains(paragraph), "the v2 paragraph for s1");

    let head = s.head();
    let res = petra
        .post_json(
            "/signup",
            json!({"user_id": "petra-v1", "notice_version": 1, "notice_sha256": NOTICE_V1_SHA256}),
        )
        .await;
    assert_eq!(res.status, 422, "{}", res.body);
    assert_eq!(res.json()["error"], "notice_required");
    assert_eq!(
        res.json()["notice"]["version"],
        sigillr_account::notice::CURRENT.version
    );
    assert_eq!(s.head(), head, "nothing committed");

    let res = sign_up(&petra, "petra-v2").await;
    assert_eq!(res.status, 201, "{}", res.body);
}

/// R-1 (DEF-034): the start line is logged inside the server task; on a single-threaded runtime
/// that task cannot run until the test yields, so only a test that waits for the line sees it.
#[tokio::test(flavor = "current_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn start_line_is_waited_for() {
    let _s = server_with(
        true,
        Options {
            public_roots: Some(false),
            start: Some(TestCa::pub_epoch() + Duration::minutes(1)),
            ..Options::default()
        },
    )
    .await;
    wait_for_log("accepted issuers: operator=1 public=0").await;
}

/// R-5: with the public roots off only self-signed certificates and the operator's CAs are
/// accepted; a key bound under the public root fails login, and its sweep still runs.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn public_roots_can_be_turned_off() {
    let s = server_with(
        true,
        Options {
            public_roots: Some(false),
            start: Some(TestCa::pub_epoch() + Duration::minutes(1)),
            ..Options::default()
        },
    )
    .await;
    wait_for_log("accepted issuers: operator=1 public=0").await;
    let head = s.head();
    let res = sign_up(&s.client(Some("pub_person")), "petra-off").await;
    assert_eq!(res.status, 403, "{}", res.body);
    assert_eq!(res.json()["error"], "issuer_not_accepted");
    assert_eq!(s.head(), head, "nothing committed");
    let res = sign_up(&s.client(Some("ca_good")), "erika-off").await;
    assert_eq!(res.status, 201, "{}", res.body);
    let res = sign_up(&s.client(Some("s1")), "self-off").await;
    assert_eq!(res.status, 201, "{}", res.body);

    // A key bound while the public roots were on (written directly, as that sign-up left it).
    let (user, _) = bind_public(&s, "pub_revoked", "rita-off").await;
    let me = s.client(Some("pub_revoked")).get_json("/me").await;
    assert_eq!(me.status, 403, "{}", me.body);
    assert_eq!(me.json()["error"], "issuer_not_accepted");
    // Its sweep still runs from its revocation inputs: the CA's revocation is committed.
    let before = s.head();
    s.clock.advance(Duration::minutes(61));
    s.run_sweep().await.expect("sweep runs");
    assert_ne!(s.head(), before, "the sweep committed");
    let op = head_op(&s);
    assert!(op.contains("op: revoke"), "{op}");
    assert!(op.contains("Example Public Personal CA"), "{op}");
    assert!(
        s.changed_by_head()
            .iter()
            .any(|p| p.starts_with(&format!("{}/", layout::ops_dir(&user)))),
        "the revoke is rita-off's"
    );
}
