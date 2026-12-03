//! FEAT-039 R-1, R-3, R-4, R-5: a person edits their pseudonym and tags and retires their
//! profile, over the real listener, the binary's service and a fixed clock. Needs PostgreSQL:
//! `make test-pg`.

mod support;

use sigillr_account::LoggedIn;
use sigillr_account::new_key;
use sigillr_account::notice::{CURRENT, sha256_hex};
use sigillr_account::profile::{self, Profile, ProfileError};
use sigillr_model::{
    Bound, By, CommitId, IdentityRecord, IdentityStatus, KeyRecord, KeyStatus, Kind, Proofing,
    Pseudonym, UserId,
};
use sigillr_pki::PresentedChain;
use sigillr_store::{Register, layout};
use sigillr_testkit::tool::{TOOL_TIMEOUT, run_tool};
use support::client::csrf_for;
use support::{CertClient, TestCa, TestServer};

/// The form fields acknowledging the current notice.
fn ack() -> String {
    format!(
        "&notice_ack=yes&notice_version={}&notice_sha256={}",
        CURRENT.version,
        sha256_hex(&CURRENT)
    )
}

fn uid(s: &str) -> UserId {
    UserId::from_registry(s).expect("user id")
}

/// An identity registered for the certificate `cert`, with `pseudonym` and `tags`, that has
/// acknowledged the current notice when `acked`; the index is brought up to it.
async fn identity(
    server: &TestServer,
    cert: &str,
    user_id: &str,
    pseudonym: Option<&str>,
    tags: &[&str],
    acked: bool,
) -> UserId {
    let chain = PresentedChain {
        leaf: TestCa::leaf(cert),
        intermediates: Vec::new(),
    };
    let parsed = sigillr_pki::cert::parse_client_cert(&chain).expect("parses");
    let user = uid(user_id);
    let req = Register {
        user_id: user.clone(),
        kind: Kind::Person,
        pseudonym: pseudonym.map(|p| Pseudonym::from_registry(p).expect("pseudonym")),
        tags: tags.iter().map(|t| (*t).to_owned()).collect(),
        key: new_key(&parsed),
        notice_version: acked.then_some(CURRENT.version),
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

/// The identity record at `commit`.
fn record_at(server: &TestServer, commit: CommitId, user: &UserId) -> IdentityRecord {
    server
        .service
        .registry
        .reader()
        .snapshot(commit)
        .expect("snapshot")
        .identity(user)
        .expect("read")
        .expect("identity")
        .identity
}

/// The ops files the head commit added for `user`.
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

fn hidden(html: &str, name: &str) -> String {
    let marker = format!("name=\"{name}\" value=\"");
    let at = html
        .find(&marker)
        .unwrap_or_else(|| panic!("no {name}: {html}"))
        + marker.len();
    html[at..].split('"').next().expect("value").to_owned()
}

/// The edit form's csrf and basis, read from `GET /me/profile`.
async fn form(c: &CertClient) -> (String, String) {
    let page = c.get("/me/profile").await;
    assert_eq!(page.status, 200, "{}", page.body);
    (
        csrf_for(&page.body, "/me/profile"),
        hidden(&page.body, "basis"),
    )
}

fn enc(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// Posts the edit form: `pseudonym`, `interests` (one field), languages, countries and extra.
async fn save(
    c: &CertClient,
    (csrf, basis): &(String, String),
    pseudonym: &str,
    interests: &str,
    languages: &[&str],
    extra: &str,
) -> support::client::Answer {
    let mut body = format!(
        "csrf={csrf}&basis={basis}&pseudonym={}&interests={}",
        enc(pseudonym),
        enc(interests)
    );
    for l in languages {
        body.push_str(&format!("&languages={l}"));
    }
    body.push_str(extra);
    c.post_form("/me/profile", &body, false).await
}

async fn retire(c: &CertClient) -> support::client::Answer {
    let page = c.get("/me/profile/retire").await;
    assert_eq!(page.status, 200, "{}", page.body);
    let csrf = csrf_for(&page.body, "/me/profile/retire");
    let basis = hidden(&page.body, "basis");
    c.post_form(
        "/me/profile/retire",
        &format!("csrf={csrf}&basis={basis}&confirm=retire"),
        false,
    )
    .await
}

/// R-1: a valid edit commits `identity.yaml` and one `profile_edit` op in one commit; an
/// email-like pseudonym, a phone-like interest and a save without the acknowledgement commit
/// nothing.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn profile_edit_commits_after_checks() {
    let server = TestServer::start().await;
    let alice = identity(&server, "s1", "alice-1", Some("Quiet Heron"), &[], true).await;
    let c = server.client(Some("s1"));

    for (pseudonym, interests) in [
        ("alice@example.com", "rust"),
        ("alice at example dot com", "rust"),
        ("Quiet Heron", "rust, +1 415 555 0100"),
    ] {
        let f = form(&c).await;
        let head = server.head();
        let res = save(&c, &f, pseudonym, interests, &[], "").await;
        assert_eq!(res.status, 422, "{pseudonym} {interests}: {}", res.body);
        assert!(res.body.contains("role=\"alert\""), "{}", res.body);
        assert_eq!(server.head(), head, "nothing committed");
    }

    let f = form(&c).await;
    let head = server.head();
    let res = save(
        &c,
        &f,
        "Calm Heron",
        "Rust, cryptography",
        &["en"],
        "&countries=in",
    )
    .await;
    assert_eq!(res.status, 303, "{}", res.body);
    assert_eq!(res.location.as_deref(), Some("/me"));
    let r = record_at(&server, server.head(), &alice);
    assert_eq!(
        r.pseudonym.as_ref().map(Pseudonym::as_str),
        Some("Calm Heron")
    );
    assert_eq!(r.tags, ["cryptography", "geo:IN", "lang:en", "rust"]);
    let changed = server.changed_by_head();
    assert!(
        changed.contains(&layout::identity_file(&alice)),
        "{changed:?}"
    );
    let ops = head_ops(&server, &alice);
    assert_eq!(ops.len(), 1, "{ops:?}");
    assert!(ops[0].contains("op: profile_edit"), "{}", ops[0]);
    assert!(
        ops[0].contains("pseudonym") && ops[0].contains("tags"),
        "{}",
        ops[0]
    );
    assert_ne!(server.head(), head);

    // Without the acknowledgement nothing is published.
    identity(&server, "s2", "bob-1", None, &[], false).await;
    let b = server.client(Some("s2"));
    let page = b.get("/me/profile").await;
    assert!(page.body.contains("notice_sha256"), "{}", page.body);
    let f = form(&b).await;
    let head = server.head();
    let res = save(&b, &f, "", "rust", &[], "").await;
    assert_eq!(res.status, 422, "{}", res.body);
    assert_eq!(server.head(), head, "nothing committed");
    let res = save(&b, &f, "", "rust", &[], &ack()).await;
    assert_eq!(res.status, 303, "{}", res.body);
}

/// R-1 supporting: an identity without a pseudonym changes its tags; a blank pseudonym clears
/// one.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn edit_tags_without_pseudonym() {
    let server = TestServer::start().await;
    let alice = identity(&server, "s1", "alice-1", None, &[], true).await;
    let c = server.client(Some("s1"));
    let res = save(&c, &form(&c).await, "", "rust", &[], "").await;
    assert_eq!(res.status, 303, "{}", res.body);
    let r = record_at(&server, server.head(), &alice);
    assert_eq!((r.pseudonym, r.tags), (None, vec!["rust".to_owned()]));

    let bob = identity(&server, "s2", "bob-1", Some("Quiet Heron"), &["rust"], true).await;
    let b = server.client(Some("s2"));
    let res = save(&b, &form(&b).await, "  ", "rust", &[], "").await;
    assert_eq!(res.status, 303, "{}", res.body);
    let r = record_at(&server, server.head(), &bob);
    assert_eq!(r.pseudonym, None);
    let ops = head_ops(&server, &bob);
    assert!(ops[0].contains("pseudonym"), "{}", ops[0]);
}

/// R-1 supporting: saving the profile unchanged writes nothing.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn edit_with_no_change_commits_nothing() {
    let server = TestServer::start().await;
    identity(
        &server,
        "s1",
        "alice-1",
        Some("Quiet Heron"),
        &["lang:en", "rust"],
        true,
    )
    .await;
    let c = server.client(Some("s1"));
    let head = server.head();
    let res = save(&c, &form(&c).await, "Quiet Heron", "Rust", &["en"], "").await;
    assert_eq!(res.status, 303, "{}", res.body);
    assert_eq!(server.head(), head, "the head did not move");
}

/// R-1 supporting: two forms read at one basis: the second save is a conflict.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn concurrent_edit_reports_conflict() {
    let server = TestServer::start().await;
    let alice = identity(&server, "s1", "alice-1", None, &[], true).await;
    let c = server.client(Some("s1"));
    let first = form(&c).await;
    let second = form(&c).await;
    let res = save(&c, &first, "", "rust", &[], "").await;
    assert_eq!(res.status, 303, "{}", res.body);
    let head = server.head();
    let res = save(&c, &second, "", "go", &[], "").await;
    assert_eq!(res.status, 409, "{}", res.body);
    assert!(res.body.contains("changed meanwhile"), "{}", res.body);
    assert!(
        res.body.contains("value=\"go\""),
        "the input is kept: {}",
        res.body
    );
    assert_eq!(server.head(), head);
    assert_eq!(record_at(&server, head, &alice).tags, ["rust"]);
}

/// R-1 supporting: an op that changes nothing in the profile (a key revoke) between the form
/// and the save does not make it a conflict.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn edit_survives_unrelated_op_between_get_and_post() {
    let server = TestServer::start().await;
    let alice = identity(&server, "s1", "alice-1", None, &[], true).await;
    // A second key, bound directly, to revoke later.
    let chain = PresentedChain {
        leaf: TestCa::leaf("s2"),
        intermediates: Vec::new(),
    };
    let key = new_key(&sigillr_pki::cert::parse_client_cert(&chain).expect("parses"));
    let fp = key.fingerprint;
    let deps = &server.service.account;
    deps.commit_and_index(&alice, move |e| {
        let seq = e.push_op(
            sigillr_model::OpKind::BIND,
            By::User,
            Some(fp),
            sigillr_model::Mapping::new(),
        )?;
        let at = e.now();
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
            bound: Bound { at, op: seq },
            binding_until: None,
            revoked: None,
            subkeys: key.subkeys,
        })
    })
    .await
    .expect("bound");

    let c = server.client(Some("s1"));
    let f = form(&c).await;
    let revoked = deps
        .registry
        .revoke_key(
            &alice,
            &fp,
            By::User,
            "user",
            None,
            server.service.clock.now(),
        )
        .expect("revoked");
    deps.index
        .apply(&deps.reader, revoked.commit)
        .await
        .expect("indexed");
    let res = save(&c, &f, "", "rust", &[], "").await;
    assert_eq!(res.status, 303, "{}", res.body);
    assert_ne!(server.head(), revoked.commit, "the save committed");
    assert_eq!(record_at(&server, server.head(), &alice).tags, ["rust"]);
}

/// R-1 supporting: a disabled identity cannot change its profile.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn edit_refused_for_disabled_identity() {
    let server = TestServer::start().await;
    let alice = identity(&server, "s1", "alice-1", None, &[], true).await;
    let deps = &server.service.account;
    deps.commit_and_index(&alice, |e| {
        let mut r = e.identity().cloned().expect("identity");
        r.status = IdentityStatus::Disabled;
        e.put_identity(r)
    })
    .await
    .expect("disabled");
    let who = LoggedIn {
        user_id: alice.clone(),
        key_fingerprint: TestCa::fingerprint("s1"),
        cert_der_sha256: [0; 32],
        cert_not_after: server.service.clock.now(),
        proofing: Proofing::SelfAsserted,
        auth_time: server.service.clock.now(),
        notices: Vec::new(),
    };
    let new = Profile {
        pseudonym: None,
        interests: vec!["rust".to_owned()],
        languages: Vec::new(),
        geography: Vec::new(),
    };
    let head = server.head();
    let basis = profile::basis(None, &[]);
    let got = profile::edit(deps, &who, &basis, &new, false, None).await;
    assert!(matches!(got, Err(ProfileError::NotUsable)), "{got:?}");
    let got = profile::retire(deps, &who, &basis, None).await;
    assert!(matches!(got, Err(ProfileError::NotUsable)), "{got:?}");
    assert_eq!(server.head(), head);
}

/// R-3: retiring commits a tombstone at the head; the previous head is its parent and still
/// holds the old pseudonym and tags.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn retire_commits_tombstone_without_rewrite() {
    let server = TestServer::start().await;
    let alice = identity(
        &server,
        "s1",
        "alice-1",
        Some("Quiet Heron"),
        &["geo:IN", "rust"],
        true,
    )
    .await;
    let c = server.client(Some("s1"));
    let before = server.head();
    let res = retire(&c).await;
    assert_eq!(res.status, 303, "{}", res.body);
    let after = server.head();
    assert_ne!(after, before);

    let now = record_at(&server, after, &alice);
    assert_eq!(now.pseudonym, None);
    assert!(now.tags.is_empty());
    assert_eq!(now.status, IdentityStatus::Active, "status is left alone");
    let ops = head_ops(&server, &alice);
    assert_eq!(ops.len(), 1, "{ops:?}");
    assert!(ops[0].contains("op: retire"), "{}", ops[0]);
    let cur = profile::current(&server.service.account, &alice)
        .await
        .expect("current");
    assert!(matches!(cur.state, profile::ProfileState::Retired { .. }));

    let old = record_at(&server, before, &alice);
    assert_eq!(
        old.pseudonym.as_ref().map(Pseudonym::as_str),
        Some("Quiet Heron")
    );
    assert_eq!(old.tags, ["geo:IN", "rust"]);
    let out = run_tool(
        std::process::Command::new("git")
            .arg("-C")
            .arg(server.repo())
            .args([
                "merge-base",
                "--is-ancestor",
                &before.to_string(),
                &after.to_string(),
            ]),
        TOOL_TIMEOUT,
    )
    .expect("git");
    assert!(
        out.status.success(),
        "the previous head is an ancestor of the new head"
    );
    let shown = run_tool(
        std::process::Command::new("git")
            .arg("-C")
            .arg(server.repo())
            .args([
                "show",
                &format!("{before}:{}", layout::identity_file(&alice)),
            ]),
        TOOL_TIMEOUT,
    )
    .expect("git show");
    let text = String::from_utf8_lossy(&shown.stdout);
    assert!(
        text.contains("Quiet Heron") && text.contains("rust"),
        "{text}"
    );
}

/// R-4: a retired profile cannot be changed again.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn edit_after_retire_refused() {
    let server = TestServer::start().await;
    let alice = identity(
        &server,
        "s1",
        "alice-1",
        Some("Quiet Heron"),
        &["rust"],
        true,
    )
    .await;
    let c = server.client(Some("s1"));
    let f = form(&c).await;
    let retire_page = c.get("/me/profile/retire").await;
    let res = retire(&c).await;
    assert_eq!(res.status, 303, "{}", res.body);
    let head = server.head();

    let page = c.get("/me/profile").await;
    assert_eq!(page.status, 200);
    assert!(
        page.body
            .contains("Your profile is retired. It cannot be changed again.")
    );
    assert!(
        !page.body.contains("action=\"/me/profile\""),
        "{}",
        page.body
    );
    let res = save(&c, &f, "New Heron", "go", &[], "").await;
    assert_eq!(res.status, 409, "{}", res.body);
    // A second retire, from a form read before the first.
    let csrf = csrf_for(&retire_page.body, "/me/profile/retire");
    let basis = hidden(&retire_page.body, "basis");
    let res = c
        .post_form(
            "/me/profile/retire",
            &format!("csrf={csrf}&basis={basis}&confirm=retire"),
            false,
        )
        .await;
    assert_eq!(res.status, 409, "{}", res.body);
    assert_eq!(c.get("/me/profile/retire").await.status, 303);
    assert_eq!(server.head(), head, "nothing committed");
    let r = record_at(&server, head, &alice);
    assert_eq!((r.pseudonym, r.tags.len()), (None, 0));
}

/// R-5: an added interest that names a place is committed only once confirmed; a kept one does
/// not warn again.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn place_name_tag_needs_confirmation() {
    let server = TestServer::start().await;
    let alice = identity(&server, "s1", "alice-1", None, &[], true).await;
    let c = server.client(Some("s1"));
    let f = form(&c).await;
    let head = server.head();
    let res = save(&c, &f, "", "london", &[], "").await;
    assert_eq!(res.status, 422, "{}", res.body);
    assert!(
        res.body.contains("These tags are names of places"),
        "{}",
        res.body
    );
    assert!(res.body.contains("name=\"places_ok\""), "{}", res.body);
    assert_eq!(server.head(), head, "nothing committed");

    let res = save(&c, &f, "", "london", &[], "&places_ok=yes").await;
    assert_eq!(res.status, 303, "{}", res.body);
    assert_eq!(record_at(&server, server.head(), &alice).tags, ["london"]);

    let res = save(&c, &form(&c).await, "", "london, rust", &[], "").await;
    assert_eq!(res.status, 303, "{}", res.body);
    assert_eq!(
        record_at(&server, server.head(), &alice).tags,
        ["london", "rust"]
    );
}

/// R-1 supporting: a saved edit and a retire each emit one audit event naming the identity, the
/// commit and the changed parts, never their values.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn profile_events_emit_audit_without_values() {
    use sigillr_model::{AuditSink, MemoryAuditSink, Subject};
    let sink = std::sync::Arc::new(MemoryAuditSink::new());
    let server = TestServer::start_with(support::server::Options {
        audit: Some(std::sync::Arc::clone(&sink) as std::sync::Arc<dyn AuditSink>),
        ..Default::default()
    })
    .await;
    let alice = identity(&server, "s1", "alice-1", None, &[], true).await;
    let c = server.client(Some("s1"));
    let res = save(&c, &form(&c).await, "Secret Heron", "cryptography", &[], "").await;
    assert_eq!(res.status, 303, "{}", res.body);
    let edited_at = server.head();
    let res = retire(&c).await;
    assert_eq!(res.status, 303, "{}", res.body);

    let events: Vec<_> = sink
        .events()
        .into_iter()
        .filter(|e| e.kind.starts_with("profile."))
        .collect();
    assert_eq!(events.len(), 2, "{events:?}");
    assert_eq!(events[0].kind, "profile.edited");
    assert!(events[0].subjects.contains(&Subject::User(alice.clone())));
    assert!(events[0].subjects.contains(&Subject::Commit(edited_at)));
    assert!(
        events[0]
            .subjects
            .contains(&Subject::Other("fields", "pseudonym,tags".to_owned())),
        "{events:?}"
    );
    assert_eq!(events[1].kind, "profile.retired");
    assert!(events[1].subjects.contains(&Subject::Commit(server.head())));
    let text = format!("{events:?}");
    for value in ["Secret Heron", "cryptography"] {
        assert!(!text.contains(value), "{value} in {text}");
    }
}

/// FTR-031 R-6: the holder's profile page shows the date the identity is listed from while it is
/// on probation, "Listed in the directory." once the period has passed, and neither when retired.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn profile_page_shows_the_listing_date() {
    use sigillr_model::Clock as _;
    let server = TestServer::start_with_env(
        support::Options::default(),
        &[("SIGILLR_DIRECTORY_PROBATION", "7d")],
    )
    .await;
    let start = server.clock.now();
    identity(&server, "s1", "alice-1", Some("Quiet Heron"), &[], true).await;
    let c = server.client(Some("s1"));
    let due = (start + time::Duration::days(7)).date().to_string();
    let page = c.get("/me/profile").await;
    assert_eq!(page.status, 200, "{}", page.body);
    assert!(
        page.body
            .contains(&format!("Listed in the directory from {due}")),
        "{due}: {}",
        page.body
    );
    server.clock.set(start + time::Duration::days(8));
    let page = c.get("/me/profile").await;
    assert!(
        page.body.contains("Listed in the directory."),
        "{}",
        page.body
    );
    assert!(!page.body.contains("Listed in the directory from"));
    let res = retire(&c).await;
    assert_eq!(res.status, 303, "{}", res.body);
    let page = c.get("/me/profile").await;
    assert!(
        !page.body.contains("Listed in the directory"),
        "{}",
        page.body
    );
}
