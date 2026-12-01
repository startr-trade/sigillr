//! FEAT-016 R-1: registration by the presented certificate, over the real listener (two hosts on
//! one port, mTLS), the binary's service and a fixed clock. Needs PostgreSQL: `make test-pg`.

mod support;

use opentelemetry::metrics::MeterProvider as _;
use opentelemetry_sdk::metrics::data::{AggregatedMetrics, MetricData};
use opentelemetry_sdk::metrics::{InMemoryMetricExporter, PeriodicReader, SdkMeterProvider};
use serde_json::json;
use sigillr_model::UserId;
use sigillr_store::layout;
use sigillr_telemetry::{Metrics, REGISTRATIONS};
use support::{Options, TestCa, TestServer};

/// s1's certificate subject: it must never reach the registry.
const S1_SUBJECT: &str = "Sigillr Fixture Person One";

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn register_with_self_signed_cert_binds_key() {
    let server = TestServer::start().await;
    let s1 = server.client(Some("s1"));

    let before = server.head();
    let res = s1
        .post_json_raw(
            "/signup",
            support::with_ack(json!({"user_id": "alice-1", "pseudonym": "Alice"})),
        )
        .await;
    assert_eq!(res.status, 201, "{}", res.body);
    // FTR-022: held provisional, nothing committed; the next login publishes it.
    assert_eq!(res.json()["status"], "provisional");
    assert!(res.json().get("commit").is_none());
    assert_eq!(server.head(), before);
    assert_eq!(s1.get("/me").await.status, 200);
    assert_ne!(server.head(), before);

    // The head commit: identity.yaml, s1's key file and a bind operation.
    let user = UserId::from_registry("alice-1").expect("user id");
    let fp = TestCa::fingerprint("s1");
    let identity_file = layout::identity_file(&user);
    let key_file = layout::key_file(&user, &fp);
    assert!(
        key_file.ends_with(&format!("keys/sha256-{}.yaml", fp.hex())),
        "{key_file}"
    );
    let changed = server.changed_by_head();
    assert!(changed.contains(&identity_file), "{changed:?}");
    assert!(changed.contains(&key_file), "{changed:?}");

    let identity = String::from_utf8(server.read(&identity_file).expect("identity.yaml")).unwrap();
    assert!(identity.contains("proofing: self-asserted"), "{identity}");
    let key = String::from_utf8(server.read(&key_file).expect("key file")).unwrap();
    assert!(key.contains("usage: login"), "{key}");
    assert!(key.contains("issuer: self-signed"), "{key}");

    let ops_dir = format!("{}/", layout::ops_dir(&user));
    let mut ops: Vec<&String> = changed
        .iter()
        .filter(|p| p.starts_with(&ops_dir) && p.ends_with(".yaml"))
        .collect();
    ops.sort();
    // FEAT-037: the permanence acknowledgement comes first, then the bind.
    assert_eq!(ops.len(), 2, "{changed:?}");
    let ack = String::from_utf8(server.read(ops[0]).expect("op")).unwrap();
    assert!(ack.contains("op: acknowledge"), "{ack}");
    let op = String::from_utf8(server.read(ops[1]).expect("op")).unwrap();
    assert!(op.contains("op: bind"), "{op}");
    assert_eq!(server.owner_of(&fp), Some(user));

    // Nothing of the certificate's subject is kept.
    assert_eq!(server.files_containing(S1_SUBJECT), Vec::<String>::new());

    // /me with s1 shows the key active.
    let me = s1.get("/me").await;
    assert_eq!(me.status, 200, "{}", me.body);
    assert!(me.body.contains("alice-1"), "{}", me.body);
    assert!(me.body.contains(">active<"), "{}", me.body);
}

/// T10's test: a CA-issued sign-up (the fixture responders answer `good`) binds the key and stores
/// the revocation inputs of FEAT-017 in the private store.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn register_with_ca_issued_cert_binds_key() {
    let server = TestServer::start_with(Options {
        accepted_issuers: Some(TestCa::root_path()),
        ..Options::default()
    })
    .await;
    TestCa::serve_all(&server.fetch);
    let client = server.client(Some("ca_good"));
    let res = client
        .post_json("/signup", support::with_ack(json!({"user_id": "erika-ca"})))
        .await;
    assert_eq!(res.status, 201, "{}", res.body);

    let user = UserId::from_registry("erika-ca").expect("user id");
    let fp = TestCa::fingerprint("ca_good");
    let key = String::from_utf8(
        server
            .read(&layout::key_file(&user, &fp))
            .expect("key file"),
    )
    .unwrap();
    assert!(key.contains("Sigillr Test Intermediate CA"), "{key}");
    for kept in ["Erika Testperson Good", "erika.testperson@example.invalid"] {
        assert_eq!(
            server.files_containing(kept),
            Vec::<String>::new(),
            "{kept}"
        );
    }
}

/// A CA-issued sign-up whose revocation inputs cannot be stored (the private table is gone) is
/// refused with 503 and nothing is committed: the head is unchanged and the key is not bound.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn ca_signup_refused_when_inputs_cannot_be_stored() {
    let server = TestServer::start_with(Options {
        accepted_issuers: Some(TestCa::root_path()),
        ..Options::default()
    })
    .await;
    TestCa::serve_all(&server.fetch);
    server
        .db()
        .run_sql("DROP TABLE sigillr_private.revocation_inputs");
    let head = server.head();
    let res = server
        .client(Some("ca_good"))
        .post_json(
            "/signup",
            support::with_ack(json!({"user_id": "no-inputs-ca"})),
        )
        .await;
    assert_eq!(res.status, 503, "{}", res.body);
    assert_eq!(server.head(), head, "nothing committed");
    let fp = TestCa::fingerprint("ca_good");
    assert_eq!(server.owner_of(&fp), None, "the key is not bound");
    let found = server.service.account.index.key(&fp).await;
    assert!(
        matches!(found, Ok((None, _))),
        "lookup finds nothing: {found:?}"
    );
}

/// The value of `sigillr.registrations{outcome=<outcome>}` exported so far.
fn registrations(
    provider: &SdkMeterProvider,
    exporter: &InMemoryMetricExporter,
    outcome: &str,
) -> u64 {
    provider.force_flush().expect("flush");
    let Some(last) = exporter.get_finished_metrics().expect("metrics").pop() else {
        return 0;
    };
    let mut total = 0;
    for m in last
        .scope_metrics()
        .flat_map(|s| s.metrics())
        .filter(|m| m.name() == REGISTRATIONS)
    {
        if let AggregatedMetrics::U64(MetricData::Sum(sum)) = m.data() {
            for p in sum.data_points() {
                if p.attributes()
                    .any(|kv| kv.key.as_str() == "outcome" && kv.value.as_str() == outcome)
                {
                    total += p.value();
                }
            }
        }
    }
    total
}

/// T14: one accepted and one refused sign-up move `sigillr.registrations{outcome=accepted}` and
/// `{outcome=refused}` by one each.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn signup_records_registration_outcome() {
    let exporter = InMemoryMetricExporter::default();
    let reader = PeriodicReader::builder(exporter.clone())
        .with_interval(std::time::Duration::from_secs(3600))
        .build();
    let provider = SdkMeterProvider::builder().with_reader(reader).build();
    let server = TestServer::start_with(Options {
        metrics: Some(Metrics::new(&provider.meter("sigillr"))),
        ..Options::default()
    })
    .await;
    assert_eq!(registrations(&provider, &exporter, "accepted"), 0);
    assert_eq!(registrations(&provider, &exporter, "refused"), 0);

    let ok = server
        .client(Some("s1"))
        .post_json("/signup", support::with_ack(json!({"user_id": "alice-1"})))
        .await;
    assert_eq!(ok.status, 201, "{}", ok.body);
    assert_eq!(registrations(&provider, &exporter, "accepted"), 1);
    assert_eq!(registrations(&provider, &exporter, "refused"), 0);

    let taken = server
        .client(Some("s2"))
        .post_json("/signup", support::with_ack(json!({"user_id": "alice-1"})))
        .await;
    assert_eq!(taken.status, 409, "{}", taken.body);
    assert_eq!(registrations(&provider, &exporter, "accepted"), 1);
    assert_eq!(registrations(&provider, &exporter, "refused"), 1);
    provider.shutdown().expect("shutdown");
}

/// T16: signing up again with an already-registered certificate answers `409 already_registered`
/// to a JSON sign-up, as the route's contract says, and still redirects a browser to `/me`.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn signup_again_json_conflict_form_redirects() {
    let server = TestServer::start().await;
    let s1 = server.client(Some("s1"));
    let first = s1
        .post_json("/signup", support::with_ack(json!({"user_id": "alice-1"})))
        .await;
    assert_eq!(first.status, 201, "{}", first.body);

    let again = s1
        .post_json("/signup", support::with_ack(json!({"user_id": "alice-2"})))
        .await;
    assert_eq!(again.status, 409, "{}", again.body);
    assert_eq!(
        again.json(),
        json!({
            "error": "already_registered",
            "message": "This certificate's key is already registered.",
        })
    );

    let form = s1.post_form("/signup", "user_id=alice-2", false).await;
    assert_eq!(form.status, 303, "{}", form.body);
    assert_eq!(form.location.as_deref(), Some("/me"));

    let get = s1.get("/signup").await;
    assert_eq!(get.status, 303, "{}", get.body);
    assert_eq!(get.location.as_deref(), Some("/me"));
}

/// MNT-006 R-1 (B-078): a sign-up writes `identity.registered` and `key.bound` to the audit sink,
/// with the user_id, the key's fingerprint, the issuer's kind and the commit, and nothing of the
/// certificate's subject or alternative names. A self-signed and a CA-issued sign-up.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn signup_writes_audit_events() {
    use std::sync::Arc;

    use sigillr_model::{Actor, MemoryAuditSink, Subject};

    let audit = Arc::new(MemoryAuditSink::new());
    let server = TestServer::start_with(Options {
        accepted_issuers: Some(TestCa::root_path()),
        audit: Some(audit.clone()),
        ..Options::default()
    })
    .await;
    TestCa::serve_all(&server.fetch);

    for (fixture, id, kind, subject) in [
        ("s1", "audit-self", "self-signed", S1_SUBJECT),
        ("ca_good", "audit-ca", "ca", "Erika Testperson Good"),
    ] {
        let res = server
            .client(Some(fixture))
            .post_json("/signup", support::with_ack(json!({"user_id": id})))
            .await;
        assert_eq!(res.status, 201, "{}", res.body);
        let commit = server.head();
        let user = UserId::from_registry(id).expect("user id");
        let fp = TestCa::fingerprint(fixture);
        let events = audit.events();
        let registered = events
            .iter()
            .find(|e| {
                e.kind == "identity.registered" && e.subjects.contains(&Subject::User(user.clone()))
            })
            .unwrap_or_else(|| panic!("identity.registered for {id}: {events:?}"));
        assert_eq!(registered.actor, Actor::User(user.clone()));
        assert!(
            registered.subjects.contains(&Subject::Commit(commit)),
            "{registered:?}"
        );
        let bound = events
            .iter()
            .find(|e| e.kind == "key.bound" && e.subjects.contains(&Subject::Key(fp)))
            .unwrap_or_else(|| panic!("key.bound for {id}: {events:?}"));
        assert_eq!(bound.actor, Actor::User(user.clone()));
        for s in [
            Subject::User(user.clone()),
            Subject::Other("issuer", kind.to_owned()),
            Subject::Commit(commit),
        ] {
            assert!(bound.subjects.contains(&s), "{s:?} in {bound:?}");
        }
        for e in [registered, bound] {
            let line = String::from_utf8_lossy(&e.to_json_line()).to_lowercase();
            assert!(!line.contains(&subject.to_lowercase()), "{line}");
            assert!(!line.contains("example.invalid"), "{line}");
        }
    }
}

/// DEF-025 R-3: the sign-up form posted as a browser posts it registers the identity, under
/// either referrer policy a browser applies: `Origin: null` (no-referrer) and the page's own
/// origin (same-origin), each with `Sec-Fetch-Site: same-origin` and the form's CSRF token.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn browser_form_post_signs_up() {
    // The value of the hidden field `name` in `html`, as the browser posts it back.
    fn hidden(html: &str, name: &str) -> String {
        let at = html
            .find(&format!("name=\"{name}\" value=\""))
            .unwrap_or_else(|| panic!("no field {name}: {html}"))
            + name.len()
            + 15;
        html[at..].split('"').next().expect("value").to_owned()
    }
    let server = TestServer::start().await;
    for (cert, id, null_origin) in [
        ("s1", "browser-null", true),
        ("s2", "browser-origin", false),
    ] {
        let c = server.client(Some(cert));
        let page = c.get("/signup").await;
        assert_eq!(page.status, 200, "{}", page.body);
        let token = support::client::csrf_for(&page.body, "/signup");
        let form = format!(
            "csrf={token}&notice_version={}&notice_sha256={}&notice_ack=yes&user_id={id}&pseudonym=",
            hidden(&page.body, "notice_version"),
            hidden(&page.body, "notice_sha256"),
        );
        let origin = if null_origin {
            "null".to_owned()
        } else {
            c.origin().to_owned()
        };
        let res = c.post_form_from("/signup", &form, &origin).await;
        assert_eq!(res.status, 303, "{origin}: {}", res.body);
        assert_eq!(res.location.as_deref(), Some("/me/2fa"), "{origin}");
        let user = UserId::from_registry(id).expect("user id");
        assert_eq!(
            server.owner_of(&TestCa::fingerprint(cert)),
            Some(user),
            "{origin}"
        );
    }
}
