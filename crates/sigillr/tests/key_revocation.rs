//! FEAT-030: a user revokes one of their bound keys (R-1), every grant made with it ends (R-2),
//! and a key revoked as no longer used is later marked compromised (R-3), over the real listener,
//! the binary's service and a fixed clock. Needs PostgreSQL: `make test-pg`.

mod support;

use std::process::Command;
use std::str::FromStr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use opentelemetry::metrics::MeterProvider as _;
use opentelemetry_sdk::metrics::data::{AggregatedMetrics, MetricData};
use opentelemetry_sdk::metrics::{InMemoryMetricExporter, PeriodicReader, SdkMeterProvider};
use serde_json::{Value, json};
use sigillr_account::new_key;
use sigillr_model::{
    AuditEvent, AuditSink, Bound, By, Fingerprint, KeyRecord, KeyStatus, Kind, Mapping, OpKind,
    OpSeq, UserId,
};
use sigillr_pki::PresentedChain;
use sigillr_private::{NewAccessToken, NewGrant, RefreshPolicy, RevokeReason, RotateOutcome};
use sigillr_store::{Register, layout};
use sigillr_telemetry::{Metrics, REVOCATIONS};
use sigillr_testkit::tool::{TOOL_TIMEOUT, run_tool};
use support::client::{Answer, csrf_for};
use support::{CertClient, Options, TestCa, TestServer};
use time::Duration;

/// The form names of the two confirmation pages.
const FORM_REVOKE: &str = "key_revoke";

/// Signs up `cert` as `user_id` (with the notice acknowledged) and returns its client.
async fn signed_up(server: &TestServer, cert: &str, user_id: &str) -> CertClient {
    let c = server.client(Some(cert));
    let r = c
        .post_json("/signup", support::with_ack(json!({ "user_id": user_id })))
        .await;
    assert_eq!(r.status, 201, "{}", r.body);
    c
}

fn user(id: &str) -> UserId {
    UserId::from_registry(id).expect("user id")
}

/// The key record of fixture `cert`, as a bind would write it.
fn record_of(cert: &str) -> KeyRecord {
    let chain = PresentedChain {
        leaf: TestCa::leaf(cert),
        intermediates: Vec::new(),
    };
    let parsed = sigillr_pki::cert::parse_client_cert(&chain).expect("parses");
    let k = new_key(&parsed);
    KeyRecord {
        fingerprint: k.fingerprint,
        key_type: k.key_type,
        usage: k.usage,
        algorithm: k.algorithm,
        public_key: k.public_key,
        not_before: k.not_before,
        not_after: k.not_after,
        issuer: k.issuer,
        status: KeyStatus::Active,
        bound: Bound {
            at: k.not_before,
            op: OpSeq::FIRST,
        },
        binding_until: None,
        revoked: None,
        subkeys: k.subkeys,
    }
}

/// Binds fixture `cert` to `user` with a `bind` op, as a confirmed ticket does; the index is
/// brought up to it.
async fn bind(server: &TestServer, who: &UserId, cert: &str) -> Fingerprint {
    let mut record = record_of(cert);
    let fp = record.fingerprint;
    server
        .service
        .account
        .commit_and_index(who, move |e| {
            let mut detail = Mapping::new();
            detail.insert("authorised_by", fp.to_string());
            let seq = e.push_op(OpKind::BIND, By::User, Some(fp), detail)?;
            record.bound = Bound {
                at: e.now(),
                op: seq,
            };
            e.put_key(record)
        })
        .await
        .expect("bound");
    fp
}

/// An identity written by the registry writer directly with no acknowledgement of the notice
/// (as identities created before FEAT-037 are); the index is brought up to it.
async fn pre_notice_identity(server: &TestServer, cert: &str, user_id: &str) -> CertClient {
    let chain = PresentedChain {
        leaf: TestCa::leaf(cert),
        intermediates: Vec::new(),
    };
    let parsed = sigillr_pki::cert::parse_client_cert(&chain).expect("parses");
    let req = Register {
        user_id: user(user_id),
        kind: Kind::Person,
        pseudonym: None,
        tags: Vec::new(),
        key: new_key(&parsed),
        notice_version: None,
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
    server.client(Some(cert))
}

async fn revoke(c: &CertClient, fp: &Fingerprint, body: Value) -> Answer {
    c.post_json(&format!("/v1/me/keys/{fp}/revoke"), body).await
}

fn code(a: &Answer) -> String {
    a.json()["code"].as_str().unwrap_or_default().to_owned()
}

/// The text of the file at `path` at the registry's head.
fn text(server: &TestServer, path: &str) -> String {
    String::from_utf8(server.read(path).unwrap_or_else(|| panic!("no {path}"))).expect("utf-8")
}

fn git(server: &TestServer, args: &[&str]) -> String {
    let out = run_tool(
        Command::new("git").arg("-C").arg(server.repo()).args(args),
        TOOL_TIMEOUT,
    )
    .expect("git runs");
    assert!(out.status.success(), "git {args:?}");
    String::from_utf8(out.stdout)
        .expect("utf-8")
        .trim()
        .to_owned()
}

/// The public lookup of `fp`.
async fn lookup(server: &TestServer, fp: &Fingerprint) -> Value {
    let res = server.public().get_json(&format!("/v1/keys/{fp}")).await;
    assert_eq!(res.status, 200, "{}", res.body);
    res.json()
}

/// The intents left in the private store.
async fn intents(server: &TestServer) -> usize {
    server
        .service
        .private
        .pending_key_revocations()
        .older_than(server.service.clock.now() + Duration::days(1))
        .await
        .expect("intents")
        .len()
}

/// R-1: the user revokes a second key by REST with `reason: user`; one new service-signed commit
/// holds the `revoke` op (`by: user`, the chosen code, `authorised_by`) and the key record
/// revoked; the lookup answers `revoked` with that reason at once; history is a fast-forward. A
/// third key revoked as `key_compromise` is answered with that code.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn user_revoke_commits_op_and_lookup_reports_revoked() {
    let server = TestServer::start().await;
    let s1 = signed_up(&server, "s1", "revoke-alice").await;
    let alice = user("revoke-alice");
    let s2 = bind(&server, &alice, "s2").await;
    let s3 = bind(&server, &alice, "s3").await;
    let s1_fp = TestCa::fingerprint("s1");

    let before = server.head();
    let res = revoke(&s1, &s2, json!({ "reason": "user" })).await;
    assert_eq!(res.status, 200, "{}", res.body);
    let body = res.json();
    assert_eq!(body["status"], "revoked");
    assert_eq!(body["reason"], "user");
    assert_eq!(body["fingerprint"], s2.to_string());
    assert_eq!(body["grants_pending"], false);
    let head = server.head();
    assert_eq!(body["commit"], head.to_string());

    // one new commit, a fast-forward of the old head, signed with the service key
    assert_eq!(
        git(&server, &["rev-parse", &format!("{head}^")]),
        before.to_string()
    );
    assert!(
        git(&server, &["cat-file", "-p", &head.to_string()]).contains("BEGIN SSH SIGNATURE"),
        "the commit is signed"
    );
    let op_dir = format!("{}/", layout::ops_dir(&alice));
    let ops: Vec<String> = server
        .changed_by_head()
        .into_iter()
        .filter(|p| p.starts_with(&op_dir) && p.ends_with(".yaml"))
        .collect();
    assert_eq!(ops.len(), 1, "{ops:?}");
    let op = text(&server, &ops[0]);
    for line in [
        "op: revoke",
        "by: user",
        &format!("key: {s2}"),
        "reason: user",
        &format!("authorised_by: {s1_fp}"),
    ] {
        assert!(op.contains(line), "{line} not in {op}");
    }
    let record = text(&server, &layout::key_file(&alice, &s2));
    assert!(record.contains("status: revoked"), "{record}");
    assert!(record.contains("reason: user"), "{record}");

    // the lookup reports it at once
    let key = lookup(&server, &s2).await;
    assert_eq!(key["status"], "revoked", "{key}");
    assert_eq!(key["revoked"]["reason"], "user", "{key}");
    assert_eq!(key["revoked"]["by"], "user", "{key}");

    // another key revoked as compromised carries that code
    let res = revoke(&s1, &s3, json!({ "reason": "key_compromise" })).await;
    assert_eq!(res.status, 200, "{}", res.body);
    assert_eq!(res.json()["reason"], "key_compromise");
    let key = lookup(&server, &s3).await;
    assert_eq!(key["revoked"]["reason"], "key_compromise", "{key}");

    // a second revoke of the same key commits nothing
    let head = server.head();
    let res = revoke(&s1, &s2, json!({ "reason": "user" })).await;
    assert_eq!(res.status, 409, "{}", res.body);
    assert_eq!(code(&res), "already_revoked");
    assert_eq!(server.head(), head);
    assert_eq!(intents(&server).await, 0, "no intent is left behind");
}

/// R-1: another identity's key, an unknown key and a path that is no fingerprint all answer
/// `404 not_yours`, and nothing is committed.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn revoke_other_users_key_is_404() {
    let server = TestServer::start().await;
    let s1 = signed_up(&server, "s1", "own-alice").await;
    signed_up(&server, "s2", "own-bob").await;
    let head = server.head();
    let unknown = Fingerprint::from_str(&"ab".repeat(32)).expect("fingerprint");
    for fp in [TestCa::fingerprint("s2"), unknown] {
        let res = revoke(&s1, &fp, json!({ "reason": "key_compromise" })).await;
        assert_eq!(res.status, 404, "{}", res.body);
        assert_eq!(code(&res), "not_yours");
    }
    let res = s1
        .post_json("/v1/me/keys/tickets/revoke", json!({ "reason": "user" }))
        .await;
    assert_eq!(res.status, 404, "{}", res.body);
    assert_eq!(code(&res), "not_yours");
    assert_eq!(server.head(), head, "nothing was committed");
    assert_eq!(
        lookup(&server, &TestCa::fingerprint("s2")).await["status"],
        "active"
    );
}

/// R-1: a missing or unknown reason is `422 bad_reason`, checked before anything else.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn revoke_without_reason_is_422_and_writes_nothing() {
    let server = TestServer::start().await;
    let s1 = signed_up(&server, "s1", "reason-alice").await;
    let s2 = bind(&server, &user("reason-alice"), "s2").await;
    let head = server.head();
    for body in [
        json!({}),
        json!({ "reason": "" }),
        json!({ "reason": "holder" }),
        json!({ "reason": "ca:key_compromise" }),
    ] {
        let res = revoke(&s1, &s2, body.clone()).await;
        assert_eq!(res.status, 422, "{body}: {}", res.body);
        assert_eq!(code(&res), "bad_reason", "{body}");
    }
    assert_eq!(server.head(), head, "nothing was committed");
    assert_eq!(intents(&server).await, 0);
}

/// R-1: an identity that has not acknowledged the current permanence notice is refused
/// `422 notice_required` and nothing is written; with the acknowledgement the revoke commits.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn revoke_without_notice_is_refused_and_writes_nothing() {
    let server = TestServer::start().await;
    let s1 = pre_notice_identity(&server, "s1", "notice-alice").await;
    let s2 = bind(&server, &user("notice-alice"), "s2").await;
    let head = server.head();
    let res = revoke(&s1, &s2, json!({ "reason": "user" })).await;
    assert_eq!(res.status, 422, "{}", res.body);
    assert_eq!(res.error(), "notice_required");
    assert_eq!(server.head(), head, "nothing was committed");
    assert_eq!(
        intents(&server).await,
        0,
        "the intent of a refused revoke is deleted"
    );
    assert_eq!(lookup(&server, &s2).await["status"], "active");

    let res = revoke(&s1, &s2, support::with_ack(json!({ "reason": "user" }))).await;
    assert_eq!(res.status, 200, "{}", res.body);
    let op_dir = format!("{}/", layout::ops_dir(&user("notice-alice")));
    let mut ops: Vec<String> = server
        .changed_by_head()
        .into_iter()
        .filter(|p| p.starts_with(&op_dir) && p.ends_with(".yaml"))
        .collect();
    ops.sort();
    assert_eq!(
        ops.len(),
        2,
        "the acknowledgement, then the revoke: {ops:?}"
    );
    assert!(text(&server, &ops[0]).contains("op: acknowledge"));
    assert!(text(&server, &ops[1]).contains("op: revoke"));
}

/// A sink whose `accepting` the test sets, as `audit_gate.rs` builds it.
struct Switch(AtomicBool);

impl AuditSink for Switch {
    fn emit(&self, _: AuditEvent) {}
    fn accepting(&self) -> bool {
        self.0.load(Ordering::SeqCst)
    }
}

/// R-1: while the audit sink cannot take events the revoke is refused `503 audit_unavailable`
/// before its handler runs: the registry head does not move and no intent is written.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn revoke_refused_when_audit_sink_down() {
    let sink = Arc::new(Switch(AtomicBool::new(true)));
    let server = TestServer::start_with(Options {
        audit: Some(sink.clone()),
        ..Options::default()
    })
    .await;
    let s1 = signed_up(&server, "s1", "audit-alice").await;
    let s2 = bind(&server, &user("audit-alice"), "s2").await;
    sink.0.store(false, Ordering::SeqCst);
    let head = server.head();
    let res = revoke(&s1, &s2, json!({ "reason": "key_compromise" })).await;
    assert_eq!(res.status, 503, "{}", res.body);
    assert_eq!(res.error(), "audit_unavailable");
    assert_eq!(server.head(), head, "nothing was committed");
    assert_eq!(intents(&server).await, 0, "no intent was written");

    sink.0.store(true, Ordering::SeqCst);
    let res = revoke(&s1, &s2, json!({ "reason": "key_compromise" })).await;
    assert_eq!(res.status, 200, "{}", res.body);
}

/// R-1: `GET /v1/me/keys` and `/me` show the same status word for an active, a revoked and an
/// expired key.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn me_keys_list_uses_key_status() {
    let server = TestServer::start().await;
    let s1 = signed_up(&server, "s1", "list-alice").await;
    let alice = user("list-alice");
    let s2 = bind(&server, &alice, "s2").await;
    let expired = bind(&server, &alice, "expired").await;
    let res = revoke(&s1, &s2, json!({ "reason": "user" })).await;
    assert_eq!(res.status, 200, "{}", res.body);

    let res = s1.get_json("/v1/me/keys").await;
    assert_eq!(res.status, 200, "{}", res.body);
    let keys = res.json()["keys"].as_array().expect("keys").clone();
    assert_eq!(keys.len(), 3, "{keys:?}");
    let fps: Vec<&str> = keys
        .iter()
        .map(|k| k["fingerprint"].as_str().expect("fp"))
        .collect();
    let mut sorted = fps.clone();
    sorted.sort_unstable();
    assert_eq!(fps, sorted, "sorted by fingerprint");
    let entry = |fp: &Fingerprint| -> Value {
        keys.iter()
            .find(|k| k["fingerprint"] == fp.to_string())
            .expect("listed")
            .clone()
    };
    let s1_fp = TestCa::fingerprint("s1");
    let me = s1.get("/me").await;
    assert_eq!(me.status, 200, "{}", me.body);
    for (fp, word) in [(&s1_fp, "active"), (&s2, "revoked"), (&expired, "expired")] {
        let e = entry(fp);
        assert_eq!(e["status"], word, "{e}");
        assert_eq!(e["type"], "x509", "{e}");
        assert_eq!(e["usage"], "login", "{e}");
        assert_eq!(e["this_one"], *fp == s1_fp, "{e}");
        // /me shows the same word in the key's row
        let short = sigillr_pki::fingerprint::short(fp);
        let at = me
            .body
            .find(&format!(
                "<code class=\"font-mono break-all\">{short}</code>"
            ))
            .expect("the key's row");
        let row = &me.body[at..at + me.body[at..].find("</li>").expect("row end")];
        assert!(row.contains(&format!("{word}</span>")), "{word}: {row}");
    }
    assert_eq!(entry(&s2)["revoked_reason"], "user");
    assert!(entry(&s1_fp)["revoked_reason"].is_null());
}

/// R-1: the site's revoke form needs its own form token: none, or another form's, is refused
/// `403` and nothing is committed; with it the revoke of another key goes to `/me`.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn key_revoke_form_requires_csrf() {
    let server = TestServer::start().await;
    let s1 = signed_up(&server, "s1", "csrf-alice").await;
    let s2 = bind(&server, &user("csrf-alice"), "s2").await;
    let path = format!("/me/keys/{s2}/revoke");
    let page = s1.get(&path).await;
    assert_eq!(page.status, 200, "{}", page.body);
    assert!(
        page.body.contains("I no longer use this key"),
        "{}",
        page.body
    );
    assert!(
        page.body.contains("This key may be compromised"),
        "{}",
        page.body
    );
    assert!(
        !page.body.contains("confirm_last_key"),
        "s1 stays active, so no last-key box"
    );
    let head = server.head();
    let other = server.csrf_token("s1", "key_confirm");
    for token in [String::new(), "nonsense".to_owned(), other] {
        let res = s1
            .post_form(&path, &format!("csrf={token}&reason=user"), false)
            .await;
        assert_eq!(res.status, 403, "{}", res.body);
        assert!(res.body.contains("Form expired"), "{}", res.body);
    }
    assert_eq!(server.head(), head, "nothing was committed");

    // no reason chosen: the page again, nothing committed
    let token = csrf_for(&page.body, &path);
    let res = s1.post_form(&path, &format!("csrf={token}"), false).await;
    assert_eq!(res.status, 422, "{}", res.body);
    assert!(
        res.body.contains("Choose why you revoke the key"),
        "{}",
        res.body
    );
    assert_eq!(server.head(), head);

    let res = s1
        .post_form(&path, &format!("csrf={token}&reason=user"), false)
        .await;
    assert_eq!(res.status, 303, "{}", res.body);
    assert_eq!(res.location.as_deref(), Some("/me"));
    assert_eq!(lookup(&server, &s2).await["status"], "revoked");
    let me = s1.get("/me").await;
    assert!(
        me.body.contains(&format!("/me/keys/{s2}/compromised")),
        "a key revoked as no longer used can be marked: {}",
        me.body
    );
    assert!(!me.body.contains(&path), "no revoke link on a revoked key");
}

/// R-1: revoking the key the request logged in with needs the last-key confirmation when it is
/// the last active login key, then answers the signed-out page (not a redirect to a refused
/// `/me`), and that certificate no longer logs in.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn revoking_key_in_use_answers_signed_out_page() {
    let server = TestServer::start().await;
    let s1 = signed_up(&server, "s1", "inuse-alice").await;
    let s1_fp = TestCa::fingerprint("s1");
    let path = format!("/me/keys/{s1_fp}/revoke");
    let page = s1.get(&path).await;
    assert_eq!(page.status, 200, "{}", page.body);
    assert!(page.body.contains("confirm_last_key"), "{}", page.body);
    let token = server.csrf_token("s1", FORM_REVOKE);
    let head = server.head();

    // not confirmed: the page again with the box, nothing committed
    let res = s1
        .post_form(&path, &format!("csrf={token}&reason=key_compromise"), false)
        .await;
    assert_eq!(res.status, 422, "{}", res.body);
    assert!(res.body.contains("I understand this is my last active key"));
    assert_eq!(server.head(), head);

    let res = s1
        .post_form(
            &path,
            &format!("csrf={token}&reason=key_compromise&confirm_last_key=yes"),
            false,
        )
        .await;
    assert_eq!(res.status, 200, "{}", res.body);
    assert!(
        res.body.contains("You are signed out of this certificate"),
        "{}",
        res.body
    );
    assert_ne!(server.head(), head);
    let me = s1.get_json("/me").await;
    assert_ne!(
        me.status, 200,
        "the revoked certificate no longer logs in: {}",
        me.body
    );
}

/// The value of `sigillr.revocations{by}`.
fn revocations(provider: &SdkMeterProvider, exporter: &InMemoryMetricExporter, by: &str) -> u64 {
    provider.force_flush().expect("flush");
    let Some(last) = exporter.get_finished_metrics().expect("metrics").pop() else {
        return 0;
    };
    let mut total = 0;
    for m in last
        .scope_metrics()
        .flat_map(|s| s.metrics())
        .filter(|m| m.name() == REVOCATIONS)
    {
        if let AggregatedMetrics::U64(MetricData::Sum(sum)) = m.data() {
            for p in sum.data_points() {
                if p.attributes()
                    .any(|kv| kv.key.as_str() == "by" && kv.value.as_str() == by)
                {
                    total += p.value();
                }
            }
        }
    }
    total
}

/// T9: one committed user revocation moves `sigillr.revocations{by=user}` by one; a refused
/// second revoke and a mark move nothing.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn user_revocation_moves_revocations_counter() {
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
    let s1 = signed_up(&server, "s1", "count-alice").await;
    let s2 = bind(&server, &user("count-alice"), "s2").await;
    assert_eq!(revocations(&provider, &exporter, "user"), 0);
    let res = revoke(&s1, &s2, json!({ "reason": "user" })).await;
    assert_eq!(res.status, 200, "{}", res.body);
    assert_eq!(revocations(&provider, &exporter, "user"), 1);
    let res = revoke(&s1, &s2, json!({ "reason": "user" })).await;
    assert_eq!(res.status, 409, "{}", res.body);
    let res = s1
        .post_json(&format!("/v1/me/keys/{s2}/compromised"), json!({}))
        .await;
    assert_eq!(res.status, 200, "{}", res.body);
    assert_eq!(revocations(&provider, &exporter, "user"), 1);
    assert_eq!(revocations(&provider, &exporter, "ca"), 0);
    provider.shutdown().expect("shutdown");
}

/// A grant of `who` with `client` made with `key`, with one refresh token and one access token.
async fn grant_with_tokens(
    server: &TestServer,
    who: &UserId,
    client: &str,
    key: &Fingerprint,
) -> (sigillr_private::GrantId, String, String) {
    let private = &server.service.private;
    let now = server.service.clock.now();
    let g = private
        .grants()
        .create(
            NewGrant {
                user_id: who.clone(),
                client_id: client.to_owned(),
                scopes: vec!["openid".to_owned(), "offline_access".to_owned()],
                login_key: *key,
                expires_at: now + Duration::days(30),
                resource: None,
            },
            now,
        )
        .await
        .expect("grant");
    let refresh = private
        .refresh_tokens()
        .issue(g.id, now)
        .await
        .expect("refresh token");
    let jti = format!("jti-{client}-{}", g.id);
    private
        .access_tokens()
        .insert(
            g.id,
            &NewAccessToken {
                jti: jti.clone(),
                client_id: client.to_owned(),
                kid: "k1".to_owned(),
                issued_at: now,
                expires_at: now + Duration::minutes(5),
            },
        )
        .await
        .expect("access token");
    (g.id, refresh.expose().to_owned(), jti)
}

/// R-2: two grants made with the key and one with another key, each with a refresh and an
/// access token; after the revoke the first two are revoked (`key_revoked`), their refresh
/// tokens refused, their access tokens inactive and a logout queued for each client; the third
/// is intact.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn key_revocation_revokes_grants() {
    let server = TestServer::start().await;
    let s1 = signed_up(&server, "s1", "grants-alice").await;
    let alice = user("grants-alice");
    let s2 = bind(&server, &alice, "s2").await;
    let s1_fp = TestCa::fingerprint("s1");
    let ended = [
        grant_with_tokens(&server, &alice, "client-a", &s2).await,
        grant_with_tokens(&server, &alice, "client-b", &s2).await,
    ];
    let kept = grant_with_tokens(&server, &alice, "client-c", &s1_fp).await;
    let private = &server.service.private;
    assert_eq!(
        private
            .logout_outbox()
            .pending_for_user(&alice)
            .await
            .unwrap(),
        0
    );

    let res = revoke(&s1, &s2, json!({ "reason": "key_compromise" })).await;
    assert_eq!(res.status, 200, "{}", res.body);
    assert_eq!(res.json()["grants_revoked"], 2, "{}", res.body);
    assert_eq!(res.json()["grants_pending"], false, "{}", res.body);

    let policy = RefreshPolicy {
        idle: Duration::days(7),
    };
    let now = server.service.clock.now();
    for (id, refresh, jti) in &ended {
        let g = private.grants().get(*id).await.unwrap().expect("grant");
        assert_eq!(g.revoked.map(|(_, r)| r), Some(RevokeReason::KeyRevoked));
        let rotated = private
            .refresh_tokens()
            .rotate(refresh, &policy, now)
            .await
            .expect("rotate answers");
        assert!(
            !matches!(rotated, RotateOutcome::Rotated { .. }),
            "the refresh token is refused"
        );
        let at = private.access_tokens().get(jti).await.unwrap();
        assert!(
            at.is_none_or(|a| a.token_revoked && a.grant_revoked),
            "the access token is inactive"
        );
    }
    assert_eq!(
        private
            .logout_outbox()
            .pending_for_user(&alice)
            .await
            .unwrap(),
        2,
        "one logout queued per client of the ended grants"
    );
    let (id, refresh, jti) = &kept;
    let g = private.grants().get(*id).await.unwrap().expect("grant");
    assert!(g.revoked.is_none(), "the grant made with s1 is intact");
    let at = private
        .access_tokens()
        .get(jti)
        .await
        .unwrap()
        .expect("row");
    assert!(!at.token_revoked && !at.grant_revoked);
    let rotated = private
        .refresh_tokens()
        .rotate(refresh, &policy, now)
        .await
        .expect("rotate answers");
    assert!(matches!(rotated, RotateOutcome::Rotated { .. }));
    assert_eq!(intents(&server).await, 0);

    // the harness runs the resume job: nothing is left to do
    server
        .run_key_revocation_resume()
        .await
        .expect("the resume job runs");
}

/// R-3: a key revoked as no longer used is marked compromised: one new commit holds a
/// `mark_compromised` op and the key record's reason `key_compromise` with the revocation's
/// original time and op; the lookup answers `key_compromise`; a second mark is
/// `409 already_compromised` with no commit; marking an active key is `409 not_revoked`.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn revoked_key_marked_compromised_reports_key_compromise() {
    let server = TestServer::start().await;
    let s1 = signed_up(&server, "s1", "mark-alice").await;
    let alice = user("mark-alice");
    let s2 = bind(&server, &alice, "s2").await;
    let s3 = bind(&server, &alice, "s3").await;
    let s1_fp = TestCa::fingerprint("s1");
    let res = revoke(&s1, &s2, json!({ "reason": "user" })).await;
    assert_eq!(res.status, 200, "{}", res.body);
    let revoked = lookup(&server, &s2).await["revoked"].clone();
    assert_eq!(revoked["reason"], "user");
    let record_before = text(&server, &layout::key_file(&alice, &s2));

    // a later time: the revocation's time must not move
    server.clock.advance(Duration::hours(2));
    let before = server.head();
    let mark = format!("/v1/me/keys/{s2}/compromised");
    let res = s1.post_json(&mark, json!({})).await;
    assert_eq!(res.status, 200, "{}", res.body);
    let body = res.json();
    assert_eq!(body["reason"], "key_compromise");
    assert_eq!(body["status"], "revoked");
    assert_eq!(body["grants_revoked"], 0);
    let head = server.head();
    assert_eq!(body["commit"], head.to_string());
    assert_eq!(
        git(&server, &["rev-parse", &format!("{head}^")]),
        before.to_string()
    );

    let op_dir = format!("{}/", layout::ops_dir(&alice));
    let ops: Vec<String> = server
        .changed_by_head()
        .into_iter()
        .filter(|p| p.starts_with(&op_dir) && p.ends_with(".yaml"))
        .collect();
    assert_eq!(ops.len(), 1, "{ops:?}");
    let op = text(&server, &ops[0]);
    for line in [
        "op: mark_compromised",
        "by: user",
        "reason: key_compromise",
        &format!("authorised_by: {s1_fp}"),
        "revoke_op:",
    ] {
        assert!(op.contains(line), "{line} not in {op}");
    }
    let record = text(&server, &layout::key_file(&alice, &s2));
    assert!(record.contains("reason: key_compromise"), "{record}");
    assert_eq!(
        record.replace("reason: key_compromise", "reason: user"),
        record_before,
        "only the reason changes: the time and op stay"
    );
    let now = lookup(&server, &s2).await["revoked"].clone();
    assert_eq!(now["reason"], "key_compromise", "{now}");
    assert_eq!(now["at"], revoked["at"], "{now}");

    let head = server.head();
    let res = s1.post_json(&mark, json!({})).await;
    assert_eq!(res.status, 409, "{}", res.body);
    assert_eq!(code(&res), "already_compromised");
    let res = s1
        .post_json(&format!("/v1/me/keys/{s3}/compromised"), json!({}))
        .await;
    assert_eq!(res.status, 409, "{}", res.body);
    assert_eq!(code(&res), "not_revoked");
    assert_eq!(server.head(), head, "nothing was committed");

    // the site's mark page: a revoked-as-compromised key is not markable again
    let page = s1.get(&format!("/me/keys/{s2}/compromised")).await;
    assert_eq!(page.status, 409, "{}", page.body);
}
