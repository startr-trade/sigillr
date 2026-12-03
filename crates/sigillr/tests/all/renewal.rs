//! FTR-011: renewing a bound key's validity from a renewed certificate over the same key, over
//! the real listener and the binary's service. The CA's responders are served in-process by
//! `FixtureFetch`; the clock starts one minute after the later fixture epoch, where both the
//! first and the renewed certificates' OCSP answers are fresh. Needs PostgreSQL: `make test-pg`.

mod support;

use std::sync::{Arc, Mutex};

use serde_json::{Value, json};
use sigillr_account::{SignUp, apply_ca_status, register_published};
use sigillr_model::{
    AuditEvent, AuditSink, Fingerprint, KeyRecord, KeyStatus, OpKind, OpRecord, UserId,
    format::{from_yaml, parse_rfc3339},
};
use sigillr_pki::revocation::{CaStatus, Source};
use support::client::PUBLIC_HOST;
use support::{CertClient, Options, TestCa, TestServer};
use time::macros::datetime;
use time::{Duration, OffsetDateTime};

/// A sink that keeps the kinds of the events it is given.
#[derive(Default)]
struct Recorder(Mutex<Vec<&'static str>>);

impl AuditSink for Recorder {
    fn emit(&self, e: AuditEvent) {
        self.0.lock().expect("lock").push(e.kind);
    }
    fn accepting(&self) -> bool {
        true
    }
}

impl Recorder {
    fn count(&self, kind: &str) -> usize {
        self.0
            .lock()
            .expect("lock")
            .iter()
            .filter(|k| **k == kind)
            .count()
    }
}

/// The first certificates' notAfter, and the renewed ones'.
const OLD_END: OffsetDateTime = datetime!(2036-01-01 00:00 UTC);
const NEW_END: OffsetDateTime = datetime!(2036-03-31 00:00 UTC);

/// A server accepting the test root, one minute after the later fixture epoch, serving every
/// fixture responder.
async fn server_with(audit: Option<Arc<dyn AuditSink>>) -> TestServer {
    let s = TestServer::start_with(Options {
        accepted_issuers: Some(TestCa::root_path()),
        start: Some(TestCa::renewal_epoch() + Duration::minutes(1)),
        audit,
        ..Options::default()
    })
    .await;
    TestCa::serve_renewals(&s.fetch);
    s
}

async fn server() -> TestServer {
    server_with(None).await
}

/// Moves the clock past the first certificates' notAfter. The OCSP answers are stale there, so
/// the CRLs valid until 2045 answer (int's lists only the revoked leaves).
fn past_old_end(s: &TestServer) {
    s.clock.set(OLD_END + Duration::days(1));
    s.fetch
        .serve(TestCa::CRL_URL, TestCa::bytes("int_renewal.crl"));
}

async fn sign_up(client: &CertClient, user_id: &str) {
    let res = client
        .post_json("/signup", support::with_ack(json!({ "user_id": user_id })))
        .await;
    assert_eq!(res.status, 201, "sign-up of {user_id}: {}", res.body);
}

/// Binds fixture `name` to a new identity without a revocation check (for a key whose CA has
/// revoked a later certificate only).
async fn bind_unchecked(s: &TestServer, name: &str, user_id: &str) -> UserId {
    let checked = TestCa::checked(name, s.service.clock.now());
    let form = SignUp {
        user_id: user_id.to_owned(),
        pseudonym: None,
        notice: Some(sigillr_account::NoticeAck::of(
            &sigillr_account::notice::CURRENT,
        )),
    };
    register_published(&s.service.account, checked, form)
        .await
        .expect("registered")
        .user_id
}

fn renew_body(name: &str) -> Value {
    json!({ "fingerprint": TestCa::fingerprint(name).to_string() })
}

/// The op the head commit added.
fn head_op(s: &TestServer) -> OpRecord {
    let path = s
        .changed_by_head()
        .into_iter()
        .find(|p| p.contains("/ops/") && p.ends_with(".yaml"))
        .expect("the head commit adds an op");
    from_yaml(&s.read(&path).expect("op file")).expect("op parses")
}

/// The key record of `fp` at head.
fn key_record(s: &TestServer, user: &str, fp: &Fingerprint) -> KeyRecord {
    let user = UserId::from_registry(user).expect("user id");
    let path = sigillr_store::layout::key_file(&user, fp);
    from_yaml(&s.read(&path).expect("key file")).expect("key parses")
}

fn detail<'a>(op: &'a OpRecord, field: &str) -> Option<&'a str> {
    op.detail.get(field).and_then(|v| v.as_str())
}

fn ts(v: &str) -> OffsetDateTime {
    parse_rfc3339(v).expect("RFC 3339")
}

/// The private revocation inputs' serial and issuer DER for `fp`, if any.
async fn inputs(s: &TestServer, fp: &Fingerprint) -> Option<(Vec<u8>, Vec<u8>)> {
    s.service
        .account
        .private
        .revocation_inputs()
        .get(fp)
        .await
        .expect("inputs readable")
        .map(|r| (r.serial, r.issuer_der))
}

async fn ca_status_row(s: &TestServer, fp: &Fingerprint) -> bool {
    s.service
        .account
        .private
        .ca_status()
        .get(fp)
        .await
        .expect("ca_status readable")
        .is_some()
}

/// A client of the public host with no certificate, HTTP/2 (gRPC needs it).
fn anonymous(server: &TestServer) -> reqwest::Client {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(TestCa::root()).expect("root");
    let mut tls = rustls::ClientConfig::builder_with_provider(sigillr_pki::provider::provider())
        .with_safe_default_protocol_versions()
        .expect("protocol versions")
        .with_root_certificates(roots)
        .with_no_client_auth();
    tls.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    reqwest::Client::builder()
        .use_preconfigured_tls(tls)
        .resolve(PUBLIC_HOST, server.addr)
        .build()
        .expect("client")
}

async fn rest(c: &reqwest::Client, s: &TestServer, path: &str) -> Value {
    let res = c
        .get(format!("https://{PUBLIC_HOST}:{}{path}", s.addr.port()))
        .send()
        .await
        .expect("request");
    assert_eq!(res.status().as_u16(), 200, "{path}");
    serde_json::from_str(&res.text().await.expect("body")).expect("json")
}

/// One protobuf field: its number and either a varint or the bytes of a length-delimited value.
enum Field<'a> {
    Varint(u64),
    Bytes(&'a [u8]),
}

fn varint(b: &[u8], i: &mut usize) -> u64 {
    let mut v = 0u64;
    let mut shift = 0;
    loop {
        let byte = b[*i];
        *i += 1;
        v |= u64::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            return v;
        }
        shift += 7;
    }
}

/// The fields of a protobuf message (varint and length-delimited wire types only).
fn fields(b: &[u8]) -> Vec<(u64, Field<'_>)> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        let tag = varint(b, &mut i);
        match tag & 7 {
            0 => out.push((tag >> 3, Field::Varint(varint(b, &mut i)))),
            2 => {
                let len = usize::try_from(varint(b, &mut i)).expect("len");
                out.push((tag >> 3, Field::Bytes(&b[i..i + len])));
                i += len;
            }
            w => panic!("wire type {w} not expected here"),
        }
    }
    out
}

fn bytes_of(msg: &[u8], n: u64) -> Option<&[u8]> {
    fields(msg).into_iter().find_map(|(k, f)| match f {
        Field::Bytes(b) if k == n => Some(b),
        _ => None,
    })
}

fn text_of(msg: &[u8], n: u64) -> Option<String> {
    bytes_of(msg, n).map(|b| String::from_utf8(b.to_vec()).expect("utf-8"))
}

/// A `google.protobuf.Timestamp`'s seconds.
fn seconds_of(ts: &[u8]) -> i64 {
    fields(ts)
        .into_iter()
        .find_map(|(k, f)| match f {
            Field::Varint(v) if k == 1 => Some(i64::try_from(v).expect("seconds")),
            _ => None,
        })
        .unwrap_or(0)
}

/// A gRPC call of `method` with a request whose field 1 is `arg`: the answer message.
async fn grpc(c: &reqwest::Client, s: &TestServer, method: &str, arg: &str) -> Vec<u8> {
    let mut msg = vec![0x0a, u8::try_from(arg.len()).expect("short")];
    msg.extend_from_slice(arg.as_bytes());
    let mut frame = vec![0u8];
    frame.extend_from_slice(&u32::try_from(msg.len()).expect("len").to_be_bytes());
    frame.extend_from_slice(&msg);
    let res = c
        .post(format!(
            "https://{PUBLIC_HOST}:{}/sigillr.lookup.v1.Lookup/{method}",
            s.addr.port()
        ))
        .header("content-type", "application/grpc")
        .header("te", "trailers")
        .body(frame)
        .send()
        .await
        .expect("gRPC request");
    assert_eq!(res.status().as_u16(), 200);
    let body = res.bytes().await.expect("body");
    assert!(body.len() > 5, "a framed answer");
    body[5..].to_vec()
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn renewed_certificate_extends_key_validity() {
    let sink = Arc::new(Recorder::default());
    let s = server_with(Some(sink.clone())).await;
    sign_up(&s.client(Some("ca_good")), "erika-renew").await;
    let fp = TestCa::fingerprint("ca_good");
    assert_eq!(fp, TestCa::fingerprint("ca_good_renewed"), "same key");
    let renewed = s.client(Some("ca_good_renewed"));
    let not_before = key_record(&s, "erika-renew", &fp).not_before;

    // Inside both validities: logged in, with the notice; nothing published at login.
    let head = s.head();
    let me = renewed.get("/me").await;
    assert_eq!(me.status, 200, "{}", me.body);
    assert!(me.body.contains("/keys/renew"), "{}", me.body);
    assert_eq!(s.head(), head, "nothing is published at login");

    // The person confirms.
    let res = renewed
        .post_json("/keys/renew", support::with_ack(renew_body("ca_good")))
        .await;
    assert_eq!(res.status, 200, "{}", res.body);
    let commit = res.json()["commit"].as_str().expect("commit").to_owned();
    assert_eq!(commit, s.head().to_string());
    assert_eq!(
        ts(res.json()["not_after"].as_str().expect("not_after")),
        NEW_END
    );

    let op = head_op(&s);
    assert_eq!(op.op, OpKind::RENEW);
    assert_eq!(op.key, Some(fp));
    assert_eq!(detail(&op, "not_after").map(ts), Some(NEW_END));
    assert_eq!(detail(&op, "previous_not_after").map(ts), Some(OLD_END));
    let key = key_record(&s, "erika-renew", &fp);
    assert_eq!(key.not_after, Some(NEW_END));
    assert_eq!(key.not_before, not_before, "not_before is kept");
    let (serial, _) = inputs(&s, &fp).await.expect("inputs row");
    assert_eq!(serial, TestCa::serial("ca_good_renewed"));
    assert!(!ca_status_row(&s, &fp).await, "the old answer is gone");
    assert_eq!(sink.count("key.renewed"), 1);

    // Past the old notAfter, the renewed certificate logs in.
    past_old_end(&s);
    let me = renewed.get("/me").await;
    assert_eq!(me.status, 200, "{}", me.body);

    // Again: already current, nothing committed, no second event.
    let head = s.head();
    let res = renewed
        .post_json("/keys/renew", support::with_ack(renew_body("ca_good")))
        .await;
    assert_eq!(res.status, 403, "{}", res.body);
    assert_eq!(res.error(), "not_renewable");
    assert_eq!(s.head(), head);
    assert_eq!(sink.count("key.renewed"), 1);

    // Second half: the clock passes the old notAfter before the renewal.
    let s = server().await;
    sign_up(&s.client(Some("ca_good")), "erika-late").await;
    past_old_end(&s);
    let renewed = s.client(Some("ca_good_renewed"));
    let me = renewed.get_json("/me").await;
    assert_eq!(me.status, 403, "{}", me.body);
    assert_eq!(me.error(), "renewal_required");
    assert_eq!(me.json()["key_status"], "expired");
    let page = renewed.get("/keys/renew").await;
    assert_eq!(page.status, 200, "{}", page.body);
    assert!(
        page.body.contains("Record the new validity"),
        "{}",
        page.body
    );
    let res = renewed
        .post_json("/keys/renew", support::with_ack(renew_body("ca_good")))
        .await;
    assert_eq!(res.status, 200, "{}", res.body);
    let me = renewed.get("/me").await;
    assert_eq!(me.status, 200, "{}", me.body);
}

/// A second renew request for a record that is already current answers `commit: null`. The
/// renew page refuses a certificate that does not extend the record (`not_renewable`), so the
/// `commit: null` answer is reached only by two requests that both passed that check; this one
/// runs two at once.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn concurrent_renewals_commit_once() {
    let sink = Arc::new(Recorder::default());
    let s = server_with(Some(sink.clone())).await;
    sign_up(&s.client(Some("ca_good")), "erika-twice").await;
    let renewed = s.client(Some("ca_good_renewed"));
    let body = support::with_ack(renew_body("ca_good"));
    let (a, b) = tokio::join!(
        renewed.post_json("/keys/renew", body.clone()),
        renewed.post_json("/keys/renew", body.clone())
    );
    let commits: Vec<Value> = [a, b]
        .into_iter()
        .map(|r| {
            // The later one either saw the record current (`commit: null`) or was refused by
            // the renewal check (`not_renewable`) when it read the index after the first.
            assert!(
                r.status == 200 || r.error() == "not_renewable",
                "{}",
                r.body
            );
            if r.status == 200 {
                r.json()["commit"].clone()
            } else {
                Value::Null
            }
        })
        .collect();
    assert_eq!(
        commits.iter().filter(|c| c.is_string()).count(),
        1,
        "{commits:?}"
    );
    assert_eq!(sink.count("key.renewed"), 1);
}

/// Nothing changed: the registry head, and the revocation inputs of `fp`.
async fn unchanged(
    s: &TestServer,
    fp: &Fingerprint,
    head: sigillr_model::CommitId,
    inputs_before: Option<(Vec<u8>, Vec<u8>)>,
) {
    assert_eq!(s.head(), head, "nothing is committed");
    assert_eq!(
        inputs(s, fp).await,
        inputs_before,
        "the inputs row is unchanged"
    );
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn renewal_refused_for_foreign_or_revoked_key() {
    let s = server().await;
    sign_up(&s.client(Some("ca_good")), "alice-own").await;
    sign_up(&s.client(Some("ca_good2")), "bob-other").await;
    let fp = TestCa::fingerprint("ca_good");

    // (1) The form names alice's key while bob's renewed certificate is presented.
    let (head, before) = (s.head(), inputs(&s, &fp).await);
    let res = s
        .client(Some("ca_good2_renewed"))
        .post_json("/keys/renew", support::with_ack(renew_body("ca_good")))
        .await;
    assert_eq!(res.status, 409, "{}", res.body);
    assert_eq!(res.error(), "renewal_mismatch");
    unchanged(&s, &fp, head, before).await;

    // (2b) The CA revoked another certificate over alice's key for a reason that is not a
    // compromise (cessationOfOperation): that certificate is refused, nothing else changes
    // (the person, 2026-11-29).
    let (head, before) = (s.head(), inputs(&s, &fp).await);
    let res = s
        .client(Some("ca_good_ceased"))
        .post_json("/keys/renew", support::with_ack(renew_body("ca_good")))
        .await;
    assert_eq!(res.status, 403, "{}", res.body);
    assert_eq!(res.error(), "key_revoked");
    unchanged(&s, &fp, head, before).await;
    assert_eq!(
        key_record(&s, "alice-own", &fp).status,
        KeyStatus::Active,
        "the key stays active"
    );

    // (2) The CA revoked the renewed certificate for keyCompromise: refused, and the key itself
    // is revoked and published by the CA (one `revoke` op), as for the recorded certificate.
    bind_unchecked(&s, "ca_revoked", "carol-revoked").await;
    let rfp = TestCa::fingerprint("ca_revoked");
    let (head, before_r) = (s.head(), inputs(&s, &rfp).await);
    let res = s
        .client(Some("ca_revoked_renewed"))
        .post_json("/keys/renew", support::with_ack(renew_body("ca_revoked")))
        .await;
    assert_eq!(res.status, 403, "{}", res.body);
    assert_eq!(res.error(), "key_revoked");
    assert_eq!(
        inputs(&s, &rfp).await,
        before_r,
        "the inputs row is unchanged"
    );
    assert_ne!(s.head(), head, "the key's revocation is published");
    let op = head_op(&s);
    assert_eq!(op.op, OpKind::REVOKE);
    assert_eq!(op.by, sigillr_model::By::Ca);
    assert_eq!(op.key, Some(rfp));
    assert_eq!(detail(&op, "reason"), Some("keyCompromise"));
    assert_eq!(
        key_record(&s, "carol-revoked", &rfp).status,
        KeyStatus::Revoked
    );

    // (3) The same key from an issuer that is not accepted.
    let (head, before) = (s.head(), inputs(&s, &fp).await);
    let res = s
        .client(Some("ca_good_renewed_untrusted"))
        .post_json("/keys/renew", support::with_ack(renew_body("ca_good")))
        .await;
    assert_eq!(res.status, 403, "{}", res.body);
    assert_eq!(res.error(), "issuer_not_accepted");
    unchanged(&s, &fp, head, before).await;

    // (4) The person revoked the key; the renewed certificate cannot bring it back.
    let alice = UserId::from_registry("alice-own").expect("user id");
    let account = &s.service.account;
    let c = account
        .registry
        .revoke_key(
            &alice,
            &fp,
            sigillr_model::By::User,
            "lost",
            None,
            s.service.clock.now(),
        )
        .expect("revoked");
    account
        .index
        .apply(&account.reader, c.commit)
        .await
        .expect("index applied");
    let (head, before) = (s.head(), inputs(&s, &fp).await);
    let res = s
        .client(Some("ca_good_renewed"))
        .post_json("/keys/renew", support::with_ack(renew_body("ca_good")))
        .await;
    assert_eq!(res.status, 403, "{}", res.body);
    assert_eq!(res.error(), "key_revoked");
    unchanged(&s, &fp, head, before).await;

    // (5) A key bound to no identity.
    let (head, before) = (s.head(), inputs(&s, &fp).await);
    let res = s
        .client(Some("s2"))
        .post_json("/keys/renew", support::with_ack(renew_body("s2")))
        .await;
    assert_eq!(res.status, 403, "{}", res.body);
    assert_eq!(res.error(), "not_registered");
    unchanged(&s, &fp, head, before).await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn lookup_shows_renewed_validity() {
    let s = server().await;
    sign_up(&s.client(Some("ca_good")), "erika-lookup").await;
    let fp = TestCa::fingerprint("ca_good");
    let res = s
        .client(Some("ca_good_renewed"))
        .post_json("/keys/renew", support::with_ack(renew_body("ca_good")))
        .await;
    assert_eq!(res.status, 200, "{}", res.body);
    let commit = res.json()["commit"].as_str().expect("commit").to_owned();

    // No wait: the answers show the renewal as soon as the POST returns.
    let c = anonymous(&s);
    let check = |key: &Value| {
        assert_eq!(
            ts(key["not_after"].as_str().expect("not_after")),
            NEW_END,
            "{key}"
        );
        assert_eq!(key["status"], "active", "{key}");
        assert_eq!(
            key["issuer"]["dn"], "CN=Sigillr Test Intermediate CA,O=Sigillr Test",
            "{key}"
        );
    };
    let key = rest(&c, &s, &format!("/v1/keys/{fp}")).await;
    check(&key);
    assert_eq!(key["registry_commit"], commit);
    let id = rest(&c, &s, "/v1/identities/erika-lookup").await;
    let keys = id["keys"].as_array().expect("keys");
    check(
        keys.iter()
            .find(|k| k["fingerprint"] == fp.to_string())
            .expect("the key"),
    );
    assert_eq!(id["registry_commit"], commit);

    // gRPC GetKey (KeyLookup: status 4, not_after 6, registry_commit 11) and GetIdentity
    // (IdentityLookup: keys 2, registry_commit 3).
    let got = grpc(&c, &s, "GetKey", &fp.to_string()).await;
    assert_eq!(text_of(&got, 4).as_deref(), Some("active"));
    assert_eq!(
        seconds_of(bytes_of(&got, 6).expect("not_after")),
        NEW_END.unix_timestamp()
    );
    assert_eq!(text_of(&got, 11), Some(commit.clone()));
    let got = grpc(&c, &s, "GetIdentity", "erika-lookup").await;
    assert_eq!(text_of(&got, 3), Some(commit.clone()));
    let key = fields(&got)
        .into_iter()
        .find_map(|(k, f)| match f {
            Field::Bytes(b) if k == 2 && text_of(b, 1) == Some(fp.to_string()) => Some(b),
            _ => None,
        })
        .expect("the key in GetIdentity");
    assert_eq!(
        seconds_of(bytes_of(key, 6).expect("not_after")),
        NEW_END.unix_timestamp()
    );

    // Past the old notAfter, the key is still active.
    past_old_end(&s);
    let key = rest(&c, &s, &format!("/v1/keys/{fp}")).await;
    assert_eq!(key["status"], "active", "{key}");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn self_signed_remade_renews() {
    let s = server().await;
    sign_up(&s.client(Some("s1")), "selfie").await;
    let fp = TestCa::fingerprint("s1");
    let res = s
        .client(Some("s1_remade"))
        .post_json("/keys/renew", support::with_ack(renew_body("s1")))
        .await;
    assert_eq!(res.status, 200, "{}", res.body);
    let op = head_op(&s);
    assert_eq!(op.op, OpKind::RENEW);
    assert_eq!(detail(&op, "issuer"), Some("self-signed"));
    assert_eq!(
        detail(&op, "previous_issuer"),
        None,
        "the issuer did not change"
    );
    assert_eq!(detail(&op, "not_after").map(ts), Some(NEW_END));
    assert_eq!(
        inputs(&s, &fp).await,
        None,
        "a self-signed key has no inputs"
    );
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn issuer_change_is_published() {
    let s = server().await;
    sign_up(&s.client(Some("ca_good")), "erika-int2").await;
    let fp = TestCa::fingerprint("ca_good");
    let res = s
        .client(Some("ca_good_renewed_int2"))
        .post_json("/keys/renew", support::with_ack(renew_body("ca_good")))
        .await;
    assert_eq!(res.status, 200, "{}", res.body);
    let op = head_op(&s);
    let int = "CN=Sigillr Test Intermediate CA,O=Sigillr Test";
    let int2 = "CN=Sigillr Test Intermediate CA 2,O=Sigillr Test";
    assert_eq!(detail(&op, "previous_issuer"), Some(int));
    assert_eq!(detail(&op, "issuer"), Some(int2));
    let (_, issuer_der) = inputs(&s, &fp).await.expect("inputs row");
    assert_eq!(issuer_der, TestCa::leaf("int2").as_ref());
    let key = rest(&anonymous(&s), &s, &format!("/v1/keys/{fp}")).await;
    assert_eq!(key["issuer"]["dn"], int2, "{key}");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn renewal_and_ca_revocation_serialise() {
    let s = server().await;
    sign_up(&s.client(Some("ca_good")), "erika-race").await;
    let fp = TestCa::fingerprint("ca_good");
    let user = UserId::from_registry("erika-race").expect("user id");
    let before = s.head();
    let revoked = CaStatus::Revoked {
        source: Source::Ocsp,
        revoked_at: s.service.clock.now(),
        // A compromise: published whichever certificate over the key is recorded by then.
        reason: Some(sigillr_pki::revocation::CrlReason::KeyCompromise),
        issuer_dn: "CN=Sigillr Test Intermediate CA,O=Sigillr Test".into(),
    };
    let serial = TestCa::serial("ca_good");
    let client = s.client(Some("ca_good_renewed"));
    let (renew, revoke) = tokio::join!(
        client.post_json("/keys/renew", support::with_ack(renew_body("ca_good"))),
        apply_ca_status(&s.service.account, &user, &fp, &serial, &revoked)
    );
    revoke.expect("the CA revocation is applied");

    let key = key_record(&s, "erika-race", &fp);
    assert_eq!(
        key.status,
        KeyStatus::Revoked,
        "the final record is revoked"
    );
    if renew.status == 200 {
        // Renewed first, then revoked: both ops, chained, in order.
        let head_op = head_op(&s);
        assert_eq!(head_op.op, OpKind::REVOKE);
        assert_eq!(key.not_after, Some(NEW_END), "the revoke kept the renewal");
        assert!(head_op.prev.is_some(), "chained to the renew op");
        assert_ne!(s.head(), before);
    } else {
        assert_eq!(renew.status, 403, "{}", renew.body);
        assert_eq!(renew.error(), "key_revoked");
        assert_eq!(key.not_after, Some(OLD_END), "the renewal was refused");
    }
}

/// The CA revokes the recorded certificate `ca_good` as superseded (it renewed it): the sweep
/// suspends the key through a `superseded` hold and publishes nothing.
async fn superseded_by_the_ca(s: &TestServer, user_id: &str) -> Fingerprint {
    sign_up(&s.client(Some("ca_good")), user_id).await;
    let fp = TestCa::fingerprint("ca_good");
    TestCa::serve_ocsp(&s.fetch, "ca_good", "ocsp_superseded_ca_good.der");
    s.clock.advance(Duration::minutes(61));
    let head = s.head();
    s.run_sweep().await.expect("sweep");
    assert_eq!(s.head(), head, "a superseded revocation publishes nothing");
    let hold = s
        .service
        .account
        .private
        .ca_holds()
        .get(&fp)
        .await
        .expect("ca_holds readable")
        .expect("the key is held");
    assert_eq!(hold.hold_reason, sigillr_private::HoldReason::Superseded);
    assert_eq!(hold.serial, TestCa::serial("ca_good"));
    assert_eq!(
        key_record(s, user_id, &fp).status,
        KeyStatus::Active,
        "the record is not revoked"
    );
    fp
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn superseded_old_certificate_publishes_nothing() {
    let s = server().await;
    let fp = superseded_by_the_ca(&s, "erika-superseded").await;

    // Another certificate over the key revoked as superseded: refused, nothing published, the
    // hold and the inputs as they were.
    let (head, before) = (s.head(), inputs(&s, &fp).await);
    let res = s.client(Some("ca_good_superseded")).get_json("/me").await;
    assert_eq!(res.status, 403, "{}", res.body);
    unchanged(&s, &fp, head, before).await;
    let hold = s
        .service
        .account
        .private
        .ca_holds()
        .get(&fp)
        .await
        .expect("ca_holds readable")
        .expect("still held");
    assert_eq!(
        hold.serial,
        TestCa::serial("ca_good"),
        "the recorded certificate's hold"
    );

    // The same for a key that is not held: refused, nothing at all recorded.
    let s = server().await;
    sign_up(&s.client(Some("ca_good")), "erika-clean").await;
    let (head, before) = (s.head(), inputs(&s, &fp).await);
    let res = s.client(Some("ca_good_superseded")).get_json("/me").await;
    assert_eq!(res.status, 403, "{}", res.body);
    assert_eq!(res.error(), "key_revoked");
    unchanged(&s, &fp, head, before).await;
    assert!(
        s.service
            .account
            .private
            .ca_holds()
            .get(&fp)
            .await
            .expect("ca_holds readable")
            .is_none(),
        "no hold for another certificate's answer"
    );
    let me = s.client(Some("ca_good")).get("/me").await;
    assert_eq!(
        me.status, 200,
        "the recorded certificate still logs in: {}",
        me.body
    );
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn renewal_lifts_superseded_suspension() {
    let sink = Arc::new(Recorder::default());
    let s = server_with(Some(sink.clone())).await;
    let fp = superseded_by_the_ca(&s, "erika-lift").await;
    let renewed = s.client(Some("ca_good_renewed"));

    // Suspended: the renewed certificate does not log in yet.
    let me = renewed.get_json("/me").await;
    assert_eq!(me.status, 403, "{}", me.body);
    assert_eq!(me.error(), "certificate_on_hold");

    // The renewal page accepts it, and the renewal lifts the hold.
    let page = renewed.get("/keys/renew").await;
    assert_eq!(page.status, 200, "{}", page.body);
    let res = renewed
        .post_json("/keys/renew", support::with_ack(renew_body("ca_good")))
        .await;
    assert_eq!(res.status, 200, "{}", res.body);
    assert_eq!(head_op(&s).op, OpKind::RENEW);
    assert!(
        s.service
            .account
            .private
            .ca_holds()
            .get(&fp)
            .await
            .expect("ca_holds readable")
            .is_none(),
        "the superseded hold is lifted"
    );
    assert_eq!(sink.count("key.renewed"), 1);
    let me = renewed.get("/me").await;
    assert_eq!(me.status, 200, "{}", me.body);
}
