//! The lookup API against PostgreSQL (FEAT-021 R-1 to R-4). Run with `make test-pg`.

use std::io::Write;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use http::{HeaderMap, Request, StatusCode, header};
use http_body_util::BodyExt;
use secrecy::SecretString;
use serde_json::Value;
use sigillr_api::grpc::pb;
use sigillr_api::grpc::pb::lookup_client::LookupClient;
use sigillr_api::{ApiState, router};
use sigillr_index::{Index, IndexConfig};
use sigillr_model::{
    Bound, By, Fingerprint, KeyRecord, KeyStatus, Kind, Mapping, OpKind, Pseudonym, UserId,
};
use sigillr_store::{NewKey, Register, Registry};
use sigillr_telemetry::{LOOKUPS, LookupKey, LookupResult, Metrics};
use sigillr_testkit::keys::{Alg, new_key};
use sigillr_testkit::pg::TestDb;
use sigillr_testkit::{TEST_ORIGIN, TempRegistry};
use time::OffsetDateTime;
use tower::ServiceExt;

const MAX_AGE: u64 = 60;

/// Now, in whole seconds (as records store it).
fn now() -> OffsetDateTime {
    OffsetDateTime::now_utc()
        .replace_nanosecond(0)
        .expect("whole seconds")
}

fn uid(s: &str) -> UserId {
    UserId::from_registry(s).expect("a user_id")
}

struct Env {
    tr: TempRegistry,
    _db: TestDb,
    ix: Index,
    app: Router,
}

impl Env {
    fn reg(&self) -> &Registry {
        self.tr.registry()
    }
}

/// A registry, a database and an index ensured at the registry's head, and the router on them.
async fn env() -> Env {
    env_with(Metrics::noop()).await
}

/// As [`env`], recording through `metrics`.
async fn env_with(metrics: Metrics) -> Env {
    let tr = TempRegistry::new();
    let db = TestDb::new();
    let ix = Index::connect(IndexConfig::new(SecretString::from(db.url()), db.tls()))
        .await
        .expect("connect");
    let reader = tr.registry().reader().clone();
    ix.ensure(&reader, tr.registry().head())
        .await
        .expect("ensure");
    let app = router(
        ApiState::new(
            std::sync::Arc::new(sigillr_api::IndexSource::new(
                ix.clone(),
                reader.clone(),
                Duration::from_secs(2),
            )),
            reader,
            std::sync::Arc::new(sigillr_api::health::AlwaysReady),
        )
        .with_cache_max_age(Duration::from_secs(MAX_AGE))
        .with_metrics(metrics),
    );
    Env {
        tr,
        _db: db,
        ix,
        app,
    }
}

/// Registers `id` with `key` and applies the commit to the index.
async fn register(e: &Env, id: &str, key: NewKey) -> Fingerprint {
    let fp = key.fingerprint;
    let c = e
        .reg()
        .register(
            Register {
                user_id: uid(id),
                kind: Kind::Person,
                pseudonym: Some(Pseudonym::from_registry("Alice").expect("pseudonym")),
                tags: Vec::new(),
                key,
                notice_version: None,
                binding_until: None,
            },
            now(),
        )
        .expect("register");
    e.ix.apply(e.reg().reader(), c.commit).await.expect("apply");
    fp
}

/// Binds a second key to `id` and applies the commit.
async fn bind(e: &Env, id: &str, key: NewKey) -> Fingerprint {
    let fp = key.fingerprint;
    let t = now();
    let c = e
        .reg()
        .commit(&uid(id), t, move |ed| {
            let seq = ed.push_op(
                OpKind::BIND,
                By::User,
                Some(key.fingerprint),
                Mapping::new(),
            )?;
            ed.put_key(KeyRecord {
                fingerprint: key.fingerprint,
                key_type: key.key_type,
                usage: key.usage,
                algorithm: key.algorithm,
                public_key: key.public_key,
                not_before: key.not_before,
                not_after: key.not_after,
                issuer: key.issuer,
                status: KeyStatus::Active,
                bound: Bound { at: t, op: seq },
                binding_until: None,
                revoked: None,
                subkeys: key.subkeys,
            })
        })
        .expect("bind");
    e.ix.apply(e.reg().reader(), c.commit).await.expect("apply");
    fp
}

async fn get(app: &Router, uri: &str) -> (StatusCode, HeaderMap, Value) {
    let req = Request::get(uri)
        .header(header::ORIGIN, "https://verifier.example")
        .body(Body::empty())
        .expect("request");
    let r = app.clone().oneshot(req).await.expect("response");
    let status = r.status();
    let headers = r.headers().clone();
    let bytes = r.into_body().collect().await.expect("body").to_bytes();
    let body = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes).expect("a JSON body")
    };
    (status, headers, body)
}

fn hdr<'a>(h: &'a HeaderMap, name: &str) -> &'a str {
    h.get(name)
        .unwrap_or_else(|| panic!("header {name}"))
        .to_str()
        .expect("ascii header")
}

/// The body without `checked_at` (which moves between requests).
fn stable(mut v: Value) -> Value {
    if let Some(o) = v.as_object_mut() {
        o.remove("checked_at");
    }
    v
}

fn rfc3339(t: OffsetDateTime) -> String {
    t.format(&time::format_description::well_known::Rfc3339)
        .expect("format")
}

/// R-1: a key lookup gives the bound user_id, status, validity, proofing and the commit.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn lookup_by_fingerprint_returns_binding_and_commit() {
    let e = env().await;
    let key = new_key(Alg::P256, now());
    let (nb, na) = (key.not_before, key.not_after.expect("x509 expires"));
    let fp = register(&e, "alice", key).await;
    let head = e.reg().reader().head().expect("head").to_string();

    let (st, h, body) = get(&e.app, &format!("/v1/keys/sha256:{}", fp.hex())).await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(body["fingerprint"], fp.to_string());
    assert_eq!(body["user_id"], "alice");
    assert_eq!(body["status"], "active");
    assert_eq!(body["key_type"], "x509");
    assert_eq!(body["usage"], "login");
    assert_eq!(body["issuer"], "self-signed");
    assert_eq!(body["revoked"], Value::Null);
    assert_eq!(body["not_before"], rfc3339(nb));
    assert_eq!(body["not_after"], rfc3339(na));
    assert_eq!(body["identity"]["user_id"], "alice");
    assert_eq!(body["identity"]["kind"], "person");
    assert_eq!(body["identity"]["proofing"], "self-asserted");
    assert_eq!(body["identity"]["status"], "active");
    assert_eq!(body["identity"]["pending_recovery"], Value::Null);
    assert_eq!(body["identity"]["pending_disable"], Value::Null);
    assert_eq!(body["registry_commit"], head);
    assert_eq!(hdr(&h, "sigillr-registry-commit"), head);

    for form in [
        fp.hex(),
        format!("sha256-{}", fp.hex()),
        format!("SHA256:{}", fp.hex().to_uppercase()),
    ] {
        let (st2, _, other) = get(&e.app, &format!("/v1/keys/{form}")).await;
        assert_eq!(st2, StatusCode::OK, "{form}");
        assert_eq!(stable(other), stable(body.clone()), "{form}");
    }
}

/// R-2: an identity lookup gives the identity and each key with its status, sorted.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn lookup_by_user_id_returns_keys() {
    let e = env().await;
    let a = register(&e, "alice", new_key(Alg::P256, now())).await;
    let b = bind(&e, "alice", new_key(Alg::P256, now())).await;
    let c = e
        .reg()
        .revoke_key(&uid("alice"), &b, By::User, "user", None, now())
        .expect("revoke");
    e.ix.apply(e.reg().reader(), c.commit).await.expect("apply");

    let mut expected = vec![(a.to_string(), "active"), (b.to_string(), "revoked")];
    expected.sort();
    for path in ["/v1/identities/alice", "/v1/identities/ALICE"] {
        let (st, h, body) = get(&e.app, path).await;
        assert_eq!(st, StatusCode::OK, "{path}: {body}");
        assert_eq!(body["identity"]["user_id"], "alice");
        assert_eq!(body["identity"]["proofing"], "self-asserted");
        let keys: Vec<(String, &str)> = body["keys"]
            .as_array()
            .expect("keys")
            .iter()
            .map(|k| {
                (
                    k["fingerprint"].as_str().expect("fp").to_owned(),
                    k["status"].as_str().expect("status"),
                )
            })
            .collect();
        assert_eq!(keys, expected, "{path}");
        let revoked = body["keys"]
            .as_array()
            .expect("keys")
            .iter()
            .find(|k| k["status"] == "revoked")
            .expect("the revoked key");
        assert_eq!(revoked["revoked"]["by"], "user");
        assert_eq!(revoked["revoked"]["reason"], "user");
        assert_eq!(body["registry_commit"], c.commit.to_string());
        assert_eq!(hdr(&h, "sigillr-registry-commit"), c.commit.to_string());
    }

    let (st, h, body) = get(&e.app, "/v1/identities/nobody").await;
    assert_eq!(st, StatusCode::NOT_FOUND);
    assert_eq!(hdr(&h, "content-type"), "application/problem+json");
    assert_eq!(body["code"], "identity_not_found");
    assert_eq!(body["registry_commit"], c.commit.to_string());
}

/// R-3: a revocation shows from the next answer on, also when the write path did not apply it.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn revoked_key_reported_at_once() {
    let e = env().await;
    // (a) revoke, then apply
    let fp = register(&e, "alice", new_key(Alg::P256, now())).await;
    let path = format!("/v1/keys/{fp}");
    assert_eq!(get(&e.app, &path).await.2["status"], "active");
    let c = e
        .reg()
        .revoke_key(&uid("alice"), &fp, By::User, "user", None, now())
        .expect("revoke");
    e.ix.apply(e.reg().reader(), c.commit).await.expect("apply");
    let (st, _, body) = get(&e.app, &path).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(body["status"], "revoked");
    assert_eq!(body["registry_commit"], c.commit.to_string());

    // (b) revoke without applying, standing in for a failed write-path apply
    let fp2 = register(&e, "bob", new_key(Alg::P256, now())).await;
    let path2 = format!("/v1/keys/{fp2}");
    assert_eq!(get(&e.app, &path2).await.2["status"], "active");
    let c2 = e
        .reg()
        .revoke_key(&uid("bob"), &fp2, By::User, "key_compromise", None, now())
        .expect("revoke");
    assert_ne!(e.ix.applied(), Some(c2.commit));
    let (st, h, body) = get(&e.app, &path2).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(body["status"], "revoked");
    assert_eq!(body["revoked"]["reason"], "key_compromise");
    assert_eq!(body["registry_commit"], c2.commit.to_string());
    assert_eq!(hdr(&h, "sigillr-registry-commit"), c2.commit.to_string());
}

fn max_age_of(h: &HeaderMap) -> u64 {
    let cc = hdr(h, "cache-control");
    cc.strip_prefix("public, max-age=")
        .unwrap_or_else(|| panic!("cache-control {cc}"))
        .parse()
        .expect("a number")
}

fn assert_open_origin(h: &HeaderMap) {
    assert_eq!(hdr(h, "access-control-allow-origin"), "*");
    assert!(h.get("access-control-allow-credentials").is_none());
}

/// R-4: every 200 and 404 states a bounded lifetime, cut to the key's next validity edge; every
/// 503 says `no-store`.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn answers_carry_cache_lifetime() {
    let e = env().await;
    let fp = register(&e, "alice", new_key(Alg::P256, now())).await;
    let mut soon = new_key(Alg::P256, now());
    soon.not_after = Some(now() + time::Duration::seconds(10));
    let fp_soon = register(&e, "bob", soon).await;
    let unknown = Fingerprint::of_spki(b"never registered");

    for path in [
        format!("/v1/keys/{fp}"),
        format!("/v1/keys/{unknown}"),
        "/v1/identities/alice".to_owned(),
        "/v1/identities/nobody".to_owned(),
    ] {
        let (st, h, body) = get(&e.app, &path).await;
        assert!(
            st == StatusCode::OK || st == StatusCode::NOT_FOUND,
            "{path}: {st}"
        );
        let n = max_age_of(&h);
        assert!(n <= MAX_AGE, "{path}: {n}");
        assert_eq!(body["cache_max_age"], n, "{path}");
        assert_open_origin(&h);
    }
    for path in [
        format!("/v1/keys/{fp_soon}"),
        "/v1/identities/bob".to_owned(),
    ] {
        let (st, h, body) = get(&e.app, &path).await;
        assert_eq!(st, StatusCode::OK, "{path}");
        let n = max_age_of(&h);
        assert!(n <= 10, "{path}: {n}");
        assert_eq!(body["cache_max_age"], n, "{path}");
    }

    // the index's tables gone: every lookup is a 503 that must not be cached
    drop_live_schema(&e._db).await;
    for path in [format!("/v1/keys/{fp}"), "/v1/identities/alice".to_owned()] {
        let (st, h, body) = get(&e.app, &path).await;
        assert_eq!(st, StatusCode::SERVICE_UNAVAILABLE, "{path}");
        assert_eq!(hdr(&h, "cache-control"), "no-store");
        assert_eq!(hdr(&h, "retry-after"), "5");
        assert_eq!(body["code"], "index_unavailable");
        assert_open_origin(&h);
    }
}

/// FTR-002 T1 (supporting): `ApiState::new` with no setter answers as the released literals of
/// tests and benches did: a 60 s cache lifetime, and `/readyz` ready through `AlwaysReady`.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn api_state_new_defaults_match_the_released_literals() {
    let e = env().await;
    let fp = register(&e, "alice", new_key(Alg::P256, now())).await;
    let reader = e.reg().reader().clone();
    let app = router(ApiState::new(
        Arc::new(sigillr_api::IndexSource::new(
            e.ix.clone(),
            reader.clone(),
            Duration::from_secs(2),
        )),
        reader,
        Arc::new(sigillr_api::health::AlwaysReady),
    ));
    let (st, h, body) = get(&app, &format!("/v1/keys/{fp}")).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(max_age_of(&h), 60);
    assert_eq!(body["cache_max_age"], 60);
    let (st, _, _) = get(&app, "/readyz").await;
    assert_eq!(st, StatusCode::OK);
}

async fn drop_live_schema(db: &TestDb) {
    db.client()
        .await
        .batch_execute("DROP SCHEMA IF EXISTS sigillr_index CASCADE")
        .await
        .expect("drop schema");
}

/// Malformed inputs are 400 with a stable code, before any query.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn invalid_inputs_are_400() {
    let e = env().await;
    for fp in [
        "sha256:abc",
        "md5:00",
        &"z".repeat(64),
        &format!("sha256:{}", "g".repeat(64)),
    ] {
        let (st, h, body) = get(&e.app, &format!("/v1/keys/{fp}")).await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{fp}");
        assert_eq!(hdr(&h, "content-type"), "application/problem+json");
        assert_eq!(body["code"], "invalid_fingerprint", "{fp}");
        assert_eq!(body["status"], 400);
    }
    for id in ["alice%40example.com", "a%20b", "%E2%80%8Balice"] {
        let (st, _, body) = get(&e.app, &format!("/v1/identities/{id}")).await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{id}");
        assert_eq!(body["code"], "invalid_user_id", "{id}");
    }
}

/// Every answer names the instance that gave it: the origin, as its OIDC `iss`.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn answer_names_its_instance() {
    let e = env().await;
    let fp = register(&e, "alice", new_key(Alg::P256, now())).await;
    assert_eq!(
        get(&e.app, &format!("/v1/keys/{fp}")).await.2["instance"],
        TEST_ORIGIN
    );
    assert_eq!(
        get(&e.app, "/v1/identities/alice").await.2["instance"],
        TEST_ORIGIN
    );
}

#[derive(Clone, Default)]
struct Captured(Arc<Mutex<Vec<u8>>>);

impl Write for Captured {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().expect("lock").extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Request logs and spans carry the route template, never the fingerprint or user_id.
#[tokio::test(flavor = "current_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn lookup_logs_carry_no_identifiers() {
    let e = env().await;
    let fp = register(&e, "alice", new_key(Alg::P256, now())).await;
    // a commit the index has not applied, so the lookup also runs the catch-up
    let c = e
        .reg()
        .revoke_key(&uid("alice"), &fp, By::User, "user", None, now())
        .expect("revoke");
    let _ = c;

    let out = Captured::default();
    let sink = out.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .with_writer(move || sink.clone())
        .finish();
    let guard = tracing::subscriber::set_default(subscriber);
    for path in [
        format!("/v1/keys/{fp}"),
        format!("/v1/keys/{}", fp.hex()),
        "/v1/identities/alice".to_owned(),
        "/v1/identities/zyxwvut".to_owned(),
        "/v1/keys/sha256:deadbeef".to_owned(),
    ] {
        get(&e.app, &path).await;
    }
    drop(guard);

    let logs = String::from_utf8(out.0.lock().expect("lock").clone()).expect("utf-8");
    assert!(
        logs.contains("/v1/keys/{fingerprint}"),
        "the capture saw the requests:\n{logs}"
    );
    assert!(logs.contains("/v1/identities/{user_id}"), "{logs}");
    let lower = logs.to_lowercase();
    for secret in [
        fp.hex(),
        "alice".to_owned(),
        "zyxwvut".to_owned(),
        "deadbeef".to_owned(),
    ] {
        assert!(!lower.contains(&secret), "the logs carry {secret}:\n{logs}");
    }
}

fn pb_time(t: &Option<prost_types::Timestamp>) -> Value {
    match t {
        None => Value::Null,
        Some(t) => {
            let at = OffsetDateTime::from_unix_timestamp(t.seconds).expect("a time")
                + time::Duration::nanoseconds(i64::from(t.nanos));
            Value::String(rfc3339(at))
        }
    }
}

fn pb_identity(i: &pb::Identity) -> Value {
    let mut v = serde_json::json!({
        "user_id": i.user_id,
        "kind": i.kind,
        "pseudonym": i.pseudonym,
        "proofing": i.proofing,
        "status": i.status,
        "pending_recovery": if i.pending_recovery.is_some() { Value::Bool(true) } else { Value::Null },
        "pending_disable": match &i.pending_disable {
            None => Value::Null,
            Some(p) => serde_json::json!({
                "requested_at": pb_time(&p.requested_at),
                "effective_at": pb_time(&p.effective_at),
            }),
        },
        "profile_state": i.profile_state.as_ref().map(|p| serde_json::json!({
            "state": p.state,
            "retired_at": pb_time(&p.retired_at),
        })),
    });
    if let Some(p) = &i.proof {
        v["proof"] = serde_json::json!({
            "basis": p.basis,
            "basis_ref": p.basis_ref,
            "verified_at": pb_time(&p.verified_at),
            "expires_at": pb_time(&p.expires_at),
        });
    }
    v
}

fn pb_issuer(i: &Option<pb::Issuer>) -> Value {
    match i.as_ref().and_then(|i| i.issuer.as_ref()) {
        Some(pb::issuer::Issuer::SelfSigned(true)) => Value::String("self-signed".to_owned()),
        Some(pb::issuer::Issuer::Ca(ca)) => serde_json::json!({ "dn": ca.dn }),
        other => panic!("issuer {other:?}"),
    }
}

fn pb_revoked(r: &Option<pb::Revocation>) -> Value {
    match r {
        None => Value::Null,
        Some(r) => serde_json::json!({ "at": pb_time(&r.at), "by": r.by, "reason": r.reason }),
    }
}

fn pb_key(k: &pb::Key) -> Value {
    serde_json::json!({
        "fingerprint": k.fingerprint,
        "key_type": k.key_type,
        "usage": k.usage,
        "status": k.status,
        "not_before": pb_time(&k.not_before),
        "not_after": pb_time(&k.not_after),
        "revoked": pb_revoked(&k.revoked),
        "issuer": pb_issuer(&k.issuer),
        "public_key": k.public_key,
    })
}

fn pb_key_lookup(k: &pb::KeyLookup) -> Value {
    serde_json::json!({
        "fingerprint": k.fingerprint,
        "key_type": k.key_type,
        "algorithm": k.algorithm,
        "matched_via": k.matched_via,
        "usage": k.usage,
        "status": k.status,
        "not_before": pb_time(&k.not_before),
        "not_after": pb_time(&k.not_after),
        "revoked": pb_revoked(&k.revoked),
        "issuer": pb_issuer(&k.issuer),
        "public_key": k.public_key,
        "user_id": k.user_id,
        "identity": pb_identity(k.identity.as_ref().expect("identity")),
        "registry_commit": k.registry_commit,
        "checked_at": pb_time(&k.checked_at),
        "cache_max_age": k.cache_max_age_seconds,
        "instance": k.instance,
        "memberships": k.memberships.iter().map(pb_membership).collect::<Vec<_>>(),
        "forge_attestation": k.forge_attestation,
    })
}

/// A membership as the REST answer shows it (FEAT-046).
fn pb_membership(m: &pb::Membership) -> Value {
    serde_json::json!({
        "org_user_id": m.org_user_id,
        "org_pseudonym": m.org_pseudonym,
        "since": pb_time(&m.since),
        "admin": m.admin,
    })
}

fn pb_identity_lookup(i: &pb::IdentityLookup) -> Value {
    serde_json::json!({
        "identity": pb_identity(i.identity.as_ref().expect("identity")),
        "keys": i.keys.iter().map(pb_key).collect::<Vec<_>>(),
        "registry_commit": i.registry_commit,
        "checked_at": pb_time(&i.checked_at),
        "cache_max_age": i.cache_max_age_seconds,
        "instance": i.instance,
        "memberships": i.memberships.iter().map(pb_membership).collect::<Vec<_>>(),
    })
}

/// The two answers, apart from `checked_at` (and `cache_max_age`, which counts down with it),
/// are equal; those are at most a second apart.
fn assert_same_answer(rest: Value, grpc: Value) {
    let at = |v: &Value| {
        OffsetDateTime::parse(
            v["checked_at"].as_str().expect("checked_at"),
            &time::format_description::well_known::Rfc3339,
        )
        .expect("rfc3339")
    };
    assert!((at(&rest) - at(&grpc)).abs() <= time::Duration::seconds(1));
    let strip = |mut v: Value| {
        let o = v.as_object_mut().expect("an object");
        o.remove("checked_at");
        o.remove("cache_max_age");
        v
    };
    assert_eq!(strip(grpc), strip(rest));
}

fn code_of(s: &tonic::Status) -> &str {
    s.metadata()
        .get("sigillr-code")
        .expect("sigillr-code")
        .to_str()
        .expect("ascii")
}

/// The gRPC answers equal the REST bodies field for field, and its errors carry the same codes.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn grpc_lookup_matches_rest() {
    let e = env().await;
    let a = register(&e, "alice", new_key(Alg::P256, now())).await;
    let b = bind(&e, "alice", new_key(Alg::P256, now())).await;
    let c = e
        .reg()
        .revoke_key(&uid("alice"), &b, By::User, "user", None, now())
        .expect("revoke");
    e.ix.apply(e.reg().reader(), c.commit).await.expect("apply");
    let mut client = LookupClient::new(e.app.clone());

    for fp in [a, b] {
        let (_, _, rest) = get(&e.app, &format!("/v1/keys/{fp}")).await;
        let grpc = client
            .get_key(pb::GetKeyRequest {
                fingerprint: fp.hex(),
            })
            .await
            .expect("GetKey")
            .into_inner();
        assert_same_answer(rest, pb_key_lookup(&grpc));
    }
    let (_, _, rest) = get(&e.app, "/v1/identities/alice").await;
    let grpc = client
        .get_identity(pb::GetIdentityRequest {
            user_id: "ALICE".to_owned(),
        })
        .await
        .expect("GetIdentity")
        .into_inner();
    assert_same_answer(rest, pb_identity_lookup(&grpc));

    let err = client
        .get_key(pb::GetKeyRequest {
            fingerprint: "sha256:abc".to_owned(),
        })
        .await
        .expect_err("invalid");
    assert_eq!(err.code(), tonic::Code::InvalidArgument);
    assert_eq!(code_of(&err), "invalid_fingerprint");
    let err = client
        .get_key(pb::GetKeyRequest {
            fingerprint: Fingerprint::of_spki(b"never registered").to_string(),
        })
        .await
        .expect_err("unknown");
    assert_eq!(err.code(), tonic::Code::NotFound);
    assert_eq!(code_of(&err), "key_not_found");
    let err = client
        .get_identity(pb::GetIdentityRequest {
            user_id: "nobody".to_owned(),
        })
        .await
        .expect_err("unknown");
    assert_eq!(err.code(), tonic::Code::NotFound);
    assert_eq!(code_of(&err), "identity_not_found");
    let err = client
        .get_identity(pb::GetIdentityRequest {
            user_id: "a b".to_owned(),
        })
        .await
        .expect_err("invalid");
    assert_eq!(err.code(), tonic::Code::InvalidArgument);
    assert_eq!(code_of(&err), "invalid_user_id");

    drop_live_schema(&e._db).await;
    let err = client
        .get_key(pb::GetKeyRequest {
            fingerprint: a.to_string(),
        })
        .await
        .expect_err("unavailable");
    assert_eq!(err.code(), tonic::Code::Unavailable);
    assert_eq!(code_of(&err), "index_unavailable");
}

/// The `sigillr.lookups` count for each (`key`, `result`) pair, from one export of `provider`.
fn lookup_counts(
    provider: &opentelemetry_sdk::metrics::SdkMeterProvider,
    exporter: &opentelemetry_sdk::metrics::InMemoryMetricExporter,
) -> std::collections::BTreeMap<(String, String), u64> {
    use opentelemetry_sdk::metrics::data::{AggregatedMetrics, MetricData};
    provider.force_flush().expect("flush");
    let rm = exporter
        .get_finished_metrics()
        .expect("metrics")
        .pop()
        .expect("one export");
    let mut counts = std::collections::BTreeMap::new();
    for m in rm.scope_metrics().flat_map(|s| s.metrics()) {
        if m.name() != LOOKUPS {
            continue;
        }
        let AggregatedMetrics::U64(MetricData::Sum(sum)) = m.data() else {
            panic!("{LOOKUPS} is not a u64 sum");
        };
        for p in sum.data_points() {
            let label = |k: &str| {
                p.attributes()
                    .find(|kv| kv.key.as_str() == k)
                    .map(|kv| kv.value.as_str().into_owned())
                    .expect("label")
            };
            counts.insert((label("key"), label("result")), p.value());
        }
    }
    counts
}

/// T8: every answered lookup, REST or gRPC, moves `sigillr.lookups` once with its key and result;
/// a 400 does not.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn lookups_move_lookup_counter() {
    use opentelemetry::metrics::MeterProvider as _;
    let exporter = opentelemetry_sdk::metrics::InMemoryMetricExporter::default();
    let provider = opentelemetry_sdk::metrics::SdkMeterProvider::builder()
        .with_reader(
            opentelemetry_sdk::metrics::PeriodicReader::builder(exporter.clone())
                .with_interval(Duration::from_secs(3600))
                .build(),
        )
        .build();
    let e = env_with(Metrics::new(&provider.meter("sigillr"))).await;
    let fp = register(&e, "alice", new_key(Alg::P256, now())).await;
    let unknown = Fingerprint::of_spki(b"never registered");

    for (path, want) in [
        (format!("/v1/keys/{fp}"), StatusCode::OK),
        (format!("/v1/keys/{unknown}"), StatusCode::NOT_FOUND),
        ("/v1/identities/alice".to_owned(), StatusCode::OK),
        ("/v1/identities/nobody".to_owned(), StatusCode::NOT_FOUND),
        ("/v1/keys/sha256:abc".to_owned(), StatusCode::BAD_REQUEST),
        (
            "/v1/identities/a@b.example".to_owned(),
            StatusCode::BAD_REQUEST,
        ),
    ] {
        let (st, _, body) = get(&e.app, &path).await;
        assert_eq!(st, want, "{path}: {body}");
    }
    let mut client = LookupClient::new(e.app.clone());
    client
        .get_key(pb::GetKeyRequest {
            fingerprint: fp.to_string(),
        })
        .await
        .expect("grpc get_key");
    client
        .get_identity(pb::GetIdentityRequest {
            user_id: "nobody".to_owned(),
        })
        .await
        .expect_err("grpc get_identity of nobody");

    let counts = lookup_counts(&provider, &exporter);
    let n = |k: LookupKey, r: LookupResult| {
        counts
            .get(&(k.as_str().to_owned(), r.as_str().to_owned()))
            .copied()
            .unwrap_or(0)
    };
    assert_eq!(n(LookupKey::Fingerprint, LookupResult::Found), 2);
    assert_eq!(n(LookupKey::Fingerprint, LookupResult::NotFound), 1);
    assert_eq!(n(LookupKey::UserId, LookupResult::Found), 1);
    assert_eq!(n(LookupKey::UserId, LookupResult::NotFound), 2);
}

/// MNT-006 R-5: an identity the registry holds under an id the sign-up rules refuse (here `_`,
/// which the grammar of a stored id allows; as an id admitted on appeal would be) answers 200.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn lookup_accepts_registered_id_outside_signup_rules() {
    const ID: &str = "bob_appeal";
    assert!(
        sigillr_model::names::check_user_id(ID).is_err(),
        "the sign-up rules refuse {ID}"
    );
    let e = env().await;
    let key = new_key(Alg::P256, now());
    let fp = key.fingerprint;
    let t = now();
    let c = e
        .reg()
        .commit(&uid(ID), t, move |ed| {
            let mut record = sigillr_model::IdentityRecord::new(
                uid(ID),
                Kind::Person,
                Pseudonym::from_registry("Bob").expect("pseudonym"),
                Vec::new(),
                t,
            );
            record.pseudonym = None;
            ed.put_identity(record)?;
            let seq = ed.push_op(
                OpKind::BIND,
                By::User,
                Some(key.fingerprint),
                Mapping::new(),
            )?;
            ed.put_key(KeyRecord {
                fingerprint: key.fingerprint,
                key_type: key.key_type,
                usage: key.usage,
                algorithm: key.algorithm,
                public_key: key.public_key,
                not_before: key.not_before,
                not_after: key.not_after,
                issuer: key.issuer,
                status: KeyStatus::Active,
                bound: Bound { at: t, op: seq },
                binding_until: None,
                revoked: None,
                subkeys: key.subkeys,
            })
        })
        .expect("committed");
    e.ix.apply(e.reg().reader(), c.commit).await.expect("apply");

    for path in [
        format!("/v1/identities/{ID}"),
        "/v1/identities/BOB_APPEAL".to_owned(),
    ] {
        let (st, _, body) = get(&e.app, &path).await;
        assert_eq!(st, StatusCode::OK, "{path}: {body}");
        assert_eq!(body["identity"]["user_id"], ID);
        assert_eq!(body["keys"][0]["fingerprint"], fp.to_string(), "{body}");
    }
    // An id no stored user_id can have is still 400.
    let (st, _, body) = get(&e.app, "/v1/identities/bob%20appeal").await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert_eq!(body["code"], "invalid_user_id");
}

/// FEAT-039 R-3: a retired profile reads as retired, with no pseudonym, in REST and gRPC alike;
/// an active one reads as active. Retiring leaves the identity's status and its keys alone.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn lookup_shows_retired_profile() {
    let e = env().await;
    let fp = register(&e, "alice", new_key(Alg::P256, now())).await;
    let (_, _, body) = get(&e.app, "/v1/identities/alice").await;
    assert_eq!(
        body["identity"]["profile_state"],
        serde_json::json!({"state": "active", "retired_at": null})
    );

    let t = now();
    let c = e
        .reg()
        .commit(&uid("alice"), t, move |ed| {
            let mut r = ed.identity().cloned().expect("identity");
            r.pseudonym = None;
            r.tags.clear();
            ed.put_identity(r)?;
            ed.push_op(
                sigillr_index::profile::RETIRE,
                By::User,
                Some(fp),
                Mapping::new(),
            )?;
            Ok(())
        })
        .expect("retire");
    e.ix.apply(e.reg().reader(), c.commit).await.expect("apply");

    let (st, _, rest) = get(&e.app, "/v1/identities/alice").await;
    assert_eq!(st, StatusCode::OK, "{rest}");
    let i = &rest["identity"];
    assert_eq!(i["profile_state"]["state"], "retired");
    assert_eq!(i["profile_state"]["retired_at"], rfc3339(t));
    assert_eq!(i["pseudonym"], Value::Null);
    assert_eq!(i["status"], "active");
    let (_, _, key) = get(&e.app, &format!("/v1/keys/{fp}")).await;
    assert_eq!(key["status"], "active");
    assert_eq!(key["identity"]["profile_state"]["state"], "retired");

    let mut client = LookupClient::new(e.app.clone());
    let grpc = client
        .get_identity(pb::GetIdentityRequest {
            user_id: "alice".to_owned(),
        })
        .await
        .expect("GetIdentity")
        .into_inner();
    assert_same_answer(rest, pb_identity_lookup(&grpc));
}

/// FTR-030: an organisation registered and verified for `example.org` with a proof from
/// `verified_at` to `expires_at`; the commits applied to the index.
async fn verified_org(e: &Env, id: &str, verified_at: OffsetDateTime, expires_at: OffsetDateTime) {
    let c = e
        .reg()
        .register(
            Register {
                user_id: uid(id),
                kind: Kind::Organisation,
                pseudonym: Some(Pseudonym::from_registry("Acme").expect("pseudonym")),
                tags: Vec::new(),
                key: new_key(Alg::P256, now()),
                notice_version: None,
                binding_until: None,
            },
            now(),
        )
        .expect("register");
    e.ix.apply(e.reg().reader(), c.commit).await.expect("apply");
    let c = e
        .reg()
        .commit(&uid(id), now(), move |ed| {
            let mut r = ed.identity().expect("identity").clone();
            r.proofing = sigillr_model::Proofing::Verified;
            r.proof = Some(sigillr_model::Proof {
                basis: sigillr_model::ProofBasis::Domain,
                basis_ref: "example.org".to_owned(),
                verified_at,
                expires_at,
            });
            ed.put_identity(r)
        })
        .expect("verify");
    e.ix.apply(e.reg().reader(), c.commit).await.expect("apply");
}

/// FTR-030 R-5: a verified organisation's answer carries `verified` and its proof, in the
/// identity and in the key answers.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn lookup_shows_proof_for_a_verified_organisation() {
    let e = env().await;
    let (made, ends) = (now(), now() + time::Duration::days(90));
    verified_org(&e, "acme", made, ends).await;
    let (status, _, body) = get(&e.app, "/v1/identities/acme").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let identity = &body["identity"];
    assert_eq!(identity["proofing"], "verified");
    assert_eq!(
        identity["proof"],
        serde_json::json!({
            "basis": "domain",
            "basis_ref": "example.org",
            "verified_at": rfc3339(made),
            "expires_at": rfc3339(ends),
        })
    );
    let fp = body["keys"][0]["fingerprint"]
        .as_str()
        .expect("a key")
        .to_owned();
    let (_, _, key) = get(&e.app, &format!("/v1/keys/{fp}")).await;
    assert_eq!(key["identity"]["proof"], identity["proof"]);

    // A person's answer has no proof field at all.
    register(&e, "alice", new_key(Alg::P256, now())).await;
    let (_, _, alice) = get(&e.app, "/v1/identities/alice").await;
    assert_eq!(alice["identity"]["proofing"], "self-asserted");
    assert!(alice["identity"].get("proof").is_none(), "{alice}");
}

/// FTR-030 R-5: past the proof's end the answer is `self-asserted` without the proof, before
/// any lapse is committed.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn lookup_shows_self_asserted_after_expiry() {
    let e = env().await;
    let ends = now() + time::Duration::days(90);
    verified_org(&e, "acme", now(), ends).await;
    let (answer, _) = e.ix.identity(&uid("acme")).await.expect("identity");
    let answer = answer.expect("indexed");
    let before = sigillr_api::answer::IdentityLookup::from_answer(
        &answer,
        ends - time::Duration::seconds(1),
        60,
        TEST_ORIGIN,
    );
    assert_eq!(
        before.identity.proofing,
        sigillr_api::answer::Proofing::Verified
    );
    assert!(before.identity.proof.is_some());
    let after = sigillr_api::answer::IdentityLookup::from_answer(&answer, ends, 60, TEST_ORIGIN);
    assert_eq!(
        after.identity.proofing,
        sigillr_api::answer::Proofing::SelfAsserted
    );
    assert_eq!(after.identity.proof, None);

    // Over HTTP: a record whose proof has already ended reads self-asserted.
    let past = now() - time::Duration::days(100);
    verified_org(&e, "oldco", past, past + time::Duration::days(90)).await;
    let (_, _, body) = get(&e.app, "/v1/identities/oldco").await;
    assert_eq!(body["identity"]["proofing"], "self-asserted", "{body}");
    assert!(body["identity"].get("proof").is_none(), "{body}");
}

/// FTR-030 R-5: the gRPC identity answer carries the same proof as the REST one.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn grpc_lookup_carries_the_proof() {
    let e = env().await;
    verified_org(&e, "acme", now(), now() + time::Duration::days(90)).await;
    let mut client = LookupClient::new(e.app.clone());
    let (_, _, rest) = get(&e.app, "/v1/identities/acme").await;
    let grpc = client
        .get_identity(pb::GetIdentityRequest {
            user_id: "acme".to_owned(),
        })
        .await
        .expect("GetIdentity")
        .into_inner();
    let proof = grpc
        .identity
        .as_ref()
        .and_then(|i| i.proof.as_ref())
        .expect("the proof");
    assert_eq!(
        (proof.basis.as_str(), proof.basis_ref.as_str()),
        ("domain", "example.org")
    );
    assert_same_answer(rest, pb_identity_lookup(&grpc));
}

/// FTR-036 R-11: a key the organisation designated for its forge answers `forge_attestation:
/// true` in the key lookup; any other key answers false.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn forge_designation_shows_in_key_lookup() {
    let e = env().await;
    let t = now();
    let c = e
        .reg()
        .register(
            Register {
                user_id: uid("acme"),
                kind: Kind::Organisation,
                pseudonym: Some(Pseudonym::from_registry("Acme").expect("pseudonym")),
                tags: Vec::new(),
                key: new_key(Alg::P256, t),
                notice_version: None,
                binding_until: None,
            },
            t,
        )
        .expect("register");
    e.ix.apply(e.reg().reader(), c.commit).await.expect("apply");
    let blob = b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20forge-designation-key-blob-32-by";
    let forge = Fingerprint::of_ssh_blob(blob);
    let other_blob = b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20forge-undesignated-key-blob-32by";
    let other = Fingerprint::of_ssh_blob(other_blob);
    let c = e
        .reg()
        .commit(&uid("acme"), t, move |ed| {
            for fp in [forge, other] {
                let seq = ed.push_op(OpKind::BIND, By::User, Some(fp), Mapping::new())?;
                ed.put_key(KeyRecord {
                    fingerprint: fp,
                    key_type: sigillr_model::KeyType::Ssh,
                    usage: sigillr_model::KeyUsage::Signing,
                    algorithm: "ssh-ed25519".into(),
                    public_key: "ssh-ed25519 AAAA".into(),
                    not_before: t,
                    not_after: None,
                    issuer: sigillr_model::Issuer::SelfSigned,
                    status: KeyStatus::Active,
                    bound: Bound { at: t, op: seq },
                    binding_until: None,
                    revoked: None,
                    subkeys: Vec::new(),
                })?;
            }
            let mut d = Mapping::new();
            d.insert("forge_key", forge.to_string());
            d.insert("forge", true);
            ed.push_op(OpKind::new_static("forge-key-set"), By::User, None, d)?;
            Ok(())
        })
        .expect("designate");
    e.ix.apply(e.reg().reader(), c.commit).await.expect("apply");
    let (st, _, body) = get(&e.app, &format!("/v1/keys/{forge}")).await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(body["forge_attestation"], true);
    let (_, _, body) = get(&e.app, &format!("/v1/keys/{other}")).await;
    assert_eq!(body["forge_attestation"], false);
    let mut client = LookupClient::new(e.app.clone());
    let k = client
        .get_key(pb::GetKeyRequest {
            fingerprint: forge.to_string(),
        })
        .await
        .expect("GetKey")
        .into_inner();
    assert!(k.forge_attestation);
}
