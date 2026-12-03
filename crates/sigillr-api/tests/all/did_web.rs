//! The did:web document route against PostgreSQL (FEAT-042 R-1, R-2). Run with `make test-pg`.
//!
//! Expected coordinates are read here from the stored encodings by hand (the SPKI DER's and the
//! OpenSSH blob's trailing bytes) or taken from RFC 8037, never from the code under test.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use http::{HeaderMap, Request, StatusCode, header};
use http_body_util::BodyExt;
use secrecy::SecretString;
use serde_json::{Value, json};
use sigillr_api::{ApiState, router};
use sigillr_index::{Index, IndexConfig};
use sigillr_model::{
    Bound, By, Fingerprint, IdentityStatus, Issuer, KeyRecord, KeyStatus, KeyType, KeyUsage, Kind,
    Mapping, OpKind, Pseudonym, UserId,
};
use sigillr_store::{NewKey, Register, Registry};
use sigillr_telemetry::{DID_KEY_SKIPPED, DID_REQUESTS, Metrics};
use sigillr_testkit::TempRegistry;
use sigillr_testkit::keys::{Alg, new_key};
use sigillr_testkit::pg::TestDb;
use time::OffsetDateTime;
use tower::ServiceExt;

const MAX_AGE: u64 = 60;
const SSH_P256: &str = include_str!("data/did/ssh-p256.pub");
const SSH_P384: &str = include_str!("data/did/ssh-p384.pub");
// RFC 8032 section 7.1 test 1 public key; RFC 8037 appendix A.2 gives its `x`.
const RFC8032_TEST1_PUB: [u8; 32] = [
    0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7, 0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64, 0x07, 0x3a,
    0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6, 0x23, 0x25, 0xaf, 0x02, 0x1a, 0x68, 0xf7, 0x07, 0x51, 0x1a,
];
const RFC8037_A2_X: &str = "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo";
const DID_ALICE: &str = "did:web:sigillr.test:u:alice";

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
    db: TestDb,
    ix: Index,
    app: Router,
}

impl Env {
    fn reg(&self) -> &Registry {
        self.tr.registry()
    }
}

/// A registry, a database and an index at the registry's head, and the router on them, built
/// with `ApiState::new` (FTR-002 T1).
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
            Arc::new(sigillr_api::IndexSource::new(
                ix.clone(),
                reader.clone(),
                Duration::from_secs(2),
            )),
            reader,
            Arc::new(sigillr_api::health::AlwaysReady),
        )
        .with_cache_max_age(Duration::from_secs(MAX_AGE))
        .with_metrics(metrics),
    );
    Env { tr, db, ix, app }
}

async fn env() -> Env {
    env_with(Metrics::noop()).await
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

/// Binds a key to `id` and applies the commit.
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

/// The base64-decoded blob of an OpenSSH line.
fn ssh_blob(line: &str) -> Vec<u8> {
    STANDARD
        .decode(line.split_whitespace().nth(1).expect("blob"))
        .expect("base64")
}

/// An SSH signing key from its OpenSSH line, valid from an hour ago, with `not_after`.
fn ssh_key(line: &str, not_after: Option<OffsetDateTime>) -> NewKey {
    let line = line.trim();
    NewKey {
        fingerprint: Fingerprint::of_ssh_blob(&ssh_blob(line)),
        public_key: line.to_owned(),
        algorithm: line
            .split_whitespace()
            .next()
            .expect("algorithm")
            .to_owned(),
        key_type: KeyType::Ssh,
        usage: KeyUsage::Signing,
        not_before: now() - time::Duration::hours(1),
        not_after,
        issuer: Issuer::SelfSigned,
        subkeys: Vec::new(),
    }
}

/// The `ssh-ed25519` line of the RFC 8032 test 1 key.
fn rfc8032_line() -> String {
    ssh_key::PublicKey::from(ssh_key::public::KeyData::Ed25519(
        ssh_key::public::Ed25519PublicKey(RFC8032_TEST1_PUB),
    ))
    .to_openssh()
    .expect("openssh line")
}

/// A key whose text does not parse; its fingerprint is of the bytes it claims.
fn garbage_ssh_key() -> NewKey {
    let blob = b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20not-a-key-but-thirty-two-bytes!!";
    NewKey {
        fingerprint: Fingerprint::of_ssh_blob(blob),
        public_key: "ssh-ed25519 !!!not base64!!!".to_owned(),
        algorithm: "ssh-ed25519".to_owned(),
        key_type: KeyType::Ssh,
        usage: KeyUsage::Signing,
        not_before: now() - time::Duration::hours(1),
        not_after: None,
        issuer: Issuer::SelfSigned,
        subkeys: Vec::new(),
    }
}

/// The DER of a PEM `PUBLIC KEY`, read by hand.
fn pem_der(pem: &str) -> Vec<u8> {
    let b64: String = pem.lines().filter(|l| !l.starts_with("-----")).collect();
    STANDARD.decode(b64).expect("PEM body")
}

async fn get_with(app: &Router, uri: &str, inm: Option<&str>) -> (StatusCode, HeaderMap, Vec<u8>) {
    let mut req = Request::get(uri).header(header::ORIGIN, "https://verifier.example");
    if let Some(v) = inm {
        req = req.header(header::IF_NONE_MATCH, v);
    }
    let r = app
        .clone()
        .oneshot(req.body(Body::empty()).expect("request"))
        .await
        .expect("response");
    let status = r.status();
    let headers = r.headers().clone();
    let bytes = r.into_body().collect().await.expect("body").to_bytes();
    (status, headers, bytes.to_vec())
}

async fn get(app: &Router, uri: &str) -> (StatusCode, HeaderMap, Value) {
    let (st, h, bytes) = get_with(app, uri, None).await;
    let body = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes).expect("a JSON body")
    };
    (st, h, body)
}

fn hdr<'a>(h: &'a HeaderMap, name: &str) -> &'a str {
    h.get(name)
        .unwrap_or_else(|| panic!("header {name}"))
        .to_str()
        .expect("ascii header")
}

fn max_age_of(h: &HeaderMap) -> u64 {
    let cc = hdr(h, "cache-control");
    cc.strip_prefix("public, max-age=")
        .unwrap_or_else(|| panic!("cache-control {cc}"))
        .parse()
        .expect("a number")
}

fn head(e: &Env) -> String {
    e.reg().reader().head().expect("head").to_string()
}

fn method_id(fp: &Fingerprint) -> String {
    format!("{DID_ALICE}#{}", fp.file_name())
}

/// The method ids of a document, in order.
fn method_ids(doc: &Value) -> Vec<String> {
    doc["verificationMethod"]
        .as_array()
        .expect("methods")
        .iter()
        .map(|m| m["id"].as_str().expect("id").to_owned())
        .collect()
}

/// R-1: alice's X.509 key and her two SSH keys are listed, in fragment order, each with the
/// coordinates read from its own encoding; the relationships, headers and a 304 follow.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn did_web_document_lists_valid_keys() {
    let e = env().await;
    let x509 = new_key(Alg::P256, now());
    let x509_der = pem_der(&x509.public_key);
    let fp_x = register(&e, "alice", x509).await;
    let ed_line = rfc8032_line();
    let fp_ed = bind(&e, "alice", ssh_key(&ed_line, None)).await;
    let fp_ec = bind(&e, "alice", ssh_key(SSH_P256, None)).await;
    let commit = head(&e);

    let (st, h, doc) = get(&e.app, "/u/alice/did.json").await;
    assert_eq!(st, StatusCode::OK, "{doc}");
    assert_eq!(hdr(&h, "content-type"), "application/did+ld+json");
    assert_eq!(doc["id"], DID_ALICE);
    assert_eq!(
        doc["@context"],
        json!([
            "https://www.w3.org/ns/did/v1",
            "https://w3id.org/security/suites/jws-2020/v1"
        ])
    );

    let mut ids = vec![method_id(&fp_x), method_id(&fp_ed), method_id(&fp_ec)];
    ids.sort();
    assert_eq!(method_ids(&doc), ids);

    // The oracles: the X.509 point is the SPKI DER's last 64 bytes, the SSH P-256 point the
    // blob's last 64 bytes (after 04), the Ed25519 `x` RFC 8037's.
    let b64u = |b: &[u8]| URL_SAFE_NO_PAD.encode(b);
    let xp = &x509_der[x509_der.len() - 64..];
    let blob = ssh_blob(SSH_P256);
    let sp = &blob[blob.len() - 64..];
    let want: BTreeMap<String, Value> = [
        (
            method_id(&fp_x),
            json!({"kty": "EC", "crv": "P-256", "x": b64u(&xp[..32]), "y": b64u(&xp[32..])}),
        ),
        (
            method_id(&fp_ec),
            json!({"kty": "EC", "crv": "P-256", "x": b64u(&sp[..32]), "y": b64u(&sp[32..])}),
        ),
        (
            method_id(&fp_ed),
            json!({"kty": "OKP", "crv": "Ed25519", "x": RFC8037_A2_X}),
        ),
    ]
    .into_iter()
    .collect();
    for m in doc["verificationMethod"].as_array().expect("methods") {
        let id = m["id"].as_str().expect("id");
        assert_eq!(m["type"], "JsonWebKey2020", "{id}");
        assert_eq!(m["controller"], DID_ALICE, "{id}");
        assert_eq!(m["publicKeyJwk"], want[id], "{id}");
    }
    assert_eq!(doc["authentication"], json!([method_id(&fp_x)]));
    assert_eq!(doc["assertionMethod"], json!(ids));

    assert_eq!(hdr(&h, "sigillr-registry-commit"), commit);
    assert_eq!(
        hdr(&h, "cache-control"),
        format!("public, max-age={MAX_AGE}")
    );
    assert_eq!(hdr(&h, "access-control-allow-origin"), "*");
    let etag = hdr(&h, "etag").to_owned();
    assert!(
        etag.starts_with('"') && etag.ends_with('"') && etag.len() == 66,
        "{etag}"
    );

    // The same copy named again: 304, no body, the same headers.
    for inm in [
        etag.clone(),
        format!("W/{etag}"),
        format!("\"other\", {etag}"),
    ] {
        let (st, h2, body) = get_with(&e.app, "/u/alice/did.json", Some(&inm)).await;
        assert_eq!(st, StatusCode::NOT_MODIFIED, "{inm}");
        assert!(body.is_empty(), "{inm}");
        assert_eq!(hdr(&h2, "etag"), etag);
        assert_eq!(hdr(&h2, "sigillr-registry-commit"), commit);
        assert_eq!(max_age_of(&h2), MAX_AGE);
    }
    let (st, _, _) = get_with(&e.app, "/u/alice/did.json", Some("\"stale\"")).await;
    assert_eq!(st, StatusCode::OK);
}

/// R-2: a revoked key and an expired key drop out; the rest stay; the commit is the revoking one.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn did_web_omits_revoked_keys() {
    let e = env().await;
    let fp_x = register(&e, "alice", new_key(Alg::P256, now())).await;
    let fp_ed = bind(&e, "alice", ssh_key(&rfc8032_line(), None)).await;
    let fp_ec = bind(&e, "alice", ssh_key(SSH_P256, None)).await;
    let mut expired = ssh_key(SSH_P384, Some(now() - time::Duration::hours(1)));
    expired.not_before = now() - time::Duration::days(2);
    let fp_old = bind(&e, "alice", expired).await;

    let (st, _, doc) = get(&e.app, "/u/alice/did.json").await;
    assert_eq!(st, StatusCode::OK);
    assert!(
        !method_ids(&doc).contains(&method_id(&fp_old)),
        "expired key listed"
    );
    assert!(method_ids(&doc).contains(&method_id(&fp_ed)));

    let c = e
        .reg()
        .revoke_key(&uid("alice"), &fp_ed, By::User, "user", None, now())
        .expect("revoke");
    e.ix.apply(e.reg().reader(), c.commit).await.expect("apply");

    let (st, h, doc) = get(&e.app, "/u/alice/did.json").await;
    assert_eq!(st, StatusCode::OK);
    let mut ids = vec![method_id(&fp_x), method_id(&fp_ec)];
    ids.sort();
    assert_eq!(method_ids(&doc), ids);
    assert_eq!(doc["assertionMethod"], json!(ids));
    assert_eq!(hdr(&h, "sigillr-registry-commit"), c.commit.to_string());
}

/// A disabled identity answers 410 `identity_disabled`, cacheable, with the commit.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn did_web_disabled_identity_is_410() {
    let e = env().await;
    register(&e, "alice", new_key(Alg::P256, now())).await;
    let c = e
        .reg()
        .commit(&uid("alice"), now(), |ed| {
            let mut r = ed.identity().expect("identity").clone();
            r.status = IdentityStatus::Disabled;
            ed.put_identity(r)
        })
        .expect("disable");
    e.ix.apply(e.reg().reader(), c.commit).await.expect("apply");

    let (st, h, body) = get(&e.app, "/u/alice/did.json").await;
    assert_eq!(st, StatusCode::GONE, "{body}");
    assert_eq!(hdr(&h, "content-type"), "application/problem+json");
    assert_eq!(body["code"], "identity_disabled");
    assert_eq!(max_age_of(&h), MAX_AGE);
    assert_eq!(hdr(&h, "sigillr-registry-commit"), c.commit.to_string());
    assert_eq!(hdr(&h, "access-control-allow-origin"), "*");
}

/// No such identity: 404 `identity_not_found`, cacheable, with the commit.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn did_web_unknown_identity_is_404() {
    let e = env().await;
    register(&e, "alice", new_key(Alg::P256, now())).await;
    let (st, h, body) = get(&e.app, "/u/bob/did.json").await;
    assert_eq!(st, StatusCode::NOT_FOUND, "{body}");
    assert_eq!(hdr(&h, "content-type"), "application/problem+json");
    assert_eq!(body["code"], "identity_not_found");
    assert_eq!(max_age_of(&h), MAX_AGE);
    assert_eq!(hdr(&h, "sigillr-registry-commit"), head(&e));
}

/// An id outside the registry grammar, upper case included: 400 `invalid_user_id`, not cached.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn did_web_invalid_user_id_is_400() {
    let e = env().await;
    register(&e, "alice", new_key(Alg::P256, now())).await;
    for id in ["Alice", "a%20b", "alice%40example.com"] {
        let (st, h, body) = get(&e.app, &format!("/u/{id}/did.json")).await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{id}: {body}");
        assert_eq!(body["code"], "invalid_user_id", "{id}");
        assert!(h.get("cache-control").is_none(), "{id}");
    }
}

/// A key whose `not_after` is 30 s away cuts the cache lifetime to at most 30 s.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn did_web_cache_header_follows_key_edges() {
    let e = env().await;
    register(&e, "alice", new_key(Alg::P256, now())).await;
    bind(
        &e,
        "alice",
        ssh_key(SSH_P256, Some(now() + time::Duration::seconds(30))),
    )
    .await;
    let (st, h, _) = get(&e.app, "/u/alice/did.json").await;
    assert_eq!(st, StatusCode::OK);
    let n = max_age_of(&h);
    assert!(n <= 30, "max-age {n}");
}

/// The index's tables gone: 503 with `Retry-After`, never cached.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn did_web_unavailable_index_is_503_with_retry_after() {
    let e = env().await;
    register(&e, "alice", new_key(Alg::P256, now())).await;
    e.db.client()
        .await
        .batch_execute("DROP SCHEMA IF EXISTS sigillr_index CASCADE")
        .await
        .expect("drop schema");
    let (st, h, body) = get(&e.app, "/u/alice/did.json").await;
    assert_eq!(st, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert_eq!(hdr(&h, "cache-control"), "no-store");
    assert_eq!(hdr(&h, "retry-after"), "5");
    assert_eq!(body["code"], "index_unavailable");
}

/// Each answer moves `sigillr.did.requests` once with its outcome; a key whose text is garbage
/// moves `sigillr.did.key_skipped{kind=ssh}` and the document still answers without it.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn did_web_counts_outcomes_and_skipped_keys() {
    use opentelemetry::metrics::MeterProvider as _;
    use opentelemetry_sdk::metrics::data::{AggregatedMetrics, MetricData};
    let exporter = opentelemetry_sdk::metrics::InMemoryMetricExporter::default();
    let provider = opentelemetry_sdk::metrics::SdkMeterProvider::builder()
        .with_reader(
            opentelemetry_sdk::metrics::PeriodicReader::builder(exporter.clone())
                .with_interval(Duration::from_secs(3600))
                .build(),
        )
        .build();
    let e = env_with(Metrics::new(&provider.meter("sigillr"))).await;
    let fp_x = register(&e, "alice", new_key(Alg::P256, now())).await;
    bind(&e, "alice", garbage_ssh_key()).await;

    let (st, h, doc) = get(&e.app, "/u/alice/did.json").await;
    assert_eq!(st, StatusCode::OK, "{doc}");
    assert_eq!(method_ids(&doc), vec![method_id(&fp_x)]);
    let etag = hdr(&h, "etag").to_owned();
    let (st, _, _) = get_with(&e.app, "/u/alice/did.json", Some(&etag)).await;
    assert_eq!(st, StatusCode::NOT_MODIFIED);
    let (st, _, _) = get(&e.app, "/u/nobody/did.json").await;
    assert_eq!(st, StatusCode::NOT_FOUND);
    let (st, _, _) = get(&e.app, "/u/Alice/did.json").await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    provider.force_flush().expect("flush");
    let rm = exporter
        .get_finished_metrics()
        .expect("metrics")
        .pop()
        .expect("one export");
    let mut counts: BTreeMap<(String, String), u64> = BTreeMap::new();
    for m in rm.scope_metrics().flat_map(|s| s.metrics()) {
        let key = match m.name() {
            n if n == DID_REQUESTS => "outcome",
            n if n == DID_KEY_SKIPPED => "kind",
            _ => continue,
        };
        let AggregatedMetrics::U64(MetricData::Sum(sum)) = m.data() else {
            panic!("{} is not a u64 sum", m.name());
        };
        for p in sum.data_points() {
            let label = p
                .attributes()
                .find(|kv| kv.key.as_str() == key)
                .map(|kv| kv.value.as_str().into_owned())
                .expect("label");
            counts.insert((m.name().to_owned(), label), p.value());
        }
    }
    let c = |name: &str, label: &str| counts[&(name.to_owned(), label.to_owned())];
    // The garbage key was skipped twice: once for the 200, once for the 304.
    assert_eq!(c(DID_REQUESTS, "ok"), 1);
    assert_eq!(c(DID_REQUESTS, "not_modified"), 1);
    assert_eq!(c(DID_REQUESTS, "not_found"), 1);
    assert_eq!(c(DID_REQUESTS, "invalid"), 1);
    assert_eq!(c(DID_REQUESTS, "deactivated"), 0);
    assert_eq!(c(DID_REQUESTS, "unavailable"), 0);
    assert_eq!(c(DID_KEY_SKIPPED, "ssh"), 2);
    assert_eq!(c(DID_KEY_SKIPPED, "x509"), 0);
}
