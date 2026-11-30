//! The client's wire types against the router's answers (FTR-004 T5): every answer decodes
//! into `sigillr-client`'s types and re-encodes equal, `null` members dropped on both sides,
//! so a field the server sends and the client lacks fails here. Run with `make test-pg`.

use std::time::Duration;

use axum::Router;
use axum::body::Body;
use http::{Request, StatusCode};
use http_body_util::BodyExt;
use secrecy::SecretString;
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::Value;
use sigillr_api::{ApiState, router};
use sigillr_index::{Index, IndexConfig};
use sigillr_model::{
    Bound, By, Fingerprint, KeyRecord, KeyStatus, KeyType, KeyUsage, Kind, Mapping, OpKind,
    Pseudonym, UserId,
};
use sigillr_store::{NewKey, Register};
use sigillr_telemetry::Metrics;
use sigillr_testkit::TempRegistry;
use sigillr_testkit::keys::{Alg, new_key};
use sigillr_testkit::pg::TestDb;
use time::OffsetDateTime;
use tower::ServiceExt;

fn now() -> OffsetDateTime {
    OffsetDateTime::now_utc()
        .replace_nanosecond(0)
        .expect("whole seconds")
}

fn uid(s: &str) -> UserId {
    UserId::from_registry(s).expect("a user_id")
}

struct Ready;

#[sigillr_api::health::async_trait]
impl sigillr_api::health::ReadinessSource for Ready {
    async fn readiness(&self) -> sigillr_api::health::Readiness {
        sigillr_api::health::Readiness::new(true, true, true, Vec::new())
    }
}

async fn get(app: &Router, uri: &str) -> (StatusCode, Value) {
    let req = Request::get(uri).body(Body::empty()).expect("request");
    let r = app.clone().oneshot(req).await.expect("response");
    let status = r.status();
    let bytes = r.into_body().collect().await.expect("body").to_bytes();
    (status, serde_json::from_slice(&bytes).expect("a JSON body"))
}

/// `v` with every `null` object member removed, recursively.
fn drop_nulls(v: Value) -> Value {
    match v {
        Value::Object(m) => Value::Object(
            m.into_iter()
                .filter(|(_, v)| !v.is_null())
                .map(|(k, v)| (k, drop_nulls(v)))
                .collect(),
        ),
        Value::Array(a) => Value::Array(a.into_iter().map(drop_nulls).collect()),
        v => v,
    }
}

/// Decodes `body` as `T` and checks it re-encodes to the same JSON, nulls dropped.
fn round_trips<T: DeserializeOwned + Serialize>(what: &str, body: &Value) -> T {
    let decoded: T = serde_json::from_value(body.clone())
        .unwrap_or_else(|e| panic!("{what}: the client cannot decode {body}: {e}"));
    let again = serde_json::to_value(&decoded).expect("re-encodes");
    assert_eq!(
        drop_nulls(again),
        drop_nulls(body.clone()),
        "{what}: the client's types lose or change a member"
    );
    decoded
}

/// Answers for a self-signed key, a revoked key, an OpenPGP key with a subkey, the identities
/// holding them, and both not-found problems. Not covered yet: a lookup by the subkey
/// (`matched_via`; the server resolves subkeys from FEAT-041 T7, not built) and a mirror answer
/// (FTR-002 T2, not built).
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn client_wire_round_trips_api_answers() {
    let tr = TempRegistry::new();
    let db = TestDb::new();
    let ix = Index::connect(IndexConfig::new(SecretString::from(db.url()), db.tls()))
        .await
        .expect("connect");
    let reg = tr.registry();
    ix.ensure(reg.reader(), reg.head()).await.expect("ensure");
    let app = router(ApiState {
        index: ix.clone(),
        reader: reg.reader().clone(),
        cache_max_age: Duration::from_secs(60),
        catchup_timeout: Duration::from_secs(2),
        metrics: Metrics::noop(),
        readiness: std::sync::Arc::new(Ready),
        ca_status: None,
        limiter: sigillr_api::ratelimit::RateLimiter::unlimited(),
        instance: std::sync::Arc::new(sigillr_api::instance::NoInstance),
    });

    // alice: a P-256 login key, then an OpenPGP signing key with one subkey.
    let login = new_key(Alg::P256, now());
    let login_fp = login.fingerprint;
    let c = reg
        .register(
            Register {
                user_id: uid("alice"),
                kind: Kind::Person,
                pseudonym: Some(Pseudonym::from_registry("Alice").expect("pseudonym")),
                tags: Vec::new(),
                key: login,
                notice_version: None,
            },
            now(),
        )
        .expect("register");
    ix.apply(reg.reader(), c.commit).await.expect("apply");

    let primary: Fingerprint = format!("gpg:{}", "a1".repeat(20)).parse().expect("gpg");
    let sub: Fingerprint = format!("gpg:{}", "b2".repeat(20)).parse().expect("gpg");
    let gpg = NewKey {
        fingerprint: primary,
        public_key: "-----BEGIN PGP PUBLIC KEY BLOCK-----\n\n-----END PGP PUBLIC KEY BLOCK-----\n"
            .into(),
        algorithm: "ed25519".into(),
        key_type: KeyType::OpenPgp,
        usage: KeyUsage::Signing,
        not_before: now(),
        not_after: None,
        issuer: sigillr_model::Issuer::SelfSigned,
        subkeys: vec![sub],
    };
    let t = now();
    let c = reg
        .commit(&uid("alice"), t, move |ed| {
            let seq = ed.push_op(
                OpKind::BIND,
                By::User,
                Some(gpg.fingerprint),
                Mapping::new(),
            )?;
            ed.put_key(KeyRecord {
                fingerprint: gpg.fingerprint,
                key_type: gpg.key_type,
                usage: gpg.usage,
                algorithm: gpg.algorithm,
                public_key: gpg.public_key,
                not_before: gpg.not_before,
                not_after: gpg.not_after,
                issuer: gpg.issuer,
                status: KeyStatus::Active,
                bound: Bound { at: t, op: seq },
                revoked: None,
                subkeys: gpg.subkeys,
            })
        })
        .expect("bind");
    ix.apply(reg.reader(), c.commit).await.expect("apply");

    // bob: a key, revoked.
    let bob_key = new_key(Alg::Ed25519, now());
    let bob_fp = bob_key.fingerprint;
    let c = reg
        .register(
            Register {
                user_id: uid("bob"),
                kind: Kind::Person,
                pseudonym: None,
                tags: Vec::new(),
                key: bob_key,
                notice_version: None,
            },
            now(),
        )
        .expect("register");
    ix.apply(reg.reader(), c.commit).await.expect("apply");
    let c = reg
        .revoke_key(
            &uid("bob"),
            &bob_fp,
            By::User,
            "key_compromise",
            None,
            now(),
        )
        .expect("revoke");
    ix.apply(reg.reader(), c.commit).await.expect("apply");

    for (what, path) in [
        ("self-signed key", format!("/v1/keys/{login_fp}")),
        ("revoked key", format!("/v1/keys/{bob_fp}")),
        ("openpgp key", format!("/v1/keys/{primary}")),
    ] {
        let (st, body) = get(&app, &path).await;
        assert_eq!(st, StatusCode::OK, "{what}: {body}");
        let k: sigillr_client::KeyLookup = round_trips(what, &body);
        if what == "revoked key" {
            assert_eq!(k.status, sigillr_client::KeyStatus::Revoked);
            assert!(k.revoked.is_some());
        }
        if what == "openpgp key" {
            assert_eq!(k.key_type, sigillr_client::KeyType::Openpgp);
        }
    }

    for id in ["alice", "bob"] {
        let (st, body) = get(&app, &format!("/v1/identities/{id}")).await;
        assert_eq!(st, StatusCode::OK, "{id}: {body}");
        let _: sigillr_client::IdentityLookup = round_trips(id, &body);
    }

    for (what, path) in [
        (
            "key not found",
            format!("/v1/keys/sha256:{}", "0".repeat(64)),
        ),
        ("identity not found", "/v1/identities/nobody".to_owned()),
    ] {
        let (st, body) = get(&app, &path).await;
        assert_eq!(st, StatusCode::NOT_FOUND, "{what}: {body}");
        let p: sigillr_client::Problem = round_trips(what, &body);
        assert_eq!(p.status, 404);
    }
}
