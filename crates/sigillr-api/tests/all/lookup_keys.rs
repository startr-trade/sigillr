//! Key lookups by every form `parse_key_query` accepts, for SSH signing keys (FEAT-041 R-4), and the
//! key's `public_key` in every key answer (FTR-005).
//! Run with `make test-pg`.

use std::time::Duration;

use axum::Router;
use axum::body::Body;
use http::{Request, StatusCode};
use http_body_util::BodyExt;
use secrecy::SecretString;
use serde_json::Value;
use sigillr_api::grpc::pb;
use sigillr_api::grpc::pb::lookup_client::LookupClient;
use sigillr_api::{ApiState, router};
use sigillr_index::{Index, IndexConfig};
use sigillr_model::{
    Bound, By, Fingerprint, Issuer, KeyRecord, KeyStatus, KeyType, KeyUsage, Kind, Mapping, OpKind,
    Pseudonym, UserId,
};
use sigillr_store::Register;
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

/// Standard base64, with or without `=` padding.
fn base64(bytes: &[u8], pad: bool) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for i in 0..=chunk.len() {
            out.push(char::from(A[((n >> (18 - 6 * i)) & 63) as usize]));
        }
        if pad {
            for _ in chunk.len()..3 {
                out.push('=');
            }
        }
    }
    out
}

async fn get(app: &Router, uri: &str) -> (StatusCode, Value) {
    let r = app
        .clone()
        .oneshot(Request::get(uri).body(Body::empty()).expect("request"))
        .await
        .expect("response");
    let status = r.status();
    let bytes = r.into_body().collect().await.expect("body").to_bytes();
    (status, serde_json::from_slice(&bytes).expect("a JSON body"))
}

/// R-4: an SSH key is found as OpenSSH's `SHA256:<base64>` (padded or not), as `ssh:<hex>` and
/// as bare hex, each with its user_id, status, type, algorithm and `matched_via: primary`; a
/// 16-hex key id is refused; a GPG fingerprint answers not found; after revocation the status
/// is `revoked`.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn lookup_resolves_ssh_keys() {
    let tr = TempRegistry::new();
    let db = TestDb::new();
    let ix = Index::connect(IndexConfig::new(SecretString::from(db.url()), db.tls()))
        .await
        .expect("connect");
    let reg = tr.registry();
    ix.ensure(reg.reader(), reg.head()).await.expect("ensure");
    let app = router(ApiState::new(
        std::sync::Arc::new(sigillr_api::IndexSource::new(
            ix.clone(),
            reg.reader().clone(),
            Duration::from_secs(2),
        )),
        reg.reader().clone(),
        std::sync::Arc::new(sigillr_api::health::AlwaysReady),
    ));

    let c = reg
        .register(
            Register {
                user_id: uid("alice"),
                kind: Kind::Person,
                pseudonym: Some(Pseudonym::from_registry("Alice").expect("pseudonym")),
                tags: Vec::new(),
                key: new_key(Alg::P256, now()),
                notice_version: None,
                binding_until: None,
            },
            now(),
        )
        .expect("register");
    ix.apply(reg.reader(), c.commit).await.expect("apply");

    // The index does not parse key bytes: any blob stands for the SSH key.
    let blob = b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20lookup-resolves-ssh-keys-blob-32";
    let fp = Fingerprint::of_ssh_blob(blob);
    let t = now();
    let c = reg
        .commit(&uid("alice"), t, move |ed| {
            let seq = ed.push_op(OpKind::BIND, By::User, Some(fp), Mapping::new())?;
            ed.put_key(KeyRecord {
                fingerprint: fp,
                key_type: KeyType::Ssh,
                usage: KeyUsage::Signing,
                algorithm: "ssh-ed25519".into(),
                public_key: format!("ssh-ed25519 {}", base64(blob, true)),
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
    ix.apply(reg.reader(), c.commit).await.expect("apply");

    for form in [
        format!("SHA256:{}", base64(fp.as_bytes(), false)),
        format!("SHA256:{}", base64(fp.as_bytes(), true)),
        format!("ssh:{}", fp.hex()),
        fp.hex(),
        fp.hex().to_uppercase(),
    ] {
        let uri = format!("/v1/keys/{}", form.replace('+', "%2B").replace('/', "%2F"));
        let (st, body) = get(&app, &uri).await;
        assert_eq!(st, StatusCode::OK, "{form}: {body}");
        assert_eq!(body["fingerprint"], fp.to_string(), "{form}");
        assert_eq!(body["user_id"], "alice", "{form}");
        assert_eq!(body["status"], "active", "{form}");
        assert_eq!(body["key_type"], "ssh", "{form}");
        assert_eq!(body["usage"], "signing", "{form}");
        assert_eq!(body["algorithm"], "ssh-ed25519", "{form}");
        assert_eq!(body["matched_via"], "primary", "{form}");
        assert_eq!(body["not_after"], Value::Null, "{form}");
    }

    let (st, body) = get(&app, "/v1/keys/0123456789abcdef").await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["code"], "invalid_fingerprint");
    let (st, body) = get(&app, &format!("/v1/keys/{}", "ab".repeat(20))).await;
    assert_eq!(st, StatusCode::NOT_FOUND, "{body}");
    assert_eq!(body["code"], "key_not_found");

    let c = reg
        .revoke_key(&uid("alice"), &fp, By::User, "user", None, now())
        .expect("revoke");
    ix.apply(reg.reader(), c.commit).await.expect("apply");
    let (st, body) = get(&app, &format!("/v1/keys/ssh:{}", fp.hex())).await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(body["status"], "revoked");
    assert_eq!(body["user_id"], "alice");
}

/// FTR-005: REST and gRPC answers of an SSH key, and of its identity, carry the record's `public_key`;
/// so does the X.509 login key the identity registered with.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn lookup_answer_carries_public_key() {
    let tr = TempRegistry::new();
    let db = TestDb::new();
    let ix = Index::connect(IndexConfig::new(SecretString::from(db.url()), db.tls()))
        .await
        .expect("connect");
    let reg = tr.registry();
    ix.ensure(reg.reader(), reg.head()).await.expect("ensure");
    let app = router(ApiState::new(
        std::sync::Arc::new(sigillr_api::IndexSource::new(
            ix.clone(),
            reg.reader().clone(),
            Duration::from_secs(2),
        )),
        reg.reader().clone(),
        std::sync::Arc::new(sigillr_api::health::AlwaysReady),
    ));

    let login = new_key(Alg::P256, now());
    let login_text = login.public_key.clone();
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
                binding_until: None,
            },
            now(),
        )
        .expect("register");
    ix.apply(reg.reader(), c.commit).await.expect("apply");

    let blob = b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20lookup-carries-public-key-blob-32";
    let fp = Fingerprint::of_ssh_blob(blob);
    let text = format!("ssh-ed25519 {}", base64(blob, true));
    let t = now();
    let record_text = text.clone();
    let c = reg
        .commit(&uid("alice"), t, move |ed| {
            let seq = ed.push_op(OpKind::BIND, By::User, Some(fp), Mapping::new())?;
            ed.put_key(KeyRecord {
                fingerprint: fp,
                key_type: KeyType::Ssh,
                usage: KeyUsage::Signing,
                algorithm: "ssh-ed25519".into(),
                public_key: record_text,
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
    ix.apply(reg.reader(), c.commit).await.expect("apply");

    let (st, body) = get(&app, &format!("/v1/keys/{fp}")).await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(body["public_key"], text.as_str());
    let (st, body) = get(&app, &format!("/v1/keys/{login_fp}")).await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(body["public_key"], login_text.as_str());
    let (st, body) = get(&app, "/v1/identities/alice").await;
    assert_eq!(st, StatusCode::OK, "{body}");
    let keys = body["keys"].as_array().expect("keys");
    let of = |f: &str| {
        keys.iter()
            .find(|k| k["fingerprint"] == f)
            .unwrap_or_else(|| panic!("{f} in {body}"))["public_key"]
            .clone()
    };
    assert_eq!(of(&fp.to_string()), text.as_str());
    assert_eq!(of(&login_fp.to_string()), login_text.as_str());

    let mut client = LookupClient::new(app.clone());
    let k = client
        .get_key(pb::GetKeyRequest {
            fingerprint: fp.to_string(),
        })
        .await
        .expect("grpc key")
        .into_inner();
    assert_eq!(k.public_key, text);
    let i = client
        .get_identity(pb::GetIdentityRequest {
            user_id: "alice".into(),
        })
        .await
        .expect("grpc identity")
        .into_inner();
    let by_fp = |f: &str| {
        i.keys
            .iter()
            .find(|k| k.fingerprint == f)
            .map(|k| k.public_key.clone())
            .unwrap_or_default()
    };
    assert_eq!(by_fp(&fp.to_string()), text);
    assert_eq!(by_fp(&login_fp.to_string()), login_text);
}
