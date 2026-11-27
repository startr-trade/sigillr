//! FEAT-016 R-1: registration by the presented certificate, over the real listener (two hosts on
//! one port, mTLS), the binary's service and a fixed clock. Needs PostgreSQL: `make test-pg`.

mod support;

use serde_json::json;
use sigillr_model::UserId;
use sigillr_store::layout;
use support::{Options, TestCa, TestServer};

/// s1's certificate subject: it must never reach the registry.
const S1_SUBJECT: &str = "Sigillr Fixture Person One";

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn register_with_self_signed_cert_binds_key() {
    let server = TestServer::start().await;
    let s1 = server.client(Some("s1"));

    let res = s1
        .post_json(
            "/signup",
            json!({"user_id": "alice-1", "pseudonym": "Alice"}),
        )
        .await;
    assert_eq!(res.status, 201, "{}", res.body);
    assert_eq!(res.json()["commit"], server.head().to_string());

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
    let ops: Vec<&String> = changed
        .iter()
        .filter(|p| p.starts_with(&ops_dir) && p.ends_with(".yaml"))
        .collect();
    assert_eq!(ops.len(), 1, "{changed:?}");
    let op = String::from_utf8(server.read(ops[0]).expect("op")).unwrap();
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

/// T10's test: a CA-issued sign-up stores the revocation inputs of FEAT-017. With this build's
/// `NoCaChecks` every CA-issued certificate's status is unknown, so the sign-up is refused
/// (`certificate_status_unknown`) until FEAT-017's checker and its OCSP fixture land.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "FEAT-016 T10: needs FEAT-017's revocation checker and OCSP fixture"]
async fn register_with_ca_issued_cert_binds_key() {
    let server = TestServer::start_with(Options {
        accepted_issuers: Some(TestCa::root_path()),
        start: None,
    })
    .await;
    // The OCSP fixture answering `good` for ca_good is FEAT-017's (T5); it is not wired here.
    let client = server.client(Some("ca_good"));
    let res = client
        .post_json("/signup", json!({"user_id": "erika-ca"}))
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
