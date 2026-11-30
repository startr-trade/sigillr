//! FEAT-041 R-1, R-3: binding an SSH signing key by a signed challenge, over the real listener,
//! the binary's service and a fixed clock. Needs PostgreSQL: `make test-pg`.

mod support;

use serde_json::json;
use sigillr_model::{By, Clock, Fingerprint, UserId};
use sigillr_store::layout;
use ssh_key::private::Ed25519Keypair;
use ssh_key::{HashAlg, LineEnding, PrivateKey};
use support::client::csrf_for;
use support::{CertClient, TestServer};
use time::Duration;

fn ed25519(seed: u8, comment: &str) -> PrivateKey {
    let mut key = PrivateKey::from(Ed25519Keypair::from_seed(&[seed; 32]));
    key.set_comment(comment);
    key
}

fn line(key: &PrivateKey) -> String {
    key.public_key().to_openssh().expect("openssh")
}

fn sign(key: &PrivateKey, namespace: &str, msg: &str) -> String {
    key.sign(namespace, HashAlg::Sha512, msg.as_bytes())
        .expect("sign")
        .to_pem(LineEnding::LF)
        .expect("pem")
}

fn fingerprint(key: &PrivateKey) -> Fingerprint {
    Fingerprint::of_ssh_blob(&key.public_key().to_bytes().expect("blob"))
}

/// Signs up `cert` as `user_id` (with the notice acknowledged) and returns its client.
async fn signed_up(server: &TestServer, cert: &str, user_id: &str) -> CertClient {
    let c = server.client(Some(cert));
    let r = c
        .post_json("/signup", support::with_ack(json!({ "user_id": user_id })))
        .await;
    assert_eq!(r.status, 201, "{}", r.body);
    c
}

/// A challenge the page issued: its id, its message, and the bind form's token.
struct Issued {
    id: String,
    message: String,
    csrf: String,
}

fn between<'a>(html: &'a str, start: &str, end: &str) -> &'a str {
    let at = html
        .find(start)
        .unwrap_or_else(|| panic!("no {start}: {html}"))
        + start.len();
    let rest = &html[at..];
    &rest[..rest.find(end).expect("end")]
}

async fn challenge(c: &CertClient) -> Issued {
    let page = c.get("/me/signing-keys").await;
    assert_eq!(page.status, 200, "{}", page.body);
    let token = csrf_for(&page.body, "/me/signing-keys/challenge");
    let r = c
        .post_form(
            "/me/signing-keys/challenge",
            &format!("csrf={token}&kind=ssh"),
            false,
        )
        .await;
    assert_eq!(r.status, 200, "{}", r.body);
    let pre = r.body.find("<pre").expect("pre");
    Issued {
        id: between(&r.body, "name=\"challenge_id\" value=\"", "\"").to_owned(),
        message: between(&r.body[pre..], ">", "</pre>").to_owned(),
        csrf: csrf_for(&r.body, "/me/signing-keys"),
    }
}

async fn submit(c: &CertClient, i: &Issued, public_key: &str, signature: &str) -> (u16, String) {
    let form = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("csrf", &i.csrf)
        .append_pair("challenge_id", &i.id)
        .append_pair("public_key", public_key)
        .append_pair("signature", signature)
        .finish();
    let r = c.post_form("/me/signing-keys", &form, false).await;
    (r.status.as_u16(), r.body)
}

/// R-1: a logged-in person asks for a challenge, signs it with an Ed25519 key in namespace
/// `sigillr` and sends it back: one commit holds `keys/ssh-<hex>.yaml` and a `bind` op, and the
/// key's comment is gone.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn ssh_key_bound_by_signed_challenge() {
    let server = TestServer::start().await;
    let alice = signed_up(&server, "s1", "alice-1").await;
    let user = UserId::from_registry("alice-1").expect("user id");
    let key = ed25519(21, "alice@example.org");
    let fp = fingerprint(&key);

    let i = challenge(&alice).await;
    assert!(i.message.starts_with("sigillr-bind-v1\n"), "{}", i.message);
    assert!(i.message.contains("\nuser: alice-1\nkind: ssh\n"));
    let before = server.head();
    let (status, body) = submit(&alice, &i, &line(&key), &sign(&key, "sigillr", &i.message)).await;
    assert_eq!(status, 303, "{body}");
    assert_ne!(server.head(), before);

    let changed = server.changed_by_head();
    let key_file = format!(
        "{}/keys/{}.yaml",
        layout::identity_dir(&user),
        fp.file_name()
    );
    assert!(changed.contains(&key_file), "{changed:?}");
    let ops: Vec<&String> = changed
        .iter()
        .filter(|p| p.starts_with(&format!("{}/", layout::ops_dir(&user))) && p.ends_with(".yaml"))
        .collect();
    assert_eq!(ops.len(), 1, "{changed:?}");
    let op = String::from_utf8(server.read(ops[0]).expect("op")).expect("utf-8");
    assert!(op.contains("op: bind"), "{op}");
    assert!(op.contains(&format!("challenge: {}", i.id)), "{op}");
    let record = String::from_utf8(server.read(&key_file).expect("key")).expect("utf-8");
    assert!(record.contains("type: ssh"), "{record}");
    assert!(record.contains("usage: signing"), "{record}");
    assert!(
        !record.contains("example.org"),
        "the comment was kept: {record}"
    );
    assert!(server.files_containing("alice@example.org").is_empty());
    assert_eq!(server.owner_of(&fp), Some(user));

    let page = alice.get("/me/signing-keys").await;
    assert!(page.body.contains(&fp.to_string()), "{}", page.body);
}

/// R-3: a signature over other bytes, a wrong namespace, the same challenge twice, an expired
/// challenge, another user's challenge, a key already bound elsewhere and a revoked key are each
/// refused, with nothing committed.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn bad_or_replayed_challenge_refused() {
    let server = TestServer::start().await;
    let alice = signed_up(&server, "s1", "alice-1").await;
    let bob = signed_up(&server, "s2", "bob-1").await;
    let key = ed25519(31, "");
    let refused = |what: &str, got: (u16, String), want: u16, head: sigillr_model::CommitId| {
        assert_eq!(got.0, want, "{what}: {}", got.1);
        assert_eq!(server.head(), head, "{what}: something was committed");
    };

    // A signature over other bytes.
    let i = challenge(&alice).await;
    let head = server.head();
    let got = submit(
        &alice,
        &i,
        &line(&key),
        &sign(&key, "sigillr", "other bytes\n"),
    )
    .await;
    refused("other bytes", got, 422, head);
    // The same challenge again, now with a good signature: it was spent.
    let got = submit(&alice, &i, &line(&key), &sign(&key, "sigillr", &i.message)).await;
    refused("replayed", got, 400, head);

    // A wrong namespace.
    let i = challenge(&alice).await;
    let got = submit(&alice, &i, &line(&key), &sign(&key, "git", &i.message)).await;
    refused("namespace", got, 422, head);

    // An expired challenge.
    let i = challenge(&alice).await;
    server.clock.advance(Duration::minutes(11));
    let got = submit(&alice, &i, &line(&key), &sign(&key, "sigillr", &i.message)).await;
    refused("expired", got, 400, head);

    // Another user's challenge.
    let theirs = challenge(&bob).await;
    let mine = challenge(&alice).await;
    let stolen = Issued {
        id: theirs.id.clone(),
        message: theirs.message.clone(),
        csrf: mine.csrf.clone(),
    };
    let got = submit(
        &alice,
        &stolen,
        &line(&key),
        &sign(&key, "sigillr", &theirs.message),
    )
    .await;
    refused("another user's", got, 400, head);

    // A key already bound elsewhere.
    let i = challenge(&alice).await;
    let (status, body) = submit(&alice, &i, &line(&key), &sign(&key, "sigillr", &i.message)).await;
    assert_eq!(status, 303, "{body}");
    let head = server.head();
    let i = challenge(&bob).await;
    let got = submit(&bob, &i, &line(&key), &sign(&key, "sigillr", &i.message)).await;
    refused("bound elsewhere", got, 409, head);

    // A revoked key.
    let alice_id = UserId::from_registry("alice-1").expect("user id");
    let c = server
        .service
        .registry
        .revoke_key(
            &alice_id,
            &fingerprint(&key),
            By::User,
            "user",
            None,
            server.clock.now(),
        )
        .expect("revoke");
    assert_ne!(c.commit.to_string(), head.to_string());
    let head = server.head();
    let i = challenge(&bob).await;
    let got = submit(&bob, &i, &line(&key), &sign(&key, "sigillr", &i.message)).await;
    refused("revoked", got, 409, head);
}
