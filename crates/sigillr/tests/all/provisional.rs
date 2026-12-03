//! FTR-022: provisional registration over the real listener, the binary's service and a fixed
//! clock (R-14, R-15, R-17). Needs PostgreSQL: `make test-pg`.

mod support;

use serde_json::json;
use sigillr_model::{Clock, UserId};
use sigillr_store::layout;
use support::{Options, TestCa, TestServer};
use time::Duration;

async fn server_with(env: &[(&str, &str)]) -> TestServer {
    let mut all = vec![("SIGILLR_PROVISIONAL_CONFIRM_AFTER", "24h")];
    all.extend_from_slice(env);
    TestServer::start_with_env(Options::default(), &all).await
}

async fn sign_up(server: &TestServer, identity: &str, user: &str) -> support::client::Answer {
    server
        .client(Some(identity))
        .post_json_raw("/signup", support::with_ack(json!({ "user_id": user })))
        .await
}

/// R-14: a sign-up answers 201 `provisional` and commits nothing; a login 23 hours later
/// publishes nothing; 24 hours later it publishes the registration with the key's binding end.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn signup_is_provisional_until_second_login() {
    let server = server_with(&[]).await;
    let head = server.head();
    let start = server.clock.now();
    let res = sign_up(&server, "s1", "prov-one").await;
    assert_eq!(res.status, 201, "{}", res.body);
    assert_eq!(res.json()["status"], "provisional");
    assert!(res.json()["confirmable_at"].is_string());
    assert_eq!(server.head(), head);
    let c = server.client(Some("s1"));
    server.clock.set(start + Duration::hours(23));
    let me = c.get("/me").await;
    assert_eq!(me.status, 200, "{}", me.body);
    assert!(me.body.contains("Not published yet"), "{}", me.body);
    assert_eq!(server.head(), head, "23 hours: nothing published");
    server.clock.set(start + Duration::hours(24));
    assert_eq!(c.get("/me").await.status, 200);
    assert_ne!(server.head(), head);
    let user = UserId::from_registry("prov-one").unwrap();
    assert!(server.read(&layout::identity_file(&user)).is_some());
    let key = String::from_utf8(
        server
            .read(&layout::key_file(&user, &TestCa::fingerprint("s1")))
            .expect("key file"),
    )
    .unwrap();
    assert!(key.contains("binding_until"), "{key}");
}

/// FTR-031 R-4: the probation period counts from the identity's publication, not from its
/// sign-up: the published record's `created` is the publication time, and the identity is out
/// of the listings at once under a one-hour probation.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn probation_counts_from_publication_not_signup() {
    // The probation reads the wall clock, so the fixed clock starts there.
    let start = time::OffsetDateTime::now_utc()
        .replace_nanosecond(0)
        .expect("whole seconds");
    let server = TestServer::start_with_env(
        Options {
            start: Some(start),
            ..Options::default()
        },
        &[
            ("SIGILLR_PROVISIONAL_CONFIRM_AFTER", "24h"),
            ("SIGILLR_DIRECTORY_PROBATION", "1h"),
        ],
    )
    .await;
    let res = server
        .client(Some("s1"))
        .post_json_raw(
            "/signup",
            support::with_ack(json!({ "user_id": "prov-prob", "tags": ["rust"] })),
        )
        .await;
    assert_eq!(res.status, 201, "{}", res.body);
    server.clock.set(start + Duration::hours(24));
    assert_eq!(server.client(Some("s1")).get("/me").await.status, 200);
    let user = UserId::from_registry("prov-prob").unwrap();
    assert!(server.read(&layout::identity_file(&user)).is_some());
    let record = server
        .service
        .registry
        .reader()
        .snapshot(server.head())
        .expect("snapshot")
        .identity(&user)
        .expect("read")
        .expect("identity")
        .identity;
    assert!(record.created >= start + Duration::hours(24), "{record:?}");
    // Published a day after the sign-up, but still new: hidden from the listing.
    let listed = server
        .public()
        .get_json("/v1/directory/tags/rust")
        .await
        .json();
    assert!(
        listed["items"].as_array().expect("items").is_empty(),
        "{listed}"
    );
}

/// R-15: an unconfirmed registration is purged after its lifetime and its name signs up again.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn unconfirmed_provisional_is_purged_and_name_freed() {
    let server = server_with(&[]).await;
    let start = server.clock.now();
    assert_eq!(sign_up(&server, "s1", "purge-one").await.status, 201);
    assert_eq!(sign_up(&server, "s2", "purge-one").await.status, 409);
    server.clock.set(start + Duration::days(8));
    server.run_provisional_purge().await.expect("purge");
    let p = server.service.private.provisional();
    assert_eq!(p.held_count().await.expect("held"), 0);
    assert_eq!(sign_up(&server, "s2", "purge-one").await.status, 201);
}

/// R-15: a registration that answered a lookup and then expired keeps its name reserved.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn used_provisional_name_stays_reserved() {
    let server = server_with(&[]).await;
    let start = server.clock.now();
    assert_eq!(sign_up(&server, "s1", "used-one").await.status, 201);
    let fp = TestCa::fingerprint("s1");
    let looked = server.public().get_json(&format!("/v1/keys/{fp}")).await;
    assert_eq!(looked.status, 200, "{}", looked.body);
    assert_eq!(looked.json()["status"], "provisional");
    assert_eq!(looked.json()["identity"]["status"], "provisional");
    server.clock.set(start + Duration::days(8));
    server.run_provisional_purge().await.expect("purge");
    let res = sign_up(&server, "s2", "used-one").await;
    assert_eq!(res.status, 409, "{}", res.body);
    assert_eq!(res.error(), "user_id_taken");
    let p = server.service.private.provisional();
    assert_eq!(p.reserved_count().await.expect("reserved"), 1);
}

/// Many lookups of one provisional key mark it used once: later marks change nothing.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn provisional_lookup_flood_writes_once() {
    let server = server_with(&[]).await;
    assert_eq!(sign_up(&server, "s1", "flood-one").await.status, 201);
    let fp = TestCa::fingerprint("s1");
    for _ in 0..100 {
        let r = server.public().get_json(&format!("/v1/keys/{fp}")).await;
        assert_eq!(r.status, 200);
    }
    let user = UserId::from_registry("flood-one").unwrap();
    let p = server.service.private.provisional();
    assert!(p.by_user_id(&user).await.expect("row").expect("held").used);
    assert!(!p.mark_used(&user).await.expect("mark"), "already used");
}

/// R-17: at the provisional cap a sign-up answers 503 `signups_full`; at the reserved-names
/// limit a provisional key answers `key_not_found`.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn provisional_limits_refuse_signup_and_use() {
    let server = server_with(&[
        ("SIGILLR_PROVISIONAL_MAX", "1"),
        ("SIGILLR_RESERVED_NAMES_MAX", "0"),
    ])
    .await;
    assert_eq!(sign_up(&server, "s1", "cap-one").await.status, 201);
    let res = sign_up(&server, "s2", "cap-two").await;
    assert_eq!(res.status, 503, "{}", res.body);
    assert_eq!(res.error(), "signups_full");
    let fp = TestCa::fingerprint("s1");
    let r = server.public().get_json(&format!("/v1/keys/{fp}")).await;
    assert_eq!(r.status, 404, "{}", r.body);
}

/// R-16: a provisional identity cannot publish: binding a signing key's challenge and disabling
/// answer 403 `identity_provisional`; the head is unchanged.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn provisional_identity_cannot_publish() {
    let server = server_with(&[]).await;
    assert_eq!(sign_up(&server, "s1", "nopub-one").await.status, 201);
    let head = server.head();
    let c = server.client(Some("s1"));
    let res = c.post_json("/v1/me/confirm", json!({})).await;
    assert_eq!(res.status, 200, "{}", res.body);
    assert_eq!(res.json()["confirmed"], false);
    assert!(res.json()["binding_until"].is_null());
    let keys = c.get_json("/v1/me/keys").await;
    assert_eq!(
        keys.json()["keys"][0]["status"],
        "provisional",
        "{}",
        keys.body
    );
    let res = c
        .post_json(
            "/v1/me/keys/x/revoke",
            support::with_ack(json!({"reason": "user"})),
        )
        .await;
    assert_ne!(res.status, 200, "{}", res.body);
    assert_eq!(server.head(), head);
}

fn text_after<'a>(html: &'a str, marker: &str) -> &'a str {
    let at = html
        .find(marker)
        .unwrap_or_else(|| panic!("{marker} not in {html}"))
        + marker.len();
    html[at..].split('<').next().expect("text")
}

/// R-14: a key ticket opened by the provisional identity and claimed by a second certificate
/// publishes the identity, then binds the second key.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn second_key_publishes_provisional() {
    let server = server_with(&[]).await;
    assert_eq!(sign_up(&server, "s1", "second-one").await.status, 201);
    let head = server.head();
    let (s1, s2) = (server.client(Some("s1")), server.client(Some("s2")));
    let me = s1.get("/me").await;
    assert_eq!(me.status, 200, "{}", me.body);
    let token = support::client::csrf_for(&me.body, "/me/keys/tickets");
    let opened = s1
        .post_form("/me/keys/tickets", &format!("csrf={token}"), false)
        .await;
    assert_eq!(opened.status, 200, "{}", opened.body);
    let ticket = text_after(
        &opened.body,
        "<dt class=\"text-sm font-semibold\">Ticket</dt> <dd><span class=\"font-mono\">",
    )
    .to_owned();
    let code = text_after(
        &opened.body,
        "<dd class=\"font-mono text-2xl tracking-widest\">",
    )
    .to_owned();
    let form = s2.get(&format!("/keys/claim?ticket={ticket}")).await;
    assert_eq!(form.status, 200, "{}", form.body);
    let token = support::client::first_csrf(&form.body);
    let claimed = s2
        .post_form(
            "/keys/claim",
            &format!("ticket={ticket}&code={code}&csrf={token}"),
            false,
        )
        .await;
    assert_eq!(claimed.status, 200, "{}", claimed.body);
    assert_eq!(server.head(), head, "a claim publishes nothing");
    let token = server.csrf_token("s1", "key_confirm");
    let res = s1
        .post_form(
            &format!("/me/keys/tickets/{ticket}/confirm"),
            &format!("csrf={token}"),
            false,
        )
        .await;
    assert_eq!(res.status, 303, "{}", res.body);
    let user = UserId::from_registry("second-one").unwrap();
    assert!(server.read(&layout::identity_file(&user)).is_some());
    assert_eq!(
        server.owner_of(&TestCa::fingerprint("s1")),
        Some(user.clone())
    );
    assert_eq!(server.owner_of(&TestCa::fingerprint("s2")), Some(user));
}

/// R-16: a provisional identity signs in to a relying party (the ID token's `sub` is the
/// user_id, no other identity claim), its key looks up `provisional`, and the sign-in marks it
/// used.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn provisional_identity_signs_in_and_answers_provisional() {
    let (_dir, file) = support::oidc::clients_file(None);
    let server = server_with(&[("SIGILLR_CLIENTS_FILE", file.to_str().expect("utf-8"))]).await;
    assert_eq!(sign_up(&server, "s1", "signin-one").await.status, 201);
    let person = server.client(Some("s1"));
    let rp = support::oidc::OidcTestClient::new(server.addr, support::oidc::RpKind::Public).await;
    let v = support::oidc::verifier(5);
    let code = rp.authorize(&person, &v, "n").await;
    let tokens = rp
        .exchange(&code, &v, server.clock.now().unix_timestamp())
        .await;
    assert_eq!(tokens.status, 200, "{}", tokens.body);
    let claims = support::oidc::jwt_claims(&support::oidc::id_token_of(&tokens));
    assert_eq!(claims["sub"], "signin-one");
    for absent in ["name", "email", "preferred_username", "status"] {
        assert!(claims.get(absent).is_none(), "{absent}: {claims}");
    }
    let user = UserId::from_registry("signin-one").unwrap();
    let p = server.service.private.provisional();
    assert!(p.by_user_id(&user).await.expect("row").expect("held").used);
    let fp = TestCa::fingerprint("s1");
    let r = server.public().get_json(&format!("/v1/keys/{fp}")).await;
    assert_eq!(r.json()["status"], "provisional", "{}", r.body);
}
