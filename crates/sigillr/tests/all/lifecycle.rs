//! FTR-022: binding life and parking over the real listener, the binary's service and a fixed
//! clock (R-1 to R-6, R-8, R-9). Needs PostgreSQL: `make test-pg`.

mod support;

use serde_json::json;
use sigillr_model::{Clock as _, UserId};
use sigillr_store::layout;
use support::{TestCa, TestServer};
use time::Duration;

/// Signs `user` up with `identity`'s certificate and publishes it; returns the key's binding end.
async fn published(server: &TestServer, identity: &str, user: &str) -> time::OffsetDateTime {
    let res =
        support::sign_up_published(&server.client(Some(identity)), json!({ "user_id": user }))
            .await;
    assert_eq!(res.status, 201, "{}", res.body);
    binding_until(server, identity).await
}

async fn binding_until(server: &TestServer, identity: &str) -> time::OffsetDateTime {
    let fp = TestCa::fingerprint(identity);
    let (answer, _) = server.service.index.key(&fp).await.expect("index");
    answer
        .expect("bound")
        .key
        .binding_until
        .expect("a binding end")
}

fn confirm_ops(server: &TestServer, user: &str) -> usize {
    let dir = layout::ops_dir(&UserId::from_registry(user).expect("user id"));
    server
        .files_containing("op: confirm")
        .iter()
        .filter(|p| p.contains(&dir))
        .count()
}

/// Sets `identity`'s key's binding end to `end`, as a confirmation writes it, and brings the
/// index up to it. Lookups compute statuses at the real time, so the end is set relative to it.
async fn set_binding_end(
    server: &TestServer,
    user: &str,
    identity: &str,
    end: time::OffsetDateTime,
) {
    let fp = TestCa::fingerprint(identity);
    let account = &server.service.account;
    account
        .commit_and_index(&UserId::from_registry(user).unwrap(), move |e| {
            let mut k = e.key(&fp).cloned().expect("key");
            k.binding_until = Some(end);
            e.put_key(k)
        })
        .await
        .expect("commit");
}

/// R-1: past its binding end a key looks up `lapsed`, with `binding_until`; before it, the
/// answer is never cached past the end.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn lookup_reports_lapsed_key() {
    let server = TestServer::start().await;
    published(&server, "s1", "lapse-one").await;
    let fp = TestCa::fingerprint("s1");
    let real = time::OffsetDateTime::now_utc();
    set_binding_end(&server, "lapse-one", "s1", real + Duration::seconds(30)).await;
    let res = server.public().get_json(&format!("/v1/keys/{fp}")).await;
    assert_eq!(res.json()["status"], "active", "{}", res.body);
    let cache = res
        .header("cache-control")
        .expect("cache-control")
        .to_owned();
    let age: u32 = cache
        .rsplit('=')
        .next()
        .and_then(|n| n.parse().ok())
        .expect("max-age");
    assert!(age <= 30, "{cache}");
    set_binding_end(&server, "lapse-one", "s1", real - Duration::days(1)).await;
    let res = server.public().get_json(&format!("/v1/keys/{fp}")).await;
    assert_eq!(res.json()["status"], "lapsed", "{}", res.body);
    assert!(res.json()["binding_until"].is_string(), "{}", res.body);
}

/// R-2: two logins at once in the window commit one confirm op; the new end is the login time
/// plus the binding life.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn login_in_window_confirms_once() {
    let server = TestServer::start().await;
    let end = published(&server, "s1", "window-one").await;
    let now = end - Duration::days(59);
    server.clock.set(now);
    let (a, b) = (server.client(Some("s1")), server.client(Some("s1")));
    let (ra, rb) = tokio::join!(a.get("/me"), b.get("/me"));
    assert_eq!(ra.status, 200, "{}", ra.body);
    assert_eq!(rb.status, 200, "{}", rb.body);
    assert_eq!(confirm_ops(&server, "window-one"), 1);
    assert_eq!(
        binding_until(&server, "s1").await,
        now + Duration::days(395)
    );
}

/// R-2: a login with a lapsed key answers 200 and commits the confirmation.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn login_with_lapsed_key_confirms_it() {
    let server = TestServer::start().await;
    let end = published(&server, "s1", "lapsed-one").await;
    server.clock.set(end + Duration::days(10));
    let res = server.client(Some("s1")).get("/me").await;
    assert_eq!(res.status, 200, "{}", res.body);
    assert!(res.body.contains("Confirmed until"), "{}", res.body);
    assert_eq!(confirm_ops(&server, "lapsed-one"), 1);
}

/// R-3: logins outside the window leave the registry head unchanged.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn login_outside_window_writes_nothing() {
    let server = TestServer::start().await;
    let end = published(&server, "s1", "outside-one").await;
    server.clock.set(end - Duration::days(61));
    let head = server.head();
    let c = server.client(Some("s1"));
    for _ in 0..100 {
        assert_eq!(c.get("/v1/me/keys").await.status, 200);
    }
    assert_eq!(server.head(), head, "no login outside the window writes");
}

/// R-4: `POST /v1/me/confirm` with a due key answers `confirmed: true` and the later end; again,
/// `confirmed: false`.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn cli_confirm_route_confirms_due_key() {
    let server = TestServer::start().await;
    let end = published(&server, "s1", "cli-one").await;
    server.clock.set(end - Duration::days(10));
    let c = server.client(Some("s1"));
    let res = c.post_json("/v1/me/confirm", json!({})).await;
    assert_eq!(res.status, 200, "{}", res.body);
    assert_eq!(res.json()["confirmed"], true, "{}", res.body);
    let later = res.json()["binding_until"]
        .as_str()
        .expect("end")
        .to_owned();
    assert!(later > sigillr_model::format::rfc3339(end).unwrap());
    let res = c.post_json("/v1/me/confirm", json!({})).await;
    assert_eq!(res.json()["confirmed"], false, "{}", res.body);
    assert_eq!(res.json()["binding_until"], later.as_str());
    let keys = c.get_json("/v1/me/keys").await;
    assert_eq!(keys.json()["keys"][0]["due"], false, "{}", keys.body);
}

/// R-5: an identity with no valid key left shows the date it will be parked.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn me_page_warns_before_lapse() {
    let server = TestServer::start().await;
    let end = published(&server, "s1", "warn-one").await;
    server.clock.set(end - Duration::days(1));
    let res = server.client(Some("s1")).get("/me").await;
    assert_eq!(res.status, 200, "{}", res.body);
    assert!(res.body.contains("Confirmed until"), "{}", res.body);
    assert!(res.body.contains("Bound until"), "{}", res.body);
}

async fn park(server: &TestServer, user: &str) -> time::OffsetDateTime {
    let end = published(server, "s1", user).await;
    server.clock.set(end + Duration::days(366));
    server.run_identity_park().await.expect("park run");
    end
}

/// R-6: an identity whose only key lapsed 366 days ago is parked: the head keeps `parked.yaml`,
/// the park op and the fingerprint file; the previous head still holds `identity.yaml`.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn park_job_parks_identity_without_valid_key() {
    let server = TestServer::start().await;
    let user = UserId::from_registry("park-one").unwrap();
    let end = published(&server, "s1", "park-one").await;
    let before = server.head();
    server.clock.set(end + Duration::days(364));
    server.run_identity_park().await.expect("park run");
    assert_eq!(server.head(), before, "364 days: not yet");
    server.clock.set(end + Duration::days(366));
    server.run_identity_park().await.expect("park run");
    assert_ne!(server.head(), before);
    assert!(server.read(&layout::parked_file(&user)).is_some());
    assert!(server.read(&layout::identity_file(&user)).is_none());
    assert!(
        server
            .read(&layout::fingerprint_file(&TestCa::fingerprint("s1")))
            .is_some()
    );
    // Parked once: another run changes nothing.
    let parked = server.head();
    server.run_identity_park().await.expect("park run");
    assert_eq!(server.head(), parked);
}

/// R-8: the parked key and user_id answer 200 with the last status, `parked` and
/// `parked_since`; REST and gRPC answer alike through the same lookup.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn lookup_of_parked_key_answers_parked() {
    let server = TestServer::start().await;
    park(&server, "parked-one").await;
    let fp = TestCa::fingerprint("s1");
    let key = server.public().get_json(&format!("/v1/keys/{fp}")).await;
    assert_eq!(key.status, 200, "{}", key.body);
    let k = key.json();
    assert_eq!(k["status"], "lapsed", "{}", key.body);
    assert_eq!(k["identity"]["status"], "parked");
    assert!(k["identity"]["parked_since"].is_string());
    let id = server.public().get_json("/v1/identities/parked-one").await;
    assert_eq!(id.status, 200, "{}", id.body);
    assert_eq!(id.json()["identity"]["status"], "parked");
    assert_eq!(id.json()["keys"][0]["status"], "lapsed");
}

/// R-9: the parked login is refused `identity_parked`; `POST /me/unpark` restores the identity
/// and confirms the key.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn unpark_restores_identity_and_confirms_key() {
    let server = TestServer::start().await;
    park(&server, "unpark-one").await;
    let c = server.client(Some("s1"));
    let refused = c.get_json("/v1/me/keys").await;
    assert_eq!(refused.status, 403, "{}", refused.body);
    assert_eq!(refused.error(), "identity_parked");
    assert_eq!(refused.json()["key_status"], "lapsed");
    let res = c
        .post_json("/me/unpark", support::with_ack(json!({})))
        .await;
    assert_eq!(res.status, 200, "{}", res.body);
    assert_eq!(res.json()["user_id"], "unpark-one");
    let user = UserId::from_registry("unpark-one").unwrap();
    assert!(server.read(&layout::identity_file(&user)).is_some());
    assert!(server.read(&layout::parked_file(&user)).is_none());
    let fp = TestCa::fingerprint("s1");
    let key = server.public().get_json(&format!("/v1/keys/{fp}")).await;
    assert_eq!(key.json()["status"], "active", "{}", key.body);
    assert_eq!(c.get("/me").await.status, 200);
}

/// R-12: a registry written without the lifecycle policy gets one `lifecycle policy` commit at
/// the service's first start, `legacy_binding_until` = start + 395 days, and every old key reports
/// that binding end; a second start writes nothing.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn upgrade_gives_existing_keys_a_first_confirmation_date() {
    let mut setup = support::Setup::new();
    let old = setup.register_n(2, support::server::START);
    setup.record(old).await;
    let server = setup
        .start(support::Options::default())
        .await
        .expect("starts");
    let head = server.head();
    assert_ne!(head, old);
    let reader = server.service.registry.reader();
    let policy = reader
        .snapshot(head)
        .expect("snapshot")
        .lifecycle()
        .expect("read")
        .expect("written");
    assert_eq!(
        policy.legacy_binding_until,
        support::server::START + Duration::days(395)
    );
    let parent = reader.snapshot(old).expect("snapshot");
    assert!(parent.lifecycle().expect("read").is_none());
    for i in 1..=2 {
        let id = sigillr_testkit::fixtures::user_id(i);
        let (answer, _) = server.service.index.identity(&id).await.expect("index");
        let keys = answer.expect("identity").keys;
        assert_eq!(
            keys[0].binding_until,
            Some(policy.legacy_binding_until),
            "{id}"
        );
    }
    // A second start writes nothing: the start's write finds the policy at head.
    let again = server
        .service
        .registry
        .write_lifecycle_policy(&policy, server.clock.now())
        .expect("write");
    assert!(again.is_none(), "a second start writes nothing");
    assert_eq!(server.head(), head);
}

/// R-6: two park runs at once (the scheduler's job lock, as two replicas take it) park each
/// candidate once.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn park_job_is_safe_with_two_replicas() {
    let server = TestServer::start().await;
    let end = published(&server, "s1", "twice-one").await;
    published(&server, "s2", "twice-two").await;
    server.clock.set(end + Duration::days(367));
    let (a, b) = tokio::join!(server.run_identity_park(), server.run_identity_park());
    a.expect("first run");
    b.expect("second run");
    server.run_identity_park().await.expect("third run");
    for user in ["twice-one", "twice-two"] {
        let dir = layout::ops_dir(&UserId::from_registry(user).unwrap());
        let parks = server
            .files_containing("op: park")
            .iter()
            .filter(|p| p.contains(&dir))
            .count();
        assert_eq!(parks, 1, "{user} parked once");
    }
}

/// R-10: logins outside the confirmation window and lookups write nothing to the registry, nor
/// to the provisional tables of the private store.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn no_login_time_is_stored() {
    let server = TestServer::start().await;
    let end = published(&server, "s1", "quiet-one").await;
    server.clock.set(end - Duration::days(200));
    let head = server.head();
    let p = server.service.private.provisional();
    let counts = (
        p.held_count().await.unwrap(),
        p.reserved_count().await.unwrap(),
    );
    let c = server.client(Some("s1"));
    let fp = TestCa::fingerprint("s1");
    for _ in 0..20 {
        assert_eq!(c.get("/me").await.status, 200);
        let r = server.public().get_json(&format!("/v1/keys/{fp}")).await;
        assert_eq!(r.status, 200);
    }
    assert_eq!(server.head(), head);
    assert_eq!(
        (
            p.held_count().await.unwrap(),
            p.reserved_count().await.unwrap()
        ),
        counts
    );
}
