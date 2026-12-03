//! FEAT-029: token revocation (RFC 7009) and introspection (RFC 7662), over the real listener
//! and the binary's service. Needs PostgreSQL: `make test-pg`.

mod support;

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex, OnceLock};

use serde_json::{Value, json};
use sigillr_model::{By, Clock as _, UserId};
use sigillr_private::{Grant, RevokeReason};
use support::oidc::{
    CONFIDENTIAL_CLIENT, OidcAnswer, OidcTestClient, PUBLIC_CLIENT, REDIRECT, RpKind, jwks_of,
    jwt_claims, verifier,
};
use support::{CertClient, Options, TestCa, TestServer};
use time::Duration;

const OFFLINE: &str = "openid offline_access";
/// A second confidential client (fixture `s4`), registered only to be refused.
const OTHER_CLIENT: &str = "other";

// ---- logs ----

struct Capture(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for Capture {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Every log line any test of this binary writes, captured at `trace`.
fn captured_logs() -> Arc<Mutex<Vec<u8>>> {
    static LOGS: OnceLock<Arc<Mutex<Vec<u8>>>> = OnceLock::new();
    LOGS.get_or_init(|| {
        // MNT-005: one buffer per process, shared with the other files of tests/all.rs.
        let buf = sigillr_testkit::log_buffer();
        let sink = Arc::clone(&buf);
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::TRACE)
            .with_ansi(false)
            .with_writer(move || Capture(Arc::clone(&sink)))
            .finish();
        // Another file of the same program may have installed its capture already: it writes
        // to the same buffer.
        let _ = tracing::subscriber::set_global_default(subscriber);
        buf
    })
    .clone()
}

// ---- the server and the clients ----

/// A clients file with the public client `spa`, the confidential client `server` (fixture
/// `s3`), both allowed the refresh grant, and the confidential client `other` (fixture `s4`).
fn clients_file() -> (tempfile::TempDir, std::path::PathBuf) {
    let dir = tempfile::tempdir().expect("temp dir");
    let file = dir.path().join("clients.yaml");
    let (s3, s4) = (jwks_of("s3"), jwks_of("s4"));
    let yaml = format!(
        "clients:\n\
         \x20 - client_id: {PUBLIC_CLIENT}\n\
         \x20   client_name: Single page app\n\
         \x20   client_type: public\n\
         \x20   token_endpoint_auth_method: none\n\
         \x20   grant_types: [authorization_code, refresh_token]\n\
         \x20   redirect_uris: [{REDIRECT}]\n\
         \x20 - client_id: {CONFIDENTIAL_CLIENT}\n\
         \x20   client_name: Server app\n\
         \x20   client_type: confidential\n\
         \x20   token_endpoint_auth_method: self_signed_tls_client_auth\n\
         \x20   grant_types: [authorization_code, refresh_token]\n\
         \x20   redirect_uris: [{REDIRECT}]\n\
         \x20   jwks: {s3}\n\
         \x20 - client_id: {OTHER_CLIENT}\n\
         \x20   client_name: Other app\n\
         \x20   client_type: confidential\n\
         \x20   token_endpoint_auth_method: self_signed_tls_client_auth\n\
         \x20   redirect_uris: [{REDIRECT}]\n\
         \x20   jwks: {s4}\n"
    );
    std::fs::write(&file, yaml).expect("clients file");
    (dir, file)
}

async fn server() -> (TestServer, tempfile::TempDir) {
    let (dir, file) = clients_file();
    let s = TestServer::start_with_env(
        Options::default(),
        &[("SIGILLR_CLIENTS_FILE", file.to_str().expect("utf-8"))],
    )
    .await;
    (s, dir)
}

async fn sign_up(client: &CertClient, user_id: &str) {
    let res = client
        .post_json("/signup", support::with_ack(json!({ "user_id": user_id })))
        .await;
    assert_eq!(res.status, 201, "sign-up of {user_id}: {}", res.body);
}

fn user(id: &str) -> UserId {
    UserId::from_registry(id).expect("user id")
}

fn now_of(s: &TestServer) -> i64 {
    s.clock.now().unix_timestamp()
}

/// The tokens of one login or refresh.
struct Tokens {
    access: String,
    refresh: String,
}

fn tokens_of(res: &OidcAnswer) -> Tokens {
    assert_eq!(res.status, 200, "{}", res.body);
    let body = res.json();
    Tokens {
        access: body["access_token"]
            .as_str()
            .expect("access_token")
            .to_owned(),
        refresh: body["refresh_token"]
            .as_str()
            .expect("refresh_token")
            .to_owned(),
    }
}

/// Logs `person` in to `rp` with `offline_access`.
async fn login(s: &TestServer, rp: &OidcTestClient, person: &CertClient, n: u8) -> Tokens {
    let v = verifier(n);
    let code = rp
        .authorize_with(person, &v, "nn", &[("scope", OFFLINE)])
        .await;
    tokens_of(&rp.exchange(&code, &v, now_of(s)).await)
}

async fn refresh(s: &TestServer, rp: &OidcTestClient, rt: &str) -> OidcAnswer {
    rp.refresh(rt, None, None, now_of(s)).await
}

/// The URL of discovery member `name` that `rp` uses: the mTLS alias for a confidential
/// client, the public URL for a public one.
fn endpoint_of(rp: &OidcTestClient, name: &str) -> String {
    let v = match rp.kind {
        RpKind::Confidential(_) => &rp.discovery["mtls_endpoint_aliases"][name],
        RpKind::Public => &rp.discovery[name],
    };
    v.as_str()
        .unwrap_or_else(|| panic!("{name} advertised"))
        .to_owned()
}

/// POSTs `token` (with `extra` form fields) to `rp`'s endpoint `name`, naming `client_id`; a
/// public client sends a DPoP proof.
async fn post_token(
    s: &TestServer,
    rp: &OidcTestClient,
    name: &str,
    client_id: &str,
    token: &str,
    extra: &[(&str, &str)],
) -> OidcAnswer {
    let url = endpoint_of(rp, name);
    let mut form = vec![
        ("token".to_owned(), token.to_owned()),
        ("client_id".to_owned(), client_id.to_owned()),
    ];
    form.extend(
        extra
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned())),
    );
    let proof =
        matches!(rp.kind, RpKind::Public).then(|| rp.proof("POST", &url, None, None, now_of(s)));
    rp.push_to(&url, &form, proof).await
}

async fn revoke(
    s: &TestServer,
    rp: &OidcTestClient,
    token: &str,
    hint: Option<&str>,
) -> OidcAnswer {
    let extra: Vec<(&str, &str)> = hint.map(|h| ("token_type_hint", h)).into_iter().collect();
    post_token(s, rp, "revocation_endpoint", rp.client_id, token, &extra).await
}

async fn introspect_as(
    s: &TestServer,
    rp: &OidcTestClient,
    client_id: &str,
    token: &str,
) -> OidcAnswer {
    post_token(s, rp, "introspection_endpoint", client_id, token, &[]).await
}

/// The introspection answer for `token` by `rp` itself; it must be a `200`, never cached.
async fn introspect(s: &TestServer, rp: &OidcTestClient, token: &str) -> Value {
    let res = introspect_as(s, rp, rp.client_id, token).await;
    assert_eq!(res.status, 200, "{}", res.body);
    assert_eq!(res.cache_control.as_deref(), Some("no-store"));
    res.json()
}

/// A revocation answer: `200`, empty body, not cached.
fn assert_revoked(res: &OidcAnswer) {
    assert_eq!(res.status, 200, "{}", res.body);
    assert!(res.body.is_empty(), "an empty body: {}", res.body);
    assert_eq!(res.cache_control.as_deref(), Some("no-store"));
}

fn assert_inactive(v: &Value, what: &str) {
    assert_eq!(*v, json!({ "active": false }), "{what}");
}

fn assert_invalid_grant(res: &OidcAnswer) {
    assert_eq!(res.status, 400, "{}", res.body);
    assert_eq!(res.json()["error"], "invalid_grant", "{}", res.body);
}

/// The person's newest grant.
async fn grant_of(s: &TestServer, id: &str) -> Grant {
    s.service
        .private
        .grants()
        .list_for_user(&user(id))
        .await
        .expect("grants readable")
        .into_iter()
        .next()
        .expect("a grant")
}

fn keys_of(v: &Value) -> BTreeSet<String> {
    v.as_object().expect("an object").keys().cloned().collect()
}

// ---- R-1 ----

/// R-1: a refresh token revoked by its client is refused at the token endpoint afterwards and
/// its access token reads inactive; an access token revoked alone reads inactive (and userinfo
/// refuses it) while the refresh token still works; an unknown token and another client's
/// token both answer `200` and change nothing; an unknown hint is ignored; an unauthenticated
/// call is `401`; a public client revokes its own refresh token with its DPoP key; no token is
/// ever logged (B-031).
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn rfc7009_revokes_token() {
    let logs = captured_logs();
    let (s, _dir) = server().await;
    let alice = s.client(Some("s1"));
    sign_up(&alice, "revoke-alice").await;
    let srv = OidcTestClient::new(s.addr, RpKind::Confidential("s3")).await;
    let spa = OidcTestClient::new(s.addr, RpKind::Public).await;
    let mut seen: Vec<String> = Vec::new();

    let t1 = login(&s, &srv, &alice, 1).await;
    let theirs = login(&s, &spa, &alice, 2).await;
    seen.extend([
        t1.access.clone(),
        t1.refresh.clone(),
        theirs.refresh.clone(),
    ]);

    // Not authenticated: an unknown client.
    let res = post_token(&s, &srv, "revocation_endpoint", "nobody", &t1.refresh, &[]).await;
    assert_eq!(res.status, 401, "{}", res.body);
    assert_eq!(res.json()["error"], "invalid_client");

    // Unknown tokens and another client's token: 200, nothing changes.
    assert_revoked(&revoke(&s, &srv, "srt_not-a-token-we-issued", None).await);
    assert_revoked(&revoke(&s, &srv, "not even a token", Some("access_token")).await);
    assert_revoked(&revoke(&s, &srv, &theirs.refresh, Some("refresh_token")).await);
    let theirs = tokens_of(&refresh(&s, &spa, &theirs.refresh).await);
    seen.push(theirs.refresh.clone());

    // The access token alone, with an unknown hint: it reads inactive and userinfo refuses it;
    // the refresh token still works.
    assert_eq!(introspect(&s, &srv, &t1.access).await["active"], true);
    assert_revoked(&revoke(&s, &srv, &t1.access, Some("id_token")).await);
    assert_inactive(
        &introspect(&s, &srv, &t1.access).await,
        "a revoked access token",
    );
    let res = srv
        .call(
            &srv.userinfo_endpoint(),
            &format!("Bearer {}", t1.access),
            None,
        )
        .await;
    assert_eq!(res.status, 401, "userinfo refuses it: {}", res.body);
    s.clock.advance(Duration::minutes(1));
    let t2 = tokens_of(&refresh(&s, &srv, &t1.refresh).await);
    seen.extend([t2.access.clone(), t2.refresh.clone()]);
    assert!(grant_of(&s, "revoke-alice").await.revoked.is_none());

    // The refresh token: the grant ends, the token is refused, its access token is inactive.
    assert_eq!(introspect(&s, &srv, &t2.access).await["active"], true);
    assert_revoked(&revoke(&s, &srv, &t2.refresh, Some("refresh_token")).await);
    assert_invalid_grant(&refresh(&s, &srv, &t2.refresh).await);
    assert_inactive(
        &introspect(&s, &srv, &t2.access).await,
        "the grant's access token",
    );
    let grants = s
        .service
        .private
        .grants()
        .list_for_user(&user("revoke-alice"))
        .await
        .expect("grants readable");
    let ended = grants
        .iter()
        .find(|g| g.client_id == CONFIDENTIAL_CLIENT)
        .expect("the server's grant");
    assert_eq!(
        ended.revoked.map(|r| r.1),
        Some(RevokeReason::ClientRevoked)
    );
    // Repeating it is harmless.
    assert_revoked(&revoke(&s, &srv, &t2.refresh, None).await);

    // The other client's grant is untouched; its own revocation (public, DPoP) ends it.
    assert!(
        grants
            .iter()
            .any(|g| g.client_id == PUBLIC_CLIENT && g.revoked.is_none()),
        "the public client's grant is live"
    );
    assert_revoked(&revoke(&s, &spa, &theirs.refresh, None).await);
    assert_invalid_grant(&refresh(&s, &spa, &theirs.refresh).await);

    // No token was logged, nor stored as text.
    let text = String::from_utf8_lossy(&logs.lock().unwrap()).into_owned();
    assert!(
        text.contains("grant revoked by its client"),
        "the revocation is logged"
    );
    for t in &seen {
        assert!(!text.contains(t.as_str()), "a token in the log");
        assert!(
            s.db().rows_containing(t).is_empty(),
            "a token stored as text"
        );
    }
}

// ---- R-2 ----

/// R-2: a live token gives exactly `active`, `sub`, `client_id`, `scope` and `exp`, for an
/// access token and a refresh token alike; an unknown token gives exactly `{"active":false}`;
/// another client gets inactive for the token.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn rfc7662_reports_active_and_only_sub() {
    let (s, _dir) = server().await;
    let alice = s.client(Some("s1"));
    sign_up(&alice, "intro-alice").await;
    let srv = OidcTestClient::new(s.addr, RpKind::Confidential("s3")).await;
    let t = login(&s, &srv, &alice, 1).await;
    let five: BTreeSet<String> = ["active", "sub", "client_id", "scope", "exp"]
        .into_iter()
        .map(str::to_owned)
        .collect();

    let at = introspect(&s, &srv, &t.access).await;
    assert_eq!(keys_of(&at), five, "{at}");
    let claims = jwt_claims(&t.access);
    assert_eq!(at["active"], true);
    assert_eq!(at["sub"], "intro-alice");
    assert_eq!(at["client_id"], CONFIDENTIAL_CLIENT);
    assert_eq!(at["scope"], claims["scope"]);
    assert_eq!(at["exp"], claims["exp"]);

    let rt = introspect(&s, &srv, &t.refresh).await;
    assert_eq!(keys_of(&rt), five, "{rt}");
    assert_eq!(rt["active"], true);
    assert_eq!(rt["sub"], "intro-alice");
    assert_eq!(rt["client_id"], CONFIDENTIAL_CLIENT);
    assert_eq!(rt["scope"], OFFLINE);
    let g = grant_of(&s, "intro-alice").await;
    let end = g.expires_at.min(g.last_used_at + Duration::days(7));
    assert_eq!(rt["exp"], end.unix_timestamp());

    assert_inactive(
        &introspect(&s, &srv, "srt_unknown").await,
        "an unknown refresh token",
    );
    assert_inactive(
        &introspect(&s, &srv, "eyJ.not.ours").await,
        "an unknown access token",
    );

    let other = OidcTestClient::new(s.addr, RpKind::Confidential("s4")).await;
    for token in [&t.access, &t.refresh] {
        let res = introspect_as(&s, &other, OTHER_CLIENT, token).await;
        assert_eq!(res.status, 200, "{}", res.body);
        assert_inactive(&res.json(), "another client's token");
    }
    // Still active for its own client: introspection changes nothing.
    assert_eq!(introspect(&s, &srv, &t.access).await["active"], true);
}

/// R-2 support: a public client may not introspect (`401 invalid_client`), even with a valid
/// DPoP proof and its own token.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn introspection_requires_confidential_client() {
    let (s, _dir) = server().await;
    let alice = s.client(Some("s1"));
    sign_up(&alice, "public-alice").await;
    let spa = OidcTestClient::new(s.addr, RpKind::Public).await;
    let t = login(&s, &spa, &alice, 1).await;
    for token in [&t.access, &t.refresh] {
        let res = introspect_as(&s, &spa, PUBLIC_CLIENT, token).await;
        assert_eq!(res.status, 401, "{}", res.body);
        assert_eq!(res.json()["error"], "invalid_client");
        assert!(res.www_authenticate.is_some());
    }
}

// ---- R-3 ----

/// R-3: the same tokens read inactive after the user revokes the authorisation, after refresh
/// reuse, with the index down (and active again once it is back), and after a key revocation
/// committed with its grants not yet ended, which introspection does not end either.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn introspection_inactive_after_revocation() {
    let (s, _dir) = server().await;
    let alice = s.client(Some("s1"));
    sign_up(&alice, "r3-alice").await;
    let srv = OidcTestClient::new(s.addr, RpKind::Confidential("s3")).await;

    // The user revokes the authorisation.
    let t = login(&s, &srv, &alice, 1).await;
    assert_eq!(introspect(&s, &srv, &t.access).await["active"], true);
    let ended = s
        .service
        .private
        .grants()
        .revoke_for_client(
            &user("r3-alice"),
            CONFIDENTIAL_CLIENT,
            RevokeReason::User,
            s.clock.now(),
        )
        .await
        .expect("revoke");
    assert_eq!(ended.len(), 1);
    assert_inactive(
        &introspect(&s, &srv, &t.access).await,
        "after the user revoked: access",
    );
    assert_inactive(
        &introspect(&s, &srv, &t.refresh).await,
        "after the user revoked: refresh",
    );

    // Refresh reuse: the used token is inactive at once; presenting it ends the grant.
    let t1 = login(&s, &srv, &alice, 2).await;
    s.clock.advance(Duration::minutes(1));
    let t2 = tokens_of(&refresh(&s, &srv, &t1.refresh).await);
    assert_inactive(
        &introspect(&s, &srv, &t1.refresh).await,
        "a used refresh token",
    );
    assert_eq!(introspect(&s, &srv, &t2.refresh).await["active"], true);
    assert_invalid_grant(&refresh(&s, &srv, &t1.refresh).await);
    assert_inactive(
        &introspect(&s, &srv, &t2.refresh).await,
        "after reuse: the successor",
    );
    assert_inactive(
        &introspect(&s, &srv, &t2.access).await,
        "after reuse: its access token",
    );

    // The index down: inactive (fail closed), and active again once it is back.
    let t = login(&s, &srv, &alice, 3).await;
    s.db()
        .run_sql("ALTER TABLE sigillr_index.index_meta RENAME TO index_meta_down");
    assert_inactive(
        &introspect(&s, &srv, &t.access).await,
        "the index down: access",
    );
    assert_inactive(
        &introspect(&s, &srv, &t.refresh).await,
        "the index down: refresh",
    );
    s.db()
        .run_sql("ALTER TABLE sigillr_index.index_meta_down RENAME TO index_meta");
    assert_eq!(
        introspect(&s, &srv, &t.access).await["active"],
        true,
        "the index back"
    );
    assert!(
        grant_of(&s, "r3-alice").await.revoked.is_none(),
        "the grant was not ended"
    );

    // The login key revoked in the registry, the grant not yet ended.
    let account = &s.service.account;
    let c = account
        .registry
        .revoke_key(
            &user("r3-alice"),
            &TestCa::fingerprint("s1"),
            By::User,
            "user",
            None,
            s.clock.now(),
        )
        .expect("revoke");
    account
        .index
        .apply(&account.reader, c.commit)
        .await
        .expect("index applied");
    assert!(
        grant_of(&s, "r3-alice").await.revoked.is_none(),
        "not ended yet"
    );
    assert_inactive(
        &introspect(&s, &srv, &t.access).await,
        "the key revoked: access",
    );
    assert_inactive(
        &introspect(&s, &srv, &t.refresh).await,
        "the key revoked: refresh",
    );
    assert!(
        grant_of(&s, "r3-alice").await.revoked.is_none(),
        "introspection never ends the grant"
    );
}
