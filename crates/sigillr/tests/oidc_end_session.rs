//! FTR-009: RP-Initiated Logout 1.0 on the certificate host. Ending a relying party's
//! authorisation needs a verified ID token hint, the person's certificate for the same `sub`, and
//! their confirmation. Over the real listener and the binary's service. Needs PostgreSQL:
//! `make test-pg`.

mod support;

use serde_json::json;
use sigillr_model::{Clock as _, UserId};
use sigillr_private::{Grant, RevokeReason};
use support::oidc::{
    OidcTestClient, REDIRECT, RpKind, hidden, id_token_of, logout_path, unescape, verifier,
};
use support::{CertClient, Options, TestServer};
use time::Duration;

const CLIENT_A: &str = "rpa";
const CLIENT_B: &str = "rpb";
const BYE: &str = "https://a.example/bye";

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

/// Two public clients that may refresh; A registers a post-logout redirect URI.
fn clients_file() -> (tempfile::TempDir, std::path::PathBuf) {
    let dir = tempfile::tempdir().expect("temp dir");
    let file = dir.path().join("clients.yaml");
    let mut yaml = String::from("clients:\n");
    for (id, name) in [(CLIENT_A, "Alpha app"), (CLIENT_B, "Beta app")] {
        yaml.push_str(&format!(
            "  - client_id: {id}\n    client_name: {name}\n    token_endpoint_auth_method: none\n    grant_types: [authorization_code, refresh_token]\n    redirect_uris: [{REDIRECT}]\n"
        ));
        if id == CLIENT_A {
            yaml.push_str(&format!("    post_logout_redirect_uris: [{BYE}]\n"));
        }
    }
    std::fs::write(&file, yaml).expect("clients file");
    (dir, file)
}

/// Logs `person` in to `rp` with `offline_access`; returns (ID token, refresh token).
async fn login(
    s: &TestServer,
    rp: &OidcTestClient,
    person: &CertClient,
    n: u8,
) -> (String, String) {
    let v = verifier(n);
    let code = rp
        .authorize_with(person, &v, "nn", &[("scope", "openid offline_access")])
        .await;
    let res = rp.exchange(&code, &v, now_of(s)).await;
    let id_token = id_token_of(&res);
    let rt = res.json()["refresh_token"]
        .as_str()
        .expect("refresh_token")
        .to_owned();
    (id_token, rt)
}

async fn grant_of(s: &TestServer, id: &str, client: &str) -> Grant {
    s.service
        .private
        .grants()
        .list_for_user(&user(id))
        .await
        .expect("grants readable")
        .into_iter()
        .find(|g| g.client_id == client)
        .expect("a grant")
}

/// Posts the confirmation's form with `choice`.
async fn decide(person: &CertClient, page: &str, choice: &str) -> support::client::Answer {
    let mut form = url::form_urlencoded::Serializer::new(String::new());
    for name in [
        "id_token_hint",
        "client_id",
        "post_logout_redirect_uri",
        "state",
        "csrf",
    ] {
        if page.contains(&format!("name=\"{name}\"")) {
            form.append_pair(name, &unescape(&hidden(page, name)));
        }
    }
    form.append_pair("choice", choice);
    person
        .post_form("/oauth2/logout/decision", &form.finish(), false)
        .await
}

/// R-3: the end-session endpoint ends that client's authorisation for that person, after a
/// certificate login for the hint's `sub` and a confirmation, and returns only to a registered
/// post-logout address.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn rp_initiated_logout_ends_the_authorisation() {
    let (dir, file) = clients_file();
    let s = TestServer::start_with_env(
        Options::default(),
        &[("SIGILLR_CLIENTS_FILE", file.to_str().expect("utf-8"))],
    )
    .await;
    let person = s.client(Some("s1"));
    sign_up(&person, "rpl-person").await;
    let other = s.client(Some("s2"));
    sign_up(&other, "rpl-other").await;
    let mut rp_a = OidcTestClient::new(s.addr, RpKind::Public).await;
    rp_a.client_id = CLIENT_A;
    let mut rp_b = OidcTestClient::new(s.addr, RpKind::Public).await;
    rp_b.client_id = CLIENT_B;
    let (hint, rt_a) = login(&s, &rp_a, &person, 1).await;
    let (_, rt_b) = login(&s, &rp_b, &person, 2).await;

    // Refusals: each a page, no redirect, nothing changed.
    let res = person
        .get(&logout_path(
            Some(&hint),
            Some("https://a.example/other"),
            Some("s1"),
        ))
        .await;
    assert_eq!(res.status, 400, "unregistered return: {}", res.body);
    assert!(res.location.is_none());
    let res = s
        .client(None)
        .get(&logout_path(Some(&hint), Some(BYE), Some("s1")))
        .await;
    assert!(res.status.is_client_error(), "no certificate: {}", res.body);
    assert!(res.location.is_none());
    let res = other
        .get(&logout_path(Some(&hint), Some(BYE), Some("s1")))
        .await;
    assert_eq!(res.status, 400, "other identity: {}", res.body);
    assert!(res.body.contains("another identity"), "{}", res.body);
    assert!(res.location.is_none());
    let res = person.get(&logout_path(None, Some(BYE), Some("s1"))).await;
    assert_eq!(res.status, 400, "no hint: {}", res.body);
    assert!(res.location.is_none());
    assert!(grant_of(&s, "rpl-person", CLIENT_A).await.revoked.is_none());

    // Keep it: back with state, the grant stays live.
    let page = person
        .get(&logout_path(Some(&hint), Some(BYE), Some("s1")))
        .await;
    assert_eq!(page.status, 200, "{}", page.body);
    let res = decide(&person, &page.body, "keep").await;
    assert_eq!(res.status, 303, "{}", res.body);
    assert_eq!(
        res.location.as_deref(),
        Some("https://a.example/bye?state=s1")
    );
    assert!(grant_of(&s, "rpl-person", CLIENT_A).await.revoked.is_none());

    // A hint past its exp (5 min) still works. End it: back with state, A's grant ended.
    s.clock.advance(Duration::minutes(10));
    let page = person
        .get(&logout_path(Some(&hint), Some(BYE), Some("s1")))
        .await;
    assert_eq!(page.status, 200, "{}", page.body);
    assert!(page.body.contains("Alpha app"), "{}", page.body);
    assert!(page.body.contains("rpl-person"), "{}", page.body);
    let res = decide(&person, &page.body, "end").await;
    assert_eq!(res.status, 303, "{}", res.body);
    assert_eq!(
        res.location.as_deref(),
        Some("https://a.example/bye?state=s1")
    );

    let a = grant_of(&s, "rpl-person", CLIENT_A).await;
    assert_eq!(a.revoked.map(|(_, r)| r), Some(RevokeReason::RpLogout));
    let res = rp_a.refresh(&rt_a, None, None, now_of(&s)).await;
    assert_eq!(res.status, 400, "{}", res.body);
    assert_eq!(res.json()["error"], "invalid_grant");
    let res = rp_b.refresh(&rt_b, None, None, now_of(&s)).await;
    assert_eq!(res.status, 200, "B is untouched: {}", res.body);
    drop(dir);
}
