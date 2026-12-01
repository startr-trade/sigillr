//! FEAT-016 R-2 to R-4: login by the registered certificate, over the real listener (two hosts
//! on one port, mTLS), the binary's service and a fixed clock. Needs PostgreSQL: `make test-pg`.

mod support;

use serde_json::json;
use sigillr_model::UserId;
use support::client::{csrf_for, first_csrf};
use support::{CertClient, Options, TestCa, TestServer};
use time::macros::datetime;

/// The form name of the confirm and reject forms on `/me`.
const FORM_CONFIRM: &str = "key_confirm";

async fn sign_up(client: &CertClient, user_id: &str) {
    let res = client
        .post_json("/signup", support::with_ack(json!({ "user_id": user_id })))
        .await;
    assert_eq!(res.status, 201, "sign-up of {user_id}: {}", res.body);
}

/// The text of the element after `marker` up to the next `<`.
fn text_after<'a>(html: &'a str, marker: &str) -> &'a str {
    let at = html
        .find(marker)
        .unwrap_or_else(|| panic!("{marker} not in {html}"))
        + marker.len();
    html[at..].split('<').next().expect("text").trim()
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn login_without_client_cert_refused() {
    let server = TestServer::start().await;
    let head = server.head();
    let anonymous = server.client(None);

    for path in ["/", "/me"] {
        let res = anonymous.get_json(path).await;
        assert_eq!(res.status, 403, "GET {path}: {}", res.body);
        assert_eq!(res.error(), "no_certificate", "GET {path}");
    }
    let res = anonymous
        .post_json("/signup", support::with_ack(json!({"user_id": "nobody-1"})))
        .await;
    assert_eq!(res.status, 403, "POST /signup: {}", res.body);
    assert_eq!(res.error(), "no_certificate");
    // The HTML pages refuse too.
    assert_eq!(anonymous.get("/me").await.status, 403);

    assert_eq!(server.head(), head, "nothing was committed");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn add_key_with_unrelated_cert_refused() {
    let server = TestServer::start().await;
    let (s1, s2, s3, s4) = (
        server.client(Some("s1")),
        server.client(Some("s2")),
        server.client(Some("s3")),
        server.client(Some("s4")),
    );
    sign_up(&s1, "ident-x").await;
    sign_up(&s3, "ident-y").await;

    // X opens a ticket with s1.
    let me = s1.get("/me").await;
    assert_eq!(me.status, 200, "{}", me.body);
    let token = csrf_for(&me.body, "/me/keys/tickets");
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

    // s2 claims it.
    let form = s2.get(&format!("/keys/claim?ticket={ticket}")).await;
    assert_eq!(form.status, 200, "{}", form.body);
    let token = first_csrf(&form.body);
    let claimed = s2
        .post_form(
            "/keys/claim",
            &format!("ticket={ticket}&code={code}&csrf={token}"),
            false,
        )
        .await;
    assert_eq!(claimed.status, 200, "{}", claimed.body);
    let head = server.head();
    let s2_fp = TestCa::fingerprint("s2");
    let confirm = format!("/me/keys/tickets/{ticket}/confirm");

    // s3, bound to Y, posts the confirm with its own valid form token.
    let token = server.csrf_token("s3", FORM_CONFIRM);
    let res = s3.post_form(&confirm, &format!("csrf={token}"), true).await;
    assert_eq!(res.status, 403, "{}", res.body);
    assert_eq!(res.error(), "wrong_identity");

    // An unbound s4 posts it.
    let token = server.csrf_token("s4", FORM_CONFIRM);
    let res = s4.post_form(&confirm, &format!("csrf={token}"), true).await;
    assert_eq!(res.status, 403, "{}", res.body);
    assert_eq!(res.error(), "not_registered");

    assert_eq!(server.head(), head, "nothing was committed");
    assert_eq!(server.owner_of(&s2_fp), None, "s2 is unbound");

    // s1 confirms: s2 is bound to X, so the refusals were specific.
    let me = s1.get("/me").await;
    let token = csrf_for(&me.body, &confirm);
    let res = s1
        .post_form(&confirm, &format!("csrf={token}"), false)
        .await;
    assert_eq!(res.status, 303, "{}", res.body);
    assert_eq!(res.location.as_deref(), Some("/me"));
    assert_eq!(
        server.owner_of(&s2_fp),
        Some(UserId::from_registry("ident-x").expect("user id"))
    );
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn expired_cert_login_refused() {
    // `expired` is valid from 2026-01-01 to 2026-02-01.
    let server = TestServer::start_with(Options {
        accepted_issuers: None,
        start: Some(datetime!(2026-01-15 00:00 UTC)),
        ..Options::default()
    })
    .await;
    let expired = server.client(Some("expired"));
    sign_up(&expired, "expiring-1").await;
    assert_eq!(expired.get("/me").await.status, 200, "logs in while valid");

    server.clock.set(datetime!(2026-03-01 00:00 UTC));
    let res = expired.get("/me").await;
    assert_eq!(res.status, 403, "{}", res.body);
    let res = expired.get_json("/me").await;
    assert_eq!(res.status, 403, "{}", res.body);
    assert_eq!(res.error(), "certificate_expired");
    assert_eq!(res.json()["key_status"], "expired");
}

/// Opens a ticket as `client` (bound) and returns its id and code.
async fn open_ticket_as(client: &CertClient) -> (String, String) {
    let me = client.get("/me").await;
    let token = csrf_for(&me.body, "/me/keys/tickets");
    let opened = client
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
    (ticket, code)
}

/// The JSON form of `POST /keys/claim`: the right ticket and code claim (the opening identity
/// can then confirm); a wrong code counts against its ticket, so the fifth voids it; and an
/// unknown ticket, a malformed id and a wrong code answer with one and the same body and status.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn claim_json_by_ticket_and_code() {
    let server = TestServer::start().await;
    let (s1, s2) = (server.client(Some("s1")), server.client(Some("s2")));
    sign_up(&s1, "ident-j").await;

    // A wrong code, an unknown ticket and a malformed id are refused alike.
    let (ticket, code) = open_ticket_as(&s1).await;
    let wrong = if code == "00000000" {
        "11111111"
    } else {
        "00000000"
    };
    let first = s2
        .post_json("/keys/claim", json!({"ticket": ticket, "code": wrong}))
        .await;
    assert_eq!(first.status, 403, "{}", first.body);
    for body in [
        json!({"ticket": "7f0c2a52-0000-4000-8000-000000000000", "code": code}),
        json!({"ticket": "not-a-ticket", "code": code}),
    ] {
        let res = s2.post_json("/keys/claim", body).await;
        assert_eq!(res.status, first.status, "{}", res.body);
        assert_eq!(res.body, first.body);
    }
    assert_eq!(first.error(), "no_matching_ticket");

    // Four more wrong codes void the ticket: the right code no longer claims it.
    for _ in 0..4 {
        let res = s2
            .post_json("/keys/claim", json!({"ticket": ticket, "code": wrong}))
            .await;
        assert_eq!(res.status, 403, "{}", res.body);
        assert_eq!(res.body, first.body);
    }
    let voided = s2
        .post_json("/keys/claim", json!({"ticket": ticket, "code": code}))
        .await;
    assert_eq!(voided.status, 403, "{}", voided.body);
    assert_eq!(voided.body, first.body);

    // A fresh ticket with the right code claims.
    let (ticket, code) = open_ticket_as(&s1).await;
    let ok = s2
        .post_json("/keys/claim", json!({"ticket": ticket, "code": code}))
        .await;
    assert_eq!(ok.status, 200, "{}", ok.body);
    assert_eq!(ok.json(), json!({"claimed": true}));
}

/// FEAT-016 B-037 (supporting): both host names share the one port, and a request on the
/// certificate host's connection that names the public host is answered `421 Misdirected
/// Request` by the host guard; the same request naming its own host is not.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn host_guard_answers_421_on_wrong_host() {
    let server = TestServer::start().await;
    let s1 = server.client(Some("s1"));
    sign_up(&s1, "host-guard").await;
    let own = s1.get("/me").await;
    assert_eq!(own.status, 200, "{}", own.body);

    let port = server.addr.port();
    for host in [
        support::client::PUBLIC_HOST.to_owned(),
        format!("{}:{port}", support::client::PUBLIC_HOST),
        "elsewhere.example".to_owned(),
    ] {
        let res = s1.get_json_with("/me", "host", &host).await;
        assert_eq!(res.status, 421, "Host {host}: {}", res.body);
    }
    let named = s1
        .get_json_with(
            "/me",
            "host",
            &format!("{}:{port}", support::client::CERT_HOST),
        )
        .await;
    assert_ne!(named.status, 421, "{}", named.body);
}
