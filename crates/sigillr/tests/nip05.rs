//! The NIP-05 name end to end (FEAT-044): a person turns the name on at `/me/nostr` with an
//! npub, and the public host answers `/.well-known/nostr.json` with the key in hex. Over the
//! real listener, as `tests/keys.rs`; needs PostgreSQL.

mod support;

use serde_json::json;
use support::client::csrf_for;
use support::{CertClient, TestServer};

const HEX: &str = "7e7e9c42a91bfef19fa929e5fda1b72e0ebc1a4c1141673e2794234d86addf4e";
const NPUB: &str = "npub10elfcs4fr0l0r8af98jlmgdh9c8tcxjvz9qkw038js35mp4dma8qzvjptg";

async fn signed_up(server: &TestServer, cert: &str, user_id: &str) -> CertClient {
    let c = server.client(Some(cert));
    let r = c
        .post_json("/signup", support::with_ack(json!({ "user_id": user_id })))
        .await;
    assert_eq!(r.status, 201, "{}", r.body);
    c
}

fn between<'a>(html: &'a str, start: &str, end: &str) -> &'a str {
    let at = html
        .find(start)
        .unwrap_or_else(|| panic!("no {start}: {html}"))
        + start.len();
    let rest = &html[at..];
    &rest[..rest.find(end).expect("end")]
}

/// Posts the page's form with `action` and `key`.
async fn post(c: &CertClient, action: &str, key: &str) -> (u16, String) {
    let page = c.get("/me/nostr").await;
    assert_eq!(page.status, 200, "{}", page.body);
    let form = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("csrf", &csrf_for(&page.body, "/me/nostr"))
        .append_pair(
            "ops_head",
            between(&page.body, "name=\"ops_head\" value=\"", "\""),
        )
        .append_pair("action", action)
        .append_pair("key", key)
        .finish();
    let r = c.post_form("/me/nostr", &form, false).await;
    (r.status.as_u16(), r.body)
}

/// R-1: sign up, turn the name on at `/me/nostr` with the npub form; the public route answers
/// the hex key, the page shows it, and `/me` links to the page. Turning it off empties it.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn nip05_page_enables_and_route_serves() {
    let server = TestServer::start().await;
    let alice = signed_up(&server, "s1", "alice-1").await;
    let me = alice.get("/me").await;
    assert!(me.body.contains("href=\"/me/nostr\""), "{}", me.body);

    let public = server.public();
    let r = public
        .get_json("/.well-known/nostr.json?name=alice-1")
        .await;
    assert_eq!(r.status, 200, "{}", r.body);
    assert_eq!(r.json(), json!({"names": {}}));

    let page = alice.get("/me/nostr").await;
    assert!(page.body.contains("data-publishes"), "{}", page.body);
    assert!(page.body.contains("alice-1@"), "{}", page.body);

    let before = server.head();
    let (status, body) = post(&alice, "enable", NPUB).await;
    assert_eq!(status, 303, "{body}");
    assert_ne!(server.head(), before);

    let r = public
        .get_json("/.well-known/nostr.json?name=alice-1")
        .await;
    assert_eq!(r.status, 200, "{}", r.body);
    assert_eq!(r.json(), json!({"names": {"alice-1": HEX}}));
    assert_eq!(
        r.header("access-control-allow-origin"),
        None,
        "no Origin sent"
    );
    let page = alice.get("/me/nostr").await;
    assert!(page.body.contains(HEX), "{}", page.body);

    // A key that is not one is refused, with nothing committed.
    let head = server.head();
    let (status, _) = post(&alice, "enable", "not-a-key").await;
    assert_eq!(status, 422);
    assert_eq!(server.head(), head);

    let (status, body) = post(&alice, "disable", "").await;
    assert_eq!(status, 303, "{body}");
    let r = public
        .get_json("/.well-known/nostr.json?name=alice-1")
        .await;
    assert_eq!(r.json(), json!({"names": {}}));
}
