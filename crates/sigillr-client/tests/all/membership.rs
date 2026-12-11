//! FTR-036: `member_now` and `membership_spans` over the fake transport.

use std::sync::Arc;

use sigillr_client::testing::{FakeClock, FakeTransport};
use sigillr_client::{Client, HttpResponse, Lookup, RemovalReason};

const INSTANCE: &str = "https://sigillr.example.org";

fn client(t: &Arc<FakeTransport>) -> Client {
    Client::builder(INSTANCE)
        .transport(t.clone())
        .clock(FakeClock::new())
        .build()
        .expect("a valid configuration")
}

/// The identity fixture with `memberships` set.
fn identity_with(memberships: serde_json::Value) -> Vec<u8> {
    let mut v: serde_json::Value =
        serde_json::from_slice(include_bytes!("fixtures/identity.json")).expect("fixture");
    v["memberships"] = memberships;
    serde_json::to_vec(&v).expect("json")
}

/// FTR-036 R-6: member_now reads the identity lookup's listed memberships, with the commit and
/// the time it was checked.
#[test]
fn member_now_reads_listed_memberships() {
    let t = FakeTransport::new();
    t.push(Ok(HttpResponse::new(
        200,
        vec![],
        identity_with(serde_json::json!([
            {"org_user_id": "acme", "org_pseudonym": "Acme", "since": "2026-03-01T00:00:00Z",
             "admin": true}
        ])),
    )));
    let c = client(&t);
    let now = c.member_now("ACME", "alice").expect("an answer");
    assert!(now.member);
    assert!(now.admin);
    assert_eq!(
        now.since.map(|s| s.unix_timestamp()),
        Some(1_772_323_200),
        "2026-03-01T00:00:00Z"
    );
    assert_eq!(
        now.registry_commit,
        "3f2a9c1e5b7d4f6a8c0e2b4d6f8a1c3e5b7d9f0a"
    );
    assert_eq!(now.checked_at.unix_timestamp(), 1_795_341_605);
    assert_eq!(t.urls(), [format!("{INSTANCE}/v1/identities/alice")]);
    // Another organisation from the same (cached) answer: not a member.
    let other = c.member_now("beta", "alice").expect("an answer");
    assert!(!other.member);
    assert_eq!(t.calls(), 1, "served from the cache");
}

/// FTR-036 R-6: an identity whose membership ended (the lookup no longer lists it), or that is
/// not found, is not a member now.
#[test]
fn member_now_false_for_former_member() {
    let t = FakeTransport::new();
    t.push(Ok(HttpResponse::new(
        200,
        vec![],
        identity_with(serde_json::json!([])),
    )));
    let c = client(&t);
    let now = c.member_now("acme", "alice").expect("an answer");
    assert!(!now.member);
    assert_eq!(now.since, None);
    let t = FakeTransport::new();
    t.push(Ok(HttpResponse::new(
        404,
        vec![],
        include_bytes!("fixtures/identity_not_found.json").to_vec(),
    )));
    let c = client(&t);
    let gone = c.member_now("acme", "nobody").expect("an answer");
    assert!(!gone.member);
}

/// FTR-036 R-5: the spans route is read, cached and decoded; an unknown organisation is a
/// not-found answer.
#[test]
fn membership_spans_reads_the_route() {
    let t = FakeTransport::new();
    let body = serde_json::json!({
        "org_user_id": "acme", "org_status": "active", "user_id": "alice",
        "current": null,
        "spans": [{"from": "2026-01-01T00:00:00Z", "to": "2026-06-01T00:00:00Z",
                   "how": "removed", "reason": "for_cause",
                   "vouched_until": "2026-05-01T00:00:00Z"}],
        "truncated": false,
        "registry_commit": "3f2a9c1e5b7d4f6a8c0e2b4d6f8a1c3e5b7d9f0a",
        "checked_at": "2026-11-22T10:00:05Z", "cache_max_age": 60, "instance": INSTANCE
    });
    t.push(Ok(HttpResponse::new(
        200,
        vec![],
        serde_json::to_vec(&body).unwrap(),
    )));
    let c = client(&t);
    let a = c.membership_spans("Acme", "alice").expect("an answer");
    let s = a.found().expect("found");
    assert_eq!(s.spans[0].reason, RemovalReason::ForCause);
    assert!(s.spans[0].vouched_until < s.spans[0].to);
    assert_eq!(
        t.urls(),
        [format!("{INSTANCE}/v1/orgs/acme/members/alice/spans")]
    );
    c.membership_spans("acme", "alice").expect("cached");
    assert_eq!(t.calls(), 1);
    let t = FakeTransport::new();
    t.push(Ok(HttpResponse::new(
        404,
        vec![],
        br#"{"type":"about:blank","title":"Not Found","status":404,"detail":"no organisation","code":"not_an_organisation"}"#.to_vec(),
    )));
    let c = client(&t);
    let a = c.membership_spans("nobody", "alice").expect("an answer");
    assert!(matches!(a.result, Lookup::NotFound(ref nf) if nf.code == "not_an_organisation"));
}
