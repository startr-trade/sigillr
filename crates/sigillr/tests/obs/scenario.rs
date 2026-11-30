//! The scripted traffic of the local check (FTR-007 T7): sign-ups and lookups against a running
//! instance that exports to the otel-lgtm stack. Each step asserts its HTTP status.

use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::json;

use crate::support::{TestCa, TestServer, with_ack};

/// The metrics the scenario must move off 0.
#[derive(Debug, Clone, Copy)]
pub struct Driven {
    pub metrics: &'static [&'static str],
    /// Gauges that must read their healthy value on a healthy instance.
    pub gauges: &'static [Gauge],
}

/// A gauge and the value it reads on a healthy instance.
#[derive(Debug, Clone, Copy)]
pub struct Gauge {
    pub metric: &'static str,
    pub healthy: f64,
}

/// What [`run`] moves: sign-ups, lookups, and the index rebuild `Service::start` runs.
pub const DRIVEN: Driven = Driven {
    metrics: &[
        "sigillr_registrations_total",
        "sigillr_lookups_total",
        "sigillr_index_rebuild_duration_seconds",
    ],
    gauges: &[Gauge {
        metric: "sigillr_registry_verified",
        healthy: 1.0,
    }],
};

/// The fixture identities and the user ids they sign up as.
const PEOPLE: [(&str, &str); 3] = [("s1", "obs-one"), ("s2", "obs-two"), ("s3", "obs-three")];

/// A fingerprint no key has: `sha256:` and 64 hex digits that change on every call.
fn random_fingerprint(n: u128) -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let a = nanos.wrapping_mul(0x9E37_79B9_7F4A_7C15_F39C_C060_5CED_C835) ^ n;
    let b = a
        .rotate_left(61)
        .wrapping_add(n.wrapping_mul(0xD6E8_FEB8_6659_FD93));
    format!("sha256:{a:032x}{b:032x}")
}

/// 3 accepted sign-ups, 1 refused repeat of the first user id, 10 found and 5 not-found key lookups, 5 found and 5
/// not-found identity lookups.
pub async fn run(server: &TestServer) -> Driven {
    for (cert, user) in PEOPLE {
        let r = server
            .client(Some(cert))
            .post_json("/signup", with_ack(json!({ "user_id": user })))
            .await;
        assert_eq!(r.status, 201, "sign-up {user}: {}", r.body);
    }
    // The first user id again, from another certificate: refused as taken (a `refused`
    // registration).
    let user = PEOPLE[0].1;
    let r = server
        .client(Some("s4"))
        .post_json("/signup", with_ack(json!({ "user_id": user })))
        .await;
    assert_eq!(r.status, 409, "repeated sign-up {user}: {}", r.body);

    let public = server.public();
    for i in 0..10 {
        let fp = TestCa::fingerprint(PEOPLE[i % 3].0);
        let r = public.get_json(&format!("/v1/keys/{fp}")).await;
        assert_eq!(r.status.as_u16(), 200, "key {fp}: {}", r.body);
    }
    for i in 0..5u128 {
        let fp = random_fingerprint(i);
        let r = public.get_json(&format!("/v1/keys/{fp}")).await;
        assert_eq!(r.status.as_u16(), 404, "key {fp}: {}", r.body);
    }
    for i in 0..5 {
        let user = PEOPLE[i % 3].1;
        let r = public.get_json(&format!("/v1/identities/{user}")).await;
        assert_eq!(r.status.as_u16(), 200, "identity {user}: {}", r.body);
    }
    for i in 0..5 {
        let user = format!("obs-nobody-{i}");
        let r = public.get_json(&format!("/v1/identities/{user}")).await;
        assert_eq!(r.status.as_u16(), 404, "identity {user}: {}", r.body);
    }
    DRIVEN
}
