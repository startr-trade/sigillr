//! The scripted traffic of the local check (FTR-007 T7): sign-ups and lookups against a running
//! instance that exports to the otel-lgtm stack. Each step asserts its HTTP status.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde_json::json;

use super::super::support::{TestCa, TestServer, with_ack};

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

/// What [`run`] moves: sign-ups, lookups, and the index rebuild and packing pass `Service::start`
/// runs.
pub const DRIVEN: Driven = Driven {
    metrics: &[
        "sigillr_registrations_total",
        "sigillr_lookups_total",
        "sigillr_index_rebuild_duration_seconds",
        "sigillr_registry_pack_last_success_timestamp_seconds",
        // FTR-022: one sign-up held provisional, counted by the purge run.
        "sigillr_provisional_held",
    ],
    gauges: &[
        Gauge {
            metric: "sigillr_registry_verified",
            healthy: 1.0,
        },
        // FTR-022: no used provisional registration has expired.
        Gauge {
            metric: "sigillr_provisional_reserved_names",
            healthy: 0.0,
        },
    ],
};

/// How often the instance under check exports its metrics to the stack.
pub const EXPORT_INTERVAL: Duration = Duration::from_secs(1);

/// The pause between the scenario's two bursts, and after the second (MNT-008): one export
/// interval and a margin for the stack's collector, so every histogram gets two samples with
/// traffic between them and a `histogram_quantile(rate(...))` panel has a value.
pub const BURST_GAP: Duration = Duration::from_millis(2500);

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
/// not-found identity lookups, in two bursts [`BURST_GAP`] apart (about 5 s added in all).
pub async fn run(server: &TestServer) -> Driven {
    // Two bursts, each with sign-ups (registry commits) and lookups, one export interval and a
    // margin apart, then the same wait so the second burst is exported too (MNT-008).
    burst(server, &PEOPLE[..2], 0..3).await;
    tokio::time::sleep(BURST_GAP).await;
    burst(server, &PEOPLE[2..], 3..5).await;

    // The first user id again, from another certificate: refused as taken (a `refused`
    // registration).
    let user = PEOPLE[0].1;
    let r = server
        .client(Some("s4"))
        .post_json("/signup", with_ack(json!({ "user_id": user })))
        .await;
    assert_eq!(r.status, 409, "repeated sign-up {user}: {}", r.body);

    // FTR-022: one sign-up left provisional (no login after it), then a purge run, which sets
    // the held and reserved-names gauges.
    let r = server
        .client(Some("s4"))
        .post_json_raw("/signup", with_ack(json!({ "user_id": "obs-held" })))
        .await;
    assert_eq!(r.status, 201, "held sign-up: {}", r.body);
    server.run_provisional_purge().await.expect("purge run");
    tokio::time::sleep(BURST_GAP).await;
    DRIVEN
}

/// The sign-ups of `people`, then the lookups numbered `range`: 2 found keys,
/// 1 not-found key, 1 found and 1 not-found identity per index (10, 5, 5 and 5 over indexes 0..5).
async fn burst(server: &TestServer, people: &[(&str, &str)], range: std::ops::Range<usize>) {
    for (cert, user) in people {
        let r = server
            .client(Some(cert))
            .post_json("/signup", with_ack(json!({ "user_id": user })))
            .await;
        assert_eq!(r.status, 201, "sign-up {user}: {}", r.body);
    }
    // Lookups read only the people signed up so far.
    let signed = &PEOPLE[..PEOPLE.len().min(if range.start == 0 { 2 } else { 3 })];
    let public = server.public();
    for i in range.clone() {
        for j in 0..2 {
            let fp = TestCa::fingerprint(signed[(2 * i + j) % signed.len()].0);
            let r = public.get_json(&format!("/v1/keys/{fp}")).await;
            assert_eq!(r.status.as_u16(), 200, "key {fp}: {}", r.body);
        }
        let fp = random_fingerprint(i as u128);
        let r = public.get_json(&format!("/v1/keys/{fp}")).await;
        assert_eq!(r.status.as_u16(), 404, "key {fp}: {}", r.body);
        let user = signed[i % signed.len()].1;
        let r = public.get_json(&format!("/v1/identities/{user}")).await;
        assert_eq!(r.status.as_u16(), 200, "identity {user}: {}", r.body);
        let user = format!("obs-nobody-{i}");
        let r = public.get_json(&format!("/v1/identities/{user}")).await;
        assert_eq!(r.status.as_u16(), 404, "identity {user}: {}", r.body);
    }
}
