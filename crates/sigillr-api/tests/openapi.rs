//! The contract and cache-rule tests that need no database (FEAT-021 R-4).

use std::time::Duration;

use sigillr_api::cache::max_age;
use sigillr_model::{Bound, Fingerprint, Issuer, KeyRecord, KeyStatus, KeyType, KeyUsage, OpSeq};
use time::OffsetDateTime;

fn now() -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(1_795_000_000).expect("a time")
}

fn key(not_before: OffsetDateTime, not_after: Option<OffsetDateTime>) -> KeyRecord {
    KeyRecord {
        fingerprint: Fingerprint::of_spki(b"spki"),
        key_type: KeyType::X509,
        usage: KeyUsage::Login,
        algorithm: "ecdsa-p256".to_owned(),
        public_key: String::new(),
        not_before,
        not_after,
        issuer: Issuer::SelfSigned,
        status: KeyStatus::Active,
        bound: Bound {
            at: not_before,
            op: OpSeq::FIRST,
        },
        revoked: None,
        subkeys: Vec::new(),
    }
}

/// R-4 (unit): the lifetime is the configured one, cut to the next validity edge of any key.
#[test]
fn max_age_bounded_by_key_validity() {
    let cfg = Duration::from_secs(60);
    let t = now();
    let s = time::Duration::seconds;
    // No keys (a 404): the configured lifetime.
    assert_eq!(max_age(cfg, t, &[]), 60);
    // Valid for a year: the configured lifetime.
    let year = key(t - s(10), Some(t + time::Duration::days(365)));
    assert_eq!(max_age(cfg, t, &[&year]), 60);
    // Expires in 10 s: at most 10.
    let soon = key(t - s(10), Some(t + s(10)));
    assert_eq!(max_age(cfg, t, &[&year, &soon]), 10);
    // Becomes valid in 5.9 s: whole seconds, rounded down.
    let later = key(t + time::Duration::milliseconds(5_900), None);
    assert_eq!(max_age(cfg, t, &[&year, &later]), 5);
    // Edges already past do not count; no expiry does not count.
    let expired = key(t - s(100), Some(t - s(1)));
    let forever = key(t - s(100), None);
    assert_eq!(max_age(cfg, t, &[&expired, &forever]), 60);
    // An edge less than a second away: 0.
    let now_ish = key(t - s(1), Some(t + time::Duration::milliseconds(300)));
    assert_eq!(max_age(cfg, t, &[&now_ish]), 0);
}
