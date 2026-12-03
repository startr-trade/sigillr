//! Wire-type tests (FTR-004 T1): fixtures round-trip, unknown statuses stay not valid,
//! `status_at` follows FEAT-021's precedence, and no body panics the decoder.

use proptest::prelude::*;
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::Value;
use sigillr_client::{
    CaStatus, IdentityLookup, IdentityStatus, Issuer, KeyLookup, KeyStatus, MatchedVia, Problem,
    Proofing,
};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

const KEY: &str = include_str!("fixtures/key.json");
const IDENTITY: &str = include_str!("fixtures/identity.json");
const IDENTITY_NOT_FOUND: &str = include_str!("fixtures/identity_not_found.json");
const KEY_CA: &str = include_str!("fixtures/key_ca.json");
const MIRROR_KEY: &str = include_str!("fixtures/mirror_key.json");

/// `v` with every `null` object member removed, recursively.
fn drop_nulls(v: Value) -> Value {
    match v {
        Value::Object(m) => Value::Object(
            m.into_iter()
                .filter(|(_, v)| !v.is_null())
                .map(|(k, v)| (k, drop_nulls(v)))
                .collect(),
        ),
        Value::Array(a) => Value::Array(a.into_iter().map(drop_nulls).collect()),
        v => v,
    }
}

fn round_trip<T: DeserializeOwned + Serialize>(name: &str, json: &str) -> T {
    let decoded: T = serde_json::from_str(json).unwrap_or_else(|e| panic!("{name} decodes: {e}"));
    let again = serde_json::to_value(&decoded).expect("re-encodes");
    let fixture: Value = serde_json::from_str(json).expect("fixture is JSON");
    assert_eq!(drop_nulls(again), drop_nulls(fixture), "{name} round-trips");
    decoded
}

fn at(s: &str) -> OffsetDateTime {
    OffsetDateTime::parse(s, &Rfc3339).expect("RFC 3339")
}

#[test]
fn client_wire_round_trips_fixtures() {
    let key: KeyLookup = round_trip("key.json", KEY);
    assert_eq!(key.user_id, "alice");
    assert_eq!(key.status, KeyStatus::Active);
    assert_eq!(key.identity.proofing, Proofing::SelfAsserted);
    assert_eq!(key.issuer, Issuer::SelfSigned);
    assert_eq!(key.registry_commit.len(), 40);
    assert!(key.mirror.is_none() && key.algorithm.is_none() && key.matched_via.is_none());
    assert!(key.is_valid());

    let ca: KeyLookup = round_trip("key_ca.json", KEY_CA);
    assert_eq!(
        ca.issuer,
        Issuer::Ca {
            dn: "CN=Test Intermediate,O=sigillr test".into()
        }
    );
    // An older server's `serial` is ignored.
    let old: Issuer = serde_json::from_str(r#"{"dn":"CN=x","serial":"0a"}"#).unwrap();
    assert_eq!(old, Issuer::Ca { dn: "CN=x".into() });

    let id: IdentityLookup = round_trip("identity.json", IDENTITY);
    assert_eq!(id.keys.len(), 3);
    assert_eq!(id.keys[0].status, KeyStatus::Revoked);
    assert!(matches!(&id.keys[0].issuer, Issuer::Ca { dn } if dn == "CN=Example CA,O=Example"));
    assert_eq!(id.keys[2].algorithm.as_deref(), Some("ssh-ed25519"));

    let nf: Problem = round_trip("identity_not_found.json", IDENTITY_NOT_FOUND);
    assert_eq!(nf.status, 404);
    assert_eq!(nf.code, "identity_not_found");
    assert!(nf.registry_commit.is_some());
    assert_eq!(nf.cache_max_age, Some(30));

    let m: KeyLookup = round_trip("mirror_key.json", MIRROR_KEY);
    assert_eq!(m.matched_via, Some(MatchedVia::Subkey));
    assert_eq!(m.identity.status, IdentityStatus::Disabling);
    let mirror = m.mirror.as_ref().expect("mirror block");
    assert!(!mirror.stale);
    assert_eq!(mirror.stale_after_seconds, 86400);
    assert!(m.is_valid());

    // A field the server adds later is ignored.
    let mut extra: Value = serde_json::from_str(KEY).unwrap();
    extra["public_key"] = Value::String("MIIB…".into());
    extra["identity"]["future"] = Value::Bool(true);
    let _: KeyLookup = serde_json::from_value(extra).expect("unknown fields are ignored");
}

#[test]
fn client_treats_unknown_status_as_not_valid() {
    let mut v: Value = serde_json::from_str(KEY).unwrap();
    v["status"] = Value::String("quarantined".into());
    let k: KeyLookup = serde_json::from_value(v).expect("decodes");
    assert_eq!(k.status, KeyStatus::Other);
    assert!(!k.is_valid());
    assert_eq!(k.status_at(at("2027-01-01T00:00:00Z")), KeyStatus::Other);

    let mut v: Value = serde_json::from_str(KEY).unwrap();
    v["status"] = Value::String("unknown".into());
    let k: KeyLookup = serde_json::from_value(v).expect("decodes");
    assert_eq!(k.status, KeyStatus::Unknown);
    assert!(!k.is_valid());
    assert_eq!(k.status_at(at("2027-01-01T00:00:00Z")), KeyStatus::Unknown);

    // An unknown identity status is not valid either.
    let mut v: Value = serde_json::from_str(KEY).unwrap();
    v["identity"]["status"] = Value::String("suspended".into());
    let k: KeyLookup = serde_json::from_value(v).expect("decodes");
    assert_eq!(k.identity.status, IdentityStatus::Other);
    assert!(!k.is_valid());

    // An unknown key type decodes as Other.
    let mut v: Value = serde_json::from_str(KEY).unwrap();
    v["key_type"] = Value::String("fido2".into());
    let k: KeyLookup = serde_json::from_value(v).expect("decodes");
    assert_eq!(k.key_type, sigillr_client::KeyType::Other);
}

/// A key of a type the client does not know is never valid, even when it is active, its identity
/// is active and its CA status is good: the client fails closed.
#[test]
fn unknown_key_type_is_never_valid() {
    let mut v: Value = serde_json::from_str(KEY).unwrap();
    v["key_type"] = Value::String("quantum".into());
    let k: KeyLookup = serde_json::from_value(v.clone()).expect("decodes");
    assert_eq!(k.key_type, sigillr_client::KeyType::Other);
    assert_eq!(k.status, KeyStatus::Active);
    assert_eq!(k.identity.status, IdentityStatus::Active);
    assert!(!k.is_valid());

    v["ca_status"] = Value::String("good".into());
    let k: KeyLookup = serde_json::from_value(v).expect("decodes");
    assert!(
        !k.is_valid(),
        "a good CA status does not make an unknown key type valid"
    );

    // The same rule for a key listed in an identity answer.
    let mut i: Value = serde_json::from_str(IDENTITY).unwrap();
    i["keys"][1]["key_type"] = Value::String("quantum".into());
    let id: sigillr_client::IdentityLookup = serde_json::from_value(i).expect("decodes");
    let entry = &id.keys[1];
    assert_eq!(entry.status, KeyStatus::Active);
    assert!(!entry.is_valid(IdentityStatus::Active));
}

fn key_with(not_before: &str, not_after: Option<&str>, revoked_at: Option<&str>) -> KeyLookup {
    let mut v: Value = serde_json::from_str(KEY).unwrap();
    v["not_before"] = Value::String(not_before.into());
    v["not_after"] = not_after.map_or(Value::Null, |s| Value::String(s.into()));
    v["revoked"] = revoked_at.map_or(
        Value::Null,
        |s| serde_json::json!({ "at": s, "by": "user", "reason": "user" }),
    );
    serde_json::from_value(v).expect("decodes")
}

#[test]
fn client_status_at_follows_precedence() {
    let nb = "2026-01-01T00:00:00Z";
    let na = "2027-01-01T00:00:00Z";

    // Plain validity window, boundaries inclusive at not_before, exclusive at not_after.
    let k = key_with(nb, Some(na), None);
    assert_eq!(
        k.status_at(at("2025-12-31T23:59:59Z")),
        KeyStatus::NotYetValid
    );
    assert_eq!(k.status_at(at(nb)), KeyStatus::Active);
    assert_eq!(k.status_at(at("2026-12-31T23:59:59Z")), KeyStatus::Active);
    assert_eq!(k.status_at(at(na)), KeyStatus::Expired);

    // Revoked from revoked.at on, and it beats expired.
    let k = key_with(nb, Some(na), Some("2026-06-01T00:00:00Z"));
    assert_eq!(k.status_at(at("2026-05-31T23:59:59Z")), KeyStatus::Active);
    assert_eq!(k.status_at(at("2026-06-01T00:00:00Z")), KeyStatus::Revoked);
    assert_eq!(k.status_at(at("2028-01-01T00:00:00Z")), KeyStatus::Revoked);

    // Revoked after expiry: expired until revoked.at, revoked from then on.
    let k = key_with(nb, Some(na), Some("2027-06-01T00:00:00Z"));
    assert_eq!(k.status_at(at(na)), KeyStatus::Expired);
    assert_eq!(k.status_at(at("2027-06-01T00:00:00Z")), KeyStatus::Revoked);

    // Revoked beats not yet valid.
    let k = key_with(nb, Some(na), Some("2025-06-01T00:00:00Z"));
    assert_eq!(k.status_at(at("2025-12-31T00:00:00Z")), KeyStatus::Revoked);

    // Expired beats not yet valid (a window that ends before it starts).
    let k = key_with(na, Some(nb), None);
    assert_eq!(k.status_at(at("2026-06-01T00:00:00Z")), KeyStatus::Expired);

    // No not_after: never expires.
    let k = key_with(nb, None, None);
    assert_eq!(k.status_at(at("2099-01-01T00:00:00Z")), KeyStatus::Active);

    // KeyEntry follows the same rule.
    let id: IdentityLookup = serde_json::from_str(IDENTITY).unwrap();
    let revoked = &id.keys[0];
    assert_eq!(
        revoked.status_at(at("2026-05-31T00:00:00Z")),
        KeyStatus::Active
    );
    assert_eq!(
        revoked.status_at(at("2026-06-01T12:00:00Z")),
        KeyStatus::Revoked
    );
    assert_eq!(
        revoked.status_at(at("2025-12-31T00:00:00Z")),
        KeyStatus::NotYetValid
    );
}

fn decode_all(bytes: &[u8]) {
    let _ = serde_json::from_slice::<KeyLookup>(bytes);
    let _ = serde_json::from_slice::<IdentityLookup>(bytes);
    let _ = serde_json::from_slice::<Problem>(bytes);
    if let Ok(k) = serde_json::from_slice::<KeyLookup>(bytes) {
        let _ = k.is_valid();
        let _ = k.status_at(OffsetDateTime::UNIX_EPOCH);
    }
}

proptest! {
    #[test]
    fn client_never_panics_on_any_body(bytes in proptest::collection::vec(any::<u8>(), 0..512)) {
        decode_all(&bytes);
    }

    #[test]
    fn client_never_panics_on_mutated_fixtures(
        which in 0usize..5,
        edits in proptest::collection::vec((any::<prop::sample::Index>(), any::<u8>()), 1..8),
    ) {
        let mut body = [KEY, IDENTITY, IDENTITY_NOT_FOUND, MIRROR_KEY, KEY_CA][which].as_bytes().to_vec();
        for (i, b) in edits {
            let i = i.index(body.len());
            body[i] = b;
        }
        decode_all(&body);
    }
}

/// FTR-005: `public_key` is decoded from the server's answers (`key.json`, `identity.json`), and is
/// `None` from a server that does not send it (older servers), on a key answer and on an identity's key
/// entries.
#[test]
fn wire_decodes_public_key() {
    let line = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl";
    let key: KeyLookup = serde_json::from_str(KEY).expect("key.json decodes");
    assert!(
        key.public_key
            .as_deref()
            .is_some_and(|p| p.starts_with("-----BEGIN PUBLIC KEY-----\n")),
        "{:?}",
        key.public_key
    );
    let id: IdentityLookup = serde_json::from_str(IDENTITY).expect("identity.json decodes");
    assert!(id.keys.iter().all(|k| k.public_key.is_some()));
    assert_eq!(id.keys[2].public_key.as_deref(), Some(line));

    let mut v: Value = serde_json::from_str(KEY).expect("JSON");
    v["fingerprint"] = Value::from(format!("ssh:{}", "ab".repeat(32)));
    v["key_type"] = Value::from("ssh");
    v["usage"] = Value::from("signing");
    v["algorithm"] = Value::from("ssh-ed25519");
    v["public_key"] = Value::from(line);
    let with = serde_json::to_string(&v).expect("JSON");
    let key: KeyLookup = round_trip("key with public_key", &with);
    assert_eq!(key.public_key.as_deref(), Some(line));

    // An older server sends no field, or null.
    let mut v: Value = serde_json::from_str(IDENTITY).expect("JSON");
    for k in v["keys"].as_array_mut().expect("keys") {
        k.as_object_mut().expect("key").remove("public_key");
    }
    let id: IdentityLookup = serde_json::from_value(v).expect("absent decodes");
    assert!(id.keys.iter().all(|k| k.public_key.is_none()));
    let mut v: Value = serde_json::from_str(KEY).expect("JSON");
    v["public_key"] = Value::Null;
    let key: KeyLookup = serde_json::from_value(v).expect("null decodes");
    assert!(key.public_key.is_none());
}

/// `key_ca.json` as a server with CA checks sends it: `ca_status` set to `value`.
fn ca_key_with(status: &str, ca_status: Option<&str>) -> KeyLookup {
    let mut v: Value = serde_json::from_str(KEY_CA).unwrap();
    v["status"] = Value::String(status.into());
    if let Some(c) = ca_status {
        v["ca_status"] = Value::String(c.into());
    }
    serde_json::from_value(v).expect("decodes")
}

/// MNT-006 R-6 (FTR-013 T11): a lookup that reports the key's CA status as held or unknown is not
/// valid, for a key lookup and for each key of an identity lookup; `good` and an absent
/// `ca_status` (a server without CA checks) are judged as before.
#[test]
fn client_treats_held_or_unknown_ca_status_as_not_valid() {
    for (value, expected) in [("held", CaStatus::Held), ("unknown", CaStatus::Unknown)] {
        let k = ca_key_with("active", Some(value));
        assert_eq!(k.ca_status, Some(expected));
        assert!(!k.is_valid(), "ca_status {value} is not valid");
    }
    let revoked = ca_key_with("active", Some("revoked"));
    assert_eq!(revoked.ca_status, Some(CaStatus::Revoked));
    assert!(!revoked.is_valid());
    let other = ca_key_with("active", Some("pending"));
    assert_eq!(other.ca_status, Some(CaStatus::Other));
    assert!(
        !other.is_valid(),
        "a CA status the client does not know is not valid"
    );

    let mut good: Value = serde_json::from_str(KEY_CA).unwrap();
    good["ca_status"] = Value::String("good".into());
    good["ca_checked_at"] = Value::String("2026-11-22T10:00:00Z".into());
    let good: KeyLookup = serde_json::from_value(good).expect("decodes");
    assert_eq!(good.ca_status, Some(CaStatus::Good));
    assert_eq!(good.ca_checked_at, Some(at("2026-11-22T10:00:00Z")));
    assert!(good.is_valid());
    let absent = ca_key_with("active", None);
    assert_eq!(absent.ca_status, None);
    assert!(
        absent.is_valid(),
        "an answer without ca_status is judged as before"
    );

    // The same rule for a key listed in an identity lookup.
    let mut id: Value = serde_json::from_str(IDENTITY).unwrap();
    id["keys"][0]["status"] = Value::String("active".into());
    id["keys"][0]["revoked"] = Value::Null;
    id["keys"][0]["not_after"] = Value::Null;
    let base: IdentityLookup = serde_json::from_value(id.clone()).expect("decodes");
    assert!(base.keys[0].is_valid(base.identity.status));
    for value in ["held", "unknown"] {
        id["keys"][0]["ca_status"] = Value::String(value.into());
        let lookup: IdentityLookup = serde_json::from_value(id.clone()).expect("decodes");
        assert!(
            !lookup.keys[0].is_valid(lookup.identity.status),
            "ca_status {value} is not valid"
        );
    }
}

/// FTR-013 R-1 (T11): a held key decodes as `Suspended` with `ca_status: held`, is not valid,
/// and `status_at` keeps `Suspended`.
#[test]
fn client_reads_suspended_as_not_valid() {
    let k = ca_key_with("suspended", Some("held"));
    assert_eq!(k.status, KeyStatus::Suspended);
    assert_eq!(k.ca_status, Some(CaStatus::Held));
    assert!(!k.is_valid());
    assert_eq!(
        k.status_at(at("2027-01-01T00:00:00Z")),
        KeyStatus::Suspended
    );
}

/// FTR-013 (T11): a stale hold is reported `suspended` with `ca_status: unknown`; not valid.
#[test]
fn client_treats_unknown_ca_status_as_not_valid() {
    let k = ca_key_with("suspended", Some("unknown"));
    assert_eq!(k.ca_status, Some(CaStatus::Unknown));
    assert!(!k.is_valid());
    let k = ca_key_with("active", Some("unknown"));
    assert!(!k.is_valid());
}

/// FTR-013 R-2 (T11): once the CA lifts the hold the answer is `active` with `ca_status: good`,
/// and the key is valid again.
#[test]
fn client_lifted_hold_is_valid_again() {
    let k = ca_key_with("active", Some("good"));
    assert_eq!(k.status, KeyStatus::Active);
    assert!(k.is_valid());
}

/// FTR-022 R-13: `lapsed`, `provisional` and `parked` parse to their variants and are never
/// valid; an unknown value is `Other`; an answer without `binding_until` and `parked_since` still
/// parses; `status_at` turns an active key `Lapsed` from its `binding_until` on.
#[test]
fn new_statuses_are_not_valid() {
    for (word, status) in [
        ("lapsed", KeyStatus::Lapsed),
        ("provisional", KeyStatus::Provisional),
        ("dormant", KeyStatus::Other),
    ] {
        let mut v: Value = serde_json::from_str(KEY).unwrap();
        v["status"] = Value::String(word.into());
        let k: KeyLookup = serde_json::from_value(v).expect("decodes");
        assert_eq!(k.status, status, "{word}");
        assert!(!k.is_valid(), "{word}");
    }
    for (word, status) in [
        ("parked", IdentityStatus::Parked),
        ("provisional", IdentityStatus::Provisional),
    ] {
        let mut v: Value = serde_json::from_str(KEY).unwrap();
        v["identity"]["status"] = Value::String(word.into());
        v["identity"]["parked_since"] = Value::String("2027-02-01T00:00:00Z".into());
        let k: KeyLookup = serde_json::from_value(v).expect("decodes");
        assert_eq!(k.identity.status, status, "{word}");
        assert_eq!(k.identity.parked_since, Some(at("2027-02-01T00:00:00Z")));
        assert!(!k.is_valid(), "{word}");
    }
    // Without the new fields: parses, as before.
    let k: KeyLookup = serde_json::from_str(KEY).expect("decodes");
    assert_eq!(k.binding_until, None);
    assert_eq!(k.identity.parked_since, None);
    assert!(k.is_valid());

    // A binding end passing while cached recomputes to Lapsed; a provisional key stays so.
    let mut v: Value = serde_json::from_str(KEY).unwrap();
    v["binding_until"] = Value::String("2027-03-01T00:00:00Z".into());
    let k: KeyLookup = serde_json::from_value(v).expect("decodes");
    assert_eq!(k.binding_until, Some(at("2027-03-01T00:00:00Z")));
    assert_eq!(k.status_at(at("2027-02-28T00:00:00Z")), k.status);
    assert_eq!(k.status_at(at("2027-03-01T00:00:00Z")), KeyStatus::Lapsed);
    let mut v: Value = serde_json::from_str(KEY).unwrap();
    v["status"] = Value::String("provisional".into());
    let p: KeyLookup = serde_json::from_value(v).expect("decodes");
    assert_eq!(
        p.status_at(at("2030-01-01T00:00:00Z")),
        KeyStatus::Provisional
    );
}
