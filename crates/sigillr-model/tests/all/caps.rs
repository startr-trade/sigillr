//! FTR-032: the caps on every permanent record, as the model states them.

use sigillr_model::caps::{
    self, ADMINS_MAX, CapError, ISSUER_DN_BYTES_MAX, KEYS_MAX, MEMBERS_MAX, PUBLIC_KEY_BYTES_MAX,
    SUBKEYS_MAX, TAG_BYTES_MAX, TAGS_MAX, check_identity, check_key, check_parked,
};
use sigillr_model::{
    Bound, EffectiveKeyStatus, Fingerprint, IdentityRecord, Issuer, KeyRecord, KeyStatus, KeyType,
    KeyUsage, Kind, OpSeq, ParkedKey, ParkedRecord, Proofing, Pseudonym, UserId, from_yaml,
    to_yaml,
};
use time::OffsetDateTime;
use time::macros::datetime;

const NOW: OffsetDateTime = datetime!(2026-12-03 10:00:00 UTC);

fn identity() -> IdentityRecord {
    IdentityRecord::new(
        UserId::from_registry("acme").unwrap(),
        Kind::Organisation,
        Pseudonym::from_registry("Acme").unwrap(),
        vec![],
        NOW,
    )
}

fn member(i: usize) -> UserId {
    UserId::from_registry(&format!("member{i:05}")).unwrap()
}

fn key() -> KeyRecord {
    KeyRecord {
        fingerprint: Fingerprint::of_spki(b"spki"),
        key_type: KeyType::X509,
        usage: KeyUsage::Login,
        algorithm: "ecdsa-p256".into(),
        public_key: "-----BEGIN PUBLIC KEY-----".into(),
        not_before: NOW,
        not_after: Some(datetime!(2027-12-03 10:00:00 UTC)),
        issuer: Issuer::SelfSigned,
        status: KeyStatus::Active,
        bound: Bound {
            at: NOW,
            op: OpSeq::new(2),
        },
        binding_until: None,
        revoked: None,
        subkeys: vec![],
    }
}

fn parked_key() -> ParkedKey {
    let k = key();
    ParkedKey {
        fingerprint: k.fingerprint,
        key_type: k.key_type,
        usage: k.usage,
        algorithm: k.algorithm,
        public_key: k.public_key,
        not_before: k.not_before,
        not_after: k.not_after,
        binding_until: None,
        issuer: k.issuer,
        status: EffectiveKeyStatus::Lapsed,
        revoked: None,
    }
}

fn parked(keys: usize) -> ParkedRecord {
    ParkedRecord {
        user_id: UserId::from_registry("alice").unwrap(),
        kind: Kind::Person,
        proofing: Proofing::SelfAsserted,
        parked_at: NOW,
        no_valid_key_since: NOW,
        parked_from: "4f1c0000000000000000000000000000000000aa".parse().unwrap(),
        last_op: OpSeq::new(7),
        keys: (0..keys).map(|_| parked_key()).collect(),
    }
}

fn field(e: Result<(), CapError>) -> (&'static str, usize, usize) {
    let e = e.expect_err("over a cap");
    (e.field, e.cap, e.found)
}

/// R-1: a record exactly at every cap is legal; one more of any breaks the right one.
#[test]
fn caps_accept_a_full_but_legal_identity() {
    let mut r = identity();
    r.tags = (0..TAGS_MAX).map(|_| "t".repeat(TAG_BYTES_MAX)).collect();
    r.members = (0..MEMBERS_MAX).map(member).collect();
    r.admins = (0..ADMINS_MAX).map(member).collect();
    assert_eq!(check_identity(&r), Ok(()));
    r.tags.push("x".into());
    assert_eq!(field(check_identity(&r)).0, "identity.tags");
    r.tags.pop();
    r.tags[0].push('x');
    assert_eq!(field(check_identity(&r)).0, "identity.tag_bytes");
    r.tags[0].pop();
    r.members.push(member(MEMBERS_MAX));
    assert_eq!(field(check_identity(&r)).0, "identity.members");
    r.members.pop();
    r.admins.push(member(ADMINS_MAX));
    assert_eq!(field(check_identity(&r)).0, "identity.admins");
}

#[test]
fn identity_with_too_many_tags_refused() {
    let mut r = identity();
    r.tags = (0..=TAGS_MAX).map(|i| format!("tag{i}")).collect();
    assert_eq!(
        field(check_identity(&r)),
        ("identity.tags", TAGS_MAX, TAGS_MAX + 1)
    );
}

#[test]
fn identity_tag_over_length_refused() {
    let mut r = identity();
    r.tags = vec!["a".repeat(TAG_BYTES_MAX + 1)];
    assert_eq!(
        field(check_identity(&r)),
        ("identity.tag_bytes", TAG_BYTES_MAX, TAG_BYTES_MAX + 1)
    );
}

#[test]
fn identity_with_too_many_members_refused() {
    let mut r = identity();
    r.members = (0..=MEMBERS_MAX).map(member).collect();
    assert_eq!(
        field(check_identity(&r)),
        ("identity.members", MEMBERS_MAX, MEMBERS_MAX + 1)
    );
}

#[test]
fn identity_with_too_many_admins_refused() {
    let mut r = identity();
    r.members = (0..=ADMINS_MAX).map(member).collect();
    r.admins = (0..=ADMINS_MAX).map(member).collect();
    assert_eq!(
        field(check_identity(&r)),
        ("identity.admins", ADMINS_MAX, ADMINS_MAX + 1)
    );
}

#[test]
fn key_public_key_over_cap_refused() {
    let mut k = key();
    k.public_key = "k".repeat(PUBLIC_KEY_BYTES_MAX);
    assert_eq!(check_key(&k), Ok(()));
    k.public_key.push('k');
    assert_eq!(
        field(check_key(&k)),
        (
            "key.public_key",
            PUBLIC_KEY_BYTES_MAX,
            PUBLIC_KEY_BYTES_MAX + 1
        )
    );
}

#[test]
fn key_with_too_many_subkeys_refused() {
    let mut k = key();
    k.subkeys = (0..SUBKEYS_MAX)
        .map(|i| Fingerprint::of_spki(&[i as u8, 1]))
        .collect();
    assert_eq!(check_key(&k), Ok(()));
    k.subkeys.push(Fingerprint::of_spki(b"one more"));
    assert_eq!(
        field(check_key(&k)),
        ("key.subkeys", SUBKEYS_MAX, SUBKEYS_MAX + 1)
    );
}

#[test]
fn key_issuer_dn_over_cap_refused() {
    let mut k = key();
    k.issuer = Issuer::Ca {
        dn: "d".repeat(ISSUER_DN_BYTES_MAX + 1),
    };
    assert_eq!(
        field(check_key(&k)),
        (
            "key.issuer_dn",
            ISSUER_DN_BYTES_MAX,
            ISSUER_DN_BYTES_MAX + 1
        )
    );
}

#[test]
fn parked_with_too_many_keys_refused() {
    assert_eq!(check_parked(&parked(KEYS_MAX)), Ok(()));
    assert_eq!(
        field(check_parked(&parked(KEYS_MAX + 1))),
        ("parked.keys", KEYS_MAX, KEYS_MAX + 1)
    );
    // Each tombstone key is held to the key caps.
    let mut p = parked(1);
    p.keys[0].public_key = "k".repeat(PUBLIC_KEY_BYTES_MAX + 1);
    assert_eq!(field(check_parked(&p)).0, "key.public_key");
}

/// R-2: reads never refuse a record for its size.
#[test]
fn oversize_record_still_parses() {
    let mut r = identity();
    r.tags = (0..40).map(|i| format!("tag{i}")).collect();
    let yaml = to_yaml(&r);
    assert_eq!(from_yaml::<IdentityRecord>(&yaml).unwrap(), r);
    let mut k = key();
    k.public_key = "k".repeat(20_000);
    let yaml = to_yaml(&k);
    assert_eq!(from_yaml::<KeyRecord>(&yaml).unwrap(), k);
}

/// R-4: the error names the field, the cap and the amount, and never the value.
#[test]
fn cap_error_names_the_field_and_the_limits() {
    let mut r = identity();
    r.tags = vec!["MARKER-VALUE".repeat(20)];
    let e = check_identity(&r).expect_err("tag over its length");
    let text = e.to_string();
    assert!(text.contains("identity.tag_bytes"), "{text}");
    assert!(text.contains(&TAG_BYTES_MAX.to_string()), "{text}");
    assert!(text.contains(&(12 * 20).to_string()), "{text}");
    assert!(!text.contains("MARKER"), "{text}");
    assert!(!format!("{e:?}").contains("MARKER"));
    assert_eq!(
        CapError {
            field: "identity.tags",
            cap: 32,
            found: 40
        }
        .to_string(),
        "identity.tags holds 40 entries; the cap is 32"
    );
    assert!(caps::is_closing(&sigillr_model::OpKind::REVOKE));
    assert!(!caps::is_closing(&sigillr_model::OpKind::BIND));
}
