//! FEAT-011: the registry's record types and formats.

use sigillr_model::{
    Bound, By, EffectiveKeyStatus, FingerprintError, FormatError, FpAlg, IdentityRecord,
    IdentityStatus, Issuer, KeyRecord, KeyStatus, KeyType, KeyUsage, Kind, LifecyclePolicy, OpKind,
    OpRecord, OpSeq, ParkedKey, ParkedRecord, Proofing, Pseudonym, Revocation, UserId, from_yaml,
    to_yaml,
};
use sigillr_model::{Fingerprint, format};
use sigillr_model::{Proof, ProofBasis, check_proofing, effective_proofing, normalise_domain};
use time::OffsetDateTime;
use time::macros::datetime;

const NOW: OffsetDateTime = datetime!(2026-11-22 10:00:00 UTC);

fn alice() -> IdentityRecord {
    IdentityRecord::new(
        UserId::from_registry("alice").unwrap(),
        Kind::Person,
        Pseudonym::from_registry("Alice").unwrap(),
        vec![],
        NOW,
    )
}

fn key() -> KeyRecord {
    KeyRecord {
        fingerprint: Fingerprint::of_spki(b"spki"),
        key_type: KeyType::X509,
        usage: KeyUsage::Login,
        algorithm: "ecdsa-p256".into(),
        public_key: format::spki_to_pem(b"spki"),
        not_before: datetime!(2026-11-22 00:00:00 UTC),
        not_after: Some(datetime!(2027-11-22 00:00:00 UTC)),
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

/// R-2: a new identity is self-asserted and active, and says so in its YAML.
#[test]
fn new_identity_is_self_asserted() {
    let r = alice();
    assert_eq!(r.proofing, Proofing::SelfAsserted);
    assert_eq!(r.status, IdentityStatus::Active);
    let yaml = String::from_utf8(to_yaml(&r)).unwrap();
    assert!(yaml.contains("proofing: self-asserted"), "{yaml}");
    assert!(yaml.starts_with("format: sigillr.identity/v1\n"), "{yaml}");
    assert!(yaml.ends_with('\n'));
    let back: IdentityRecord = from_yaml(yaml.as_bytes()).unwrap();
    assert_eq!(back, r);
}

#[test]
fn fingerprint_parse_forms() {
    let hex64 = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08";
    let x: Fingerprint = format!("sha256:{hex64}").parse().unwrap();
    assert_eq!(x.alg(), FpAlg::Sha256);
    assert_eq!(x.hex(), hex64);
    assert_eq!(x.to_string(), format!("sha256:{hex64}"));
    assert_eq!(x.file_name(), format!("sha256-{hex64}"));
    // dash form, upper case, and bare 64 hex all give the same X.509 fingerprint
    assert_eq!(
        format!("SHA256-{}", hex64.to_uppercase()).parse::<Fingerprint>(),
        Ok(x)
    );
    assert_eq!(hex64.parse::<Fingerprint>(), Ok(x));
    assert_eq!(x.file_name().parse::<Fingerprint>(), Ok(x));

    let s: Fingerprint = format!("ssh:{hex64}").parse().unwrap();
    assert_eq!(s.alg(), FpAlg::Ssh);
    assert_eq!(s.to_string(), format!("ssh:{hex64}"));
    assert_ne!(s, x);

    let v4 = "0123456789abcdef0123456789abcdef01234567";
    let g: Fingerprint = format!("gpg:{v4}").parse().unwrap();
    assert_eq!(g.alg(), FpAlg::Gpg);
    assert_eq!(g.hex(), v4);
    assert_eq!(g, Fingerprint::from_openpgp(g.as_bytes()).unwrap());
    let v6: Fingerprint = format!("gpg-{hex64}").parse().unwrap();
    assert_eq!(v6.as_bytes().len(), 32);
    assert_eq!(
        Fingerprint::from_openpgp(&[0u8; 21]),
        Err(FingerprintError::BadLength)
    );

    assert_eq!(
        format!("md5:{hex64}").parse::<Fingerprint>(),
        Err(FingerprintError::UnknownAlgorithm)
    );
    assert_eq!(
        "sha256:zz".parse::<Fingerprint>(),
        Err(FingerprintError::BadHex)
    );
    assert_eq!(
        format!("sha256:{v4}").parse::<Fingerprint>(),
        Err(FingerprintError::BadLength)
    );
    assert!("".parse::<Fingerprint>().is_err());
}

/// Every name a record contributes to a registry path is lower-case ASCII with no `:`, `/` or
/// `\`, so the repository checks out on Windows and on case-insensitive file systems.
#[test]
fn layout_paths_are_portable() {
    let portable = |s: &str| {
        !s.is_empty()
            && s.bytes().all(|b| {
                b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_' | b'.')
            })
            && !s.starts_with('.')
    };
    let fps = [
        Fingerprint::of_spki(b"a"),
        Fingerprint::of_ssh_blob(b"b"),
        Fingerprint::from_openpgp(&[0xAB; 20]).unwrap(),
    ];
    for fp in fps {
        assert!(portable(&fp.file_name()), "{}", fp.file_name());
        assert!(portable(&format!("{}.yaml", fp.file_name())));
    }
    assert!(portable(
        UserId::from_registry("alice-01.b_c").unwrap().as_str()
    ));
    for bad in [
        "", "Alice", "a/b", "a\\b", "a:b", ".", "..", ".hidden", "a b", "é",
    ] {
        assert!(UserId::from_registry(bad).is_err(), "{bad:?} accepted");
    }
}

#[test]
fn key_and_op_records_round_trip() {
    let mut k = key();
    let yaml = to_yaml(&k);
    let text = String::from_utf8(yaml.clone()).unwrap();
    assert!(text.starts_with("format: sigillr.key/v1\n"), "{text}");
    assert!(text.contains("issuer: self-signed"), "{text}");
    assert!(!text.contains("subkeys"), "{text}");
    assert_eq!(from_yaml::<KeyRecord>(&yaml).unwrap(), k);
    assert_eq!(to_yaml(&k), yaml, "deterministic");

    k.issuer = Issuer::Ca {
        dn: "CN=Example CA,O=Example".into(),
    };
    k.status = KeyStatus::Revoked;
    k.revoked = Some(Revocation {
        at: NOW,
        by: By::Ca,
        reason: "ca:key_compromise".into(),
        op: OpSeq::new(3),
    });
    assert_eq!(from_yaml::<KeyRecord>(&to_yaml(&k)).unwrap(), k);
    assert_eq!(k.effective_status(NOW, None), EffectiveKeyStatus::Revoked);

    let op = OpRecord {
        seq: OpSeq::new(2),
        op: OpKind::BIND,
        at: NOW,
        user_id: UserId::from_registry("alice").unwrap(),
        by: By::User,
        key: Some(k.fingerprint),
        detail: Default::default(),
        prev: Some([7u8; 32]),
    };
    let yaml = to_yaml(&op);
    let text = String::from_utf8(yaml.clone()).unwrap();
    assert!(text.starts_with("format: sigillr.op/v1\n"), "{text}");
    assert!(text.contains("op: bind"), "{text}");
    assert_eq!(from_yaml::<OpRecord>(&yaml).unwrap(), op);

    let first = OpRecord {
        seq: OpSeq::FIRST,
        prev: None,
        ..op
    };
    assert_eq!(from_yaml::<OpRecord>(&to_yaml(&first)).unwrap(), first);
}

#[test]
fn unknown_fields_and_kinds_are_kept_unknown_versions_refused() {
    let yaml = b"format: sigillr.op/v1\nseq: 4\nop: totp-renew\nat: 2026-11-22T10:00:00Z\nuser_id: alice\nby: user\ndetail: {x: 1}\nprev: null\nfuture_field: 3\n";
    let op: OpRecord = from_yaml(yaml).unwrap();
    assert_eq!(op.op.as_str(), "totp-renew");
    assert_eq!(op.detail.len(), 1);

    let v2 = b"format: sigillr.op/v2\nseq: 1\n";
    assert!(matches!(
        from_yaml::<OpRecord>(v2),
        Err(FormatError::UnknownVersion(_))
    ));
    assert!(matches!(
        from_yaml::<IdentityRecord>(yaml),
        Err(FormatError::WrongKind { .. })
    ));
    assert!(matches!(
        from_yaml::<OpRecord>(b"seq: 1\n"),
        Err(FormatError::MissingFormat)
    ));
}

#[test]
fn effective_status_orders_expired_and_not_yet_valid() {
    let k = key();
    assert_eq!(k.effective_status(NOW, None), EffectiveKeyStatus::Active);
    assert_eq!(
        k.effective_status(datetime!(2027-11-22 00:00:00 UTC), None),
        EffectiveKeyStatus::Expired
    );
    assert_eq!(
        k.effective_status(datetime!(2026-11-21 00:00:00 UTC), None),
        EffectiveKeyStatus::NotYetValid
    );
}

#[test]
fn spki_pem_round_trips() {
    let pem = format::spki_to_pem(b"\x30\x03\x02\x01\x00");
    assert!(pem.starts_with("-----BEGIN PUBLIC KEY-----\n"));
    assert_eq!(
        format::spki_from_pem(&pem).unwrap(),
        b"\x30\x03\x02\x01\x00"
    );
}

/// FEAT-046 R-1: `admins` is written only when it is not empty, so every record without
/// admins keeps its v0.2.1 bytes; a record with admins round-trips.
#[test]
fn admins_field_absent_when_empty() {
    let a = alice();
    assert!(a.admins.is_empty());
    let yaml = String::from_utf8(to_yaml(&a)).expect("utf-8");
    assert_eq!(
        yaml,
        "format: sigillr.identity/v1\nuser_id: alice\nkind: person\npseudonym: Alice\ntags: []\n\
         proofing: self-asserted\nstatus: active\nnip05: false\nmembers: []\n\
         created: \"2026-11-22T10:00:00Z\"\n"
    );
    assert!(!yaml.contains("admins"));
    let back: IdentityRecord = from_yaml(yaml.as_bytes()).expect("read");
    assert_eq!(back, a);

    let mut org = alice();
    org.kind = Kind::Organisation;
    let bob = UserId::from_registry("bob").unwrap();
    let carol = UserId::from_registry("carol").unwrap();
    org.members = vec![bob.clone(), carol];
    org.admins = vec![bob];
    let yaml = String::from_utf8(to_yaml(&org)).expect("utf-8");
    let (m, ad, c) = (
        yaml.find("members:").expect("members"),
        yaml.find("admins:").expect("admins written"),
        yaml.find("created:").expect("created"),
    );
    assert!(m < ad && ad < c, "admins after members: {yaml}");
    let back: IdentityRecord = from_yaml(yaml.as_bytes()).expect("read");
    assert_eq!(back, org);
    assert_eq!(Kind::default(), Kind::Person);
}

fn policy(legacy: OffsetDateTime) -> LifecyclePolicy {
    LifecyclePolicy {
        legacy_binding_until: legacy,
        binding_life_days: 395,
        confirm_window_days: 60,
        park_after_days: 365,
        written: NOW,
    }
}

/// FTR-022 R-1: a key with a binding end before its certificate's end is active before it and
/// lapsed after it; revoked and expired still win; with no policy and no `binding_until` it
/// never lapses; a key without `binding_until` takes the policy's legacy date.
#[test]
fn key_lapses_at_binding_end() {
    let mut k = key();
    let end = datetime!(2027-03-01 00:00:00 UTC);
    k.binding_until = Some(end);
    let before = datetime!(2027-02-28 23:59:59 UTC);
    assert_eq!(k.effective_status(before, None), EffectiveKeyStatus::Active);
    assert_eq!(k.effective_status(end, None), EffectiveKeyStatus::Lapsed);
    assert_eq!(k.binding_end(None), Some(end));
    assert_eq!(k.valid_until(None), Some(end));
    // Expired wins over lapsed.
    assert_eq!(
        k.effective_status(datetime!(2027-11-22 00:00:00 UTC), None),
        EffectiveKeyStatus::Expired
    );
    // The binding end round-trips and is written after `bound`.
    let text = String::from_utf8(to_yaml(&k)).unwrap();
    let (b, bu, r) = (
        text.find("bound:").unwrap(),
        text.find("binding_until:").unwrap(),
        text.find("revoked:").unwrap(),
    );
    assert!(b < bu && bu < r, "{text}");
    assert_eq!(from_yaml::<KeyRecord>(text.as_bytes()).unwrap(), k);

    // Revoked wins over lapsed.
    let mut revoked = k.clone();
    revoked.status = KeyStatus::Revoked;
    revoked.revoked = Some(Revocation {
        at: datetime!(2027-01-01 00:00:00 UTC),
        by: By::User,
        reason: "user".into(),
        op: OpSeq::new(3),
    });
    assert_eq!(
        revoked.effective_status(end, None),
        EffectiveKeyStatus::Revoked
    );
    assert_eq!(
        revoked.valid_until(None),
        Some(datetime!(2027-01-01 00:00:00 UTC))
    );

    // No policy and no binding end: never lapses before the certificate ends.
    let plain = key();
    assert!(!to_yaml(&plain).windows(13).any(|w| w == b"binding_until"));
    assert_eq!(plain.binding_end(None), None);
    assert_eq!(
        plain.effective_status(datetime!(2027-11-21 00:00:00 UTC), None),
        EffectiveKeyStatus::Active
    );
    // The policy's legacy date applies to a key without its own binding end.
    let p = policy(end);
    assert_eq!(plain.binding_end(Some(&p)), Some(end));
    assert_eq!(
        plain.effective_status(end, Some(&p)),
        EffectiveKeyStatus::Lapsed
    );
    // A key's own binding end wins over the policy's.
    let later = datetime!(2027-06-01 00:00:00 UTC);
    let mut own = key();
    own.binding_until = Some(later);
    assert_eq!(
        own.effective_status(end, Some(&p)),
        EffectiveKeyStatus::Active
    );
}

/// FTR-022: the lifecycle policy and the parked tombstone round-trip with their format lines.
#[test]
fn parked_record_round_trips() {
    let p = policy(datetime!(2027-12-22 10:00:00 UTC));
    let yaml = to_yaml(&p);
    assert!(
        String::from_utf8(yaml.clone())
            .unwrap()
            .starts_with("format: sigillr.lifecycle/v1\n")
    );
    assert_eq!(from_yaml::<LifecyclePolicy>(&yaml).unwrap(), p);

    let k = key();
    let rec = ParkedRecord {
        user_id: UserId::from_registry("alice").unwrap(),
        kind: Kind::Person,
        proofing: Proofing::SelfAsserted,
        parked_at: datetime!(2028-02-01 03:00:00 UTC),
        no_valid_key_since: datetime!(2027-01-30 10:12:00 UTC),
        parked_from: "4f1c0000000000000000000000000000000000aa".parse().unwrap(),
        last_op: OpSeq::new(7),
        keys: vec![ParkedKey {
            fingerprint: k.fingerprint,
            key_type: k.key_type,
            usage: k.usage,
            algorithm: k.algorithm.clone(),
            public_key: k.public_key.clone(),
            not_before: k.not_before,
            not_after: k.not_after,
            binding_until: Some(datetime!(2027-01-30 10:12:00 UTC)),
            issuer: k.issuer.clone(),
            status: EffectiveKeyStatus::Lapsed,
            revoked: None,
        }],
    };
    let yaml = to_yaml(&rec);
    let text = String::from_utf8(yaml.clone()).unwrap();
    assert!(text.starts_with("format: sigillr.parked/v1\n"), "{text}");
    assert!(text.contains("status: lapsed"), "{text}");
    // decided on 2026-12-01: the tombstone keeps each key's public key (FTR-022 T17)
    assert!(text.contains("public_key: "), "{text}");
    assert_eq!(from_yaml::<ParkedRecord>(&yaml).unwrap(), rec);
    assert_eq!(to_yaml(&rec), yaml, "deterministic");
}

// ---- FTR-030: the proof behind a verified level ----

fn verified_org() -> IdentityRecord {
    let mut org = IdentityRecord::new(
        UserId::from_registry("acme").unwrap(),
        Kind::Organisation,
        Pseudonym::from_registry("Acme").unwrap(),
        vec![],
        NOW,
    );
    org.proofing = Proofing::Verified;
    org.proof = Some(Proof {
        basis: ProofBasis::Domain,
        basis_ref: "example.org".into(),
        verified_at: datetime!(2026-12-03 10:00:00 UTC),
        expires_at: datetime!(2027-03-03 10:00:00 UTC),
    });
    org
}

/// R-1: a verified organisation's record carries its proof after the level, and reads back equal.
#[test]
fn proofing_record_round_trips() {
    let org = verified_org();
    let yaml = String::from_utf8(to_yaml(&org)).expect("utf-8");
    assert!(
        yaml.contains(
            "proofing: verified\nproof:\n  basis: domain\n  basis_ref: example.org\n  \
             verified_at: \"2026-12-03T10:00:00Z\"\n  expires_at: \"2027-03-03T10:00:00Z\"\n\
             status: active\n"
        ),
        "{yaml}"
    );
    let back: IdentityRecord = from_yaml(yaml.as_bytes()).expect("read");
    assert_eq!(back, org);
    assert!(check_proofing(back.proofing, back.proof.as_ref()).is_ok());
}

/// R-1: a record without a proof keeps the bytes it had before the field existed.
#[test]
fn identity_without_proof_serialises_as_before() {
    let a = alice();
    assert!(a.proof.is_none());
    let yaml = String::from_utf8(to_yaml(&a)).expect("utf-8");
    assert_eq!(
        yaml,
        "format: sigillr.identity/v1\nuser_id: alice\nkind: person\npseudonym: Alice\ntags: []\n\
         proofing: self-asserted\nstatus: active\nnip05: false\nmembers: []\n\
         created: \"2026-11-22T10:00:00Z\"\n"
    );
    assert!(!yaml.contains("proof:"));
    let back: IdentityRecord = from_yaml(yaml.as_bytes()).expect("read");
    assert_eq!(back, a);
}

/// R-1: level and proof must agree.
#[test]
fn verified_without_basis_refused() {
    assert!(check_proofing(Proofing::Verified, None).is_err());
    let org = verified_org();
    assert!(check_proofing(Proofing::SelfAsserted, org.proof.as_ref()).is_err());
    assert!(check_proofing(Proofing::SelfAsserted, None).is_ok());
    let mut p = org.proof.clone().unwrap();
    p.expires_at = p.verified_at;
    assert!(check_proofing(Proofing::Verified, Some(&p)).is_err());
    let mut p = org.proof.unwrap();
    p.basis_ref = "Example.ORG".into();
    assert!(
        check_proofing(Proofing::Verified, Some(&p)).is_err(),
        "a basis reference must already be normalised"
    );
}

/// R-1: a basis reference that looks like a name, an email address, a URL or an IP is refused.
#[test]
fn basis_value_that_looks_like_a_name_or_email_refused() {
    for bad in [
        "alice@example.org",
        "Jane Doe",
        "https://example.org/x",
        "10.0.0.1",
        "::1",
        "localhost",
        "example",
        "",
        "example..org",
        "example.123",
        "exa_mple.org",
    ] {
        assert!(normalise_domain(bad).is_err(), "{bad:?} must be refused");
        let mut org = verified_org();
        org.proof.as_mut().unwrap().basis_ref = bad.into();
        assert!(
            check_proofing(org.proofing, org.proof.as_ref()).is_err(),
            "{bad:?} as basis_ref"
        );
    }
    assert_eq!(normalise_domain("example.org").unwrap(), "example.org");
    assert_eq!(
        normalise_domain("team.example.org").unwrap(),
        "team.example.org"
    );
    assert_eq!(normalise_domain("Example.ORG").unwrap(), "example.org");
    assert_eq!(
        normalise_domain("bücher.example").unwrap(),
        "xn--bcher-kva.example"
    );
    let long = format!("{}.org", "a".repeat(64));
    assert!(normalise_domain(&long).is_err());
}

/// R-1: a proof past its end reads as self-asserted.
#[test]
fn expired_proof_reads_as_self_asserted() {
    let org = verified_org();
    let end = org.proof.as_ref().unwrap().expires_at;
    assert_eq!(
        effective_proofing(&org, end - time::Duration::seconds(1)),
        Proofing::Verified
    );
    assert_eq!(effective_proofing(&org, end), Proofing::SelfAsserted);
    assert_eq!(effective_proofing(&alice(), NOW), Proofing::SelfAsserted);
}
