//! FTR-036: trusted times from RFC 3161 tokens, Sigstore bundles and forge statements, verified
//! against the verifier's own anchors. Fixtures: `tests/all/fixtures/gen-trusted-time-fixtures.sh`.
#![cfg(feature = "trusted-time")]

use sigillr_client::{TimeAnchors, TimeError, TimeSource, TrustedTime};

const SUBJECT: &[u8] = include_bytes!("fixtures/trusted-time/subject.bin");
const ROOT: &[u8] = include_bytes!("fixtures/trusted-time/tsa-root.pem");
const GOOD: &[u8] = include_bytes!("fixtures/trusted-time/good.tsr");

fn anchors() -> TimeAnchors {
    TimeAnchors::new()
        .with_tsa_roots_pem(ROOT)
        .expect("the TSA root")
}

fn sha256(b: &[u8]) -> [u8; 32] {
    use sha2::Digest;
    sha2::Sha256::digest(b).into()
}

/// FTR-036 R-7: a trusted time carries the SHA-256 of the bytes it was verified for, and
/// evidence over other bytes makes none.
#[test]
fn trusted_time_binds_the_subject_digest() {
    let t = TrustedTime::from_rfc3161(GOOD, SUBJECT, &anchors()).expect("a time");
    assert_eq!(t.subject_sha256(), sha256(SUBJECT));
    assert_eq!(
        TrustedTime::from_rfc3161(GOOD, b"other bytes", &anchors()),
        Err(TimeError::ImprintMismatch)
    );
}

/// FTR-036 R-8: a token from the configured TSA over the subject gives its exact time.
#[test]
fn rfc3161_token_from_configured_tsa_is_accepted() {
    let t = TrustedTime::from_rfc3161(GOOD, SUBJECT, &anchors()).expect("a time");
    assert_eq!(t.earliest(), t.latest());
    assert!(
        matches!(t.source(), TimeSource::Rfc3161 { tsa } if tsa.contains("sigillr-client test TSA"))
    );
    // A bare TimeStampToken (ContentInfo) is accepted as well: the no-EKU fixture is one, and is
    // refused for its certificate, not its form (see below).
}

/// FTR-036 R-8: a TSA under a root the verifier did not configure is refused.
#[test]
fn rfc3161_token_from_unknown_tsa_is_refused() {
    let token = include_bytes!("fixtures/trusted-time/unknown-root.tsr");
    assert_eq!(
        TrustedTime::from_rfc3161(token, SUBJECT, &anchors()),
        Err(TimeError::UnknownTsa)
    );
}

/// FTR-036 R-8: a token over other bytes is refused.
#[test]
fn rfc3161_imprint_mismatch_is_refused() {
    let token = include_bytes!("fixtures/trusted-time/wrong-imprint.tsr");
    assert_eq!(
        TrustedTime::from_rfc3161(token, SUBJECT, &anchors()),
        Err(TimeError::ImprintMismatch)
    );
}

/// FTR-036 R-8: a token whose signature was changed is refused.
#[test]
fn rfc3161_tampered_signature_is_refused() {
    let token = include_bytes!("fixtures/trusted-time/tampered.tsr");
    assert_eq!(
        TrustedTime::from_rfc3161(token, SUBJECT, &anchors()),
        Err(TimeError::BadSignature)
    );
}

/// FTR-036 R-8: a signer without the time-stamping extended key usage is refused.
#[test]
fn rfc3161_without_timestamping_eku_is_refused() {
    let token = include_bytes!("fixtures/trusted-time/no-eku.der");
    assert_eq!(
        TrustedTime::from_rfc3161(token, SUBJECT, &anchors()),
        Err(TimeError::NotTimestamping)
    );
}

/// FTR-036 R-8: the token's stated accuracy widens the interval on both sides.
#[test]
fn rfc3161_accuracy_widens_the_interval() {
    let token = include_bytes!("fixtures/trusted-time/accuracy.tsr");
    let t = TrustedTime::from_rfc3161(token, SUBJECT, &anchors()).expect("a time");
    assert_eq!(
        t.latest() - t.earliest(),
        time::Duration::milliseconds(3000)
    );
}

/// FTR-036 R-8, decided 2026-12-03: a genTime with a fraction of a second is accepted, kept
/// at full precision, and compared at full precision against a membership span (UTC).
#[test]
fn rfc3161_gen_time_fraction_is_compared_at_full_precision() {
    use sigillr_client::{MemberAtVerdict, MembershipSpans, member_at_spans};
    let token = include_bytes!("fixtures/trusted-time/fraction.tsr");
    let t = TrustedTime::from_rfc3161(token, SUBJECT, &anchors()).expect("a time");
    assert_eq!(t.earliest(), t.latest());
    let at = t.earliest();
    assert_ne!(at.nanosecond(), 0, "the fixture's genTime has milliseconds");
    let rfc = |x: time::OffsetDateTime| {
        x.format(&time::format_description::well_known::Rfc3339)
            .unwrap()
    };
    let spans = |to: time::OffsetDateTime| -> MembershipSpans {
        serde_json::from_value(serde_json::json!({
            "org_user_id": "acme", "org_status": "active", "user_id": "alice", "current": null,
            "spans": [{"from": "2026-01-01T00:00:00Z", "to": rfc(to), "how": "removed",
                       "reason": "removed", "vouched_until": rfc(to)}],
            "truncated": false, "registry_commit": "3f2a9c1e5b7d4f6a8c0e2b4d6f8a1c3e5b7d9f0a",
            "checked_at": "2026-12-01T00:00:00Z", "cache_max_age": 60,
            "instance": "https://sigillr.example.org"
        }))
        .expect("spans")
    };
    let whole = at.replace_nanosecond(0).unwrap();
    // Removed in the same second but before the fraction: not a member at the token's time.
    assert!(matches!(
        member_at_spans(&spans(whole), &t),
        Ok(MemberAtVerdict::Ended { .. })
    ));
    // Removed exactly at the token's time: not a member (half-open at the end).
    assert!(matches!(
        member_at_spans(&spans(at), &t),
        Ok(MemberAtVerdict::Ended { .. })
    ));
    // Removed a nanosecond later: a member.
    assert!(matches!(
        member_at_spans(&spans(at + time::Duration::nanoseconds(1)), &t),
        Ok(MemberAtVerdict::Member { .. })
    ));
}

/// FTR-036 R-8: with no TSA root configured, no RFC 3161 time is accepted.
#[test]
fn rfc3161_without_configured_tsa_is_refused() {
    assert_eq!(
        TrustedTime::from_rfc3161(GOOD, SUBJECT, &TimeAnchors::new()),
        Err(TimeError::NoTsaConfigured)
    );
}

/// FTR-036 R-15: evidence over its cap is refused before it is parsed.
#[test]
fn oversized_evidence_is_refused_before_parsing() {
    let big = vec![0xff_u8; 16 * 1024 + 1];
    assert_eq!(
        TrustedTime::from_rfc3161(&big, SUBJECT, &anchors()),
        Err(TimeError::TooLarge {
            what: "RFC 3161 token",
            max: 16 * 1024
        })
    );
    let bundle = vec![b' '; 128 * 1024 + 1];
    assert_eq!(
        TrustedTime::from_sigstore_bundle(&bundle, SUBJECT, &anchors()),
        Err(TimeError::TooLarge {
            what: "Sigstore bundle",
            max: 128 * 1024
        })
    );
    let mut v: serde_json::Value = serde_json::from_str(V1).expect("fixture");
    v["verificationMaterial"]["tlogEntries"][0]["inclusionProof"]["hashes"] =
        serde_json::Value::Array(vec![serde_json::Value::String(base64_of(&[0; 32])); 65]);
    assert_eq!(
        TrustedTime::from_sigstore_bundle(&serde_json::to_vec(&v).unwrap(), SUBJECT, &rekor()),
        Err(TimeError::TooLarge {
            what: "inclusion proof",
            max: 64
        })
    );
    // The cap comes before the anchors: no anchor is needed to refuse it.
    assert!(matches!(
        TrustedTime::from_rfc3161(&big, SUBJECT, &TimeAnchors::new()),
        Err(TimeError::TooLarge { .. })
    ));
}

// ---- Sigstore bundles (R-9) ----

const V1: &str = include_str!("fixtures/trusted-time/bundle-v1.json");

fn log_anchors(pem: &[u8]) -> TimeAnchors {
    TimeAnchors::new()
        .with_log_key_pem(pem)
        .expect("the log key")
}

fn rekor() -> TimeAnchors {
    log_anchors(include_bytes!("fixtures/trusted-time/rekor-log.pem"))
}

fn v1_with(edit: impl FnOnce(&mut serde_json::Value)) -> Vec<u8> {
    let mut v: serde_json::Value = serde_json::from_str(V1).expect("fixture");
    edit(&mut v["verificationMaterial"]["tlogEntries"][0]);
    serde_json::to_vec(&v).expect("json")
}

/// FTR-036 R-9: a Rekor v1 bundle with a valid promise, inclusion proof and checkpoint gives
/// its integrated time, exact.
#[test]
fn rekor_bundle_with_valid_promise_and_proof_is_accepted() {
    let t = TrustedTime::from_sigstore_bundle(V1.as_bytes(), SUBJECT, &rekor()).expect("a time");
    assert_eq!(t.earliest().unix_timestamp(), 1_764_547_300);
    assert_eq!(t.earliest(), t.latest());
    assert!(matches!(t.source(), TimeSource::Rekor { log_index: 3, .. }));
    assert_eq!(t.subject_sha256(), sha256(SUBJECT));
}

/// FTR-036 R-9: a proof that does not lead to the checkpoint's root is refused.
#[test]
fn rekor_inclusion_proof_mismatch_is_refused() {
    let b = v1_with(|e| {
        e["inclusionProof"]["hashes"][0] = serde_json::Value::String(base64_of(&[7u8; 32]));
    });
    assert_eq!(
        TrustedTime::from_sigstore_bundle(&b, SUBJECT, &rekor()),
        Err(TimeError::BadInclusionProof)
    );
    let b = v1_with(|e| e["inclusionProof"]["treeSize"] = "6".into());
    assert!(TrustedTime::from_sigstore_bundle(&b, SUBJECT, &rekor()).is_err());
}

/// FTR-036 R-9: an entry of a log the verifier did not configure gives no time.
#[test]
fn rekor_promise_from_unknown_log_is_refused() {
    let other = log_anchors(include_bytes!("fixtures/trusted-time/other-log.pem"));
    assert_eq!(
        TrustedTime::from_sigstore_bundle(V1.as_bytes(), SUBJECT, &other),
        Err(TimeError::UnknownLog)
    );
    assert_eq!(
        TrustedTime::from_sigstore_bundle(V1.as_bytes(), SUBJECT, &TimeAnchors::new()),
        Err(TimeError::NoLogKeyConfigured)
    );
    // A promise over another integrated time does not verify.
    let b = v1_with(|e| e["integratedTime"] = "1764547301".into());
    assert_eq!(
        TrustedTime::from_sigstore_bundle(&b, SUBJECT, &rekor()),
        Err(TimeError::BadPromise)
    );
}

/// FTR-036 R-9: an entry whose body names another digest than the subject's is refused.
#[test]
fn rekor_body_digest_mismatch_is_refused() {
    assert_eq!(
        TrustedTime::from_sigstore_bundle(V1.as_bytes(), b"other bytes", &rekor()),
        Err(TimeError::ImprintMismatch)
    );
}

/// FTR-036 R-9: a bundle with no integrated time (Rekor v2) gives the time of its RFC 3161
/// timestamp over its message signature, which verifies over the subject.
#[test]
fn rekor_v2_bundle_uses_its_rfc3161_timestamp() {
    let b = include_bytes!("fixtures/trusted-time/bundle-v2.json");
    let t = TrustedTime::from_sigstore_bundle(b, SUBJECT, &anchors()).expect("a time");
    assert!(matches!(t.source(), TimeSource::BundleRfc3161 { .. }));
    assert_eq!(t.subject_sha256(), sha256(SUBJECT));
    // The message signature is not over other bytes.
    assert_eq!(
        TrustedTime::from_sigstore_bundle(b, b"other bytes", &anchors()),
        Err(TimeError::BadSignature)
    );
    // With no TSA root, no time.
    assert_eq!(
        TrustedTime::from_sigstore_bundle(b, SUBJECT, &rekor()),
        Err(TimeError::NoTsaConfigured)
    );
}

/// FTR-036 R-9: a bundle timestamp over another signature than the bundle's is refused.
#[test]
fn bundle_timestamp_over_a_foreign_signature_is_refused() {
    let b = include_bytes!("fixtures/trusted-time/bundle-foreign.json");
    assert_eq!(
        TrustedTime::from_sigstore_bundle(b, SUBJECT, &anchors()),
        Err(TimeError::ImprintMismatch)
    );
}

fn base64_of(b: &[u8]) -> String {
    use base64ct::Encoding;
    base64ct::Base64::encode_string(b)
}

// ---- Forge statements (R-10) and requests (R-16) ----

mod forge {
    use std::sync::Arc;

    use serde_json::{Value, json};
    use sigillr_client::testing::{FakeClock, FakeTransport};
    use sigillr_client::trusted_time::FORGE_NAMESPACE;
    use sigillr_client::{Client, HttpResponse, MemberAtVerdict, TimeError, TimeSource};
    use ssh_key::private::Ed25519Keypair;
    use ssh_key::{HashAlg, LineEnding, PrivateKey, PublicKey};

    use super::{SUBJECT, sha256};

    const INSTANCE: &str = "https://sigillr.example.org";
    const COMMIT: &str = "3f2a9c1e5b7d4f6a8c0e2b4d6f8a1c3e5b7d9f0a";

    fn key(seed: u8) -> PrivateKey {
        PrivateKey::from(Ed25519Keypair::from_seed(&[seed; 32]))
    }

    fn fp(k: &PrivateKey) -> String {
        let blob = ssh_key::encoding::Encode::encode_vec(k.public_key().key_data()).unwrap();
        sigillr_model::Fingerprint::of_ssh_blob(&blob).to_string()
    }

    fn line(k: &PrivateKey) -> String {
        PublicKey::new(k.public_key().key_data().clone(), "")
            .to_openssh()
            .unwrap()
    }

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    /// A statement by the forge of `org` with key `k`, at `at`, over `subject`.
    fn statement(org: &str, k: &PrivateKey, at: &str, subject: &[u8]) -> Vec<u8> {
        serde_json::to_vec(&json!({
            "v": 1, "org": org, "key": fp(k), "forge": "https://git.example.org",
            "repo": "acme/site", "ref": "refs/heads/main", "event": "push",
            "commit": "0123456789abcdef0123456789abcdef01234567",
            "object_sha256": hex(&sha256(subject)), "at": at,
        }))
        .unwrap()
    }

    fn sign(k: &PrivateKey, ns: &str, bytes: &[u8]) -> String {
        k.sign(ns, HashAlg::Sha512, bytes)
            .unwrap()
            .to_pem(LineEnding::LF)
            .unwrap()
    }

    /// The key answer of `k`, owned by `owner`.
    fn key_answer(k: &PrivateKey, owner: &str, status: &str, forge: bool, nb: &str) -> Value {
        json!({
            "fingerprint": fp(k), "key_type": "ssh", "algorithm": "ssh-ed25519",
            "usage": "signing", "status": status, "not_before": nb, "not_after": null,
            "revoked": null, "issuer": "self-signed", "public_key": line(k), "user_id": owner,
            "identity": {"user_id": owner, "kind": "organisation", "pseudonym": null,
                         "proofing": "self-asserted", "status": "active",
                         "pending_recovery": null},
            "registry_commit": COMMIT, "checked_at": "2026-12-01T00:00:00Z",
            "cache_max_age": 60, "instance": INSTANCE, "memberships": [],
            "forge_attestation": forge,
        })
    }

    fn client(answers: Vec<Value>) -> (Client, Arc<FakeTransport>) {
        let t = FakeTransport::new();
        for a in answers {
            t.push(Ok(HttpResponse::new(
                200,
                vec![],
                serde_json::to_vec(&a).unwrap(),
            )));
        }
        let c = Client::builder(INSTANCE)
            .transport(t.clone())
            .clock(FakeClock::new())
            .build()
            .unwrap();
        (c, t)
    }

    const AT: &str = "2026-11-20T10:00:00Z";
    const BOUND: &str = "2026-01-01T00:00:00Z";

    /// FTR-036 R-10: a statement signed by the organisation's designated, valid forge key
    /// gives its time, exact, for that organisation.
    #[test]
    fn forge_attestation_from_designated_key_is_accepted() {
        let k = key(1);
        let (c, _) = client(vec![key_answer(&k, "acme", "active", true, BOUND)]);
        let st = statement("acme", &k, AT, SUBJECT);
        let t = c
            .trusted_time_from_forge(&st, &sign(&k, FORGE_NAMESPACE, &st), SUBJECT)
            .expect("a time");
        assert_eq!(t.earliest(), t.latest());
        assert_eq!(t.earliest().unix_timestamp(), 1_795_168_800);
        assert!(
            matches!(t.source(), TimeSource::Forge { org, event, .. } if org == "acme" && event == "push")
        );
        // Signed in another namespace (git's), it is not a forge statement.
        let (c, _) = client(vec![key_answer(&k, "acme", "active", true, BOUND)]);
        assert_eq!(
            c.trusted_time_from_forge(&st, &sign(&k, "git", &st), SUBJECT),
            Err(TimeError::BadSignature)
        );
    }

    /// FTR-036 R-10: a key the organisation did not designate for its forge is refused.
    #[test]
    fn forge_attestation_signed_by_undesignated_key_is_refused() {
        let k = key(2);
        let (c, _) = client(vec![key_answer(&k, "acme", "active", false, BOUND)]);
        let st = statement("acme", &k, AT, SUBJECT);
        assert_eq!(
            c.trusted_time_from_forge(&st, &sign(&k, FORGE_NAMESPACE, &st), SUBJECT),
            Err(TimeError::NotAForgeKey)
        );
    }

    /// FTR-036 R-10: a statement naming another organisation than the key's is refused, and a
    /// forge time holds only for its own organisation.
    #[test]
    fn forge_attestation_for_another_org_is_refused() {
        let k = key(3);
        let (c, _) = client(vec![key_answer(&k, "acme", "active", true, BOUND)]);
        let st = statement("beta", &k, AT, SUBJECT);
        assert_eq!(
            c.trusted_time_from_forge(&st, &sign(&k, FORGE_NAMESPACE, &st), SUBJECT),
            Err(TimeError::NotAForgeKey)
        );
        let spans = json!({
            "org_user_id": "beta", "org_status": "active", "user_id": "alice",
            "current": {"since": "2026-01-01T00:00:00Z", "admin": false}, "spans": [],
            "truncated": false, "registry_commit": COMMIT,
            "checked_at": "2026-12-01T00:00:00Z", "cache_max_age": 60, "instance": INSTANCE
        });
        let (c, _) = client(vec![key_answer(&k, "acme", "active", true, BOUND), spans]);
        let st = statement("acme", &k, AT, SUBJECT);
        let t = c
            .trusted_time_from_forge(&st, &sign(&k, FORGE_NAMESPACE, &st), SUBJECT)
            .expect("acme's time");
        assert_eq!(c.member_at("beta", "alice", &t), Err(TimeError::WrongOrg));
    }

    /// FTR-036 R-10: a forge key revoked now voids every statement it made.
    #[test]
    fn forge_attestation_from_revoked_key_is_refused() {
        let k = key(4);
        let (c, _) = client(vec![key_answer(&k, "acme", "revoked", true, BOUND)]);
        let st = statement("acme", &k, AT, SUBJECT);
        assert_eq!(
            c.trusted_time_from_forge(&st, &sign(&k, FORGE_NAMESPACE, &st), SUBJECT),
            Err(TimeError::ForgeKeyNotValid)
        );
    }

    /// FTR-036 R-10: a statement dated before its key was bound is refused.
    #[test]
    fn forge_attestation_before_key_bound_is_refused() {
        let k = key(5);
        let (c, _) = client(vec![key_answer(
            &k,
            "acme",
            "active",
            true,
            "2026-11-21T00:00:00Z",
        )]);
        let st = statement("acme", &k, AT, SUBJECT);
        assert_eq!(
            c.trusted_time_from_forge(&st, &sign(&k, FORGE_NAMESPACE, &st), SUBJECT),
            Err(TimeError::ForgeKeyBoundAfter)
        );
    }

    /// FTR-036 R-10: a statement over other bytes than the subject is refused, before any
    /// request.
    #[test]
    fn forge_attestation_digest_mismatch_is_refused() {
        let k = key(6);
        let (c, t) = client(vec![key_answer(&k, "acme", "active", true, BOUND)]);
        let st = statement("acme", &k, AT, b"other bytes");
        assert_eq!(
            c.trusted_time_from_forge(&st, &sign(&k, FORGE_NAMESPACE, &st), SUBJECT),
            Err(TimeError::ImprintMismatch)
        );
        assert_eq!(t.calls(), 0);
    }

    /// FTR-036 R-16: verifying an RFC 3161 token or a bundle makes no request; a forge
    /// statement makes one registry lookup (its key) and `member_at` one (the spans), both to
    /// the pinned instance.
    #[test]
    fn trusted_time_makes_no_request_besides_registry() {
        let k = key(7);
        let spans = json!({
            "org_user_id": "acme", "org_status": "active", "user_id": "alice",
            "current": {"since": "2026-01-01T00:00:00Z", "admin": false}, "spans": [],
            "truncated": false, "registry_commit": COMMIT,
            "checked_at": "2026-12-01T00:00:00Z", "cache_max_age": 60, "instance": INSTANCE
        });
        let (c, t) = client(vec![key_answer(&k, "acme", "active", true, BOUND), spans]);
        sigillr_client::TrustedTime::from_rfc3161(super::GOOD, SUBJECT, &super::anchors())
            .expect("a token");
        sigillr_client::TrustedTime::from_sigstore_bundle(
            super::V1.as_bytes(),
            SUBJECT,
            &super::rekor(),
        )
        .expect("a bundle");
        assert_eq!(t.calls(), 0);
        let st = statement("acme", &k, AT, SUBJECT);
        let time = c
            .trusted_time_from_forge(&st, &sign(&k, FORGE_NAMESPACE, &st), SUBJECT)
            .expect("a time");
        let at = c.member_at("acme", "alice", &time).expect("a verdict");
        assert!(matches!(at.verdict, MemberAtVerdict::Member { .. }));
        let urls = t.urls();
        assert_eq!(urls.len(), 2, "{urls:?}");
        assert!(urls.iter().all(|u| u.starts_with(INSTANCE)), "{urls:?}");
        assert!(urls[0].contains("/v1/keys/"));
        assert!(urls[1].ends_with("/v1/orgs/acme/members/alice/spans"));
    }
}
