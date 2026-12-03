//! FTR-036: trusted times from RFC 3161 tokens, Sigstore bundles and forge statements, verified
//! against the verifier's own anchors. Fixtures: `tests/fixtures/gen-trusted-time-fixtures.sh`.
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
