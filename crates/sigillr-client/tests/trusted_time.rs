//! FTR-036: trusted times from RFC 3161 tokens, Sigstore bundles and forge statements, verified
//! against the verifier's own anchors. Fixtures: `tests/fixtures/gen-trusted-time-fixtures.sh`.
#![cfg(feature = "trusted-time")]

use sigillr_client::{TimeAnchors, TimeError, TimeSource, TrustedTime};

const SUBJECT: &[u8] = include_bytes!("fixtures/trusted-time/subject.bin");
const ROOT: &[u8] = include_bytes!("fixtures/trusted-time/tsa-root.pem");
const GOOD: &[u8] = include_bytes!("fixtures/trusted-time/good.tsr");

fn anchors() -> TimeAnchors {
    TimeAnchors::new().with_tsa_roots_pem(ROOT).expect("the TSA root")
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
    assert!(matches!(t.source(), TimeSource::Rfc3161 { tsa } if tsa.contains("sigillr-client test TSA")));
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
    assert_eq!(t.latest() - t.earliest(), time::Duration::milliseconds(3000));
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
    // The cap comes before the anchors: no anchor is needed to refuse it.
    assert!(matches!(
        TrustedTime::from_rfc3161(&big, SUBJECT, &TimeAnchors::new()),
        Err(TimeError::TooLarge { .. })
    ));
}
