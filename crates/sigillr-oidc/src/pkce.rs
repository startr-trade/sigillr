//! PKCE with S256 only (RFC 7636): every client, public or confidential, sends a
//! `code_challenge` at authorisation and the matching `code_verifier` at the code exchange.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use sigillr_pki::crypto::sha256;

/// The length of an S256 challenge: base64url of 32 bytes, unpadded.
const CHALLENGE_LEN: usize = 43;

/// Whether `c` can be an S256 challenge: exactly 43 base64url characters.
pub fn valid_challenge(c: &str) -> bool {
    c.len() == CHALLENGE_LEN && c.bytes().all(is_base64url)
}

/// Whether `verifier` (43 to 128 unreserved characters, RFC 7636 §4.1) hashes to `challenge`:
/// base64url(SHA-256(verifier)), compared in constant time.
pub fn verify(verifier: &str, challenge: &str) -> bool {
    if !(43..=128).contains(&verifier.len()) || !verifier.bytes().all(is_unreserved) {
        return false;
    }
    if !valid_challenge(challenge) {
        return false;
    }
    let computed = URL_SAFE_NO_PAD.encode(sha256(verifier.as_bytes()));
    constant_time_eq(computed.as_bytes(), challenge.as_bytes())
}

/// The S256 challenge of `verifier`; what a client sends.
pub fn challenge_of(verifier: &str) -> String {
    URL_SAFE_NO_PAD.encode(sha256(verifier.as_bytes()))
}

fn is_base64url(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'-' || b == b'_'
}

fn is_unreserved(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~')
}

/// Equal slices, in time that depends only on their lengths.
pub(crate) fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    // RFC 7636 Appendix B.
    const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

    #[test]
    fn rfc7636_example_verifies() {
        assert!(valid_challenge(CHALLENGE));
        assert!(verify(VERIFIER, CHALLENGE));
        assert_eq!(challenge_of(VERIFIER), CHALLENGE);
    }

    #[test]
    fn wrong_or_malformed_verifier_refused() {
        assert!(!verify(
            "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXX",
            CHALLENGE
        ));
        assert!(!verify("short", CHALLENGE));
        assert!(!verify(&"a".repeat(129), CHALLENGE));
        assert!(!verify(&format!("{}!", &VERIFIER[..43]), CHALLENGE));
        assert!(!valid_challenge("plain"));
        assert!(!valid_challenge(&format!("{}=", &CHALLENGE[..42])));
    }
}
