//! The crypto facade. This is the only module that names the crypto backend
//! (graviola, through `rustls-graviola`; Q-2): every other module and crate asks it.

use der::{Decode, Encode, asn1::AnyRef};
use graviola::hashing::{Hash, Sha256};
use rustls::crypto::{CryptoProvider, WebPkiSupportedAlgorithms};
use rustls::pki_types::SignatureVerificationAlgorithm;
use x509_cert::spki::SubjectPublicKeyInfoRef;

pub use crate::provider::install_default_provider;

/// Why a signature check failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum CryptoError {
    /// The key or the algorithm identifier is not valid DER.
    #[error("malformed key or algorithm identifier")]
    Malformed,
    /// No supported algorithm matches this key and signature algorithm.
    #[error("unsupported key or signature algorithm")]
    UnsupportedAlgorithm,
    /// The signature does not verify.
    #[error("signature does not verify")]
    BadSignature,
}

/// SHA-256 of `data`.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    out.copy_from_slice(Sha256::hash(data).as_ref());
    out
}

/// SHA-1 of `data`. Only for OCSP CertIDs and responder key hashes, which RFC 5019 and RFC 6960
/// define over SHA-1; never for a signature or a fingerprint.
pub fn sha1(data: &[u8]) -> [u8; 20] {
    use sha1::Digest;
    sha1::Sha1::digest(data).into()
}

/// `N` bytes from the system's cryptographic random source.
///
/// # Panics
/// When the operating system has no random source, which leaves nothing safe to do.
pub fn random_bytes<const N: usize>() -> [u8; N] {
    let mut out = [0u8; N];
    graviola::random::fill(&mut out).expect("the system random source failed");
    out
}

/// The rustls crypto provider sigillr uses everywhere (TLS, client certificates, signatures).
pub fn rustls_provider() -> CryptoProvider {
    rustls_graviola::default_provider()
}

/// The signature algorithms of the provider, for certificate path checks (rustls-webpki).
pub fn webpki_algorithms() -> WebPkiSupportedAlgorithms {
    rustls_provider().signature_verification_algorithms
}

/// Verifies `signature` over `message` with the key in `spki_der` (a DER SubjectPublicKeyInfo)
/// under the algorithm in `sig_alg_der` (a DER AlgorithmIdentifier).
pub fn verify_signature(
    spki_der: &[u8],
    sig_alg_der: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<(), CryptoError> {
    let spki = SubjectPublicKeyInfoRef::from_der(spki_der).map_err(|_| CryptoError::Malformed)?;
    let key_alg = spki
        .algorithm
        .to_der()
        .map_err(|_| CryptoError::Malformed)?;
    let key_alg = contents(&key_alg)?;
    let sig_alg = contents(sig_alg_der)?;
    let public_key = spki.subject_public_key.raw_bytes();
    let alg = webpki_algorithms()
        .all
        .iter()
        .find(|a| {
            a.public_key_alg_id().as_ref() == key_alg && a.signature_alg_id().as_ref() == sig_alg
        })
        .copied()
        .ok_or(CryptoError::UnsupportedAlgorithm)?;
    verify_with(alg, public_key, message, signature)
}

fn verify_with(
    alg: &dyn SignatureVerificationAlgorithm,
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<(), CryptoError> {
    alg.verify_signature(public_key, message, signature)
        .map_err(|_| CryptoError::BadSignature)
}

/// The contents of a DER SEQUENCE (an AlgorithmIdentifier without its tag and length), which is
/// how rustls names algorithms.
fn contents(der: &[u8]) -> Result<Vec<u8>, CryptoError> {
    Ok(AnyRef::from_der(der)
        .map_err(|_| CryptoError::Malformed)?
        .value()
        .to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_matches_the_known_answer() {
        // SHA-256("abc"), FIPS 180-2 appendix B.1.
        assert_eq!(
            sigillr_model::id::to_hex(&sha256(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn sha1_matches_the_known_answer() {
        // SHA-1("abc"), FIPS 180-2 appendix A.1.
        assert_eq!(
            sigillr_model::id::to_hex(&sha1(b"abc")),
            "a9993e364706816aba3e25717850c26c9cd0d89d"
        );
    }

    #[test]
    fn random_bytes_differ() {
        assert_ne!(random_bytes::<16>(), random_bytes::<16>());
    }

    #[test]
    fn verify_signature_refuses_garbage() {
        assert_eq!(
            verify_signature(b"\x30\x00", b"\x30\x00", b"m", b"s"),
            Err(CryptoError::Malformed)
        );
    }
}
