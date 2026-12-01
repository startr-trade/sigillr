//! The chain check: a Fulcio leaf must lead to a root the operator configured
//! (`SIGILLR_SIGSTORE_ROOTS`), judged at the instant it was issued.

use std::fmt;
use std::path::Path;

use sigillr_pki::trust::{PathRoots, TrustError, verify_path};
use time::OffsetDateTime;
use x509_cert::Certificate;
use x509_cert::der::Decode as _;
use x509_cert::ext::pkix::KeyUsage;

use super::ResolveError;
use super::cert::FulcioCert;

/// id-kp-codeSigning (1.3.6.1.5.5.7.3.3), the DER content octets.
pub const CODE_SIGNING_EKU: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x03];

/// The configured Fulcio roots and intermediates.
#[derive(Debug, Clone)]
pub struct TrustRoots(PathRoots);

/// Why the trust roots could not be loaded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RootsError {
    /// The file cannot be read, or a block in it is not a certificate.
    Unreadable,
    /// The bundle holds no self-signed certificate (no anchor).
    NoAnchor,
}

impl fmt::Display for RootsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            RootsError::Unreadable => "the bundle cannot be read as PEM certificates",
            RootsError::NoAnchor => "the bundle holds no self-signed root certificate",
        })
    }
}

impl std::error::Error for RootsError {}

impl TrustRoots {
    /// A PEM bundle: a certificate whose issuer name equals its subject name is an anchor, every
    /// other one an intermediate; a bundle with no anchor at all is [`RootsError::NoAnchor`].
    pub fn load(path: &Path) -> Result<TrustRoots, RootsError> {
        PathRoots::from_pem_file(path)
            .map(TrustRoots)
            .map_err(|e| match e {
                TrustError::NoAnchors => RootsError::NoAnchor,
                _ => RootsError::Unreadable,
            })
    }

    /// The DER of every anchor, for the start-up log.
    pub fn anchors_der(&self) -> &[Vec<u8>] {
        self.0.anchors_der()
    }
}

/// Builds a path from the leaf to an anchor through [`verify_path`] (rustls-webpki: issuer name
/// and key id linkage, signature, validity, basicConstraints CA and pathLen) at `at`, requiring
/// the code-signing EKU on every certificate that has an EKU; then checks, for each intermediate
/// of the returned path, keyUsage keyCertSign when the extension is present, and that the path
/// above the leaf (anchor included) has at most `max_depth` certificates. `at` is the leaf's
/// `not_before`, because Fulcio leaves live minutes and a signature is judged at issue time.
/// Every failure is [`ResolveError::UntrustedChain`].
pub fn verify_chain(
    leaf: &FulcioCert,
    roots: &TrustRoots,
    at: OffsetDateTime,
    max_depth: usize,
) -> Result<(), ResolveError> {
    let path = verify_path(&leaf.der, &roots.0, at, CODE_SIGNING_EKU)
        .map_err(|_| ResolveError::UntrustedChain)?;
    if path.len() > max_depth {
        return Err(ResolveError::UntrustedChain);
    }
    let intermediates = &path[..path.len().saturating_sub(1)];
    for der in intermediates {
        if !may_sign_certificates(der)? {
            return Err(ResolveError::UntrustedChain);
        }
    }
    Ok(())
}

/// False when the certificate has a keyUsage extension without keyCertSign.
fn may_sign_certificates(der: &[u8]) -> Result<bool, ResolveError> {
    let cert = Certificate::from_der(der).map_err(|_| ResolveError::UntrustedChain)?;
    for ext in cert.tbs_certificate.extensions.iter().flatten() {
        if ext.extn_id == const_oid::db::rfc5280::ID_CE_KEY_USAGE {
            let ku = KeyUsage::from_der(ext.extn_value.as_bytes())
                .map_err(|_| ResolveError::UntrustedChain)?;
            return Ok(ku.key_cert_sign());
        }
    }
    Ok(true)
}
