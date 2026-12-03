//! The verifier's own trust anchors for trusted times: TSA roots and transparency log keys.
//! None is built in.

use std::collections::BTreeMap;

use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, TrustAnchor};
use sha2::{Digest, Sha256};

use super::TimeError;

/// A transparency log's public key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum LogKey {
    /// ECDSA P-256: the DER SubjectPublicKeyInfo.
    P256(Vec<u8>),
    /// Ed25519: the 32-byte public key.
    Ed25519([u8; 32]),
}

/// The verifier's TSA roots and transparency log keys. Empty by default: a trusted time is
/// only as good as the anchors the verifier chose.
#[derive(Debug, Clone, Default)]
pub struct TimeAnchors {
    pub(crate) tsa_roots: Vec<TrustAnchor<'static>>,
    /// By log id: the SHA-256 of the key's DER SubjectPublicKeyInfo.
    pub(crate) log_keys: BTreeMap<[u8; 32], LogKey>,
}

/// `id-ecPublicKey`, 1.2.840.10045.2.1, DER value.
const OID_EC_PUBLIC_KEY: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
/// `prime256v1`, 1.2.840.10045.3.1.7, DER value.
const OID_P256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
/// `id-Ed25519`, 1.3.101.112, DER value.
const OID_ED25519: &[u8] = &[0x2b, 0x65, 0x70];

impl TimeAnchors {
    /// No anchors.
    pub fn new() -> TimeAnchors {
        TimeAnchors::default()
    }

    /// Adds the PEM `CERTIFICATE` blocks of `pem` as TSA roots; each must parse as a CA
    /// certificate. A file with no certificate is refused.
    pub fn with_tsa_roots_pem(mut self, pem: &[u8]) -> Result<TimeAnchors, TimeError> {
        let mut n = 0;
        for der in CertificateDer::pem_slice_iter(pem) {
            let der = der.map_err(|_| TimeError::Malformed("a TSA root is not PEM"))?;
            if !is_ca(&der) {
                return Err(TimeError::Malformed("a TSA root is not a CA certificate"));
            }
            let anchor = webpki::anchor_from_trusted_cert(&der)
                .map_err(|_| TimeError::Malformed("a TSA root does not parse"))?;
            self.tsa_roots.push(anchor.to_owned());
            n += 1;
        }
        if n == 0 {
            return Err(TimeError::Malformed("no CERTIFICATE block"));
        }
        Ok(self)
    }

    /// Adds a transparency log key: a PEM `PUBLIC KEY` (ECDSA P-256 or Ed25519). Its log id is
    /// the SHA-256 of its DER SubjectPublicKeyInfo, as Rekor names its logs.
    pub fn with_log_key_pem(mut self, pem: &[u8]) -> Result<TimeAnchors, TimeError> {
        let spki = rustls_pki_types::SubjectPublicKeyInfoDer::from_pem_slice(pem)
            .map_err(|_| TimeError::Malformed("a log key is not a PEM PUBLIC KEY"))?;
        let der = spki.as_ref().to_vec();
        let key = log_key_of(&der)?;
        let id: [u8; 32] = Sha256::digest(&der).into();
        self.log_keys.insert(id, key);
        Ok(self)
    }
}

/// The log key in a DER SubjectPublicKeyInfo.
pub(crate) fn log_key_of(der: &[u8]) -> Result<LogKey, TimeError> {
    use der::Decode;
    let spki = x509_cert::spki::SubjectPublicKeyInfoOwned::from_der(der)
        .map_err(|_| TimeError::Malformed("a log key does not parse"))?;
    let alg = spki.algorithm.oid.as_bytes();
    let params = spki
        .algorithm
        .parameters
        .as_ref()
        .and_then(|p| p.decode_as::<der::asn1::ObjectIdentifier>().ok());
    let bits = spki
        .subject_public_key
        .as_bytes()
        .ok_or(TimeError::Malformed("a log key does not parse"))?;
    if alg == OID_EC_PUBLIC_KEY && params.is_some_and(|p| p.as_bytes() == OID_P256) {
        return Ok(LogKey::P256(der.to_vec()));
    }
    if alg == OID_ED25519 {
        let k: [u8; 32] = bits
            .try_into()
            .map_err(|_| TimeError::Malformed("an Ed25519 log key is not 32 bytes"))?;
        return Ok(LogKey::Ed25519(k));
    }
    Err(TimeError::Malformed(
        "a log key is neither ECDSA P-256 nor Ed25519",
    ))
}

/// Whether `der` is a certificate whose basic constraints say it is a CA.
fn is_ca(der: &[u8]) -> bool {
    use der::Decode;
    let Ok(cert) = x509_cert::Certificate::from_der(der) else {
        return false;
    };
    cert.tbs_certificate
        .extensions
        .iter()
        .flatten()
        .filter(|e| e.extn_id == const_oid_basic_constraints())
        .any(|e| {
            x509_cert::ext::pkix::BasicConstraints::from_der(e.extn_value.as_bytes())
                .is_ok_and(|b| b.ca)
        })
}

fn const_oid_basic_constraints() -> der::asn1::ObjectIdentifier {
    der::asn1::ObjectIdentifier::new_unwrap("2.5.29.19")
}
