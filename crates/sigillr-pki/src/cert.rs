//! Client certificates as sigillr sees them: parse, classify, and keep only what is needed.
//!
//! The certificate itself, its subject, its subject alternative names, and for a self-signed
//! certificate its issuer (which equals the subject) are never kept: sigillr holds no personal
//! data. The subject's DER is compared with the issuer's, then dropped.

use const_oid::ObjectIdentifier;
use const_oid::db::rfc5280::{
    ID_AD_OCSP, ID_CE_CRL_DISTRIBUTION_POINTS, ID_PE_AUTHORITY_INFO_ACCESS,
};
use const_oid::db::rfc5912::{ID_EC_PUBLIC_KEY, RSA_ENCRYPTION, SECP_256_R_1, SECP_384_R_1};
use der::asn1::UintRef;
use der::{Decode, Encode, Reader, SliceReader};
use rustls::pki_types::CertificateDer;
use sigillr_model::Fingerprint;
use time::OffsetDateTime;
use url::Url;
use x509_cert::Certificate;
use x509_cert::certificate::Version;
use x509_cert::ext::pkix::name::{DistributionPointName, GeneralName};
use x509_cert::ext::pkix::{AuthorityInfoAccessSyntax, CrlDistributionPoints};
use x509_cert::spki::SubjectPublicKeyInfoOwned;
use x509_cert::time::Time;

use crate::crypto;

/// The chain a client presented in the TLS handshake, leaf first.
#[derive(Debug, Clone)]
pub struct PresentedChain {
    /// The client's own certificate.
    pub leaf: CertificateDer<'static>,
    /// The certificates the client sent after the leaf, in the order sent.
    pub intermediates: Vec<CertificateDer<'static>>,
}

impl PresentedChain {
    /// A chain from rustls' `peer_certificates()` (leaf first). `None` when it is empty.
    pub fn from_peer_certificates(certs: &[CertificateDer<'_>]) -> Option<PresentedChain> {
        let (leaf, rest) = certs.split_first()?;
        Some(PresentedChain {
            leaf: leaf.clone().into_owned(),
            intermediates: rest.iter().map(|c| c.clone().into_owned()).collect(),
        })
    }
}

/// The public key algorithm of a certificate sigillr accepts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyAlg {
    /// ECDSA on P-256.
    EcP256,
    /// ECDSA on P-384.
    EcP384,
    /// RSA, 2048 bits or more.
    Rsa {
        /// The modulus length.
        bits: u16,
    },
}

/// Whether a certificate signed itself or a certificate authority issued it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CertKind {
    /// The issuer equals the subject and the signature verifies under the certificate's own key.
    SelfSigned,
    /// Issued by someone else.
    CaIssued,
}

/// What sigillr reads from a client certificate. Nothing here is personal data.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientCert {
    /// `sigillr_model::Fingerprint::of_spki` of the certificate's key.
    pub fingerprint: Fingerprint,
    /// SHA-256 of the certificate DER (RFC 8705 `x5t#S256`).
    pub cert_sha256: [u8; 32],
    /// The SubjectPublicKeyInfo DER.
    pub spki_der: Vec<u8>,
    /// The key algorithm.
    pub key_alg: KeyAlg,
    /// Start of validity.
    pub not_before: OffsetDateTime,
    /// End of validity.
    pub not_after: OffsetDateTime,
    /// Self-signed or CA-issued.
    pub kind: CertKind,
    /// The serial number: kept in memory only; FEAT-017 stores it privately.
    pub serial: Vec<u8>,
    /// The issuer's distinguished name (RFC 4514). `Some` only for [`CertKind::CaIssued`].
    pub issuer_dn: Option<String>,
    /// OCSP responders from Authority Information Access; empty for a self-signed certificate.
    pub ocsp_urls: Vec<Url>,
    /// CRL locations from CRL Distribution Points; empty for a self-signed certificate.
    pub crl_urls: Vec<Url>,
}

/// Why a presented certificate cannot be used.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum CertError {
    /// Not a parseable X.509 v3 certificate.
    #[error("the certificate is not a valid X.509 v3 certificate")]
    Malformed,
    /// The key is neither ECDSA P-256/P-384 nor RSA.
    #[error("the certificate's key type is not supported")]
    UnsupportedKey,
    /// RSA below 2048 bits.
    #[error("the certificate's RSA key has only {bits} bits")]
    WeakRsa {
        /// The modulus length.
        bits: u16,
    },
    /// The issuer equals the subject but the signature does not verify under the leaf's key.
    #[error("the self-signed certificate's signature does not verify")]
    BadSelfSignature,
}

/// The pin of the first certificate in `cert_pem`: `sha256//` and the padded standard base64 of
/// the SHA-256 of its SubjectPublicKeyInfo, the form `curl --pinnedpubkey` and the client's
/// `pin_server_keys` take.
pub fn tls_pin(cert_pem: &[u8]) -> Result<String, CertError> {
    use base64::Engine as _;
    use rustls::pki_types::pem::PemObject as _;
    let der = CertificateDer::pem_slice_iter(cert_pem)
        .next()
        .ok_or(CertError::Malformed)?
        .map_err(|_| CertError::Malformed)?;
    let cert = Certificate::from_der(der.as_ref()).map_err(|_| CertError::Malformed)?;
    let spki = cert
        .tbs_certificate
        .subject_public_key_info
        .to_der()
        .map_err(|_| CertError::Malformed)?;
    let digest = crypto::sha256(&spki);
    Ok(format!(
        "sha256//{}",
        base64::engine::general_purpose::STANDARD.encode(digest)
    ))
}

/// True when `der` parses as an X.509 v3 certificate: all the TLS layer asks of a client
/// certificate. Validity, issuer and binding are the login check's.
pub fn is_x509_v3(der: &[u8]) -> bool {
    Certificate::from_der(der).is_ok_and(|c| c.tbs_certificate.version == Version::V3)
}

/// Parses and classifies the leaf of `chain`.
///
/// The subject distinguished name (RFC 4514) of a certificate DER, for `tls_client_auth`
/// (RFC 8705 §2.1): compared with the registered DN, never stored.
pub fn subject_dn(der: &[u8]) -> Result<String, CertError> {
    let cert = Certificate::from_der(der).map_err(|_| CertError::Malformed)?;
    Ok(cert.tbs_certificate.subject.to_string())
}

/// Reads only the key, validity, serial, issuer, AIA, CDP, and the subject's DER for the
/// self-signed comparison (compared, then dropped).
pub fn parse_client_cert(chain: &PresentedChain) -> Result<ClientCert, CertError> {
    let der = chain.leaf.as_ref();
    let cert = Certificate::from_der(der).map_err(|_| CertError::Malformed)?;
    let tbs = &cert.tbs_certificate;
    if tbs.version != Version::V3 {
        return Err(CertError::Malformed);
    }
    let spki_der = tbs
        .subject_public_key_info
        .to_der()
        .map_err(|_| CertError::Malformed)?;
    let key_alg = key_alg(&tbs.subject_public_key_info)?;
    let not_before = to_time(&tbs.validity.not_before)?;
    let not_after = to_time(&tbs.validity.not_after)?;

    let issuer_der = tbs.issuer.to_der().map_err(|_| CertError::Malformed)?;
    let same_name = tbs.subject.to_der().map_err(|_| CertError::Malformed)? == issuer_der;
    let kind = if same_name {
        let tbs_der = tbs.to_der().map_err(|_| CertError::Malformed)?;
        let sig_alg = cert
            .signature_algorithm
            .to_der()
            .map_err(|_| CertError::Malformed)?;
        let signature = cert.signature.as_bytes().ok_or(CertError::Malformed)?;
        crypto::verify_signature(&spki_der, &sig_alg, &tbs_der, signature)
            .map_err(|_| CertError::BadSelfSignature)?;
        CertKind::SelfSigned
    } else {
        CertKind::CaIssued
    };

    let (issuer_dn, ocsp_urls, crl_urls) = match kind {
        CertKind::SelfSigned => (None, Vec::new(), Vec::new()),
        CertKind::CaIssued => {
            let (ocsp, crl) = revocation_urls(&cert)?;
            (Some(tbs.issuer.to_string()), ocsp, crl)
        }
    };

    Ok(ClientCert {
        fingerprint: Fingerprint::of_spki(&spki_der),
        cert_sha256: crypto::sha256(der),
        spki_der,
        key_alg,
        not_before,
        not_after,
        kind,
        serial: tbs.serial_number.as_bytes().to_vec(),
        issuer_dn,
        ocsp_urls,
        crl_urls,
    })
}

fn key_alg(spki: &SubjectPublicKeyInfoOwned) -> Result<KeyAlg, CertError> {
    let oid = spki.algorithm.oid;
    if oid == ID_EC_PUBLIC_KEY {
        let curve: ObjectIdentifier = spki
            .algorithm
            .parameters
            .as_ref()
            .ok_or(CertError::Malformed)?
            .decode_as()
            .map_err(|_| CertError::Malformed)?;
        match curve {
            SECP_256_R_1 => Ok(KeyAlg::EcP256),
            SECP_384_R_1 => Ok(KeyAlg::EcP384),
            _ => Err(CertError::UnsupportedKey),
        }
    } else if oid == RSA_ENCRYPTION {
        let key = spki
            .subject_public_key
            .as_bytes()
            .ok_or(CertError::Malformed)?;
        let bits = rsa_modulus_bits(key).ok_or(CertError::Malformed)?;
        if bits < 2048 {
            Err(CertError::WeakRsa { bits })
        } else {
            Ok(KeyAlg::Rsa { bits })
        }
    } else {
        Err(CertError::UnsupportedKey)
    }
}

/// The modulus length of a PKCS #1 RSAPublicKey.
fn rsa_modulus_bits(key: &[u8]) -> Option<u16> {
    let mut reader = SliceReader::new(key).ok()?;
    let modulus = reader
        .sequence(|r| {
            let n = UintRef::decode(r)?;
            let _e = UintRef::decode(r)?;
            Ok(n.as_bytes().to_vec())
        })
        .ok()?;
    let first = *modulus.first()?;
    let bits = (modulus.len() - 1) * 8 + (8 - first.leading_zeros() as usize);
    u16::try_from(bits).ok()
}

fn to_time(t: &Time) -> Result<OffsetDateTime, CertError> {
    let secs = i64::try_from(t.to_unix_duration().as_secs()).map_err(|_| CertError::Malformed)?;
    OffsetDateTime::from_unix_timestamp(secs).map_err(|_| CertError::Malformed)
}

type Urls = (Vec<Url>, Vec<Url>);

/// OCSP responders (AIA) and CRL locations (CDP). A URL that does not parse is skipped.
fn revocation_urls(cert: &Certificate) -> Result<Urls, CertError> {
    let mut ocsp = Vec::new();
    let mut crl = Vec::new();
    for ext in cert.tbs_certificate.extensions.iter().flatten() {
        let value = ext.extn_value.as_bytes();
        if ext.extn_id == ID_PE_AUTHORITY_INFO_ACCESS {
            let aia =
                AuthorityInfoAccessSyntax::from_der(value).map_err(|_| CertError::Malformed)?;
            for ad in aia.0 {
                if ad.access_method == ID_AD_OCSP {
                    push_uri(&mut ocsp, &ad.access_location);
                }
            }
        } else if ext.extn_id == ID_CE_CRL_DISTRIBUTION_POINTS {
            let cdp = CrlDistributionPoints::from_der(value).map_err(|_| CertError::Malformed)?;
            for dp in cdp.0 {
                if let Some(DistributionPointName::FullName(names)) = dp.distribution_point {
                    for name in &names {
                        push_uri(&mut crl, name);
                    }
                }
            }
        }
    }
    Ok((ocsp, crl))
}

fn push_uri(out: &mut Vec<Url>, name: &GeneralName) {
    if let GeneralName::UniformResourceIdentifier(uri) = name
        && let Ok(url) = Url::parse(uri.as_str())
    {
        out.push(url);
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use rustls::pki_types::pem::PemObject;
    use std::path::PathBuf;

    pub(crate) fn fixture(name: &str) -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../sigillr/tests/all/fixtures/pki")
            .join(name)
    }

    pub(crate) fn cert_der(name: &str) -> CertificateDer<'static> {
        CertificateDer::from_pem_file(fixture(&format!("{name}.cert.pem"))).expect("fixture")
    }

    pub(crate) fn chain(name: &str) -> PresentedChain {
        PresentedChain {
            leaf: cert_der(name),
            intermediates: Vec::new(),
        }
    }

    #[test]
    fn self_signed_issuer_never_kept() {
        let s1 = parse_client_cert(&chain("s1")).unwrap();
        assert_eq!(s1.kind, CertKind::SelfSigned);
        assert_eq!(s1.issuer_dn, None);
        assert!(s1.ocsp_urls.is_empty() && s1.crl_urls.is_empty());
        assert!(!format!("{s1:?}").contains("Fixture Person"));

        let good = parse_client_cert(&chain("ca_good")).unwrap();
        let kept = format!("{good:?}");
        assert!(
            !kept.contains("Erika"),
            "the CA leaf's subject is never kept"
        );
        assert!(
            !kept.contains("example.invalid"),
            "the email SAN is never kept"
        );
    }

    #[test]
    fn s1_is_self_signed_p256() {
        let s1 = parse_client_cert(&chain("s1")).unwrap();
        assert_eq!(s1.key_alg, KeyAlg::EcP256);
        assert_eq!(s1.fingerprint, Fingerprint::of_spki(&s1.spki_der));
        assert_eq!(s1.cert_sha256, crypto::sha256(cert_der("s1").as_ref()));
        assert_eq!(s1.not_before, time::macros::datetime!(2026-01-01 00:00 UTC));
        assert_eq!(s1.not_after, time::macros::datetime!(2036-01-01 00:00 UTC));
    }

    #[test]
    fn ca_good_is_ca_issued_with_revocation_urls() {
        let good = parse_client_cert(&chain("ca_good")).unwrap();
        assert_eq!(good.kind, CertKind::CaIssued);
        assert_eq!(
            good.issuer_dn.as_deref(),
            Some("CN=Sigillr Test Intermediate CA,O=Sigillr Test")
        );
        assert_eq!(
            good.ocsp_urls,
            vec![Url::parse("http://ocsp.sigillr-test.invalid/").unwrap()]
        );
        assert_eq!(
            good.crl_urls,
            vec![Url::parse("http://crl.sigillr-test.invalid/int.crl").unwrap()]
        );
        assert!(!good.serial.is_empty());
    }

    #[test]
    fn tampered_self_signed_is_bad_self_signature() {
        let mut der = cert_der("s1").as_ref().to_vec();
        // The last byte belongs to the signature's `s` integer: the certificate still parses.
        *der.last_mut().unwrap() ^= 0x01;
        let tampered = PresentedChain {
            leaf: CertificateDer::from(der),
            intermediates: Vec::new(),
        };
        assert_eq!(
            parse_client_cert(&tampered),
            Err(CertError::BadSelfSignature)
        );
    }

    #[test]
    fn rsa1024_is_weak_rsa() {
        assert_eq!(
            parse_client_cert(&chain("rsa1024")),
            Err(CertError::WeakRsa { bits: 1024 })
        );
    }

    #[test]
    fn s_rsa_is_rsa_2048() {
        let s = parse_client_cert(&chain("s_rsa")).unwrap();
        assert_eq!(s.key_alg, KeyAlg::Rsa { bits: 2048 });
        assert_eq!(s.kind, CertKind::SelfSigned);
    }

    #[test]
    fn only_v3_certificates_pass_the_tls_check() {
        assert!(is_x509_v3(cert_der("s1").as_ref()));
        assert!(!is_x509_v3(b"not a certificate"));
    }

    #[test]
    fn garbage_is_malformed() {
        let junk = PresentedChain {
            leaf: CertificateDer::from(vec![0x30, 0x03, 0x02, 0x01, 0x01]),
            intermediates: Vec::new(),
        };
        assert_eq!(parse_client_cert(&junk), Err(CertError::Malformed));
    }

    #[test]
    fn tls_pin_matches_openssl_fixture() {
        // `openssl x509 -in pin_a.cert.pem -pubkey -noout | openssl pkey -pubin -outform der
        //  | openssl dgst -sha256 -binary | base64`
        let pem = std::fs::read(
            PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("../sigillr-client/tests/all/fixtures/pin_a.cert.pem"),
        )
        .expect("fixture");
        assert_eq!(
            tls_pin(&pem).as_deref(),
            Ok("sha256//kQ0Dg2NlQ1BqgjWl/9HCtS99SPp2edqtyzC4nHPz1OM=")
        );
        assert_eq!(tls_pin(b"not a certificate"), Err(CertError::Malformed));
        assert_eq!(
            tls_pin(b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"),
            Err(CertError::Malformed)
        );
    }
}
