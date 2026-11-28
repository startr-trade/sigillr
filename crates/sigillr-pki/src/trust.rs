//! Accepted issuers: the trust anchors a CA-issued client certificate must chain to.
//!
//! Only the path is checked here (rustls-webpki, client-auth usage). Revocation is FEAT-017's.

use std::path::Path;
use std::time::Duration;

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, TrustAnchor, UnixTime};
use time::OffsetDateTime;
use webpki::{EndEntityCert, KeyUsage};

use crate::cert::PresentedChain;
use crate::crypto;

/// The accepted issuers, each kept with its certificate DER.
#[derive(Debug, Clone, Default)]
pub struct TrustAnchors {
    anchors: Vec<TrustAnchor<'static>>,
    certs: Vec<Vec<u8>>,
}

/// The issuer of a verified leaf and the path to its anchor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedIssuer {
    /// DER of the certificate that issued the leaf (an intermediate, or the anchor itself).
    pub issuer_der: Vec<u8>,
    /// DER of the path above the leaf: the leaf's issuer first, the anchor last.
    pub path_der: Vec<Vec<u8>>,
}

/// Why a chain was not accepted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum TrustError {
    /// No issuer is configured, so no CA-issued certificate is accepted.
    #[error("no certificate authority is accepted")]
    NoAnchors,
    /// The chain does not lead to an accepted issuer (or a certificate on it is not valid now).
    #[error("the certificate's issuer is not accepted")]
    NotAccepted,
    /// The leaf may not be used for client authentication.
    #[error("the certificate may not be used for client authentication")]
    WrongUsage,
    /// A certificate (in the chain or the anchor file) is not valid DER, or the file is unreadable.
    #[error("malformed certificate")]
    Malformed,
}

impl TrustAnchors {
    /// No accepted issuers: only self-signed certificates can log in.
    pub fn empty() -> Self {
        Self::default()
    }

    /// Every CERTIFICATE block in the PEM file at `path` is an anchor.
    pub fn from_pem_file(path: &Path) -> Result<Self, TrustError> {
        let mut out = Self::empty();
        for cert in CertificateDer::pem_file_iter(path).map_err(|_| TrustError::Malformed)? {
            let cert = cert.map_err(|_| TrustError::Malformed)?;
            let anchor = webpki::anchor_from_trusted_cert(&cert)
                .map_err(|_| TrustError::Malformed)?
                .to_owned();
            out.anchors.push(anchor);
            out.certs.push(cert.as_ref().to_vec());
        }
        if out.anchors.is_empty() {
            return Err(TrustError::NoAnchors);
        }
        Ok(out)
    }

    /// True when no issuer is accepted.
    pub fn is_empty(&self) -> bool {
        self.anchors.is_empty()
    }

    /// Checks that `chain` leads to an accepted issuer at `now`, for client authentication.
    pub fn verify(
        &self,
        chain: &PresentedChain,
        now: OffsetDateTime,
    ) -> Result<VerifiedIssuer, TrustError> {
        if self.anchors.is_empty() {
            return Err(TrustError::NoAnchors);
        }
        let ee = EndEntityCert::try_from(&chain.leaf).map_err(|_| TrustError::Malformed)?;
        let secs = u64::try_from(now.unix_timestamp()).map_err(|_| TrustError::NotAccepted)?;
        let time = UnixTime::since_unix_epoch(Duration::from_secs(secs));
        let algs = crypto::webpki_algorithms();
        let path = ee
            .verify_for_usage(
                algs.all,
                &self.anchors,
                &chain.intermediates,
                time,
                KeyUsage::client_auth(),
                None,
                None,
            )
            .map_err(map_error)?;
        let mut path_der: Vec<Vec<u8>> = path
            .intermediate_certificates()
            .map(|c| c.der().as_ref().to_vec())
            .collect();
        let anchor = path.anchor();
        let anchor_der = self
            .anchors
            .iter()
            .position(|a| {
                a.subject == anchor.subject
                    && a.subject_public_key_info == anchor.subject_public_key_info
            })
            .map(|i| self.certs[i].clone())
            .ok_or(TrustError::NotAccepted)?;
        path_der.push(anchor_der);
        Ok(VerifiedIssuer {
            issuer_der: path_der[0].clone(),
            path_der,
        })
    }
}

fn map_error(e: webpki::Error) -> TrustError {
    use webpki::Error as E;
    match e {
        E::BadDer | E::BadDerTime | E::TrailingData(_) | E::UnsupportedCertVersion => {
            TrustError::Malformed
        }
        E::RequiredEkuNotFoundContext(_) => TrustError::WrongUsage,
        _ => TrustError::NotAccepted,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cert::tests::{cert_der, fixture};
    use time::macros::datetime;

    fn ca_chain(name: &str) -> PresentedChain {
        PresentedChain {
            leaf: cert_der(name),
            intermediates: vec![cert_der("int")],
        }
    }

    const NOW: OffsetDateTime = datetime!(2026-06-01 00:00 UTC);

    #[test]
    fn ca_good_chains_to_the_root() {
        let anchors = TrustAnchors::from_pem_file(&fixture("root.cert.pem")).unwrap();
        let v = anchors.verify(&ca_chain("ca_good"), NOW).unwrap();
        assert_eq!(v.issuer_der, cert_der("int").as_ref());
        assert_eq!(v.path_der.len(), 2);
        assert_eq!(v.path_der[1], cert_der("root").as_ref());
    }

    #[test]
    fn no_anchors_accepts_nothing() {
        assert_eq!(
            TrustAnchors::empty().verify(&ca_chain("ca_good"), NOW),
            Err(TrustError::NoAnchors)
        );
    }

    #[test]
    fn self_signed_is_not_accepted() {
        let anchors = TrustAnchors::from_pem_file(&fixture("root.cert.pem")).unwrap();
        let s1 = PresentedChain {
            leaf: cert_der("s1"),
            intermediates: Vec::new(),
        };
        assert_eq!(anchors.verify(&s1, NOW), Err(TrustError::NotAccepted));
    }

    #[test]
    fn missing_intermediate_is_not_accepted() {
        let anchors = TrustAnchors::from_pem_file(&fixture("root.cert.pem")).unwrap();
        let leaf_only = PresentedChain {
            leaf: cert_der("ca_good"),
            intermediates: Vec::new(),
        };
        assert_eq!(
            anchors.verify(&leaf_only, NOW),
            Err(TrustError::NotAccepted)
        );
    }

    #[test]
    fn server_certificate_is_wrong_usage() {
        let anchors = TrustAnchors::from_pem_file(&fixture("root.cert.pem")).unwrap();
        assert_eq!(
            anchors.verify(&ca_chain("server_public"), NOW),
            Err(TrustError::WrongUsage)
        );
    }

    #[test]
    fn file_without_certificates_has_no_anchors() {
        assert_eq!(
            TrustAnchors::from_pem_file(&fixture("s1.test-key.pem")).unwrap_err(),
            TrustError::NoAnchors
        );
    }
}
