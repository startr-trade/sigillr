//! Accepted issuers: the trust anchors a CA-issued client certificate must chain to.
//!
//! Two sets (FTR-012): the operator's own CAs (`SIGILLR_ACCEPTED_ISSUERS`), tried first with the
//! client-auth usage exactly as built, and the public roots (Mozilla's web and email roots from
//! CCADB, [`crate::public_roots`]), under the person usage rule: every intermediate allows client
//! authentication or email protection, and the leaf is marked for one of them and not for server
//! authentication. Only the path is checked here (rustls-webpki). Revocation is FEAT-017's.

use std::path::Path;
use std::time::Duration;

use const_oid::ObjectIdentifier;
use const_oid::db::rfc5280::{
    ID_CE_EXT_KEY_USAGE, ID_KP_CLIENT_AUTH, ID_KP_EMAIL_PROTECTION, ID_KP_SERVER_AUTH,
};
use der::Decode;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, TrustAnchor, UnixTime};
use time::OffsetDateTime;
use webpki::{EndEntityCert, ExtendedKeyUsageValidator, KeyPurposeIdIter, KeyUsage};
use x509_cert::Certificate;
use x509_cert::ext::pkix::ExtendedKeyUsage;

use crate::cert::PresentedChain;
use crate::crypto;
use crate::public_roots::PUBLIC_ROOTS_PEM;

/// Where an accepted anchor came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AnchorOrigin {
    /// The operator's accepted issuers (`SIGILLR_ACCEPTED_ISSUERS`).
    Operator,
    /// The public roots (the built-in bundle, or `SIGILLR_PUBLIC_ROOTS_FILE`).
    Public,
}

/// One set of anchors, each kept with its certificate DER.
#[derive(Debug, Clone, Default)]
struct AnchorSet {
    anchors: Vec<TrustAnchor<'static>>,
    certs: Vec<Vec<u8>>,
}

impl AnchorSet {
    /// Every CERTIFICATE block of `certs` is an anchor; none at all is [`TrustError::NoAnchors`].
    fn from_certs<I, E>(certs: I) -> Result<Self, TrustError>
    where
        I: IntoIterator<Item = Result<CertificateDer<'static>, E>>,
    {
        let mut out = Self::default();
        for cert in certs {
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

    fn is_empty(&self) -> bool {
        self.anchors.is_empty()
    }

    /// The DER of the anchor a verified path ended in.
    fn der_of(&self, anchor: &TrustAnchor<'_>) -> Option<Vec<u8>> {
        self.anchors
            .iter()
            .position(|a| {
                a.subject == anchor.subject
                    && a.subject_public_key_info == anchor.subject_public_key_info
            })
            .map(|i| self.certs[i].clone())
    }
}

/// The accepted issuers: the operator's set and the public set.
#[derive(Debug, Clone, Default)]
pub struct TrustAnchors {
    operator: AnchorSet,
    public: AnchorSet,
}

/// The issuer of a verified leaf and the path to its anchor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedIssuer {
    /// DER of the certificate that issued the leaf (an intermediate, or the anchor itself).
    pub issuer_der: Vec<u8>,
    /// DER of the path above the leaf: the leaf's issuer first, the anchor last.
    pub path_der: Vec<Vec<u8>>,
    /// Which set the path ended in.
    pub origin: AnchorOrigin,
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
    /// A certificate from a public CA marked for server authentication (FTR-012 R-2).
    #[error("a certificate issued to a web server is not a personal identity")]
    ServerCertificate,
}

impl TrustAnchors {
    /// No accepted issuers: only self-signed certificates can log in.
    pub fn empty() -> Self {
        Self::default()
    }

    /// Every CERTIFICATE block in the PEM file at `path` is an anchor of the operator set.
    pub fn from_pem_file(path: &Path) -> Result<Self, TrustError> {
        let certs = CertificateDer::pem_file_iter(path).map_err(|_| TrustError::Malformed)?;
        Ok(Self {
            operator: AnchorSet::from_certs(certs)?,
            public: AnchorSet::default(),
        })
    }

    /// Adds the built-in public roots ([`PUBLIC_ROOTS_PEM`]) as the public set.
    pub fn with_public_roots(self) -> Result<Self, TrustError> {
        let public = AnchorSet::from_certs(CertificateDer::pem_slice_iter(PUBLIC_ROOTS_PEM))?;
        Ok(Self { public, ..self })
    }

    /// Adds the public roots from the PEM file at `path` instead (`SIGILLR_PUBLIC_ROOTS_FILE`).
    pub fn with_public_roots_from(self, path: &Path) -> Result<Self, TrustError> {
        let certs = CertificateDer::pem_file_iter(path).map_err(|_| TrustError::Malformed)?;
        let public = AnchorSet::from_certs(certs)?;
        Ok(Self { public, ..self })
    }

    /// A copy holding only the operator set (for OIDC `tls_client_auth`).
    pub fn operator_only(&self) -> TrustAnchors {
        Self {
            operator: self.operator.clone(),
            public: AnchorSet::default(),
        }
    }

    /// The number of anchors in the set of `origin`.
    pub fn count(&self, origin: AnchorOrigin) -> usize {
        match origin {
            AnchorOrigin::Operator => self.operator.anchors.len(),
            AnchorOrigin::Public => self.public.anchors.len(),
        }
    }

    /// True when no issuer is accepted (both sets empty).
    pub fn is_empty(&self) -> bool {
        self.operator.is_empty() && self.public.is_empty()
    }

    /// Checks that `chain` leads to an accepted issuer at `now`: the operator set first, with the
    /// client-auth usage as built; then the public set, under the person usage rule.
    pub fn verify(
        &self,
        chain: &PresentedChain,
        now: OffsetDateTime,
    ) -> Result<VerifiedIssuer, TrustError> {
        if self.is_empty() {
            return Err(TrustError::NoAnchors);
        }
        let ee = EndEntityCert::try_from(&chain.leaf).map_err(|_| TrustError::Malformed)?;
        let secs = u64::try_from(now.unix_timestamp()).map_err(|_| TrustError::NotAccepted)?;
        let time = UnixTime::since_unix_epoch(Duration::from_secs(secs));
        let algs = crypto::webpki_algorithms();

        // 1. The operator's CAs, exactly as built.
        let mut e_op = None;
        if !self.operator.is_empty() {
            match ee.verify_for_usage(
                algs.all,
                &self.operator.anchors,
                &chain.intermediates,
                time,
                KeyUsage::client_auth(),
                None,
                None,
            ) {
                Ok(path) => {
                    let mut path_der: Vec<Vec<u8>> = path
                        .intermediate_certificates()
                        .map(|c| c.der().as_ref().to_vec())
                        .collect();
                    let anchor_der = self
                        .operator
                        .der_of(path.anchor())
                        .ok_or(TrustError::NotAccepted)?;
                    path_der.push(anchor_der);
                    return Ok(VerifiedIssuer {
                        issuer_der: path_der[0].clone(),
                        path_der,
                        origin: AnchorOrigin::Operator,
                    });
                }
                Err(e) => e_op = Some(map_error(e)),
            }
        }

        // 2. The public roots: any well-formed EKU on the path, then the person usage rule.
        if self.public.is_empty() {
            return Err(e_op.unwrap_or(TrustError::NoAnchors));
        }
        let e_pub = match ee.verify_for_usage(
            algs.all,
            &self.public.anchors,
            &chain.intermediates,
            time,
            AnyWellFormedEku,
            None,
            None,
        ) {
            Ok(path) => {
                let mut path_der: Vec<Vec<u8>> = path
                    .intermediate_certificates()
                    .map(|c| c.der().as_ref().to_vec())
                    .collect();
                match person_usage(chain.leaf.as_ref(), &path_der) {
                    Ok(()) => {
                        let anchor_der = self
                            .public
                            .der_of(path.anchor())
                            .ok_or(TrustError::NotAccepted)?;
                        path_der.push(anchor_der);
                        return Ok(VerifiedIssuer {
                            issuer_der: path_der[0].clone(),
                            path_der,
                            origin: AnchorOrigin::Public,
                        });
                    }
                    Err(e) => e,
                }
            }
            Err(e) => map_error(e),
        };

        // 3. Both failed: the most telling answer.
        Err(worst(e_op, e_pub))
    }
}

/// Anchors and intermediates for building a path to a leaf the caller does not present with its
/// chain (FEAT-043: a Sigstore signing certificate arrives alone). A certificate whose issuer name
/// equals its subject name is an anchor; every other one is an intermediate.
#[derive(Debug, Clone, Default)]
pub struct PathRoots {
    anchors: AnchorSet,
    intermediates: Vec<CertificateDer<'static>>,
}

impl PathRoots {
    /// Reads a PEM bundle. A bundle with no anchor is [`TrustError::NoAnchors`]; an unreadable file
    /// or a block that is not a certificate is [`TrustError::Malformed`].
    pub fn from_pem_file(path: &Path) -> Result<PathRoots, TrustError> {
        let certs = CertificateDer::pem_file_iter(path).map_err(|_| TrustError::Malformed)?;
        let mut anchors = Vec::new();
        let mut intermediates = Vec::new();
        for cert in certs {
            let cert = cert.map_err(|_| TrustError::Malformed)?;
            let parsed = Certificate::from_der(cert.as_ref()).map_err(|_| TrustError::Malformed)?;
            if parsed.tbs_certificate.issuer == parsed.tbs_certificate.subject {
                anchors.push(Ok::<_, TrustError>(cert));
            } else {
                intermediates.push(cert);
            }
        }
        Ok(PathRoots {
            anchors: AnchorSet::from_certs(anchors)?,
            intermediates,
        })
    }

    /// The DER of every anchor, in the bundle's order.
    pub fn anchors_der(&self) -> &[Vec<u8>] {
        &self.anchors.certs
    }

    /// How many intermediates the bundle holds.
    pub fn intermediate_count(&self) -> usize {
        self.intermediates.len()
    }
}

/// One path from `leaf_der` to an anchor of `roots` at `at`, with `required_eku` (the DER content
/// octets of an EKU OID) required of every certificate on the path that has an EKU extension
/// (`KeyUsage::required_if_present`). Returns the DER of the path above the leaf, the leaf's
/// issuer first and the anchor last (as [`VerifiedIssuer::path_der`] is built).
pub fn verify_path(
    leaf_der: &[u8],
    roots: &PathRoots,
    at: OffsetDateTime,
    required_eku: &'static [u8],
) -> Result<Vec<Vec<u8>>, TrustError> {
    if roots.anchors.is_empty() {
        return Err(TrustError::NoAnchors);
    }
    let leaf = CertificateDer::from(leaf_der);
    let ee = EndEntityCert::try_from(&leaf).map_err(|_| TrustError::Malformed)?;
    let secs = u64::try_from(at.unix_timestamp()).map_err(|_| TrustError::NotAccepted)?;
    let time = UnixTime::since_unix_epoch(Duration::from_secs(secs));
    let path = ee
        .verify_for_usage(
            crypto::webpki_algorithms().all,
            &roots.anchors.anchors,
            &roots.intermediates,
            time,
            KeyUsage::required_if_present(required_eku),
            None,
            None,
        )
        .map_err(map_error)?;
    let mut path_der: Vec<Vec<u8>> = path
        .intermediate_certificates()
        .map(|c| c.der().as_ref().to_vec())
        .collect();
    path_der.push(
        roots
            .anchors
            .der_of(path.anchor())
            .ok_or(TrustError::NotAccepted)?,
    );
    Ok(path_der)
}

/// The answer when both attempts failed:`ServerCertificate` (only the public attempt gives it),
/// then `WrongUsage`, then `Malformed`, then `NotAccepted`.
fn worst(e_op: Option<TrustError>, e_pub: TrustError) -> TrustError {
    let either = |e: TrustError| e_op == Some(e) || e_pub == e;
    if e_pub == TrustError::ServerCertificate {
        TrustError::ServerCertificate
    } else if either(TrustError::WrongUsage) {
        TrustError::WrongUsage
    } else if either(TrustError::Malformed) {
        TrustError::Malformed
    } else {
        TrustError::NotAccepted
    }
}

/// Accepts any well-formed EKU (or none): the public attempt checks usage afterwards, per
/// certificate, because webpki applies its validator to every certificate on the path.
struct AnyWellFormedEku;

impl ExtendedKeyUsageValidator for AnyWellFormedEku {
    fn validate(&self, iter: KeyPurposeIdIter<'_, '_>) -> Result<(), webpki::Error> {
        for oid in iter {
            oid?;
        }
        Ok(())
    }
}

/// The EKU OIDs of the certificate `der`, or `None` when it has no EKU extension.
fn eku_of(der: &[u8]) -> Result<Option<Vec<ObjectIdentifier>>, TrustError> {
    let cert = Certificate::from_der(der).map_err(|_| TrustError::Malformed)?;
    for ext in cert.tbs_certificate.extensions.iter().flatten() {
        if ext.extn_id == ID_CE_EXT_KEY_USAGE {
            let eku = ExtendedKeyUsage::from_der(ext.extn_value.as_bytes())
                .map_err(|_| TrustError::Malformed)?;
            return Ok(Some(eku.0));
        }
    }
    Ok(None)
}

fn is_personal(oid: &ObjectIdentifier) -> bool {
    *oid == ID_KP_CLIENT_AUTH || *oid == ID_KP_EMAIL_PROTECTION
}

/// The person usage rule for a path under a public root (FTR-012 R-1, R-2): every intermediate
/// has no EKU or one allowing client authentication or email protection; the leaf is not marked
/// for server authentication (checked first, so a dual-use leaf is refused too), and is marked
/// for client authentication or email protection.
fn person_usage(leaf: &[u8], intermediates: &[Vec<u8>]) -> Result<(), TrustError> {
    for int in intermediates {
        if let Some(eku) = eku_of(int)?
            && !eku.iter().any(is_personal)
        {
            return Err(TrustError::WrongUsage);
        }
    }
    let Some(eku) = eku_of(leaf)? else {
        return Err(TrustError::WrongUsage);
    };
    if eku.contains(&ID_KP_SERVER_AUTH) {
        return Err(TrustError::ServerCertificate);
    }
    if eku.iter().any(is_personal) {
        Ok(())
    } else {
        Err(TrustError::WrongUsage)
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
        assert_eq!(v.origin, AnchorOrigin::Operator);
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

    fn pub_chain(name: &str) -> PresentedChain {
        PresentedChain {
            leaf: cert_der(name),
            intermediates: vec![cert_der("pub_int")],
        }
    }

    /// The fixture public root as the public set, the operator's root as the operator set.
    fn both_sets() -> TrustAnchors {
        TrustAnchors::from_pem_file(&fixture("root.cert.pem"))
            .unwrap()
            .with_public_roots_from(&fixture("pub_root.cert.pem"))
            .unwrap()
    }

    #[test]
    fn builtin_public_roots_parse() {
        let set = TrustAnchors::empty().with_public_roots().unwrap();
        let n = set.count(AnchorOrigin::Public);
        assert!((100..=300).contains(&n), "{n} public anchors");
        assert_eq!(set.count(AnchorOrigin::Operator), 0);
        assert!(!set.is_empty());
    }

    #[test]
    fn public_anchor_chain_accepted() {
        let v = both_sets().verify(&pub_chain("pub_client"), NOW).unwrap();
        assert_eq!(v.origin, AnchorOrigin::Public);
        assert_eq!(v.issuer_der, cert_der("pub_int").as_ref());
        assert_eq!(v.path_der.len(), 2);
        assert_eq!(v.path_der[1], cert_der("pub_root").as_ref());
    }

    #[test]
    fn email_protection_leaf_accepted() {
        let v = both_sets().verify(&pub_chain("pub_person"), NOW).unwrap();
        assert_eq!(v.origin, AnchorOrigin::Public);
        assert_eq!(v.issuer_der, cert_der("pub_int").as_ref());
    }

    #[test]
    fn no_eku_leaf_from_public_root_is_wrong_usage() {
        assert_eq!(
            both_sets().verify(&pub_chain("pub_noeku"), NOW),
            Err(TrustError::WrongUsage)
        );
    }

    #[test]
    fn server_auth_leaf_from_public_root_is_server_certificate() {
        assert_eq!(
            both_sets().verify(&pub_chain("pub_server"), NOW),
            Err(TrustError::ServerCertificate)
        );
    }

    #[test]
    fn dual_use_leaf_from_public_root_is_server_certificate() {
        assert_eq!(
            both_sets().verify(&pub_chain("pub_dual"), NOW),
            Err(TrustError::ServerCertificate)
        );
    }

    /// The operator column of the usage table: the fixture public root made the operator's own,
    /// so the same leaves meet the built client-auth rule.
    #[test]
    fn operator_rule_unchanged_for_dual_use_and_email_only() {
        let op = TrustAnchors::from_pem_file(&fixture("pub_root.cert.pem")).unwrap();
        let origin = |name| op.verify(&pub_chain(name), NOW).map(|v| v.origin);
        assert_eq!(origin("pub_noeku"), Ok(AnchorOrigin::Operator));
        assert_eq!(origin("pub_client"), Ok(AnchorOrigin::Operator));
        assert_eq!(origin("pub_person"), Err(TrustError::WrongUsage));
        assert_eq!(origin("pub_server"), Err(TrustError::WrongUsage));
        assert_eq!(origin("pub_dual"), Ok(AnchorOrigin::Operator));
        let ca_dual = both_sets().verify(&ca_chain("ca_dual"), NOW).unwrap();
        assert_eq!(ca_dual.origin, AnchorOrigin::Operator);
    }

    #[test]
    fn public_intermediate_limited_to_server_auth_refused() {
        let chain = PresentedChain {
            leaf: cert_der("pub_under_server_int"),
            intermediates: vec![cert_der("pub_server_int")],
        };
        assert_eq!(both_sets().verify(&chain, NOW), Err(TrustError::WrongUsage));
    }

    #[test]
    fn operator_tried_before_public() {
        let set = TrustAnchors::from_pem_file(&fixture("pub_root.cert.pem"))
            .unwrap()
            .with_public_roots_from(&fixture("pub_root.cert.pem"))
            .unwrap();
        let v = set.verify(&pub_chain("pub_client"), NOW).unwrap();
        assert_eq!(v.origin, AnchorOrigin::Operator);
        // The public attempt still answers what the operator rule refuses.
        let v = set.verify(&pub_chain("pub_person"), NOW).unwrap();
        assert_eq!(v.origin, AnchorOrigin::Public);
    }

    #[test]
    fn operator_only_drops_public_set() {
        let both = both_sets();
        let op = both.operator_only();
        assert_eq!(op.count(AnchorOrigin::Public), 0);
        assert_eq!(op.count(AnchorOrigin::Operator), 1);
        assert_eq!(
            op.verify(&pub_chain("pub_client"), NOW),
            Err(TrustError::NotAccepted)
        );
        assert_eq!(
            op.verify(&ca_chain("ca_good"), NOW).map(|v| v.origin),
            Ok(AnchorOrigin::Operator)
        );
        // Only public roots: the empty operator set does not mask the public answer.
        let public_only = TrustAnchors::empty()
            .with_public_roots_from(&fixture("pub_root.cert.pem"))
            .unwrap();
        assert_eq!(
            public_only.verify(&pub_chain("pub_server"), NOW),
            Err(TrustError::ServerCertificate)
        );
    }

    #[test]
    fn public_file_without_certificates_is_no_anchors() {
        assert_eq!(
            TrustAnchors::empty()
                .with_public_roots_from(&fixture("s1.test-key.pem"))
                .unwrap_err(),
            TrustError::NoAnchors
        );
    }

    // FEAT-043: paths for a leaf that arrives alone (the Sigstore fixtures).

    /// id-kp-codeSigning, the DER content octets.
    const CODE_SIGNING: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x03];
    /// Inside the fixture leaves' ten-minute window.
    const SIGNED_AT: OffsetDateTime = datetime!(2026-06-01 10:05 UTC);

    fn sigstore(name: &str) -> std::path::PathBuf {
        std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../sigillr/tests/all/fixtures/sigstore")
            .join(name)
    }

    fn sigstore_der(name: &str) -> Vec<u8> {
        CertificateDer::from_pem_file(sigstore(&format!("{name}.pem")))
            .expect("fixture")
            .as_ref()
            .to_vec()
    }

    #[test]
    fn verify_path_at_a_given_time() {
        let roots = PathRoots::from_pem_file(&sigstore("roots.pem")).unwrap();
        assert_eq!(roots.anchors_der().len(), 1);
        assert_eq!(roots.intermediate_count(), 1);
        let path = verify_path(&sigstore_der("alice"), &roots, SIGNED_AT, CODE_SIGNING).unwrap();
        assert_eq!(
            path,
            vec![sigstore_der("intermediate"), sigstore_der("root")]
        );
        // The same leaf a year later is past its window.
        assert_eq!(
            verify_path(
                &sigstore_der("alice"),
                &roots,
                datetime!(2027-06-01 10:05 UTC),
                CODE_SIGNING
            ),
            Err(TrustError::NotAccepted)
        );
    }

    #[test]
    fn verify_path_wrong_eku_on_the_path() {
        let roots = PathRoots::from_pem_file(&sigstore("roots_wrong_eku.pem")).unwrap();
        assert_eq!(
            verify_path(
                &sigstore_der("wrong_eku_path"),
                &roots,
                SIGNED_AT,
                CODE_SIGNING
            ),
            Err(TrustError::WrongUsage)
        );
    }

    #[test]
    fn verify_path_expired_intermediate() {
        let roots = PathRoots::from_pem_file(&sigstore("roots_expired_intermediate.pem")).unwrap();
        assert_eq!(
            verify_path(
                &sigstore_der("expired_intermediate_leaf"),
                &roots,
                SIGNED_AT,
                CODE_SIGNING
            ),
            Err(TrustError::NotAccepted)
        );
    }

    #[test]
    fn verify_path_leaf_with_no_path() {
        let roots = PathRoots::from_pem_file(&sigstore("roots.pem")).unwrap();
        assert_eq!(
            verify_path(&sigstore_der("untrusted"), &roots, SIGNED_AT, CODE_SIGNING),
            Err(TrustError::NotAccepted)
        );
    }

    #[test]
    fn verify_path_bundle_without_anchor_refused() {
        assert_eq!(
            PathRoots::from_pem_file(&sigstore("intermediate.pem")).unwrap_err(),
            TrustError::NoAnchors
        );
        assert_eq!(
            PathRoots::from_pem_file(&fixture("s1.test-key.pem")).unwrap_err(),
            TrustError::NoAnchors
        );
    }
}
