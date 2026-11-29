//! OCSP (RFC 6960, the RFC 5019 profile): the request for one certificate and the checks a
//! response must pass, fetched or stapled alike.

use std::time::Duration;

use const_oid::ObjectIdentifier;
use const_oid::db::rfc5280::ID_KP_OCSP_SIGNING;
use const_oid::db::rfc5912::{ID_SHA_1, ID_SHA_256};
use const_oid::db::rfc6960::ID_PKIX_OCSP_BASIC;
use der::asn1::OctetString;
use der::{Decode, Encode};
use time::OffsetDateTime;
use x509_cert::Certificate;
use x509_cert::ext::pkix::ExtendedKeyUsage;
use x509_cert::serial_number::SerialNumber;
use x509_cert::spki::AlgorithmIdentifierOwned;
use x509_ocsp::{
    BasicOcspResponse, CertId, CertStatus, OcspRequest, OcspResponse, OcspResponseStatus, Request,
    ResponderId, TbsRequest, Version,
};

use super::{CrlReason, Issuer, NoAnswer, to_offset};
use crate::crypto;

/// What a verified OCSP response says about the certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OcspAnswer {
    /// Not revoked.
    Good {
        /// The response's thisUpdate.
        this_update: OffsetDateTime,
        /// The response's nextUpdate, if it has one.
        next_update: Option<OffsetDateTime>,
    },
    /// Revoked.
    Revoked {
        /// The response's thisUpdate.
        this_update: OffsetDateTime,
        /// The response's nextUpdate, if it has one.
        next_update: Option<OffsetDateTime>,
        /// The CA's revocationTime.
        revoked_at: OffsetDateTime,
        /// The CA's reason, when it gave one.
        reason: Option<CrlReason>,
    },
}

impl OcspAnswer {
    /// The response's nextUpdate.
    pub fn next_update(&self) -> Option<OffsetDateTime> {
        match self {
            OcspAnswer::Good { next_update, .. } | OcspAnswer::Revoked { next_update, .. } => {
                *next_update
            }
        }
    }
}

/// The time rules an answer must meet.
#[derive(Debug, Clone, Copy)]
pub struct Freshness {
    /// Now.
    pub now: OffsetDateTime,
    /// The clock skew allowed on thisUpdate.
    pub skew: Duration,
    /// How old an answer without nextUpdate may be.
    pub max_age: Duration,
}

impl Freshness {
    /// `this ≤ now + skew`, and `next > now` when there is a next; with no next, `this ≥ now −
    /// max_age`.
    pub fn admits(&self, this: OffsetDateTime, next: Option<OffsetDateTime>) -> bool {
        if this > self.now + self.skew {
            return false;
        }
        match next {
            Some(n) => n > self.now,
            None => this >= self.now - self.max_age,
        }
    }
}

fn sha1_alg() -> AlgorithmIdentifierOwned {
    AlgorithmIdentifierOwned {
        oid: ID_SHA_1,
        parameters: Some(der::asn1::Null.into()),
    }
}

fn cert_id_hashes(alg: &ObjectIdentifier, issuer: &Issuer) -> Option<(Vec<u8>, Vec<u8>)> {
    if *alg == ID_SHA_1 {
        Some((
            crypto::sha1(&issuer.subject_der).to_vec(),
            crypto::sha1(&issuer.key_bits).to_vec(),
        ))
    } else if *alg == ID_SHA_256 {
        Some((
            crypto::sha256(&issuer.subject_der).to_vec(),
            crypto::sha256(&issuer.key_bits).to_vec(),
        ))
    } else {
        None
    }
}

/// The DER `OCSPRequest` for `serial` under `issuer`: one SHA-1 CertID, no nonce (RFC 5019).
pub fn request(issuer: &Issuer, serial: &[u8]) -> Result<Vec<u8>, NoAnswer> {
    let (name_hash, key_hash) = cert_id_hashes(&ID_SHA_1, issuer).ok_or(NoAnswer::Malformed)?;
    let cert_id = CertId {
        hash_algorithm: sha1_alg(),
        issuer_name_hash: OctetString::new(name_hash).map_err(|_| NoAnswer::Malformed)?,
        issuer_key_hash: OctetString::new(key_hash).map_err(|_| NoAnswer::Malformed)?,
        serial_number: SerialNumber::new(serial).map_err(|_| NoAnswer::Malformed)?,
    };
    OcspRequest {
        tbs_request: TbsRequest {
            version: Version::V1,
            requestor_name: None,
            request_list: vec![Request {
                req_cert: cert_id,
                single_request_extensions: None,
            }],
            request_extensions: None,
        },
        optional_signature: None,
    }
    .to_der()
    .map_err(|_| NoAnswer::Malformed)
}

/// The serial of the first CertID in a DER `OCSPRequest` (for the fixture fetcher).
pub fn request_serial(der: &[u8]) -> Option<Vec<u8>> {
    let req = OcspRequest::from_der(der).ok()?;
    let first = req.tbs_request.request_list.first()?;
    Some(first.req_cert.serial_number.as_bytes().to_vec())
}

/// Verifies a DER `OCSPResponse` for `serial` under `issuer` and reads its answer.
///
/// Accepted only if it is a successful basic response, signed by the issuer or by a responder
/// certificate the issuer signed with EKU OCSPSigning that is valid now, with a SingleResponse
/// whose CertID matches (SHA-1 or SHA-256), and fresh by `fresh`. `unknown` is
/// [`NoAnswer::NotCovered`].
pub fn verify(
    der: &[u8],
    issuer: &Issuer,
    serial: &[u8],
    fresh: Freshness,
) -> Result<OcspAnswer, NoAnswer> {
    let resp = OcspResponse::from_der(der).map_err(|_| NoAnswer::Malformed)?;
    if resp.response_status != OcspResponseStatus::Successful {
        return Err(NoAnswer::Malformed);
    }
    let bytes = resp.response_bytes.ok_or(NoAnswer::Malformed)?;
    if bytes.response_type != ID_PKIX_OCSP_BASIC {
        return Err(NoAnswer::Malformed);
    }
    let basic =
        BasicOcspResponse::from_der(bytes.response.as_bytes()).map_err(|_| NoAnswer::Malformed)?;
    let signer_spki = signer_key(&basic, issuer, fresh.now)?;
    let tbs = basic
        .tbs_response_data
        .to_der()
        .map_err(|_| NoAnswer::Malformed)?;
    let sig_alg = basic
        .signature_algorithm
        .to_der()
        .map_err(|_| NoAnswer::Malformed)?;
    let signature = basic.signature.as_bytes().ok_or(NoAnswer::Malformed)?;
    crypto::verify_signature(&signer_spki, &sig_alg, &tbs, signature)
        .map_err(|_| NoAnswer::BadSignature)?;

    let single = basic
        .tbs_response_data
        .responses
        .iter()
        .find(|r| cert_id_matches(&r.cert_id, issuer, serial))
        .ok_or(NoAnswer::NotCovered)?;
    let this_update = to_offset(single.this_update.0.to_unix_duration())?;
    let next_update = single
        .next_update
        .map(|n| to_offset(n.0.to_unix_duration()))
        .transpose()?;
    if !fresh.admits(this_update, next_update) {
        return Err(NoAnswer::Stale);
    }
    match &single.cert_status {
        CertStatus::Good(_) => Ok(OcspAnswer::Good {
            this_update,
            next_update,
        }),
        CertStatus::Revoked(info) => Ok(OcspAnswer::Revoked {
            this_update,
            next_update,
            revoked_at: to_offset(info.revocation_time.0.to_unix_duration())?,
            reason: info.revocation_reason.map(CrlReason::from),
        }),
        CertStatus::Unknown(_) => Err(NoAnswer::NotCovered),
    }
}

fn cert_id_matches(id: &CertId, issuer: &Issuer, serial: &[u8]) -> bool {
    let Some((name_hash, key_hash)) = cert_id_hashes(&id.hash_algorithm.oid, issuer) else {
        return false;
    };
    id.issuer_name_hash.as_bytes() == name_hash
        && id.issuer_key_hash.as_bytes() == key_hash
        && id.serial_number.as_bytes() == serial
}

/// The SPKI DER of the key the response must be signed with: the issuer's, when the ResponderID
/// names it, or a delegated responder's from `certs` that the issuer authorised.
fn signer_key(
    basic: &BasicOcspResponse,
    issuer: &Issuer,
    now: OffsetDateTime,
) -> Result<Vec<u8>, NoAnswer> {
    let rid = &basic.tbs_response_data.responder_id;
    if names(rid, &issuer.subject_der, &issuer.key_bits) {
        return Ok(issuer.spki_der.clone());
    }
    let certs = basic.certs.as_deref().unwrap_or_default();
    for cert in certs {
        let tbs = &cert.tbs_certificate;
        let subject = tbs.subject.to_der().map_err(|_| NoAnswer::Malformed)?;
        let key_bits = tbs.subject_public_key_info.subject_public_key.raw_bytes();
        if names(rid, &subject, key_bits) {
            return if delegated_by(cert, issuer, now) {
                tbs.subject_public_key_info
                    .to_der()
                    .map_err(|_| NoAnswer::Malformed)
            } else {
                Err(NoAnswer::BadSignature)
            };
        }
    }
    Err(NoAnswer::BadSignature)
}

fn names(rid: &ResponderId, subject_der: &[u8], key_bits: &[u8]) -> bool {
    match rid {
        ResponderId::ByName(name) => name.to_der().is_ok_and(|d| d == subject_der),
        ResponderId::ByKey(hash) => hash.as_bytes() == crypto::sha1(key_bits),
    }
}

/// A responder certificate the issuer signed, with EKU id-kp-OCSPSigning, valid at `now`.
fn delegated_by(cert: &Certificate, issuer: &Issuer, now: OffsetDateTime) -> bool {
    let tbs = &cert.tbs_certificate;
    if tbs.issuer.to_der().ok().as_deref() != Some(issuer.subject_der.as_slice()) {
        return false;
    }
    let (Ok(tbs_der), Ok(alg)) = (tbs.to_der(), cert.signature_algorithm.to_der()) else {
        return false;
    };
    let Some(sig) = cert.signature.as_bytes() else {
        return false;
    };
    if crypto::verify_signature(&issuer.spki_der, &alg, &tbs_der, sig).is_err() {
        return false;
    }
    let ocsp_signing = matches!(
        tbs.get::<ExtendedKeyUsage>(),
        Ok(Some((_, eku))) if eku.0.contains(&ID_KP_OCSP_SIGNING)
    );
    let not_before = to_offset(tbs.validity.not_before.to_unix_duration());
    let not_after = to_offset(tbs.validity.not_after.to_unix_duration());
    let valid = matches!((not_before, not_after), (Ok(b), Ok(a)) if b <= now && now <= a);
    ocsp_signing && valid
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::revocation::tests::{epoch, fixture_bytes, int_issuer, serial_of};

    fn fresh() -> Freshness {
        Freshness {
            now: epoch() + time::Duration::minutes(1),
            skew: Duration::from_secs(300),
            max_age: Duration::from_secs(3600),
        }
    }

    #[test]
    fn good_revoked_and_unknown_responses_read() {
        let int = int_issuer();
        let good = verify(
            &fixture_bytes("ocsp_good_ca_good.der"),
            &int,
            &serial_of("ca_good"),
            fresh(),
        )
        .unwrap();
        assert!(
            matches!(good, OcspAnswer::Good { next_update: Some(n), .. } if n == epoch() + time::Duration::days(7))
        );
        let revoked = verify(
            &fixture_bytes("ocsp_revoked_ca_revoked.der"),
            &int,
            &serial_of("ca_revoked"),
            fresh(),
        )
        .unwrap();
        assert!(matches!(
            revoked,
            OcspAnswer::Revoked { reason: Some(CrlReason::KeyCompromise), revoked_at, .. }
                if revoked_at == time::macros::datetime!(2026-06-01 00:00 UTC)
        ));
        assert_eq!(
            verify(
                &fixture_bytes("ocsp_unknown_ca_unknown.der"),
                &int,
                &serial_of("ca_unknown"),
                fresh()
            ),
            Err(NoAnswer::NotCovered)
        );
    }

    #[test]
    fn delegated_responder_accepted_unrelated_signer_refused() {
        let int = int_issuer();
        assert!(matches!(
            verify(
                &fixture_bytes("ocsp_good_ca_good_delegated.der"),
                &int,
                &serial_of("ca_good"),
                fresh()
            ),
            Ok(OcspAnswer::Good { .. })
        ));
        assert_eq!(
            verify(
                &fixture_bytes("ocsp_good_ca_good_unrelated.der"),
                &int,
                &serial_of("ca_good"),
                fresh()
            ),
            Err(NoAnswer::BadSignature)
        );
    }

    #[test]
    fn a_response_for_another_serial_is_not_covered() {
        assert_eq!(
            verify(
                &fixture_bytes("ocsp_good_ca_good.der"),
                &int_issuer(),
                &serial_of("ca_revoked"),
                fresh()
            ),
            Err(NoAnswer::NotCovered)
        );
    }

    #[test]
    fn stale_and_future_responses_refused() {
        let int = int_issuer();
        let der = fixture_bytes("ocsp_good_ca_good.der");
        let mut late = fresh();
        late.now = epoch() + time::Duration::days(7);
        assert_eq!(
            verify(&der, &int, &serial_of("ca_good"), late),
            Err(NoAnswer::Stale)
        );
        let mut early = fresh();
        early.now = epoch() - time::Duration::minutes(6);
        assert_eq!(
            verify(&der, &int, &serial_of("ca_good"), early),
            Err(NoAnswer::Stale)
        );
        early.now = epoch() - time::Duration::minutes(4);
        assert!(verify(&der, &int, &serial_of("ca_good"), early).is_ok());
    }

    #[test]
    fn garbage_is_malformed() {
        assert_eq!(
            verify(b"\x30\x03\x0a\x01\x00", &int_issuer(), b"\x01", fresh()),
            Err(NoAnswer::Malformed)
        );
    }

    #[test]
    fn no_next_update_used_only_within_max_age() {
        let f = fresh();
        assert!(f.admits(f.now - time::Duration::minutes(59), None));
        assert!(!f.admits(f.now - time::Duration::minutes(61), None));
    }

    #[test]
    fn cert_id_recomputed_with_sha256() {
        let int = int_issuer();
        let serial = serial_of("ca_good");
        let (name_hash, key_hash) = cert_id_hashes(&ID_SHA_256, &int).unwrap();
        let id = CertId {
            hash_algorithm: AlgorithmIdentifierOwned {
                oid: ID_SHA_256,
                parameters: None,
            },
            issuer_name_hash: OctetString::new(name_hash).unwrap(),
            issuer_key_hash: OctetString::new(key_hash).unwrap(),
            serial_number: SerialNumber::new(&serial).unwrap(),
        };
        assert!(cert_id_matches(&id, &int, &serial));
        assert!(!cert_id_matches(&id, &int, &serial_of("ca_revoked")));
        // The request we send uses SHA-1 and names the serial.
        let req = request(&int, &serial).unwrap();
        assert_eq!(request_serial(&req).unwrap(), serial);
    }
}
