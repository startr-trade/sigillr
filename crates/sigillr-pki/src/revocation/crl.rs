//! CRLs (RFC 5280 §5): verification, and the parsed serial set the checker looks a certificate
//! up in.

use std::collections::HashMap;

use const_oid::db::rfc5280::{
    ID_CE_AUTHORITY_KEY_IDENTIFIER, ID_CE_CRL_NUMBER, ID_CE_CRL_REASONS, ID_CE_DELTA_CRL_INDICATOR,
    ID_CE_ISSUING_DISTRIBUTION_POINT,
};
use der::{Decode, Encode};
use time::OffsetDateTime;
use x509_cert::crl::CertificateList;
use x509_cert::ext::Extension;
use x509_cert::ext::pkix::crl::dp::IssuingDistributionPoint;

use super::ocsp::Freshness;
use super::{CrlReason, Issuer, NoAnswer, to_offset};
use crate::crypto;

/// One revoked entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevokedEntry {
    /// The revocationDate.
    pub revoked_at: OffsetDateTime,
    /// The reasonCode, when present.
    pub reason: Option<CrlReason>,
}

/// A verified full CRL of one issuer, as a serial set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedCrl {
    revoked: HashMap<Vec<u8>, RevokedEntry>,
    /// The CRL's thisUpdate.
    pub this_update: OffsetDateTime,
    /// The CRL's nextUpdate (a CRL without one gives no answer).
    pub next_update: OffsetDateTime,
    weight: u32,
}

impl ParsedCrl {
    /// The entry for `serial`, `None` when it is not listed (not revoked).
    pub fn lookup(&self, serial: &[u8]) -> Option<&RevokedEntry> {
        self.revoked.get(serial)
    }

    /// The bytes the cache charges for it: roughly the serials and entries held.
    pub fn weight(&self) -> u32 {
        self.weight
    }
}

/// Verifies a DER CRL against `issuer` and parses it.
///
/// Accepted only if its issuer is the certificate's issuer and the signature verifies with the
/// issuer's key; it is not a delta CRL; an IssuingDistributionPoint sets none of indirectCRL,
/// onlySomeReasons, onlyContainsCACerts or onlyContainsAttributeCerts; it carries no other
/// critical extension; and `thisUpdate ≤ now + skew` and `nextUpdate > now`.
pub fn verify(der: &[u8], issuer: &Issuer, fresh: Freshness) -> Result<ParsedCrl, NoAnswer> {
    let crl = CertificateList::from_der(der).map_err(|_| NoAnswer::Malformed)?;
    let tbs = &crl.tbs_cert_list;
    let crl_issuer = tbs.issuer.to_der().map_err(|_| NoAnswer::Malformed)?;
    if crl_issuer != issuer.subject_der {
        return Err(NoAnswer::NotCovered);
    }
    let tbs_der = tbs.to_der().map_err(|_| NoAnswer::Malformed)?;
    let alg = crl
        .signature_algorithm
        .to_der()
        .map_err(|_| NoAnswer::Malformed)?;
    let sig = crl.signature.as_bytes().ok_or(NoAnswer::Malformed)?;
    crypto::verify_signature(&issuer.spki_der, &alg, &tbs_der, sig)
        .map_err(|_| NoAnswer::BadSignature)?;

    for ext in tbs.crl_extensions.as_deref().unwrap_or_default() {
        check_crl_extension(ext)?;
    }

    let this_update = to_offset(tbs.this_update.to_unix_duration())?;
    let Some(next) = tbs.next_update else {
        return Err(NoAnswer::Stale);
    };
    let next_update = to_offset(next.to_unix_duration())?;
    if !fresh.admits(this_update, Some(next_update)) {
        return Err(NoAnswer::Stale);
    }

    let entries = tbs.revoked_certificates.as_deref().unwrap_or_default();
    let mut revoked = HashMap::with_capacity(entries.len());
    let mut weight: usize = 64;
    for e in entries {
        let mut reason = None;
        for ext in e.crl_entry_extensions.as_deref().unwrap_or_default() {
            if ext.extn_id == ID_CE_CRL_REASONS {
                let r = x509_cert::ext::pkix::CrlReason::from_der(ext.extn_value.as_bytes())
                    .map_err(|_| NoAnswer::Malformed)?;
                reason = Some(CrlReason::from(r));
            } else if ext.critical {
                // certificateIssuer, for one: an indirect CRL's entry.
                return Err(NoAnswer::NotCovered);
            }
        }
        let serial = e.serial_number.as_bytes().to_vec();
        weight += serial.len() + 48;
        revoked.insert(
            serial,
            RevokedEntry {
                revoked_at: to_offset(e.revocation_date.to_unix_duration())?,
                reason,
            },
        );
    }
    Ok(ParsedCrl {
        revoked,
        this_update,
        next_update,
        weight: u32::try_from(weight).unwrap_or(u32::MAX),
    })
}

/// A serial set built directly, never from a CA: for benchmarks (`benches/revocation.rs`) and
/// tests. The weight follows [`verify`]'s.
#[cfg(any(test, feature = "test-support"))]
impl ParsedCrl {
    /// The parsed CRL listing `entries`, valid from `this_update` to `next_update`.
    pub fn from_entries(
        entries: impl IntoIterator<Item = (Vec<u8>, RevokedEntry)>,
        this_update: OffsetDateTime,
        next_update: OffsetDateTime,
    ) -> ParsedCrl {
        let mut weight: usize = 64;
        let revoked: HashMap<Vec<u8>, RevokedEntry> = entries
            .into_iter()
            .inspect(|(serial, _)| weight += serial.len() + 48)
            .collect();
        ParsedCrl {
            revoked,
            this_update,
            next_update,
            weight: u32::try_from(weight).unwrap_or(u32::MAX),
        }
    }
}

fn check_crl_extension(ext: &Extension) -> Result<(), NoAnswer> {
    if ext.extn_id == ID_CE_DELTA_CRL_INDICATOR {
        return Err(NoAnswer::NotCovered);
    }
    if ext.extn_id == ID_CE_ISSUING_DISTRIBUTION_POINT {
        let idp = IssuingDistributionPoint::from_der(ext.extn_value.as_bytes())
            .map_err(|_| NoAnswer::Malformed)?;
        if idp.indirect_crl
            || idp.only_some_reasons.is_some()
            || idp.only_contains_ca_certs
            || idp.only_contains_attribute_certs
        {
            return Err(NoAnswer::NotCovered);
        }
        return Ok(());
    }
    let known = ext.extn_id == ID_CE_CRL_NUMBER || ext.extn_id == ID_CE_AUTHORITY_KEY_IDENTIFIER;
    if ext.critical && !known {
        return Err(NoAnswer::NotCovered);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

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
    fn full_crl_lists_ca_revoked_with_its_reason() {
        let crl = verify(&fixture_bytes("int.crl"), &int_issuer(), fresh()).unwrap();
        let e = crl.lookup(&serial_of("ca_revoked")).expect("listed");
        assert_eq!(e.reason, Some(CrlReason::KeyCompromise));
        assert_eq!(e.revoked_at, time::macros::datetime!(2026-06-01 00:00 UTC));
        assert!(crl.lookup(&serial_of("ca_good")).is_none());
        assert!(crl.lookup(&serial_of("ca_unknown")).is_none());
        assert!(crl.weight() > 64);
    }

    #[test]
    fn delta_crl_refused() {
        assert_eq!(
            verify(&fixture_bytes("int_delta.crl"), &int_issuer(), fresh()),
            Err(NoAnswer::NotCovered)
        );
    }

    #[test]
    fn indirect_crl_refused() {
        assert_eq!(
            verify(&fixture_bytes("int_indirect.crl"), &int_issuer(), fresh()),
            Err(NoAnswer::NotCovered)
        );
    }

    #[test]
    fn stale_crl_gives_no_answer() {
        assert_eq!(
            verify(&fixture_bytes("int_stale.crl"), &int_issuer(), fresh()),
            Err(NoAnswer::Stale)
        );
    }

    #[test]
    fn crl_of_another_issuer_or_bad_signature_refused() {
        let mut der = fixture_bytes("int.crl");
        let last = der.len() - 1;
        der[last] ^= 0x01;
        assert!(matches!(
            verify(&der, &int_issuer(), fresh()),
            Err(NoAnswer::BadSignature | NoAnswer::Malformed)
        ));
        let root = Issuer::parse(&crate::revocation::tests::cert_der_of("root")).unwrap();
        assert_eq!(
            verify(&fixture_bytes("int.crl"), &root, fresh()),
            Err(NoAnswer::NotCovered)
        );
    }
}
