//! RFC 3161 time-stamp tokens (FTR-036 R-8): a token's time is accepted only when its message
//! imprint is the subject's digest, its signer chains to one of the verifier's TSA roots at the
//! token's time with the time-stamping extended key usage alone, and its CMS signature over the
//! signed attributes verifies. The time is widened by the token's stated accuracy.

use cms::cert::CertificateChoices;
use cms::content_info::ContentInfo;
use cms::signed_data::{SignedData, SignerIdentifier, SignerInfo};
use der::asn1::{Any, ObjectIdentifier, OctetString};
use der::{Decode, Encode, Tagged};
use rustls_pki_types::{CertificateDer, UnixTime};
use sha2::{Digest, Sha256, Sha384, Sha512};
use time::{Duration, OffsetDateTime};
use x509_cert::Certificate;
use x509_tsp::{Accuracy, MessageImprint, TimeStampResp};

use super::{TimeAnchors, TimeError};

/// The largest token accepted, in bytes.
pub(crate) const TOKEN_MAX: usize = 16 * 1024;

const ID_SIGNED_DATA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.7.2");
const ID_CT_TST_INFO: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.16.1.4");
const ID_CONTENT_TYPE: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.3");
const ID_MESSAGE_DIGEST: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.4");
const ID_SIGNING_CERT_V2: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.16.2.47");
const ID_SHA256: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.1");
const ID_SHA384: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.2");
const ID_SHA512: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.3");
const ID_CE_EXT_KEY_USAGE: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.37");
const ID_KP_TIME_STAMPING: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.3.8");
/// `id-kp-timeStamping`, DER value, for webpki.
const EKU_TIME_STAMPING: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x08];

/// A supported digest.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Hash {
    Sha256,
    Sha384,
    Sha512,
}

impl Hash {
    pub(crate) fn of_oid(oid: &ObjectIdentifier) -> Result<Hash, TimeError> {
        match *oid {
            ID_SHA256 => Ok(Hash::Sha256),
            ID_SHA384 => Ok(Hash::Sha384),
            ID_SHA512 => Ok(Hash::Sha512),
            _ => Err(TimeError::UnsupportedHash),
        }
    }

    pub(crate) fn digest(self, bytes: &[u8]) -> Vec<u8> {
        match self {
            Hash::Sha256 => Sha256::digest(bytes).to_vec(),
            Hash::Sha384 => Sha384::digest(bytes).to_vec(),
            Hash::Sha512 => Sha512::digest(bytes).to_vec(),
        }
    }
}

/// A verified token: its interval and the TSA that signed it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Verified {
    pub(crate) earliest: OffsetDateTime,
    pub(crate) latest: OffsetDateTime,
    /// The signer certificate's subject.
    pub(crate) tsa: String,
}

/// The token's `ContentInfo`: from a DER `TimeStampResp` whose status is granted, or a bare
/// `TimeStampToken`.
fn content_info(token: &[u8]) -> Result<ContentInfo, TimeError> {
    if token.starts_with(b"-----BEGIN") {
        return Err(TimeError::Malformed("PEM is not accepted: DER only"));
    }
    if let Ok(resp) = TimeStampResp::from_der(token) {
        if resp.status.status as u8 > 1 {
            return Err(TimeError::Malformed(
                "the time-stamp response was not granted",
            ));
        }
        return resp.time_stamp_token.ok_or(TimeError::Malformed(
            "the time-stamp response holds no token",
        ));
    }
    ContentInfo::from_der(token).map_err(|_| TimeError::Malformed("not a time-stamp token"))
}

/// The signer certificate the signer info names, and every other certificate of the token.
fn signer_cert(sd: &SignedData, si: &SignerInfo) -> Result<(Certificate, Vec<Vec<u8>>), TimeError> {
    let certs: Vec<&Certificate> = sd
        .certificates
        .iter()
        .flat_map(|s| s.0.iter())
        .filter_map(|c| match c {
            CertificateChoices::Certificate(c) => Some(c),
            CertificateChoices::Other(_) => None,
        })
        .collect();
    let is_signer = |c: &Certificate| match &si.sid {
        SignerIdentifier::IssuerAndSerialNumber(ias) => {
            c.tbs_certificate.issuer == ias.issuer
                && c.tbs_certificate.serial_number == ias.serial_number
        }
        SignerIdentifier::SubjectKeyIdentifier(ski) => c
            .tbs_certificate
            .extensions
            .iter()
            .flatten()
            .filter(|e| e.extn_id == ObjectIdentifier::new_unwrap("2.5.29.14"))
            .any(|e| {
                x509_cert::ext::pkix::SubjectKeyIdentifier::from_der(e.extn_value.as_bytes())
                    .is_ok_and(|k| k == *ski)
            }),
    };
    let signer = certs
        .iter()
        .find(|c| is_signer(c))
        .ok_or(TimeError::Malformed(
            "the token carries no signer certificate",
        ))?;
    let others = certs
        .iter()
        .filter(|c| !is_signer(c))
        .filter_map(|c| c.to_der().ok())
        .collect();
    Ok(((*signer).clone(), others))
}

/// The single value of the signed attribute `oid`.
fn attr<'a>(si: &'a SignerInfo, oid: &ObjectIdentifier) -> Option<&'a Any> {
    si.signed_attrs
        .as_ref()?
        .iter()
        .find(|a| a.oid == *oid)
        .and_then(|a| a.values.get(0))
}

/// The certificate's extended key usages are exactly id-kp-timeStamping.
fn time_stamping_only(cert: &Certificate) -> bool {
    let eku = cert
        .tbs_certificate
        .extensions
        .iter()
        .flatten()
        .find(|e| e.extn_id == ID_CE_EXT_KEY_USAGE);
    eku.and_then(|e| x509_cert::ext::pkix::ExtendedKeyUsage::from_der(e.extn_value.as_bytes()).ok())
        .is_some_and(|k| k.0 == [ID_KP_TIME_STAMPING])
}

/// When the signingCertificateV2 attribute is present, its first certificate hash must be the
/// signer certificate's (SHA-256 by default).
fn signing_cert_v2_matches(value: &Any, cert_der: &[u8]) -> bool {
    let Ok(outer) = value.decode_as::<Vec<Any>>() else {
        return false;
    };
    let Some(Ok(certs)) = outer.first().map(|c| c.decode_as::<Vec<Any>>()) else {
        return false;
    };
    let Some(Ok(first)) = certs.first().map(|c| c.decode_as::<Vec<Any>>()) else {
        return false;
    };
    let (hash, cert_hash) = match first.as_slice() {
        [h, rest @ ..] if h.tag() == der::Tag::Sequence => {
            let Ok(alg) = h.decode_as::<x509_cert::spki::AlgorithmIdentifierOwned>() else {
                return false;
            };
            let Ok(hash) = Hash::of_oid(&alg.oid) else {
                return false;
            };
            (hash, rest.first())
        }
        [h, ..] => (Hash::Sha256, Some(h)),
        [] => return false,
    };
    cert_hash
        .and_then(|h| h.decode_as::<OctetString>().ok())
        .is_some_and(|h| h.as_bytes() == hash.digest(cert_der).as_slice())
}

/// The parts of a TSTInfo the check reads. Read by hand rather than with `x509_tsp::TstInfo`,
/// whose GeneralizedTime takes whole seconds only: a genTime with a fraction of a second is
/// accepted and kept at full precision (decided 2026-12-03).
struct Tst {
    message_imprint: MessageImprint,
    gen_time: OffsetDateTime,
    accuracy: Option<Accuracy>,
}

/// `TSTInfo ::= SEQUENCE { version, policy, messageImprint, serialNumber, genTime, accuracy
/// OPTIONAL, ... }`.
fn tst_info(der: &[u8]) -> Result<Tst, TimeError> {
    let bad = TimeError::Malformed("the TSTInfo does not parse");
    let items = Vec::<Any>::from_der(der).map_err(|_| bad.clone())?;
    if items.len() < 5
        || items[0].tag() != der::Tag::Integer
        || items[1].tag() != der::Tag::ObjectIdentifier
        || items[3].tag() != der::Tag::Integer
        || items[4].tag() != der::Tag::GeneralizedTime
    {
        return Err(bad);
    }
    let message_imprint = items[2]
        .decode_as::<MessageImprint>()
        .map_err(|_| bad.clone())?;
    let gen_time = generalized_time(items[4].value())?;
    let accuracy = match items.get(5) {
        Some(a) if a.tag() == der::Tag::Sequence => {
            Some(a.decode_as::<Accuracy>().map_err(|_| bad.clone())?)
        }
        _ => None,
    };
    Ok(Tst {
        message_imprint,
        gen_time,
        accuracy,
    })
}

/// A DER GeneralizedTime as RFC 3161 allows it: `YYYYMMDDHHMMSS[.f*]Z`, the fraction (when
/// present) one or more digits with no trailing zero, at most nine.
pub(crate) fn generalized_time(v: &[u8]) -> Result<OffsetDateTime, TimeError> {
    let bad = TimeError::Malformed("the genTime is not a DER GeneralizedTime");
    let s = std::str::from_utf8(v).map_err(|_| bad.clone())?;
    let body = s.strip_suffix('Z').ok_or(bad.clone())?;
    let (whole, frac) = match body.split_once('.') {
        Some((w, f)) => (w, Some(f)),
        None => (body, None),
    };
    if whole.len() != 14 || !whole.bytes().all(|b| b.is_ascii_digit()) {
        return Err(bad);
    }
    let n = |r: std::ops::Range<usize>| whole[r].parse::<u32>().map_err(|_| bad.clone());
    let month = time::Month::try_from(u8::try_from(n(4..6)?).map_err(|_| bad.clone())?)
        .map_err(|_| bad.clone())?;
    let date = time::Date::from_calendar_date(
        i32::try_from(n(0..4)?).map_err(|_| bad.clone())?,
        month,
        u8::try_from(n(6..8)?).map_err(|_| bad.clone())?,
    )
    .map_err(|_| bad.clone())?;
    let nanos = match frac {
        None => 0,
        Some(f) => {
            if f.is_empty()
                || f.len() > 9
                || f.ends_with('0')
                || !f.bytes().all(|b| b.is_ascii_digit())
            {
                return Err(TimeError::Malformed(
                    "the genTime's fraction of a second is malformed",
                ));
            }
            format!("{f:0<9}").parse::<u32>().map_err(|_| bad.clone())?
        }
    };
    let t = time::Time::from_hms_nano(
        u8::try_from(n(8..10)?).map_err(|_| bad.clone())?,
        u8::try_from(n(10..12)?).map_err(|_| bad.clone())?,
        u8::try_from(n(12..14)?).map_err(|_| bad.clone())?,
        nanos,
    )
    .map_err(|_| bad.clone())?;
    Ok(time::PrimitiveDateTime::new(date, t).assume_utc())
}

/// The accuracy as a duration.
fn accuracy(tst: &Tst) -> Duration {
    tst.accuracy.as_ref().map_or(Duration::ZERO, |a| {
        Duration::seconds(i64::try_from(a.seconds.unwrap_or(0)).unwrap_or(i64::MAX / 2))
            + Duration::milliseconds(i64::from(a.millis.unwrap_or(0).max(0)))
            + Duration::microseconds(i64::from(a.micros.unwrap_or(0).max(0)))
    })
}

/// Verifies `token` over `subject` against `anchors` (decision 6).
pub(crate) fn verify(
    token: &[u8],
    subject: &[u8],
    anchors: &TimeAnchors,
) -> Result<Verified, TimeError> {
    if token.len() > TOKEN_MAX {
        return Err(TimeError::TooLarge {
            what: "RFC 3161 token",
            max: TOKEN_MAX,
        });
    }
    if anchors.tsa_roots.is_empty() {
        return Err(TimeError::NoTsaConfigured);
    }
    let ci = content_info(token)?;
    if ci.content_type != ID_SIGNED_DATA {
        return Err(TimeError::Malformed("the token is not signed data"));
    }
    let sd: SignedData = ci
        .content
        .decode_as()
        .map_err(|_| TimeError::Malformed("the signed data does not parse"))?;
    if sd.encap_content_info.econtent_type != ID_CT_TST_INFO {
        return Err(TimeError::Malformed("the token does not hold a TSTInfo"));
    }
    let econtent = sd
        .encap_content_info
        .econtent
        .as_ref()
        .ok_or(TimeError::Malformed("the token holds no TSTInfo"))?;
    let tst_der = econtent
        .decode_as::<OctetString>()
        .map_err(|_| TimeError::Malformed("the TSTInfo is not an octet string"))?;
    let tst = tst_info(tst_der.as_bytes())?;

    // The imprint is the subject's digest.
    let imprint_hash = Hash::of_oid(&tst.message_imprint.hash_algorithm.oid)?;
    if tst.message_imprint.hashed_message.as_bytes() != imprint_hash.digest(subject).as_slice() {
        return Err(TimeError::ImprintMismatch);
    }

    let si = sd
        .signer_infos
        .0
        .get(0)
        .ok_or(TimeError::Malformed("the token has no signer"))?;
    let (cert, others) = signer_cert(&sd, si)?;
    let cert_der = cert
        .to_der()
        .map_err(|_| TimeError::Malformed("the signer certificate does not encode"))?;

    // The signer chains to a configured root at genTime, for time-stamping alone.
    let generated = std::time::Duration::from_nanos(
        u64::try_from((tst.gen_time - OffsetDateTime::UNIX_EPOCH).whole_nanoseconds())
            .map_err(|_| TimeError::Malformed("the genTime is before 1970"))?,
    );
    if !time_stamping_only(&cert) {
        return Err(TimeError::NotTimestamping);
    }
    let ee_der = CertificateDer::from(cert_der.as_slice());
    let ee = webpki::EndEntityCert::try_from(&ee_der)
        .map_err(|_| TimeError::Malformed("the signer certificate does not parse"))?;
    let intermediates: Vec<CertificateDer<'_>> = others
        .iter()
        .map(|d| CertificateDer::from(d.as_slice()))
        .collect();
    let algs = rustls_graviola::default_provider()
        .signature_verification_algorithms
        .all;
    #[allow(
        deprecated,
        reason = "webpki 0.103 still returns the older variant on some paths"
    )]
    ee.verify_for_usage(
        algs,
        &anchors.tsa_roots,
        &intermediates,
        UnixTime::since_unix_epoch(generated),
        webpki::KeyUsage::required(EKU_TIME_STAMPING),
        None,
        None,
    )
    .map_err(|e| match e {
        webpki::Error::RequiredEkuNotFound | webpki::Error::RequiredEkuNotFoundContext(_) => {
            TimeError::NotTimestamping
        }
        _ => TimeError::UnknownTsa,
    })?;

    // The signed attributes bind the TSTInfo, and the signature over them verifies.
    let digest = Hash::of_oid(&si.digest_alg.oid)?;
    let content_type = attr(si, &ID_CONTENT_TYPE)
        .and_then(|v| v.decode_as::<ObjectIdentifier>().ok())
        .ok_or(TimeError::BadSignature)?;
    if content_type != ID_CT_TST_INFO {
        return Err(TimeError::BadSignature);
    }
    let md = attr(si, &ID_MESSAGE_DIGEST)
        .and_then(|v| v.decode_as::<OctetString>().ok())
        .ok_or(TimeError::BadSignature)?;
    if md.as_bytes() != digest.digest(tst_der.as_bytes()).as_slice() {
        return Err(TimeError::BadSignature);
    }
    if let Some(v) = attr(si, &ID_SIGNING_CERT_V2)
        && !signing_cert_v2_matches(v, &cert_der)
    {
        return Err(TimeError::BadSignature);
    }
    let signed = si
        .signed_attrs
        .as_ref()
        .ok_or(TimeError::BadSignature)?
        .to_der()
        .map_err(|_| TimeError::BadSignature)?;
    let sig = si.signature.as_bytes();
    if !algs
        .iter()
        .any(|alg| ee.verify_signature(*alg, &signed, sig).is_ok())
    {
        return Err(TimeError::BadSignature);
    }

    let at = tst.gen_time;
    let acc = accuracy(&tst);
    Ok(Verified {
        earliest: at - acc,
        latest: at + acc,
        tsa: cert.tbs_certificate.subject.to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Decided 2026-12-03: a genTime with a fraction of a second is accepted at full precision;
    /// a malformed fraction is refused.
    #[test]
    fn gen_time_fraction_is_kept_and_malformed_fraction_refused() {
        let t = generalized_time(b"20261203101500.123Z").expect("a fraction");
        assert_eq!(t.unix_timestamp(), 1_796_292_900);
        assert_eq!(t.nanosecond(), 123_000_000);
        let t = generalized_time(b"20261203101500.000000001Z").expect("nanoseconds");
        assert_eq!(t.nanosecond(), 1);
        assert_eq!(
            generalized_time(b"20261203101500Z")
                .expect("whole")
                .nanosecond(),
            0
        );
        for bad in [
            &b"20261203101500.Z"[..],
            b"20261203101500.120Z",
            b"20261203101500,5Z",
            b"20261203101500.1aZ",
            b"20261203101500.1234567891Z",
            b"20261203101500.5",
            b"20261303101500Z",
        ] {
            assert!(
                generalized_time(bad).is_err(),
                "{}",
                String::from_utf8_lossy(bad)
            );
        }
    }
}
