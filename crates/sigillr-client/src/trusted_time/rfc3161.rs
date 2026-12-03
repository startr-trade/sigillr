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
use x509_tsp::{TimeStampResp, TstInfo};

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

/// The accuracy as a duration.
fn accuracy(tst: &TstInfo) -> Duration {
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
    let tst = TstInfo::from_der(tst_der.as_bytes())
        .map_err(|_| TimeError::Malformed("the TSTInfo does not parse"))?;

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
    let generated = tst.gen_time.to_unix_duration();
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

    let at = OffsetDateTime::UNIX_EPOCH + generated;
    let acc = accuracy(&tst);
    Ok(Verified {
        earliest: at - acc,
        latest: at + acc,
        tsa: cert.tbs_certificate.subject.to_string(),
    })
}
