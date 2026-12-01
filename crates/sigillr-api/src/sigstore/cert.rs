//! A Sigstore (Fulcio) signing certificate, read: its validity, its OIDC issuer extension and its
//! `username` SANs. Nothing here checks a signature; [`super::chain`] does.

use const_oid::ObjectIdentifier;
use const_oid::db::rfc5280::{
    ID_CE_BASIC_CONSTRAINTS, ID_CE_EXT_KEY_USAGE, ID_CE_KEY_USAGE, ID_CE_SUBJECT_ALT_NAME,
    ID_KP_CODE_SIGNING,
};
use time::OffsetDateTime;
use x509_cert::Certificate;
use x509_cert::der::Decode as _;
use x509_cert::der::asn1::Utf8StringRef;
use x509_cert::ext::pkix::name::GeneralName;
use x509_cert::ext::pkix::{BasicConstraints, ExtendedKeyUsage, KeyUsage, SubjectAltName};

use super::ResolveError;

/// Fulcio's otherName SAN type for the `username` issuer type (`<user_id>!<subject domain>`).
pub const OID_FULCIO_USERNAME: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.3.6.1.4.1.57264.1.7");
/// Fulcio's OIDC issuer extension (a DER UTF8String).
pub const OID_FULCIO_ISSUER_V2: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.3.6.1.4.1.57264.1.8");
/// Fulcio's deprecated OIDC issuer extension (the issuer's raw UTF-8 bytes).
pub const OID_FULCIO_ISSUER_V1: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.3.6.1.4.1.57264.1.1");

/// A signing certificate as the resolver needs it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FulcioCert {
    /// The certificate, DER.
    pub der: Vec<u8>,
    /// Its `notBefore`: the instant the chain is judged at.
    pub not_before: OffsetDateTime,
    /// Its `notAfter`.
    pub not_after: OffsetDateTime,
    /// The OIDC issuer Fulcio wrote into it.
    pub oidc_issuer: String,
    /// Every `username` otherName SAN, in order.
    pub usernames: Vec<String>,
}

/// Reads one PEM certificate as a Fulcio code-signing leaf.
///
/// Exactly one `CERTIFICATE` block of valid DER with nothing after it, else
/// [`ResolveError::Malformed`]. Not a CA, `keyUsage` with `digitalSignature`, and an EKU holding
/// id-kp-codeSigning, else [`ResolveError::NotCodeSigning`]. The issuer comes from
/// `1.3.6.1.4.1.57264.1.8`, else the deprecated `1.3.6.1.4.1.57264.1.1`, else `Malformed`. Other
/// SAN kinds (URI, email) are ignored: the issuer type sigillr configures is `username`.
pub fn parse_leaf(pem: &str) -> Result<FulcioCert, ResolveError> {
    if pem.matches("-----BEGIN ").count() != 1 {
        return Err(ResolveError::Malformed);
    }
    let (label, der) =
        pem_rfc7468::decode_vec(pem.trim().as_bytes()).map_err(|_| ResolveError::Malformed)?;
    if label != "CERTIFICATE" {
        return Err(ResolveError::Malformed);
    }
    let cert = Certificate::from_der(&der).map_err(|_| ResolveError::Malformed)?;
    let tbs = &cert.tbs_certificate;
    let not_before = to_time(tbs.validity.not_before)?;
    let not_after = to_time(tbs.validity.not_after)?;

    let mut is_ca = false;
    let mut digital_signature = false;
    let mut code_signing = false;
    let mut issuer_v2 = None;
    let mut issuer_v1 = None;
    let mut usernames = Vec::new();
    for ext in tbs.extensions.iter().flatten() {
        let value = ext.extn_value.as_bytes();
        match ext.extn_id {
            ID_CE_BASIC_CONSTRAINTS => {
                let bc = BasicConstraints::from_der(value).map_err(|_| ResolveError::Malformed)?;
                is_ca = bc.ca;
            }
            ID_CE_KEY_USAGE => {
                let ku = KeyUsage::from_der(value).map_err(|_| ResolveError::Malformed)?;
                digital_signature = ku.digital_signature();
            }
            ID_CE_EXT_KEY_USAGE => {
                let eku = ExtendedKeyUsage::from_der(value).map_err(|_| ResolveError::Malformed)?;
                code_signing = eku.0.contains(&ID_KP_CODE_SIGNING);
            }
            ID_CE_SUBJECT_ALT_NAME => {
                let san = SubjectAltName::from_der(value).map_err(|_| ResolveError::Malformed)?;
                for name in san.0 {
                    if let GeneralName::OtherName(other) = name
                        && other.type_id == OID_FULCIO_USERNAME
                    {
                        let s: Utf8StringRef<'_> = other
                            .value
                            .decode_as()
                            .map_err(|_| ResolveError::Malformed)?;
                        usernames.push(s.as_str().to_owned());
                    }
                }
            }
            OID_FULCIO_ISSUER_V2 => {
                let s = Utf8StringRef::from_der(value).map_err(|_| ResolveError::Malformed)?;
                issuer_v2 = Some(s.as_str().to_owned());
            }
            OID_FULCIO_ISSUER_V1 => {
                let s = std::str::from_utf8(value).map_err(|_| ResolveError::Malformed)?;
                issuer_v1 = Some(s.to_owned());
            }
            _ => {}
        }
    }
    if is_ca || !digital_signature || !code_signing {
        return Err(ResolveError::NotCodeSigning);
    }
    let oidc_issuer = issuer_v2.or(issuer_v1).ok_or(ResolveError::Malformed)?;
    Ok(FulcioCert {
        der,
        not_before,
        not_after,
        oidc_issuer,
        usernames,
    })
}

fn to_time(t: x509_cert::time::Time) -> Result<OffsetDateTime, ResolveError> {
    let secs =
        i64::try_from(t.to_unix_duration().as_secs()).map_err(|_| ResolveError::Malformed)?;
    OffsetDateTime::from_unix_timestamp(secs).map_err(|_| ResolveError::Malformed)
}
