//! Reading and writing the registry's files: YAML records, timestamps and PEM public keys.

use serde::Serialize;
use serde::de::DeserializeOwned;
use time::format_description::well_known::Rfc3339;
use time::{OffsetDateTime, UtcOffset};

/// A record with a `format:` line, such as `sigillr.identity/v1`.
pub trait Versioned {
    /// `<name>/v<major>`; adding a field is a minor change and never bumps the major.
    const FORMAT: &'static str;
}

/// Why a file could not be read.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum FormatError {
    /// Not valid YAML, or a field has the wrong shape.
    #[error("malformed record: {0}")]
    Yaml(String),
    /// The file has no `format:` line.
    #[error("record has no `format:` line")]
    MissingFormat,
    /// The file is another kind of record.
    #[error("record is `{found}`, expected `{expected}`")]
    WrongKind {
        /// The format this reader expected.
        expected: &'static str,
        /// The format the file declares.
        found: String,
    },
    /// The file's major version is not one this reader knows.
    #[error("unknown format version `{0}`")]
    UnknownVersion(String),
    /// A timestamp is not RFC 3339.
    #[error("bad timestamp: {0}")]
    Time(String),
    /// A PEM block is malformed or has the wrong label.
    #[error("bad PEM: {0}")]
    Pem(String),
}

/// Serialises a record: UTF-8, LF line endings, a trailing newline, fields in struct order, so
/// the same value always gives the same bytes.
pub fn to_yaml<T: Serialize>(v: &T) -> Vec<u8> {
    let s = serde_yaml_ng::to_string(v).expect("registry records always serialise");
    let s = s.strip_prefix("---\n").unwrap_or(&s);
    let mut out = s.replace("\r\n", "\n").into_bytes();
    if out.last() != Some(&b'\n') {
        out.push(b'\n');
    }
    out
}

/// Splits `name/vN[.M]` into the name and the major version.
fn split_format(f: &str) -> Option<(&str, &str)> {
    let (name, ver) = f.rsplit_once("/v")?;
    let major = ver.split('.').next()?;
    if major.is_empty() || !major.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some((name, major))
}

/// Reads a record, refusing another kind of record or an unknown major version. Unknown fields
/// are ignored.
pub fn from_yaml<T: DeserializeOwned + Versioned>(b: &[u8]) -> Result<T, FormatError> {
    let value: serde_yaml_ng::Value =
        serde_yaml_ng::from_slice(b).map_err(|e| FormatError::Yaml(e.to_string()))?;
    let found = value
        .get("format")
        .and_then(serde_yaml_ng::Value::as_str)
        .ok_or(FormatError::MissingFormat)?;
    let (want_name, want_major) = split_format(T::FORMAT).expect("FORMAT is <name>/v<major>");
    match split_format(found) {
        Some((name, _)) if name != want_name => {
            return Err(FormatError::WrongKind {
                expected: T::FORMAT,
                found: found.to_owned(),
            });
        }
        Some((_, major)) if major == want_major => {}
        _ => return Err(FormatError::UnknownVersion(found.to_owned())),
    }
    serde_yaml_ng::from_value(value).map_err(|e| FormatError::Yaml(e.to_string()))
}

/// RFC 3339 in UTC, `Z` suffix: `2026-11-22T10:00:00Z`.
pub fn rfc3339(t: OffsetDateTime) -> Result<String, FormatError> {
    t.to_offset(UtcOffset::UTC)
        .format(&Rfc3339)
        .map_err(|e| FormatError::Time(e.to_string()))
}

/// Parses RFC 3339 and converts it to UTC.
pub fn parse_rfc3339(s: &str) -> Result<OffsetDateTime, FormatError> {
    OffsetDateTime::parse(s, &Rfc3339)
        .map(|t| t.to_offset(UtcOffset::UTC))
        .map_err(|e| FormatError::Time(e.to_string()))
}

/// A SubjectPublicKeyInfo as a `PUBLIC KEY` PEM block, LF line endings.
pub fn spki_to_pem(der: &[u8]) -> String {
    pem_rfc7468::encode_string("PUBLIC KEY", pem_rfc7468::LineEnding::LF, der)
        .expect("a DER buffer always encodes")
}

/// The DER of a `PUBLIC KEY` PEM block.
pub fn spki_from_pem(pem: &str) -> Result<Vec<u8>, FormatError> {
    let (label, der) =
        pem_rfc7468::decode_vec(pem.as_bytes()).map_err(|e| FormatError::Pem(e.to_string()))?;
    if label != "PUBLIC KEY" {
        return Err(FormatError::Pem(format!(
            "label is `{label}`, expected `PUBLIC KEY`"
        )));
    }
    Ok(der)
}
