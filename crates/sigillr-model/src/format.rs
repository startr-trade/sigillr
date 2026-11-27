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
    let s = serde_saphyr::to_string(v).expect("registry records always serialise");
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
    /// Only the `format:` line; every other field is ignored on this first pass.
    #[derive(serde::Deserialize)]
    struct Header {
        #[serde(default)]
        format: Option<String>,
    }
    let header: Header =
        serde_saphyr::from_slice(b).map_err(|e| FormatError::Yaml(e.to_string()))?;
    let found = header.format.ok_or(FormatError::MissingFormat)?;
    let (want_name, want_major) = split_format(T::FORMAT).expect("FORMAT is <name>/v<major>");
    match split_format(&found) {
        Some((name, _)) if name != want_name => {
            return Err(FormatError::WrongKind {
                expected: T::FORMAT,
                found,
            });
        }
        Some((_, major)) if major == want_major => {}
        _ => return Err(FormatError::UnknownVersion(found)),
    }
    serde_saphyr::from_slice(b).map_err(|e| FormatError::Yaml(e.to_string()))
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

/// A YAML value inside an op's `detail`: the store treats it as opaque and re-emits it as read.
#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    /// `null`
    Null,
    /// `true` / `false`
    Bool(bool),
    /// A negative integer.
    Int(i64),
    /// A non-negative integer.
    UInt(u64),
    /// A floating-point number.
    Float(f64),
    /// A string.
    String(String),
    /// A sequence.
    Seq(Vec<Value>),
    /// A mapping.
    Map(Mapping),
}

impl From<&str> for Value {
    fn from(s: &str) -> Self {
        Value::String(s.to_owned())
    }
}

impl From<String> for Value {
    fn from(s: String) -> Self {
        Value::String(s)
    }
}

impl From<bool> for Value {
    fn from(b: bool) -> Self {
        Value::Bool(b)
    }
}

impl From<u32> for Value {
    fn from(n: u32) -> Self {
        Value::UInt(u64::from(n))
    }
}

impl From<u64> for Value {
    fn from(n: u64) -> Self {
        Value::UInt(n)
    }
}

impl From<i64> for Value {
    fn from(n: i64) -> Self {
        if n >= 0 {
            Value::UInt(n as u64)
        } else {
            Value::Int(n)
        }
    }
}

impl From<Mapping> for Value {
    fn from(m: Mapping) -> Self {
        Value::Map(m)
    }
}

impl Value {
    /// The string, if this is one.
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Value::String(s) => Some(s),
            _ => None,
        }
    }

    /// The number, if this is a non-negative integer.
    pub fn as_u64(&self) -> Option<u64> {
        match self {
            Value::UInt(n) => Some(*n),
            _ => None,
        }
    }
}

impl Serialize for Value {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self {
            Value::Null => s.serialize_unit(),
            Value::Bool(b) => s.serialize_bool(*b),
            Value::Int(n) => s.serialize_i64(*n),
            Value::UInt(n) => s.serialize_u64(*n),
            Value::Float(f) => s.serialize_f64(*f),
            Value::String(v) => s.serialize_str(v),
            Value::Seq(v) => v.serialize(s),
            Value::Map(m) => m.serialize(s),
        }
    }
}

struct ValueVisitor;

impl<'de> serde::de::Visitor<'de> for ValueVisitor {
    type Value = Value;

    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a YAML value")
    }

    fn visit_bool<E: serde::de::Error>(self, v: bool) -> Result<Value, E> {
        Ok(Value::Bool(v))
    }

    fn visit_i64<E: serde::de::Error>(self, v: i64) -> Result<Value, E> {
        Ok(Value::from(v))
    }

    fn visit_u64<E: serde::de::Error>(self, v: u64) -> Result<Value, E> {
        Ok(Value::UInt(v))
    }

    fn visit_f64<E: serde::de::Error>(self, v: f64) -> Result<Value, E> {
        Ok(Value::Float(v))
    }

    fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<Value, E> {
        Ok(Value::String(v.to_owned()))
    }

    fn visit_string<E: serde::de::Error>(self, v: String) -> Result<Value, E> {
        Ok(Value::String(v))
    }

    fn visit_unit<E: serde::de::Error>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_none<E: serde::de::Error>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_some<D: serde::Deserializer<'de>>(self, d: D) -> Result<Value, D::Error> {
        serde::Deserialize::deserialize(d)
    }

    fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut a: A) -> Result<Value, A::Error> {
        let mut v = Vec::new();
        while let Some(x) = a.next_element()? {
            v.push(x);
        }
        Ok(Value::Seq(v))
    }

    fn visit_map<A: serde::de::MapAccess<'de>>(self, a: A) -> Result<Value, A::Error> {
        MappingVisitor.visit_map(a).map(Value::Map)
    }
}

impl<'de> serde::Deserialize<'de> for Value {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        d.deserialize_any(ValueVisitor)
    }
}

/// An op's `detail`: string keys in the order they were written or read.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Mapping(Vec<(String, Value)>);

impl Mapping {
    /// An empty mapping.
    pub fn new() -> Mapping {
        Mapping::default()
    }

    /// The number of entries.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether it has no entries.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// The value under `key`.
    pub fn get(&self, key: &str) -> Option<&Value> {
        self.0.iter().find(|(k, _)| k == key).map(|(_, v)| v)
    }

    /// Sets `key` to `value`, keeping its place if it is already there; returns the old value.
    pub fn insert(&mut self, key: impl Into<String>, value: impl Into<Value>) -> Option<Value> {
        let key = key.into();
        let value = value.into();
        match self.0.iter_mut().find(|(k, _)| *k == key) {
            Some((_, v)) => Some(std::mem::replace(v, value)),
            None => {
                self.0.push((key, value));
                None
            }
        }
    }

    /// The entries, in order.
    pub fn iter(&self) -> impl Iterator<Item = (&str, &Value)> {
        self.0.iter().map(|(k, v)| (k.as_str(), v))
    }
}

impl Serialize for Mapping {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeMap;
        let mut m = s.serialize_map(Some(self.0.len()))?;
        for (k, v) in &self.0 {
            m.serialize_entry(k, v)?;
        }
        m.end()
    }
}

struct MappingVisitor;

impl<'de> serde::de::Visitor<'de> for MappingVisitor {
    type Value = Mapping;

    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a mapping with string keys")
    }

    fn visit_unit<E: serde::de::Error>(self) -> Result<Mapping, E> {
        Ok(Mapping::new())
    }

    fn visit_map<A: serde::de::MapAccess<'de>>(self, mut a: A) -> Result<Mapping, A::Error> {
        let mut m = Mapping::new();
        while let Some((k, v)) = a.next_entry::<String, Value>()? {
            m.insert(k, v);
        }
        Ok(m)
    }
}

impl<'de> serde::Deserialize<'de> for Mapping {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        d.deserialize_map(MappingVisitor)
    }
}
