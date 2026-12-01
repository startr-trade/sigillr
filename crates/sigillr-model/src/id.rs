//! Identifiers: user ids, pseudonyms, key fingerprints, commit ids and op sequence numbers.
//!
//! Every value here is safe to use as a path component in the registry repository: lower-case
//! ASCII, no `/`, `\` or `:` (Windows and case-insensitive file systems).

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest, Sha256};

/// Why a stored identifier was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum IdError {
    /// The value is empty.
    #[error("identifier is empty")]
    Empty,
    /// The value holds a character that is not allowed in a registry path component.
    #[error("identifier holds a character not allowed in the registry: {0:?}")]
    BadChar(char),
}

/// A user_id: lower-case ASCII, validated.
///
/// Built only by `names::check_user_id` (the rules of FEAT-013, which uses
/// [`UserId::from_checked`]) or by [`UserId::from_registry`] when reading a trusted, signed
/// record.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct UserId(String);

/// Checks the shape every stored user_id has: non-empty, lower-case ASCII letters, digits,
/// `.`, `_` or `-`, and not starting with `.` (so never `.` or `..`).
fn check_path_safe_user_id(s: &str) -> Result<(), IdError> {
    let first = s.chars().next().ok_or(IdError::Empty)?;
    if first == '.' {
        return Err(IdError::BadChar('.'));
    }
    for c in s.chars() {
        let ok = c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '_' | '-');
        if !ok {
            return Err(IdError::BadChar(c));
        }
    }
    Ok(())
}

impl UserId {
    /// Reads a user_id from a trusted registry record or index row. It checks only that the
    /// value is a safe path component (lower-case ASCII); the naming rules are FEAT-013's.
    pub fn from_registry(s: &str) -> Result<UserId, IdError> {
        check_path_safe_user_id(s)?;
        Ok(UserId(s.to_owned()))
    }

    /// For `names::check_user_id` only (same crate): wraps a value that passed every naming
    /// rule. It still refuses anything that is not a safe path component.
    #[allow(dead_code)]
    pub(crate) fn from_checked(s: String) -> Result<UserId, IdError> {
        check_path_safe_user_id(&s)?;
        Ok(UserId(s))
    }

    /// The user_id as stored.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The user_id as an owned string.
    pub fn into_string(self) -> String {
        self.0
    }
}

impl fmt::Display for UserId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl AsRef<str> for UserId {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl Serialize for UserId {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for UserId {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        UserId::from_registry(&s).map_err(serde::de::Error::custom)
    }
}

/// A pseudonym: NFKC-normalised, trimmed, inner whitespace runs collapsed to one space.
///
/// Built only by `names::check_pseudonym` (FEAT-013, through [`Pseudonym::from_checked`]) or by
/// [`Pseudonym::from_registry`] when reading a trusted record. It is never a path component.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Pseudonym(String);

impl Pseudonym {
    /// Reads a pseudonym from a trusted registry record. Refuses only an empty value.
    pub fn from_registry(s: &str) -> Result<Pseudonym, IdError> {
        if s.is_empty() {
            return Err(IdError::Empty);
        }
        Ok(Pseudonym(s.to_owned()))
    }

    /// For `names::check_pseudonym` only (same crate): wraps a value that passed every rule.
    #[allow(dead_code)]
    pub(crate) fn from_checked(s: String) -> Pseudonym {
        Pseudonym(s)
    }

    /// The pseudonym as stored.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Pseudonym {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl Serialize for Pseudonym {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for Pseudonym {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        Pseudonym::from_registry(&s).map_err(serde::de::Error::custom)
    }
}

/// How a fingerprint was computed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum FpAlg {
    /// X.509: SHA-256 over the SubjectPublicKeyInfo DER.
    Sha256,
    /// SSH: SHA-256 over the SSH wire-format key blob (FEAT-041).
    Ssh,
    /// OpenPGP primary-key fingerprint: v4 20 bytes, v6 32 bytes (FEAT-041).
    Gpg,
}

impl FpAlg {
    /// The lower-case prefix used in display and file names.
    pub fn prefix(self) -> &'static str {
        match self {
            FpAlg::Sha256 => "sha256",
            FpAlg::Ssh => "ssh",
            FpAlg::Gpg => "gpg",
        }
    }

    fn from_prefix(s: &str) -> Option<FpAlg> {
        match s.to_ascii_lowercase().as_str() {
            "sha256" => Some(FpAlg::Sha256),
            "ssh" => Some(FpAlg::Ssh),
            "gpg" => Some(FpAlg::Gpg),
            _ => None,
        }
    }
}

/// Why a fingerprint was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum FingerprintError {
    /// The algorithm prefix is not `sha256`, `ssh` or `gpg`.
    #[error("unknown fingerprint algorithm")]
    UnknownAlgorithm,
    /// The digest is not hexadecimal.
    #[error("fingerprint is not hexadecimal")]
    BadHex,
    /// The digest has the wrong length for its algorithm.
    #[error("fingerprint has the wrong length")]
    BadLength,
}

/// A key fingerprint. Ordered by algorithm, then bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Fingerprint {
    alg: FpAlg,
    bytes: [u8; 32],
    len: u8,
}

/// SHA-256 of `bytes`.
pub fn sha256(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

/// Lower-case hex of `bytes`.
pub fn to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    s
}

/// Parses hex (either case) into bytes; `None` if not hex or of odd length.
pub fn from_hex(s: &str) -> Option<Vec<u8>> {
    fn nibble(c: u8) -> Option<u8> {
        match c {
            b'0'..=b'9' => Some(c - b'0'),
            b'a'..=b'f' => Some(c - b'a' + 10),
            b'A'..=b'F' => Some(c - b'A' + 10),
            _ => None,
        }
    }
    let b = s.as_bytes();
    if !b.len().is_multiple_of(2) {
        return None;
    }
    b.chunks(2)
        .map(|p| Some((nibble(p[0])? << 4) | nibble(p[1])?))
        .collect()
}

impl Fingerprint {
    fn from_digest(alg: FpAlg, d: [u8; 32]) -> Fingerprint {
        Fingerprint {
            alg,
            bytes: d,
            len: 32,
        }
    }

    fn from_parts(alg: FpAlg, b: &[u8]) -> Result<Fingerprint, FingerprintError> {
        let ok = match alg {
            FpAlg::Sha256 | FpAlg::Ssh => b.len() == 32,
            FpAlg::Gpg => b.len() == 20 || b.len() == 32,
        };
        if !ok {
            return Err(FingerprintError::BadLength);
        }
        let mut bytes = [0u8; 32];
        bytes[..b.len()].copy_from_slice(b);
        Ok(Fingerprint {
            alg,
            bytes,
            len: b.len() as u8,
        })
    }

    /// X.509: SHA-256 over the SubjectPublicKeyInfo DER.
    pub fn of_spki(der: &[u8]) -> Fingerprint {
        Fingerprint::from_digest(FpAlg::Sha256, sha256(der))
    }

    /// SSH: SHA-256 over the SSH wire-format public key blob.
    pub fn of_ssh_blob(blob: &[u8]) -> Fingerprint {
        Fingerprint::from_digest(FpAlg::Ssh, sha256(blob))
    }

    /// OpenPGP: the primary-key fingerprint itself, 20 (v4) or 32 (v6) bytes.
    pub fn from_openpgp(fp: &[u8]) -> Result<Fingerprint, FingerprintError> {
        Fingerprint::from_parts(FpAlg::Gpg, fp)
    }

    /// The algorithm.
    pub fn alg(&self) -> FpAlg {
        self.alg
    }

    /// The digest bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.len as usize]
    }

    /// `"sha256-<hex>"`, `"ssh-<hex>"` or `"gpg-<hex>"`: lower-case, no `:`.
    pub fn file_name(&self) -> String {
        format!("{}-{}", self.alg.prefix(), self.hex())
    }

    /// Lower-case hex of the digest.
    pub fn hex(&self) -> String {
        to_hex(self.as_bytes())
    }
}

impl FromStr for Fingerprint {
    type Err = FingerprintError;

    /// Accepts `<alg>:<hex>` and `<alg>-<hex>` (alg `sha256`, `ssh` or `gpg`) and bare 64 hex
    /// as `sha256` (X.509), case-insensitively.
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let s = s.trim();
        let (alg, hex) = match s.find([':', '-']) {
            Some(i) => {
                let alg = FpAlg::from_prefix(&s[..i]).ok_or(FingerprintError::UnknownAlgorithm)?;
                (alg, &s[i + 1..])
            }
            None => {
                if s.len() != 64 {
                    return Err(if s.bytes().all(|c| c.is_ascii_hexdigit()) {
                        FingerprintError::BadLength
                    } else {
                        FingerprintError::UnknownAlgorithm
                    });
                }
                (FpAlg::Sha256, s)
            }
        };
        if !hex.bytes().all(|c| c.is_ascii_hexdigit()) {
            return Err(FingerprintError::BadHex);
        }
        let bytes = from_hex(hex).ok_or(FingerprintError::BadLength)?;
        Fingerprint::from_parts(alg, &bytes)
    }
}

impl fmt::Display for Fingerprint {
    /// `"sha256:<hex>"`, `"ssh:<hex>"` or `"gpg:<hex>"`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.alg.prefix(), self.hex())
    }
}

impl Serialize for Fingerprint {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for Fingerprint {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        s.parse().map_err(serde::de::Error::custom)
    }
}

/// A git commit id of the registry. Displays as 40 hex.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct CommitId(gix_hash::ObjectId);

impl CommitId {
    /// Wraps a git object id.
    pub fn new(id: gix_hash::ObjectId) -> CommitId {
        CommitId(id)
    }

    /// The git object id.
    pub fn object_id(&self) -> gix_hash::ObjectId {
        self.0
    }
}

impl From<gix_hash::ObjectId> for CommitId {
    fn from(id: gix_hash::ObjectId) -> Self {
        CommitId(id)
    }
}

impl From<CommitId> for gix_hash::ObjectId {
    fn from(id: CommitId) -> Self {
        id.0
    }
}

/// A commit id that is not 40 hex.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("not a commit id")]
pub struct CommitIdError;

impl FromStr for CommitId {
    type Err = CommitIdError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let s = s.trim();
        if s.len() != 40 {
            return Err(CommitIdError);
        }
        gix_hash::ObjectId::from_hex(s.as_bytes())
            .map(CommitId)
            .map_err(|_| CommitIdError)
    }
}

impl fmt::Display for CommitId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl Serialize for CommitId {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for CommitId {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        s.parse().map_err(serde::de::Error::custom)
    }
}

/// The sequence number of an op within one identity: 1, 2, 3, … with no gaps.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct OpSeq(u32);

impl OpSeq {
    /// The first op of an identity.
    pub const FIRST: OpSeq = OpSeq(1);

    /// Wraps a sequence number.
    pub const fn new(n: u32) -> OpSeq {
        OpSeq(n)
    }

    /// The number.
    pub const fn get(self) -> u32 {
        self.0
    }

    /// The next sequence number.
    pub const fn next(self) -> OpSeq {
        OpSeq(self.0 + 1)
    }
}

impl fmt::Display for OpSeq {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}
