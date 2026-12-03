//! The delegation statement, format v1, and its strict parser.

use serde::Deserialize;
use time::OffsetDateTime;

use super::error::DelegationError;
use super::sig;

/// The largest statement read, in bytes. The largest valid one, with an RSA-4096 delegate key,
/// is about 1 KiB.
pub(crate) const MAX_STATEMENT_BYTES: usize = 4096;

/// A parsed delegation statement (format v1). Parsing checks the form only: it makes no
/// lookup and checks no signature.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq)]
pub struct Statement {
    /// The delegator's identifier for the statement: 1 to 64 of `A-Z a-z 0-9 . _ -`.
    pub id: String,
    /// The person or organisation on whose behalf the work is done.
    pub delegator_user_id: String,
    /// The registry fingerprint (`ssh:<64 hex>`) of the key that signs the statement.
    pub delegator_key: String,
    /// The delegate's OpenSSH public key line, `<algorithm> <base64>`.
    pub delegate_key: String,
    /// Free text, for people; not checked.
    pub purpose: String,
    /// The verifier the statement is for, compared byte for byte.
    pub audience: String,
    /// The start of the window.
    pub not_before: OffsetDateTime,
    /// The end of the window, later than `not_before`.
    pub not_after: OffsetDateTime,
}

/// The version alone, read first so that a later version is told apart from a malformed one.
#[derive(Deserialize)]
struct Version {
    v: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Raw {
    #[allow(dead_code)]
    v: u64,
    id: String,
    delegator: RawDelegator,
    delegate: RawDelegate,
    purpose: String,
    audience: String,
    #[serde(with = "time::serde::rfc3339")]
    not_before: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    not_after: OffsetDateTime,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawDelegator {
    user_id: String,
    key: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawDelegate {
    key: String,
}

impl Statement {
    /// Strict parse of v1. Makes no lookup and checks no signature.
    ///
    /// Refuses (`Malformed`) a statement over 4096 bytes, one that is not a JSON object, an
    /// unknown or duplicated member, and any field outside its rule; a `v` other than 1 is
    /// `UnsupportedVersion`, and a delegate key of a type the registry does not bind is
    /// `DelegateKeyNotAllowed`.
    pub fn parse(bytes: &[u8]) -> Result<Statement, DelegationError> {
        if bytes.len() > MAX_STATEMENT_BYTES {
            return Err(DelegationError::malformed(format!(
                "the statement is larger than {MAX_STATEMENT_BYTES} bytes"
            )));
        }
        let version: Version = serde_json::from_slice(bytes)
            .map_err(|e| DelegationError::malformed(format!("statement: {e}")))?;
        if version.v != 1 {
            return Err(DelegationError::UnsupportedVersion { v: version.v });
        }
        let raw: Raw = serde_json::from_slice(bytes)
            .map_err(|e| DelegationError::malformed(format!("statement: {e}")))?;

        check_len("id", &raw.id, 1, 64)?;
        if !raw
            .id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        {
            return Err(DelegationError::malformed(
                "id holds a character outside A-Z a-z 0-9 . _ -",
            ));
        }
        check_len("delegator.user_id", &raw.delegator.user_id, 1, 64)?;
        if !is_registry_fingerprint(&raw.delegator.key) {
            return Err(DelegationError::malformed(
                "delegator.key is not `ssh:` and 64 lower-case hex digits",
            ));
        }
        sig::delegate_key(&raw.delegate.key)?;
        check_len("purpose", &raw.purpose, 0, 256)?;
        check_len("audience", &raw.audience, 1, 253)?;
        if raw.not_after <= raw.not_before {
            return Err(DelegationError::malformed(
                "not_after is not later than not_before",
            ));
        }
        Ok(Statement {
            id: raw.id,
            delegator_user_id: raw.delegator.user_id,
            delegator_key: raw.delegator.key,
            delegate_key: raw.delegate.key,
            purpose: raw.purpose,
            audience: raw.audience,
            not_before: raw.not_before,
            not_after: raw.not_after,
        })
    }
}

fn check_len(field: &str, value: &str, min: usize, max: usize) -> Result<(), DelegationError> {
    let n = value.chars().count();
    if n < min || n > max {
        return Err(DelegationError::malformed(format!(
            "{field} has {n} characters, outside {min} to {max}"
        )));
    }
    Ok(())
}

fn is_registry_fingerprint(s: &str) -> bool {
    s.strip_prefix("ssh:").is_some_and(|hex| {
        hex.len() == 64 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    })
}

#[cfg(test)]
mod tests {
    use ssh_key::PublicKey;
    use ssh_key::private::Ed25519Keypair;
    use ssh_key::public::KeyData;

    use super::*;

    fn delegate_line() -> String {
        PublicKey::new(
            KeyData::from(Ed25519Keypair::from_seed(&[3; 32]).public),
            "",
        )
        .to_openssh()
        .unwrap()
    }

    fn fp() -> String {
        format!("ssh:{}", "ab".repeat(32))
    }

    /// A valid statement as a JSON value, for tests to change one field of.
    fn valid() -> serde_json::Value {
        serde_json::json!({
            "v": 1, "id": "d-1",
            "delegator": {"user_id": "alice", "key": fp()},
            "delegate": {"key": delegate_line()},
            "purpose": "push", "audience": "verifier:test",
            "not_before": "1970-01-01T00:00:00Z", "not_after": "1970-01-01T01:00:00Z"
        })
    }

    fn parse(v: &serde_json::Value) -> Result<Statement, DelegationError> {
        Statement::parse(&serde_json::to_vec(v).unwrap())
    }

    fn is_malformed(r: Result<Statement, DelegationError>) -> bool {
        matches!(r, Err(DelegationError::Malformed { .. }))
    }

    #[test]
    fn statement_valid_parses() {
        let s = parse(&valid()).unwrap();
        assert_eq!(s.delegator_user_id, "alice");
        assert_eq!(s.delegator_key, fp());
    }

    #[test]
    fn statement_unknown_field_refused() {
        let mut v = valid();
        v["extra"] = 1.into();
        assert!(is_malformed(parse(&v)));
        let mut v = valid();
        v["delegator"]["name"] = "x".into();
        assert!(is_malformed(parse(&v)));
    }

    #[test]
    fn statement_duplicate_field_refused() {
        let text = serde_json::to_string(&valid()).unwrap();
        let dup = text.replacen("\"audience\":", "\"audience\":\"other\",\"audience\":", 1);
        assert_ne!(dup, text);
        assert!(is_malformed(Statement::parse(dup.as_bytes())));
        let dup_v = text.replacen("{", "{\"v\":1,", 1);
        assert!(is_malformed(Statement::parse(dup_v.as_bytes())));
    }

    #[test]
    fn statement_oversize_refused() {
        let mut v = valid();
        v["purpose"] = "x".repeat(200).into();
        let mut bytes = serde_json::to_vec(&v).unwrap();
        bytes.resize(MAX_STATEMENT_BYTES + 1, b' ');
        assert!(is_malformed(Statement::parse(&bytes)));
        let mut v = valid();
        v["purpose"] = "x".repeat(257).into();
        assert!(is_malformed(parse(&v)));
    }

    #[test]
    fn statement_bad_fingerprint_form_refused() {
        for bad in [
            format!("ssh:{}", "AB".repeat(32)),
            format!("ssh:{}", "ab".repeat(31)),
            format!("sha256:{}", "ab".repeat(32)),
            format!("ssh:{}g", "ab".repeat(31)),
        ] {
            let mut v = valid();
            v["delegator"]["key"] = bad.into();
            assert!(is_malformed(parse(&v)));
        }
    }

    #[test]
    fn statement_window_reversed_refused() {
        let mut v = valid();
        v["not_after"] = "1970-01-01T00:00:00Z".into();
        assert!(is_malformed(parse(&v)));
        v["not_before"] = "1970-01-01T00:00:01Z".into();
        assert!(is_malformed(parse(&v)));
    }

    #[test]
    fn statement_version_and_fields() {
        let mut v = valid();
        v["v"] = 2.into();
        assert_eq!(parse(&v), Err(DelegationError::UnsupportedVersion { v: 2 }));
        let mut v = valid();
        v["v"] = "1".into();
        assert!(is_malformed(parse(&v)));
        let mut v = valid();
        v["id"] = "has space".into();
        assert!(is_malformed(parse(&v)));
        let mut v = valid();
        v["audience"] = "".into();
        assert!(is_malformed(parse(&v)));
        let mut v = valid();
        v["delegate"]["key"] = "ssh-dss AAAA".into();
        assert!(matches!(
            parse(&v),
            Err(DelegationError::DelegateKeyNotAllowed { .. })
        ));
    }
}
