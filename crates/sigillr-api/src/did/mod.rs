//! did:web documents (FEAT-042): each identity's valid keys as `JsonWebKey2020` verification
//! methods at `/u/{user_id}/did.json`, so DID tooling resolves `did:web:<host>:u:<user_id>` with
//! no new DID method.
//!
//! [`listed`] and [`document`] are pure; the route reads the identity and its keys through the
//! lookup source and builds the document from them. Nothing is stored.

pub mod jwk;
pub mod material;

use serde::Serialize;
use sigillr_model::{EffectiveKeyStatus, KeyRecord, KeyType, UserId};
use sigillr_telemetry::DidKeyKind;
use time::OffsetDateTime;
use utoipa::ToSchema;

use crate::ca::{CaState, CaVerdict};

pub use jwk::{Jwk, to_jwk};
pub use material::{EcCurve, MaterialError, PublicMaterial, material};

/// The DID Core context, first in every document.
pub const DID_CONTEXT: &str = "https://www.w3.org/ns/did/v1";
/// The context of `JsonWebKey2020`.
pub const JWS_2020_CONTEXT: &str = "https://w3id.org/security/suites/jws-2020/v1";
/// The media type of the document (DID Core, JSON-LD representation).
pub const DID_MEDIA_TYPE: &str = "application/did+ld+json";

/// The host part of a did:web, from the registry's origin: `sigillr.provr.dev`, or
/// `localhost%3A8443` with a port.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DidHost(String);

/// Why an origin gives no did:web host.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DidError {
    /// Not `https://host[:port]` or `http://host[:port]`.
    Origin,
}

impl DidHost {
    /// The host of `origin`, which is `https://host[:port]` or `http://host[:port]` with no path,
    /// user info, query, fragment or brackets. The scheme is not part of a did:web; a port is
    /// written `%3A<port>`.
    pub fn from_origin(origin: &str) -> Result<DidHost, DidError> {
        let rest = origin
            .strip_prefix("https://")
            .or_else(|| origin.strip_prefix("http://"))
            .ok_or(DidError::Origin)?;
        let (host, port) = match rest.split_once(':') {
            Some((h, p)) => (h, Some(p)),
            None => (rest, None),
        };
        let host_ok = !host.is_empty()
            && host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
            && !host.starts_with('.')
            && !host.ends_with('.');
        if !host_ok {
            return Err(DidError::Origin);
        }
        match port {
            None => Ok(DidHost(host.to_ascii_lowercase())),
            Some(p) => {
                let n: u16 = p
                    .bytes()
                    .all(|b| b.is_ascii_digit())
                    .then(|| p.parse().ok())
                    .flatten()
                    .ok_or(DidError::Origin)?;
                if n == 0 {
                    return Err(DidError::Origin);
                }
                Ok(DidHost(format!("{}%3A{n}", host.to_ascii_lowercase())))
            }
        }
    }

    /// The host as written in the DID.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// `did:web:<host>:u:<user_id>`. A [`UserId`] is already within `[a-z0-9._-]`.
pub fn did_for(host: &DidHost, user: &UserId) -> String {
    format!("did:web:{}:u:{}", host.0, user.as_str())
}

/// Whether a key belongs in the document: active now (stored active, `not_before` passed,
/// `not_after` absent or in the future) and, for a CA-issued key (`ca` is `Some`), a good,
/// unsuspended answer from its CA. The rule the lookups' wire statuses give.
pub fn listed(k: &KeyRecord, ca: Option<&CaState>, now: OffsetDateTime) -> bool {
    if k.effective_status(now) != EffectiveKeyStatus::Active {
        return false;
    }
    match ca {
        None => true,
        Some(st) => matches!(st.verdict, CaVerdict::Good { .. }) && !st.suspended,
    }
}

/// A key left out of a document because its stored text did not parse.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Skipped {
    /// The kind of key.
    pub kind: DidKeyKind,
}

/// A did:web DID document. The field order is the JSON order, so the body is stable.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub struct DidDocument {
    /// The DID Core context, then the `JsonWebKey2020` context.
    #[serde(rename = "@context")]
    pub context: Vec<&'static str>,
    /// The DID.
    pub id: String,
    /// The listed keys, sorted by fragment.
    #[serde(rename = "verificationMethod")]
    pub verification_method: Vec<VerificationMethod>,
    /// The ids of the X.509 (login) keys.
    pub authentication: Vec<String>,
    /// The ids of every listed key.
    #[serde(rename = "assertionMethod")]
    pub assertion_method: Vec<String>,
}

/// One key of a DID document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub struct VerificationMethod {
    /// `<DID>#<fingerprint file name>`.
    pub id: String,
    /// `JsonWebKey2020`.
    #[serde(rename = "type")]
    pub kind: &'static str,
    /// The DID.
    pub controller: String,
    /// The public key.
    #[serde(rename = "publicKeyJwk")]
    pub public_key_jwk: Jwk,
}

fn skipped_kind(t: KeyType) -> DidKeyKind {
    match t {
        KeyType::X509 => DidKeyKind::X509,
        KeyType::Ssh => DidKeyKind::Ssh,
        KeyType::OpenPgp => DidKeyKind::Other,
    }
}

/// The document of `did` over `keys`, the listed ones. Methods sort by fragment
/// (`Fingerprint::file_name()`); X.509 keys go in `authentication` and `assertionMethod`, SSH
/// keys only in `assertionMethod`. A key whose material does not parse is skipped, not an error.
pub fn document(did: &str, keys: &[&KeyRecord]) -> (DidDocument, Vec<Skipped>) {
    let mut sorted: Vec<(String, &KeyRecord)> = keys
        .iter()
        .map(|k| (k.fingerprint.file_name(), *k))
        .collect();
    sorted.sort_by(|a, b| a.0.cmp(&b.0));
    let mut doc = DidDocument {
        context: vec![DID_CONTEXT, JWS_2020_CONTEXT],
        id: did.to_owned(),
        verification_method: Vec::new(),
        authentication: Vec::new(),
        assertion_method: Vec::new(),
    };
    let mut skipped = Vec::new();
    for (fragment, k) in sorted {
        let m = match material(k.key_type, &k.public_key) {
            Ok(m) => m,
            Err(_) => {
                skipped.push(Skipped {
                    kind: skipped_kind(k.key_type),
                });
                continue;
            }
        };
        let id = format!("{did}#{fragment}");
        if k.key_type == KeyType::X509 {
            doc.authentication.push(id.clone());
        }
        doc.assertion_method.push(id.clone());
        doc.verification_method.push(VerificationMethod {
            id,
            kind: "JsonWebKey2020",
            controller: did.to_owned(),
            public_key_jwk: to_jwk(&m),
        });
    }
    (doc, skipped)
}

#[cfg(test)]
mod tests {
    use super::*;
    use sigillr_model::{Bound, Fingerprint, Issuer, KeyStatus, KeyUsage, OpSeq};
    use time::Duration;

    fn host(o: &str) -> Result<String, DidError> {
        DidHost::from_origin(o).map(|h| h.as_str().to_owned())
    }

    #[test]
    fn did_for_encodes_port_and_refuses_unsafe_origin() {
        assert_eq!(host("https://h").unwrap(), "h");
        assert_eq!(
            host("https://sigillr.provr.dev").unwrap(),
            "sigillr.provr.dev"
        );
        assert_eq!(host("https://h:8443").unwrap(), "h%3A8443");
        assert_eq!(host("http://localhost:8080").unwrap(), "localhost%3A8080");
        assert_eq!(host("http://127.0.0.1").unwrap(), "127.0.0.1");
        for bad in [
            "https://h/path",
            "https://h/",
            "https://user@h",
            "https://user:pw@h",
            "https://[::1]",
            "https://[::1]:8443",
            "https://h?q=1",
            "https://h#f",
            "https://",
            "https://:8443",
            "https://h:",
            "https://h:port",
            "https://h:99999",
            "https://h:0",
            "ftp://h",
            "h",
            "",
        ] {
            assert_eq!(host(bad), Err(DidError::Origin), "{bad} must be refused");
        }
        let user = UserId::from_registry("alice").unwrap();
        let h = DidHost::from_origin("https://sigillr.test:8443").unwrap();
        assert_eq!(did_for(&h, &user), "did:web:sigillr.test%3A8443:u:alice");
        let h = DidHost::from_origin("https://sigillr.provr.dev").unwrap();
        assert_eq!(did_for(&h, &user), "did:web:sigillr.provr.dev:u:alice");
    }

    const SSH_P256: &str = include_str!("../../tests/data/did/ssh-p256.pub");
    const X509_P256: &str = include_str!("../../tests/data/did/x509-p256.pem");

    fn now() -> OffsetDateTime {
        OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap()
    }

    fn key(key_type: KeyType, public_key: &str, fp_hex: char) -> KeyRecord {
        let seed = format!("{fp_hex}{public_key}");
        let fingerprint = match key_type {
            KeyType::Ssh => Fingerprint::of_ssh_blob(seed.as_bytes()),
            _ => Fingerprint::of_spki(seed.as_bytes()),
        };
        KeyRecord {
            fingerprint,
            key_type,
            usage: match key_type {
                KeyType::X509 => KeyUsage::Login,
                _ => KeyUsage::Signing,
            },
            algorithm: String::new(),
            public_key: public_key.trim().to_owned(),
            not_before: now() - Duration::days(1),
            not_after: Some(now() + Duration::days(30)),
            issuer: Issuer::SelfSigned,
            status: KeyStatus::Active,
            bound: Bound {
                at: now() - Duration::days(1),
                op: OpSeq::FIRST,
            },
            revoked: None,
            subkeys: Vec::new(),
        }
    }

    #[test]
    fn document_has_did_core_required_shape() {
        let did = "did:web:sigillr.test:u:alice";
        let x = key(KeyType::X509, X509_P256, 'b');
        let s = key(KeyType::Ssh, SSH_P256, 'a');
        let bad = key(KeyType::Ssh, "garbage", 'c');
        let (doc, skipped) = document(did, &[&x, &bad, &s]);
        assert_eq!(
            skipped,
            vec![Skipped {
                kind: DidKeyKind::Ssh
            }]
        );
        let v = serde_json::to_value(&doc).unwrap();
        let obj = v.as_object().unwrap();
        // Field order: @context first.
        let keys: Vec<&str> = obj.keys().map(String::as_str).collect();
        assert_eq!(keys[0], "@context");
        let ctx = v["@context"].as_array().unwrap();
        assert_eq!(ctx[0], DID_CONTEXT);
        assert!(ctx.iter().any(|c| c == JWS_2020_CONTEXT));
        assert_eq!(v["id"], did);
        let methods = v["verificationMethod"].as_array().unwrap();
        assert_eq!(methods.len(), 2);
        let mut ids = Vec::new();
        for m in methods {
            let id = m["id"].as_str().unwrap();
            assert!(id.starts_with(&format!("{did}#")), "{id}");
            assert!(
                !id[did.len() + 1..].contains(':'),
                "the fragment has no colon: {id}"
            );
            assert_eq!(m["type"], "JsonWebKey2020");
            assert_eq!(m["controller"], did);
            assert!(m["publicKeyJwk"].is_object());
            ids.push(id.to_owned());
        }
        // Sorted by fragment text.
        let mut sorted = ids.clone();
        sorted.sort();
        assert_eq!(ids, sorted);
        for rel in ["authentication", "assertionMethod"] {
            for r in v[rel].as_array().unwrap() {
                assert!(ids.iter().any(|i| i == r.as_str().unwrap()), "{rel}: {r}");
            }
        }
        assert_eq!(
            v["authentication"],
            serde_json::json!([format!("{did}#{}", x.fingerprint.file_name())])
        );
        assert_eq!(v["assertionMethod"].as_array().unwrap().len(), 2);

        // No listed key: all three lists empty.
        let (empty, _) = document(did, &[]);
        let v = serde_json::to_value(&empty).unwrap();
        for rel in ["verificationMethod", "authentication", "assertionMethod"] {
            assert_eq!(v[rel], serde_json::json!([]), "{rel}");
        }
    }

    #[test]
    fn listed_applies_status_and_ca_state() {
        let now = now();
        let active = key(KeyType::X509, X509_P256, 'a');
        let mut revoked = active.clone();
        revoked.status = KeyStatus::Revoked;
        let mut expired = active.clone();
        expired.not_after = Some(now - Duration::seconds(1));
        let mut future = active.clone();
        future.not_before = now + Duration::hours(1);
        let ca = |verdict, suspended| CaState { verdict, suspended };
        let good = CaVerdict::Good {
            checked_at: now - Duration::minutes(5),
        };
        let cases: [(&str, &KeyRecord, Option<CaState>, bool); 9] = [
            ("active self-signed", &active, None, true),
            ("revoked", &revoked, None, false),
            ("expired", &expired, None, false),
            ("not yet valid", &future, None, false),
            ("CA good", &active, Some(ca(good, false)), true),
            (
                "CA revoked",
                &active,
                Some(ca(CaVerdict::Revoked, false)),
                false,
            ),
            ("CA unknown", &active, Some(CaState::UNKNOWN), false),
            ("CA held", &active, Some(ca(CaVerdict::Held, false)), false),
            (
                "CA good but suspended",
                &active,
                Some(ca(good, true)),
                false,
            ),
        ];
        for (name, k, st, want) in cases {
            assert_eq!(listed(k, st.as_ref(), now), want, "{name}");
        }
        // A revoked key with a good CA answer stays out.
        assert!(!listed(&revoked, Some(&ca(good, false)), now));
    }
}
