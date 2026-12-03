//! Forge statements (FTR-036 R-10, decision 8): an organisation's forge signs, with an SSH key
//! the organisation designated for it, a statement that it recorded a push or merge of a commit
//! at a time. The time holds only for that organisation, only while the key is valid now (a
//! revoked or lapsed forge key voids every statement it made), and only after the key was bound.

use serde::Deserialize;
use sha2::{Digest, Sha256};
use time::OffsetDateTime;

use super::{TimeError, TimeSource, TrustedTime};
use crate::Client;
use crate::answer::Lookup;
use crate::delegation::sig;
use crate::wire::{KeyType, KeyUsage};

/// The SSH signature namespace of forge statements; never `git`, `sigillr-op`, `sigillr` or
/// `sigillr-delegation`, so no other signature can be replayed as one.
pub const FORGE_NAMESPACE: &str = "sigillr-forge-time";
/// The largest statement accepted, in bytes.
pub(crate) const STATEMENT_MAX: usize = 4 * 1024;
/// The largest signature armour accepted, in bytes (the delegation limit).
pub(crate) const SIGNATURE_MAX: usize = 8 * 1024;

/// The statement, unknown fields refused.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Statement {
    v: u32,
    org: String,
    key: String,
    forge: String,
    repo: String,
    #[serde(rename = "ref")]
    git_ref: String,
    event: String,
    commit: String,
    object_sha256: String,
    #[serde(with = "time::serde::rfc3339")]
    at: OffsetDateTime,
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// The statement's own rules: version 1, an https forge, a branch ref, a push or merge, a hex
/// commit and digest, a UTC time.
fn check(s: &Statement, raw_at: &str) -> Result<(), TimeError> {
    let hexy = |t: &str| !t.is_empty() && t.bytes().all(|b| b.is_ascii_hexdigit());
    let ok = s.v == 1
        && s.forge.starts_with("https://")
        && !s.repo.is_empty()
        && s.git_ref.starts_with("refs/heads/")
        && matches!(s.event.as_str(), "push" | "merge")
        && hexy(&s.commit)
        && s.object_sha256.len() == 64
        && hexy(&s.object_sha256)
        && !s.org.is_empty()
        && raw_at.ends_with('Z');
    if ok {
        Ok(())
    } else {
        Err(TimeError::Malformed(
            "the forge statement breaks its format",
        ))
    }
}

impl Client {
    /// R-10: the time of a forge statement (`statement`, JSON, at most 4 KiB) signed in the
    /// namespace `sigillr-forge-time` (`signature`, SSHSIG armour) over `subject`. Looks up the
    /// statement's key (one registry request) and accepts the time only when the key is
    /// registered to the statement's organisation as an SSH signing key designated for its
    /// forge, valid now, bound no later than the attested time, and the statement names the
    /// subject's SHA-256. The time is exact and holds only for that organisation.
    pub fn trusted_time_from_forge(
        &self,
        statement: &[u8],
        signature: &str,
        subject: &[u8],
    ) -> Result<TrustedTime, TimeError> {
        if statement.len() > STATEMENT_MAX {
            return Err(TimeError::TooLarge {
                what: "forge statement",
                max: STATEMENT_MAX,
            });
        }
        if signature.len() > SIGNATURE_MAX {
            return Err(TimeError::TooLarge {
                what: "forge signature",
                max: SIGNATURE_MAX,
            });
        }
        let s: Statement = serde_json::from_slice(statement)
            .map_err(|_| TimeError::Malformed("the forge statement does not parse"))?;
        let raw: serde_json::Value = serde_json::from_slice(statement)
            .map_err(|_| TimeError::Malformed("the forge statement does not parse"))?;
        check(&s, raw["at"].as_str().unwrap_or_default())?;
        if !s
            .object_sha256
            .eq_ignore_ascii_case(&hex(&Sha256::digest(subject)))
        {
            return Err(TimeError::ImprintMismatch);
        }
        let armour = sig::parse_armour(signature)
            .map_err(|_| TimeError::Malformed("the signature is not an SSH signature armour"))?;
        let answer = self.key(&s.key).map_err(TimeError::Lookup)?;
        let key = match answer.result {
            Lookup::Found(k) => k,
            Lookup::NotFound(_) => return Err(TimeError::ForgeKeyUnknown),
        };
        let line = key
            .public_key
            .as_deref()
            .ok_or(TimeError::ForgeKeyUnknown)?;
        let pk = ssh_key::PublicKey::from_openssh(line).map_err(|_| TimeError::NotAForgeKey)?;
        if sig::registry_fingerprint(&pk) != key.fingerprint {
            return Err(TimeError::NotAForgeKey);
        }
        sig::verify_in(FORGE_NAMESPACE, &pk, statement, &armour)
            .map_err(|_| TimeError::BadSignature)?;
        if !key.user_id.eq_ignore_ascii_case(&s.org)
            || key.key_type != KeyType::Ssh
            || key.usage != KeyUsage::Signing
            || !key.forge_attestation
        {
            return Err(TimeError::NotAForgeKey);
        }
        if !key.is_valid() {
            return Err(TimeError::ForgeKeyNotValid);
        }
        if key.not_before > s.at {
            return Err(TimeError::ForgeKeyBoundAfter);
        }
        Ok(TrustedTime::verified(
            s.at,
            s.at,
            TimeSource::Forge {
                org: key.user_id.to_ascii_lowercase(),
                forge: s.forge,
                event: s.event,
            },
            subject,
        ))
    }
}
