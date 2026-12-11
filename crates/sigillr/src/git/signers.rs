//! Allowed-signers entries and the revocation list, built from lookup answers (FTR-005). Pure: no I/O.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use sigillr_client::{
    IdentityLookup, IdentityStatus, KeyEntry, KeyStatus, KeyType, KeyUsage, Proofing,
};
use sigillr_model::Fingerprint;
use ssh_key::PublicKey;
use time::{OffsetDateTime, UtcOffset};

/// One line of the allowed-signers file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignerEntry {
    pub principal: String,
    /// `ssh:<64 hex>`.
    pub fingerprint: String,
    pub valid_before: Option<OffsetDateTime>,
    pub valid_after: Option<OffsetDateTime>,
    /// `<algorithm> <base64>`, re-emitted, never copied raw.
    pub public_key: String,
}

/// Why a key is not in the export.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Skipped {
    NotSsh,
    NotSigning,
    StatusNotUnderstood(String),
    EndedWithoutTime,
    /// A provisional key or identity (FTR-022): never in the registry, so no mirror could give
    /// the same bytes.
    NotPublished,
}

/// One identity's part of the export.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdentitySigners {
    pub user_id: String,
    pub status: IdentityStatus,
    pub proofing: Proofing,
    /// Sorted by fingerprint; includes every ended key, with its `valid_before`.
    pub entries: Vec<SignerEntry>,
    /// The subset of `entries` that goes in the revocation file.
    pub revoked: Vec<SignerEntry>,
    /// Fingerprint and why.
    pub skipped: Vec<(String, Skipped)>,
    /// Reason of each listed revoked key, by fingerprint (for the comment line).
    pub revoked_reasons: BTreeMap<String, String>,
    /// The `registry_commit` the answer came from.
    pub registry_commit: String,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum SignersError {
    #[error("the answer carries no public key for {0}")]
    MissingPublicKey(String),
    #[error("the public key of {0} is not a valid SSH public key")]
    BadPublicKey(String),
    #[error("the public key given for {0} does not match its fingerprint")]
    FingerprintMismatch(String),
    #[error("not a valid user_id or instance host: {0}")]
    BadUserId(String),
}

/// `<user_id>@<instance_host>`.
pub fn principal(user_id: &str, instance_host: &str) -> String {
    format!("{user_id}@{instance_host}")
}

/// True when a revoked key must be listed revoked for git. False for exactly the codes `user` and
/// `identity_disabled`; true for every other code (`key_compromise`, any `ca:*`, and any code this client
/// does not know), failing closed.
pub fn listed_revoked(reason: &str) -> bool {
    !matches!(reason, "user" | "identity_disabled")
}

/// The public key text of an answer's key, as the service sends it.
fn public_key_text(key: &KeyEntry) -> Option<&str> {
    key.public_key.as_deref()
}

/// The entries for one identity, by the key table in the Design.
/// Fails if a key's public_key is missing, does not parse as an SSH public key, or hashes to another fingerprint.
pub fn entries(id: &IdentityLookup, instance_host: &str) -> Result<IdentitySigners, SignersError> {
    entries_with(id, instance_host, public_key_text)
}

/// [`entries`] with the public key text supplied by `text_of`.
pub fn entries_with<'a>(
    id: &'a IdentityLookup,
    instance_host: &str,
    text_of: impl Fn(&'a KeyEntry) -> Option<&'a str>,
) -> Result<IdentitySigners, SignersError> {
    let user_id = &id.identity.user_id;
    if !valid_user_id(user_id) {
        return Err(SignersError::BadUserId(clean(user_id)));
    }
    if !valid_host(instance_host) {
        return Err(SignersError::BadUserId(clean(instance_host)));
    }
    let who = principal(user_id, instance_host);
    let ended_identity = matches!(
        id.identity.status,
        IdentityStatus::Disabled | IdentityStatus::Retired
    );
    let mut out = IdentitySigners {
        user_id: user_id.clone(),
        status: id.identity.status,
        proofing: id.identity.proofing,
        entries: Vec::new(),
        revoked: Vec::new(),
        skipped: Vec::new(),
        revoked_reasons: BTreeMap::new(),
        registry_commit: id.registry_commit.clone(),
    };
    for key in &id.keys {
        let fp = &key.fingerprint;
        if key.key_type != KeyType::Ssh {
            out.skipped.push((fp.clone(), Skipped::NotSsh));
            continue;
        }
        if key.usage != KeyUsage::Signing {
            out.skipped.push((fp.clone(), Skipped::NotSigning));
            continue;
        }
        if id.identity.status == IdentityStatus::Provisional {
            out.skipped.push((fp.clone(), Skipped::NotPublished));
            continue;
        }
        if id.identity.status == IdentityStatus::Other {
            out.skipped.push((
                fp.clone(),
                Skipped::StatusNotUnderstood("identity status".into()),
            ));
            continue;
        }
        if ended_identity && key.revoked.is_none() {
            out.skipped.push((fp.clone(), Skipped::EndedWithoutTime));
            continue;
        }
        let mut valid_after = None;
        let valid_before;
        let mut reason = None;
        match key.status {
            KeyStatus::Active => valid_before = None,
            KeyStatus::NotYetValid => {
                valid_after = Some(key.not_before);
                valid_before = None;
            }
            KeyStatus::Expired => match key.not_after {
                Some(t) => valid_before = Some(t),
                None => {
                    out.skipped.push((fp.clone(), Skipped::EndedWithoutTime));
                    continue;
                }
            },
            // a lapse is not a compromise: an entry ending at the binding's end, never listed; a
            // later confirmation moves `binding_until`, and the next run moves the end (FTR-022)
            KeyStatus::Lapsed => match key.binding_until {
                Some(t) => valid_before = Some(key.not_after.map_or(t, |na| na.min(t))),
                None => {
                    out.skipped.push((fp.clone(), Skipped::EndedWithoutTime));
                    continue;
                }
            },
            KeyStatus::Provisional => {
                out.skipped.push((fp.clone(), Skipped::NotPublished));
                continue;
            }
            KeyStatus::Revoked => match &key.revoked {
                Some(r) => {
                    valid_before = Some(key.not_after.map_or(r.at, |na| na.min(r.at)));
                    reason = Some(r.reason.as_str());
                }
                None => {
                    out.skipped.push((fp.clone(), Skipped::EndedWithoutTime));
                    continue;
                }
            },
            _ => {
                out.skipped
                    .push((fp.clone(), Skipped::StatusNotUnderstood("status".into())));
                continue;
            }
        }
        let text = text_of(key).ok_or_else(|| SignersError::MissingPublicKey(clean(fp)))?;
        let public_key = checked_key(fp, text)?;
        let entry = SignerEntry {
            principal: who.clone(),
            fingerprint: fp.clone(),
            valid_before,
            valid_after,
            public_key,
        };
        if let Some(r) = reason
            && listed_revoked(r)
        {
            out.revoked.push(entry.clone());
            out.revoked_reasons.insert(fp.clone(), r.to_string());
        }
        out.entries.push(entry);
    }
    out.entries
        .sort_by(|a, b| a.fingerprint.cmp(&b.fingerprint));
    out.revoked
        .sort_by(|a, b| a.fingerprint.cmp(&b.fingerprint));
    Ok(out)
}

/// The registry's fingerprint of an SSH public key: `Fingerprint::of_ssh_blob` of its comment-free blob,
/// as FEAT-041's `parse_ssh` derives it.
fn ssh_fingerprint(key: &PublicKey) -> Option<String> {
    let stripped = PublicKey::new(key.key_data().clone(), "");
    let blob = stripped.to_bytes().ok()?;
    Some(Fingerprint::of_ssh_blob(&blob).to_string())
}

/// Parse `text`, require its registry fingerprint to equal `fingerprint`, and re-emit `<algorithm> <base64>`.
fn checked_key(fingerprint: &str, text: &str) -> Result<String, SignersError> {
    let parsed = PublicKey::from_openssh(text)
        .map_err(|_| SignersError::BadPublicKey(clean(fingerprint)))?;
    let key = PublicKey::new(parsed.key_data().clone(), "");
    if ssh_fingerprint(&key).as_deref() != Some(fingerprint) {
        return Err(SignersError::FingerprintMismatch(clean(fingerprint)));
    }
    let line = key
        .to_openssh()
        .map_err(|_| SignersError::BadPublicKey(clean(fingerprint)))?;
    let mut parts = line.split_whitespace();
    match (parts.next(), parts.next()) {
        (Some(a), Some(b)) => Ok(format!("{a} {b}")),
        _ => Err(SignersError::BadPublicKey(clean(fingerprint))),
    }
}

fn valid_user_id(s: &str) -> bool {
    (3..=32).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// `host[:port]`: nothing that can end a field of the line.
fn valid_host(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':' | b'[' | b']'))
}

/// Replaces control characters, so a value from an answer cannot break out of a comment line.
fn clean(s: &str) -> String {
    s.chars()
        .map(|c| if c.is_control() { '?' } else { c })
        .collect()
}

fn stamp(t: OffsetDateTime) -> String {
    let t = t.to_offset(UtcOffset::UTC);
    format!(
        "{:04}{:02}{:02}{:02}{:02}{:02}Z",
        t.year(),
        u8::from(t.month()),
        t.day(),
        t.hour(),
        t.minute(),
        t.second()
    )
}

fn status_word(s: IdentityStatus) -> &'static str {
    match s {
        IdentityStatus::Active => "active",
        IdentityStatus::Disabling => "disabling",
        IdentityStatus::Disabled => "disabled",
        IdentityStatus::Retired => "retired",
        IdentityStatus::Parked => "parked",
        IdentityStatus::Provisional => "provisional",
        _ => "unknown",
    }
}

fn proofing_word(p: Proofing) -> &'static str {
    match p {
        Proofing::SelfAsserted => "self-asserted",
        Proofing::Verified => "verified",
        _ => "unknown",
    }
}

fn skipped_word(s: &Skipped) -> String {
    match s {
        Skipped::NotSsh => "not an SSH key".into(),
        Skipped::NotSigning => "not a signing key".into(),
        Skipped::StatusNotUnderstood(_) => "status unknown".into(),
        Skipped::EndedWithoutTime => "ended without a time".into(),
        Skipped::NotPublished => "not published".into(),
    }
}

fn line(e: &SignerEntry) -> String {
    let mut opts = String::from("namespaces=\"git\"");
    if let Some(t) = e.valid_after {
        let _ = write!(opts, ",valid-after=\"{}\"", stamp(t));
    }
    if let Some(t) = e.valid_before {
        let _ = write!(opts, ",valid-before=\"{}\"", stamp(t));
    }
    format!("{} {} {}\n", e.principal, opts, e.public_key)
}

/// The allowed-signers file: a header, then for each identity (sorted by user_id) a comment line and its
/// entries. LF, final LF. No timestamp, so equal answers give equal bytes.
pub fn render_signers(
    instance: &str,
    commits: &BTreeSet<String>,
    identities: &[IdentitySigners],
) -> String {
    let mut out = String::new();
    let commits: Vec<&str> = commits.iter().map(String::as_str).collect();
    let _ = writeln!(out, "# sigillr allowed-signers for {}", clean(instance));
    let _ = writeln!(
        out,
        "# registry commit {}; re-run to refresh, do not edit",
        clean(&commits.join(", "))
    );
    out.push_str("# revocations in the paired .revoked file; set gpg.ssh.revocationFile to it\n");
    let mut sorted: Vec<&IdentitySigners> = identities.iter().collect();
    sorted.sort_by(|a, b| a.user_id.cmp(&b.user_id));
    for id in sorted {
        let _ = write!(
            out,
            "# {} ({}, {})",
            id.user_id,
            status_word(id.status),
            proofing_word(id.proofing)
        );
        if id.entries.is_empty() {
            out.push_str(": no SSH signing key");
        }
        out.push('\n');
        for (fp, why) in &id.skipped {
            let _ = writeln!(out, "# skipped {} ({})", clean(fp), skipped_word(why));
        }
        for e in &id.entries {
            if let Some(reason) = id.revoked_reasons.get(&e.fingerprint) {
                let _ = writeln!(
                    out,
                    "# revoked {}: {}; listed in the revocation file",
                    clean(&e.fingerprint),
                    clean(reason)
                );
            }
            out.push_str(&line(e));
        }
    }
    out
}

/// The revocation file: one `<algorithm> <base64>` line per listed key, sorted by fingerprint,
/// de-duplicated, no comments. LF, final LF. Empty (0 bytes) when no key is listed.
pub fn render_revocations(identities: &[IdentitySigners]) -> String {
    let mut keys: BTreeMap<&str, &str> = BTreeMap::new();
    for e in identities.iter().flat_map(|i| &i.revoked) {
        keys.insert(&e.fingerprint, &e.public_key);
    }
    let mut seen = BTreeSet::new();
    let mut out = String::new();
    for k in keys.values() {
        if seen.insert(*k) {
            out.push_str(k);
            out.push('\n');
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// Generated once with `ssh-keygen` (ecdsa 256/384/521, rsa 3072); comments dropped.
    const ALGS: [&str; 4] = [
        "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBAHJHKTj2SxEBvL1a8/5v6705s8MCYRaRdyO+0aet5WwYabwV7jQodrx6ozufsq8X2kE78I0LvgUU17uTrNC7zQ=",
        "ecdsa-sha2-nistp384 AAAAE2VjZHNhLXNoYTItbmlzdHAzODQAAAAIbmlzdHAzODQAAABhBNucZBgPJx065y7KtLaA5rRnX9tA2weweB4vd2K0GnzJolNovrtV1t6wNswnfPycTSsrjvoO/DzGddz44/LJU8//PO4xJ4FliYapze1zhSwDiUaa7vRhynhC3m6/UmZ8VA==",
        "ecdsa-sha2-nistp521 AAAAE2VjZHNhLXNoYTItbmlzdHA1MjEAAAAIbmlzdHA1MjEAAACFBAHgKIdqf75xthUX3XFh+oODXqu8U/+ce6rzhwtrrPdRnaUiNIGIBqg/OxqEQk1DFeVthrts/Ua/F1h8jh9PrHnnXABpORxor7QhQgv4F/7XvKtKnu7XUR7gY8gBKXZqjNWAXVqgRBto50DKqtW8+tW9wnUXCwfE7bKXNCqyDYi/VZ977w==",
        "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABgQCNBCRxAuy34BcS0jcPAiP4INDURp/7lmEt82UXKb1GfleahfM7YrKCLatJPL4LU0UPcE9SZgeF46fWkJ6dM+Lr8n8UsdnmfFeN9wzhlfr4L87XUHYTDv/S3299icpnmb80c27ODwIQ+azoM6ebrloNzO3LFjqoft0astKyLHTm11wdqrdctWge1mrdQBrlIVEWd9g9a6pl9vkHrocQrBwVNCa0QXbzqHnBysgWuMN+LdvsOw/TqGhp74HVlHuLQVVAVKufU4BcaZRLPtUcjuvbbYPBtpkCR8Fp4AsIzby9xesYTl7WOlPiZPEArvNDY3y2EHK9XWBpuYTuXHyy4phlE7yYq/bRljs43QrQt/Jf3vrHN1gB15BXLdtOU334wAEd/FgjTWK7X+MZ7ngF6piMiNnULUYZAxSkVUJjhtGswSBvzYHsSdBYuyd6XgWxhUCxAp97JKZn1Sdgnee8yAEvK4KNCWktTSF3SdTGcCHUd3Wpu8xq36g9c2id0Jpk/HE=",
    ];

    const KEYS: [&str; 3] = [
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINdulTqgZ8iDkjAV1pdLSrjy/8NnqfJRXdXICfkd1A5K",
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAILrLvntqmHRJzuBjrPitKtbBxhSJLUZyRIHAayPRXLQg",
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIID4mRe+yPcvzjsHJ0R62WxbNcfKZdt5+31bsHD/y5s9",
    ];
    const HOST: &str = "sigillr.example.org";

    /// The registry's derivation, independent of the code under test.
    fn fp_of(text: &str) -> String {
        let k = PublicKey::from_openssh(text).unwrap();
        let blob = PublicKey::new(k.key_data().clone(), "").to_bytes().unwrap();
        Fingerprint::of_ssh_blob(&blob).to_string()
    }

    fn key_json(
        i: usize,
        status: &str,
        not_after: Option<&str>,
        revoked: Option<(&str, &str)>,
    ) -> serde_json::Value {
        json!({
            "fingerprint": fp_of(KEYS[i]), "key_type": "ssh", "algorithm": "ssh-ed25519",
            "usage": "signing", "status": status, "not_before": "2026-11-22T00:00:00Z",
            "not_after": not_after,
            "revoked": revoked.map(|(at, reason)| json!({"at": at, "by": "user", "reason": reason})),
            "issuer": "self-signed",
            "public_key": KEYS[i]
        })
    }

    fn identity(user: &str, status: &str, keys: Vec<serde_json::Value>) -> IdentityLookup {
        serde_json::from_value(json!({
            "identity": {"user_id": user, "kind": "person", "proofing": "self-asserted", "status": status},
            "keys": keys, "registry_commit": "3f2a", "checked_at": "2026-11-27T10:00:00Z",
            "cache_max_age": 60, "instance": "https://sigillr.example.org"
        }))
        .unwrap()
    }

    fn run(id: &IdentityLookup) -> Result<IdentitySigners, SignersError> {
        entries(id, HOST)
    }

    fn at(s: &str) -> OffsetDateTime {
        OffsetDateTime::parse(s, &time::format_description::well_known::Rfc3339).unwrap()
    }

    fn commits() -> BTreeSet<String> {
        ["3f2a".to_string()].into()
    }

    /// A key whose text is `text`, for the keys beyond `KEYS`.
    fn key_text_json(text: &str, status: &str, revoked: Option<(&str, &str)>) -> serde_json::Value {
        json!({
            "fingerprint": fp_of(text), "key_type": "ssh", "algorithm": text.split(' ').next().unwrap(),
            "usage": "signing", "status": status, "not_before": "2026-11-22T00:00:00Z",
            "not_after": null,
            "revoked": revoked.map(|(at, reason)| json!({"at": at, "by": "user", "reason": reason})),
            "issuer": "self-signed",
            "public_key": text
        })
    }

    fn skipped_json(fp: &str, key_type: &str, status: &str) -> serde_json::Value {
        json!({
            "fingerprint": fp, "key_type": key_type, "algorithm": "x",
            "usage": "signing", "status": status, "not_before": "2026-11-22T00:00:00Z",
            "not_after": null, "revoked": null, "issuer": "self-signed"
        })
    }

    #[test]
    fn allowed_signers_line_format() {
        let unknown = format!("ssh:{}", "0".repeat(64));
        let suspended = format!("ssh:{}", "1".repeat(64));
        let pgp = format!("gpg:{}", "2".repeat(40));
        let x509 = format!("sha256:{}", "3".repeat(64));
        let id = identity(
            "alice",
            "active",
            vec![
                key_json(0, "active", None, None),
                key_json(1, "expired", Some("2026-11-26T14:30:00Z"), None),
                key_json(
                    2,
                    "revoked",
                    None,
                    Some(("2026-11-20T09:00:00Z", "key_compromise")),
                ),
                key_text_json(ALGS[0], "revoked", Some(("2026-11-21T09:00:00Z", "user"))),
                key_text_json(
                    ALGS[1],
                    "revoked",
                    Some(("2026-11-22T09:00:00Z", "identity_disabled")),
                ),
                key_text_json(ALGS[2], "revoked", Some(("2026-11-23T09:00:00Z", "holder"))),
                key_text_json(ALGS[3], "not_yet_valid", None),
                skipped_json(&unknown, "ssh", "unknown"),
                skipped_json(&suspended, "ssh", "suspended"),
                skipped_json(&pgp, "openpgp", "active"),
                skipped_json(&x509, "x509", "active"),
            ],
        );
        let s = run(&id).unwrap();
        let p = format!("alice@{HOST} namespaces=\"git\"");
        // (fingerprint, comment line before the entry, entry line)
        let mut rows: Vec<(String, Option<String>, String)> = vec![
            (fp_of(KEYS[0]), None, format!("{p} {}", KEYS[0])),
            (
                fp_of(KEYS[1]),
                None,
                format!("{p},valid-before=\"20261126143000Z\" {}", KEYS[1]),
            ),
            (
                fp_of(KEYS[2]),
                Some("key_compromise"),
                format!("{p},valid-before=\"20261120090000Z\" {}", KEYS[2]),
            ),
            (
                fp_of(ALGS[0]),
                None,
                format!("{p},valid-before=\"20261121090000Z\" {}", ALGS[0]),
            ),
            (
                fp_of(ALGS[1]),
                None,
                format!("{p},valid-before=\"20261122090000Z\" {}", ALGS[1]),
            ),
            (
                fp_of(ALGS[2]),
                Some("holder"),
                format!("{p},valid-before=\"20261123090000Z\" {}", ALGS[2]),
            ),
            (
                fp_of(ALGS[3]),
                None,
                format!("{p},valid-after=\"20261122000000Z\" {}", ALGS[3]),
            ),
        ]
        .into_iter()
        .map(|(fp, c, l)| {
            let c = c.map(|r| format!("# revoked {fp}: {r}; listed in the revocation file"));
            (fp, c, l)
        })
        .collect();
        rows.sort();
        let mut want = String::from(
            "# sigillr allowed-signers for https://sigillr.example.org\n\
             # registry commit 3f2a; re-run to refresh, do not edit\n\
             # revocations in the paired .revoked file; set gpg.ssh.revocationFile to it\n\
             # alice (active, self-asserted)\n",
        );
        for (fp, why) in [
            (&unknown, "status unknown"),
            (&suspended, "status unknown"),
            (&pgp, "not an SSH key"),
            (&x509, "not an SSH key"),
        ] {
            want.push_str(&format!("# skipped {fp} ({why})\n"));
        }
        for (_, c, l) in &rows {
            if let Some(c) = c {
                want.push_str(c);
                want.push('\n');
            }
            want.push_str(l);
            want.push('\n');
        }
        let text = render_signers(
            "https://sigillr.example.org",
            &commits(),
            std::slice::from_ref(&s),
        );
        assert_eq!(text, want);
        let mut listed = [(fp_of(KEYS[2]), KEYS[2]), (fp_of(ALGS[2]), ALGS[2])];
        listed.sort();
        let want_revoked: String = listed.iter().map(|(_, k)| format!("{k}\n")).collect();
        assert_eq!(render_revocations(&[s]), want_revoked);
    }

    #[test]
    fn listed_revoked_follows_the_contract_codes() {
        // The released contract documents `user`, `key_compromise`, `ca:<crl reason>`, `identity_disabled`.
        assert!(!listed_revoked("user"));
        assert!(!listed_revoked("identity_disabled"));
        for code in [
            "key_compromise",
            "ca:key_compromise",
            "ca:superseded",
            "holder",
            "retired",
            "",
        ] {
            assert!(
                listed_revoked(code),
                "{code:?} must be listed (fail closed)"
            );
        }
    }

    #[test]
    fn entries_accept_every_bindable_algorithm() {
        let keys: Vec<serde_json::Value> = KEYS[..1]
            .iter()
            .chain(ALGS.iter())
            .map(|t| key_text_json(t, "active", None))
            .collect();
        let id = identity("alice", "active", keys);
        let s = run(&id).unwrap();
        assert_eq!(s.entries.len(), 5);
        for t in KEYS[..1].iter().chain(ALGS.iter()) {
            let e = s
                .entries
                .iter()
                .find(|e| e.public_key == *t)
                .unwrap_or_else(|| panic!("{t} not re-emitted unchanged"));
            assert_eq!(e.fingerprint, fp_of(t));
        }
    }

    #[test]
    fn export_refuses_key_whose_text_mismatches_fingerprint() {
        let id = identity("alice", "active", vec![key_json(0, "active", None, None)]);
        let r = entries_with(&id, HOST, |_| Some(KEYS[1]));
        assert_eq!(
            r.unwrap_err(),
            SignersError::FingerprintMismatch(fp_of(KEYS[0]))
        );
        let r = entries_with(&id, HOST, |_| Some("not a key"));
        assert!(matches!(r, Err(SignersError::BadPublicKey(_))));
        let r = entries_with(&id, HOST, |_| None);
        assert!(matches!(r, Err(SignersError::MissingPublicKey(_))));
    }

    #[test]
    fn revoked_key_entry_ends_at_revocation() {
        // The entry half of R-2: a key revoked at T ends at T, so a signature made after T fails git's check.
        let id = identity(
            "alice",
            "active",
            vec![key_json(
                0,
                "revoked",
                None,
                Some(("2026-11-20T09:00:00Z", "user")),
            )],
        );
        let s = run(&id).unwrap();
        assert_eq!(s.entries.len(), 1);
        assert_eq!(s.entries[0].valid_before, Some(at("2026-11-20T09:00:00Z")));
        assert!(s.revoked.is_empty());
        assert_eq!(render_revocations(std::slice::from_ref(&s)), "");
        let text = render_signers("https://x", &commits(), &[s]);
        assert!(text.contains("valid-before=\"20261120090000Z\""));
    }

    #[test]
    fn reasons_decide_the_revocation_file() {
        assert!(listed_revoked("key_compromise"));
        assert!(listed_revoked("ca:keyCompromise"));
        assert!(!listed_revoked("user"));
        assert!(!listed_revoked("identity_disabled"));
        let id = identity(
            "alice",
            "active",
            vec![
                key_json(
                    0,
                    "revoked",
                    None,
                    Some(("2026-11-20T09:00:00Z", "key_compromise")),
                ),
                key_json(1, "revoked", None, Some(("2026-11-20T09:00:00Z", "user"))),
                key_json(2, "revoked", None, Some(("2026-11-20T09:00:00Z", "weird"))),
            ],
        );
        let s = run(&id).unwrap();
        let mut want = [(fp_of(KEYS[0]), KEYS[0]), (fp_of(KEYS[2]), KEYS[2])];
        want.sort();
        let want: String = want.iter().map(|(_, k)| format!("{k}\n")).collect();
        assert_eq!(render_revocations(&[s.clone(), s]), want);
    }

    #[test]
    fn skips_follow_the_key_table() {
        let mut other = key_json(0, "active", None, None);
        other["key_type"] = json!("openpgp");
        let mut login = key_json(1, "active", None, None);
        login["usage"] = json!("login");
        let id = identity(
            "bob",
            "active",
            vec![other, login, key_json(2, "unknown", None, None)],
        );
        let s = run(&id).unwrap();
        assert!(s.entries.is_empty());
        assert_eq!(s.skipped.len(), 3);
        assert!(matches!(s.skipped[0].1, Skipped::NotSsh));
        assert!(matches!(s.skipped[1].1, Skipped::NotSigning));
        assert!(matches!(s.skipped[2].1, Skipped::StatusNotUnderstood(_)));
        let text = render_signers("https://x", &commits(), &[s]);
        assert!(text.contains("# bob (active, self-asserted): no SSH signing key\n"));

        let id = identity("bob", "disabled", vec![key_json(0, "active", None, None)]);
        assert!(matches!(
            run(&id).unwrap().skipped[0].1,
            Skipped::EndedWithoutTime
        ));
        let id = identity(
            "bob",
            "disabling",
            vec![key_json(0, "not_yet_valid", None, None)],
        );
        let e = &run(&id).unwrap().entries[0];
        assert_eq!(e.valid_after, Some(at("2026-11-22T00:00:00Z")));
    }

    #[test]
    fn bad_user_id_and_host_are_refused() {
        for u in ["Al", "alice bob", "a@b.c", "alice\n"] {
            let id = identity(u, "active", vec![]);
            assert!(matches!(run(&id), Err(SignersError::BadUserId(_))), "{u:?}");
        }
        let id = identity("alice", "active", vec![]);
        assert!(matches!(
            entries_with(&id, "a b", |_| None),
            Err(SignersError::BadUserId(_))
        ));
    }

    /// R-1 (FTR-022's statuses): a lapsed key gets an entry ending at its binding's end and is
    /// not listed revoked; a parked identity's keys follow their own records.
    #[test]
    fn lapsed_key_entry_ends_at_binding_end() {
        let mut lapsed = key_json(0, "lapsed", None, None);
        lapsed["binding_until"] = json!("2026-11-25T00:00:00Z");
        let id = identity("alice", "active", vec![lapsed.clone()]);
        let s = run(&id).unwrap();
        assert_eq!(s.entries.len(), 1);
        assert_eq!(s.entries[0].valid_before, Some(at("2026-11-25T00:00:00Z")));
        assert!(s.revoked.is_empty());
        assert_eq!(render_revocations(std::slice::from_ref(&s)), "");
        let text = render_signers("https://x", &commits(), &[s]);
        assert!(text.contains("valid-before=\"20261125000000Z\""), "{text}");

        // a certificate ending before the binding: the earlier end
        let mut early = lapsed.clone();
        early["not_after"] = json!("2026-11-24T00:00:00Z");
        let s = run(&identity("alice", "active", vec![early])).unwrap();
        assert_eq!(s.entries[0].valid_before, Some(at("2026-11-24T00:00:00Z")));

        // no binding end given: skipped, never an entry without an end
        let s = run(&identity(
            "alice",
            "active",
            vec![key_json(0, "lapsed", None, None)],
        ))
        .unwrap();
        assert!(s.entries.is_empty());
        assert_eq!(s.skipped[0].1, Skipped::EndedWithoutTime);

        // a parked identity: its keys as their own records say
        let s = run(&identity("alice", "parked", vec![lapsed])).unwrap();
        assert_eq!(s.entries.len(), 1);
        assert_eq!(s.entries[0].valid_before, Some(at("2026-11-25T00:00:00Z")));
    }

    /// R-2 (FTR-022's statuses): a provisional key, or any key of a provisional identity, gets
    /// no entry: it was never published, so no mirror could give the same bytes.
    #[test]
    fn provisional_keys_get_no_entry() {
        let s = run(&identity(
            "alice",
            "active",
            vec![key_json(0, "provisional", None, None)],
        ))
        .unwrap();
        assert!(s.entries.is_empty() && s.revoked.is_empty());
        assert_eq!(s.skipped, [(fp_of(KEYS[0]), Skipped::NotPublished)]);

        let s = run(&identity(
            "alice",
            "provisional",
            vec![key_json(0, "active", None, None)],
        ))
        .unwrap();
        assert!(s.entries.is_empty());
        assert_eq!(s.skipped, [(fp_of(KEYS[0]), Skipped::NotPublished)]);
    }
}
