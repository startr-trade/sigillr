//! Allowed-signers entries and the revocation list, built from lookup answers (FTR-005 T2). Pure: no I/O.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use sigillr_client::{
    IdentityLookup, IdentityStatus, KeyEntry, KeyStatus, KeyType, KeyUsage, Proofing,
};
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

/// True when a revoked key must be listed revoked for git: reason `key_compromise`, or any code this
/// client does not know. False only for `retired` and `identity_disabled`.
pub fn listed_revoked(reason: &str) -> bool {
    !matches!(reason, "retired" | "identity_disabled")
}

/// The public key text of an answer's key.
///
/// FEAT-021's key answer does not yet carry `public_key` on the client's types (FTR-005 T1 adds it to
/// the service, and the client follows when FEAT-021's Design is corrected). Until then this returns
/// `None`, so [`entries`] fails closed with `MissingPublicKey`; [`entries_with`] takes the text from the
/// caller. When the client's `KeyEntry` gains the field, this is the one function to change.
fn public_key_text(_key: &KeyEntry) -> Option<&str> {
    None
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

/// Parse `text`, require its SHA-256 fingerprint to equal `fingerprint`, and re-emit `<algorithm> <base64>`.
fn checked_key(fingerprint: &str, text: &str) -> Result<String, SignersError> {
    let mut key = PublicKey::from_openssh(text)
        .map_err(|_| SignersError::BadPublicKey(clean(fingerprint)))?;
    let digest = key
        .fingerprint(ssh_key::HashAlg::Sha256)
        .as_bytes()
        .to_vec();
    let mut hex = String::from("ssh:");
    for b in &digest {
        let _ = write!(hex, "{b:02x}");
    }
    if hex != fingerprint {
        return Err(SignersError::FingerprintMismatch(clean(fingerprint)));
    }
    key.set_comment("");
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
        "# registry commit {}; written by sigillr {}; re-run to refresh, do not edit",
        clean(&commits.join(", ")),
        env!("CARGO_PKG_VERSION")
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

    const KEYS: [&str; 3] = [
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINdulTqgZ8iDkjAV1pdLSrjy/8NnqfJRXdXICfkd1A5K",
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAILrLvntqmHRJzuBjrPitKtbBxhSJLUZyRIHAayPRXLQg",
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIID4mRe+yPcvzjsHJ0R62WxbNcfKZdt5+31bsHD/y5s9",
    ];
    const HOST: &str = "sigillr.provr.dev";

    fn fp_of(text: &str) -> String {
        let k = PublicKey::from_openssh(text).unwrap();
        let mut s = String::from("ssh:");
        for b in k.fingerprint(ssh_key::HashAlg::Sha256).as_bytes() {
            let _ = write!(s, "{b:02x}");
        }
        s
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
            "issuer": "self-signed"
        })
    }

    fn identity(user: &str, status: &str, keys: Vec<serde_json::Value>) -> IdentityLookup {
        serde_json::from_value(json!({
            "identity": {"user_id": user, "kind": "person", "proofing": "self-asserted", "status": status},
            "keys": keys, "registry_commit": "3f2a", "checked_at": "2026-11-27T10:00:00Z",
            "cache_max_age": 60, "instance": "https://sigillr.provr.dev"
        }))
        .unwrap()
    }

    /// Public key text by fingerprint, standing in for the field the client's types do not yet carry.
    fn run(id: &IdentityLookup) -> Result<IdentitySigners, SignersError> {
        entries_with(id, HOST, |k| {
            KEYS.iter().copied().find(|t| fp_of(t) == k.fingerprint)
        })
    }

    fn at(s: &str) -> OffsetDateTime {
        OffsetDateTime::parse(s, &time::format_description::well_known::Rfc3339).unwrap()
    }

    fn commits() -> BTreeSet<String> {
        ["3f2a".to_string()].into()
    }

    #[test]
    fn allowed_signers_line_format() {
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
            ],
        );
        let s = run(&id).unwrap();
        let mut sorted = [fp_of(KEYS[0]), fp_of(KEYS[1]), fp_of(KEYS[2])];
        sorted.sort();
        assert_eq!(
            s.entries
                .iter()
                .map(|e| e.fingerprint.clone())
                .collect::<Vec<_>>(),
            sorted
        );
        let text = render_signers("https://sigillr.provr.dev", &commits(), &[s]);
        assert!(text.starts_with("# sigillr allowed-signers for https://sigillr.provr.dev\n# registry commit 3f2a; written by sigillr "));
        assert!(text.contains("\n# alice (active, self-asserted)\n"));
        assert!(text.ends_with('\n'));
        let l0 = format!("alice@{HOST} namespaces=\"git\" {}\n", KEYS[0]);
        let l1 = format!(
            "alice@{HOST} namespaces=\"git\",valid-before=\"20261126143000Z\" {}\n",
            KEYS[1]
        );
        let l2 = format!(
            "# revoked {}: key_compromise; listed in the revocation file\nalice@{HOST} namespaces=\"git\",valid-before=\"20261120090000Z\" {}\n",
            fp_of(KEYS[2]),
            KEYS[2]
        );
        for l in [l0, l1, l2] {
            assert!(text.contains(&l), "missing {l:?} in {text}");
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
        let r = entries(&id, HOST);
        assert!(matches!(r, Err(SignersError::MissingPublicKey(_))));
    }

    #[test]
    fn signature_after_revocation_fails() {
        // The entry half of R-2: a key revoked at T ends at T, so a signature made after T fails git's check.
        let id = identity(
            "alice",
            "active",
            vec![key_json(
                0,
                "revoked",
                None,
                Some(("2026-11-20T09:00:00Z", "retired")),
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
        assert!(!listed_revoked("retired"));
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
                key_json(
                    1,
                    "revoked",
                    None,
                    Some(("2026-11-20T09:00:00Z", "retired")),
                ),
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
}
