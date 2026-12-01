//! `sigillr verify-commit` (FTR-005): verifies one commit's SSH signature in-process and prints the
//! identity, status and registry commit behind its key.
//!
//! Exit codes: 0 verified; 1 unsigned, bad or unsupported signature, unbound key, or not valid; 3 the
//! registry gave no usable answer; 4 local (git missing, not a repository, no such commit); 78
//! configuration.

use std::path::PathBuf;
use std::process::ExitCode;

use serde::Serialize;
use serde_json::{Value, json};
use sigillr_client::{
    CaStatus, IdentityStatus, KeyLookup, KeyStatus, KeyType, Lookup, Proofing, Source,
};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use crate::git::commit::{config_get, read_commit};
use crate::git::signature::{SigKind, kind, verify_ssh};
use crate::git::signers::listed_revoked;
use crate::registry_client::{self, RegistryArgs};

/// The arguments of `sigillr verify-commit`.
#[derive(Debug, clap::Args)]
pub struct VerifyCommitArgs {
    /// The commit to check; a tag is peeled to its commit.
    #[arg(default_value = "HEAD")]
    pub rev: String,
    /// The repository (git finds it upward from here). Default: the current directory.
    #[arg(long, value_name = "PATH")]
    pub repo: Option<PathBuf>,
    /// Judge the key at the commit's committer date, as git does with the exported files, instead
    /// of now.
    #[arg(long)]
    pub at_commit_date: bool,
    /// Print one JSON object instead of text.
    #[arg(long)]
    pub json: bool,
    #[command(flatten)]
    pub registry: RegistryArgs,
}

/// When the key is judged.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Judged {
    /// Now (the default): cannot be backdated.
    Now,
    /// At the committer date, as git judges with the exported pair.
    CommitDate,
}

/// Whether the key counts for the commit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    Verified,
    /// The reason line.
    NotValid(String),
}

fn rfc(t: OffsetDateTime) -> String {
    t.to_offset(time::UtcOffset::UTC)
        .format(&Rfc3339)
        .unwrap_or_default()
}

/// A wire value's own word (`not_yet_valid`, `self-asserted`), with control characters replaced.
fn word<T: Serialize>(x: &T) -> String {
    match serde_json::to_value(x) {
        Ok(Value::String(s)) => clean(&s),
        _ => "unknown".into(),
    }
}

fn clean(s: &str) -> String {
    s.chars()
        .map(|c| if c.is_control() { '?' } else { c })
        .collect()
}

/// Why a key in `status` does not count, or `None` when the status is active.
fn status_reason(key: &KeyLookup, status: KeyStatus) -> Option<String> {
    match status {
        KeyStatus::Active => None,
        KeyStatus::Revoked => Some(match &key.revoked {
            Some(r) => format!("revoked at {} ({})", rfc(r.at), clean(&r.reason)),
            None => "revoked".into(),
        }),
        KeyStatus::Expired => Some(match key.not_after {
            Some(t) => format!("expired at {}", rfc(t)),
            None => "expired".into(),
        }),
        KeyStatus::NotYetValid => Some(format!("not yet valid until {}", rfc(key.not_before))),
        // FTR-022: the binding's end passed; a confirmation by login makes it valid again
        KeyStatus::Lapsed => Some(match key.binding_until {
            Some(t) => format!("lapsed at {}", rfc(t)),
            None => "lapsed".into(),
        }),
        other => Some(format!("status {} not understood", word(&other))),
    }
}

fn ca_reason(key: &KeyLookup) -> Option<String> {
    match key.ca_status {
        None | Some(CaStatus::Good) => None,
        Some(c) => Some(format!("ca status {}", word(&c))),
    }
}

fn identity_live(s: IdentityStatus) -> bool {
    matches!(s, IdentityStatus::Active | IdentityStatus::Disabling)
}

/// The verdict rule; pure.
///
/// - `Now`: verified when [`KeyLookup::is_valid`] holds (status `active`, identity `active` or
///   `disabling`, `ca_status` absent or `good`, a known key type).
/// - `CommitDate`: verified when the status at `committer_time` is `active`, a revoked key is not
///   listed revoked for git, the identity is `active`, `disabling` or `parked` or the key carries
///   a `revoked` block (a disabled identity's keys end when the disable completes), and
///   `ca_status` is absent or `good`.
pub fn verdict(key: &KeyLookup, committer_time: OffsetDateTime, judged: Judged) -> Verdict {
    let not = Verdict::NotValid;
    match judged {
        Judged::Now => {
            if let Some(r) = status_reason(key, key.status) {
                return not(r);
            }
            if !identity_live(key.identity.status) {
                return not(format!("identity {}", word(&key.identity.status)));
            }
            if let Some(r) = ca_reason(key) {
                return not(r);
            }
            if key.key_type == KeyType::Other || !key.is_valid() {
                return not(format!("status {} not understood", word(&key.status)));
            }
            Verdict::Verified
        }
        Judged::CommitDate => {
            if let Some(r) = key.revoked.as_ref().filter(|r| listed_revoked(&r.reason)) {
                return not(format!("listed revoked for git: {}", clean(&r.reason)));
            }
            if let Some(r) = status_reason(key, key.status_at(committer_time)) {
                return not(r);
            }
            // a parked identity's keys end as their own records say (FTR-022), as in the export
            if !identity_live(key.identity.status)
                && key.identity.status != IdentityStatus::Parked
                && key.revoked.is_none()
            {
                return not(format!("identity {}", word(&key.identity.status)));
            }
            if let Some(r) = ca_reason(key) {
                return not(r);
            }
            if key.key_type == KeyType::Other {
                return not("status other not understood".into());
            }
            Verdict::Verified
        }
    }
}

/// Everything one run found; printed as text or JSON.
struct Report {
    commit: String,
    committer_time: OffsetDateTime,
    judged: Judged,
    signature: Option<(&'static str, bool)>,
    key: Option<String>,
    algorithm: Option<String>,
    instance: Option<String>,
    lookup: Option<(KeyLookup, Source)>,
    mirror_url: Option<String>,
    result: &'static str,
    reason: Option<String>,
}

impl Report {
    fn json(&self) -> Value {
        let l = self.lookup.as_ref().map(|(k, _)| k);
        let revoked = l
            .and_then(|k| k.revoked.as_ref())
            .map(|r| json!({"at": rfc(r.at), "by": word(&r.by), "reason": clean(&r.reason)}));
        json!({
            "commit": self.commit,
            "signature": self.signature.map(|(k, v)| json!({"kind": k, "valid": v})),
            "key": self.key,
            "algorithm": self.algorithm,
            "user_id": l.map(|k| k.user_id.clone()),
            "instance": self.instance,
            "status": l.map(|k| word(&k.status)),
            "status_at_commit": l.map(|k| word(&k.status_at(self.committer_time))),
            "judged": match self.judged { Judged::Now => "now", Judged::CommitDate => "commit_date" },
            "revoked": revoked,
            "listed_revoked": l.map(|k| k.revoked.as_ref().is_some_and(|r| listed_revoked(&r.reason))),
            "committer_time": rfc(self.committer_time),
            "proofing": l.map(|k| word(&k.identity.proofing)),
            "registry_commit": l.map(|k| k.registry_commit.clone()),
            "checked_at": l.map(|k| rfc(k.checked_at)),
            "source": self.lookup.as_ref().map(|(_, s)| match s { Source::Online => "online", Source::Mirror => "mirror" }),
            "mirror": l.and_then(|k| k.mirror.as_ref()).map(|m| json!({
                "url": self.mirror_url, "synced_at": rfc(m.synced_at), "stale": m.stale
            })),
            "result": self.result,
            "reason": self.reason,
        })
    }

    fn text(&self) -> String {
        let mut out = String::new();
        let mut line = |name: &str, value: &str| {
            out.push_str(&format!("{name:<11}{value}\n"));
        };
        line("commit", &self.commit);
        line(
            "signature",
            &match self.signature {
                None => "none".to_owned(),
                Some((k, true)) => format!("{k}, valid"),
                Some((k, false)) if self.result == "unsupported_signature" => {
                    format!("{k}, not checked")
                }
                Some((k, false)) => format!("{k}, invalid"),
            },
        );
        if let Some(fp) = &self.key {
            line(
                "key",
                &format!("{fp} ({})", self.algorithm.as_deref().unwrap_or("?")),
            );
        }
        if let Some((k, source)) = &self.lookup {
            line("user_id", &k.user_id);
            line("instance", self.instance.as_deref().unwrap_or(&k.instance));
            line(
                "status",
                &format!(
                    "{} (at the commit date {}: {})",
                    word(&k.status),
                    rfc(self.committer_time),
                    word(&k.status_at(self.committer_time))
                ),
            );
            if let Some(r) = &k.revoked {
                line(
                    "revoked",
                    &format!(
                        "{}'s key, at {} by {}, reason {}",
                        k.user_id,
                        rfc(r.at),
                        word(&r.by),
                        clean(&r.reason)
                    ),
                );
                if listed_revoked(&r.reason) {
                    line(
                        "warning",
                        &format!(
                            "the key's revocation ({}) means no signature made with it can be trusted, whatever its date",
                            clean(&r.reason)
                        ),
                    );
                }
            }
            line(
                "judged",
                match self.judged {
                    Judged::Now => "now",
                    Judged::CommitDate => "at the commit date",
                },
            );
            line("proofing", &proofing(k.identity.proofing));
            line(
                "registry",
                &format!("{} read {}", k.registry_commit, rfc(k.checked_at)),
            );
            line(
                "source",
                &match (source, &k.mirror) {
                    (Source::Mirror, Some(m)) => format!(
                        "mirror {} synced {}{}",
                        self.mirror_url.as_deref().unwrap_or(&m.upstream),
                        rfc(m.synced_at),
                        if m.stale { " [stale]" } else { "" }
                    ),
                    (Source::Mirror, None) => "mirror".into(),
                    (Source::Online, _) => "online".into(),
                },
            );
        } else if let Some(i) = &self.instance {
            line("instance", i);
        }
        line(
            "result",
            &match &self.reason {
                None => self.result.to_owned(),
                Some(r) => format!("{}: {r}", self.result),
            },
        );
        out
    }
}

fn proofing(p: Proofing) -> String {
    word(&p)
}

fn fail(code: u8, msg: impl std::fmt::Display) -> ExitCode {
    eprintln!("error: {msg}");
    ExitCode::from(code)
}

/// Prints the report (text or JSON); a failing result also prints one `error:` line to stderr.
fn finish(report: Report, json: bool) -> ExitCode {
    if json {
        println!("{}", report.json());
    } else {
        print!("{}", report.text());
    }
    match &report.reason {
        None => ExitCode::SUCCESS,
        Some(r) => {
            eprintln!("error: {}: {r}", report.result);
            ExitCode::from(1)
        }
    }
}

/// Runs `sigillr verify-commit`.
pub fn run(args: VerifyCommitArgs) -> ExitCode {
    let repo = match &args.repo {
        Some(r) => r.clone(),
        None => std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")),
    };
    let (client, resolved) =
        match registry_client::client(&args.registry, &|k| config_get(&repo, k).ok().flatten()) {
            Ok(c) => c,
            Err(e) => return fail(e.exit_code(), e),
        };
    let commit = match read_commit(&repo, &args.rev) {
        Ok(c) => c,
        Err(e) => return fail(4, e),
    };
    let judged = if args.at_commit_date {
        Judged::CommitDate
    } else {
        Judged::Now
    };
    let mut report = Report {
        commit: commit.id.clone(),
        committer_time: commit.committer_time,
        judged,
        signature: None,
        key: None,
        algorithm: None,
        instance: None,
        lookup: None,
        mirror_url: resolved.mirror.clone(),
        result: "unsigned",
        reason: Some("the commit is not signed".into()),
    };
    let Some(armored) = commit.signature.as_deref() else {
        return finish(report, args.json);
    };
    report.instance = Some(resolved.instance.clone());
    match kind(armored) {
        Some(SigKind::Ssh) => {}
        other => {
            report.result = "unsupported_signature";
            let (k, why) = match other {
                Some(SigKind::Pgp) => (
                    "pgp",
                    "only SSH signatures are checked; GPG keys cannot be bound in this release",
                ),
                Some(SigKind::X509) => ("x509", "only SSH signatures are checked"),
                _ => ("unknown", "only SSH signatures are checked"),
            };
            report.signature = Some((k, false));
            report.reason = Some(why.into());
            return finish(report, args.json);
        }
    }
    let signer = match verify_ssh(armored, &commit.payload) {
        Ok(s) => s,
        Err(e) => {
            report.signature = Some(("ssh", false));
            report.result = "bad_signature";
            report.reason = Some(e.to_string());
            return finish(report, args.json);
        }
    };
    report.signature = Some(("ssh", true));
    report.key = Some(signer.fingerprint.clone());
    report.algorithm = Some(signer.algorithm.clone());
    let answer = match client.key(&signer.fingerprint) {
        Ok(a) => a,
        Err(e) => {
            let (code, text) = registry_client::lookup_failure(&e);
            return fail(code, text);
        }
    };
    let key = match answer.result {
        Lookup::Found(k) => k,
        Lookup::NotFound(_) => {
            report.result = "unbound";
            report.reason = Some(format!(
                "key {} is not bound to any identity at {}",
                signer.fingerprint, resolved.instance
            ));
            return finish(report, args.json);
        }
    };
    let v = verdict(&key, commit.committer_time, judged);
    report.lookup = Some((key, answer.source));
    match v {
        Verdict::Verified => {
            report.result = "verified";
            report.reason = None;
        }
        Verdict::NotValid(r) => {
            report.result = "not_valid";
            report.reason = Some(r);
        }
    }
    finish(report, args.json)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(s: &str) -> OffsetDateTime {
        OffsetDateTime::parse(s, &Rfc3339).unwrap()
    }

    /// A key answer: bound 2026-11-01, `status` at 2026-11-27, revoked at 2026-11-20 with `reason`
    /// when given, identity `identity`, CA status `ca`.
    fn key(status: &str, reason: Option<&str>, identity: &str, ca: Option<&str>) -> KeyLookup {
        let mut v = json!({
            "fingerprint": format!("ssh:{}", "ab".repeat(32)), "key_type": "ssh",
            "algorithm": "ssh-ed25519", "usage": "signing", "status": status,
            "not_before": "2026-11-01T00:00:00Z", "not_after": null,
            "revoked": reason.map(|r| json!({"at": "2026-11-20T09:00:00Z", "by": "user", "reason": r})),
            "issuer": "self-signed", "user_id": "alice",
            "identity": {"user_id": "alice", "kind": "person", "proofing": "self-asserted", "status": identity},
            "registry_commit": "3f2a", "checked_at": "2026-11-27T10:00:00Z", "cache_max_age": 60,
            "instance": "https://sigillr.test"
        });
        if let Some(c) = ca {
            v["ca_status"] = json!(c);
        }
        serde_json::from_value(v).unwrap()
    }

    #[test]
    fn verdict_now_and_at_commit_date() {
        let before = at("2026-11-20T08:00:00Z");
        let after = at("2026-11-20T10:00:00Z");
        use Judged::*;
        let ok = Verdict::Verified;
        let is_not = |v: Verdict, start: &str| match v {
            Verdict::NotValid(r) => assert!(r.starts_with(start), "{r:?} for {start:?}"),
            Verdict::Verified => panic!("verified, wanted {start:?}"),
        };

        let active = key("active", None, "active", None);
        assert_eq!(verdict(&active, before, Now), ok);
        assert_eq!(verdict(&active, before, CommitDate), ok);
        // Before the key was bound, at the commit date: not yet valid.
        is_not(
            verdict(&active, at("2026-10-01T00:00:00Z"), CommitDate),
            "not yet valid until 2026-11-01T00:00:00Z",
        );

        // Revoked as `user`: not valid now; at the commit date valid before the revocation only.
        let user = key("revoked", Some("user"), "active", None);
        is_not(
            verdict(&user, before, Now),
            "revoked at 2026-11-20T09:00:00Z (user)",
        );
        assert_eq!(verdict(&user, before, CommitDate), ok);
        is_not(verdict(&user, after, CommitDate), "revoked at");

        // Compromised, and an unknown code (fail closed): never valid.
        for code in ["key_compromise", "holder"] {
            let k = key("revoked", Some(code), "active", None);
            is_not(verdict(&k, before, Now), "revoked at");
            is_not(
                verdict(&k, before, CommitDate),
                &format!("listed revoked for git: {code}"),
            );
        }

        // A disabled identity: its keys revoked as `identity_disabled` count at the commit date
        // before the revocation; a key with no revocation block does not.
        let disabled = key("revoked", Some("identity_disabled"), "disabled", None);
        is_not(verdict(&disabled, before, Now), "revoked at");
        assert_eq!(verdict(&disabled, before, CommitDate), ok);
        let unrevoked = key("active", None, "disabled", None);
        is_not(verdict(&unrevoked, before, Now), "identity disabled");
        is_not(verdict(&unrevoked, before, CommitDate), "identity disabled");

        // A CA status of `held` is never valid.
        let held = key("active", None, "active", Some("held"));
        is_not(verdict(&held, before, Now), "ca status held");
        is_not(verdict(&held, before, CommitDate), "ca status held");

        // A status this client does not know.
        let odd = key("frozen", None, "active", None);
        is_not(verdict(&odd, before, Now), "status other not understood");
        is_not(
            verdict(&odd, before, CommitDate),
            "status other not understood",
        );
    }
}
