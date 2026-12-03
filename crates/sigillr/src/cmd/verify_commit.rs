//! `sigillr verify-commit` (FTR-005): verifies one commit's SSH signature in-process and prints the
//! identity, status and registry commit behind its key.
//!
//! With `--org` (FTR-036) the signer must also be a member of that organisation: judged now, or at
//! a trusted time when an RFC 3161 token, a Sigstore bundle or a forge statement over the commit
//! object is given; never at the commit's own date.
//!
//! Exit codes: 0 verified; 1 unsigned, bad or unsupported signature, unbound key, not valid, not a
//! member, or a bad trusted time; 2 usage; 3 the registry gave no usable answer; 4 local (git
//! missing, not a repository, no such commit, an evidence file that cannot be read); 78
//! configuration.

use std::path::PathBuf;
use std::process::ExitCode;

use serde::Serialize;
use serde_json::{Value, json};
use sigillr_client::{
    CaStatus, Client, IdentityStatus, KeyLookup, KeyStatus, KeyType, Lookup, MemberAtVerdict,
    Proofing, Source, TimeError, TrustedTime,
};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use crate::git::commit::{config_get, raw_object, read_commit};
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
    /// Also require the signer to be a member of this organisation: now, or at the trusted time
    /// one of the next three options gives (FTR-036).
    #[arg(long, value_name = "USER_ID")]
    pub org: Option<String>,
    /// An RFC 3161 time-stamp response or token (DER) over the commit object.
    #[arg(long, value_name = "PATH", requires = "org", group = "trusted")]
    pub timestamp: Option<PathBuf>,
    /// A Sigstore bundle (JSON) whose signature is over the commit object.
    #[arg(long, value_name = "PATH", requires = "org", group = "trusted")]
    pub sigstore_bundle: Option<PathBuf>,
    /// A forge statement (JSON) naming the commit object, by the organisation's forge.
    #[arg(long, value_name = "PATH", requires_all = ["org", "forge_signature"], group = "trusted")]
    pub forge_attestation: Option<PathBuf>,
    /// The SSH signature (namespace `sigillr-forge-time`) of the forge statement.
    #[arg(long, value_name = "PATH", requires = "forge_attestation")]
    pub forge_signature: Option<PathBuf>,
    /// A PEM file of TSA root certificates; repeatable. Else git config sigillr.tsaRoots.
    #[arg(long, value_name = "PATH")]
    pub tsa_roots: Vec<PathBuf>,
    /// A PEM public key of a transparency log; repeatable. Else git config sigillr.rekorKeys.
    #[arg(long, value_name = "PATH")]
    pub rekor_key: Vec<PathBuf>,
    #[command(flatten)]
    pub registry: RegistryArgs,
}

/// The membership check of `--org` (FTR-036).
struct Membership {
    org: String,
    /// `None`: judged now.
    time: Option<TrustedTime>,
    member: bool,
    verdict: String,
    reason: Option<String>,
    registry_commit: String,
}

impl Membership {
    fn json(&self) -> Value {
        json!({
            "org": self.org,
            "judged": if self.time.is_some() { "trusted_time" } else { "now" },
            "time": self.time.as_ref().map(|t| json!({
                "earliest": rfc(t.earliest()), "latest": rfc(t.latest()),
                "source": clean(&t.source().to_string()),
            })),
            "member": self.member,
            "verdict": self.verdict,
            "reason": self.reason,
            "registry_commit": self.registry_commit,
        })
    }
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
    membership: Option<Membership>,
    /// `--at-commit-date` with `--org` and no trusted time: the report says membership was
    /// judged now.
    membership_now_note: bool,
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
            "membership": self.membership.as_ref().map(Membership::json),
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
        if let Some(m) = &self.membership {
            line("org", &m.org);
            line(
                "member",
                &match (&m.reason, m.member) {
                    (_, true) => "yes".to_owned(),
                    (Some(r), false) => format!("no: {r}"),
                    (None, false) => "no".to_owned(),
                },
            );
            line(
                "membership",
                &match &m.time {
                    None => "judged now".to_owned(),
                    Some(t) => format!(
                        "judged at {}..{} UTC from {}",
                        rfc(t.earliest()),
                        rfc(t.latest()),
                        clean(&t.source().to_string())
                    ),
                },
            );
            if self.membership_now_note {
                line(
                    "note",
                    "membership judged now: a commit's own date is never used for membership",
                );
            }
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
        membership: None,
        membership_now_note: false,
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
    let user = key.user_id.clone();
    report.lookup = Some((key, answer.source));
    match v {
        Verdict::Verified => {
            report.result = "verified";
            report.reason = None;
        }
        Verdict::NotValid(r) => {
            report.result = "not_valid";
            report.reason = Some(r);
            return finish(report, args.json);
        }
    }
    let Some(org) = args.org.as_deref() else {
        return finish(report, args.json);
    };
    let org = org.trim().to_lowercase();
    match membership(&args, &repo, &client, &org, &user, &commit.id) {
        Ok(m) => {
            if !m.member {
                report.result = if m.verdict == "bad_trusted_time" {
                    "bad_trusted_time"
                } else {
                    "not_a_member"
                };
                report.reason = m.reason.clone();
            }
            report.membership_now_note = args.at_commit_date && m.time.is_none();
            report.membership = Some(m);
            finish(report, args.json)
        }
        Err(Stop(code, text)) => fail(code, text),
    }
}

/// An exit before the report: its code and text.
struct Stop(u8, String);

/// The evidence file `p`, refused before reading when larger than `max`.
fn evidence(
    p: &std::path::Path,
    what: &'static str,
    max: usize,
) -> Result<Result<Vec<u8>, TimeError>, Stop> {
    let len = std::fs::metadata(p)
        .map_err(|e| Stop(4, format!("{}: {e}", p.display())))?
        .len();
    if len > max as u64 {
        return Ok(Err(TimeError::TooLarge { what, max }));
    }
    std::fs::read(p)
        .map(Ok)
        .map_err(|e| Stop(4, format!("{}: {e}", p.display())))
}

/// The trusted time the options give, over the commit object `subject`; `None` without one.
fn trusted_time(
    args: &VerifyCommitArgs,
    repo: &std::path::Path,
    client: &Client,
    subject: &[u8],
) -> Result<Option<Result<TrustedTime, TimeError>>, Stop> {
    let anchors = || {
        crate::registry_client::time_anchors(&args.tsa_roots, &args.rekor_key, &|k| {
            config_get(repo, k).ok().flatten()
        })
        .map_err(|e| Stop(78, e))
    };
    if let Some(p) = &args.timestamp {
        let token = match evidence(p, "RFC 3161 token", 16 * 1024)? {
            Ok(b) => b,
            Err(e) => return Ok(Some(Err(e))),
        };
        return Ok(Some(TrustedTime::from_rfc3161(
            &token,
            subject,
            &anchors()?,
        )));
    }
    if let Some(p) = &args.sigstore_bundle {
        let bundle = match evidence(p, "Sigstore bundle", 128 * 1024)? {
            Ok(b) => b,
            Err(e) => return Ok(Some(Err(e))),
        };
        return Ok(Some(TrustedTime::from_sigstore_bundle(
            &bundle,
            subject,
            &anchors()?,
        )));
    }
    if let (Some(st), Some(sig)) = (&args.forge_attestation, &args.forge_signature) {
        let statement = match evidence(st, "forge statement", 4 * 1024)? {
            Ok(b) => b,
            Err(e) => return Ok(Some(Err(e))),
        };
        let signature = match evidence(sig, "forge signature", 8 * 1024)? {
            Ok(b) => b,
            Err(e) => return Ok(Some(Err(e))),
        };
        let signature = String::from_utf8_lossy(&signature).into_owned();
        return Ok(Some(
            client.trusted_time_from_forge(&statement, &signature, subject),
        ));
    }
    Ok(None)
}

/// Why a verdict is not membership, in words.
fn verdict_reason(org: &str, user: &str, v: &MemberAtVerdict) -> String {
    match v {
        MemberAtVerdict::VouchingWithdrawn { from } => format!(
            "{org} stopped vouching for {user} from {} (removed for cause)",
            rfc(*from)
        ),
        MemberAtVerdict::NeverMember => format!("{user} was never a member of {org}"),
        MemberAtVerdict::NotYetMember { joined } => format!(
            "{user} was not yet a member of {org}: joined {}",
            rfc(*joined)
        ),
        MemberAtVerdict::Ended { at, reason } => format!(
            "{user}'s membership of {org} ended at {} ({reason})",
            rfc(*at)
        ),
        other => format!("{user} was not a member of {org}: {other}"),
    }
}

/// The membership check: now without a trusted time, else at it. A registry that gives no
/// usable answer stops with exit 3.
fn membership(
    args: &VerifyCommitArgs,
    repo: &std::path::Path,
    client: &Client,
    org: &str,
    user: &str,
    commit_id: &str,
) -> Result<Membership, Stop> {
    let lookup = |e: &sigillr_client::Error| {
        let (code, text) = crate::registry_client::lookup_failure(e);
        Stop(code, text)
    };
    let any_time = args.timestamp.is_some()
        || args.sigstore_bundle.is_some()
        || args.forge_attestation.is_some();
    if !any_time {
        let now = client.member_now(org, user).map_err(|e| lookup(&e))?;
        return Ok(Membership {
            org: org.to_owned(),
            time: None,
            member: now.member,
            verdict: if now.member { "member" } else { "not_a_member" }.to_owned(),
            reason: (!now.member).then(|| format!("{user} is not a member of {org} now")),
            registry_commit: now.registry_commit,
        });
    }
    let subject = raw_object(repo, commit_id).map_err(|e| Stop(4, e.to_string()))?;
    let bad = |e: TimeError| Membership {
        org: org.to_owned(),
        time: None,
        member: false,
        verdict: "bad_trusted_time".to_owned(),
        reason: Some(e.to_string()),
        registry_commit: String::new(),
    };
    let t = match trusted_time(args, repo, client, &subject)? {
        Some(Ok(t)) => t,
        Some(Err(TimeError::Lookup(e))) => return Err(lookup(&e)),
        Some(Err(e)) => return Ok(bad(e)),
        None => unreachable!("a trusted time option is given"),
    };
    let at = match client.member_at(org, user, &t) {
        Ok(a) => a,
        Err(TimeError::Lookup(e)) => return Err(lookup(&e)),
        Err(e) => {
            let mut m = bad(e);
            m.time = Some(t);
            return Ok(m);
        }
    };
    let (member, verdict, reason) = match (&at.verdict, at.org_status_now) {
        (_, s) if s != IdentityStatus::Active => (
            false,
            "org_not_active".to_owned(),
            Some(format!("{org} is {} now", word(&s))),
        ),
        (MemberAtVerdict::Member { .. }, _) => (true, "member".to_owned(), None),
        (v, _) => (
            false,
            verdict_word(v).to_owned(),
            Some(verdict_reason(org, user, v)),
        ),
    };
    Ok(Membership {
        org: org.to_owned(),
        time: Some(t),
        member,
        verdict,
        reason,
        registry_commit: at.registry_commit,
    })
}

fn verdict_word(v: &MemberAtVerdict) -> &'static str {
    match v {
        MemberAtVerdict::Member { .. } => "member",
        MemberAtVerdict::NeverMember => "never_member",
        MemberAtVerdict::NotYetMember { .. } => "not_yet_member",
        MemberAtVerdict::Ended { .. } => "ended",
        MemberAtVerdict::VouchingWithdrawn { .. } => "vouching_withdrawn",
        _ => "not_a_member",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(clap::Parser)]
    struct Cli {
        #[command(flatten)]
        args: VerifyCommitArgs,
    }

    /// FTR-036 R-13: the trusted-time options need `--org`, the forge statement needs its
    /// signature, and only one trusted time is given.
    #[test]
    fn verify_commit_time_flags_need_org() {
        use clap::Parser;
        let parse = |a: &[&str]| Cli::try_parse_from(std::iter::once("x").chain(a.iter().copied()));
        for a in [
            &["--timestamp", "t.tsr"][..],
            &["--sigstore-bundle", "b.json"],
            &[
                "--forge-attestation",
                "s.json",
                "--forge-signature",
                "s.sig",
            ],
            &["--org", "acme", "--forge-attestation", "s.json"],
            &[
                "--org",
                "acme",
                "--timestamp",
                "t.tsr",
                "--sigstore-bundle",
                "b.json",
            ],
        ] {
            let e = parse(a).err().unwrap_or_else(|| panic!("{a:?} parsed"));
            assert_eq!(e.exit_code(), 2, "{a:?}");
        }
        for a in [
            &["--org", "acme"][..],
            &[
                "--org",
                "acme",
                "--timestamp",
                "t.tsr",
                "--tsa-roots",
                "r.pem",
            ],
            &[
                "--org",
                "acme",
                "--forge-attestation",
                "s.json",
                "--forge-signature",
                "s.sig",
            ],
        ] {
            assert!(parse(a).is_ok(), "{a:?}");
        }
    }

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
