//! An organisation proves control of a domain (FTR-030).
//!
//! An organisation's admin (or the organisation's own login) starts a proof ([`begin`]) and gets
//! a challenge value chosen by this service; they place it in a DNS TXT record at
//! `_sigillr.<domain>` or in `https://<domain>/.well-known/sigillr-verify.txt`, and [`verify`]
//! reads it back through a [`DomainChecker`]. On success the organisation's record gets level
//! `verified` and a proof block (basis `domain`, the domain, the dates) in one commit with a
//! `verify` op, under the permanence notice. The challenge value and the check state stay in the
//! private store: a failing check commits nothing. The [`recheck_job`] re-checks verified
//! domains, renews a proof near its end and, after the grace window of failures or at its end,
//! commits a lapse. People stay self-asserted.

use std::sync::Arc;

use async_trait::async_trait;
use futures::StreamExt;
use sigillr_model::{
    Actor, AuditEvent, By, CommitId, IdentityRecord, IdentityStatus, Kind, Mapping, OpKind, Proof,
    ProofBasis, Proofing, Subject, UserId,
};
use sigillr_private::{DomainProofRow, DomainProofState, MarkError, PrivateError};
use sigillr_store::{Committed, Precondition, StoreError};
use time::{Duration, OffsetDateTime};

pub use async_trait::async_trait;
pub use sigillr_model::DomainRefusal;

use crate::login::LoggedIn;
use crate::notice::{self, NoticeAck, NoticeRequired};
use crate::orgs::{self, Acting, OrgError};
use crate::publish::{self, PublishError, PublishTarget};
use crate::{AccountDeps, Job, JobError, blocking};

/// The op that records a verification or a renewal (detail `basis`, `domain`, `expires_at`,
/// and `renewed: true` for a renewal).
pub const VERIFY: OpKind = OpKind::new_static("verify");
/// The op that records a lapse (detail `reason`: `check_failed`, `expired` or `removed`).
pub const LAPSE: OpKind = OpKind::new_static("lapse");
/// The re-check job's name; its lock is `job:domain-proof-recheck`.
pub const JOB: &str = "domain-proof-recheck";

/// Audit: an organisation's domain was verified.
pub const ORG_DOMAIN_VERIFIED: &str = "org.domain_verified";
/// Audit: the job renewed a domain proof.
pub const ORG_DOMAIN_RENEWED: &str = "org.domain_renewed";
/// Audit: the job lapsed a domain proof.
pub const ORG_DOMAIN_LAPSED: &str = "org.domain_lapsed";
/// Audit: an admin removed a domain proof.
pub const ORG_DOMAIN_REMOVED: &str = "org.domain_removed";

/// The DNS label the TXT record is placed under.
pub const DNS_LABEL: &str = "_sigillr";
/// The fixed path of the well-known file.
pub const WELL_KNOWN_PATH: &str = "/.well-known/sigillr-verify.txt";
/// What the TXT string and the file hold, before the token.
pub const VALUE_PREFIX: &str = "sigillr-verify=";
/// Each lookup of a probe gives up after this.
pub const CHECK_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);
/// The most bytes of the well-known file read.
pub const BODY_CAP: usize = 512;
/// The most TXT strings read.
pub const TXT_CAP: usize = 16;
/// A manual check waits this long after the previous check of the organisation.
pub const MANUAL_CHECK_EVERY: Duration = Duration::seconds(60);

/// The domain-proof settings: three from the environment, the rest constants of the module.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DomainProofConfig {
    /// How often a verified domain is re-checked (`SIGILLR_DOMAIN_PROOF_RECHECK`, 24 h).
    pub recheck: Duration,
    /// How long failures last before the proof lapses (`SIGILLR_DOMAIN_PROOF_GRACE`, 7 days).
    pub grace: Duration,
    /// The length of one verification (`SIGILLR_DOMAIN_PROOF_LIFE`, 90 days).
    pub life: Duration,
    /// A passing check renews the proof when this much of it is left (7 days).
    pub renew_before: Duration,
    /// How long a challenge stays open (7 days).
    pub pending_life: Duration,
    /// How often the job ticks (15 minutes).
    pub tick: Duration,
    /// The most rows one tick checks (50).
    pub batch: u32,
    /// The most probes in flight in one tick (8).
    pub concurrency: usize,
}

impl Default for DomainProofConfig {
    fn default() -> Self {
        DomainProofConfig {
            recheck: Duration::hours(24),
            grace: Duration::days(7),
            life: Duration::days(90),
            renew_before: Duration::days(7),
            pending_life: Duration::days(7),
            tick: Duration::minutes(15),
            batch: 50,
            concurrency: 8,
        }
    }
}

/// Why a lookup of a [`DomainChecker`] gave no answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CheckFault {
    /// There is no such record or file (NXDOMAIN, no TXT, HTTP 404 or 410).
    NotFound,
    /// The lookup took too long.
    Timeout,
    /// The lookup was refused: a private address, a redirect, another status.
    Refused,
    /// The answer was larger than allowed.
    TooLarge,
    /// The name or host could not be reached.
    Unreachable,
}

/// The network side of a proof: a DNS TXT lookup and a fetch of the well-known file.
#[async_trait]
pub trait DomainChecker: Send + Sync {
    /// The TXT strings at `name`, at most 16, each at most 255 bytes.
    async fn txt(&self, name: &str) -> Result<Vec<String>, CheckFault>;
    /// The body of `GET https://<domain>/.well-known/sigillr-verify.txt`: status 200 only, no
    /// redirect, at most 512 bytes.
    async fn well_known(&self, domain: &str) -> Result<Vec<u8>, CheckFault>;
}

/// What the admin places, and where.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Challenge {
    /// The normalised domain.
    pub domain: String,
    /// The challenge value: 26 lower-case base32 characters.
    pub token: String,
    /// `_sigillr.<domain>`.
    pub dns_name: String,
    /// `sigillr-verify=<token>`.
    pub dns_value: String,
    /// `https://<domain>/.well-known/sigillr-verify.txt`.
    pub url: String,
    /// `sigillr-verify=<token>`.
    pub file_body: String,
    /// When the challenge can no longer be verified.
    pub expires_at: OffsetDateTime,
}

/// How a proof was read back.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Method {
    /// The TXT record.
    Dns,
    /// The well-known file.
    WellKnown,
}

/// The outcome of one probe.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Probe {
    /// The challenge value was found.
    Proven(Method),
    /// Neither the record nor the file exists.
    Absent,
    /// A record or a file exists but holds another value.
    Mismatch,
    /// The record or the file could not be read.
    Unreachable,
}

impl Probe {
    /// The word a failed probe is reported and stored as.
    pub fn word(self) -> &'static str {
        match self {
            Probe::Proven(_) => "proven",
            Probe::Absent => "absent",
            Probe::Mismatch => "mismatch",
            Probe::Unreachable => "unreachable",
        }
    }
}

/// Where a proof stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ProofState {
    /// A challenge is open.
    Pending,
    /// The domain is verified.
    Verified,
}

/// An organisation's proof as its admins see it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProofView {
    /// The domain.
    pub domain: String,
    /// Pending or verified.
    pub state: ProofState,
    /// When it was verified (or last renewed).
    pub verified_at: Option<OffsetDateTime>,
    /// When it ends unless renewed.
    pub expires_at: Option<OffsetDateTime>,
    /// Since when the re-checks have failed; `None` while they pass.
    pub failing_since: Option<OffsetDateTime>,
    /// The open challenge, for a pending proof.
    pub challenge: Option<Challenge>,
}

impl ProofView {
    /// When the proof lapses if the checks keep failing: the end of the grace window or the
    /// proof's end, whichever is first; `None` while the checks pass.
    pub fn lapses_at(&self, cfg: &DomainProofConfig) -> Option<OffsetDateTime> {
        let since = self.failing_since?;
        let by_grace = since + cfg.grace;
        Some(self.expires_at.map_or(by_grace, |e| e.min(by_grace)))
    }
}

/// Why a domain-proof action was refused or failed.
#[derive(Debug, thiserror::Error)]
pub enum DomainProofError {
    /// No domain checker is configured.
    #[error("domain proofs are not available")]
    Unavailable,
    /// The identity is not an active organisation.
    #[error("not an organisation")]
    NotAnOrganisation,
    /// The login may not administer this organisation.
    #[error("not an admin of the organisation")]
    NotAdmin,
    /// The domain was refused.
    #[error("the domain is refused: {0}")]
    BadDomain(DomainRefusal),
    /// Another organisation holds a verified proof of the domain.
    #[error("the domain is verified for another organisation")]
    DomainTaken,
    /// Another domain is verified for this organisation: remove it first.
    #[error("another domain is verified; remove it first")]
    AlreadyVerified,
    /// No open challenge.
    #[error("no open challenge")]
    NoChallenge,
    /// The challenge was not found.
    #[error("the domain is not proven: {}", .0.word())]
    NotProven(Probe),
    /// The previous check was too recent.
    #[error("checked too recently")]
    TooSoon {
        /// How long until the next check is allowed.
        retry_after: Duration,
    },
    /// The permanence notice must be acknowledged first.
    #[error("the permanence notice must be acknowledged first")]
    Notice(NoticeRequired),
    /// The organisation changed concurrently.
    #[error("the organisation changed concurrently")]
    Conflict,
    /// The registry failed.
    #[error("the registry failed: {0}")]
    Store(StoreError),
    /// The private store failed.
    #[error(transparent)]
    Private(PrivateError),
}

impl From<OrgError> for DomainProofError {
    fn from(e: OrgError) -> Self {
        match e {
            OrgError::NotAdmin => DomainProofError::NotAdmin,
            OrgError::Store(e) => DomainProofError::Store(e),
            OrgError::Private(e) => DomainProofError::Private(e),
            OrgError::Conflict => DomainProofError::Conflict,
            _ => DomainProofError::NotAnOrganisation,
        }
    }
}

impl From<PrivateError> for DomainProofError {
    fn from(e: PrivateError) -> Self {
        DomainProofError::Private(e)
    }
}

fn publish_error(e: PublishError) -> DomainProofError {
    match e {
        PublishError::NoticeRequired(n) => DomainProofError::Notice(n),
        PublishError::NotPublished => DomainProofError::NotAnOrganisation,
        PublishError::Store(StoreError::PreconditionFailed(Precondition::OpsHeadIs(_))) => {
            DomainProofError::Conflict
        }
        PublishError::Store(StoreError::PreconditionFailed(Precondition::IdentityStatusIs(_))) => {
            DomainProofError::NotAnOrganisation
        }
        PublishError::Store(e) => DomainProofError::Store(e),
    }
}

/// `t` without its fraction of a second: the dates a proof publishes are whole seconds, so the
/// record and the private row (microseconds) hold the same instants.
fn whole_second(t: OffsetDateTime) -> OffsetDateTime {
    t.replace_nanosecond(0).unwrap_or(t)
}

/// `sigillr-verify=<token>`.
fn value_of(token: &str) -> String {
    format!("{VALUE_PREFIX}{token}")
}

fn challenge_of(row: &DomainProofRow, cfg: &DomainProofConfig) -> Challenge {
    let value = value_of(&row.token);
    Challenge {
        domain: row.domain.clone(),
        token: row.token.clone(),
        dns_name: format!("{DNS_LABEL}.{}", row.domain),
        dns_value: value.clone(),
        url: format!("https://{}{WELL_KNOWN_PATH}", row.domain),
        file_body: value,
        expires_at: row.created_at + cfg.pending_life,
    }
}

fn view_of(row: &DomainProofRow, cfg: &DomainProofConfig) -> ProofView {
    match row.state {
        DomainProofState::Pending => ProofView {
            domain: row.domain.clone(),
            state: ProofState::Pending,
            verified_at: None,
            expires_at: None,
            failing_since: None,
            challenge: Some(challenge_of(row, cfg)),
        },
        DomainProofState::Verified => ProofView {
            domain: row.domain.clone(),
            state: ProofState::Verified,
            verified_at: row.verified_at,
            expires_at: row.expires_at,
            failing_since: row.failing_since,
            challenge: None,
        },
    }
}

/// Reads the challenge back: the TXT strings at `_sigillr.<domain>` first, then the well-known
/// file; the two lookups run concurrently, each under [`CHECK_TIMEOUT`].
pub async fn probe(c: &dyn DomainChecker, domain: &str, token: &str) -> Probe {
    let want = value_of(token);
    let name = format!("{DNS_LABEL}.{domain}");
    let (txt, file) = futures::join!(
        tokio::time::timeout(CHECK_TIMEOUT, c.txt(&name)),
        tokio::time::timeout(CHECK_TIMEOUT, c.well_known(domain)),
    );
    let txt = txt.unwrap_or(Err(CheckFault::Timeout));
    let file = file.unwrap_or(Err(CheckFault::Timeout));
    if let Ok(strings) = &txt
        && strings.iter().any(|s| s.trim_ascii() == want)
    {
        return Probe::Proven(Method::Dns);
    }
    if let Ok(body) = &file
        && std::str::from_utf8(body).is_ok_and(|s| s.trim_ascii() == want)
    {
        return Probe::Proven(Method::WellKnown);
    }
    let txt_found = matches!(&txt, Ok(v) if !v.is_empty());
    if txt_found || file.is_ok() {
        return Probe::Mismatch;
    }
    let txt_absent = matches!(&txt, Ok(_) | Err(CheckFault::NotFound));
    if txt_absent && file == Err(CheckFault::NotFound) {
        return Probe::Absent;
    }
    Probe::Unreachable
}

/// 16 random bytes as 26 lower-case base32 characters without padding.
fn new_token() -> Result<String, DomainProofError> {
    let mut b = [0u8; 16];
    getrandom::getrandom(&mut b).map_err(|e| {
        DomainProofError::Store(StoreError::Io(std::io::Error::other(e.to_string())))
    })?;
    Ok(data_encoding::BASE32_NOPAD.encode(&b).to_ascii_lowercase())
}

fn checker(d: &AccountDeps) -> Result<&Arc<dyn DomainChecker>, DomainProofError> {
    d.domain_checker
        .as_ref()
        .ok_or(DomainProofError::Unavailable)
}

/// The organisation at the registry head (never the index), and how `who` acts on it.
async fn authorised(
    d: &AccountDeps,
    who: &LoggedIn,
    org: &UserId,
) -> Result<(IdentityRecord, Acting), DomainProofError> {
    Ok(orgs::administered(d, who, org).await?)
}

fn audit(
    d: &AccountDeps,
    kind: &'static str,
    actor: Actor,
    org: &UserId,
    domain: &str,
    commit: CommitId,
) {
    d.audit.emit(AuditEvent {
        kind,
        at: d.clock.now(),
        actor,
        subjects: vec![
            Subject::User(org.clone()),
            Subject::Other("domain", domain.to_owned()),
            Subject::Commit(commit),
        ],
        correlation_id: None,
    });
}

fn metric(d: &AccountDeps, outcome: sigillr_telemetry::DomainProofOutcome) {
    d.metrics.domain_proof_check(outcome);
}

fn probe_metric(d: &AccountDeps, p: Probe) {
    use sigillr_telemetry::DomainProofOutcome as O;
    metric(
        d,
        match p {
            Probe::Proven(_) => O::Ok,
            Probe::Absent => O::Absent,
            Probe::Mismatch => O::Mismatch,
            Probe::Unreachable => O::Unreachable,
        },
    );
}

/// Starts (or restarts) a proof of `domain` for `org`: a new challenge, valid for
/// `pending_life`. A verified proof of another domain is `AlreadyVerified`; one of the same
/// domain answers its stored value without a new challenge.
pub async fn begin(
    d: &AccountDeps,
    who: &LoggedIn,
    org: &UserId,
    domain: &str,
) -> Result<Challenge, DomainProofError> {
    checker(d)?;
    authorised(d, who, org).await?;
    let domain = sigillr_model::normalise_domain(domain).map_err(DomainProofError::BadDomain)?;
    let cfg = &d.cfg.domain_proof;
    let store = d.private.domain_proofs();
    if let Some(row) = store.get(org).await?
        && row.state == DomainProofState::Verified
    {
        if row.domain != domain {
            return Err(DomainProofError::AlreadyVerified);
        }
        let mut c = challenge_of(&row, cfg);
        c.expires_at = row.expires_at.unwrap_or(c.expires_at);
        return Ok(c);
    }
    let token = new_token()?;
    let row = store
        .put_pending(org, &domain, &token, d.clock.now())
        .await
        .map_err(|e| match e {
            PrivateError::Conflict(_) => DomainProofError::AlreadyVerified,
            e => DomainProofError::Private(e),
        })?;
    Ok(challenge_of(&row, cfg))
}

/// The identity whose acknowledgement a publish on `org` needs.
fn acknowledger(who: &LoggedIn, org: &UserId, acting: Acting) -> UserId {
    match acting {
        Acting::OrgLogin => org.clone(),
        Acting::AdminMember => who.user_id.clone(),
    }
}

fn target(who: &LoggedIn, org: &UserId, acting: Acting) -> PublishTarget {
    match acting {
        Acting::OrgLogin => PublishTarget::Existing(org.clone()),
        Acting::AdminMember => PublishTarget::OnBehalfOf {
            target: org.clone(),
            acting: who.user_id.clone(),
        },
    }
}

fn verify_detail(domain: &str, expires_at: OffsetDateTime, renewed: bool) -> Mapping {
    let mut detail = Mapping::new();
    detail.insert("basis", ProofBasis::Domain.as_str());
    detail.insert("domain", domain);
    detail.insert(
        "expires_at",
        sigillr_model::format::rfc3339(expires_at).unwrap_or_default(),
    );
    if renewed {
        detail.insert("renewed", true);
    }
    detail
}

fn lapse_detail(reason: &'static str) -> Mapping {
    let mut detail = Mapping::new();
    detail.insert("reason", reason);
    detail
}

/// Checks the open challenge and, when it is found, publishes the verification: level
/// `verified`, the proof block and a `verify` op in one commit, under the permanence notice
/// (`ack` is needed when the acknowledging identity's notice is stale). A manual check is
/// allowed once a minute per organisation. A verified proof answers its view unchanged.
pub async fn verify(
    d: &AccountDeps,
    who: &LoggedIn,
    org: &UserId,
    ack: Option<&NoticeAck>,
) -> Result<ProofView, DomainProofError> {
    let checker = Arc::clone(checker(d)?);
    let (_, acting) = authorised(d, who, org).await?;
    let cfg = d.cfg.domain_proof.clone();
    let store = d.private.domain_proofs();
    let now = whole_second(d.clock.now());
    let Some(row) = store.get(org).await? else {
        return Err(DomainProofError::NoChallenge);
    };
    if row.state == DomainProofState::Verified {
        return Ok(view_of(&row, &cfg));
    }
    if row.created_at + cfg.pending_life <= now {
        store.delete(org).await?;
        return Err(DomainProofError::NoChallenge);
    }
    if let Some(last) = row.last_checked_at
        && now - last < MANUAL_CHECK_EVERY
    {
        return Err(DomainProofError::TooSoon {
            retry_after: MANUAL_CHECK_EVERY - (now - last),
        });
    }
    // The notice is decided before the probe, so a refusal costs no check.
    let (version, _) = publish::ack_state(d, &acknowledger(who, org, acting))
        .await
        .map_err(DomainProofError::Store)?;
    notice::require(version, ack).map_err(DomainProofError::Notice)?;

    let p = probe(checker.as_ref(), &row.domain, &row.token).await;
    probe_metric(d, p);
    if !matches!(p, Probe::Proven(_)) {
        store.mark_checked(org, now, false).await?;
        return Err(DomainProofError::NotProven(p));
    }
    let expires_at = now + cfg.life;
    let domain = row.domain.clone();
    let key = who.key_fingerprint;
    let member = (acting == Acting::AdminMember).then(|| who.user_id.clone());
    let tgt = target(who, org, acting);
    let ack = ack.cloned();
    let committed = store
        .mark_verified(org, now, expires_at, |_| async move {
            let mut detail = verify_detail(&domain, expires_at, false);
            if let Some(m) = &member {
                detail.insert("acting", m.as_str());
            }
            let proof = Proof {
                basis: ProofBasis::Domain,
                basis_ref: domain,
                verified_at: now,
                expires_at,
            };
            publish::publish(d, tgt, ack.as_ref(), move |e| {
                e.require(&Precondition::IdentityStatusIs(IdentityStatus::Active))?;
                let mut r = e
                    .identity()
                    .cloned()
                    .ok_or_else(|| StoreError::UnknownIdentity(e.user_id().clone()))?;
                if r.kind != Kind::Organisation {
                    return Err(StoreError::ProofingRefused(
                        "only an organisation is verified by a domain".into(),
                    ));
                }
                r.proofing = Proofing::Verified;
                r.proof = Some(proof);
                e.put_identity(r)?;
                e.push_op(VERIFY, By::User, Some(key), detail)?;
                Ok(())
            })
            .await
        })
        .await
        .map_err(|e| match e {
            MarkError::Taken => DomainProofError::DomainTaken,
            MarkError::NoPending => DomainProofError::NoChallenge,
            MarkError::Then(e) => publish_error(e),
            MarkError::Private(e) => DomainProofError::Private(e),
        })?;
    let row = store.get(org).await?.ok_or(DomainProofError::NoChallenge)?;
    audit(
        d,
        ORG_DOMAIN_VERIFIED,
        Actor::User(who.user_id.clone()),
        org,
        &row.domain,
        committed.commit,
    );
    Ok(view_of(&row, &cfg))
}

/// The organisation's proof, if any.
pub async fn status(
    d: &AccountDeps,
    who: &LoggedIn,
    org: &UserId,
) -> Result<Option<ProofView>, DomainProofError> {
    authorised(d, who, org).await?;
    let cfg = &d.cfg.domain_proof;
    Ok(d.private
        .domain_proofs()
        .get(org)
        .await?
        .map(|r| view_of(&r, cfg)))
}

/// Removes the organisation's proof: a verified one is lapsed in the registry (`lapse`,
/// `reason: removed`, under the permanence notice), then the row is deleted; a pending one is
/// only deleted.
pub async fn remove(
    d: &AccountDeps,
    who: &LoggedIn,
    org: &UserId,
    ack: Option<&NoticeAck>,
) -> Result<(), DomainProofError> {
    let (rec, acting) = authorised(d, who, org).await?;
    let store = d.private.domain_proofs();
    let row = store.get(org).await?;
    let verified = rec.proofing == Proofing::Verified || rec.proof.is_some();
    if !verified {
        return match row {
            Some(_) => {
                store.delete(org).await?;
                Ok(())
            }
            None => Err(DomainProofError::NoChallenge),
        };
    }
    let key = who.key_fingerprint;
    let mut detail = lapse_detail("removed");
    if acting == Acting::AdminMember {
        detail.insert("acting", who.user_id.as_str());
    }
    let committed = publish::publish(d, target(who, org, acting), ack, move |e| {
        let mut r = e
            .identity()
            .cloned()
            .ok_or_else(|| StoreError::UnknownIdentity(e.user_id().clone()))?;
        r.proofing = Proofing::SelfAsserted;
        r.proof = None;
        e.put_identity(r)?;
        e.push_op(LAPSE, By::User, Some(key), detail)?;
        Ok(())
    })
    .await
    .map_err(publish_error)?;
    store.delete(org).await?;
    let domain = rec.proof.map(|p| p.basis_ref).unwrap_or_default();
    audit(
        d,
        ORG_DOMAIN_REMOVED,
        Actor::User(who.user_id.clone()),
        org,
        &domain,
        committed.commit,
    );
    Ok(())
}

/// The organisations `who` administers (or is) whose verified proof is failing its re-checks,
/// with the domain and the date the proof lapses if the failures go on (FTR-030 R-8).
pub async fn failing_for(
    d: &AccountDeps,
    who: &LoggedIn,
    orgs: &[UserId],
) -> Result<Vec<(UserId, String, OffsetDateTime)>, DomainProofError> {
    let cfg = &d.cfg.domain_proof;
    let mut out = Vec::new();
    for org in orgs {
        if authorised(d, who, org).await.is_err() {
            continue;
        }
        if let Some(row) = d.private.domain_proofs().get(org).await?
            && let Some(at) = view_of(&row, cfg).lapses_at(cfg)
        {
            out.push((org.clone(), row.domain, at));
        }
    }
    Ok(out)
}

/// What one tick did.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TickReport {
    /// Pending challenges deleted.
    pub purged: u64,
    /// Rows checked.
    pub checked: u32,
    /// Proofs renewed.
    pub renewed: u32,
    /// Proofs lapsed.
    pub lapsed: u32,
    /// Rows repaired or deleted because the record had moved on.
    pub repaired: u32,
}

/// What happened to one row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RowOutcome {
    Checked,
    Renewed,
    Lapsed,
    Repaired,
}

/// The organisation's record at the registry head.
async fn record_at_head(
    d: &AccountDeps,
    org: &UserId,
) -> Result<Option<IdentityRecord>, StoreError> {
    let reader = d.reader.clone();
    let org = org.clone();
    blocking(move || {
        let snap = reader.snapshot(reader.head()?)?;
        Ok(snap.identity(&org)?.map(|dir| dir.identity))
    })
    .await
}

/// A service commit on `org`'s proof: `renew` gives a new proof, `None` a lapse.
async fn service_commit(
    d: &AccountDeps,
    org: &UserId,
    proof: Option<Proof>,
    kind: OpKind,
    detail: Mapping,
) -> Result<Committed, StoreError> {
    d.commit_and_index(org, move |e| {
        e.require(&Precondition::IdentityStatusIs(IdentityStatus::Active))?;
        let mut r = e
            .identity()
            .cloned()
            .ok_or_else(|| StoreError::UnknownIdentity(e.user_id().clone()))?;
        r.proofing = if proof.is_some() {
            Proofing::Verified
        } else {
            Proofing::SelfAsserted
        };
        r.proof = proof;
        e.put_identity(r)?;
        e.push_op(kind, By::Service, None, detail)?;
        Ok(())
    })
    .await
}

async fn lapse(
    d: &AccountDeps,
    row: &DomainProofRow,
    reason: &'static str,
) -> Result<RowOutcome, JobError> {
    let failed = |e: &dyn std::fmt::Display| JobError::Failed(e.to_string());
    match service_commit(d, &row.org, None, LAPSE, lapse_detail(reason)).await {
        Ok(c) => {
            audit(
                d,
                ORG_DOMAIN_LAPSED,
                Actor::Service,
                &row.org,
                &row.domain,
                c.commit,
            );
            metric(d, sigillr_telemetry::DomainProofOutcome::Lapsed);
            tracing::info!(org = %row.org, reason, "domain proof lapsed");
        }
        Err(e) => {
            // The organisation is disabled or gone: nothing to lapse; the row goes.
            tracing::warn!(org = %row.org, error = %e, "domain proof lapse not committed; row deleted");
        }
    }
    d.private
        .domain_proofs()
        .delete(&row.org)
        .await
        .map_err(|e| failed(&e))?;
    Ok(RowOutcome::Lapsed)
}

/// One verified row: repaired against its record, probed, renewed or lapsed.
async fn recheck_row(
    d: &AccountDeps,
    checker: &dyn DomainChecker,
    row: DomainProofRow,
    now: OffsetDateTime,
) -> Result<RowOutcome, JobError> {
    let failed = |e: &dyn std::fmt::Display| JobError::Failed(e.to_string());
    let cfg = &d.cfg.domain_proof;
    let store = d.private.domain_proofs();
    let rec = record_at_head(d, &row.org).await.map_err(|e| failed(&e))?;
    let Some(rec) =
        rec.filter(|r| r.kind == Kind::Organisation && r.status == IdentityStatus::Active)
    else {
        tracing::info!(org = %row.org, "organisation not active; domain proof row deleted");
        store.delete(&row.org).await.map_err(|e| failed(&e))?;
        return Ok(RowOutcome::Repaired);
    };
    // A crash between a commit and the row's update: the record is the truth.
    let (Proofing::Verified, Some(proof)) = (rec.proofing, rec.proof) else {
        store.delete(&row.org).await.map_err(|e| failed(&e))?;
        tracing::info!(org = %row.org, "record already lapsed; domain proof row deleted");
        return Ok(RowOutcome::Repaired);
    };
    if proof.basis_ref != row.domain {
        store.delete(&row.org).await.map_err(|e| failed(&e))?;
        return Ok(RowOutcome::Repaired);
    }
    if row.expires_at != Some(proof.expires_at) {
        store
            .renew(&row.org, proof.verified_at, proof.expires_at)
            .await
            .map_err(|e| failed(&e))?;
        tracing::info!(org = %row.org, "domain proof row repaired from its record");
        return Ok(RowOutcome::Repaired);
    }

    let p = probe(checker, &row.domain, &row.token).await;
    probe_metric(d, p);
    let proven = matches!(p, Probe::Proven(_));
    let checked = store
        .mark_checked(&row.org, now, proven)
        .await
        .map_err(|e| failed(&e))?;
    if proven && proof.expires_at - now <= cfg.renew_before {
        let expires_at = now + cfg.life;
        let renewed = Proof {
            basis: ProofBasis::Domain,
            basis_ref: row.domain.clone(),
            verified_at: now,
            expires_at,
        };
        match service_commit(
            d,
            &row.org,
            Some(renewed),
            VERIFY,
            verify_detail(&row.domain, expires_at, true),
        )
        .await
        {
            Ok(c) => {
                store
                    .renew(&row.org, now, expires_at)
                    .await
                    .map_err(|e| failed(&e))?;
                audit(
                    d,
                    ORG_DOMAIN_RENEWED,
                    Actor::Service,
                    &row.org,
                    &row.domain,
                    c.commit,
                );
                metric(d, sigillr_telemetry::DomainProofOutcome::Renewed);
                return Ok(RowOutcome::Renewed);
            }
            Err(e) => {
                tracing::warn!(org = %row.org, error = %e, "domain proof renewal not committed; retried next check");
            }
        }
    }
    if now >= proof.expires_at {
        return lapse(d, &row, "expired").await;
    }
    if let Some(since) = checked.and_then(|r| r.failing_since)
        && now - since >= cfg.grace
    {
        return lapse(d, &row, "check_failed").await;
    }
    Ok(RowOutcome::Checked)
}

/// One tick of the re-check job: deletes challenges older than `pending_life`, then re-checks
/// up to `batch` due verified rows, `concurrency` at a time.
pub async fn tick(d: &AccountDeps) -> Result<TickReport, JobError> {
    let failed = |e: &dyn std::fmt::Display| JobError::Failed(e.to_string());
    let cfg = d.cfg.domain_proof.clone();
    let now = whole_second(d.clock.now());
    let store = d.private.domain_proofs();
    let mut report = TickReport {
        purged: store
            .purge_pending(now - cfg.pending_life)
            .await
            .map_err(|e| failed(&e))?,
        ..TickReport::default()
    };
    let Some(checker) = d.domain_checker.clone() else {
        tracing::info!(
            purged = report.purged,
            "domain proof tick: no checker; nothing checked"
        );
        return Ok(report);
    };
    let rows = store
        .due(now, cfg.recheck, cfg.batch)
        .await
        .map_err(|e| failed(&e))?;
    let outcomes: Vec<Result<RowOutcome, JobError>> = futures::stream::iter(rows)
        .map(|row| {
            let checker = Arc::clone(&checker);
            async move { recheck_row(d, checker.as_ref(), row, now).await }
        })
        .buffer_unordered(cfg.concurrency.max(1))
        .collect()
        .await;
    let mut first_error = None;
    for o in outcomes {
        match o {
            Ok(o) => {
                report.checked += 1;
                match o {
                    RowOutcome::Checked => {}
                    RowOutcome::Renewed => report.renewed += 1,
                    RowOutcome::Lapsed => report.lapsed += 1,
                    RowOutcome::Repaired => report.repaired += 1,
                }
            }
            Err(e) => {
                tracing::warn!(error = %e, "domain proof re-check failed; retried at the next due time");
                first_error.get_or_insert(e);
            }
        }
    }
    tracing::info!(
        purged = report.purged,
        checked = report.checked,
        renewed = report.renewed,
        lapsed = report.lapsed,
        repaired = report.repaired,
        "domain proof tick"
    );
    match first_error {
        Some(e) => Err(e),
        None => Ok(report),
    }
}

/// The re-check job: one [`tick`] every `tick` (15 minutes), under `job:domain-proof-recheck`.
pub fn recheck_job(d: Arc<AccountDeps>) -> Job {
    let every = d.cfg.domain_proof.tick.unsigned_abs();
    Job {
        name: JOB,
        every,
        run: Arc::new(move || {
            let d = Arc::clone(&d);
            Box::pin(async move { tick(&d).await.map(|_| ()) })
        }),
    }
}
