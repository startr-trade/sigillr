//! Recovery (FEAT-033): a person whose certificate expired or was revoked proves their second
//! factor and presents a new certificate; the new key is published at once as a pending
//! `recovery` operation and bound only after the waiting window, unless a still-valid bound key
//! cancels it first.
//!
//! Every state change of a recovery is one `recovery` operation in the identity's ledger, written
//! under the advisory lock `recovery:<user_id>` after re-reading the identity's operations from the
//! registry: `state: pending` (with the new key's record and how it was authorised),
//! `state: effective` (committed with the `bind` op and key file of the new key) or
//! `state: cancelled` (`cancelled_by` the cancelling key's fingerprint, or `lapsed`).

use std::sync::Arc;

use sigillr_index::IdentityAnswer;
use sigillr_model::format::{parse_rfc3339, rfc3339};
use sigillr_model::{
    Actor, AuditEvent, Bound, By, CommitId, Fingerprint, IdentityStatus, Issuer, KeyRecord,
    KeyStatus, KeyType, KeyUsage, Mapping, OpKind, OpRecord, OpSeq, Subject, UserId, Value,
};
use sigillr_pki::revocation::CaStatus;
use sigillr_store::{NewKey, StoreError};
use time::{Duration, OffsetDateTime};

pub use sigillr_index::RecoveryId;

use crate::factor_policy::{
    FactorInput, FactorMethod, Proof, authorise_replace_certificate, prove_second_factor,
};
use crate::login::{CheckedCert, LoggedIn, Refusal, RevocationCheck};
use crate::notice::{NoticeAck, NoticeRequired};
use crate::publish::{PublishError, PublishTarget, publish};
use crate::second_factor::{
    self, AttemptPolicy, AttemptScope, FactorError, RecoveryCodeUse, SecondFactorConfig,
};
use crate::{AccountDeps, CaChecks, Job, JobError, blocking};

/// The op kind of every recovery operation.
pub const RECOVERY: OpKind = sigillr_index::recovery::RECOVERY;

/// The scheduler job's name (`sigillr jobs run recovery-finaliser`).
pub const FINALISER_JOB: &str = "recovery-finaliser";

/// The default of `SIGILLR_WAITING_WINDOW` (decided 2026-11-19).
pub const DEFAULT_WAITING_WINDOW: Duration = Duration::hours(48);
/// The default of `SIGILLR_RECOVERY_FINALISER_INTERVAL` (a placeholder).
pub const DEFAULT_FINALISER_INTERVAL: std::time::Duration = std::time::Duration::from_secs(60);
/// The default of `SIGILLR_RECOVERY_MAX_FAILURES_PER_DAY` (Q-33 (a)).
pub const DEFAULT_MAX_FAILURES_PER_DAY: u32 = 20;

/// `cancelled_by` when the new key lapsed before the deadline.
pub const LAPSED: &str = "lapsed";

/// The recovery settings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecoveryConfig {
    /// How long a pending recovery waits (`SIGILLR_WAITING_WINDOW`).
    pub waiting_window: Duration,
    /// How often the finaliser runs (`SIGILLR_RECOVERY_FINALISER_INTERVAL`).
    pub finaliser_interval: std::time::Duration,
    /// Failed recovery checks in a day before the recovery form locks for the identity
    /// (`SIGILLR_RECOVERY_MAX_FAILURES_PER_DAY`), counted under `recovery:<user_id>`.
    pub max_failures_per_day: u32,
}

impl Default for RecoveryConfig {
    fn default() -> Self {
        RecoveryConfig {
            waiting_window: DEFAULT_WAITING_WINDOW,
            finaliser_interval: DEFAULT_FINALISER_INTERVAL,
            max_failures_per_day: DEFAULT_MAX_FAILURES_PER_DAY,
        }
    }
}

/// The second factor a recovery is proved with.
#[derive(Clone, PartialEq, Eq)]
pub enum Factor {
    /// A code from the authenticator app.
    Totp(String),
    /// One of the ten recovery codes.
    RecoveryCode(String),
    /// A passkey assertion, the JSON the page posts (FTR-010).
    Passkey(String),
}

impl std::fmt::Debug for Factor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // A code is never logged.
        f.write_str(match self {
            Factor::Totp(_) => "Totp(…)",
            Factor::RecoveryCode(_) => "RecoveryCode(…)",
            Factor::Passkey(_) => "Passkey(…)",
        })
    }
}

/// Which kind of factor authorised a recovery (published as `authorised_by`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FactorKind {
    /// `totp`
    Totp,
    /// `recovery_code`
    RecoveryCode,
    /// `passkey` (FTR-010)
    Passkey,
}

impl FactorKind {
    /// The published word.
    pub fn as_str(self) -> &'static str {
        match self {
            FactorKind::Totp => "totp",
            FactorKind::RecoveryCode => "recovery_code",
            FactorKind::Passkey => "passkey",
        }
    }

    /// The kind a published word names.
    pub fn parse(s: &str) -> Option<FactorKind> {
        match s {
            "totp" => Some(FactorKind::Totp),
            "recovery_code" => Some(FactorKind::RecoveryCode),
            "passkey" => Some(FactorKind::Passkey),
            _ => None,
        }
    }
}

/// What the recovery form submits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveryRequest {
    /// The identity to recover, as typed.
    pub user_id: String,
    /// The second factor; `None` when the request carries none (refused
    /// [`RecoveryError::SecondFactorRequired`]: a certificate alone cannot replace the
    /// certificate, FEAT-034).
    pub factor: Option<Factor>,
    /// The permanence notice acknowledgement the form sent back, if the identity needs one
    /// (FEAT-037).
    pub notice: Option<NoticeAck>,
    /// The presented certificate's session, which a passkey challenge is bound to (FTR-010).
    pub session: String,
}

/// A pending recovery, as the index and the notices show it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingRecovery {
    /// Its id.
    pub recovery_id: RecoveryId,
    /// The new key's fingerprint.
    pub new_key: Fingerprint,
    /// The factor that authorised it.
    pub authorised_by: FactorKind,
    /// When it was requested.
    pub requested_at: OffsetDateTime,
    /// When it takes effect unless cancelled.
    pub effective_after: OffsetDateTime,
}

impl PendingRecovery {
    /// The pending recovery in an index answer's `pending_recovery` JSON.
    pub fn from_index(v: &serde_json::Value) -> Option<PendingRecovery> {
        let s = |k: &str| v.get(k).and_then(serde_json::Value::as_str);
        Some(PendingRecovery {
            recovery_id: RecoveryId::parse(s("recovery_id")?)?,
            new_key: s("new_key")?.parse().ok()?,
            authorised_by: FactorKind::parse(s("authorised_by")?)?,
            requested_at: parse_rfc3339(s("requested_at")?).ok()?,
            effective_after: parse_rfc3339(s("effective_after")?).ok()?,
        })
    }
}

/// Why a recovery request or cancel was refused.
#[derive(Debug, thiserror::Error)]
pub enum RecoveryError {
    /// The new certificate failed the certificate check (or a dependency is unavailable).
    #[error("the certificate was refused: {0:?}")]
    Refused(Refusal),
    /// The new certificate's key is bound to an identity already.
    #[error("this key is already registered")]
    AlreadyBound,
    /// No identity has that user_id.
    #[error("no such identity")]
    NoSuchIdentity,
    /// The identity is disabled.
    #[error("the identity is disabled")]
    IdentityDisabled,
    /// The identity may not be recovered, or the recovery is not this identity's.
    #[error("not allowed")]
    NotAllowed,
    /// The identity has no second factor, so it cannot be recovered.
    #[error("this identity has no second factor, so it cannot be recovered")]
    NoSecondFactor,
    /// A recovery is already pending.
    #[error("a recovery is already pending until {effective_after}")]
    AlreadyPending {
        /// Its deadline.
        effective_after: OffsetDateTime,
    },
    /// The recovery to cancel is no longer pending.
    #[error("the recovery is no longer pending")]
    NotPending,
    /// The request carries no second factor: a certificate alone cannot replace the
    /// certificate (FEAT-034 R-3, `authorise_replace_certificate`). Nothing was read or counted.
    #[error("replacing the certificate needs the second factor")]
    SecondFactorRequired,
    /// The second factor was refused.
    #[error("the second factor was refused: {0}")]
    Factor(FactorError),
    /// The current permanence notice was not acknowledged; nothing was committed (FEAT-037).
    #[error("the permanence notice must be acknowledged first")]
    NoticeRequired(NoticeRequired),
    /// The registry could not be written.
    #[error("the registry failed: {0}")]
    Store(StoreError),
    /// The identity is a provisional registration, not published yet (FTR-022).
    #[error("the identity is not published yet")]
    NotPublished,
}

/// Whether `identity` may be recovered at `now`: every identity whose status is not disabled
/// (Q-11, decided 2026-11-22), so also one in its disable cancellation window (FEAT-036).
pub fn recovery_allowed(identity: &IdentityAnswer, _now: OffsetDateTime) -> bool {
    identity.identity.record.status != IdentityStatus::Disabled
}

/// The pending `recovery` op the ledger leaves: the last `state: pending` op whose
/// `recovery_id` no later `effective` or `cancelled` op names.
fn pending_op(ops: &[OpRecord]) -> Option<&OpRecord> {
    let mut pending: Option<&OpRecord> = None;
    for op in ops.iter().filter(|o| o.op == RECOVERY) {
        match text(&op.detail, "state") {
            Some("pending") => pending = Some(op),
            Some("effective" | "cancelled")
                if pending.is_some_and(|p| {
                    text(&p.detail, "recovery_id") == text(&op.detail, "recovery_id")
                }) =>
            {
                pending = None;
            }
            _ => {}
        }
    }
    pending
}

fn text<'a>(d: &'a Mapping, k: &str) -> Option<&'a str> {
    d.get(k).and_then(Value::as_str)
}

fn ts(t: OffsetDateTime) -> String {
    rfc3339(t).unwrap_or_default()
}

/// The `new_key` mapping of a pending op: the key record of FEAT-016 for the certificate.
fn new_key_detail(k: &NewKey) -> Mapping {
    let mut m = Mapping::new();
    m.insert("fingerprint", k.fingerprint.to_string());
    m.insert("type", "x509");
    match &k.issuer {
        Issuer::SelfSigned => {
            m.insert("x509_kind", "self-signed");
        }
        Issuer::Ca { dn } => {
            m.insert("x509_kind", "ca-issued");
            m.insert("issuer_dn", dn.clone());
        }
    }
    m.insert("algorithm", k.algorithm.clone());
    m.insert("public_key", k.public_key.clone());
    m.insert("not_before", ts(k.not_before));
    if let Some(na) = k.not_after {
        m.insert("not_after", ts(na));
    }
    m
}

/// The key record of a pending op's `new_key`, bound by op `op` at `at`.
fn key_record_of(new_key: &Mapping, at: OffsetDateTime, op: OpSeq) -> Option<KeyRecord> {
    let t = |k: &str| text(new_key, k).and_then(|s| parse_rfc3339(s).ok());
    Some(KeyRecord {
        fingerprint: text(new_key, "fingerprint")?.parse().ok()?,
        key_type: KeyType::X509,
        usage: KeyUsage::Login,
        algorithm: text(new_key, "algorithm")?.to_owned(),
        public_key: text(new_key, "public_key")?.to_owned(),
        not_before: t("not_before")?,
        not_after: match text(new_key, "not_after") {
            Some(s) => Some(parse_rfc3339(s).ok()?),
            None => None,
        },
        issuer: match text(new_key, "x509_kind")? {
            "self-signed" => Issuer::SelfSigned,
            _ => Issuer::Ca {
                dn: text(new_key, "issuer_dn").unwrap_or_default().to_owned(),
            },
        },
        status: KeyStatus::Active,
        bound: Bound { at, op },
        binding_until: None,
        revoked: None,
        subkeys: Vec::new(),
    })
}

/// The pending op's new key mapping.
fn new_key_of(op: &OpRecord) -> Option<&Mapping> {
    match op.detail.get("new_key") {
        Some(Value::Map(m)) => Some(m),
        _ => None,
    }
}

fn pending_of_op(op: &OpRecord) -> Option<PendingRecovery> {
    let d = &op.detail;
    Some(PendingRecovery {
        recovery_id: RecoveryId::parse(text(d, "recovery_id")?)?,
        new_key: text(new_key_of(op)?, "fingerprint")?.parse().ok()?,
        authorised_by: FactorKind::parse(text(d, "authorised_by")?)?,
        requested_at: parse_rfc3339(text(d, "requested_at")?).ok()?,
        effective_after: parse_rfc3339(text(d, "effective_after")?).ok()?,
    })
}

fn state_detail(state: &str, id: &str) -> Mapping {
    let mut m = Mapping::new();
    m.insert("state", state);
    m.insert("recovery_id", id);
    m
}

fn lock_name(user: &UserId) -> String {
    format!("recovery:{}", user.as_str())
}

fn audit(d: &AccountDeps, kind: &'static str, actor: Actor, user: &UserId, id: &RecoveryId) {
    d.audit.emit(AuditEvent {
        kind,
        at: d.clock.now(),
        actor,
        subjects: vec![
            Subject::User(user.clone()),
            Subject::Other("recovery", id.to_string()),
        ],
        correlation_id: None,
    });
}

/// The identity's ops at registry head (`None`: no such identity).
async fn ops_at_head(d: &AccountDeps, user: &UserId) -> Result<Option<Vec<OpRecord>>, StoreError> {
    let reader = d.reader.clone();
    let user = user.clone();
    blocking(move || {
        let snap = reader.snapshot(reader.head()?)?;
        if let Some(dir) = snap.identity(&user)? {
            return Ok(Some(dir.ops));
        }
        // FTR-022: a parked identity's directory keeps the park op and what came after it.
        if snap.parked(&user)?.is_some() {
            return Ok(Some(snap.ops_of(&user)?));
        }
        Ok(None)
    })
    .await
}

/// Deletes the revocation inputs stored for a cancelled or lapsed recovery's new key, which
/// stays unbound. A failure is logged: the row names no bound key, so the sweep never reads it.
async fn forget_revocation_inputs(
    d: &AccountDeps,
    user: &UserId,
    fp: &Fingerprint,
    id: &RecoveryId,
) {
    if let Err(e) = d.private.revocation_inputs().delete(fp, user).await {
        tracing::warn!(error = %e, recovery = %id, "revocation inputs of the new key not deleted");
    }
}

fn lock_error(lock: &str, e: impl std::fmt::Display) -> StoreError {
    StoreError::Io(std::io::Error::other(format!("lock {lock}: {e}")))
}

/// The second factor as recovery uses it: FEAT-032's checks, counted under
/// `recovery:<user_id>` with at most `max_failures_per_day` failures a day.
pub(crate) fn recovery_factor_cfg(d: &AccountDeps) -> SecondFactorConfig {
    SecondFactorConfig {
        policy: AttemptPolicy {
            max_failures: d.cfg.recovery.max_failures_per_day,
            window: Duration::days(1),
            lockout: Duration::days(1),
        },
        ..d.cfg.second_factor.clone()
    }
}

/// Requests a recovery (R-1): `cert` is the new certificate, already through
/// `LoginCheck::certificate`. Refuses a bound key, an unknown, disabled or not recoverable
/// identity, one with no second factor, and one with a recovery already pending; then checks the
/// factor (a recovery code is spent here), and under the lock `recovery:<user_id>` re-reads the
/// identity's operations and commits the pending operation with
/// `effective_after = now + SIGILLR_WAITING_WINDOW`. If that fails a spent recovery code is
/// released. For a CA-issued certificate the revocation inputs are recorded.
pub async fn request(
    d: &AccountDeps,
    cert: CheckedCert,
    req: RecoveryRequest,
) -> Result<PendingRecovery, RecoveryError> {
    // A request that carries only a certificate has no second-factor proof, so
    // `authorise_replace_certificate` can only refuse it: answered before anything is looked up
    // and without counting an attempt.
    let Some(factor) = &req.factor else {
        tracing::info!(result = "second_factor_required", "recovery refused");
        return Err(RecoveryError::SecondFactorRequired);
    };
    let key = crate::register::new_key(&cert.cert);
    match d.index.key(&key.fingerprint).await {
        Ok((Some(_), _)) => return Err(RecoveryError::AlreadyBound),
        Ok((None, _)) => {}
        Err(e) => {
            tracing::warn!(error = %e, "index unavailable: recovery refused");
            return Err(RecoveryError::Refused(Refusal::Unavailable));
        }
    }
    let user =
        UserId::from_registry(req.user_id.trim()).map_err(|_| RecoveryError::NoSuchIdentity)?;
    let unavailable = |e: sigillr_index::IndexError| {
        tracing::warn!(error = %e, "index unavailable: recovery refused");
        RecoveryError::Refused(Refusal::Unavailable)
    };
    // FTR-022 (decided on 2026-12-01): a parked identity is recovered too; it stays parked while
    // its recovery waits, and is restored only when the recovery completes.
    let (answer, parked_pending) = match d.index.identity(&user).await.map_err(unavailable)? {
        (Some(a), _) => (Some(a), None),
        (None, _) => match d.index.parked_identity(&user).await.map_err(unavailable)? {
            (Some(p), _) => (None, p.pending_recovery),
            (None, _) => return Err(RecoveryError::NoSuchIdentity),
        },
    };
    let parked = answer.is_none();
    let now = d.clock.now();
    if let Some(answer) = &answer {
        if answer.identity.record.status == IdentityStatus::Disabled {
            return Err(RecoveryError::IdentityDisabled);
        }
        if !recovery_allowed(answer, now) {
            return Err(RecoveryError::NotAllowed);
        }
    }
    match second_factor::status(d, &user).await {
        Ok(s) if s.enrolled() => {}
        Ok(_) => return Err(RecoveryError::NoSecondFactor),
        Err(e) => return Err(RecoveryError::Factor(FactorError::Store(e))),
    }
    let pending = match &answer {
        Some(a) => a.identity.pending_recovery.clone(),
        None => parked_pending,
    };
    if let Some(p) = pending.as_ref().and_then(PendingRecovery::from_index) {
        return Err(RecoveryError::AlreadyPending {
            effective_after: p.effective_after,
        });
    }

    // The certificate is being replaced, so only the second factor may authorise it (FEAT-034).
    let input = match factor {
        Factor::Totp(c) | Factor::RecoveryCode(c) => FactorInput::Code(c.as_str()),
        Factor::Passkey(r) => FactorInput::Passkey {
            response: r.as_str(),
            session: req.session.as_str(),
        },
    };
    let proof = Proof::SecondFactor(
        prove_second_factor(d, &user, AttemptScope::Recovery, input)
            .await
            .map_err(RecoveryError::Factor)?,
    );
    let proved = authorise_replace_certificate(&proof).map_err(|_| RecoveryError::NotAllowed)?;
    let kind = match proved.method() {
        FactorMethod::Totp => FactorKind::Totp,
        FactorMethod::RecoveryCode => FactorKind::RecoveryCode,
        FactorMethod::Passkey => FactorKind::Passkey,
    };
    let spent: Option<RecoveryCodeUse> = proved.spent().cloned();

    let id = RecoveryId::from_bytes(sigillr_pki::crypto::random_bytes::<16>());
    let lock = lock_name(&user);
    let result = d
        .private
        .with_advisory_lock(&lock, || {
            commit_pending(d, &user, &key, &id, kind, req.notice.as_ref(), parked)
        })
        .await
        .map_err(|e| RecoveryError::Store(lock_error(&lock, e)))
        .and_then(|r| r);
    let pending = match result {
        Ok(p) => p,
        Err(e) => {
            if let Some(used) = spent
                && let Err(r) = second_factor::release_recovery_code(d, used).await
            {
                tracing::error!(error = %r, "a spent recovery code could not be released");
            }
            return Err(e);
        }
    };
    if let Some(issuer) = &cert.issuer
        && let Err(e) =
            crate::ca_revocation::record_revocation_inputs(d, &user, &cert.cert, issuer).await
    {
        tracing::warn!(error = %e, recovery = %id, "revocation inputs not recorded");
    }
    tracing::info!(recovery = %id, factor = kind.as_str(), "recovery requested");
    d.metrics
        .recovery(sigillr_telemetry::RecoveryResult::Requested);
    audit(
        d,
        "recovery.requested",
        Actor::User(user.clone()),
        &user,
        &id,
    );
    Ok(pending)
}

async fn commit_pending(
    d: &AccountDeps,
    user: &UserId,
    key: &NewKey,
    id: &RecoveryId,
    kind: FactorKind,
    ack: Option<&NoticeAck>,
    parked: bool,
) -> Result<PendingRecovery, RecoveryError> {
    let ops = ops_at_head(d, user)
        .await
        .map_err(RecoveryError::Store)?
        .ok_or(RecoveryError::NoSuchIdentity)?;
    if let Some(p) = pending_op(&ops).and_then(pending_of_op) {
        return Err(RecoveryError::AlreadyPending {
            effective_after: p.effective_after,
        });
    }
    let now = d.clock.now();
    let effective_after = now + d.cfg.recovery.waiting_window;
    let mut detail = state_detail("pending", id.as_str());
    detail.insert("new_key", new_key_detail(key));
    detail.insert("authorised_by", kind.as_str());
    detail.insert("requested_at", ts(now));
    detail.insert("effective_after", ts(effective_after));
    let fp = key.fingerprint;
    let published = if parked {
        commit_pending_parked(d, user, ack, fp, detail).await
    } else {
        publish(d, PublishTarget::Existing(user.clone()), ack, move |edit| {
            edit.require(&sigillr_store::Precondition::KeyUnbound(fp))?;
            edit.push_op(RECOVERY, By::User, None, detail).map(|_| ())
        })
        .await
        .map(|_| ())
    };
    published.map_err(|e| match e {
        PublishError::NoticeRequired(n) => RecoveryError::NoticeRequired(n),
        PublishError::Store(
            StoreError::PreconditionFailed(sigillr_store::Precondition::KeyUnbound(_))
            | StoreError::KeyAlreadyBound { .. },
        ) => RecoveryError::AlreadyBound,
        PublishError::Store(other) => RecoveryError::Store(other),
        PublishError::NotPublished => RecoveryError::NotPublished,
    })?;
    Ok(PendingRecovery {
        recovery_id: id.clone(),
        new_key: key.fingerprint,
        authorised_by: kind,
        requested_at: now,
        effective_after,
    })
}

/// The pending op of a parked identity's recovery (FTR-022): committed on its parked directory,
/// which stays parked; the notice is checked against the version its history acknowledged.
async fn commit_pending_parked(
    d: &AccountDeps,
    user: &UserId,
    ack: Option<&NoticeAck>,
    fp: Fingerprint,
    detail: Mapping,
) -> Result<(), PublishError> {
    let (version, head) = crate::park::parked_ack_state(d, user)
        .await
        .map_err(PublishError::Store)?;
    let record = crate::notice::require(version, ack)?;
    d.commit_and_index(user, move |edit| {
        if edit.parked().is_none() {
            return Err(StoreError::UnknownIdentity(edit.user_id().clone()));
        }
        edit.require(&sigillr_store::Precondition::OpsHeadIs(head))?;
        edit.require(&sigillr_store::Precondition::KeyUnbound(fp))?;
        if let Some(v) = record {
            let mut ack = Mapping::new();
            ack.insert("notice_version", v);
            edit.push_op(OpKind::ACKNOWLEDGE, By::User, None, ack)?;
        }
        edit.push_op(RECOVERY, By::User, None, detail).map(|_| ())
    })
    .await
    .map(|_| ())
    .map_err(PublishError::Store)
}

/// Cancels the pending recovery `id` of `who`'s identity (R-3), with `who`'s still-valid bound
/// key: under the lock, the recovery must be this identity's (else `NotAllowed`) and still
/// pending (else `NotPending`); then one commit with `state: cancelled` and `cancelled_by` the
/// logged-in key's fingerprint. The new key stays unbound.
pub async fn cancel(
    d: &AccountDeps,
    who: &LoggedIn,
    id: &RecoveryId,
) -> Result<CommitId, RecoveryError> {
    let user = who.user_id.clone();
    let lock = lock_name(&user);
    let by = who.key_fingerprint;
    let commit = d
        .private
        .with_advisory_lock(&lock, || async {
            let ops = ops_at_head(d, &user)
                .await
                .map_err(RecoveryError::Store)?
                .ok_or(RecoveryError::NotAllowed)?;
            let ours = ops
                .iter()
                .any(|o| o.op == RECOVERY && text(&o.detail, "recovery_id") == Some(id.as_str()));
            if !ours {
                return Err(RecoveryError::NotAllowed);
            }
            let new_key = match pending_op(&ops) {
                Some(p) if text(&p.detail, "recovery_id") == Some(id.as_str()) => {
                    pending_of_op(p).map(|p| p.new_key)
                }
                _ => return Err(RecoveryError::NotPending),
            };
            let mut detail = state_detail("cancelled", id.as_str());
            detail.insert("cancelled_by", by.to_string());
            d.commit_and_index(&user, move |edit| {
                edit.push_op(RECOVERY, By::User, None, detail).map(|_| ())
            })
            .await
            .map(|c| (c.commit, new_key))
            .map_err(RecoveryError::Store)
        })
        .await
        .map_err(|e| RecoveryError::Store(lock_error(&lock, e)))??;
    let (commit, new_key) = commit;
    if let Some(fp) = new_key {
        forget_revocation_inputs(d, &user, &fp, id).await;
    }
    tracing::info!(recovery = %id, "recovery cancelled");
    d.metrics
        .recovery(sigillr_telemetry::RecoveryResult::Cancelled);
    audit(
        d,
        "recovery.cancelled",
        Actor::User(user.clone()),
        &user,
        id,
    );
    Ok(commit)
}

/// What the finaliser does with a pending recovery at its deadline.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Decision {
    /// Not due yet, or the CA status is unknown: leave it pending.
    Wait,
    /// Commit `state: effective` and bind the new key.
    Effective,
    /// Commit `state: cancelled, cancelled_by: lapsed`.
    Lapsed,
}

/// The decision for `new_key` at `now`, given the deadline and, for a CA-issued key, its CA
/// status. Never fails open: an unknown CA status waits.
fn decide(
    new_key: &KeyRecord,
    effective_after: OffsetDateTime,
    now: OffsetDateTime,
    ca: Option<&CaStatus>,
) -> Decision {
    if now < effective_after {
        return Decision::Wait;
    }
    if new_key.not_after.is_some_and(|na| now >= na) || now < new_key.not_before {
        return Decision::Lapsed;
    }
    match ca {
        None | Some(CaStatus::Good { .. }) => Decision::Effective,
        Some(CaStatus::Revoked { .. }) => Decision::Lapsed,
        // A hold is not final (FTR-013): wait for the CA to lift it or revoke.
        Some(CaStatus::Unknown { .. } | CaStatus::Held { .. }) => Decision::Wait,
    }
}

/// The ops one finalise commits for `decision`.
fn finalise_edit(
    edit: &mut sigillr_store::Edit<'_>,
    decision: &Decision,
    id: &str,
    authorised_by: &str,
    new_key: &Mapping,
    binding_life: time::Duration,
) -> Result<(), StoreError> {
    match decision {
        Decision::Wait => Ok(()),
        Decision::Lapsed => {
            let mut detail = state_detail("cancelled", id);
            detail.insert("cancelled_by", LAPSED);
            edit.push_op(RECOVERY, By::Service, None, detail)
                .map(|_| ())
        }
        Decision::Effective => {
            edit.push_op(RECOVERY, By::Service, None, state_detail("effective", id))?;
            let Some(mut record) = key_record_of(new_key, edit.now(), OpSeq::FIRST) else {
                return Err(StoreError::Io(std::io::Error::other(
                    "unreadable new_key in the pending recovery",
                )));
            };
            let mut detail = Mapping::new();
            detail.insert("authorised_by", authorised_by);
            detail.insert("recovery_id", id);
            let seq = edit.push_op(OpKind::BIND, By::Service, Some(record.fingerprint), detail)?;
            record.bound = Bound {
                at: edit.now(),
                op: seq,
            };
            // FTR-022: the key a recovery binds starts its binding now.
            record.binding_until = Some(edit.now() + binding_life);
            edit.put_key(record)
        }
    }
}

/// Finalises `user`'s pending recovery if its deadline has passed (R-2): under the lock,
/// re-reads; a new key still valid (and, if CA-issued, not revoked by its CA) is bound in one
/// commit with `state: effective`; one that expired or was revoked gives
/// `state: cancelled, cancelled_by: lapsed`; an unknown CA status leaves it pending. Returns
/// the commit, or `None` when nothing was committed.
pub async fn finalise_if_due(
    d: &AccountDeps,
    user: &UserId,
) -> Result<Option<CommitId>, StoreError> {
    let lock = lock_name(user);
    d.private
        .with_advisory_lock(&lock, || finalise_locked(d, user))
        .await
        .map_err(|e| lock_error(&lock, e))?
}

async fn finalise_locked(d: &AccountDeps, user: &UserId) -> Result<Option<CommitId>, StoreError> {
    let reader = d.reader.clone();
    let who = user.clone();
    // FTR-022: a parked identity's recovery is finalised on its parked directory; `parked_from`
    // names the commit its records are restored from when the recovery completes.
    let Some((status, ops, parked_from)) = blocking(move || {
        let snap = reader.snapshot(reader.head()?)?;
        if let Some(dir) = snap.identity(&who)? {
            return Ok(Some((Some(dir.identity.status), dir.ops, None)));
        }
        match snap.parked(&who)? {
            Some(p) => Ok(Some((None, snap.ops_of(&who)?, Some(p.parked_from)))),
            None => Ok(None),
        }
    })
    .await?
    else {
        return Ok(None);
    };
    // FEAT-036: a disabled identity binds no key ever again; its pending recovery is void.
    if status == Some(IdentityStatus::Disabled) {
        tracing::info!(user = %user, "pending recovery of a disabled identity left void");
        return Ok(None);
    }
    let Some(op) = pending_op(&ops) else {
        return Ok(None);
    };
    let (Some(p), Some(new_key)) = (pending_of_op(op), new_key_of(op).cloned()) else {
        tracing::error!(user = %user, "unreadable pending recovery");
        return Ok(None);
    };
    let now = d.clock.now();
    if now < p.effective_after {
        return Ok(None);
    }
    let Some(record) = key_record_of(&new_key, now, OpSeq::FIRST) else {
        tracing::error!(recovery = %p.recovery_id, "unreadable new key in a pending recovery");
        return Ok(None);
    };
    let ca = match record.issuer {
        Issuer::Ca { .. }
            if decide(&record, p.effective_after, now, None) == Decision::Effective =>
        {
            Some(
                CaChecks::new(Arc::new(d.clone()))
                    .check_bound(&record.fingerprint)
                    .await,
            )
        }
        _ => None,
    };
    let decision = decide(&record, p.effective_after, now, ca.as_ref());
    if decision == Decision::Wait {
        tracing::info!(recovery = %p.recovery_id, "recovery left pending: CA status unknown");
        return Ok(None);
    }
    let id = p.recovery_id.to_string();
    let factor = p.authorised_by.as_str();
    let dec = decision.clone();
    let life = d.cfg.lifecycle.binding_life;
    let reader = d.reader.clone();
    let committed = d
        .commit_and_index(user, move |edit| {
            // FTR-022: only a recovery that completes with a new valid key restores a parked
            // identity, in the same commit; a lapsed one leaves it parked.
            if let Some(from) = parked_from
                && dec == Decision::Effective
            {
                crate::park::unpark_in(edit, &reader.snapshot(from)?)?;
                let mut detail = Mapping::new();
                detail.insert("restored_from", from.to_string());
                detail.insert("by_recovery", id.clone());
                edit.push_op(OpKind::UNPARK, By::Service, None, detail)?;
            }
            finalise_edit(edit, &dec, &id, factor, &new_key, life)
        })
        .await?;
    match decision {
        Decision::Effective => {
            tracing::info!(recovery = %p.recovery_id, "recovery effective");
            d.metrics
                .recovery(sigillr_telemetry::RecoveryResult::Effective);
            audit(
                d,
                "recovery.effective",
                Actor::Service,
                user,
                &p.recovery_id,
            );
        }
        _ => {
            forget_revocation_inputs(d, user, &p.new_key, &p.recovery_id).await;
            tracing::info!(recovery = %p.recovery_id, "recovery lapsed");
            d.metrics
                .recovery(sigillr_telemetry::RecoveryResult::Lapsed);
            audit(
                d,
                "recovery.cancelled",
                Actor::Service,
                user,
                &p.recovery_id,
            );
        }
    }
    Ok(Some(committed.commit))
}

/// The job body: finalises every pending recovery the index reports due. Returns how many
/// commits were made; one identity's failure is logged and the rest go on.
pub async fn finalise_due(d: &AccountDeps) -> Result<usize, StoreError> {
    let due = d
        .index
        .pending_recoveries_due(d.clock.now())
        .await
        .map_err(|e| StoreError::Io(std::io::Error::other(format!("index: {e}"))))?;
    let mut done = 0;
    for (user, id) in due {
        match finalise_if_due(d, &user).await {
            Ok(Some(_)) => done += 1,
            Ok(None) => {}
            Err(e) => {
                tracing::warn!(error = %e, recovery = %id, "recovery not finalised; retried next tick")
            }
        }
    }
    Ok(done)
}

/// The scheduler job `recovery-finaliser`, every `every`.
pub fn finaliser_job(d: Arc<AccountDeps>, every: std::time::Duration) -> Job {
    Job {
        name: FINALISER_JOB,
        every,
        run: Arc::new(move || {
            let d = Arc::clone(&d);
            Box::pin(async move {
                finalise_due(&d)
                    .await
                    .map(|_| ())
                    .map_err(|e| JobError::Failed(e.to_string()))
            })
        }),
    }
}

#[cfg(test)]
mod tests {
    use time::macros::datetime;

    use super::*;

    fn new_key(not_after: OffsetDateTime) -> NewKey {
        NewKey {
            fingerprint: "sha256:77ad7aa1d2c3b4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d"
                .parse()
                .unwrap(),
            public_key: "-----BEGIN PUBLIC KEY-----\n-----END PUBLIC KEY-----\n".into(),
            algorithm: "ecdsa-p256".into(),
            key_type: KeyType::X509,
            usage: KeyUsage::Login,
            not_before: datetime!(2026-01-01 00:00 UTC),
            not_after: Some(not_after),
            issuer: Issuer::SelfSigned,
            subkeys: vec![],
        }
    }

    fn pending(id: &str, key: &NewKey, requested: OffsetDateTime) -> OpRecord {
        let mut detail = state_detail("pending", id);
        detail.insert("new_key", new_key_detail(key));
        detail.insert("authorised_by", "totp");
        detail.insert("requested_at", ts(requested));
        detail.insert("effective_after", ts(requested + DEFAULT_WAITING_WINDOW));
        OpRecord {
            seq: OpSeq::new(3),
            op: RECOVERY,
            at: requested,
            user_id: UserId::from_registry("alice").unwrap(),
            by: By::User,
            key: None,
            detail,
            prev: None,
        }
    }

    /// A new key that expired before the deadline gives `cancelled_by: lapsed`.
    #[test]
    fn lapsed_new_key_cancels() {
        let requested = datetime!(2026-11-22 10:00 UTC);
        let id = RecoveryId::from_bytes([7; 16]);
        // The new certificate ends one hour into the window.
        let key = new_key(requested + Duration::hours(1));
        let op = pending(id.as_str(), &key, requested);
        let p = pending_of_op(&op).unwrap();
        assert_eq!(p.effective_after, requested + Duration::hours(48));
        let record = key_record_of(new_key_of(&op).unwrap(), requested, OpSeq::FIRST).unwrap();
        assert_eq!(record.fingerprint, key.fingerprint);
        assert_eq!(record.not_after, key.not_after);

        // Before the deadline nothing happens; after it, the lapsed key cancels.
        let before = p.effective_after - Duration::minutes(1);
        assert_eq!(
            decide(&record, p.effective_after, before, None),
            Decision::Wait
        );
        let after = p.effective_after + Duration::minutes(1);
        assert_eq!(
            decide(&record, p.effective_after, after, None),
            Decision::Lapsed
        );

        // A key still valid at the deadline becomes effective; an unknown CA status waits.
        let fresh = key_record_of(
            &new_key_detail(&new_key(datetime!(2036-01-01 00:00 UTC))),
            requested,
            OpSeq::FIRST,
        )
        .unwrap();
        assert_eq!(
            decide(&fresh, p.effective_after, after, None),
            Decision::Effective
        );
        let unknown = CaStatus::Unknown { tried: vec![] };
        assert_eq!(
            decide(&fresh, p.effective_after, after, Some(&unknown)),
            Decision::Wait
        );

        // The lapsed commit's op: state cancelled, cancelled_by lapsed, for this recovery.
        let lapsed = {
            let mut d = state_detail("cancelled", id.as_str());
            d.insert("cancelled_by", LAPSED);
            d
        };
        assert_eq!(text(&lapsed, "cancelled_by"), Some("lapsed"));
        let mut cancelled = op.clone();
        cancelled.seq = OpSeq::new(4);
        cancelled.detail = lapsed;
        assert!(pending_op(std::slice::from_ref(&op)).is_some());
        assert!(pending_op(&[op, cancelled]).is_none(), "no longer pending");
    }

    #[test]
    fn pending_recovery_reads_back_from_the_index_json() {
        let id = RecoveryId::from_bytes([9; 16]);
        let v = serde_json::json!({
            "recovery_id": id.as_str(),
            "new_key": "sha256:77ad7aa1d2c3b4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d",
            "authorised_by": "recovery_code",
            "requested_at": "2026-11-22T10:00:00Z",
            "effective_after": "2026-11-24T10:00:00Z",
        });
        let p = PendingRecovery::from_index(&v).unwrap();
        assert_eq!(p.recovery_id, id);
        assert_eq!(p.authorised_by, FactorKind::RecoveryCode);
        assert_eq!(p.effective_after, datetime!(2026-11-24 10:00 UTC));
    }
}
