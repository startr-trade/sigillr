//! Voluntary, irrevocable disable with a cancellation window (FEAT-036).
//!
//! A logged-in owner asks to disable; a `disable_requested` op is published and the identity is
//! `disabling` until `effective_at` (the request's time plus `SIGILLR_WAITING_WINDOW`). Until
//! then any still-valid bound key, the TOTP code or a recovery code cancels it with a
//! `disable_cancelled` op. When the window has passed, the completion job revokes every key and
//! commits `status: disabled` with one `disable_effective` op, queues back-channel logout and
//! then deletes every private row of the person. Each step is idempotent and resumable from the
//! intent row of the private store.
//!
//! "Already pending", "cooling down" and "not pending" are decided from a read at the
//! registry's head before anything is committed: `publish` writes a commit whenever its closure
//! succeeds, so the planners below only re-check the status and the ops head they were planned
//! against.

use sigillr_model::{Actor, AuditEvent, CommitId, Subject, UserId};
use sigillr_model::{
    By, Fingerprint, IdentityRecord, IdentityStatus, KeyStatus, OpRecord, OpSeq, Revocation,
};
use sigillr_private::PrivateError;
use sigillr_store::{Edit, IdentityDir, Precondition, StoreError};
use sigillr_telemetry::DisableEvent;
use time::{Duration, OffsetDateTime};

pub use sigillr_index::disable::{
    DISABLE_CANCELLED, DISABLE_EFFECTIVE, DISABLE_REQUESTED, DisableCancelled, DisableEffective,
    DisableRequested,
};

use crate::factor_policy::{FactorInput, FactorMethod, prove_second_factor};
use crate::login::LoggedIn;
use crate::notice::{self, NoticeAck, NoticeRequired};
use crate::publish::{PublishError, PublishTarget, publish};
use crate::second_factor::{self, AttemptScope, FactorError};
use crate::{AccountDeps, Job, JobError, blocking};

/// The scheduler job that completes disables past their deadline.
pub const DISABLE_JOB: &str = "disable-finaliser";

/// The default of `SIGILLR_DISABLE_FINALISER_INTERVAL`.
pub const DEFAULT_FINALISER_INTERVAL: std::time::Duration = std::time::Duration::from_secs(60);
/// The default of `SIGILLR_DISABLE_LOGOUT_WAIT`.
pub const DEFAULT_LOGOUT_WAIT: Duration = Duration::seconds(60);
/// The default of `SIGILLR_DISABLE_COOLDOWN`.
pub const DEFAULT_COOLDOWN: Duration = Duration::hours(24);

/// How many times a request, a cancel or a completion reads again after its commit found the
/// identity changed since its read.
const ATTEMPTS: usize = 3;

/// The disable settings. The waiting window is the recovery's (`SIGILLR_WAITING_WINDOW`,
/// [`crate::RecoveryConfig::waiting_window`]), read when the request is made.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DisableConfig {
    /// How often the completion job runs (`SIGILLR_DISABLE_FINALISER_INTERVAL`, 60 s).
    pub finaliser_interval: std::time::Duration,
    /// How long a completion waits for the logout notices before the purge
    /// (`SIGILLR_DISABLE_LOGOUT_WAIT`, 60 s).
    pub logout_wait: Duration,
    /// How long after a cancelled disable another may start (`SIGILLR_DISABLE_COOLDOWN`, 24 h).
    pub cooldown: Duration,
}

impl Default for DisableConfig {
    fn default() -> Self {
        DisableConfig {
            finaliser_interval: DEFAULT_FINALISER_INTERVAL,
            logout_wait: DEFAULT_LOGOUT_WAIT,
            cooldown: DEFAULT_COOLDOWN,
        }
    }
}

/// The reason written into each key revoked by a completed disable.
pub const REVOKED_REASON: &str = "identity_disabled";

/// Where an identity stands with respect to a disable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DisableState {
    /// No disable is pending and none took effect.
    None,
    /// A disable waits for its deadline.
    Pending {
        /// When it was asked for (the op's time).
        requested_at: OffsetDateTime,
        /// When it takes effect.
        effective_at: OffsetDateTime,
        /// The key the request was made with.
        by_key: Fingerprint,
        /// The `disable_requested` op.
        seq: OpSeq,
    },
    /// The identity is disabled for good.
    Disabled {
        /// When the disable took effect.
        at: OffsetDateTime,
    },
}

/// How a cancel is proved.
#[derive(Debug, Clone, Copy)]
pub enum CancelBy<'a> {
    /// A still-valid bound key, logged in.
    BoundKey(Fingerprint),
    /// A code: six digits are the TOTP code, anything else a recovery code.
    Code(&'a str),
}

/// How far [`complete_if_due`] got.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompletionStep {
    /// The deadline has not passed.
    NotDue,
    /// A cancel landed before the completion's commit.
    CancelledFirst,
    /// Every step is done; the private data is deleted.
    Done,
    /// The public commit and the logout are done; the purge waits for the logout outbox.
    Waiting,
}

/// Why a disable step was refused or failed.
#[derive(Debug, thiserror::Error)]
pub enum DisableError {
    /// The identity is already disabled.
    #[error("the identity is already disabled")]
    AlreadyDisabled,
    /// A disable was cancelled less than the cooldown ago.
    #[error("a disable was cancelled recently; another may start after {until}")]
    CoolingDown {
        /// When a new request is allowed.
        until: OffsetDateTime,
    },
    /// No disable is pending.
    #[error("no disable is pending")]
    NotPending,
    /// The deadline has not passed.
    #[error("the disable is not yet due")]
    NotYetDue,
    /// The typed user_id is not the logged-in identity's.
    #[error("the typed user_id does not match")]
    TypedUserIdMismatch,
    /// No such identity, or one whose status allows no disable.
    #[error("the identity cannot be disabled")]
    NotUsable,
    /// The permanence notice must be acknowledged first.
    #[error("the permanence notice must be acknowledged first")]
    Notice(NoticeRequired),
    /// The second factor was refused.
    #[error("second factor: {0}")]
    Factor(FactorError),
    /// The identity changed between every read and its commit.
    #[error("the identity changed meanwhile")]
    Conflict,
    /// The registry failed.
    #[error("the registry failed: {0}")]
    Store(StoreError),
    /// The private store failed.
    #[error("the private store failed: {0}")]
    Private(PrivateError),
    /// The identity is a provisional registration, not published yet (FTR-022).
    #[error("the identity is not published yet")]
    NotPublished,
}

/// Folds the record and its ops: status `disabling` with a readable last `disable_requested` op
/// is `Pending`; status `disabled` is `Disabled` (at the last `disable_effective` op, else the
/// last op); anything else is `None`.
pub fn disable_state(identity: &IdentityRecord, ops: &[OpRecord]) -> DisableState {
    match identity.status {
        IdentityStatus::Disabled => DisableState::Disabled {
            at: ops
                .iter()
                .rev()
                .find(|o| o.op == DISABLE_EFFECTIVE)
                .or(ops.last())
                .map_or(identity.created, |o| o.at),
        },
        IdentityStatus::Disabling => {
            let Some(op) = sigillr_index::disable::last_request(ops) else {
                return DisableState::None;
            };
            match (DisableRequested::from_detail(&op.detail), op.key) {
                (Some(d), Some(by_key)) => DisableState::Pending {
                    requested_at: op.at,
                    effective_at: d.effective_at,
                    by_key,
                    seq: op.seq,
                },
                _ => {
                    tracing::error!(user = %identity.user_id, seq = %op.seq, "unreadable disable_requested op");
                    DisableState::None
                }
            }
        }
        IdentityStatus::Active | IdentityStatus::Retired => DisableState::None,
    }
}

/// When a new request is allowed again: the last `disable_cancelled` op's time plus `cooldown`,
/// if that is after `now`.
pub fn cooling_until(
    ops: &[OpRecord],
    now: OffsetDateTime,
    cooldown: Duration,
) -> Option<OffsetDateTime> {
    let until = ops.iter().rev().find(|o| o.op == DISABLE_CANCELLED)?.at + cooldown;
    (until > now).then_some(until)
}

/// Blanks the profile at the head: no pseudonym, no tags. FEAT-039's retire calls it too.
pub fn blank_profile(r: &mut IdentityRecord) {
    r.pseudonym = None;
    r.tags.clear();
}

fn identity_of(edit: &Edit<'_>) -> Result<IdentityRecord, StoreError> {
    edit.identity()
        .cloned()
        .ok_or_else(|| StoreError::UnknownIdentity(edit.user_id().clone()))
}

/// Edit closure of a request: requires `IdentityStatusIs(Active)` and `OpsHeadIs(seen)`; writes
/// status `disabling` and one `disable_requested` op by `by_key` with
/// `effective_at = now + window` and the current notice version. Decides nothing else.
pub fn plan_request(
    edit: &mut Edit<'_>,
    seen: Option<OpSeq>,
    now: OffsetDateTime,
    window: Duration,
    by_key: &Fingerprint,
) -> Result<(), StoreError> {
    edit.require(&Precondition::IdentityStatusIs(IdentityStatus::Active))?;
    edit.require(&Precondition::OpsHeadIs(seen))?;
    let mut r = identity_of(edit)?;
    let detail = DisableRequested {
        effective_at: now + window,
        notice: notice::CURRENT.version,
    };
    edit.push_op(
        DISABLE_REQUESTED,
        By::User,
        Some(*by_key),
        detail.to_detail(),
    )?;
    r.status = IdentityStatus::Disabling;
    edit.put_identity(r)
}

/// Edit closure of a cancel: requires `IdentityStatusIs(Disabling)` and `OpsHeadIs(seen)`;
/// writes status `active` and one `disable_cancelled` op (`via` `bound_key`, `totp` or
/// `recovery_code`), naming `key` when a bound key cancelled.
pub fn plan_cancel(
    edit: &mut Edit<'_>,
    seen: Option<OpSeq>,
    key: Option<&Fingerprint>,
    via: &'static str,
) -> Result<(), StoreError> {
    edit.require(&Precondition::IdentityStatusIs(IdentityStatus::Disabling))?;
    edit.require(&Precondition::OpsHeadIs(seen))?;
    let mut r = identity_of(edit)?;
    let detail = DisableCancelled {
        via: via.to_owned(),
    };
    edit.push_op(
        DISABLE_CANCELLED,
        By::User,
        key.copied(),
        detail.to_detail(),
    )?;
    r.status = IdentityStatus::Active;
    edit.put_identity(r)
}

/// Edit closure of the completion: requires `IdentityStatusIs(Disabling)`, `OpsHeadIs(seen)`
/// and `now` at or after the pending request's `effective_at` (else `PreconditionFailed` of
/// `IdentityStatusIs(Disabling)`). In one change: one `disable_effective` op, every key not yet
/// revoked put revoked by the service with reason `identity_disabled`, the identity `disabled`
/// with its profile blanked. Returns the keys it revoked.
pub fn plan_complete(
    edit: &mut Edit<'_>,
    seen: Option<OpSeq>,
    now: OffsetDateTime,
) -> Result<Vec<Fingerprint>, StoreError> {
    let not_due = || {
        StoreError::PreconditionFailed(Precondition::IdentityStatusIs(IdentityStatus::Disabling))
    };
    edit.require(&Precondition::IdentityStatusIs(IdentityStatus::Disabling))?;
    edit.require(&Precondition::OpsHeadIs(seen))?;
    let mut r = identity_of(edit)?;
    let effective_at = sigillr_index::disable::last_request(edit.ops())
        .and_then(|o| DisableRequested::from_detail(&o.detail))
        .map(|d| d.effective_at)
        .ok_or_else(not_due)?;
    if now < effective_at {
        return Err(not_due());
    }
    let keys: Vec<_> = edit
        .keys()
        .filter(|k| k.status != KeyStatus::Revoked)
        .cloned()
        .collect();
    let revoked_keys: Vec<Fingerprint> = keys.iter().map(|k| k.fingerprint).collect();
    let detail = DisableEffective {
        revoked_keys: revoked_keys.clone(),
    };
    let seq = edit.push_op(DISABLE_EFFECTIVE, By::Service, None, detail.to_detail())?;
    for mut k in keys {
        k.status = KeyStatus::Revoked;
        k.revoked = Some(Revocation {
            at: now,
            by: By::Service,
            reason: REVOKED_REASON.to_owned(),
            op: seq,
        });
        edit.put_key(k)?;
    }
    r.status = IdentityStatus::Disabled;
    // the proof lapses when the disable takes effect (DEF-042)
    r.proofing = sigillr_model::Proofing::SelfAsserted;
    r.proof = None;
    blank_profile(&mut r);
    edit.put_identity(r)?;
    Ok(revoked_keys)
}

/// The identity's directory at the registry's head (`None`: no such identity).
async fn head_dir(d: &AccountDeps, user: &UserId) -> Result<Option<IdentityDir>, StoreError> {
    let reader = d.reader.clone();
    let user = user.clone();
    blocking(move || {
        let snap = reader.snapshot(reader.head()?)?;
        snap.identity(&user)
    })
    .await
}

/// The state at the registry's head.
async fn state_at_head(d: &AccountDeps, user: &UserId) -> Result<DisableState, DisableError> {
    match head_dir(d, user).await.map_err(DisableError::Store)? {
        Some(dir) => Ok(disable_state(&dir.identity, &dir.ops)),
        None => Err(DisableError::NotUsable),
    }
}

/// Asks to disable `who`'s identity (R-1). `typed_user_id` must be the identity's user_id (in
/// its stored form: NFKC, lower case, trimmed), checked before anything is read. Then, at most
/// [`ATTEMPTS`] times: reads the identity and its ops at the registry's head; a disabled one is
/// `AlreadyDisabled`, a pending disable is returned as it is (no commit), a status other than
/// `active` is `NotUsable`, a cancel less than the cooldown ago is `CoolingDown`; otherwise it
/// publishes the request (the notice check and the commit are one step). A commit that finds the
/// identity changed since the read reads again; after the last attempt, `Conflict`.
pub async fn request(
    d: &AccountDeps,
    who: &LoggedIn,
    typed_user_id: &str,
    ack: Option<&NoticeAck>,
) -> Result<DisableState, DisableError> {
    if sigillr_model::names::fold(typed_user_id) != who.user_id.as_str() {
        return Err(DisableError::TypedUserIdMismatch);
    }
    let user = &who.user_id;
    let by_key = who.key_fingerprint;
    let committed = retry(|| async move {
        let dir = match head_dir(d, user).await {
            Ok(Some(dir)) => dir,
            Ok(None) => return Attempt::Done(Err(DisableError::NotUsable)),
            Err(e) => return Attempt::Done(Err(DisableError::Store(e))),
        };
        let now = d.clock.now();
        match disable_state(&dir.identity, &dir.ops) {
            DisableState::Disabled { .. } => {
                return Attempt::Done(Err(DisableError::AlreadyDisabled));
            }
            p @ DisableState::Pending { .. } => return Attempt::Done(Ok(Err(p))),
            DisableState::None => {}
        }
        if dir.identity.status != IdentityStatus::Active {
            return Attempt::Done(Err(DisableError::NotUsable));
        }
        if let Some(until) = cooling_until(&dir.ops, now, d.cfg.disable.cooldown) {
            return Attempt::Done(Err(DisableError::CoolingDown { until }));
        }
        let seen = dir.ops.last().map(|o| o.seq);
        let window = d.cfg.recovery.waiting_window;
        let published = publish(d, PublishTarget::Existing(user.clone()), ack, move |e| {
            plan_request(e, seen, now, window, &by_key)
        })
        .await;
        match published {
            Ok(c) => Attempt::Done(Ok(Ok(c.commit))),
            Err(PublishError::NoticeRequired(n)) => Attempt::Done(Err(DisableError::Notice(n))),
            Err(PublishError::Store(e)) => store_attempt(e, "disable request"),
            Err(PublishError::NotPublished) => Attempt::Done(Err(DisableError::NotPublished)),
        }
    })
    .await?;
    match committed {
        // Already pending: nothing was committed.
        Err(p) => Ok(p),
        Ok(commit) => {
            d.metrics.disable_event(DisableEvent::Requested);
            audit(
                d,
                "identity.disable.requested",
                Actor::User(user.clone()),
                user,
                Some(commit),
            );
            let state = state_at_head(d, user).await?;
            if let DisableState::Pending { effective_at, .. } = &state {
                tracing::info!(effective_at = %effective_at, "disable requested");
            }
            Ok(state)
        }
    }
}

/// What one attempt of a read-then-commit gave.
pub(crate) enum Attempt<T> {
    /// Finished, either way.
    Done(Result<T, DisableError>),
    /// The commit found the identity changed since the read: read again.
    Again,
}

/// A store error of an attempt: a failed precondition (the identity changed between the read and
/// the commit) reads again; anything else ends.
fn store_attempt<T>(e: StoreError, what: &str) -> Attempt<T> {
    if matches!(e, StoreError::PreconditionFailed(_)) {
        tracing::info!(error = %e, "{what}: the identity changed; reading again");
        Attempt::Again
    } else {
        Attempt::Done(Err(DisableError::Store(e)))
    }
}

/// Runs `attempt` until it is done, at most [`ATTEMPTS`] times; then `Conflict`.
pub(crate) async fn retry<T, F, Fut>(mut attempt: F) -> Result<T, DisableError>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Attempt<T>>,
{
    for _ in 0..ATTEMPTS {
        if let Attempt::Done(r) = attempt().await {
            return r;
        }
    }
    Err(DisableError::Conflict)
}

/// Cancels `user`'s pending disable (R-2). With a code, the second factor is proved first, once,
/// on the counter `disable-cancel:<user_id>`; a bound key (already checked by the login) needs no
/// proof. Then, at most [`ATTEMPTS`] times: reads at head; a disabled identity is
/// `AlreadyDisabled`, one with no pending disable `NotPending`; else one commit with
/// `status: active` and a `disable_cancelled` op. A cancel publishes nothing the person typed,
/// so it does not need the permanence notice. A recovery code spent by the proof is given back
/// when no cancel was committed.
pub async fn cancel(d: &AccountDeps, user: &UserId, by: CancelBy<'_>) -> Result<(), DisableError> {
    let (key, via, spent) = match by {
        CancelBy::BoundKey(fp) => (Some(fp), "bound_key", None),
        CancelBy::Code(code) => {
            let proof = prove_second_factor(
                d,
                user,
                AttemptScope::DisableCancel,
                FactorInput::Code(code),
            )
            .await
            .map_err(DisableError::Factor)?;
            let via = match proof.method() {
                FactorMethod::Totp => "totp",
                FactorMethod::RecoveryCode => "recovery_code",
                FactorMethod::Passkey => "passkey",
            };
            (None, via, proof.spent().cloned())
        }
    };
    let result = cancel_committed(d, user, key, via).await;
    if result.is_err()
        && let Some(used) = spent
        && let Err(e) = second_factor::release_recovery_code(d, used).await
    {
        tracing::error!(error = %e, "a spent recovery code could not be released");
    }
    let commit = result?;
    tracing::info!(via, "disable cancelled");
    d.metrics.disable_event(DisableEvent::Cancelled);
    audit(
        d,
        "identity.disable.cancelled",
        Actor::User(user.clone()),
        user,
        Some(commit),
    );
    Ok(())
}

async fn cancel_committed(
    d: &AccountDeps,
    user: &UserId,
    key: Option<Fingerprint>,
    via: &'static str,
) -> Result<CommitId, DisableError> {
    retry(|| async move {
        let dir = match head_dir(d, user).await {
            Ok(Some(dir)) => dir,
            Ok(None) => return Attempt::Done(Err(DisableError::NotPending)),
            Err(e) => return Attempt::Done(Err(DisableError::Store(e))),
        };
        match disable_state(&dir.identity, &dir.ops) {
            DisableState::Disabled { .. } => {
                return Attempt::Done(Err(DisableError::AlreadyDisabled));
            }
            DisableState::None => return Attempt::Done(Err(DisableError::NotPending)),
            DisableState::Pending { .. } => {}
        }
        let seen = dir.ops.last().map(|o| o.seq);
        match d
            .commit_and_index(user, move |e| plan_cancel(e, seen, key.as_ref(), via))
            .await
        {
            Ok(c) => Attempt::Done(Ok(c.commit)),
            Err(e) => store_attempt(e, "disable cancel"),
        }
    })
    .await
}

/// A test seam: a one-shot action run between the completion's read and its commit, for one
/// identity, so a test can land another op there. Nothing is registered outside tests.
#[doc(hidden)]
pub mod seam {
    use std::collections::HashMap;
    use std::sync::{Mutex, OnceLock};

    use sigillr_model::UserId;

    type Action = Box<dyn FnOnce() + Send>;

    fn actions() -> &'static Mutex<HashMap<UserId, Action>> {
        static ACTIONS: OnceLock<Mutex<HashMap<UserId, Action>>> = OnceLock::new();
        ACTIONS.get_or_init(Mutex::default)
    }

    /// Runs `f` once, the next time a completion of `user` is between its read and its commit.
    pub fn before_complete_commit(user: &UserId, f: impl FnOnce() + Send + 'static) {
        actions()
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert(user.clone(), Box::new(f));
    }

    pub(super) fn between_read_and_commit(user: &UserId) {
        let f = actions()
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(user);
        if let Some(f) = f {
            f();
        }
    }
}

/// An audit event about `user`'s disable; `commit` is the registry commit it made, if any. It
/// names no key and no code.
fn audit(
    d: &AccountDeps,
    kind: &'static str,
    actor: Actor,
    user: &UserId,
    commit: Option<CommitId>,
) {
    let mut subjects = vec![Subject::User(user.clone())];
    subjects.extend(commit.map(Subject::Commit));
    d.audit.emit(AuditEvent {
        kind,
        at: d.clock.now(),
        actor,
        subjects,
        correlation_id: None,
    });
}

fn lock_name(user: &UserId) -> String {
    format!("disable:{}", user.as_str())
}

/// Step 3 of the completion: the public commit. Reads at the registry's head; a disabled
/// identity is already done (a crash after the commit); one no longer disabling had its disable
/// cancelled first (the intent row is deleted); one whose deadline is after `now` is not due.
/// Otherwise records the intent row and commits [`plan_complete`]. A commit that finds the
/// identity changed reads again and decides again, so an unrelated op is never taken for a
/// cancel; after the last attempt, `Conflict` (the next run tries again). Idempotent.
pub async fn complete_public(
    d: &AccountDeps,
    user: &UserId,
    now: OffsetDateTime,
) -> Result<CompletionStep, DisableError> {
    let intents = d.private.disable_completion();
    let step = retry(|| async move {
        let dir = match head_dir(d, user).await {
            Ok(Some(dir)) => dir,
            Ok(None) => return Attempt::Done(Err(DisableError::NotPending)),
            Err(e) => return Attempt::Done(Err(DisableError::Store(e))),
        };
        match disable_state(&dir.identity, &dir.ops) {
            DisableState::Disabled { .. } => return Attempt::Done(Ok(CompletionStep::Done)),
            DisableState::None => return Attempt::Done(Ok(CompletionStep::CancelledFirst)),
            DisableState::Pending { effective_at, .. } if now < effective_at => {
                return Attempt::Done(Ok(CompletionStep::NotDue));
            }
            DisableState::Pending { .. } => {}
        }
        if let Err(e) = intents.start(user, now).await {
            return Attempt::Done(Err(DisableError::Private(e)));
        }
        seam::between_read_and_commit(user);
        let seen = dir.ops.last().map(|o| o.seq);
        match d
            .commit_and_index(user, move |e| plan_complete(e, seen, now).map(|_| ()))
            .await
        {
            Ok(c) => {
                d.metrics.disable_event(DisableEvent::Completed);
                audit(
                    d,
                    "identity.disable.completed",
                    Actor::Service,
                    user,
                    Some(c.commit),
                );
                let revoked = dir
                    .keys
                    .iter()
                    .filter(|k| k.status != KeyStatus::Revoked)
                    .count();
                tracing::info!(
                    keys = revoked,
                    "disable effective: keys revoked, identity disabled"
                );
                Attempt::Done(Ok(CompletionStep::Done))
            }
            Err(e) => store_attempt(e, "disable completion"),
        }
    })
    .await?;
    match step {
        CompletionStep::Done => intents
            .mark_public_done(user)
            .await
            .map_err(DisableError::Private)?,
        CompletionStep::CancelledFirst => {
            intents.delete(user).await.map_err(DisableError::Private)?
        }
        CompletionStep::NotDue | CompletionStep::Waiting => {}
    }
    Ok(step)
}

/// Step 4: once the public commit is made, ends every grant of the person and queues one
/// back-channel logout per client in the same private transaction, and records when. Does
/// nothing when no completion is in progress, the public commit is not made, or the logout is
/// already queued. Idempotent.
pub async fn complete_logout(
    d: &AccountDeps,
    user: &UserId,
    now: OffsetDateTime,
) -> Result<(), DisableError> {
    let intents = d.private.disable_completion();
    let Some(row) = intents.get(user).await.map_err(DisableError::Private)? else {
        return Ok(());
    };
    if !row.public_done || row.logout_enqueued_at.is_some() {
        return Ok(());
    }
    let ended = d
        .private
        .grants()
        .revoke_for_user(user, sigillr_private::RevokeReason::IdentityDisabled, now)
        .await
        .map_err(DisableError::Private)?;
    intents
        .mark_logout_enqueued(user, now)
        .await
        .map_err(DisableError::Private)?;
    tracing::info!(grants = ended.len(), "disable: grants ended, logout queued");
    Ok(())
}

/// Step 5: once the logout is queued, deletes every private row of the person (the intent row
/// with them) when no logout is left undelivered or `SIGILLR_DISABLE_LOGOUT_WAIT` has passed
/// since it was queued: `Done`. Otherwise `Waiting`; before the public commit, `NotDue`. With no
/// completion in progress there is nothing left to delete: `Done`.
pub async fn complete_purge(
    d: &AccountDeps,
    user: &UserId,
    now: OffsetDateTime,
) -> Result<CompletionStep, DisableError> {
    let Some(row) = d
        .private
        .disable_completion()
        .get(user)
        .await
        .map_err(DisableError::Private)?
    else {
        return Ok(CompletionStep::Done);
    };
    if !row.public_done {
        return Ok(CompletionStep::NotDue);
    }
    let Some(enqueued) = row.logout_enqueued_at else {
        return Ok(CompletionStep::Waiting);
    };
    let undelivered = d
        .private
        .logout_outbox()
        .pending_for_user(user)
        .await
        .map_err(DisableError::Private)?;
    if undelivered > 0 && now < enqueued + d.cfg.disable.logout_wait {
        return Ok(CompletionStep::Waiting);
    }
    let rows = match d.private.delete_user(user).await {
        Ok(rows) => rows,
        Err(e) => {
            d.metrics.disable_purge_failure();
            audit(
                d,
                "identity.disable.purge_failed",
                Actor::Service,
                user,
                None,
            );
            return Err(DisableError::Private(e));
        }
    };
    tracing::info!(rows, undelivered, "disable complete: private data deleted");
    Ok(CompletionStep::Done)
}

/// Steps 3 to 5 for `user`, under the advisory lock `disable:<user_id>`.
pub async fn complete_if_due(
    d: &AccountDeps,
    user: &UserId,
) -> Result<CompletionStep, DisableError> {
    let lock = lock_name(user);
    d.private
        .with_advisory_lock(&lock, || async {
            let now = d.clock.now();
            match complete_public(d, user, now).await? {
                CompletionStep::Done => {}
                other => return Ok(other),
            }
            complete_logout(d, user, now).await?;
            complete_purge(d, user, now).await
        })
        .await
        .map_err(DisableError::Private)?
}

/// The job body: completes every identity the index reports past its deadline, then every
/// completion left in progress (a crash earlier). One identity's failure is logged and the rest
/// go on. Returns how many were completed.
pub async fn complete_due(d: &AccountDeps) -> Result<usize, DisableError> {
    let now = d.clock.now();
    let mut users = d.index.disable_due(now).await.map_err(|e| {
        DisableError::Store(StoreError::Io(std::io::Error::other(format!("index: {e}"))))
    })?;
    for row in d
        .private
        .disable_completion()
        .list()
        .await
        .map_err(DisableError::Private)?
    {
        if !users.contains(&row.user_id) {
            users.push(row.user_id);
        }
    }
    let mut done = 0;
    for user in users {
        match complete_if_due(d, &user).await {
            Ok(CompletionStep::Done) => done += 1,
            Ok(step) => tracing::debug!(?step, "disable not completed in this run"),
            Err(e) => tracing::warn!(error = %e, "disable not completed; retried next run"),
        }
    }
    match d.index.disable_backlog(now).await {
        Ok((pending, oldest)) => {
            let overdue = oldest.map_or(0, |at| {
                u64::try_from((now - at).whole_seconds()).unwrap_or(0)
            });
            d.metrics.disable_backlog(pending, overdue);
        }
        Err(e) => tracing::warn!(error = %e, "disable gauges not set"),
    }
    Ok(done)
}

/// The scheduler job `disable-finaliser`, every `every`.
pub fn completion_job(d: std::sync::Arc<AccountDeps>, every: std::time::Duration) -> Job {
    Job {
        name: DISABLE_JOB,
        every,
        run: std::sync::Arc::new(move || {
            let d = std::sync::Arc::clone(&d);
            Box::pin(async move {
                complete_due(&d)
                    .await
                    .map(|_| ())
                    .map_err(|e| JobError::Failed(e.to_string()))
            })
        }),
    }
}

#[cfg(test)]
mod tests {
    use sigillr_model::{
        Bound, Issuer, KeyRecord, KeyType, KeyUsage, Mapping, OpKind, UserId, from_yaml, to_yaml,
    };
    use sigillr_testkit::TempRegistry;
    use sigillr_testkit::fixtures::register_request;
    use time::macros::datetime;

    use super::*;

    const NOW: OffsetDateTime = datetime!(2026-11-22 10:00 UTC);

    fn fp(n: u8) -> Fingerprint {
        format!("sha256:{}", hex(n)).parse().unwrap()
    }

    fn hex(n: u8) -> String {
        format!("{n:02x}").repeat(32)
    }

    fn op(
        seq: u32,
        kind: OpKind,
        at: OffsetDateTime,
        key: Option<Fingerprint>,
        detail: Mapping,
    ) -> OpRecord {
        OpRecord {
            seq: OpSeq::new(seq),
            op: kind,
            at,
            user_id: UserId::from_registry("alice").unwrap(),
            by: By::User,
            key,
            detail,
            prev: None,
        }
    }

    fn identity(status: IdentityStatus) -> IdentityRecord {
        let mut rec = IdentityRecord::new(
            UserId::from_registry("alice").unwrap(),
            sigillr_model::Kind::Person,
            sigillr_model::Pseudonym::from_registry("Alice").unwrap(),
            vec!["tag".into()],
            NOW,
        );
        rec.status = status;
        rec
    }

    /// Each op's detail survives the op file's YAML, as the registry writes and reads it.
    #[test]
    fn disable_op_yaml_roundtrip() {
        let requested = DisableRequested {
            effective_at: NOW + Duration::hours(48),
            notice: 2,
        };
        let cancelled = DisableCancelled {
            via: "recovery_code".into(),
        };
        let effective = DisableEffective {
            revoked_keys: vec![fp(1), fp(2)],
        };
        let ops = [
            op(
                1,
                DISABLE_REQUESTED,
                NOW,
                Some(fp(1)),
                requested.to_detail(),
            ),
            op(2, DISABLE_CANCELLED, NOW, None, cancelled.to_detail()),
            op(3, DISABLE_EFFECTIVE, NOW, None, effective.to_detail()),
        ];
        let back: Vec<OpRecord> = ops
            .iter()
            .map(|o| from_yaml::<OpRecord>(&to_yaml(o)).expect("reads back"))
            .collect();
        assert_eq!(back[0].op.as_str(), "disable_requested");
        assert_eq!(back[1].op.as_str(), "disable_cancelled");
        assert_eq!(back[2].op.as_str(), "disable_effective");
        assert_eq!(back[0].key, Some(fp(1)));
        assert_eq!(
            DisableRequested::from_detail(&back[0].detail),
            Some(requested)
        );
        assert_eq!(
            DisableCancelled::from_detail(&back[1].detail),
            Some(cancelled)
        );
        assert_eq!(
            DisableEffective::from_detail(&back[2].detail),
            Some(effective)
        );
        let yaml = String::from_utf8(to_yaml(&ops[0])).unwrap();
        assert!(
            yaml.contains("effective_at: \"2026-11-24T10:00:00Z\""),
            "{yaml}"
        );
        assert!(yaml.contains("notice: 2"), "{yaml}");
        // A malformed detail is not read as a request.
        assert_eq!(DisableRequested::from_detail(&Mapping::new()), None);
    }

    #[test]
    fn disable_state_from_ops() {
        let effective_at = NOW + Duration::hours(48);
        let req = op(
            4,
            DISABLE_REQUESTED,
            NOW,
            Some(fp(1)),
            DisableRequested {
                effective_at,
                notice: 2,
            }
            .to_detail(),
        );
        // Active: nothing, whatever the ops say.
        assert_eq!(
            disable_state(
                &identity(IdentityStatus::Active),
                std::slice::from_ref(&req)
            ),
            DisableState::None
        );
        // Disabling with its request: pending, with the request's times, key and seq.
        assert_eq!(
            disable_state(
                &identity(IdentityStatus::Disabling),
                std::slice::from_ref(&req)
            ),
            DisableState::Pending {
                requested_at: NOW,
                effective_at,
                by_key: fp(1),
                seq: OpSeq::new(4),
            }
        );
        // The last request counts.
        let later = NOW + Duration::hours(30);
        let req2 = op(
            6,
            DISABLE_REQUESTED,
            later,
            Some(fp(2)),
            DisableRequested {
                effective_at: later + Duration::hours(48),
                notice: 2,
            }
            .to_detail(),
        );
        let cancel = op(
            5,
            DISABLE_CANCELLED,
            NOW + Duration::hours(1),
            None,
            DisableCancelled { via: "totp".into() }.to_detail(),
        );
        match disable_state(
            &identity(IdentityStatus::Disabling),
            &[req.clone(), cancel.clone(), req2],
        ) {
            DisableState::Pending { by_key, seq, .. } => {
                assert_eq!((by_key, seq), (fp(2), OpSeq::new(6)));
            }
            other => panic!("{other:?}"),
        }
        // Disabled: at the disable_effective op.
        let done_at = effective_at + Duration::minutes(1);
        let eff = op(
            7,
            DISABLE_EFFECTIVE,
            done_at,
            None,
            DisableEffective {
                revoked_keys: vec![],
            }
            .to_detail(),
        );
        assert_eq!(
            disable_state(&identity(IdentityStatus::Disabled), &[req.clone(), eff]),
            DisableState::Disabled { at: done_at }
        );
        // The cooldown runs from the last cancel.
        let cooldown = Duration::hours(24);
        let c_at = NOW + Duration::hours(1);
        assert_eq!(
            cooling_until(
                &[req.clone(), cancel.clone()],
                c_at + Duration::hours(2),
                cooldown
            ),
            Some(c_at + cooldown)
        );
        assert_eq!(
            cooling_until(&[req.clone(), cancel], c_at + cooldown, cooldown),
            None
        );
        assert_eq!(cooling_until(&[req], NOW, cooldown), None);
    }

    /// R-1: an op of another kind committed between the read and the commit fails the first
    /// attempt's precondition; the second attempt reads again and commits the request. A head
    /// move is never reported as a conflict at once.
    #[tokio::test]
    async fn request_survives_unrelated_op_between_read_and_commit() {
        let reg = TempRegistry::new();
        let req = register_request(1, NOW);
        let user = req.user_id.clone();
        let login = req.key.fingerprint;
        reg.registry().register(req, NOW).expect("register");
        let head = |reg: &TempRegistry| {
            let r = reg.registry().reader();
            r.snapshot(r.head().unwrap())
                .unwrap()
                .identity(&user)
                .unwrap()
                .unwrap()
        };
        let window = Duration::hours(48);
        let mut tries = 0;
        let reg = &reg;
        let user = &user;
        let out = retry(|| {
            tries += 1;
            let first = tries == 1;
            async move {
                let dir = head(reg);
                let seen = dir.ops.last().map(|o| o.seq);
                if first {
                    // Another op lands after the read: a profile edit, say.
                    reg.registry()
                        .commit(user, NOW, |e| {
                            e.push_op(
                                OpKind::new_static("profile_edit"),
                                By::User,
                                None,
                                Mapping::new(),
                            )
                            .map(|_| ())
                        })
                        .expect("unrelated op");
                }
                match reg
                    .registry()
                    .commit(user, NOW, |e| plan_request(e, seen, NOW, window, &login))
                {
                    Ok(_) => Attempt::Done(Ok(())),
                    Err(e) => store_attempt(e, "test"),
                }
            }
        })
        .await;
        assert!(out.is_ok(), "{out:?}");
        assert_eq!(tries, 2);
        let dir = head(reg);
        let kinds: Vec<&str> = dir.ops.iter().map(|o| o.op.as_str()).collect();
        assert_eq!(
            kinds[kinds.len() - 2..],
            ["profile_edit", "disable_requested"]
        );
        assert_eq!(dir.identity.status, IdentityStatus::Disabling);
    }

    fn signing_key(n: u8, at: OffsetDateTime) -> KeyRecord {
        KeyRecord {
            fingerprint: fp(n),
            key_type: KeyType::Ssh,
            usage: KeyUsage::Signing,
            algorithm: "ssh-ed25519".into(),
            public_key: format!("ssh-ed25519 AAAA{n}"),
            not_before: at,
            not_after: None,
            issuer: Issuer::SelfSigned,
            status: KeyStatus::Active,
            bound: Bound {
                at,
                op: OpSeq::FIRST,
            },
            binding_until: None,
            revoked: None,
            subkeys: vec![],
        }
    }

    #[test]
    fn plan_complete_revokes_every_key_in_one_change() {
        let reg = TempRegistry::new();
        let req = register_request(1, NOW);
        let user = req.user_id.clone();
        let login = req.key.fingerprint;
        reg.registry().register(req, NOW).expect("register");
        // Two more keys: one active, one already revoked by the user.
        reg.registry()
            .commit(&user, NOW, |e| {
                e.put_key(signing_key(1, NOW))?;
                e.put_key(signing_key(2, NOW))
            })
            .expect("bind");
        reg.registry()
            .revoke_key(&user, &fp(2), By::User, "user", None, NOW)
            .expect("revoke");
        let window = Duration::hours(48);
        let head = |reg: &TempRegistry| {
            let r = reg.registry().reader();
            r.snapshot(r.head().unwrap())
                .unwrap()
                .identity(&user)
                .unwrap()
                .unwrap()
        };
        let seen = head(&reg).ops.last().map(|o| o.seq);
        reg.registry()
            .commit(&user, NOW, |e| plan_request(e, seen, NOW, window, &login))
            .expect("request");

        // Before the deadline: refused, nothing written.
        let seen = head(&reg).ops.last().map(|o| o.seq);
        let early = NOW + window - Duration::seconds(1);
        let err = reg
            .registry()
            .commit(&user, early, |e| plan_complete(e, seen, early).map(|_| ()))
            .unwrap_err();
        assert!(
            matches!(
                err,
                StoreError::PreconditionFailed(Precondition::IdentityStatusIs(
                    IdentityStatus::Disabling
                ))
            ),
            "{err:?}"
        );
        // A stale head: refused.
        let late = NOW + window;
        let err = reg
            .registry()
            .commit(&user, late, |e| {
                plan_complete(e, Some(OpSeq::FIRST), late).map(|_| ())
            })
            .unwrap_err();
        assert!(
            matches!(
                err,
                StoreError::PreconditionFailed(Precondition::OpsHeadIs(_))
            ),
            "{err:?}"
        );

        let before = reg.registry().head();
        let mut revoked = Vec::new();
        let out = &mut revoked;
        reg.registry()
            .commit(&user, late, |e| {
                *out = plan_complete(e, seen, late)?;
                Ok(())
            })
            .expect("complete");
        let dir = head(&reg);
        // One commit.
        let r = reg.registry().reader();
        assert_eq!(
            r.verify_chain(Some(before), reg.registry().head()).unwrap(),
            1
        );
        let mut expect = vec![login, fp(1)];
        expect.sort();
        let mut got = revoked.clone();
        got.sort();
        assert_eq!(got, expect, "the two unrevoked keys");
        let last = dir.ops.last().unwrap();
        assert_eq!(last.op, DISABLE_EFFECTIVE);
        assert_eq!(last.by, By::Service);
        assert_eq!(
            DisableEffective::from_detail(&last.detail)
                .unwrap()
                .revoked_keys,
            revoked
        );
        for k in &dir.keys {
            assert_eq!(k.status, KeyStatus::Revoked, "{}", k.fingerprint);
            let rv = k.revoked.as_ref().unwrap();
            if k.fingerprint == fp(2) {
                assert_eq!(rv.reason, "user", "an earlier revocation stays");
            } else {
                assert_eq!(
                    (rv.reason.as_str(), rv.by, rv.op),
                    (REVOKED_REASON, By::Service, last.seq)
                );
            }
        }
        assert_eq!(dir.identity.status, IdentityStatus::Disabled);
        assert_eq!(dir.identity.pseudonym, None);
        assert!(dir.identity.tags.is_empty());
        assert!(
            matches!(disable_state(&dir.identity, &dir.ops), DisableState::Disabled { at } if at == late)
        );
    }
}
