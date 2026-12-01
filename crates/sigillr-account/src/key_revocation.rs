//! A user revokes one of their bound keys (FEAT-030): one service-signed commit through the
//! publishing gate with the holder's reason (`user` when the key is no longer used,
//! `key_compromise` when it may be compromised), then every grant made with the key ends. An
//! intent row in the private store, written under the lock `revoke:<fingerprint>` before the
//! commit, lets the `key-revocation-resume` job finish a revoke that crashed between the two
//! stores.

use std::sync::Arc;

use sigillr_model::{
    Actor, AuditEvent, By, CommitId, EffectiveKeyStatus, Fingerprint, KeyRecord, KeyStatus,
    KeyUsage, Mapping, OpKind, OpSeq, Subject, UserId,
};
use sigillr_private::{AdvisoryGuard, PrivateError, RevokeReason};
use sigillr_store::{Committed, Edit, Precondition, StoreError, revoke_in};
use sigillr_telemetry::RevokedBy;
use time::{Duration, OffsetDateTime};

use crate::login::LoggedIn;
use crate::notice::{NoticeAck, NoticeRequired};
use crate::publish::{PublishError, PublishTarget, publish};
use crate::{AccountDeps, Job, JobError, blocking};

/// The revocation code a holder writes when the key is no longer used.
pub const REASON_USER: &str = "user";
/// The revocation code a holder writes when the key may be compromised.
pub const REASON_KEY_COMPROMISE: &str = "key_compromise";
/// The audit kind of a user's key revocation.
pub const KEY_REVOKED: &str = "key.revoked";
/// The op kind of a holder's later mark of a key revoked as no longer used as compromised.
pub const MARK_COMPROMISED: OpKind = OpKind::new_static("mark_compromised");
/// The audit kind of that mark.
pub const KEY_MARKED_COMPROMISED: &str = "key.marked_compromised";

/// Why the holder revokes a key; the only two codes a holder can publish.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HolderReason {
    /// The key is no longer used (`user`).
    NoLongerUsed,
    /// The key may be compromised (`key_compromise`).
    Compromised,
}

impl HolderReason {
    /// The code written to the registry.
    pub fn as_str(self) -> &'static str {
        match self {
            HolderReason::NoLongerUsed => REASON_USER,
            HolderReason::Compromised => REASON_KEY_COMPROMISE,
        }
    }

    /// The reason a code names; `None` for anything but the two codes.
    pub fn parse(s: &str) -> Option<HolderReason> {
        match s {
            REASON_USER => Some(HolderReason::NoLongerUsed),
            REASON_KEY_COMPROMISE => Some(HolderReason::Compromised),
            _ => None,
        }
    }
}

/// Why a revoke or a mark was refused or failed.
#[derive(Debug, thiserror::Error)]
pub enum KeyRevokeError {
    /// No such key, or another identity's key (one answer, so it is not an oracle).
    #[error("no such key")]
    NotYours,
    /// The key is already revoked.
    #[error("the key is already revoked")]
    AlreadyRevoked,
    /// The key is the identity's last active login key and the person did not confirm.
    #[error("the key is the last active login key")]
    LastKeyNeedsConfirmation,
    /// A mark of a key that is not revoked.
    #[error("the key is not revoked")]
    NotRevoked,
    /// A mark of a key already revoked as compromised.
    #[error("the key is already marked compromised")]
    AlreadyCompromised,
    /// A mark of a key revoked by its CA or by a disable.
    #[error("the key's revocation cannot be marked")]
    NotMarkable,
    /// The identity changed meanwhile, three times running.
    #[error("the identity changed meanwhile")]
    Conflict,
    /// The current permanence notice is not acknowledged; nothing was committed.
    #[error("the permanence notice must be acknowledged first")]
    NoticeRequired(NoticeRequired),
    /// The registry or the index cannot be read or written; nothing was committed.
    #[error("the registry is unavailable")]
    RegistryUnavailable,
    /// The private store cannot be reached; nothing was committed.
    #[error("the private store is unavailable")]
    StoreUnavailable,
}

/// The one status rule of a key for the account pages, the list route and
/// [`plan_user_revoke`].
pub fn key_status(k: &KeyRecord, now: OffsetDateTime) -> EffectiveKeyStatus {
    k.effective_status(now, None)
}

/// Checks a revoke before anything is written: `NotYours` if `key` is not among `keys`,
/// `AlreadyRevoked` if its stored status is revoked, `LastKeyNeedsConfirmation` if it is an
/// active login key, no other login key is active, and the person did not confirm. A lapsed,
/// expired or not-yet-valid key never counts as active, and revoking one is allowed.
pub fn plan_user_revoke(
    keys: &[KeyRecord],
    key: &Fingerprint,
    confirm_last_key: bool,
    now: OffsetDateTime,
) -> Result<(), KeyRevokeError> {
    let k = keys
        .iter()
        .find(|k| k.fingerprint == *key)
        .ok_or(KeyRevokeError::NotYours)?;
    if k.status == KeyStatus::Revoked {
        return Err(KeyRevokeError::AlreadyRevoked);
    }
    let active_login = |k: &KeyRecord| {
        k.usage == KeyUsage::Login && key_status(k, now) == EffectiveKeyStatus::Active
    };
    if active_login(k)
        && !keys
            .iter()
            .any(|o| o.fingerprint != *key && active_login(o))
        && !confirm_last_key
    {
        return Err(KeyRevokeError::LastKeyNeedsConfirmation);
    }
    Ok(())
}

/// The registry half of a user's revoke: a `revoke` op `by: user` whose detail holds only the
/// holder's code and the key that authorised it.
pub fn apply_user_revoke(
    e: &mut Edit<'_>,
    key: &Fingerprint,
    reason: HolderReason,
    authorised_by: &Fingerprint,
) -> Result<OpSeq, StoreError> {
    revoke_in(e, key, By::User, reason.as_str(), Some(authorised_by))
}

/// What a user's revoke did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyRevokeOutcome {
    /// The registry commit that revoked the key.
    pub commit: CommitId,
    /// The holder's reason.
    pub reason: HolderReason,
    /// The grants ended (0 while `grants_pending`).
    pub grants_revoked: usize,
    /// The grants are not ended yet; the resume job ends them.
    pub grants_pending: bool,
    /// The key revoked is the one this session logged in with.
    pub was_login_key: bool,
}

/// How many times a commit refused by the identity's ops-head check is tried.
const ATTEMPTS: usize = 3;
/// How long an intent row waits before the resume job judges it.
const RESUME_AGE: Duration = Duration::seconds(10);
/// How often the resume job runs.
const RESUME_EVERY: std::time::Duration = std::time::Duration::from_secs(30);

fn lock_name(key: &Fingerprint) -> String {
    format!("revoke:{key}")
}

/// A publishing error as a refusal; `None` for the ops-head refusal, which is tried again.
fn publish_refusal(e: PublishError) -> Option<KeyRevokeError> {
    match e {
        PublishError::NoticeRequired(n) => Some(KeyRevokeError::NoticeRequired(n)),
        PublishError::NotPublished => Some(KeyRevokeError::NotYours),
        PublishError::Store(StoreError::UnknownKey(_) | StoreError::UnknownIdentity(_)) => {
            Some(KeyRevokeError::NotYours)
        }
        PublishError::Store(StoreError::KeyAlreadyRevoked) => Some(KeyRevokeError::AlreadyRevoked),
        PublishError::Store(StoreError::PreconditionFailed(_)) => None,
        PublishError::Store(e) => {
            tracing::warn!(error = %e, "key revocation: registry write failed");
            Some(KeyRevokeError::RegistryUnavailable)
        }
    }
}

/// The identity's keys as the index has them; an unknown identity has none.
async fn keys_of(d: &AccountDeps, user: &UserId) -> Result<Vec<KeyRecord>, KeyRevokeError> {
    match d.index.identity(user).await {
        Ok((answer, _)) => Ok(answer.map(|a| a.keys).unwrap_or_default()),
        Err(e) => {
            tracing::warn!(error = %e, "key revocation: index unavailable");
            Err(KeyRevokeError::RegistryUnavailable)
        }
    }
}

/// Steps 1 to 3 of a user's revoke: the checks from the index, then under the lock
/// `revoke:<fingerprint>` the intent row and one commit through the publishing gate. Leaves the
/// intent row in place on success; deletes it on any error. Records the user-revocation counter
/// and emits `key.revoked` once per committed revoke.
pub async fn commit_step(
    d: &AccountDeps,
    who: &LoggedIn,
    key: &Fingerprint,
    reason: HolderReason,
    confirm_last_key: bool,
    ack: Option<&NoticeAck>,
) -> Result<Committed, KeyRevokeError> {
    let keys = keys_of(d, &who.user_id).await?;
    plan_user_revoke(&keys, key, confirm_last_key, d.clock.now())?;
    let lock = lock_name(key);
    let committed = d
        .private
        .with_advisory_lock(&lock, || commit_locked(d, who, key, reason, ack))
        .await
        .map_err(|e| {
            tracing::warn!(error = %e, "key revocation: lock unavailable");
            KeyRevokeError::StoreUnavailable
        })??;
    d.metrics.revocation(RevokedBy::User);
    d.audit.emit(AuditEvent {
        kind: KEY_REVOKED,
        at: d.clock.now(),
        actor: Actor::User(who.user_id.clone()),
        subjects: vec![Subject::Key(*key), Subject::Commit(committed.commit)],
        correlation_id: None,
    });
    Ok(committed)
}

/// Steps 2 and 3, under the lock.
async fn commit_locked(
    d: &AccountDeps,
    who: &LoggedIn,
    key: &Fingerprint,
    reason: HolderReason,
    ack: Option<&NoticeAck>,
) -> Result<Committed, KeyRevokeError> {
    let intents = d.private.pending_key_revocations();
    if let Err(e) = intents.insert(key, &who.user_id, d.clock.now()).await {
        tracing::warn!(error = %e, "key revocation: intent not written; nothing committed");
        return Err(KeyRevokeError::StoreUnavailable);
    }
    let mut result = Err(KeyRevokeError::Conflict);
    for _ in 0..ATTEMPTS {
        let (k, by) = (*key, who.key_fingerprint);
        let target = PublishTarget::Existing(who.user_id.clone());
        match publish(d, target, ack, move |e| {
            apply_user_revoke(e, &k, reason, &by).map(|_| ())
        })
        .await
        {
            Ok(c) => {
                result = Ok(c);
                break;
            }
            Err(e) => match publish_refusal(e) {
                Some(refusal) => {
                    result = Err(refusal);
                    break;
                }
                None => result = Err(KeyRevokeError::Conflict),
            },
        }
    }
    if result.is_err()
        && let Err(e) = intents.delete(key).await
    {
        tracing::warn!(error = %e, "key revocation: intent of a failed revoke left to the resume job");
    }
    result
}

/// Steps 4 and 5: ends every grant made with `key` (its refresh tokens deleted, its access tokens
/// marked revoked and the logout queued) and deletes the intent row. An error leaves the row for
/// [`resume_pending`].
pub async fn finish_step(
    d: &AccountDeps,
    user: &UserId,
    key: &Fingerprint,
) -> Result<usize, PrivateError> {
    let ended = d
        .private
        .grants()
        .revoke_for_key(key, RevokeReason::KeyRevoked, d.clock.now())
        .await?;
    d.private.pending_key_revocations().delete(key).await?;
    tracing::info!(user = %user, grants = ended.len(), "grants of a user-revoked key ended");
    Ok(ended.len())
}

/// The outcome of a committed revoke, whatever its grant step did: an error gives
/// `grants_pending: true` with no grant counted (the key is revoked either way).
pub fn finish_outcome(
    c: &Committed,
    reason: HolderReason,
    was_login_key: bool,
    finish: Result<usize, PrivateError>,
) -> KeyRevokeOutcome {
    let (grants_revoked, grants_pending) = match finish {
        Ok(n) => (n, false),
        Err(e) => {
            tracing::error!(error = %e, commit = %c.commit, "grants of a user-revoked key left to the resume job");
            (0, true)
        }
    };
    KeyRevokeOutcome {
        commit: c.commit,
        reason,
        grants_revoked,
        grants_pending,
        was_login_key,
    }
}

/// A user's revoke: [`commit_step`], then [`finish_step`] outside the lock. After the commit the
/// answer is a success even if the grant step failed (`grants_pending`).
pub async fn revoke_key(
    d: &AccountDeps,
    who: &LoggedIn,
    key: &Fingerprint,
    reason: HolderReason,
    confirm_last_key: bool,
    ack: Option<&NoticeAck>,
) -> Result<KeyRevokeOutcome, KeyRevokeError> {
    let committed = commit_step(d, who, key, reason, confirm_last_key, ack).await?;
    let finish = finish_step(d, &who.user_id, key).await;
    Ok(finish_outcome(
        &committed,
        reason,
        *key == who.key_fingerprint,
        finish,
    ))
}

/// The status of `key` of `user` at the registry's head: `None` if absent.
async fn status_at_head(
    d: &AccountDeps,
    user: &UserId,
    key: &Fingerprint,
) -> Result<Option<KeyStatus>, StoreError> {
    let reader = d.reader.clone();
    let (user, key) = (user.clone(), *key);
    blocking(move || {
        let snap = reader.snapshot(reader.head()?)?;
        Ok(snap
            .identity(&user)?
            .and_then(|dir| dir.keys.into_iter().find(|k| k.fingerprint == key))
            .map(|k| k.status))
    })
    .await
}

/// Finishes every intent older than 10 s whose lock is free: a key revoked at the registry's head
/// gets its grant step; a key not revoked (or absent) had no commit, and its row is dropped. A
/// row whose lock is held (a revoke, renewal or CA revocation in progress) waits for the next run.
/// Returns the number of rows finished or dropped.
pub async fn resume_pending(d: &AccountDeps) -> Result<usize, KeyRevokeError> {
    let intents = d.private.pending_key_revocations();
    let rows = intents
        .older_than(d.clock.now() - RESUME_AGE)
        .await
        .map_err(|e| {
            tracing::warn!(error = %e, "key revocation resume: private store unavailable");
            KeyRevokeError::StoreUnavailable
        })?;
    let mut done = 0;
    for (key, user) in rows {
        let guard = match d.private.try_advisory_lock(&lock_name(&key)).await {
            Ok(Some(g)) => g,
            Ok(None) => continue,
            Err(e) => {
                tracing::warn!(error = %e, "key revocation resume: lock unavailable");
                return Err(KeyRevokeError::StoreUnavailable);
            }
        };
        let finished = match status_at_head(d, &user, &key).await {
            Ok(Some(KeyStatus::Revoked)) => finish_step(d, &user, &key).await.map(|_| ()),
            Ok(_) => intents.delete(&key).await,
            Err(e) => {
                tracing::warn!(error = %e, "key revocation resume: registry unreadable; row kept");
                release(guard).await;
                continue;
            }
        };
        release(guard).await;
        match finished {
            Ok(()) => done += 1,
            Err(e) => {
                tracing::warn!(error = %e, "key revocation resume: row kept for the next run")
            }
        }
    }
    Ok(done)
}

async fn release(guard: AdvisoryGuard) {
    if let Err(e) = guard.release().await {
        tracing::warn!(error = %e, "key revocation resume: lock release failed");
    }
}

/// The name of the resume job.
pub const RESUME_JOB: &str = "key-revocation-resume";

/// The resume job: every 30 s, [`resume_pending`].
pub fn resume_job(d: Arc<AccountDeps>) -> Job {
    Job {
        name: RESUME_JOB,
        every: RESUME_EVERY,
        run: Arc::new(move || {
            let d = Arc::clone(&d);
            Box::pin(async move {
                resume_pending(&d)
                    .await
                    .map(|_| ())
                    .map_err(|e| JobError::Failed(e.to_string()))
            })
        }),
    }
}

/// Checks a mark before anything is written: `NotYours` if `key` is not among `keys`,
/// `NotRevoked` if it is not revoked, `AlreadyCompromised` if its revocation's code is
/// `key_compromise`, `NotMarkable` if it is anything but `user` (a CA's or a disable's).
pub fn plan_mark(keys: &[KeyRecord], key: &Fingerprint) -> Result<(), KeyRevokeError> {
    let k = keys
        .iter()
        .find(|k| k.fingerprint == *key)
        .ok_or(KeyRevokeError::NotYours)?;
    if k.status != KeyStatus::Revoked {
        return Err(KeyRevokeError::NotRevoked);
    }
    match k.revoked.as_ref().map(|r| r.reason.as_str()) {
        Some(REASON_USER) => Ok(()),
        Some(REASON_KEY_COMPROMISE) => Err(KeyRevokeError::AlreadyCompromised),
        _ => Err(KeyRevokeError::NotMarkable),
    }
}

/// The registry half of a mark: a `mark_compromised` op (`detail.reason: key_compromise`,
/// `authorised_by`, `revoke_op`) and the key record's `revoked.reason` rewritten; the
/// revocation's time, author and op stay. `UnknownKey` if absent; `PreconditionFailed` if the key
/// at head is not revoked as `user`.
pub fn apply_mark(
    e: &mut Edit<'_>,
    key: &Fingerprint,
    authorised_by: &Fingerprint,
) -> Result<OpSeq, StoreError> {
    let mut k = e.key(key).cloned().ok_or(StoreError::UnknownKey(*key))?;
    let revoke_op = match &k.revoked {
        Some(r) if k.status == KeyStatus::Revoked && r.reason == REASON_USER => r.op,
        _ => {
            return Err(StoreError::PreconditionFailed(Precondition::OpsHeadIs(
                e.ops_head(),
            )));
        }
    };
    let mut detail = Mapping::new();
    detail.insert("reason", REASON_KEY_COMPROMISE);
    detail.insert("authorised_by", authorised_by.to_string());
    detail.insert("revoke_op", revoke_op.get());
    let seq = e.push_op(MARK_COMPROMISED, By::User, Some(*key), detail)?;
    if let Some(r) = k.revoked.as_mut() {
        REASON_KEY_COMPROMISE.clone_into(&mut r.reason);
    }
    e.put_key(k)?;
    Ok(seq)
}

/// A holder marks a key they revoked as no longer used as compromised: the checks from the
/// index, then under the lock `revoke:<fingerprint>` one commit through the publishing gate,
/// tried again (with the checks) when the identity changed meanwhile. No grant changes. Emits
/// `key.marked_compromised`.
pub async fn mark_compromised(
    d: &AccountDeps,
    who: &LoggedIn,
    key: &Fingerprint,
    ack: Option<&NoticeAck>,
) -> Result<CommitId, KeyRevokeError> {
    let lock = lock_name(key);
    let committed = d
        .private
        .with_advisory_lock(&lock, || async {
            let mut result = Err(KeyRevokeError::Conflict);
            for _ in 0..ATTEMPTS {
                plan_mark(&keys_of(d, &who.user_id).await?, key)?;
                let (k, by) = (*key, who.key_fingerprint);
                let target = PublishTarget::Existing(who.user_id.clone());
                match publish(d, target, ack, move |e| apply_mark(e, &k, &by).map(|_| ())).await {
                    Ok(c) => {
                        result = Ok(c);
                        break;
                    }
                    Err(e) => match publish_refusal(e) {
                        Some(refusal) => return Err(refusal),
                        None => result = Err(KeyRevokeError::Conflict),
                    },
                }
            }
            result
        })
        .await
        .map_err(|e| {
            tracing::warn!(error = %e, "key mark: lock unavailable");
            KeyRevokeError::StoreUnavailable
        })??;
    d.audit.emit(AuditEvent {
        kind: KEY_MARKED_COMPROMISED,
        at: d.clock.now(),
        actor: Actor::User(who.user_id.clone()),
        subjects: vec![Subject::Key(*key), Subject::Commit(committed.commit)],
        correlation_id: None,
    });
    Ok(committed.commit)
}

#[cfg(test)]
mod tests {
    use sigillr_model::{OpKind, UserId};
    use sigillr_store::Registry;
    use sigillr_testkit::TempRegistry;
    use sigillr_testkit::fixtures::register_request;
    use sigillr_testkit::keys::{Alg, new_key};
    use time::Duration;
    use time::macros::datetime;

    use super::*;

    const NOW: OffsetDateTime = datetime!(2026-12-01 10:00:00 UTC);

    /// A registry with one identity; its user_id and its login key.
    fn one_identity(tr: &TempRegistry) -> (UserId, Fingerprint) {
        let req = register_request(1, NOW);
        let ids = (req.user_id.clone(), req.key.fingerprint);
        tr.registry().register(req, NOW).expect("register");
        ids
    }

    fn keys_of(reg: &Registry, user: &UserId) -> Vec<KeyRecord> {
        let snap = reg.reader().snapshot(reg.head()).expect("snapshot");
        snap.identity(user).expect("read").expect("identity").keys
    }

    /// R-1 support: the op detail holds only the holder's code and `authorised_by`.
    #[test]
    fn render_revoke_op_has_no_free_text() {
        for reason in [HolderReason::NoLongerUsed, HolderReason::Compromised] {
            let tr = TempRegistry::new();
            let (user, fp) = one_identity(&tr);
            let later = NOW + Duration::hours(1);
            let c = tr
                .registry()
                .commit(&user, later, move |e| {
                    apply_user_revoke(e, &fp, reason, &fp).map(|_| ())
                })
                .expect("revoke");
            let snap = tr.registry().reader().snapshot(c.commit).expect("snapshot");
            let dir = snap.identity(&user).expect("read").expect("identity");
            let op = dir.ops.last().expect("an op");
            assert_eq!(
                (op.op.clone(), op.by, op.key),
                (OpKind::REVOKE, By::User, Some(fp))
            );
            let mut fields: Vec<(String, String)> = op
                .detail
                .iter()
                .map(|(k, v)| (k.to_owned(), v.as_str().expect("a string").to_owned()))
                .collect();
            fields.sort();
            assert_eq!(
                fields,
                vec![
                    ("authorised_by".to_owned(), fp.to_string()),
                    ("reason".to_owned(), reason.as_str().to_owned()),
                ]
            );
            let r = dir.keys[0].revoked.as_ref().expect("revoked");
            assert_eq!(
                (r.by, r.reason.as_str(), r.at),
                (By::User, reason.as_str(), later)
            );
        }
    }

    /// R-1 support: a second revoke of the same key is refused and the head does not move.
    #[test]
    fn revoke_twice_is_409_no_second_commit() {
        let tr = TempRegistry::new();
        let (user, fp) = one_identity(&tr);
        let reason = HolderReason::NoLongerUsed;
        tr.registry()
            .commit(&user, NOW, move |e| {
                apply_user_revoke(e, &fp, reason, &fp).map(|_| ())
            })
            .expect("first revoke");
        let head = tr.registry().head();
        let again = tr.registry().commit(&user, NOW, move |e| {
            apply_user_revoke(e, &fp, HolderReason::Compromised, &fp).map(|_| ())
        });
        assert!(matches!(again, Err(StoreError::KeyAlreadyRevoked)));
        assert_eq!(tr.registry().head(), head);
        assert!(matches!(
            plan_user_revoke(&keys_of(tr.registry(), &user), &fp, true, NOW),
            Err(KeyRevokeError::AlreadyRevoked)
        ));
    }

    /// R-3 support: only a revocation by its holder as no longer used can be marked.
    #[test]
    fn plan_mark_refuses_other_codes() {
        let tr = TempRegistry::new();
        let (user, fp) = one_identity(&tr);
        let active = keys_of(tr.registry(), &user);
        assert!(matches!(
            plan_mark(&active, &fp),
            Err(KeyRevokeError::NotRevoked)
        ));
        let stranger = new_key(Alg::P256, NOW).fingerprint;
        assert!(matches!(
            plan_mark(&active, &stranger),
            Err(KeyRevokeError::NotYours)
        ));
        tr.registry()
            .commit(&user, NOW, move |e| {
                apply_user_revoke(e, &fp, HolderReason::NoLongerUsed, &fp).map(|_| ())
            })
            .expect("revoke");
        let revoked = keys_of(tr.registry(), &user);
        assert!(plan_mark(&revoked, &fp).is_ok());
        for (code, refusal) in [
            ("key_compromise", "already"),
            ("ca:key_compromise", "not markable"),
            ("identity_disabled", "not markable"),
            ("ca:unspecified", "not markable"),
        ] {
            let mut keys = revoked.clone();
            keys[0].revoked.as_mut().expect("revoked").reason = code.to_owned();
            let got = plan_mark(&keys, &fp);
            match refusal {
                "already" => assert!(
                    matches!(got, Err(KeyRevokeError::AlreadyCompromised)),
                    "{code}"
                ),
                _ => assert!(matches!(got, Err(KeyRevokeError::NotMarkable)), "{code}"),
            }
        }
        // the registry half refuses the same at head, and moves nothing
        let head = tr.registry().head();
        tr.registry()
            .commit(&user, NOW, move |e| apply_mark(e, &fp, &fp).map(|_| ()))
            .expect("mark");
        let marked = keys_of(tr.registry(), &user);
        let r = marked[0].revoked.as_ref().expect("revoked");
        assert_eq!((r.reason.as_str(), r.at), ("key_compromise", NOW));
        assert_ne!(tr.registry().head(), head);
        let head = tr.registry().head();
        let again = tr
            .registry()
            .commit(&user, NOW, move |e| apply_mark(e, &fp, &fp).map(|_| ()));
        assert!(matches!(again, Err(StoreError::PreconditionFailed(_))));
        assert_eq!(tr.registry().head(), head);
    }

    /// R-1 support: only active keys of usage login count; an expired second login key does not
    /// save the last active one, and revoking the expired one is allowed.
    #[test]
    fn last_key_needs_confirmation() {
        let tr = TempRegistry::new();
        let (user, fp) = one_identity(&tr);
        let only = keys_of(tr.registry(), &user);
        assert!(matches!(
            plan_user_revoke(&only, &fp, false, NOW),
            Err(KeyRevokeError::LastKeyNeedsConfirmation)
        ));
        assert!(plan_user_revoke(&only, &fp, true, NOW).is_ok());

        let mut expired = only[0].clone();
        expired.fingerprint = new_key(Alg::P256, NOW).fingerprint;
        expired.not_after = Some(NOW - Duration::days(1));
        let mut signing = only[0].clone();
        signing.fingerprint = new_key(Alg::Ed25519, NOW).fingerprint;
        signing.usage = KeyUsage::Signing;
        let keys = vec![only[0].clone(), expired.clone(), signing.clone()];
        assert!(matches!(
            plan_user_revoke(&keys, &fp, false, NOW),
            Err(KeyRevokeError::LastKeyNeedsConfirmation)
        ));
        assert!(plan_user_revoke(&keys, &expired.fingerprint, false, NOW).is_ok());
        assert!(plan_user_revoke(&keys, &signing.fingerprint, false, NOW).is_ok());

        let mut second = only[0].clone();
        second.fingerprint = new_key(Alg::P256, NOW).fingerprint;
        let keys = vec![only[0].clone(), second];
        assert!(plan_user_revoke(&keys, &fp, false, NOW).is_ok());

        let stranger = new_key(Alg::P256, NOW).fingerprint;
        assert!(matches!(
            plan_user_revoke(&keys, &stranger, true, NOW),
            Err(KeyRevokeError::NotYours)
        ));
    }
}
