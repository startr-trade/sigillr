//! Provisional registrations (FTR-022): a sign-up is held in the private store, unpublished,
//! until a login at least `provisional_confirm_after` later or a second key publishes it through
//! the registration commit; one not published within `provisional_lifetime` is purged, and its
//! name is freed only if it was never used.

use std::sync::Arc;

use async_trait::async_trait;
use sigillr_model::names;
use sigillr_model::{
    Actor, AuditEvent, CommitId, Fingerprint, Issuer, KeyType, KeyUsage, Pseudonym, Subject, UserId,
};
use sigillr_private::{PrivateError, PrivateStore, ProvisionalRow};
use sigillr_store::{Allow, NewKey, Register, StoreError};
use time::OffsetDateTime;

use crate::jobs::{Job, JobError};
use crate::moderation::{self, ModerationDeps};
use crate::notice::{NoticeAck, NoticeRequired};
use crate::publish::{PublishError, publish_new_with};
use crate::{AccountDeps, blocking};

/// The purge job's name; its lock is `job:provisional-purge`.
pub const PURGE_JOB: &str = "provisional-purge";

/// How often the purge runs.
pub const PURGE_EVERY: std::time::Duration = std::time::Duration::from_secs(15 * 60);

/// Rows purged per batch.
const PURGE_BATCH: u32 = 500;

/// The key as a provisional row holds it: what the key record will hold, nothing more.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(crate) struct HeldKey {
    public_key: String,
    algorithm: String,
    not_before: i64,
    not_after: Option<i64>,
    issuer_dn: Option<String>,
}

impl HeldKey {
    pub(crate) fn of(k: &NewKey) -> HeldKey {
        HeldKey {
            public_key: k.public_key.clone(),
            algorithm: k.algorithm.clone(),
            not_before: k.not_before.unix_timestamp(),
            not_after: k.not_after.map(OffsetDateTime::unix_timestamp),
            issuer_dn: match &k.issuer {
                Issuer::SelfSigned => None,
                Issuer::Ca { dn } => Some(dn.clone()),
            },
        }
    }

    fn new_key(&self, fingerprint: Fingerprint) -> Option<NewKey> {
        let ts = |t: i64| OffsetDateTime::from_unix_timestamp(t).ok();
        Some(NewKey {
            fingerprint,
            public_key: self.public_key.clone(),
            algorithm: self.algorithm.clone(),
            key_type: KeyType::X509,
            usage: KeyUsage::Login,
            not_before: ts(self.not_before)?,
            not_after: match self.not_after {
                Some(t) => Some(ts(t)?),
                None => None,
            },
            issuer: match &self.issuer_dn {
                None => Issuer::SelfSigned,
                Some(dn) => Issuer::Ca { dn: dn.clone() },
            },
            subkeys: Vec::new(),
        })
    }
}

/// A published registration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Published {
    /// The identity.
    pub user_id: UserId,
    /// The registration commit.
    pub commit: CommitId,
}

/// Why a provisional registration was not published. The row stays.
#[derive(Debug, thiserror::Error)]
pub enum PublishProvisionalError {
    /// No provisional registration holds the key.
    #[error("no provisional registration holds this key")]
    NotProvisional,
    /// A login publishes it only from `at`.
    #[error("the registration can be published from {at}")]
    NotYetConfirmable {
        /// From when.
        at: OffsetDateTime,
    },
    /// The notice changed since the sign-up: the person acknowledges it again.
    #[error("the permanence notice must be acknowledged again")]
    NoticeRequired(NoticeRequired),
    /// The registry could not be written.
    #[error("the registry failed: {0}")]
    Store(StoreError),
    /// The private store failed.
    #[error("the private store failed: {0}")]
    Private(PrivateError),
}

/// Publishes the provisional registration that holds `fp`, if it is confirmable.
pub async fn publish(
    d: &AccountDeps,
    fp: &Fingerprint,
) -> Result<Published, PublishProvisionalError> {
    publish_with(d, fp, true, || Ok(())).await
}

/// Publishes the provisional registration that holds `fp` now, whatever its confirmable time:
/// a second key publishes it (FTR-022).
pub(crate) async fn publish_now(
    d: &AccountDeps,
    fp: &Fingerprint,
) -> Result<Published, PublishProvisionalError> {
    publish_with(d, fp, false, || Ok(())).await
}

/// [`publish`], with `after_registry` run between the registry commit and the private commit (a
/// test fails it to leave the row behind a published identity); `confirmable_only` false
/// publishes whatever the confirmable time (a second key). A test seam.
#[doc(hidden)]
pub async fn publish_with(
    d: &AccountDeps,
    fp: &Fingerprint,
    confirmable_only: bool,
    after_registry: impl FnOnce() -> Result<(), ()> + Send,
) -> Result<Published, PublishProvisionalError> {
    let row = d
        .private
        .provisional()
        .by_fingerprint(fp)
        .await
        .map_err(PublishProvisionalError::Private)?
        .ok_or(PublishProvisionalError::NotProvisional)?;
    let user = row.row.user_id.clone();
    let lock = format!("provisional:{user}");
    d.private
        .with_advisory_lock(&lock, || {
            publish_locked(d, &user, *fp, confirmable_only, after_registry)
        })
        .await
        .map_err(PublishProvisionalError::Private)?
}

async fn publish_locked(
    d: &AccountDeps,
    user: &UserId,
    fp: Fingerprint,
    confirmable_only: bool,
    after_registry: impl FnOnce() -> Result<(), ()> + Send,
) -> Result<Published, PublishProvisionalError> {
    let Some((row, take)) = d
        .private
        .provisional()
        .take(user)
        .await
        .map_err(PublishProvisionalError::Private)?
    else {
        return Err(PublishProvisionalError::NotProvisional);
    };
    let now = d.clock.now();
    if row.row.fingerprint != fp {
        let _ = take.rollback().await;
        return Err(PublishProvisionalError::NotProvisional);
    }
    if confirmable_only && now < row.row.confirmable_at {
        let _ = take.rollback().await;
        return Err(PublishProvisionalError::NotYetConfirmable {
            at: row.row.confirmable_at,
        });
    }
    let (reg, ack) = register_of(&row, now, &d.cfg.lifecycle).ok_or_else(|| {
        PublishProvisionalError::Private(PrivateError::Corrupt(
            "a provisional row does not read back".into(),
        ))
    })?;
    let allow = allowances(d, &reg).await;
    let used = allow.clone();
    let issuer_kind = match &reg.key.issuer {
        Issuer::SelfSigned => "self-signed",
        Issuer::Ca { .. } => "ca",
    };
    let committed = match publish_new_with(d, reg, Some(&ack), allow).await {
        Ok(c) => c,
        Err(PublishError::NoticeRequired(n)) => {
            let _ = take.rollback().await;
            return Err(PublishProvisionalError::NoticeRequired(n));
        }
        Err(PublishError::Store(StoreError::UserIdTaken(_))) => {
            // A previous attempt committed the registration but not the private deletion.
            if published_with(d, user, fp).await {
                take.commit()
                    .await
                    .map_err(PublishProvisionalError::Private)?;
                tracing::info!("a provisional registration already published; its row is deleted");
                return Ok(Published {
                    user_id: user.clone(),
                    commit: d.registry.head(),
                });
            }
            let _ = take.rollback().await;
            return Err(PublishProvisionalError::Store(StoreError::UserIdTaken(
                user.clone(),
            )));
        }
        Err(PublishError::Store(e)) => {
            let _ = take.rollback().await;
            return Err(PublishProvisionalError::Store(e));
        }
        Err(PublishError::NotPublished) => {
            let _ = take.rollback().await;
            return Err(PublishProvisionalError::NotProvisional);
        }
    };
    if after_registry().is_err() {
        drop(take);
        return Err(PublishProvisionalError::Private(PrivateError::Conflict(
            "the private commit failed after the registry commit".into(),
        )));
    }
    take.commit()
        .await
        .map_err(PublishProvisionalError::Private)?;
    spend(d, &row, &used).await;
    let at = d.clock.now();
    d.audit.emit(AuditEvent {
        kind: "identity.registered",
        at,
        actor: Actor::User(user.clone()),
        subjects: vec![
            Subject::User(user.clone()),
            Subject::Commit(committed.commit),
        ],
        correlation_id: None,
    });
    d.audit.emit(AuditEvent {
        kind: "key.bound",
        at,
        actor: Actor::User(user.clone()),
        subjects: vec![
            Subject::User(user.clone()),
            Subject::Key(fp),
            Subject::Other("issuer", issuer_kind.to_owned()),
            Subject::Commit(committed.commit),
        ],
        correlation_id: None,
    });
    Ok(Published {
        user_id: user.clone(),
        commit: committed.commit,
    })
}

/// The registration a provisional row holds, with the key's binding end stamped, and the
/// acknowledgement it was made with.
fn register_of(
    row: &ProvisionalRow,
    now: OffsetDateTime,
    cfg: &crate::binding::LifecycleConfig,
) -> Option<(Register, NoticeAck)> {
    let r = &row.row;
    let held: HeldKey = serde_json::from_value(r.key.clone()).ok()?;
    let key = held.new_key(r.fingerprint)?;
    let pseudonym = match &r.pseudonym {
        Some(p) => Some(Pseudonym::from_registry(p).ok()?),
        None => None,
    };
    Some((
        Register {
            user_id: r.user_id.clone(),
            kind: r.kind,
            pseudonym,
            tags: r.tags.clone(),
            key,
            notice_version: None,
            binding_until: Some(now + cfg.binding_life),
        },
        NoticeAck {
            version: r.notice_version,
            sha256: r.notice_sha256.clone(),
        },
    ))
}

/// The name rules an upheld appeal lets this registration break (FEAT-048), as at sign-up.
async fn allowances(d: &AccountDeps, reg: &Register) -> Allow {
    let m = ModerationDeps::from(d);
    let mut allow = Allow::default();
    if let Err(r) = crate::register::check_user_id_here(d, reg.user_id.as_str())
        && let Ok(true) =
            moderation::allowed_name(&m, r.field, reg.user_id.as_str(), &r.reason).await
    {
        allow.user_id = Some(r.reason);
    }
    if let Some(p) = &reg.pseudonym
        && let Err(r) = names::check_pseudonym(p.as_str())
        && let Ok(true) = moderation::allowed_name(&m, r.field, p.as_str(), &r.reason).await
    {
        allow.pseudonym = Some(r.reason);
    }
    allow
}

/// Spends the allowances a published registration used; a failure is logged.
async fn spend(d: &AccountDeps, row: &ProvisionalRow, used: &Allow) {
    let m = ModerationDeps::from(d);
    let mut spend = Vec::new();
    if used.user_id.is_some() {
        spend.push((names::Field::UserId, row.row.user_id.as_str().to_owned()));
    }
    if used.pseudonym.is_some()
        && let Some(p) = &row.row.pseudonym
    {
        spend.push((names::Field::Pseudonym, p.clone()));
    }
    for (field, value) in spend {
        if let Err(e) = moderation::consume_allowance(&m, field, &value).await {
            tracing::warn!(error = %e, "name allowance not spent");
        }
    }
}

/// Whether `user` is published at head with `fp` bound to it.
async fn published_with(d: &AccountDeps, user: &UserId, fp: Fingerprint) -> bool {
    let reader = d.reader.clone();
    let user = user.clone();
    blocking(move || {
        let snap = reader.snapshot(reader.head()?)?;
        Ok(snap
            .identity(&user)?
            .is_some_and(|dir| dir.keys.iter().any(|k| k.fingerprint == fp)))
    })
    .await
    .unwrap_or(false)
}

/// Deletes `user`'s provisional registration and every private row of the user in one
/// transaction, and reserves the name when the registration was used. `Ok(None)` when no
/// registration holds `user`; else whether the name was reserved.
async fn delete_held(d: &AccountDeps, user: &UserId) -> Result<Option<bool>, PrivateError> {
    let Some((row, take)) = d.private.provisional().take(user).await? else {
        return Ok(None);
    };
    PrivateStore::delete_user_in(take.client(), user).await?;
    if row.used {
        let sha = sigillr_model::id::sha256(user.as_str().as_bytes());
        sigillr_private::reserve_in(take.client(), sha, d.clock.now().date()).await?;
    }
    take.commit().await?;
    Ok(Some(row.used))
}

/// The purge job: every `PURGE_EVERY`, under its job lock, each expired registration (in
/// batches of 500) is deleted with every private row of its user, and its name reserved when it
/// was used. Audit `identity.provisional_expired`; the two gauges are set after each run.
pub fn purge_job(d: Arc<AccountDeps>) -> Job {
    Job {
        name: PURGE_JOB,
        every: PURGE_EVERY,
        run: Arc::new(move || {
            let d = Arc::clone(&d);
            Box::pin(async move { purge_once(&d).await })
        }),
    }
}

async fn purge_once(d: &AccountDeps) -> Result<(), JobError> {
    let failed = |e: PrivateError| JobError::Failed(e.to_string());
    let mut purged = 0u64;
    loop {
        let now = d.clock.now();
        let due = d
            .private
            .provisional()
            .expired(now, PURGE_BATCH)
            .await
            .map_err(failed)?;
        let n = due.len();
        for user in due {
            let Some(reserved) = delete_held(d, &user).await.map_err(failed)? else {
                continue;
            };
            purged += 1;
            d.audit.emit(AuditEvent {
                kind: "identity.provisional_expired",
                at: d.clock.now(),
                actor: Actor::Service,
                subjects: vec![
                    Subject::User(user.clone()),
                    Subject::Other("reserved", reserved.to_string()),
                ],
                correlation_id: None,
            });
        }
        if n < PURGE_BATCH as usize {
            break;
        }
    }
    let p = d.private.provisional();
    let held = p.held_count().await.map_err(failed)?;
    let reserved = p.reserved_count().await.map_err(failed)?;
    d.metrics.provisional_counts(held, reserved);
    tracing::info!(purged, held, reserved, "provisional registrations purged");
    Ok(())
}

/// Why a provisional registration was not cancelled.
#[derive(Debug, thiserror::Error)]
pub enum CancelError {
    /// No provisional registration holds the user_id (it is published, or gone).
    #[error("the identity is not provisional")]
    NotProvisional,
    /// The private store failed.
    #[error("the private store failed: {0}")]
    Private(PrivateError),
}

/// Cancels `user`'s provisional registration now: the purge's transaction for one user. Audit
/// `identity.provisional_cancelled`.
pub async fn cancel(d: &AccountDeps, user: &UserId) -> Result<(), CancelError> {
    match delete_held(d, user).await {
        Ok(Some(reserved)) => {
            d.audit.emit(AuditEvent {
                kind: "identity.provisional_cancelled",
                at: d.clock.now(),
                actor: Actor::User(user.clone()),
                subjects: vec![
                    Subject::User(user.clone()),
                    Subject::Other("reserved", reserved.to_string()),
                ],
                correlation_id: None,
            });
            Ok(())
        }
        Ok(None) => Err(CancelError::NotProvisional),
        Err(e) => Err(CancelError::Private(e)),
    }
}

/// The lookup API's provisional source over the private store: a lookup asks it last, and a hit
/// marks the registration used (at most one write per identity). At the reserved-names limit it
/// answers nothing, so provisional identities stop answering lookups until published.
pub struct ProvisionalLookups {
    deps: Arc<AccountDeps>,
}

impl ProvisionalLookups {
    /// Lookups over `deps`.
    pub fn new(deps: Arc<AccountDeps>) -> ProvisionalLookups {
        ProvisionalLookups { deps }
    }

    async fn hit(
        &self,
        row: Option<ProvisionalRow>,
    ) -> Result<Option<sigillr_api::ProvisionalHit>, ()> {
        let Some(row) = row else {
            return Ok(None);
        };
        let store = self.deps.private.provisional();
        let reserved = store.reserved_count().await.map_err(|e| {
            tracing::warn!(error = %e, "reserved names unreadable");
        })?;
        if reserved >= self.deps.cfg.lifecycle.reserved_names_max {
            return Ok(None);
        }
        if !row.used
            && let Err(e) = store.mark_used(&row.row.user_id).await
        {
            tracing::warn!(error = %e, "provisional registration not marked used");
        }
        let held: HeldKey = serde_json::from_value(row.row.key.clone()).map_err(|_| ())?;
        let key = held.new_key(row.row.fingerprint).ok_or(())?;
        Ok(Some(sigillr_api::ProvisionalHit {
            user_id: row.row.user_id.clone(),
            kind: row.row.kind,
            key: sigillr_model::KeyRecord {
                fingerprint: key.fingerprint,
                key_type: key.key_type,
                usage: key.usage,
                algorithm: key.algorithm,
                public_key: key.public_key,
                not_before: key.not_before,
                not_after: key.not_after,
                issuer: key.issuer,
                status: sigillr_model::KeyStatus::Active,
                bound: sigillr_model::Bound {
                    at: row.row.created_at,
                    op: sigillr_model::OpSeq::FIRST,
                },
                binding_until: None,
                revoked: None,
                subkeys: Vec::new(),
            },
            expires_at: row.row.expires_at,
        }))
    }
}

#[async_trait]
impl sigillr_api::ProvisionalSource for ProvisionalLookups {
    async fn by_fingerprint(
        &self,
        fp: &Fingerprint,
    ) -> Result<Option<sigillr_api::ProvisionalHit>, ()> {
        let row = self
            .deps
            .private
            .provisional()
            .by_fingerprint(fp)
            .await
            .map_err(|e| tracing::warn!(error = %e, "provisional registrations unreadable"))?;
        self.hit(row).await
    }

    async fn by_user_id(&self, id: &UserId) -> Result<Option<sigillr_api::ProvisionalHit>, ()> {
        let row = self
            .deps
            .private
            .provisional()
            .by_user_id(id)
            .await
            .map_err(|e| tracing::warn!(error = %e, "provisional registrations unreadable"))?;
        self.hit(row).await
    }
}

/// Whether provisional identities may sign in to relying parties now: false at the
/// reserved-names limit (or when the count cannot be read).
pub async fn may_sign_in(d: &AccountDeps) -> bool {
    match d.private.provisional().reserved_count().await {
        Ok(n) => n < d.cfg.lifecycle.reserved_names_max,
        Err(e) => {
            tracing::warn!(error = %e, "reserved names unreadable");
            false
        }
    }
}
