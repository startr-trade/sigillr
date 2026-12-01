//! The publishing gate: every person-initiated registry change goes through [`publish_new`] or
//! [`publish`], which refuse unless the current permanence notice is acknowledged
//! ([`crate::notice`]) and put the acknowledgement first in the same commit as the change.
//!
//! Service-initiated commits (CA revocation, recovery finalise and lapse) do not come here:
//! they carry nothing the person entered.

use sigillr_model::record::OpKind;
use sigillr_model::{By, Mapping, UserId};
use sigillr_store::{Committed, Edit, Precondition, Register, StoreError};

use crate::notice::{self, CURRENT, NoticeAck, NoticeRequired};
use crate::{AccountDeps, blocking};

/// Whose change a publish is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PublishTarget {
    /// The person changes their own identity.
    Existing(UserId),
    /// A member (`acting`) changes an organisation (`target`, FEAT-046); the acknowledgement is
    /// the acting person's.
    OnBehalfOf {
        /// The identity changed.
        target: UserId,
        /// The person acting.
        acting: UserId,
    },
}

/// Why a publish was refused or failed.
#[derive(Debug, thiserror::Error)]
pub enum PublishError {
    /// The current notice is not acknowledged; nothing was committed.
    #[error("the permanence notice must be acknowledged first")]
    NoticeRequired(NoticeRequired),
    /// The registry could not be written (or the identity read); nothing was committed.
    #[error("the registry failed: {0}")]
    Store(StoreError),
    /// The identity has no `identity.yaml` at head: a provisional registration (or a parked
    /// identity) publishes nothing until it is published (FTR-022). Nothing was committed.
    #[error("the identity is not published")]
    NotPublished,
}

impl From<NoticeRequired> for PublishError {
    fn from(e: NoticeRequired) -> Self {
        PublishError::NoticeRequired(e)
    }
}

impl From<StoreError> for PublishError {
    fn from(e: StoreError) -> Self {
        PublishError::Store(e)
    }
}

fn ack_detail(version: u32) -> Mapping {
    let mut detail = Mapping::new();
    detail.insert("notice_version", version);
    detail
}

/// Publishes a new identity: the form's acknowledgement must be the current notice; the
/// registry writes the `acknowledge` op first, then the bind, in one commit; the index is
/// brought up to it.
pub async fn publish_new(
    d: &AccountDeps,
    reg: Register,
    ack: Option<&NoticeAck>,
) -> Result<Committed, PublishError> {
    publish_new_with(d, reg, ack, sigillr_store::Allow::default()).await
}

/// [`publish_new`] with the name rules an upheld appeal overrode (FEAT-048), which the
/// registry's own check at the commit skips too.
pub async fn publish_new_with(
    d: &AccountDeps,
    mut reg: Register,
    ack: Option<&NoticeAck>,
    allow: sigillr_store::Allow,
) -> Result<Committed, PublishError> {
    notice::require(None, ack)?;
    reg.notice_version = Some(CURRENT.version);
    let registry = std::sync::Arc::clone(&d.registry);
    let now = d.clock.now();
    let committed = blocking(move || registry.register_allowing(reg, now, allow)).await?;
    d.index_to(&committed).await;
    Ok(committed)
}

/// The acknowledged notice version and the ops head of `user` at the registry's head.
pub(crate) async fn ack_state(
    d: &AccountDeps,
    user: &UserId,
) -> Result<(Option<u32>, Option<sigillr_model::OpSeq>), StoreError> {
    Ok(ack_state_of(d, user).await?.unwrap_or((None, None)))
}

/// [`ack_state`], `None` when `user` has no `identity.yaml` at head (FTR-022).
async fn ack_state_of(
    d: &AccountDeps,
    user: &UserId,
) -> Result<Option<(Option<u32>, Option<sigillr_model::OpSeq>)>, StoreError> {
    let reader = d.reader.clone();
    let user = user.clone();
    blocking(move || {
        let snap = reader.snapshot(reader.head()?)?;
        Ok(snap.identity(&user)?.map(|dir| {
            (
                notice::acknowledged_version(&dir.ops),
                dir.ops.last().map(|o| o.seq),
            )
        }))
    })
    .await
}

/// Publishes a change built by `f` for an existing identity. The acknowledging identity's
/// notice version is read at head; an identity already at the current version needs no
/// `ack`. A new acknowledgement is the commit's first op (for [`PublishTarget::OnBehalfOf`], a
/// commit of its own on the acting identity, before the target's).
pub async fn publish<F>(
    d: &AccountDeps,
    target: PublishTarget,
    ack: Option<&NoticeAck>,
    f: F,
) -> Result<Committed, PublishError>
where
    F: FnOnce(&mut Edit<'_>) -> Result<(), StoreError> + Send + 'static,
{
    match target {
        PublishTarget::Existing(user) => {
            let (v, h) = ack_state_of(d, &user)
                .await?
                .ok_or(PublishError::NotPublished)?;
            let record = notice::require(v, ack)?;
            let committed = d
                .commit_and_index(&user, move |e| {
                    e.require(&Precondition::OpsHeadIs(h))?;
                    if let Some(version) = record {
                        e.push_op(OpKind::ACKNOWLEDGE, By::User, None, ack_detail(version))?;
                    }
                    f(e)
                })
                .await?;
            Ok(committed)
        }
        PublishTarget::OnBehalfOf { target, acting } => {
            let (v, h) = ack_state(d, &acting).await?;
            if let Some(version) = notice::require(v, ack)? {
                d.commit_and_index(&acting, move |e| {
                    e.require(&Precondition::OpsHeadIs(h))?;
                    e.push_op(OpKind::ACKNOWLEDGE, By::User, None, ack_detail(version))
                        .map(|_| ())
                })
                .await?;
            }
            Ok(d.commit_and_index(&target, f).await?)
        }
    }
}
