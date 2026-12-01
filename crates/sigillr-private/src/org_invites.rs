//! Pending organisation invitations (FEAT-046).
//!
//! An invitation names a person who has not yet agreed to be listed by an organisation, so it
//! is never published: it waits here until it is accepted (the membership is then committed to
//! the registry), declined or expired. One row per `(org, user_id)`; `user_id` is the invited
//! person, so `delete_user` removes their invitations.

use sigillr_model::UserId;
use sigillr_pg::{Pool, Row};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::{PrivateError, col};

/// A pending invitation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Invite {
    /// The invitation's id.
    pub id: Uuid,
    /// The organisation that invites.
    pub org: UserId,
    /// The invited person.
    pub user_id: UserId,
    /// When it can no longer be accepted.
    pub expires_at: OffsetDateTime,
}

/// Why [`OrgInvites::take`] took nothing.
#[derive(Debug, thiserror::Error)]
pub enum TakeError {
    /// No such invitation.
    #[error("no such invitation")]
    NotFound,
    /// The invitation's life is over.
    #[error("the invitation has expired")]
    Expired,
    /// The invitation names another person.
    #[error("the invitation names another person")]
    WrongMember,
    /// The private store failed.
    #[error(transparent)]
    Private(#[from] PrivateError),
}

/// The `org_invites` table.
#[derive(Debug, Clone, Copy)]
pub struct OrgInvites<'a> {
    pool: &'a Pool,
}

const COLUMNS: &str = "invite_id, org, user_id, expires_at";

fn user(row: &Row, c: &str) -> Result<UserId, PrivateError> {
    let s: String = col(row, c)?;
    UserId::from_registry(&s).map_err(|e| PrivateError::Corrupt(format!("{c} {s:?}: {e}")))
}

fn invite_from_row(row: &Row) -> Result<Invite, PrivateError> {
    Ok(Invite {
        id: col(row, "invite_id")?,
        org: user(row, "org")?,
        user_id: user(row, "user_id")?,
        expires_at: col(row, "expires_at")?,
    })
}

impl<'a> OrgInvites<'a> {
    pub(crate) fn new(pool: &'a Pool) -> Self {
        OrgInvites { pool }
    }

    /// Stores an invitation of `user_id` by `org`; when one is already pending for the pair,
    /// answers it unchanged.
    pub async fn create(
        &self,
        org: &UserId,
        user_id: &UserId,
        expires_at: OffsetDateTime,
    ) -> Result<Invite, PrivateError> {
        let c = self.pool.get().await?;
        let st = c
            .prepare_cached(
                "INSERT INTO org_invites (invite_id, org, user_id, created_at, expires_at) \
                 VALUES ($1, $2, $3, now(), $4) \
                 ON CONFLICT (org, user_id) DO UPDATE SET org = excluded.org \
                 RETURNING invite_id, org, user_id, expires_at",
            )
            .await?;
        let row = c
            .query_one(
                &st,
                &[
                    &Uuid::new_v4(),
                    &org.as_str(),
                    &user_id.as_str(),
                    &expires_at,
                ],
            )
            .await?;
        invite_from_row(&row)
    }

    /// Removes invitation `id` for `user_id` and answers it, in one transaction:
    /// `NotFound`, `Expired` (the row stays, for the purge) or `WrongMember` (the row stays).
    pub async fn take(
        &self,
        id: Uuid,
        user_id: &UserId,
        now: OffsetDateTime,
    ) -> Result<Invite, TakeError> {
        let mut c = self.pool.get().await.map_err(PrivateError::from)?;
        let tx = c.transaction().await.map_err(PrivateError::from)?;
        let st = tx
            .prepare_cached(
                "SELECT invite_id, org, user_id, expires_at FROM org_invites \
                 WHERE invite_id = $1 FOR UPDATE",
            )
            .await
            .map_err(PrivateError::from)?;
        let Some(row) = tx
            .query_opt(&st, &[&id])
            .await
            .map_err(PrivateError::from)?
        else {
            return Err(TakeError::NotFound);
        };
        let invite = invite_from_row(&row)?;
        if &invite.user_id != user_id {
            return Err(TakeError::WrongMember);
        }
        if invite.expires_at <= now {
            return Err(TakeError::Expired);
        }
        let st = tx
            .prepare_cached("DELETE FROM org_invites WHERE invite_id = $1")
            .await
            .map_err(PrivateError::from)?;
        tx.execute(&st, &[&id]).await.map_err(PrivateError::from)?;
        tx.commit().await.map_err(PrivateError::from)?;
        Ok(invite)
    }

    /// Puts a taken invitation back with its id and expiry (the commit failed); nothing when
    /// the id or the pair exists again.
    pub async fn restore(&self, invite: &Invite) -> Result<(), PrivateError> {
        let c = self.pool.get().await?;
        let st = c
            .prepare_cached(
                "INSERT INTO org_invites (invite_id, org, user_id, created_at, expires_at) \
                 VALUES ($1, $2, $3, now(), $4) ON CONFLICT DO NOTHING",
            )
            .await?;
        c.execute(
            &st,
            &[
                &invite.id,
                &invite.org.as_str(),
                &invite.user_id.as_str(),
                &invite.expires_at,
            ],
        )
        .await?;
        Ok(())
    }

    /// The invitations of `user_id` still open at `now`, soonest to expire first.
    pub async fn pending_for(
        &self,
        user_id: &UserId,
        now: OffsetDateTime,
    ) -> Result<Vec<Invite>, PrivateError> {
        let sql = format!(
            "SELECT {COLUMNS} FROM org_invites WHERE user_id = $1 AND expires_at > $2 \
             ORDER BY expires_at, invite_id"
        );
        let c = self.pool.get().await?;
        c.query(sql.as_str(), &[&user_id.as_str(), &now])
            .await?
            .iter()
            .map(invite_from_row)
            .collect()
    }

    /// The invitations `org` has sent that are still open at `now`, by invited user_id.
    pub async fn sent_by(
        &self,
        org: &UserId,
        now: OffsetDateTime,
    ) -> Result<Vec<Invite>, PrivateError> {
        let sql = format!(
            "SELECT {COLUMNS} FROM org_invites WHERE org = $1 AND expires_at > $2 \
             ORDER BY user_id"
        );
        let c = self.pool.get().await?;
        c.query(sql.as_str(), &[&org.as_str(), &now])
            .await?
            .iter()
            .map(invite_from_row)
            .collect()
    }

    /// Deletes every invitation expired at `now`; the count removed.
    pub async fn purge_expired(&self, now: OffsetDateTime) -> Result<u64, PrivateError> {
        let c = self.pool.get().await?;
        Ok(
            c.execute("DELETE FROM org_invites WHERE expires_at <= $1", &[&now])
                .await?,
        )
    }
}
