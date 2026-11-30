//! Signing-key challenges (FEAT-041, migration `0541_key_challenges.sql`).
//!
//! A logged-in person asks for a challenge, signs its message with the key to bind, and sends
//! the signature back. The message is stored here and the service verifies against this copy,
//! never the person's. A challenge is spent by its first use ([`KeyChallenges::consume`]), in
//! one statement, so two submissions of one challenge cannot both pass.

use sigillr_model::UserId;
use sigillr_pg::Pool;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::{PrivateError, col};

/// A challenge to store.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewKeyChallenge {
    /// Its id (a random UUID).
    pub id: Uuid,
    /// The identity it was issued to.
    pub user_id: UserId,
    /// The key kind it is for (`ssh`).
    pub kind: String,
    /// The exact message the key signs.
    pub message: String,
    /// When it was issued.
    pub issued_at: OffsetDateTime,
    /// When it stops being accepted.
    pub expires_at: OffsetDateTime,
}

/// What a consume did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConsumeOutcome {
    /// The challenge was open and is now spent; its stored message.
    Spent(String),
    /// No challenge with this id was issued to this user.
    Unknown,
    /// The challenge is the user's but for another kind of key; it is not spent.
    WrongKind,
    /// The challenge was already used.
    Reused,
    /// The challenge is past its end.
    Expired,
}

/// The key challenges table.
#[derive(Debug, Clone, Copy)]
pub struct KeyChallenges<'a> {
    pool: &'a Pool,
}

impl<'a> KeyChallenges<'a> {
    pub(crate) fn new(pool: &'a Pool) -> Self {
        KeyChallenges { pool }
    }

    /// How many challenges `user` was issued at or after `since`, of any kind.
    pub async fn issued_since(
        &self,
        user: &UserId,
        since: OffsetDateTime,
    ) -> Result<i64, PrivateError> {
        let c = self.pool.get().await?;
        let st = c
            .prepare_cached(
                "SELECT count(*) FROM key_challenges WHERE user_id = $1 AND issued_at >= $2",
            )
            .await?;
        col(&c.query_one(&st, &[&user.as_str(), &since]).await?, 0)
    }

    /// Stores a new challenge. `Conflict` if the id is in use.
    pub async fn insert(&self, ch: &NewKeyChallenge) -> Result<(), PrivateError> {
        let c = self.pool.get().await?;
        let st = c
            .prepare_cached(
                "INSERT INTO key_challenges (id, user_id, kind, message, issued_at, expires_at) \
                 VALUES ($1, $2, $3, $4, $5, $6)",
            )
            .await?;
        c.execute(
            &st,
            &[
                &ch.id,
                &ch.user_id.as_str(),
                &ch.kind,
                &ch.message,
                &ch.issued_at,
                &ch.expires_at,
            ],
        )
        .await?;
        Ok(())
    }

    /// Spends challenge `id` if it is `user`'s, for `kind`, unused and not expired at `now`, and
    /// returns its message. One `UPDATE … RETURNING`, so of racing calls at most one is
    /// [`ConsumeOutcome::Spent`]. Otherwise a read says why; another user's challenge reads as
    /// [`ConsumeOutcome::Unknown`], so ids of other users are not revealed.
    pub async fn consume(
        &self,
        id: Uuid,
        user: &UserId,
        kind: &str,
        now: OffsetDateTime,
    ) -> Result<ConsumeOutcome, PrivateError> {
        let c = self.pool.get().await?;
        let st = c
            .prepare_cached(
                "UPDATE key_challenges SET used_at = $4 \
                 WHERE id = $1 AND user_id = $2 AND kind = $3 \
                   AND used_at IS NULL AND expires_at > $4 \
                 RETURNING message",
            )
            .await?;
        if let Some(row) = c
            .query_opt(&st, &[&id, &user.as_str(), &kind, &now])
            .await?
        {
            return Ok(ConsumeOutcome::Spent(col(&row, "message")?));
        }
        let st = c
            .prepare_cached(
                "SELECT kind, expires_at, used_at FROM key_challenges \
                 WHERE id = $1 AND user_id = $2",
            )
            .await?;
        let Some(row) = c.query_opt(&st, &[&id, &user.as_str()]).await? else {
            return Ok(ConsumeOutcome::Unknown);
        };
        let stored_kind: String = col(&row, "kind")?;
        let expires_at: OffsetDateTime = col(&row, "expires_at")?;
        let used_at: Option<OffsetDateTime> = col(&row, "used_at")?;
        Ok(if used_at.is_some() {
            ConsumeOutcome::Reused
        } else if stored_kind != kind {
            ConsumeOutcome::WrongKind
        } else if expires_at <= now {
            ConsumeOutcome::Expired
        } else {
            // Spent by a racing call between the two statements.
            ConsumeOutcome::Reused
        })
    }
}
