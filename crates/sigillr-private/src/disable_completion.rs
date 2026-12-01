//! The intent rows of disable completions (FEAT-036, migration `0436_disable_completion.sql`).
//!
//! A row is written before the registry commit that makes a disable effective and records how
//! far the completion got: the public commit (`public_done`), then the logout queued
//! (`logout_enqueued_at`). `delete_user` removes it with the rest of the person's rows, so a
//! row that is still here after a crash re-drives the steps left.

use sigillr_model::UserId;
use sigillr_pg::{Pool, Row};
use time::OffsetDateTime;

use crate::{PrivateError, col};

/// One completion in progress.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompletionRow {
    /// The identity being disabled.
    pub user_id: UserId,
    /// When the completion started.
    pub started_at: OffsetDateTime,
    /// Whether the registry commit (`disable_effective`) is made.
    pub public_done: bool,
    /// When the back-channel logout was queued, if it was.
    pub logout_enqueued_at: Option<OffsetDateTime>,
}

fn row_of(r: &Row) -> Result<CompletionRow, PrivateError> {
    let user: String = col(r, "user_id")?;
    Ok(CompletionRow {
        user_id: UserId::from_registry(&user)
            .map_err(|e| PrivateError::Corrupt(format!("disable_completion.user_id: {e}")))?,
        started_at: col(r, "started_at")?,
        public_done: col(r, "public_done")?,
        logout_enqueued_at: col(r, "logout_enqueued_at")?,
    })
}

/// The `disable_completion` table.
#[derive(Debug, Clone, Copy)]
pub struct DisableCompletion<'a> {
    pool: &'a Pool,
}

impl<'a> DisableCompletion<'a> {
    pub(crate) fn new(pool: &'a Pool) -> Self {
        DisableCompletion { pool }
    }

    /// Records that `user`'s completion started at `now`; an existing row is kept as it is.
    pub async fn start(&self, user: &UserId, now: OffsetDateTime) -> Result<(), PrivateError> {
        let c = self.pool.get().await?;
        let st = c
            .prepare_cached(
                "INSERT INTO disable_completion (user_id, started_at) VALUES ($1, $2) \
                 ON CONFLICT (user_id) DO NOTHING",
            )
            .await?;
        c.execute(&st, &[&user.as_str(), &now]).await?;
        Ok(())
    }

    /// `user`'s row, if a completion is in progress.
    pub async fn get(&self, user: &UserId) -> Result<Option<CompletionRow>, PrivateError> {
        let c = self.pool.get().await?;
        let st = c
            .prepare_cached(
                "SELECT user_id, started_at, public_done, logout_enqueued_at \
                 FROM disable_completion WHERE user_id = $1",
            )
            .await?;
        c.query_opt(&st, &[&user.as_str()])
            .await?
            .as_ref()
            .map(row_of)
            .transpose()
    }

    /// Records that the registry commit is made.
    pub async fn mark_public_done(&self, user: &UserId) -> Result<(), PrivateError> {
        let c = self.pool.get().await?;
        let st = c
            .prepare_cached("UPDATE disable_completion SET public_done = true WHERE user_id = $1")
            .await?;
        c.execute(&st, &[&user.as_str()]).await?;
        Ok(())
    }

    /// Records that the logout was queued at `now`; a time already recorded is kept.
    pub async fn mark_logout_enqueued(
        &self,
        user: &UserId,
        now: OffsetDateTime,
    ) -> Result<(), PrivateError> {
        let c = self.pool.get().await?;
        let st = c
            .prepare_cached(
                "UPDATE disable_completion \
                 SET logout_enqueued_at = COALESCE(logout_enqueued_at, $2) WHERE user_id = $1",
            )
            .await?;
        c.execute(&st, &[&user.as_str(), &now]).await?;
        Ok(())
    }

    /// Deletes `user`'s row (a cancel landed first).
    pub async fn delete(&self, user: &UserId) -> Result<(), PrivateError> {
        let c = self.pool.get().await?;
        let st = c
            .prepare_cached("DELETE FROM disable_completion WHERE user_id = $1")
            .await?;
        c.execute(&st, &[&user.as_str()]).await?;
        Ok(())
    }

    /// Every completion in progress, by user_id.
    pub async fn list(&self) -> Result<Vec<CompletionRow>, PrivateError> {
        let c = self.pool.get().await?;
        let st = c
            .prepare_cached(
                "SELECT user_id, started_at, public_done, logout_enqueued_at \
                 FROM disable_completion ORDER BY user_id",
            )
            .await?;
        c.query(&st, &[]).await?.iter().map(row_of).collect()
    }
}
