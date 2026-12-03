//! Invite codes for registering an organisation (FEAT-046).
//!
//! An active identity issues a code; an organisation's sign-up spends it once. Only the code's
//! SHA-256 is stored. `user_id` is the issuer, so `delete_user` removes an issuer's rows;
//! rows are purged once they leave the issuing window.

use sigillr_model::UserId;
use sigillr_pg::{Pool, Row};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::{PrivateError, col};

/// One issued code, never the code itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrgCodeRow {
    /// The row's id.
    pub id: Uuid,
    /// The identity that issued it.
    pub issuer: UserId,
    /// When it was issued.
    pub created_at: OffsetDateTime,
    /// When it stops being valid.
    pub expires_at: OffsetDateTime,
    /// When an organisation registered with it.
    pub used_at: Option<OffsetDateTime>,
    /// The organisation registered with it.
    pub used_by: Option<UserId>,
}

/// Why [`OrgCodes::issue`] issued nothing.
#[derive(Debug, thiserror::Error)]
pub enum IssueError {
    /// The issuer already issued the most codes the window allows; `oldest` is the creation
    /// time of the oldest code in the window.
    #[error("too many codes issued")]
    TooMany {
        /// When the oldest code in the window was issued.
        oldest: OffsetDateTime,
    },
    /// The private store failed.
    #[error(transparent)]
    Private(#[from] PrivateError),
}

/// The `org_codes` table.
#[derive(Debug, Clone, Copy)]
pub struct OrgCodes<'a> {
    pool: &'a Pool,
}

const COLUMNS: &str = "code_id, user_id, created_at, expires_at, used_at, used_by";

fn user(s: &str, c: &str) -> Result<UserId, PrivateError> {
    UserId::from_registry(s).map_err(|e| PrivateError::Corrupt(format!("{c} {s:?}: {e}")))
}

fn row_from(row: &Row) -> Result<OrgCodeRow, PrivateError> {
    let issuer: String = col(row, "user_id")?;
    let used_by: Option<String> = col(row, "used_by")?;
    Ok(OrgCodeRow {
        id: col(row, "code_id")?,
        issuer: user(&issuer, "user_id")?,
        created_at: col(row, "created_at")?,
        expires_at: col(row, "expires_at")?,
        used_at: col(row, "used_at")?,
        used_by: used_by.as_deref().map(|s| user(s, "used_by")).transpose()?,
    })
}

impl<'a> OrgCodes<'a> {
    pub(crate) fn new(pool: &'a Pool) -> Self {
        OrgCodes { pool }
    }

    /// Stores a new code's hash for `issuer`, unless `max_in_window` codes were issued by them
    /// in the `window` before `now`. One transaction, serialised per issuer by an advisory lock.
    pub async fn issue(
        &self,
        issuer: &UserId,
        code_hash: [u8; 32],
        now: OffsetDateTime,
        expires_at: OffsetDateTime,
        max_in_window: u32,
        window: time::Duration,
    ) -> Result<OrgCodeRow, IssueError> {
        let mut c = self.pool.get().await.map_err(PrivateError::from)?;
        let tx = c.transaction().await.map_err(PrivateError::from)?;
        tx.execute(
            "SELECT pg_advisory_xact_lock(hashtext('org-codes:' || $1::text))",
            &[&issuer.as_str()],
        )
        .await
        .map_err(PrivateError::from)?;
        let since = now - window;
        let st = tx
            .prepare_cached(
                "SELECT count(*) AS n, min(created_at) AS oldest FROM org_codes \
                 WHERE user_id = $1 AND created_at > $2",
            )
            .await
            .map_err(PrivateError::from)?;
        let row = tx
            .query_one(&st, &[&issuer.as_str(), &since])
            .await
            .map_err(PrivateError::from)?;
        let n: i64 = col(&row, "n")?;
        let oldest: Option<OffsetDateTime> = col(&row, "oldest")?;
        if n >= i64::from(max_in_window) {
            return Err(IssueError::TooMany {
                oldest: oldest.unwrap_or(now),
            });
        }
        let sql = format!(
            "INSERT INTO org_codes (code_id, code_hash, user_id, created_at, expires_at) \
             VALUES ($1, $2, $3, $4, $5) RETURNING {COLUMNS}"
        );
        let hash: &[u8] = &code_hash;
        let row = tx
            .query_one(
                sql.as_str(),
                &[&Uuid::new_v4(), &hash, &issuer.as_str(), &now, &expires_at],
            )
            .await
            .map_err(PrivateError::from)?;
        let out = row_from(&row)?;
        tx.commit().await.map_err(PrivateError::from)?;
        Ok(out)
    }

    /// Spends the code with `code_hash` for organisation `org` when it is unused and not
    /// expired at `now`; the issuer, or `None` (unknown, used or expired: one answer).
    pub async fn take(
        &self,
        code_hash: [u8; 32],
        org: &UserId,
        now: OffsetDateTime,
    ) -> Result<Option<UserId>, PrivateError> {
        let c = self.pool.get().await?;
        let st = c
            .prepare_cached(
                "UPDATE org_codes SET used_at = $3, used_by = $2 \
                 WHERE code_hash = $1 AND used_at IS NULL AND expires_at > $3 RETURNING user_id",
            )
            .await?;
        let hash: &[u8] = &code_hash;
        let Some(row) = c.query_opt(&st, &[&hash, &org.as_str(), &now]).await? else {
            return Ok(None);
        };
        let issuer: String = col(&row, "user_id")?;
        user(&issuer, "user_id").map(Some)
    }

    /// Makes a spent code unused again (the registration it was spent on failed).
    pub async fn release(&self, code_hash: [u8; 32]) -> Result<(), PrivateError> {
        let c = self.pool.get().await?;
        let hash: &[u8] = &code_hash;
        c.execute(
            "UPDATE org_codes SET used_at = NULL, used_by = NULL WHERE code_hash = $1",
            &[&hash],
        )
        .await?;
        Ok(())
    }

    /// The codes `issuer` issued after `since`, newest first.
    pub async fn issued_by(
        &self,
        issuer: &UserId,
        since: OffsetDateTime,
    ) -> Result<Vec<OrgCodeRow>, PrivateError> {
        let sql = format!(
            "SELECT {COLUMNS} FROM org_codes WHERE user_id = $1 AND created_at > $2 \
             ORDER BY created_at DESC, code_id"
        );
        let c = self.pool.get().await?;
        c.query(sql.as_str(), &[&issuer.as_str(), &since])
            .await?
            .iter()
            .map(row_from)
            .collect()
    }

    /// Deletes every row created before `created_before`; the count removed.
    pub async fn purge(&self, created_before: OffsetDateTime) -> Result<u64, PrivateError> {
        let c = self.pool.get().await?;
        Ok(c.execute(
            "DELETE FROM org_codes WHERE created_at < $1",
            &[&created_before],
        )
        .await?)
    }
}
