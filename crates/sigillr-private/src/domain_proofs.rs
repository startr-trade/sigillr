//! An organisation's domain proof (FTR-030, `0920_domain_proofs.sql`).
//!
//! The challenge token and the check state (last check, last success, failing since) live only
//! here, never in git, so a failing check commits nothing; only a verification, a renewal, a
//! lapse and a removal reach the registry. One row per organisation (`org`); a partial unique
//! index lets one domain be verified by one organisation at a time. `delete_user` removes the
//! organisation's row when it is disabled.

use std::future::Future;

use sigillr_model::UserId;
use sigillr_pg::{Pool, Row};
use time::{Duration, OffsetDateTime};

use crate::{PrivateError, col};

/// Where a proof stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DomainProofState {
    /// A challenge was issued and has not been read back yet.
    Pending,
    /// The challenge was read back; the registry holds the proof.
    Verified,
}

/// One `domain_proofs` row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DomainProofRow {
    /// The organisation.
    pub org: UserId,
    /// The normalised domain.
    pub domain: String,
    /// The challenge value (public once placed; never published by the service).
    pub token: String,
    /// Pending or verified.
    pub state: DomainProofState,
    /// When the challenge was issued.
    pub created_at: OffsetDateTime,
    /// When the proof was made (or last renewed).
    pub verified_at: Option<OffsetDateTime>,
    /// When the proof ends unless renewed.
    pub expires_at: Option<OffsetDateTime>,
    /// The last check, passing or not.
    pub last_checked_at: Option<OffsetDateTime>,
    /// The last passing check.
    pub last_ok_at: Option<OffsetDateTime>,
    /// The first failing check of the current run of failures; `None` while checks pass.
    pub failing_since: Option<OffsetDateTime>,
}

/// Why [`DomainProofs::mark_verified`] did not mark the row.
#[derive(Debug, thiserror::Error)]
pub enum MarkError<E> {
    /// Another organisation holds a verified proof of the domain.
    #[error("the domain is verified for another organisation")]
    Taken,
    /// No pending row for the organisation.
    #[error("no pending domain proof")]
    NoPending,
    /// The work run inside the transaction failed; the row was rolled back.
    #[error("{0}")]
    Then(E),
    /// The private store failed.
    #[error(transparent)]
    Private(#[from] PrivateError),
}

/// The `domain_proofs` table.
#[derive(Debug, Clone, Copy)]
pub struct DomainProofs<'a> {
    pool: &'a Pool,
}

const COLUMNS: &str = "org, domain, token, state, created_at, verified_at, expires_at, \
                       last_checked_at, last_ok_at, failing_since";

fn row_of(row: &Row) -> Result<DomainProofRow, PrivateError> {
    let org: String = col(row, "org")?;
    let state: String = col(row, "state")?;
    Ok(DomainProofRow {
        org: UserId::from_registry(&org)
            .map_err(|e| PrivateError::Corrupt(format!("org {org:?}: {e}")))?,
        domain: col(row, "domain")?,
        token: col(row, "token")?,
        state: match state.as_str() {
            "pending" => DomainProofState::Pending,
            "verified" => DomainProofState::Verified,
            other => return Err(PrivateError::Corrupt(format!("state {other:?}"))),
        },
        created_at: col(row, "created_at")?,
        verified_at: col(row, "verified_at")?,
        expires_at: col(row, "expires_at")?,
        last_checked_at: col(row, "last_checked_at")?,
        last_ok_at: col(row, "last_ok_at")?,
        failing_since: col(row, "failing_since")?,
    })
}

impl<'a> DomainProofs<'a> {
    pub(crate) fn new(pool: &'a Pool) -> Self {
        DomainProofs { pool }
    }

    /// Stores a pending challenge for `org`, replacing a pending one (new domain, token and
    /// creation time; the check state is cleared). A verified row is left as it is:
    /// `Conflict`.
    pub async fn put_pending(
        &self,
        org: &UserId,
        domain: &str,
        token: &str,
        now: OffsetDateTime,
    ) -> Result<DomainProofRow, PrivateError> {
        let c = self.pool.get().await?;
        let st = c
            .prepare_cached(&format!(
                "INSERT INTO domain_proofs (org, domain, token, state, created_at) \
                 VALUES ($1, $2, $3, 'pending', $4) \
                 ON CONFLICT (org) DO UPDATE SET domain = excluded.domain, \
                   token = excluded.token, created_at = excluded.created_at, \
                   verified_at = NULL, expires_at = NULL, last_checked_at = NULL, \
                   last_ok_at = NULL, failing_since = NULL \
                 WHERE domain_proofs.state = 'pending' \
                 RETURNING {COLUMNS}"
            ))
            .await?;
        match c
            .query_opt(&st, &[&org.as_str(), &domain, &token, &now])
            .await?
        {
            Some(row) => row_of(&row),
            None => Err(PrivateError::Conflict(
                "the organisation already holds a verified domain proof".into(),
            )),
        }
    }

    /// The organisation's row, if any.
    pub async fn get(&self, org: &UserId) -> Result<Option<DomainProofRow>, PrivateError> {
        let c = self.pool.get().await?;
        let st = c
            .prepare_cached(&format!(
                "SELECT {COLUMNS} FROM domain_proofs WHERE org = $1"
            ))
            .await?;
        c.query_opt(&st, &[&org.as_str()])
            .await?
            .as_ref()
            .map(row_of)
            .transpose()
    }

    /// Records a check at `now`: a passing one sets `last_ok_at` and clears `failing_since`; a
    /// failing one on a verified row starts `failing_since` if it is not running yet.
    pub async fn mark_checked(
        &self,
        org: &UserId,
        now: OffsetDateTime,
        ok: bool,
    ) -> Result<Option<DomainProofRow>, PrivateError> {
        let c = self.pool.get().await?;
        let st = c
            .prepare_cached(&format!(
                "UPDATE domain_proofs SET last_checked_at = $2, \
                   last_ok_at = CASE WHEN $3 THEN $2 ELSE last_ok_at END, \
                   failing_since = CASE WHEN $3 THEN NULL \
                     WHEN state = 'verified' THEN COALESCE(failing_since, $2) \
                     ELSE failing_since END \
                 WHERE org = $1 RETURNING {COLUMNS}"
            ))
            .await?;
        c.query_opt(&st, &[&org.as_str(), &now, &ok])
            .await?
            .as_ref()
            .map(row_of)
            .transpose()
    }

    /// Marks the organisation's pending row verified (`verified_at = now`, `expires_at`, the
    /// check stamps) inside a transaction, runs `then` while that transaction is open, and
    /// commits it only if `then` succeeds; otherwise the row is rolled back. A unique-index
    /// violation (the domain is verified by another organisation) is `Taken` before `then`
    /// runs.
    pub async fn mark_verified<T, E, F, Fut>(
        &self,
        org: &UserId,
        now: OffsetDateTime,
        expires_at: OffsetDateTime,
        then: F,
    ) -> Result<T, MarkError<E>>
    where
        F: FnOnce(DomainProofRow) -> Fut,
        Fut: Future<Output = Result<T, E>>,
    {
        let mut c = self.pool.get().await.map_err(PrivateError::from)?;
        let tx = c.transaction().await.map_err(PrivateError::from)?;
        let st = tx
            .prepare_cached(&format!(
                "UPDATE domain_proofs SET state = 'verified', verified_at = $2, \
                   expires_at = $3, last_checked_at = $2, last_ok_at = $2, failing_since = NULL \
                 WHERE org = $1 AND state = 'pending' RETURNING {COLUMNS}"
            ))
            .await
            .map_err(PrivateError::from)?;
        let row = match tx.query_opt(&st, &[&org.as_str(), &now, &expires_at]).await {
            Ok(Some(row)) => row_of(&row)?,
            Ok(None) => return Err(MarkError::NoPending),
            Err(e) => {
                let e = sigillr_pg::DbError::from(e);
                if e.is_unique_violation() {
                    return Err(MarkError::Taken);
                }
                return Err(MarkError::Private(PrivateError::from(e)));
            }
        };
        let out = then(row).await.map_err(MarkError::Then)?;
        tx.commit().await.map_err(PrivateError::from)?;
        Ok(out)
    }

    /// Renews a verified row: `verified_at = now`, the new `expires_at`, a passing check at
    /// `now`.
    pub async fn renew(
        &self,
        org: &UserId,
        now: OffsetDateTime,
        expires_at: OffsetDateTime,
    ) -> Result<Option<DomainProofRow>, PrivateError> {
        let c = self.pool.get().await?;
        let st = c
            .prepare_cached(&format!(
                "UPDATE domain_proofs SET verified_at = $2, expires_at = $3, \
                   last_checked_at = $2, last_ok_at = $2, failing_since = NULL \
                 WHERE org = $1 AND state = 'verified' RETURNING {COLUMNS}"
            ))
            .await?;
        c.query_opt(&st, &[&org.as_str(), &now, &expires_at])
            .await?
            .as_ref()
            .map(row_of)
            .transpose()
    }

    /// Claims up to `batch` verified rows due for a re-check (never checked, or last checked at
    /// or before `now - recheck`), oldest check first. The rows are selected `FOR UPDATE SKIP
    /// LOCKED` and stamped `last_checked_at = now` in one transaction, so a second job replica
    /// running at the same moment claims other rows; they are answered as they were before the
    /// stamp.
    pub async fn due(
        &self,
        now: OffsetDateTime,
        recheck: Duration,
        batch: u32,
    ) -> Result<Vec<DomainProofRow>, PrivateError> {
        let mut c = self.pool.get().await?;
        let tx = c.transaction().await?;
        let cols = COLUMNS
            .split(", ")
            .map(|c| format!("d.{}", c.trim()))
            .collect::<Vec<_>>()
            .join(", ");
        let st = tx
            .prepare_cached(&format!(
                "WITH d AS (SELECT {COLUMNS} FROM domain_proofs \
                   WHERE state = 'verified' AND (last_checked_at IS NULL OR last_checked_at <= $2) \
                   ORDER BY last_checked_at NULLS FIRST, org LIMIT $3 FOR UPDATE SKIP LOCKED) \
                 UPDATE domain_proofs p SET last_checked_at = $1 FROM d WHERE p.org = d.org \
                 RETURNING {cols}"
            ))
            .await?;
        let rows = tx
            .query(&st, &[&now, &(now - recheck), &i64::from(batch)])
            .await?;
        tx.commit().await?;
        let mut out = rows.iter().map(row_of).collect::<Result<Vec<_>, _>>()?;
        out.sort_by(|a, b| {
            (a.last_checked_at, a.org.as_str()).cmp(&(b.last_checked_at, b.org.as_str()))
        });
        Ok(out)
    }

    /// Deletes the organisation's row; answers whether there was one.
    pub async fn delete(&self, org: &UserId) -> Result<bool, PrivateError> {
        let c = self.pool.get().await?;
        let st = c
            .prepare_cached("DELETE FROM domain_proofs WHERE org = $1")
            .await?;
        Ok(c.execute(&st, &[&org.as_str()]).await? > 0)
    }

    /// Deletes pending rows created before `older_than`; answers how many.
    pub async fn purge_pending(&self, older_than: OffsetDateTime) -> Result<u64, PrivateError> {
        let c = self.pool.get().await?;
        let st = c
            .prepare_cached("DELETE FROM domain_proofs WHERE state = 'pending' AND created_at < $1")
            .await?;
        Ok(c.execute(&st, &[&older_than]).await?)
    }
}
