//! `ca_status`: the last CA revocation answer for a key, shared by every replica so they do not
//! each ask the CA (FEAT-017). Implements [`SharedStatus`] for `RevocationChecker`.

use async_trait::async_trait;
use sigillr_model::Fingerprint;
use sigillr_pg::{Pool, Row};
use sigillr_pki::revocation::{
    CaStatusRow, CrlReason, RowStatus, SharedStatus, SharedStatusError, Source,
};
use time::OffsetDateTime;

use crate::{PrivateError, col};

/// What a lookup reports about a key's CA (FTR-013): the last answer if still fresh, and whether
/// the key is suspended by a hold (a `ca_holds` row), whatever that answer's freshness.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CaKeyState {
    /// The `ca_status` row, if it is fresh.
    pub fresh: Option<CaStatusRow>,
    /// Whether the key has a `ca_holds` row.
    pub suspended: bool,
}

/// The `ca_status` table. Owns a handle on the pool (cheap to clone), so it can be shared as
/// `Arc<dyn SharedStatus>`.
#[derive(Debug, Clone)]
pub struct CaStatusTable {
    pool: Pool,
}

impl CaStatusTable {
    pub(crate) fn new(pool: Pool) -> Self {
        CaStatusTable { pool }
    }

    /// The last answer recorded for `fp` if it is still fresh at `now` (the freshness rule of
    /// the checker); a stale row is `None`. The lookup API's CA status reads this (T10).
    pub async fn fresh(
        &self,
        fp: &Fingerprint,
        now: OffsetDateTime,
    ) -> Result<Option<CaStatusRow>, PrivateError> {
        Ok(self
            .get(fp)
            .await?
            .filter(|row| sigillr_pki::revocation::cache::reusable(row.fresh_until, now)))
    }

    /// The lookup's view of `fp` at `now` in one read (FTR-013): the `ca_status` row if fresh,
    /// joined with whether `ca_holds` has a row for the key.
    pub async fn state(
        &self,
        fp: &Fingerprint,
        now: OffsetDateTime,
    ) -> Result<CaKeyState, PrivateError> {
        let c = self.pool.get().await?;
        let st = c
            .prepare_cached(
                "SELECT s.status, s.source, s.checked_at, s.fresh_until, s.revoked_at, s.reason, \
                 s.serial, (h.fingerprint IS NOT NULL) AS suspended \
                 FROM (SELECT $1::text AS fingerprint) k \
                 LEFT JOIN ca_status s ON s.fingerprint = k.fingerprint \
                 LEFT JOIN ca_holds h ON h.fingerprint = k.fingerprint",
            )
            .await?;
        let row = c.query_one(&st, &[&fp.to_string()]).await?;
        let suspended: bool = col(&row, "suspended")?;
        let status: Option<String> = col(&row, "status")?;
        let fresh = match status {
            None => None,
            Some(status) => Some(row_from(&row, &status)?)
                .filter(|r| sigillr_pki::revocation::cache::reusable(r.fresh_until, now)),
        };
        Ok(CaKeyState { fresh, suspended })
    }

    /// The last answer recorded for `fp`.
    pub async fn get(&self, fp: &Fingerprint) -> Result<Option<CaStatusRow>, PrivateError> {
        let c = self.pool.get().await?;
        let st = c
            .prepare_cached(
                "SELECT status, source, checked_at, fresh_until, revoked_at, reason, serial \
                 FROM ca_status WHERE fingerprint = $1",
            )
            .await?;
        let row = c.query_opt(&st, &[&fp.to_string()]).await?;
        let Some(row) = row else {
            return Ok(None);
        };
        let status: String = col(&row, "status")?;
        row_from(&row, &status).map(Some)
    }

    /// Deletes the row for `fp`, if any (FTR-011: a renewal moves the key to a new certificate,
    /// so the old certificate's answer goes). Returns whether a row was deleted.
    pub async fn delete(&self, fp: &Fingerprint) -> Result<bool, PrivateError> {
        let c = self.pool.get().await?;
        let st = c
            .prepare_cached("DELETE FROM ca_status WHERE fingerprint = $1")
            .await?;
        let done = c.execute(&st, &[&fp.to_string()]).await?;
        Ok(done > 0)
    }

    /// Records the last answer for `fp`, replacing the earlier one. The row's `user_id` is the
    /// one in `revocation_inputs`; a key with no inputs row (a certificate checked before it is
    /// bound, at sign-up) gets no row, and `Ok(false)` says so.
    pub async fn put(&self, fp: &Fingerprint, row: &CaStatusRow) -> Result<bool, PrivateError> {
        let c = self.pool.get().await?;
        let st = c
            .prepare_cached(
                "INSERT INTO ca_status (fingerprint, user_id, status, source, checked_at, \
                 fresh_until, revoked_at, reason, serial) \
                 SELECT fingerprint, user_id, $2::text, $3::text, $4::timestamptz, \
                 $5::timestamptz, $6::timestamptz, $7::text, $8::bytea \
                 FROM revocation_inputs WHERE fingerprint = $1 \
                 ON CONFLICT (fingerprint) DO UPDATE SET user_id = EXCLUDED.user_id, \
                 status = EXCLUDED.status, source = EXCLUDED.source, \
                 checked_at = EXCLUDED.checked_at, fresh_until = EXCLUDED.fresh_until, \
                 revoked_at = EXCLUDED.revoked_at, reason = EXCLUDED.reason, \
                 serial = EXCLUDED.serial",
            )
            .await?;
        let source: Option<&str> = row.source.as_ref().map(Source::name);
        let reason: Option<&str> = row.reason.as_ref().map(CrlReason::name);
        let serial: Option<&[u8]> = row.serial.as_deref();
        let written = c
            .execute(
                &st,
                &[
                    &fp.to_string(),
                    &row.status.name(),
                    &source,
                    &row.checked_at,
                    &row.fresh_until,
                    &row.revoked_at,
                    &reason,
                    &serial,
                ],
            )
            .await?;
        Ok(written > 0)
    }
}

#[async_trait]
impl SharedStatus for CaStatusTable {
    async fn load(&self, fp: &Fingerprint) -> Result<Option<CaStatusRow>, SharedStatusError> {
        self.get(fp)
            .await
            .map_err(|e| SharedStatusError(e.to_string()))
    }

    async fn save(&self, fp: &Fingerprint, row: &CaStatusRow) -> Result<(), SharedStatusError> {
        match self.put(fp, row).await {
            Ok(true) => Ok(()),
            Ok(false) => {
                tracing::debug!("ca_status not written: the key has no revocation_inputs row");
                Ok(())
            }
            Err(e) => Err(SharedStatusError(e.to_string())),
        }
    }
}

fn row_from(row: &Row, status: &str) -> Result<CaStatusRow, PrivateError> {
    let source: Option<String> = col(row, "source")?;
    let reason: Option<String> = col(row, "reason")?;
    Ok(CaStatusRow {
        status: RowStatus::from_name(status)
            .ok_or_else(|| PrivateError::Corrupt(format!("ca_status status {status:?}")))?,
        source: source
            .map(|s| {
                Source::from_name(&s)
                    .ok_or_else(|| PrivateError::Corrupt(format!("ca_status source {s:?}")))
            })
            .transpose()?,
        checked_at: col(row, "checked_at")?,
        fresh_until: col(row, "fresh_until")?,
        revoked_at: col(row, "revoked_at")?,
        reason: reason
            .map(|r| {
                CrlReason::from_name(&r)
                    .ok_or_else(|| PrivateError::Corrupt(format!("ca_status reason {r:?}")))
            })
            .transpose()?,
        serial: col(row, "serial")?,
    })
}
