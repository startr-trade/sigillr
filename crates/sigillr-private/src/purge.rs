//! Ended-grant retention: an ended (revoked or expired) grant is kept for `keep_ended_grants`,
//! so the person can see it on the site (FEAT-027), then deleted. Its refresh tokens went when
//! it ended (revocation) or go with it (`ON DELETE CASCADE`, expiry). The service runs `purge`
//! daily as the scheduler job `purge`. It also deletes expired passkey challenges (FTR-010) and
//! second-factor enrolments that expired before they were confirmed (FEAT-032).

use time::OffsetDateTime;

use crate::{PrivateError, PrivateStore};

impl PrivateStore {
    /// Deletes the grants that ended more than `keep_ended_grants` before `now`, and returns
    /// how many.
    pub async fn purge(&self, now: OffsetDateTime) -> Result<u64, PrivateError> {
        let cutoff = now - self.keep_ended_grants;
        let conn = self.pool.get().await?;
        let st = conn
            .prepare_cached(
                "DELETE FROM grants WHERE (revoked_at IS NOT NULL AND revoked_at < $1) \
                 OR (revoked_at IS NULL AND expires_at < $1)",
            )
            .await?;
        let n = conn.execute(&st, &[&cutoff]).await?;
        drop(conn);
        tracing::info!(rows = n, "purged ended grants");
        // FTR-010: passkey ceremony challenges past their expiry.
        let c = self.passkeys().delete_expired_challenges(now).await?;
        tracing::info!(rows = c, "purged expired passkey challenges");
        // FEAT-032: second-factor enrolments that expired before they were confirmed.
        let e = self.second_factor().delete_expired_enrolments(now).await?;
        tracing::info!(rows = e, "purged expired second-factor enrolments");
        Ok(n + c + e)
    }
}
