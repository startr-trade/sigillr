//! The back-channel logout outbox (FEAT-028): one row per (user, client) that must be told a
//! grant ended, queued in the revoke transaction ([`enqueue_in`], called by `end_grants`) and
//! drained by `sigillr-oidc`'s logout dispatcher. Rows hold ids and a status code, never a token.
//!
//! One pending row per `(user_id, client_id)`: a logout token for `sub` ends every session of the
//! user at the client, so a second revocation while one waits adds nothing.

use sigillr_model::UserId;
use sigillr_pg::{GenericClient, Pool};
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use crate::grants::{Grant, RevokeReason};
use crate::{PrivateError, col};

/// Whether a revocation for `why` tells the clients: not for `Superseded` (the user consented
/// again to the same client), `Idle` (the client's own refresh already failed), `ClientRevoked`
/// or `RpLogout` (the client asked, so it already knows; FTR-009).
fn notifies(why: RevokeReason) -> bool {
    !matches!(
        why,
        RevokeReason::Superseded
            | RevokeReason::Idle
            | RevokeReason::ClientRevoked
            | RevokeReason::RpLogout
    )
}

/// Queues one logout per distinct `(user_id, client_id)` of `ended`, in the caller's
/// transaction, unless `why` tells no one. A pair that already has a pending row adds nothing.
/// Whether the client has a back-channel logout URI is decided at delivery. Returns the rows
/// added.
pub(crate) async fn enqueue_in(
    tx: &impl GenericClient,
    ended: &[Grant],
    why: RevokeReason,
    now: OffsetDateTime,
) -> Result<u64, PrivateError> {
    if !notifies(why) {
        return Ok(0);
    }
    let mut pairs: Vec<(&str, &str)> = ended
        .iter()
        .map(|g| (g.user_id.as_str(), g.client_id.as_str()))
        .collect();
    pairs.sort_unstable();
    pairs.dedup();
    let mut added = 0;
    let st = tx
        .prepare_cached(
            "INSERT INTO logout_outbox (id, user_id, client_id, reason, created_at, \
             next_attempt_at) VALUES ($1, $2, $3, $4, $5, $5) ON CONFLICT DO NOTHING",
        )
        .await?;
    for (user, client) in pairs {
        added += tx
            .execute(&st, &[&Uuid::new_v4(), &user, &client, &why.as_str(), &now])
            .await?;
    }
    if added > 0 {
        tracing::info!(rows = added, reason = why.as_str(), "logouts queued");
    }
    Ok(added)
}

/// A logout due for delivery, claimed by [`LogoutOutbox::claim_due`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DueLogout {
    /// The row.
    pub id: Uuid,
    /// The person the client is told about.
    pub user_id: UserId,
    /// The client to tell.
    pub client_id: String,
    /// Attempts made before this one.
    pub attempts: i32,
}

/// The `logout_outbox` table.
#[derive(Debug, Clone, Copy)]
pub struct LogoutOutbox<'a> {
    pool: &'a Pool,
}

impl<'a> LogoutOutbox<'a> {
    pub(crate) fn new(pool: &'a Pool) -> Self {
        LogoutOutbox { pool }
    }

    /// Claims at most `limit` pending rows due at `now`, oldest due first, skipping rows another
    /// worker holds (`FOR UPDATE SKIP LOCKED`), and moves each one's `next_attempt_at` to
    /// `now + lease`, so a row whose worker crashed comes back after the lease.
    pub async fn claim_due(
        &self,
        now: OffsetDateTime,
        limit: i64,
        lease: Duration,
    ) -> Result<Vec<DueLogout>, PrivateError> {
        let c = self.pool.get().await?;
        let st = c
            .prepare_cached(
                "UPDATE logout_outbox SET next_attempt_at = $2 WHERE id IN ( \
                   SELECT id FROM logout_outbox \
                   WHERE delivered_at IS NULL AND failed_at IS NULL AND next_attempt_at <= $1 \
                   ORDER BY next_attempt_at LIMIT $3 FOR UPDATE SKIP LOCKED) \
                 RETURNING id, user_id, client_id, attempts",
            )
            .await?;
        let rows = c.query(&st, &[&now, &(now + lease), &limit]).await?;
        rows.iter()
            .map(|r| {
                let user: String = col(r, "user_id")?;
                Ok(DueLogout {
                    id: col(r, "id")?,
                    user_id: UserId::from_registry(&user)
                        .map_err(|e| PrivateError::Corrupt(format!("user_id {user:?}: {e}")))?,
                    client_id: col(r, "client_id")?,
                    attempts: col(r, "attempts")?,
                })
            })
            .collect()
    }

    /// How many of the user's rows are neither delivered nor given up.
    pub async fn pending_for_user(&self, user: &UserId) -> Result<u64, PrivateError> {
        let c = self.pool.get().await?;
        let st = c
            .prepare_cached(
                "SELECT count(*) FROM logout_outbox \
                 WHERE user_id = $1 AND delivered_at IS NULL AND failed_at IS NULL",
            )
            .await?;
        let n: i64 = col(&c.query_one(&st, &[&user.as_str()]).await?, 0)?;
        Ok(u64::try_from(n).unwrap_or(0))
    }

    /// The attempt counts of the user's rows that are neither delivered nor given up, oldest
    /// first. Read-only; the tests use it to see that an attempt's outcome is recorded.
    pub async fn attempts_for_user(&self, user: &UserId) -> Result<Vec<i32>, PrivateError> {
        let c = self.pool.get().await?;
        let st = c
            .prepare_cached(
                "SELECT attempts FROM logout_outbox \
                 WHERE user_id = $1 AND delivered_at IS NULL AND failed_at IS NULL \
                 ORDER BY created_at",
            )
            .await?;
        c.query(&st, &[&user.as_str()])
            .await?
            .iter()
            .map(|r| col(r, 0))
            .collect()
    }

    /// The receiver accepted the logout with `status`.
    pub async fn mark_delivered(
        &self,
        id: Uuid,
        status: u16,
        now: OffsetDateTime,
    ) -> Result<(), PrivateError> {
        let c = self.pool.get().await?;
        let st = c
            .prepare_cached(
                "UPDATE logout_outbox SET delivered_at = $2, attempts = attempts + 1, \
                 last_status = $3 WHERE id = $1",
            )
            .await?;
        c.execute(&st, &[&id, &now, &i32::from(status)]).await?;
        Ok(())
    }

    /// The attempt failed and is retried at `next`; `status` is the answer, if there was one.
    pub async fn mark_retry(
        &self,
        id: Uuid,
        status: Option<u16>,
        next: OffsetDateTime,
    ) -> Result<(), PrivateError> {
        let c = self.pool.get().await?;
        let st = c
            .prepare_cached(
                "UPDATE logout_outbox SET next_attempt_at = $2, attempts = attempts + 1, \
                 last_status = $3 WHERE id = $1",
            )
            .await?;
        c.execute(&st, &[&id, &next, &status.map(i32::from)])
            .await?;
        Ok(())
    }

    /// The logout is given up: the receiver refused it, or the retries ran out.
    pub async fn mark_failed(
        &self,
        id: Uuid,
        status: Option<u16>,
        now: OffsetDateTime,
    ) -> Result<(), PrivateError> {
        let c = self.pool.get().await?;
        let st = c
            .prepare_cached(
                "UPDATE logout_outbox SET failed_at = $2, attempts = attempts + 1, \
                 last_status = $3 WHERE id = $1",
            )
            .await?;
        c.execute(&st, &[&id, &now, &status.map(i32::from)]).await?;
        Ok(())
    }

    /// Deletes the row: the client has no back-channel logout URI, or is gone.
    pub async fn drop_row(&self, id: Uuid) -> Result<(), PrivateError> {
        let c = self.pool.get().await?;
        let st = c
            .prepare_cached("DELETE FROM logout_outbox WHERE id = $1")
            .await?;
        c.execute(&st, &[&id]).await?;
        Ok(())
    }

    /// Deletes delivered and given-up rows that ended before `older_than`; returns how many.
    pub async fn purge(&self, older_than: OffsetDateTime) -> Result<u64, PrivateError> {
        let c = self.pool.get().await?;
        let st = c
            .prepare_cached("DELETE FROM logout_outbox WHERE delivered_at < $1 OR failed_at < $1")
            .await?;
        Ok(c.execute(&st, &[&older_than]).await?)
    }
}

#[cfg(test)]
mod tests {
    use std::str::FromStr;

    use secrecy::SecretString;
    use sigillr_model::Fingerprint;
    use sigillr_testkit::pg::TestDb;

    use super::*;
    use crate::grants::GrantId;
    use crate::{PrivateConfig, PrivateStore};

    fn now() -> OffsetDateTime {
        let t = OffsetDateTime::now_utc();
        t.replace_nanosecond(t.nanosecond() / 1000 * 1000)
            .expect("a valid nanosecond")
    }

    async fn store(db: &TestDb) -> PrivateStore {
        let s = PrivateStore::connect(PrivateConfig::new(
            SecretString::from(db.url().to_owned()),
            db.tls(),
        ))
        .await
        .expect("connect");
        s.migrate().await.expect("migrate");
        s
    }

    fn grant(user: &str, client: &str, t: OffsetDateTime) -> Grant {
        Grant {
            id: GrantId::from(Uuid::new_v4()),
            user_id: UserId::from_registry(user).expect("a user id"),
            client_id: client.to_owned(),
            scopes: vec!["openid".to_owned()],
            login_key: Fingerprint::from_str(&format!("sha256:{}", "ab".repeat(32)))
                .expect("a fingerprint"),
            consented_at: t,
            last_used_at: t,
            expires_at: t + Duration::days(30),
            revoked: None,
            dpop_jkt: None,
            resource: None,
        }
    }

    async fn enqueue(
        s: &PrivateStore,
        ended: &[Grant],
        why: RevokeReason,
        t: OffsetDateTime,
    ) -> u64 {
        let mut c = s.pool.get().await.expect("connection");
        let tx = c.transaction().await.expect("begin");
        let n = enqueue_in(&tx, ended, why, t).await.expect("enqueue");
        tx.commit().await.expect("commit");
        n
    }

    /// R-2 support: one pending row per (user, client), whatever the number of grants ended;
    /// different clients each get one; the silent reasons queue nothing.
    #[tokio::test]
    #[ignore = "needs PostgreSQL: make test-pg"]
    async fn same_client_pending_logouts_coalesce() {
        let db = TestDb::new();
        let s = store(&db).await;
        let t = now();
        let user = UserId::from_registry("outbox-alice").expect("a user id");
        let ended = [
            grant("outbox-alice", "client-a", t),
            grant("outbox-alice", "client-a", t),
            grant("outbox-alice", "client-b", t),
        ];
        assert_eq!(enqueue(&s, &ended, RevokeReason::KeyRevoked, t).await, 2);
        // A second revocation while those wait adds nothing.
        assert_eq!(
            enqueue(&s, &ended[..1], RevokeReason::User, t).await,
            0,
            "a pending row for (user, client-a) already exists"
        );
        for why in [
            RevokeReason::Superseded,
            RevokeReason::Idle,
            RevokeReason::ClientRevoked,
            RevokeReason::RpLogout,
        ] {
            let other = [grant("outbox-bob", "client-c", t)];
            assert_eq!(enqueue(&s, &other, why, t).await, 0, "{why} tells no one");
        }
        assert_eq!(
            s.logout_outbox()
                .pending_for_user(&user)
                .await
                .expect("pending"),
            2
        );
        // Once delivered, a new revocation queues again.
        let due = s
            .logout_outbox()
            .claim_due(t, 10, Duration::seconds(60))
            .await
            .expect("claim");
        assert_eq!(due.len(), 2);
        for d in &due {
            s.logout_outbox()
                .mark_delivered(d.id, 200, t)
                .await
                .expect("delivered");
        }
        assert_eq!(enqueue(&s, &ended[..1], RevokeReason::User, t).await, 1);
    }

    /// DEF-034 R-3 support: only the rows neither delivered nor given up are listed, with
    /// their attempt counts.
    #[tokio::test]
    #[ignore = "needs PostgreSQL: make test-pg"]
    async fn attempts_for_user_lists_pending_rows_only() {
        let db = TestDb::new();
        let s = store(&db).await;
        let t = now();
        let lease = Duration::seconds(60);
        let out = s.logout_outbox();
        let user = UserId::from_registry("outbox-dora").expect("a user id");
        enqueue(
            &s,
            &[
                grant("outbox-dora", "client-a", t),
                grant("outbox-dora", "client-b", t),
                grant("outbox-dora", "client-c", t),
            ],
            RevokeReason::User,
            t,
        )
        .await;
        let mut rows = out.claim_due(t, 10, lease).await.expect("claim");
        rows.sort_by(|a, b| a.client_id.cmp(&b.client_id));
        assert_eq!(rows.len(), 3);
        out.mark_retry(rows[0].id, Some(503), t + Duration::seconds(10))
            .await
            .expect("retry");
        out.mark_delivered(rows[1].id, 200, t)
            .await
            .expect("delivered");
        out.mark_failed(rows[2].id, Some(400), t)
            .await
            .expect("failed");
        assert_eq!(
            out.attempts_for_user(&user).await.expect("attempts"),
            vec![1],
            "only the pending row, after its one attempt"
        );
    }

    /// R-1 support: a claimed row whose worker died comes back after the lease, and a row
    /// retried, delivered or dropped follows its state; purge removes only ended rows.
    #[tokio::test]
    #[ignore = "needs PostgreSQL: make test-pg"]
    async fn dispatcher_resumes_after_restart() {
        let db = TestDb::new();
        let s = store(&db).await;
        let t = now();
        let lease = Duration::seconds(60);
        let out = s.logout_outbox();
        let user = UserId::from_registry("outbox-carol").expect("a user id");
        enqueue(
            &s,
            &[
                grant("outbox-carol", "client-a", t),
                grant("outbox-carol", "client-b", t),
            ],
            RevokeReason::CaRevoked,
            t,
        )
        .await;

        // A worker claims both, then "crashes" before marking anything.
        let first = out.claim_due(t, 10, lease).await.expect("claim");
        assert_eq!(first.len(), 2);
        assert!(first.iter().all(|d| d.attempts == 0 && d.user_id == user));
        assert!(
            out.claim_due(t, 10, lease).await.expect("claim").is_empty(),
            "leased rows are not handed out again within the lease"
        );
        // After the lease, a restarted worker gets them again.
        let later = t + lease + Duration::seconds(1);
        let mut again = out.claim_due(later, 10, lease).await.expect("claim");
        again.sort_by(|a, b| a.client_id.cmp(&b.client_id));
        assert_eq!(again.len(), 2);
        let (a, b) = (&again[0], &again[1]);

        // a: one retry, then delivered; b: the client has no URI.
        let next = later + Duration::seconds(10);
        out.mark_retry(a.id, Some(503), next).await.expect("retry");
        out.drop_row(b.id).await.expect("drop");
        assert!(
            out.claim_due(later, 10, lease)
                .await
                .expect("claim")
                .is_empty()
        );
        let retried = out.claim_due(next, 10, lease).await.expect("claim");
        assert_eq!(retried.len(), 1);
        assert_eq!((retried[0].id, retried[0].attempts), (a.id, 1));
        out.mark_delivered(a.id, 204, next)
            .await
            .expect("delivered");
        assert_eq!(out.pending_for_user(&user).await.expect("pending"), 0);
        assert!(
            out.claim_due(next + Duration::days(1), 10, lease)
                .await
                .expect("claim")
                .is_empty()
        );

        // A given-up row is not pending either; purge removes ended rows only once old enough.
        enqueue(
            &s,
            &[grant("outbox-carol", "client-c", t)],
            RevokeReason::User,
            t,
        )
        .await;
        let c = out.claim_due(next, 10, lease).await.expect("claim");
        out.mark_failed(c[0].id, Some(500), next)
            .await
            .expect("failed");
        assert_eq!(out.pending_for_user(&user).await.expect("pending"), 0);
        assert_eq!(out.purge(next).await.expect("purge"), 0);
        assert_eq!(
            out.purge(next + Duration::seconds(1)).await.expect("purge"),
            2
        );
    }
}
