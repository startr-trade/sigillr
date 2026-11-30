//! The op outbox (FEAT-034, migration `0334_second_factor_renewal.sql`): registry operations whose
//! private-store change has already committed but whose registry commit has not yet happened.
//!
//! A row is written in the same transaction as the change it records ([`insert_in`]), so a swap
//! never stands without its operation queued. `sigillr-account::renewal::flush_op_outbox`
//! commits the pending rows to the registry, in order per user, marking each committed; a failure
//! bumps its attempts and it is tried again by the `op-outbox-flush` job. The payload holds no
//! secret.

use sigillr_model::UserId;
use sigillr_pg::{GenericClient, Pool, Row};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::{PrivateError, col};

/// A row to queue.
#[derive(Debug, Clone, PartialEq)]
pub struct NewOutboxRow {
    /// Its id.
    pub id: Uuid,
    /// Whose operation.
    pub user_id: UserId,
    /// The operation kind (`renew-2fa`).
    pub kind: String,
    /// What the operation is built from; never a secret.
    pub payload: serde_json::Value,
    /// When it was queued.
    pub created_at: OffsetDateTime,
}

/// A queued row.
#[derive(Debug, Clone, PartialEq)]
pub struct OutboxRow {
    /// Its id.
    pub id: Uuid,
    /// Whose operation.
    pub user_id: UserId,
    /// The operation kind.
    pub kind: String,
    /// What the operation is built from.
    pub payload: serde_json::Value,
    /// When it was queued.
    pub created_at: OffsetDateTime,
    /// When it was committed to the registry; `None` while pending.
    pub committed_at: Option<OffsetDateTime>,
    /// Failed commit attempts so far.
    pub attempts: i32,
}

/// Inserts `row` inside the caller's transaction `tx`.
pub(crate) async fn insert_in(
    tx: &impl GenericClient,
    row: &NewOutboxRow,
) -> Result<(), PrivateError> {
    let st = tx
        .prepare_cached(
            "INSERT INTO op_outbox (id, user_id, kind, payload, created_at) VALUES ($1, $2, $3, $4, $5)",
        )
        .await?;
    tx.execute(
        &st,
        &[
            &row.id,
            &row.user_id.as_str(),
            &row.kind,
            &row.payload,
            &row.created_at,
        ],
    )
    .await?;
    Ok(())
}

fn row_of(r: &Row) -> Result<OutboxRow, PrivateError> {
    let user: String = col(r, "user_id")?;
    Ok(OutboxRow {
        id: col(r, "id")?,
        user_id: UserId::from_registry(&user)
            .map_err(|e| PrivateError::Corrupt(format!("user_id {user:?}: {e}")))?,
        kind: col(r, "kind")?,
        payload: col(r, "payload")?,
        created_at: col(r, "created_at")?,
        committed_at: col(r, "committed_at")?,
        attempts: col(r, "attempts")?,
    })
}

/// The op outbox table.
#[derive(Debug, Clone, Copy)]
pub struct OpOutbox<'a> {
    pool: &'a Pool,
}

impl<'a> OpOutbox<'a> {
    pub(crate) fn new(pool: &'a Pool) -> Self {
        OpOutbox { pool }
    }

    /// Queues `row` on its own (outside any other change); tests and tools only. A change and
    /// its operation are queued together through the change's own transaction.
    pub async fn insert(&self, row: &NewOutboxRow) -> Result<(), PrivateError> {
        let conn = self.pool.get().await?;
        insert_in(&conn, row).await
    }

    /// Up to `limit` rows not yet committed, of `user` or of everyone, oldest first (queue order:
    /// `created_at`, then `id`); rows another transaction holds are skipped (`FOR UPDATE SKIP
    /// LOCKED`).
    pub async fn pending(
        &self,
        user: Option<&UserId>,
        limit: i64,
    ) -> Result<Vec<OutboxRow>, PrivateError> {
        let c = self.pool.get().await?;
        let st = c
            .prepare_cached(
                "SELECT id, user_id, kind, payload, created_at, committed_at, attempts FROM op_outbox \
                 WHERE committed_at IS NULL AND ($1::text IS NULL OR user_id = $1) \
                 ORDER BY created_at, id LIMIT $2 FOR UPDATE SKIP LOCKED",
            )
            .await?;
        let user: Option<&str> = user.map(UserId::as_str);
        let rows = c.query(&st, &[&user, &limit]).await?;
        rows.iter().map(row_of).collect()
    }

    /// Marks row `id` committed at `now`.
    pub async fn mark_committed(&self, id: Uuid, now: OffsetDateTime) -> Result<(), PrivateError> {
        let c = self.pool.get().await?;
        let st = c
            .prepare_cached(
                "UPDATE op_outbox SET committed_at = $2 WHERE id = $1 AND committed_at IS NULL",
            )
            .await?;
        c.execute(&st, &[&id, &now]).await?;
        Ok(())
    }

    /// Counts one more failed commit of row `id`.
    pub async fn bump_attempts(&self, id: Uuid) -> Result<(), PrivateError> {
        let c = self.pool.get().await?;
        let st = c
            .prepare_cached("UPDATE op_outbox SET attempts = attempts + 1 WHERE id = $1")
            .await?;
        c.execute(&st, &[&id]).await?;
        Ok(())
    }

    /// Row `id`, committed or not.
    pub async fn get(&self, id: Uuid) -> Result<Option<OutboxRow>, PrivateError> {
        let c = self.pool.get().await?;
        let st = c
            .prepare_cached(
                "SELECT id, user_id, kind, payload, created_at, committed_at, attempts FROM op_outbox \
                 WHERE id = $1",
            )
            .await?;
        let row = c.query_opt(&st, &[&id]).await?;
        row.as_ref().map(row_of).transpose()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{PrivateConfig, PrivateStore};
    use secrecy::SecretString;
    use sigillr_testkit::pg::TestDb;
    use time::Duration;

    fn now() -> OffsetDateTime {
        let t = OffsetDateTime::now_utc();
        t.replace_nanosecond(t.nanosecond() / 1000 * 1000)
            .expect("a valid nanosecond")
    }

    fn row(user: &UserId, at: OffsetDateTime, n: u64) -> NewOutboxRow {
        NewOutboxRow {
            id: Uuid::new_v4(),
            user_id: user.clone(),
            kind: "renew-2fa".into(),
            payload: serde_json::json!({"authorised_by": "fp", "generation": n}),
            created_at: at,
        }
    }

    /// The private-store half of FEAT-034 R-1's `op_outbox_flush_commits_in_order_and_retries`:
    /// pending rows come back in queue order, per user or for all; a bumped row stays pending
    /// with its count; a committed row is no longer pending, and survives a reconnect.
    #[tokio::test]
    #[ignore = "needs PostgreSQL: make test-pg"]
    async fn op_outbox_flush_commits_in_order_and_retries() {
        let db = TestDb::new();
        let cfg = || PrivateConfig::new(SecretString::from(db.url().to_owned()), db.tls());
        let s = PrivateStore::connect(cfg()).await.expect("connect");
        s.migrate().await.expect("migrate");
        s.migrate().await.expect("migrations run twice");
        let a = sigillr_testkit::fixtures::user_id(1);
        let b = sigillr_testkit::fixtures::user_id(2);
        let t0 = now();
        let r1 = row(&a, t0, 2);
        let r2 = row(&b, t0 + Duration::seconds(1), 2);
        let r3 = row(&a, t0 + Duration::seconds(2), 3);
        for r in [&r3, &r1, &r2] {
            s.op_outbox().insert(r).await.unwrap();
        }
        let ids = |v: Vec<OutboxRow>| v.into_iter().map(|r| r.id).collect::<Vec<_>>();
        let all = s.op_outbox().pending(None, 100).await.unwrap();
        assert_eq!(ids(all.clone()), vec![r1.id, r2.id, r3.id]);
        assert_eq!(all[0].payload, r1.payload);
        assert_eq!(all[0].attempts, 0);
        assert_eq!(
            ids(s.op_outbox().pending(Some(&a), 100).await.unwrap()),
            vec![r1.id, r3.id]
        );
        assert_eq!(
            ids(s.op_outbox().pending(None, 1).await.unwrap()),
            vec![r1.id]
        );

        s.op_outbox().bump_attempts(r1.id).await.unwrap();
        s.op_outbox().bump_attempts(r1.id).await.unwrap();
        let first = s.op_outbox().pending(Some(&a), 100).await.unwrap();
        assert_eq!(first[0].id, r1.id);
        assert_eq!(first[0].attempts, 2);

        let t = t0 + Duration::seconds(5);
        s.op_outbox().mark_committed(r1.id, t).await.unwrap();
        // A second mark keeps the first time.
        s.op_outbox()
            .mark_committed(r1.id, t + Duration::seconds(9))
            .await
            .unwrap();
        assert_eq!(
            ids(s.op_outbox().pending(Some(&a), 100).await.unwrap()),
            vec![r3.id]
        );
        drop(s);
        // The queue resumes after a restart.
        let s = PrivateStore::connect(cfg()).await.expect("reconnect");
        let got = s.op_outbox().get(r1.id).await.unwrap().unwrap();
        assert_eq!(got.committed_at, Some(t));
        assert_eq!(
            ids(s.op_outbox().pending(None, 100).await.unwrap()),
            vec![r2.id, r3.id]
        );
        // delete_user takes the user's rows with it.
        s.delete_user(&a).await.unwrap();
        assert_eq!(
            ids(s.op_outbox().pending(None, 100).await.unwrap()),
            vec![r2.id]
        );
    }
}
