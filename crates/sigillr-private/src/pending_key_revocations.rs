//! `pending_key_revocations`: the intent of a user's key revocation (FEAT-030). A row is written
//! under the lock `revoke:<fingerprint>` before the registry commit and deleted once the key's
//! grants are ended, so a crash between the two stores leaves a row the resume job finishes. Its
//! `user_id` column lets `PrivateStore::delete_user` remove it with the identity.

use std::str::FromStr;

use sigillr_model::{Fingerprint, UserId};
use sigillr_pg::Pool;
use time::OffsetDateTime;

use crate::{PrivateError, col};

/// The `pending_key_revocations` table.
#[derive(Debug, Clone, Copy)]
pub struct PendingKeyRevocations<'a> {
    pool: &'a Pool,
}

impl<'a> PendingKeyRevocations<'a> {
    pub(crate) fn new(pool: &'a Pool) -> Self {
        PendingKeyRevocations { pool }
    }

    /// Records the intent to revoke `fp` for `user`; a row already there for `fp` is kept.
    pub async fn insert(
        &self,
        fp: &Fingerprint,
        user: &UserId,
        now: OffsetDateTime,
    ) -> Result<(), PrivateError> {
        let c = self.pool.get().await?;
        let st = c
            .prepare_cached(
                "INSERT INTO pending_key_revocations (fingerprint, user_id, created_at) \
                 VALUES ($1, $2, $3) ON CONFLICT (fingerprint) DO NOTHING",
            )
            .await?;
        c.execute(&st, &[&fp.to_string(), &user.as_str(), &now])
            .await?;
        Ok(())
    }

    /// Every intent written before `t`, oldest first.
    pub async fn older_than(
        &self,
        t: OffsetDateTime,
    ) -> Result<Vec<(Fingerprint, UserId)>, PrivateError> {
        let c = self.pool.get().await?;
        let st = c
            .prepare_cached(
                "SELECT fingerprint, user_id FROM pending_key_revocations \
                 WHERE created_at < $1 ORDER BY created_at, fingerprint",
            )
            .await?;
        c.query(&st, &[&t])
            .await?
            .iter()
            .map(|row| {
                let fp: String = col(row, "fingerprint")?;
                let user: String = col(row, "user_id")?;
                Ok((
                    Fingerprint::from_str(&fp)
                        .map_err(|e| PrivateError::Corrupt(format!("fingerprint {fp:?}: {e}")))?,
                    UserId::from_registry(&user)
                        .map_err(|e| PrivateError::Corrupt(format!("user_id {user:?}: {e}")))?,
                ))
            })
            .collect()
    }

    /// Deletes the intent for `fp`, if any.
    pub async fn delete(&self, fp: &Fingerprint) -> Result<(), PrivateError> {
        let c = self.pool.get().await?;
        let st = c
            .prepare_cached("DELETE FROM pending_key_revocations WHERE fingerprint = $1")
            .await?;
        c.execute(&st, &[&fp.to_string()]).await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use secrecy::SecretString;
    use sigillr_testkit::pg::TestDb;
    use time::Duration;

    use super::*;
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

    /// R-2 support: an intent is written once, found by age, kept by a second insert, deleted
    /// with the identity and by `delete`.
    #[tokio::test]
    #[ignore = "needs PostgreSQL: make test-pg"]
    async fn intent_row_roundtrip() {
        let db = TestDb::new();
        let s = store(&db).await;
        let t = now();
        let fp = Fingerprint::from_str(&"ab".repeat(32)).expect("a fingerprint");
        let other = Fingerprint::from_str(&"cd".repeat(32)).expect("a fingerprint");
        let alice = UserId::from_registry("intent-alice").expect("a user id");
        let bob = UserId::from_registry("intent-bob").expect("a user id");
        let rows = s.pending_key_revocations();
        rows.insert(&fp, &alice, t).await.expect("insert");
        // a second insert for the same key keeps the first row (and its age)
        rows.insert(&fp, &bob, t + Duration::seconds(30))
            .await
            .expect("insert again");
        rows.insert(&other, &bob, t + Duration::seconds(5))
            .await
            .expect("insert other");
        assert!(rows.older_than(t).await.expect("older").is_empty());
        assert_eq!(
            rows.older_than(t + Duration::seconds(1))
                .await
                .expect("older"),
            vec![(fp, alice.clone())]
        );
        assert_eq!(
            rows.older_than(t + Duration::minutes(1))
                .await
                .expect("older"),
            vec![(fp, alice.clone()), (other, bob.clone())]
        );
        rows.delete(&fp).await.expect("delete");
        rows.delete(&fp).await.expect("delete twice");
        assert_eq!(
            rows.older_than(t + Duration::minutes(1))
                .await
                .expect("older"),
            vec![(other, bob.clone())]
        );
        s.delete_user(&bob).await.expect("delete user");
        assert!(
            rows.older_than(t + Duration::minutes(1))
                .await
                .expect("older")
                .is_empty()
        );
    }
}
