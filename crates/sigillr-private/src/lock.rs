//! The one cluster-wide lock: PostgreSQL session advisory locks (FEAT-014 T6).
//!
//! FEAT-017's `Scheduler` and every per-identity critical section use it. Lock names are
//! literals plus ids (`job:oidc-key-rotation`, `revoke:<fingerprint>`, `recovery:<user_id>`,
//! `disable:<user_id>`) hashed with `hashtext`; a collision only serialises unrelated work.

use std::fmt;
use std::future::Future;

use sigillr_pg::Object;

use crate::{PrivateError, PrivateStore, col};

/// A held advisory lock. It keeps the pool connection that holds the lock; dropping the guard
/// runs `pg_advisory_unlock` and returns the connection (if that fails, the connection is
/// detached from the pool and dropped, which ends the session and so releases the lock too).
pub struct AdvisoryGuard {
    conn: Option<Object>,
    name: String,
}

impl AdvisoryGuard {
    /// The lock's name.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Unlocks now and waits for it, rather than in the background on drop.
    pub async fn release(mut self) -> Result<(), PrivateError> {
        let Some(conn) = self.conn.take() else {
            return Ok(());
        };
        let result = unlock(&conn, &self.name).await;
        if result.is_err() {
            drop(Object::take(conn));
        }
        result
    }
}

impl fmt::Debug for AdvisoryGuard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AdvisoryGuard")
            .field("name", &self.name)
            .field("held", &self.conn.is_some())
            .finish()
    }
}

impl Drop for AdvisoryGuard {
    fn drop(&mut self) {
        let Some(conn) = self.conn.take() else {
            return;
        };
        let name = std::mem::take(&mut self.name);
        match tokio::runtime::Handle::try_current() {
            Ok(rt) => {
                rt.spawn(async move {
                    if unlock(&conn, &name).await.is_err() {
                        drop(Object::take(conn));
                    }
                });
            }
            // No runtime to unlock on: closing the session releases its locks.
            Err(_) => drop(Object::take(conn)),
        }
    }
}

async fn unlock(conn: &Object, name: &str) -> Result<(), PrivateError> {
    let st = conn
        .prepare_cached("SELECT pg_advisory_unlock(hashtext($1))")
        .await?;
    let held: bool = col(&conn.query_one(&st, &[&name]).await?, 0)?;
    if !held {
        tracing::warn!(lock = name, "advisory lock was not held at unlock");
    }
    Ok(())
}

impl PrivateStore {
    /// Takes the lock `name` if no one holds it: `Some(guard)` holding it, `None` if it is held
    /// elsewhere.
    pub async fn try_advisory_lock(
        &self,
        name: &str,
    ) -> Result<Option<AdvisoryGuard>, PrivateError> {
        let conn = self.pool.get().await?;
        let st = conn
            .prepare_cached("SELECT pg_try_advisory_lock(hashtext($1))")
            .await?;
        let got: bool = col(&conn.query_one(&st, &[&name]).await?, 0)?;
        Ok(got.then(|| AdvisoryGuard {
            conn: Some(conn),
            name: name.to_owned(),
        }))
    }

    /// Waits for the lock `name`, runs `f`, then unlocks (also when `f` panics, through the
    /// guard's `Drop`).
    pub async fn with_advisory_lock<T, F, Fut>(&self, name: &str, f: F) -> Result<T, PrivateError>
    where
        F: FnOnce() -> Fut + Send,
        Fut: Future<Output = T> + Send,
    {
        let conn = self.pool.get().await?;
        let st = conn
            .prepare_cached("SELECT pg_advisory_lock(hashtext($1))")
            .await?;
        conn.execute(&st, &[&name]).await?;
        let guard = AdvisoryGuard {
            conn: Some(conn),
            name: name.to_owned(),
        };
        let out = f().await;
        if let Err(e) = guard.release().await {
            // The connection is closed instead, which releases the lock; `f`'s result stands.
            tracing::warn!(lock = name, error = %e, "advisory unlock failed; connection closed");
        }
        Ok(out)
    }
}
