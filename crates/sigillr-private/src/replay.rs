//! Single-use proof ids (FEAT-019, migration `0104_oidc_flow.sql`): a DPoP proof's `jti` per
//! key, and a client assertion's `jti` per client. Kept in the private store so a replay is
//! caught across replicas.

use time::OffsetDateTime;

use crate::PrivateError;

/// What a recorded id belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplayKind {
    /// A DPoP proof; the key is its `jkt`.
    Dpop,
    /// A client assertion (RFC 7523); the key is the `client_id`.
    Assertion,
}

impl ReplayKind {
    /// The value stored in `kind`.
    pub fn as_str(self) -> &'static str {
        match self {
            ReplayKind::Dpop => "dpop",
            ReplayKind::Assertion => "assertion",
        }
    }
}

/// The `oauth_replay` table.
#[derive(Debug, Clone, Copy)]
pub struct Replay<'a> {
    pool: &'a sigillr_pg::Pool,
}

impl<'a> Replay<'a> {
    pub(crate) fn new(pool: &'a sigillr_pg::Pool) -> Self {
        Replay { pool }
    }

    /// Records `(kind, key, jti)` until `expires_at`. `true` the first time; `false` when it is
    /// already recorded and not yet expired (a replay). An expired entry is replaced.
    pub async fn first_use(
        &self,
        kind: ReplayKind,
        key: &str,
        jti: &str,
        expires_at: OffsetDateTime,
        now: OffsetDateTime,
    ) -> Result<bool, PrivateError> {
        let c = self.pool.get().await?;
        let st = c
            .prepare_cached(
                "INSERT INTO oauth_replay (kind, key, jti, expires_at) VALUES ($1, $2, $3, $4) \
                 ON CONFLICT (kind, key, jti) DO UPDATE SET expires_at = EXCLUDED.expires_at \
                 WHERE oauth_replay.expires_at <= $5",
            )
            .await?;
        let n = c
            .execute(&st, &[&kind.as_str(), &key, &jti, &expires_at, &now])
            .await?;
        Ok(n == 1)
    }
}
