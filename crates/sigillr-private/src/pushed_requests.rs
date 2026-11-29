//! Pushed authorisation requests (FTR-009, RFC 9126, migration `0109_pushed_requests.sql`): the
//! parameters a client pushed, kept under the SHA-256 of the reference it was given, until the
//! browser brings that reference to the authorisation endpoint once, before it expires. A row
//! names no person: nobody is logged in when a request is pushed.

use sqlx::postgres::PgRow;
use sqlx::{PgPool, Row};
use time::OffsetDateTime;

use crate::PrivateError;

const COLUMNS: &str = "ref_hash, client_id, params, created_at, expires_at, used_at";

/// A pushed authorisation request.
#[derive(Debug, Clone, PartialEq)]
pub struct PushedRequest {
    /// SHA-256 of the reference value (the part after the URN prefix), never the value.
    pub ref_hash: [u8; 32],
    /// The client that pushed it; only that client may use it.
    pub client_id: String,
    /// The pushed parameters: a JSON object, string to string.
    pub params: serde_json::Value,
    /// When it was pushed.
    pub created_at: OffsetDateTime,
    /// When it stops being accepted.
    pub expires_at: OffsetDateTime,
    /// When it was used, if it was.
    pub used_at: Option<OffsetDateTime>,
}

fn from_row(r: &PgRow) -> Result<PushedRequest, PrivateError> {
    let hash: Vec<u8> = r.try_get("ref_hash")?;
    Ok(PushedRequest {
        ref_hash: hash
            .try_into()
            .map_err(|_| PrivateError::Corrupt("ref_hash is not 32 bytes".into()))?,
        client_id: r.try_get("client_id")?,
        params: r.try_get("params")?,
        created_at: r.try_get("created_at")?,
        expires_at: r.try_get("expires_at")?,
        used_at: r.try_get("used_at")?,
    })
}

/// The `oidc_pushed_requests` table.
#[derive(Debug, Clone, Copy)]
pub struct PushedRequests<'a> {
    pool: &'a PgPool,
}

impl<'a> PushedRequests<'a> {
    pub(crate) fn new(pool: &'a PgPool) -> Self {
        PushedRequests { pool }
    }

    /// Stores a new row (`used_at` is ignored). `Conflict` on a duplicate hash.
    pub async fn insert(&self, r: &PushedRequest) -> Result<(), PrivateError> {
        sqlx::query(
            "INSERT INTO oidc_pushed_requests (ref_hash, client_id, params, created_at, \
             expires_at, used_at) VALUES ($1, $2, $3, $4, $5, NULL)",
        )
        .bind(r.ref_hash.as_slice())
        .bind(&r.client_id)
        .bind(&r.params)
        .bind(r.created_at)
        .bind(r.expires_at)
        .execute(self.pool)
        .await?;
        Ok(())
    }

    /// Marks the row used only if it belongs to `client_id`, is unused and `expires_at > now`,
    /// and returns it; `None` otherwise. Another client's reference is not consumed.
    pub async fn take(
        &self,
        ref_hash: &[u8; 32],
        client_id: &str,
        now: OffsetDateTime,
    ) -> Result<Option<PushedRequest>, PrivateError> {
        let sql = format!(
            "UPDATE oidc_pushed_requests SET used_at = $3 WHERE ref_hash = $1 \
             AND client_id = $2 AND used_at IS NULL AND expires_at > $3 RETURNING {COLUMNS}"
        );
        let row = sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(ref_hash.as_slice())
            .bind(client_id)
            .bind(now)
            .fetch_optional(self.pool)
            .await?;
        row.as_ref().map(from_row).transpose()
    }

    /// How many unused, unexpired rows `client_id` has (the pending cap).
    pub async fn pending_for_client(
        &self,
        client_id: &str,
        now: OffsetDateTime,
    ) -> Result<i64, PrivateError> {
        let n: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM oidc_pushed_requests WHERE client_id = $1 \
             AND used_at IS NULL AND expires_at > $2",
        )
        .bind(client_id)
        .bind(now)
        .fetch_one(self.pool)
        .await?;
        Ok(n)
    }
}
