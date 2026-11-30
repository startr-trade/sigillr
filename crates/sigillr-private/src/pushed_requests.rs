//! Pushed authorisation requests (FTR-009, RFC 9126, migration `0109_pushed_requests.sql`): the
//! parameters a client pushed, kept under the SHA-256 of the reference it was given, until the
//! browser brings that reference to the authorisation endpoint once, before it expires. A row
//! names no person: nobody is logged in when a request is pushed.

use sigillr_pg::Row;
use time::OffsetDateTime;

use crate::{PrivateError, col};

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

fn from_row(r: &Row) -> Result<PushedRequest, PrivateError> {
    let hash: Vec<u8> = col(r, "ref_hash")?;
    Ok(PushedRequest {
        ref_hash: hash
            .try_into()
            .map_err(|_| PrivateError::Corrupt("ref_hash is not 32 bytes".into()))?,
        client_id: col(r, "client_id")?,
        params: col(r, "params")?,
        created_at: col(r, "created_at")?,
        expires_at: col(r, "expires_at")?,
        used_at: col(r, "used_at")?,
    })
}

/// The `oidc_pushed_requests` table.
#[derive(Debug, Clone, Copy)]
pub struct PushedRequests<'a> {
    pool: &'a sigillr_pg::Pool,
}

impl<'a> PushedRequests<'a> {
    pub(crate) fn new(pool: &'a sigillr_pg::Pool) -> Self {
        PushedRequests { pool }
    }

    /// Stores a new row (`used_at` is ignored). `Conflict` on a duplicate hash.
    pub async fn insert(&self, r: &PushedRequest) -> Result<(), PrivateError> {
        let conn = self.pool.get().await?;
        let st = conn
            .prepare_cached(
                "INSERT INTO oidc_pushed_requests (ref_hash, client_id, params, created_at, \
                 expires_at, used_at) VALUES ($1, $2, $3, $4, $5, NULL)",
            )
            .await?;
        conn.execute(
            &st,
            &[
                &r.ref_hash.as_slice(),
                &r.client_id,
                &r.params,
                &r.created_at,
                &r.expires_at,
            ],
        )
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
        let conn = self.pool.get().await?;
        let row = conn
            .query_opt(sql.as_str(), &[&ref_hash.as_slice(), &client_id, &now])
            .await?;
        row.as_ref().map(from_row).transpose()
    }

    /// How many unused, unexpired rows `client_id` has (the pending cap).
    pub async fn pending_for_client(
        &self,
        client_id: &str,
        now: OffsetDateTime,
    ) -> Result<i64, PrivateError> {
        let conn = self.pool.get().await?;
        let st = conn
            .prepare_cached(
                "SELECT count(*) FROM oidc_pushed_requests WHERE client_id = $1 \
                 AND used_at IS NULL AND expires_at > $2",
            )
            .await?;
        let row = conn.query_one(&st, &[&client_id, &now]).await?;
        let n: i64 = col(&row, 0)?;
        Ok(n)
    }
}
