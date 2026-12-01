//! Interactive authorisations awaiting the person's decision (FEAT-019, migration
//! `0104_oidc_flow.sql`): the validated request, bound to the fingerprint of the certificate
//! that started it, so only that certificate can finish it, once, before it expires.

use std::str::FromStr;

use sigillr_model::{Fingerprint, UserId};
use sigillr_pg::Row;
use time::OffsetDateTime;

use crate::{PrivateError, col};

const COLUMNS: &str =
    "id, key_fingerprint, user_id, request, needs_otp, created_at, expires_at, used_at";

/// An authorisation transaction.
#[derive(Debug, Clone, PartialEq)]
pub struct AuthTxn {
    /// 128-bit random, base64url.
    pub id: String,
    /// The certificate key that started it.
    pub key_fingerprint: Fingerprint,
    /// The person.
    pub user_id: UserId,
    /// The validated authorisation request, as JSON.
    pub request: serde_json::Value,
    /// Whether the second factor must be entered on the screen.
    pub needs_otp: bool,
    /// When it was made.
    pub created_at: OffsetDateTime,
    /// When it stops being accepted.
    pub expires_at: OffsetDateTime,
    /// When it was decided, if it was.
    pub used_at: Option<OffsetDateTime>,
}

fn from_row(r: &Row) -> Result<AuthTxn, PrivateError> {
    let fp: String = col(r, "key_fingerprint")?;
    let user: String = col(r, "user_id")?;
    Ok(AuthTxn {
        id: col(r, "id")?,
        key_fingerprint: Fingerprint::from_str(&fp)
            .map_err(|e| PrivateError::Corrupt(format!("key_fingerprint {fp:?}: {e}")))?,
        user_id: UserId::from_registry(&user)
            .map_err(|e| PrivateError::Corrupt(format!("user_id {user:?}: {e}")))?,
        request: col(r, "request")?,
        needs_otp: col(r, "needs_otp")?,
        created_at: col(r, "created_at")?,
        expires_at: col(r, "expires_at")?,
        used_at: col(r, "used_at")?,
    })
}

/// The `oidc_auth_txns` table.
#[derive(Debug, Clone, Copy)]
pub struct AuthTxns<'a> {
    pool: &'a sigillr_pg::Pool,
}

impl<'a> AuthTxns<'a> {
    pub(crate) fn new(pool: &'a sigillr_pg::Pool) -> Self {
        AuthTxns { pool }
    }

    /// Stores a new transaction (`used_at` is ignored).
    pub async fn insert(&self, t: &AuthTxn) -> Result<(), PrivateError> {
        let c = self.pool.get().await?;
        let st = c
            .prepare_cached(
                "INSERT INTO oidc_auth_txns (id, key_fingerprint, user_id, request, needs_otp, \
                 created_at, expires_at, used_at) VALUES ($1, $2, $3, $4, $5, $6, $7, NULL)",
            )
            .await?;
        c.execute(
            &st,
            &[
                &t.id,
                &t.key_fingerprint.to_string(),
                &t.user_id.as_str(),
                &t.request,
                &t.needs_otp,
                &t.created_at,
                &t.expires_at,
            ],
        )
        .await?;
        Ok(())
    }

    /// The transaction with this id, used or not.
    pub async fn get(&self, id: &str) -> Result<Option<AuthTxn>, PrivateError> {
        let sql = format!("SELECT {COLUMNS} FROM oidc_auth_txns WHERE id = $1");
        let c = self.pool.get().await?;
        let row = c.query_opt(sql.as_str(), &[&id]).await?;
        row.as_ref().map(from_row).transpose()
    }

    /// Marks the transaction used, only if it was started by `fp`, is unused and has not
    /// expired, and returns it; `None` otherwise (so it is decided at most once).
    pub async fn take(
        &self,
        id: &str,
        fp: &Fingerprint,
        now: OffsetDateTime,
    ) -> Result<Option<AuthTxn>, PrivateError> {
        let sql = format!(
            "UPDATE oidc_auth_txns SET used_at = $3 WHERE id = $1 AND key_fingerprint = $2 \
             AND used_at IS NULL AND expires_at > $3 RETURNING {COLUMNS}"
        );
        let c = self.pool.get().await?;
        let row = c
            .query_opt(sql.as_str(), &[&id, &fp.to_string(), &now])
            .await?;
        row.as_ref().map(from_row).transpose()
    }
}
