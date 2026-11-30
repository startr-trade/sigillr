//! The access tokens issued (FEAT-019, migration `0104_oidc_flow.sql`): one row per `jti`,
//! under the grant it was issued from (and deleted with it). The token itself is never stored;
//! it is a signed JWT the resource server verifies. FEAT-027 and FEAT-029 add `revoked_at`.

use sigillr_pg::{GenericClient, Row};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::grants::GrantId;
use crate::{PrivateError, col};

/// An access token to record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewAccessToken {
    /// Its `jti` (128-bit random).
    pub jti: String,
    /// The client it was issued to.
    pub client_id: String,
    /// The signing key's id.
    pub kid: String,
    /// When it was issued.
    pub issued_at: OffsetDateTime,
    /// When it expires.
    pub expires_at: OffsetDateTime,
}

/// A recorded access token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccessTokenRow {
    /// What was recorded.
    pub token: NewAccessToken,
    /// The grant it was issued from.
    pub grant_id: GrantId,
    /// Whether that grant is revoked.
    pub grant_revoked: bool,
    /// Whether the token itself is revoked (on its own by its client, FEAT-029, or with its
    /// grant, FEAT-027).
    pub token_revoked: bool,
}

/// Inserts the row in the caller's transaction.
pub(crate) async fn insert(
    tx: &impl GenericClient,
    grant: GrantId,
    t: &NewAccessToken,
) -> Result<(), PrivateError> {
    let st = tx
        .prepare_cached(
            "INSERT INTO access_tokens (jti, grant_id, client_id, kid, issued_at, expires_at) \
             VALUES ($1, $2, $3, $4, $5, $6)",
        )
        .await?;
    tx.execute(
        &st,
        &[
            &t.jti,
            &grant.as_uuid(),
            &t.client_id,
            &t.kid,
            &t.issued_at,
            &t.expires_at,
        ],
    )
    .await?;
    Ok(())
}

/// The `access_tokens` table.
#[derive(Debug, Clone, Copy)]
pub struct AccessTokens<'a> {
    pool: &'a sigillr_pg::Pool,
}

impl<'a> AccessTokens<'a> {
    pub(crate) fn new(pool: &'a sigillr_pg::Pool) -> Self {
        AccessTokens { pool }
    }

    /// Records an access token issued from `grant` (the refresh grant, FEAT-020).
    pub async fn insert(&self, grant: GrantId, t: &NewAccessToken) -> Result<(), PrivateError> {
        let conn = self.pool.get().await?;
        insert(&conn, grant, t).await
    }

    /// The row of `jti`, with whether its grant is revoked; `None` if there is none (never
    /// issued, or gone with its grant).
    pub async fn get(&self, jti: &str) -> Result<Option<AccessTokenRow>, PrivateError> {
        let conn = self.pool.get().await?;
        let st = conn
            .prepare_cached(
                "SELECT a.jti, a.grant_id, a.client_id, a.kid, a.issued_at, a.expires_at, \
                 (g.revoked_at IS NOT NULL) AS grant_revoked, \
                 (a.revoked_at IS NOT NULL) AS token_revoked \
                 FROM access_tokens a JOIN grants g ON g.id = a.grant_id WHERE a.jti = $1",
            )
            .await?;
        let row = conn.query_opt(&st, &[&jti]).await?;
        row.as_ref().map(from_row).transpose()
    }
}

fn from_row(r: &Row) -> Result<AccessTokenRow, PrivateError> {
    let grant: Uuid = col(r, "grant_id")?;
    Ok(AccessTokenRow {
        token: NewAccessToken {
            jti: col(r, "jti")?,
            client_id: col(r, "client_id")?,
            kid: col(r, "kid")?,
            issued_at: col(r, "issued_at")?,
            expires_at: col(r, "expires_at")?,
        },
        grant_id: GrantId::from(grant),
        grant_revoked: col(r, "grant_revoked")?,
        token_revoked: col(r, "token_revoked")?,
    })
}
