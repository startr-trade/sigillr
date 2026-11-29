//! Authorisation codes (FEAT-019, migration `0104_oidc_flow.sql`): single use, kept only as the
//! SHA-256 of the code, with everything the code exchange needs.
//!
//! The exchange is one transaction ([`Codes::begin_redeem`]): the row is locked `FOR UPDATE`, so
//! two exchanges of one code are serialised and the second sees `used_at`. Dropping a
//! [`Redemption`] without finishing it rolls back, so the code is not consumed (a signing key
//! that is unavailable leaves the client its retry within the code's lifetime).

use std::str::FromStr;

use sigillr_model::{Fingerprint, UserId};
use sqlx::postgres::PgRow;
use sqlx::{PgPool, Postgres, Row, Transaction};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::grants::{Grant, GrantId, NewGrant, RevokeReason, create_grant, end_grants};
use crate::{PrivateError, access_tokens::NewAccessToken};

const COLUMNS: &str = "code_hash, client_id, redirect_uri, user_id, scopes, nonce, \
     code_challenge, auth_time, amr, acr, dpop_jkt, resource, login_key_fingerprint, \
     login_cert_not_after, created_at, expires_at, used_at, grant_id";

/// A code to store.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewCode {
    /// SHA-256 of the code.
    pub code_hash: [u8; 32],
    /// The client it was issued to.
    pub client_id: String,
    /// The redirect URI it was issued for, exactly as the request sent it.
    pub redirect_uri: String,
    /// The person.
    pub user_id: UserId,
    /// The scopes granted.
    pub scopes: Vec<String>,
    /// The request's `nonce`.
    pub nonce: Option<String>,
    /// The PKCE S256 challenge.
    pub code_challenge: String,
    /// When the person authenticated.
    pub auth_time: OffsetDateTime,
    /// The authentication methods (`mtls`, `otp`).
    pub amr: Vec<String>,
    /// The authentication context class.
    pub acr: String,
    /// The DPoP key the authorisation request was bound to (`dpop_jkt`), if any.
    pub dpop_jkt: Option<String>,
    /// The requested resource (RFC 8707), if any.
    pub resource: Option<String>,
    /// The fingerprint of the certificate key that logged in.
    pub login_key: Fingerprint,
    /// That certificate's `notAfter` (bounds the grant).
    pub login_cert_not_after: OffsetDateTime,
    /// When it was issued.
    pub created_at: OffsetDateTime,
    /// `created_at` + the code lifetime.
    pub expires_at: OffsetDateTime,
}

/// A stored code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CodeRow {
    /// What was stored.
    pub code: NewCode,
    /// When it was exchanged, if it was.
    pub used_at: Option<OffsetDateTime>,
    /// The grant its exchange created.
    pub grant_id: Option<GrantId>,
}

fn code_from_row(r: &PgRow) -> Result<CodeRow, PrivateError> {
    let hash: Vec<u8> = r.try_get("code_hash")?;
    let user: String = r.try_get("user_id")?;
    let key: String = r.try_get("login_key_fingerprint")?;
    let grant: Option<Uuid> = r.try_get("grant_id")?;
    Ok(CodeRow {
        code: NewCode {
            code_hash: hash
                .try_into()
                .map_err(|_| PrivateError::Corrupt("code_hash is not 32 bytes".into()))?,
            client_id: r.try_get("client_id")?,
            redirect_uri: r.try_get("redirect_uri")?,
            user_id: UserId::from_registry(&user)
                .map_err(|e| PrivateError::Corrupt(format!("user_id {user:?}: {e}")))?,
            scopes: r.try_get("scopes")?,
            nonce: r.try_get("nonce")?,
            code_challenge: r.try_get("code_challenge")?,
            auth_time: r.try_get("auth_time")?,
            amr: r.try_get("amr")?,
            acr: r.try_get("acr")?,
            dpop_jkt: r.try_get("dpop_jkt")?,
            resource: r.try_get("resource")?,
            login_key: Fingerprint::from_str(&key)
                .map_err(|e| PrivateError::Corrupt(format!("login_key {key:?}: {e}")))?,
            login_cert_not_after: r.try_get("login_cert_not_after")?,
            created_at: r.try_get("created_at")?,
            expires_at: r.try_get("expires_at")?,
        },
        used_at: r.try_get("used_at")?,
        grant_id: grant.map(GrantId::from),
    })
}

/// The `oidc_codes` table.
#[derive(Debug, Clone, Copy)]
pub struct Codes<'a> {
    pool: &'a PgPool,
}

impl<'a> Codes<'a> {
    pub(crate) fn new(pool: &'a PgPool) -> Self {
        Codes { pool }
    }

    /// Stores a new code.
    pub async fn insert(&self, c: &NewCode) -> Result<(), PrivateError> {
        let sql = format!(
            "INSERT INTO oidc_codes ({COLUMNS}) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, \
             $10, $11, $12, $13, $14, $15, $16, NULL, NULL)"
        );
        sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(c.code_hash.as_slice())
            .bind(&c.client_id)
            .bind(&c.redirect_uri)
            .bind(c.user_id.as_str())
            .bind(&c.scopes)
            .bind(&c.nonce)
            .bind(&c.code_challenge)
            .bind(c.auth_time)
            .bind(&c.amr)
            .bind(&c.acr)
            .bind(&c.dpop_jkt)
            .bind(&c.resource)
            .bind(c.login_key.to_string())
            .bind(c.login_cert_not_after)
            .bind(c.created_at)
            .bind(c.expires_at)
            .execute(self.pool)
            .await?;
        Ok(())
    }

    /// The code with this hash, if stored.
    pub async fn get(&self, code_hash: &[u8; 32]) -> Result<Option<CodeRow>, PrivateError> {
        let sql = format!("SELECT {COLUMNS} FROM oidc_codes WHERE code_hash = $1");
        let row = sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(code_hash.as_slice())
            .fetch_optional(self.pool)
            .await?;
        row.as_ref().map(code_from_row).transpose()
    }

    /// How many codes are stored for `user` (tests: a refused login writes none).
    pub async fn count_for_user(&self, user: &UserId) -> Result<i64, PrivateError> {
        Ok(
            sqlx::query_scalar("SELECT count(*) FROM oidc_codes WHERE user_id = $1")
                .bind(user.as_str())
                .fetch_one(self.pool)
                .await?,
        )
    }

    /// Opens the exchange of the code with this hash: a transaction holding its row locked.
    /// `None` (and nothing held) when no such code is stored.
    pub async fn begin_redeem(
        &self,
        code_hash: &[u8; 32],
    ) -> Result<Option<Redemption>, PrivateError> {
        let mut tx = self.pool.begin().await?;
        let sql = format!("SELECT {COLUMNS} FROM oidc_codes WHERE code_hash = $1 FOR UPDATE");
        let row = sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(code_hash.as_slice())
            .fetch_optional(&mut *tx)
            .await?;
        match row {
            None => Ok(None),
            Some(r) => Ok(Some(Redemption {
                row: code_from_row(&r)?,
                tx,
            })),
        }
    }
}

/// A code exchange in progress: its row, locked. Dropped unfinished, it rolls back.
pub struct Redemption {
    row: CodeRow,
    tx: Transaction<'static, Postgres>,
}

impl std::fmt::Debug for Redemption {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Redemption")
            .field("client_id", &self.row.code.client_id)
            .finish_non_exhaustive()
    }
}

impl Redemption {
    /// The locked row.
    pub fn row(&self) -> &CodeRow {
        &self.row
    }

    /// The code was already used: revokes the grant its first exchange created
    /// ([`RevokeReason::TokenReuse`], which deletes its refresh tokens too) and commits. Returns
    /// that grant if it was still live.
    pub async fn refuse_reuse(
        mut self,
        now: OffsetDateTime,
    ) -> Result<Option<Grant>, PrivateError> {
        let ended = match self.row.grant_id {
            Some(id) => end_grants(&mut self.tx, &[id], RevokeReason::TokenReuse, now).await?,
            None => Vec::new(),
        };
        self.tx.commit().await?;
        Ok(ended.into_iter().next())
    }

    /// Finishes the exchange: sets `used_at`, creates the grant (superseding any live grant of
    /// this user and client, Q-8), stores its id on the code row, inserts the access token's
    /// row under that grant, and commits.
    pub async fn complete(
        mut self,
        grant: NewGrant,
        access_token: &NewAccessToken,
        now: OffsetDateTime,
    ) -> Result<Grant, PrivateError> {
        let g = create_grant(&mut self.tx, grant, now).await?;
        sqlx::query("UPDATE oidc_codes SET used_at = $2, grant_id = $3 WHERE code_hash = $1")
            .bind(self.row.code.code_hash.as_slice())
            .bind(now)
            .bind(g.id.as_uuid())
            .execute(&mut *self.tx)
            .await?;
        crate::access_tokens::insert(&mut self.tx, g.id, access_token).await?;
        self.tx.commit().await?;
        tracing::info!(grant_id = %g.id, client_id = %g.client_id, "code exchanged");
        Ok(g)
    }

    /// Ends the exchange without changing anything.
    pub async fn abandon(self) -> Result<(), PrivateError> {
        self.tx.rollback().await?;
        Ok(())
    }
}
