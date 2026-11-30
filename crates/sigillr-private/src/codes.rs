//! Authorisation codes (FEAT-019, migration `0104_oidc_flow.sql`): single use, kept only as the
//! SHA-256 of the code, with everything the code exchange needs.
//!
//! The exchange is one transaction ([`Codes::begin_redeem`]): the row is locked `FOR UPDATE`, so
//! two exchanges of one code are serialised and the second sees `used_at`. Dropping a
//! [`Redemption`] without finishing it rolls back, so the code is not consumed (a signing key
//! that is unavailable leaves the client its retry within the code's lifetime).

use std::str::FromStr;

use sigillr_model::{Fingerprint, UserId};
use sigillr_pg::{Object, Row};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::grants::{Grant, GrantId, NewGrant, RevokeReason, create_grant, end_grants};
use crate::{PrivateError, access_tokens::NewAccessToken, col};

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

fn code_from_row(r: &Row) -> Result<CodeRow, PrivateError> {
    let hash: Vec<u8> = col(r, "code_hash")?;
    let user: String = col(r, "user_id")?;
    let key: String = col(r, "login_key_fingerprint")?;
    let grant: Option<Uuid> = col(r, "grant_id")?;
    Ok(CodeRow {
        code: NewCode {
            code_hash: hash
                .try_into()
                .map_err(|_| PrivateError::Corrupt("code_hash is not 32 bytes".into()))?,
            client_id: col(r, "client_id")?,
            redirect_uri: col(r, "redirect_uri")?,
            user_id: UserId::from_registry(&user)
                .map_err(|e| PrivateError::Corrupt(format!("user_id {user:?}: {e}")))?,
            scopes: col(r, "scopes")?,
            nonce: col(r, "nonce")?,
            code_challenge: col(r, "code_challenge")?,
            auth_time: col(r, "auth_time")?,
            amr: col(r, "amr")?,
            acr: col(r, "acr")?,
            dpop_jkt: col(r, "dpop_jkt")?,
            resource: col(r, "resource")?,
            login_key: Fingerprint::from_str(&key)
                .map_err(|e| PrivateError::Corrupt(format!("login_key {key:?}: {e}")))?,
            login_cert_not_after: col(r, "login_cert_not_after")?,
            created_at: col(r, "created_at")?,
            expires_at: col(r, "expires_at")?,
        },
        used_at: col(r, "used_at")?,
        grant_id: grant.map(GrantId::from),
    })
}

/// The `oidc_codes` table.
#[derive(Debug, Clone, Copy)]
pub struct Codes<'a> {
    pool: &'a sigillr_pg::Pool,
}

impl<'a> Codes<'a> {
    pub(crate) fn new(pool: &'a sigillr_pg::Pool) -> Self {
        Codes { pool }
    }

    /// Stores a new code.
    pub async fn insert(&self, c: &NewCode) -> Result<(), PrivateError> {
        let sql = format!(
            "INSERT INTO oidc_codes ({COLUMNS}) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, \
             $10, $11, $12, $13, $14, $15, $16, NULL, NULL)"
        );
        let conn = self.pool.get().await?;
        conn.execute(
            sql.as_str(),
            &[
                &c.code_hash.as_slice(),
                &c.client_id,
                &c.redirect_uri,
                &c.user_id.as_str(),
                &c.scopes,
                &c.nonce,
                &c.code_challenge,
                &c.auth_time,
                &c.amr,
                &c.acr,
                &c.dpop_jkt,
                &c.resource,
                &c.login_key.to_string(),
                &c.login_cert_not_after,
                &c.created_at,
                &c.expires_at,
            ],
        )
        .await?;
        Ok(())
    }

    /// The code with this hash, if stored.
    pub async fn get(&self, code_hash: &[u8; 32]) -> Result<Option<CodeRow>, PrivateError> {
        let sql = format!("SELECT {COLUMNS} FROM oidc_codes WHERE code_hash = $1");
        let conn = self.pool.get().await?;
        let row = conn
            .query_opt(sql.as_str(), &[&code_hash.as_slice()])
            .await?;
        row.as_ref().map(code_from_row).transpose()
    }

    /// How many codes are stored for `user` (tests: a refused login writes none).
    pub async fn count_for_user(&self, user: &UserId) -> Result<i64, PrivateError> {
        let conn = self.pool.get().await?;
        let st = conn
            .prepare_cached("SELECT count(*) FROM oidc_codes WHERE user_id = $1")
            .await?;
        let row = conn.query_one(&st, &[&user.as_str()]).await?;
        col(&row, 0)
    }

    /// Opens the exchange of the code with this hash: a transaction holding its row locked.
    /// `None` (and nothing held) when no such code is stored.
    pub async fn begin_redeem(
        &self,
        code_hash: &[u8; 32],
    ) -> Result<Option<Redemption>, PrivateError> {
        // The transaction outlives this call, so it is run by hand on a connection the
        // `Redemption` owns (MNT-004): a deadpool transaction borrows its connection.
        let mut r = Redemption {
            row: None,
            conn: Some(self.pool.get().await?),
        };
        r.conn().batch_execute("BEGIN").await?;
        let sql = format!("SELECT {COLUMNS} FROM oidc_codes WHERE code_hash = $1 FOR UPDATE");
        let row = r
            .conn()
            .query(sql.as_str(), &[&code_hash.as_slice()])
            .await?
            .into_iter()
            .next();
        match row {
            None => {
                r.finish("ROLLBACK").await?;
                Ok(None)
            }
            Some(row) => {
                r.row = Some(code_from_row(&row)?);
                Ok(Some(r))
            }
        }
    }
}

/// A code exchange in progress: its row, locked, in a transaction on a connection of its own.
/// Dropped unfinished, it takes that connection out of the pool and drops it: the session ends,
/// the server rolls back, and no connection inside a transaction goes back to the pool.
pub struct Redemption {
    row: Option<CodeRow>,
    conn: Option<Object>,
}

impl std::fmt::Debug for Redemption {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Redemption")
            .field("client_id", &self.row().code.client_id)
            .finish_non_exhaustive()
    }
}

impl Drop for Redemption {
    fn drop(&mut self) {
        if let Some(conn) = self.conn.take() {
            drop(Object::take(conn));
        }
    }
}

impl Redemption {
    /// The locked row.
    pub fn row(&self) -> &CodeRow {
        self.row.as_ref().expect("a Redemption holds its row")
    }

    fn conn(&self) -> &Object {
        self.conn.as_ref().expect("held until the exchange ends")
    }

    /// Ends the transaction with `sql` (`COMMIT` or `ROLLBACK`); the connection goes back to the
    /// pool only when that succeeded.
    async fn finish(&mut self, sql: &str) -> Result<(), PrivateError> {
        let conn = self.conn.take().expect("held until the exchange ends");
        match conn.batch_execute(sql).await {
            Ok(()) => Ok(()),
            Err(e) => {
                drop(Object::take(conn));
                Err(e.into())
            }
        }
    }

    /// The code was already used: revokes the grant its first exchange created
    /// ([`RevokeReason::TokenReuse`], which deletes its refresh tokens too) and commits. Returns
    /// that grant if it was still live.
    pub async fn refuse_reuse(
        mut self,
        now: OffsetDateTime,
    ) -> Result<Option<Grant>, PrivateError> {
        let ended = match self.row().grant_id {
            Some(id) => end_grants(self.conn(), &[id], RevokeReason::TokenReuse, now).await?,
            None => Vec::new(),
        };
        self.finish("COMMIT").await?;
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
        let g = create_grant(self.conn(), grant, now).await?;
        let st = self
            .conn()
            .prepare_cached(
                "UPDATE oidc_codes SET used_at = $2, grant_id = $3 WHERE code_hash = $1",
            )
            .await?;
        self.conn()
            .execute(
                &st,
                &[&self.row().code.code_hash.as_slice(), &now, &g.id.as_uuid()],
            )
            .await?;
        crate::access_tokens::insert(self.conn(), g.id, access_token).await?;
        self.finish("COMMIT").await?;
        tracing::info!(grant_id = %g.id, client_id = %g.client_id, "code exchanged");
        Ok(g)
    }

    /// Ends the exchange without changing anything.
    pub async fn abandon(mut self) -> Result<(), PrivateError> {
        self.finish("ROLLBACK").await
    }
}
