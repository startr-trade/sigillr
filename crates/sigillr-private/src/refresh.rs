//! Refresh tokens: single-use, rotated on every refresh, stored only as SHA-256 hashes (R-2).
//!
//! A token is `srt_` followed by 43 base64url characters (256 random bits); the prefix lets
//! secret scanners recognise a leaked one (ADR-0021). A slow hash is not needed: 256 random bits
//! cannot be guessed offline. The plaintext never reaches SQL: lookups bind the hash, and the
//! insert row type [`NewTokenRow`] has no field that could carry it.

use std::fmt;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use secrecy::{ExposeSecret, SecretString};
use sha2::{Digest, Sha256};
use sigillr_pg::{GenericClient, Pool};
use time::{Duration, OffsetDateTime};

use crate::grants::{GRANT_COLUMNS, Grant, GrantId, RevokeReason, end_grants, grant_from_row};
use crate::{PrivateError, col};

/// The prefix every refresh token starts with.
pub const TOKEN_PREFIX: &str = "srt_";

/// A refresh token, as handed to the client once. `Debug` and `Display` are redacted.
pub struct RefreshToken(SecretString);

impl RefreshToken {
    /// A fresh token: `srt_` + base64url-no-pad of 32 bytes from the operating system.
    pub fn generate() -> RefreshToken {
        let mut b = [0u8; 32];
        getrandom::getrandom(&mut b).expect("the operating system gives random bytes");
        let token = format!("{TOKEN_PREFIX}{}", URL_SAFE_NO_PAD.encode(b));
        b.fill(0);
        RefreshToken(SecretString::from(token))
    }

    /// The token itself; only for writing the token response body.
    pub fn expose(&self) -> &str {
        self.0.expose_secret()
    }

    /// The hash stored for it.
    pub fn hash(&self) -> TokenHash {
        TokenHash::of(self.expose())
    }
}

impl fmt::Debug for RefreshToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("srt_…redacted")
    }
}

impl fmt::Display for RefreshToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("srt_…redacted")
    }
}

/// SHA-256 of a token: the only form a token is stored in.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct TokenHash([u8; 32]);

impl TokenHash {
    /// SHA-256 over the token's UTF-8 bytes.
    pub fn of(token: &str) -> TokenHash {
        TokenHash(Sha256::digest(token.as_bytes()).into())
    }

    /// The 32 digest bytes.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Debug for TokenHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "TokenHash(")?;
        for b in &self.0[..4] {
            write!(f, "{b:02x}")?;
        }
        write!(f, "…)")
    }
}

/// The row inserted for a new token: its hash, never the token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewTokenRow {
    /// SHA-256 of the token.
    pub hash: TokenHash,
    /// The grant it belongs to.
    pub grant_id: GrantId,
    /// When it was issued.
    pub issued_at: OffsetDateTime,
}

impl NewTokenRow {
    /// The row for `token`, which is hashed here and not kept.
    pub fn new(token: &RefreshToken, grant_id: GrantId, issued_at: OffsetDateTime) -> NewTokenRow {
        NewTokenRow {
            hash: token.hash(),
            grant_id,
            issued_at,
        }
    }
}

/// The refresh rules FEAT-020 passes in (from FEAT-022's settings).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RefreshPolicy {
    /// A grant not refreshed for this long is revoked as `Idle`.
    pub idle: Duration,
}

/// Why a refresh was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RefreshRefusal {
    /// The grant was revoked.
    Revoked,
    /// The grant reached `expires_at`.
    Expired,
    /// The grant was idle too long; it is now revoked (`Idle`).
    Idle,
}

/// What `rotate` did.
#[derive(Debug)]
pub enum RotateOutcome {
    /// The presented token is now used; here is its successor.
    Rotated {
        /// The new token.
        token: RefreshToken,
        /// The grant, with `last_used_at` moved to now.
        grant: Grant,
    },
    /// The presented token was already used: the grant is now revoked (`TokenReuse`).
    Reused {
        /// The grant, as revoked.
        grant: Grant,
    },
    /// Refused; `Idle` also revoked the grant.
    Refused {
        /// The grant.
        grant: Grant,
        /// Why.
        why: RefreshRefusal,
    },
    /// No such token.
    Unknown,
}

async fn insert_row(conn: &impl GenericClient, row: &NewTokenRow) -> Result<(), PrivateError> {
    let st = conn
        .prepare_cached(
            "INSERT INTO refresh_tokens (hash, grant_id, issued_at) VALUES ($1, $2, $3)",
        )
        .await?;
    let hash: &[u8] = &row.hash.as_bytes()[..];
    conn.execute(&st, &[&hash, &row.grant_id.as_uuid(), &row.issued_at])
        .await?;
    Ok(())
}

/// The refresh tokens table.
#[derive(Debug, Clone, Copy)]
pub struct RefreshTokens<'a> {
    pool: &'a Pool,
}

impl<'a> RefreshTokens<'a> {
    pub(crate) fn new(pool: &'a Pool) -> Self {
        RefreshTokens { pool }
    }

    /// Issues a first token for a live grant. `Conflict` if the grant does not exist or has
    /// ended.
    pub async fn issue(
        &self,
        grant: GrantId,
        now: OffsetDateTime,
    ) -> Result<RefreshToken, PrivateError> {
        let mut c = self.pool.get().await?;
        let tx = c.transaction().await?;
        let sql = format!("SELECT {GRANT_COLUMNS} FROM grants WHERE id = $1 FOR SHARE");
        let row = tx
            .query(sql.as_str(), &[&grant.as_uuid()])
            .await?
            .into_iter()
            .next();
        let g = match row.as_ref().map(grant_from_row).transpose()? {
            Some(g) if g.is_live(now) => g,
            Some(_) => return Err(PrivateError::Conflict(format!("grant {grant} has ended"))),
            None => return Err(PrivateError::Conflict(format!("no grant {grant}"))),
        };
        let token = RefreshToken::generate();
        insert_row(&tx, &NewTokenRow::new(&token, g.id, now)).await?;
        tx.commit().await?;
        tracing::info!(grant_id = %g.id, "refresh token issued");
        Ok(token)
    }

    /// The grant the presented token belongs to, read only: no lock, no change. Lets FEAT-020
    /// re-check the registry and the CA before `rotate`.
    pub async fn grant_of(&self, presented: &str) -> Result<Option<Grant>, PrivateError> {
        let hash = TokenHash::of(presented);
        let sql = format!(
            "SELECT {GRANT_COLUMNS} FROM refresh_tokens t JOIN grants g ON g.id = t.grant_id \
             WHERE t.hash = $1"
        );
        let c = self.pool.get().await?;
        let hash: &[u8] = &hash.as_bytes()[..];
        let row = c.query(sql.as_str(), &[&hash]).await?.into_iter().next();
        row.as_ref().map(grant_from_row).transpose()
    }

    /// Rotates the presented token in one transaction: reuse revokes the grant, an ended or
    /// idle grant is refused, otherwise the token is marked used and a successor is issued.
    pub async fn rotate(
        &self,
        presented: &str,
        policy: &RefreshPolicy,
        now: OffsetDateTime,
    ) -> Result<RotateOutcome, PrivateError> {
        let hash = TokenHash::of(presented);
        let mut c = self.pool.get().await?;
        let tx = c.transaction().await?;
        let hash_bytes: &[u8] = &hash.as_bytes()[..];
        // DEF-034: lock the grant's row before the token's, as every revoke does (`end_grants`
        // updates the grant, then deletes its tokens), so a rotation and a revoke never wait on
        // each other. 1. the token's grant, unlocked; 2. that grant, locked; 3. both, locked.
        let st = tx
            .prepare_cached("SELECT grant_id FROM refresh_tokens WHERE hash = $1")
            .await?;
        let Some(row) = tx.query(&st, &[&hash_bytes]).await?.into_iter().next() else {
            return Ok(RotateOutcome::Unknown);
        };
        let grant_id: uuid::Uuid = col(&row, "grant_id")?;
        let st = tx
            .prepare_cached("SELECT 1 FROM grants WHERE id = $1 FOR UPDATE")
            .await?;
        tx.query(&st, &[&grant_id]).await?;
        let sql = format!(
            "SELECT t.used_at AS token_used_at, {GRANT_COLUMNS} FROM refresh_tokens t \
             JOIN grants g ON g.id = t.grant_id WHERE t.hash = $1 FOR UPDATE OF t, g"
        );
        // A revoke that committed while step 2 waited has deleted the token: `Unknown`.
        let Some(row) = tx
            .query(sql.as_str(), &[&hash_bytes])
            .await?
            .into_iter()
            .next()
        else {
            return Ok(RotateOutcome::Unknown);
        };
        let used_at: Option<OffsetDateTime> = col(&row, "token_used_at")?;
        let grant = grant_from_row(&row)?;

        if used_at.is_some() {
            let ended = end_grants(&tx, &[grant.id], RevokeReason::TokenReuse, now).await?;
            tx.commit().await?;
            tracing::warn!(grant_id = %grant.id, "refresh token reused; grant revoked");
            let grant = ended.into_iter().next().unwrap_or(grant);
            return Ok(RotateOutcome::Reused { grant });
        }
        if grant.revoked.is_some() {
            return Ok(RotateOutcome::Refused {
                grant,
                why: RefreshRefusal::Revoked,
            });
        }
        if now >= grant.expires_at {
            return Ok(RotateOutcome::Refused {
                grant,
                why: RefreshRefusal::Expired,
            });
        }
        if now - grant.last_used_at >= policy.idle {
            let ended = end_grants(&tx, &[grant.id], RevokeReason::Idle, now).await?;
            tx.commit().await?;
            let grant = ended.into_iter().next().unwrap_or(grant);
            return Ok(RotateOutcome::Refused {
                grant,
                why: RefreshRefusal::Idle,
            });
        }

        let token = RefreshToken::generate();
        let next = NewTokenRow::new(&token, grant.id, now);
        let st = tx
            .prepare_cached(
                "UPDATE refresh_tokens SET used_at = $2, replaced_by = $3 WHERE hash = $1",
            )
            .await?;
        let next_hash: &[u8] = &next.hash.as_bytes()[..];
        tx.execute(&st, &[&hash_bytes, &now, &next_hash]).await?;
        insert_row(&tx, &next).await?;
        let sql =
            format!("UPDATE grants SET last_used_at = $2 WHERE id = $1 RETURNING {GRANT_COLUMNS}");
        let row = tx
            .query_one(sql.as_str(), &[&grant.id.as_uuid(), &now])
            .await?;
        let grant = grant_from_row(&row)?;
        tx.commit().await?;
        tracing::info!(grant_id = %grant.id, "refresh token rotated");
        Ok(RotateOutcome::Rotated { token, grant })
    }
}
