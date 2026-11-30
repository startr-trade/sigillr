//! The OIDC provider's signing keys (FEAT-018, migration `0103_oidc_keys_clients.sql`).
//!
//! One row per key. The private half is stored only sealed (`private_sealed`, opened by the
//! provider's sealer with purpose `SigningKey` and context `kid`) and is set to `NULL` when the
//! key retires; the row stays for audit. Which key signs and which keys are published is decided
//! by `sigillr-oidc::keys` from these rows.

use sigillr_pg::{Pool, Row};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::{GrantId, PrivateError, col};

const KEY_COLUMNS: &str = "kid, alg, public_jwk, private_sealed, seal_scheme, created_at, \
     publish_at, sign_from, sign_until, retire_at, compromised_at";

/// One signing key as stored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SigningKeyRow {
    /// The RFC 7638 thumbprint of the public key, base64url.
    pub kid: String,
    /// `ES256` or `RS256`.
    pub alg: String,
    /// The public JWK, as served in JWKS.
    pub public_jwk: serde_json::Value,
    /// The sealed PKCS#8 private key; `None` once the key has retired.
    pub private_sealed: Option<Vec<u8>>,
    /// The sealer's scheme for `private_sealed`.
    pub seal_scheme: Option<String>,
    /// When the row was written.
    pub created_at: OffsetDateTime,
    /// In JWKS from here.
    pub publish_at: OffsetDateTime,
    /// Signs from here.
    pub sign_from: OffsetDateTime,
    /// Signs until here (exclusive).
    pub sign_until: OffsetDateTime,
    /// Leaves JWKS here; the private half is erased from here.
    pub retire_at: OffsetDateTime,
    /// When the key was marked compromised; it is then never published or used again.
    pub compromised_at: Option<OffsetDateTime>,
}

/// The `oidc_signing_keys` table.
#[derive(Debug, Clone, Copy)]
pub struct SigningKeyStore<'a> {
    pool: &'a Pool,
}

impl<'a> SigningKeyStore<'a> {
    pub(crate) fn new(pool: &'a Pool) -> Self {
        SigningKeyStore { pool }
    }

    /// Writes a new key. A `kid` already present is an error.
    pub async fn insert(&self, k: &SigningKeyRow) -> Result<(), PrivateError> {
        let c = self.pool.get().await?;
        let st = c
            .prepare_cached(
                "INSERT INTO oidc_signing_keys (kid, alg, public_jwk, private_sealed, seal_scheme, \
                 created_at, publish_at, sign_from, sign_until, retire_at, compromised_at) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)",
            )
            .await?;
        let private_sealed: Option<&[u8]> = k.private_sealed.as_deref();
        let seal_scheme: Option<&str> = k.seal_scheme.as_deref();
        c.execute(
            &st,
            &[
                &k.kid,
                &k.alg,
                &k.public_jwk,
                &private_sealed,
                &seal_scheme,
                &k.created_at,
                &k.publish_at,
                &k.sign_from,
                &k.sign_until,
                &k.retire_at,
                &k.compromised_at,
            ],
        )
        .await?;
        Ok(())
    }

    /// Every key, retired and compromised ones included, oldest `sign_from` first.
    pub async fn list(&self) -> Result<Vec<SigningKeyRow>, PrivateError> {
        let sql = format!("SELECT {KEY_COLUMNS} FROM oidc_signing_keys ORDER BY sign_from, kid");
        let c = self.pool.get().await?;
        let rows = c.query(sql.as_str(), &[]).await?;
        rows.iter().map(key_from_row).collect()
    }

    /// The key with this `kid`.
    pub async fn get(&self, kid: &str) -> Result<Option<SigningKeyRow>, PrivateError> {
        let sql = format!("SELECT {KEY_COLUMNS} FROM oidc_signing_keys WHERE kid = $1");
        let c = self.pool.get().await?;
        let row = c.query_opt(sql.as_str(), &[&kid]).await?;
        row.as_ref().map(key_from_row).transpose()
    }

    /// Erases the private half of every key with `retire_at <= now` that still has one, and
    /// returns their kids.
    pub async fn erase_retired(&self, now: OffsetDateTime) -> Result<Vec<String>, PrivateError> {
        let c = self.pool.get().await?;
        let st = c
            .prepare_cached(
                "UPDATE oidc_signing_keys SET private_sealed = NULL, seal_scheme = NULL \
                 WHERE retire_at <= $1 AND private_sealed IS NOT NULL RETURNING kid",
            )
            .await?;
        c.query(&st, &[&now])
            .await?
            .iter()
            .map(|r| col(r, 0))
            .collect()
    }

    /// Sets `compromised_at` (kept if already set) and, in the same statement, erases the sealed
    /// private half; the public half, the `kid` and the row stay. Returns the key; `None` if no
    /// key has this `kid`.
    pub async fn mark_compromised(
        &self,
        kid: &str,
        now: OffsetDateTime,
    ) -> Result<Option<SigningKeyRow>, PrivateError> {
        let sql = format!(
            "UPDATE oidc_signing_keys SET compromised_at = COALESCE(compromised_at, $2), \
             private_sealed = NULL, seal_scheme = NULL \
             WHERE kid = $1 RETURNING {KEY_COLUMNS}"
        );
        let c = self.pool.get().await?;
        let row = c.query_opt(sql.as_str(), &[&kid, &now]).await?;
        row.as_ref().map(key_from_row).transpose()
    }

    /// The live grants that may hold tokens signed while a key signed from `sign_from` until
    /// `sign_until`: `last_used_at >= sign_from` and `consented_at < sign_until`.
    pub async fn live_grants_signed_during(
        &self,
        sign_from: OffsetDateTime,
        sign_until: OffsetDateTime,
        now: OffsetDateTime,
    ) -> Result<Vec<GrantId>, PrivateError> {
        let c = self.pool.get().await?;
        let st = c
            .prepare_cached(
                "SELECT id FROM grants WHERE revoked_at IS NULL AND expires_at > $3 \
                 AND last_used_at >= $1 AND consented_at < $2 ORDER BY id",
            )
            .await?;
        let ids: Vec<Uuid> = c
            .query(&st, &[&sign_from, &sign_until, &now])
            .await?
            .iter()
            .map(|r| col(r, 0))
            .collect::<Result<_, _>>()?;
        Ok(ids.into_iter().map(GrantId::from).collect())
    }
}

fn key_from_row(row: &Row) -> Result<SigningKeyRow, PrivateError> {
    Ok(SigningKeyRow {
        kid: col(row, "kid")?,
        alg: col(row, "alg")?,
        public_jwk: col(row, "public_jwk")?,
        private_sealed: col(row, "private_sealed")?,
        seal_scheme: col(row, "seal_scheme")?,
        created_at: col(row, "created_at")?,
        publish_at: col(row, "publish_at")?,
        sign_from: col(row, "sign_from")?,
        sign_until: col(row, "sign_until")?,
        retire_at: col(row, "retire_at")?,
        compromised_at: col(row, "compromised_at")?,
    })
}
