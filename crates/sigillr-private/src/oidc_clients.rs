//! The OIDC clients registered through Dynamic Client Registration (FEAT-018, migration
//! `0103_oidc_keys_clients.sql`). Operator clients live in the clients file, not here.
//!
//! The metadata is stored as `sigillr-oidc::clients::validate` left it: only the members it
//! knows, never a secret. A client is disabled by setting `disabled_at` (RFC 7592 management is
//! not offered).

use sigillr_pg::Row;
use time::OffsetDateTime;

use crate::{PrivateError, col};

const CLIENT_COLUMNS: &str =
    "client_id, client_type, metadata, initial_token_id, registered_at, disabled_at";

/// One registered client as stored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OidcClientRow {
    /// `dcr_` followed by 16 random bytes in base32.
    pub client_id: String,
    /// `confidential` or `public`.
    pub client_type: String,
    /// The validated RFC 7591 metadata.
    pub metadata: serde_json::Value,
    /// The first 8 hex digits of the initial access token's hash, for audit.
    pub initial_token_id: String,
    /// When it was registered.
    pub registered_at: OffsetDateTime,
    /// When the operator disabled it, if they did.
    pub disabled_at: Option<OffsetDateTime>,
}

/// The `oidc_clients` table.
#[derive(Debug, Clone, Copy)]
pub struct OidcClients<'a> {
    pool: &'a sigillr_pg::Pool,
}

impl<'a> OidcClients<'a> {
    pub(crate) fn new(pool: &'a sigillr_pg::Pool) -> Self {
        OidcClients { pool }
    }

    /// Writes a new client. A `client_id` already present is [`PrivateError::Conflict`].
    pub async fn insert(&self, c: &OidcClientRow) -> Result<(), PrivateError> {
        let conn = self.pool.get().await?;
        let st = conn
            .prepare_cached(
                "INSERT INTO oidc_clients (client_id, client_type, metadata, initial_token_id, \
                 registered_at, disabled_at) VALUES ($1, $2, $3, $4, $5, $6)",
            )
            .await?;
        conn.execute(
            &st,
            &[
                &c.client_id,
                &c.client_type,
                &c.metadata,
                &c.initial_token_id,
                &c.registered_at,
                &c.disabled_at,
            ],
        )
        .await?;
        Ok(())
    }

    /// The client with this id, disabled or not.
    pub async fn get(&self, client_id: &str) -> Result<Option<OidcClientRow>, PrivateError> {
        let sql = format!("SELECT {CLIENT_COLUMNS} FROM oidc_clients WHERE client_id = $1");
        let conn = self.pool.get().await?;
        let row = conn.query_opt(sql.as_str(), &[&client_id]).await?;
        row.as_ref().map(client_from_row).transpose()
    }
}

fn client_from_row(r: &Row) -> Result<OidcClientRow, PrivateError> {
    Ok(OidcClientRow {
        client_id: col(r, "client_id")?,
        client_type: col(r, "client_type")?,
        metadata: col(r, "metadata")?,
        initial_token_id: col(r, "initial_token_id")?,
        registered_at: col(r, "registered_at")?,
        disabled_at: col(r, "disabled_at")?,
    })
}
