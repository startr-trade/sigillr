//! sigillr-private: the private store (FEAT-014).
//!
//! Grants (with the consent they carry) and refresh tokens live here, in the PostgreSQL schema
//! `sigillr_private`, and never in the public registry repository (R-1): a public list of grants
//! would show which services each person uses. Refresh tokens are kept only as SHA-256 hashes
//! (R-2).
//!
//! Crate rule: this crate never depends on `sigillr-store`, so no private-store code can reach
//! the registry writer. Later items add their private tables as `NNNN_<name>.sql` migrations and
//! a module here.

use std::str::FromStr;

use secrecy::{ExposeSecret, SecretString};
use sigillr_model::UserId;
use sqlx::PgPool;
use sqlx::migrate::{MigrateError, Migrator};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use time::{Duration, OffsetDateTime};

mod access_tokens;
mod auth_txns;
mod ca_holds;
mod ca_status;
mod codes;
mod grants;
mod key_tickets;
mod lock;
mod logout_outbox;
mod oidc_clients;
mod op_outbox;
mod passkeys;
mod purge;
mod pushed_requests;
mod refresh;
mod registry_head;
mod replay;
mod signing_keys;

pub use access_tokens::{AccessTokenRow, AccessTokens, NewAccessToken};
pub use auth_txns::{AuthTxn, AuthTxns};
pub use codes::{CodeRow, Codes, NewCode, Redemption};
mod revocation_inputs;
mod second_factor;

pub use ca_holds::{CaHold, CaHolds, HoldReason};
pub use ca_status::{CaKeyState, CaStatusTable};
pub use grants::{Grant, GrantId, Grants, NewGrant, RevokeReason};
pub use key_tickets::{
    ClaimOutcome, KeyTicket, KeyTickets, MAX_CLAIM_ATTEMPTS, NewTicket, TicketId, TicketState,
};
pub use lock::AdvisoryGuard;
pub use logout_outbox::{DueLogout, LogoutOutbox};
pub use oidc_clients::{OidcClientRow, OidcClients};
pub use op_outbox::{NewOutboxRow, OpOutbox, OutboxRow};
pub use passkeys::{
    ChallengePurpose, ChallengeRow, PasskeyRow, PasskeySummary, Passkeys,
    short_id as passkey_short_id,
};
pub use pushed_requests::{PushedRequest, PushedRequests};
pub use refresh::{
    NewTokenRow, RefreshPolicy, RefreshRefusal, RefreshToken, RefreshTokens, RotateOutcome,
    TOKEN_PREFIX, TokenHash,
};
pub use registry_head::{HeadEvent, RecordedHead, RegistryHeadStore};
pub use replay::{Replay, ReplayKind};
pub use revocation_inputs::RevocationInputsTable;
pub use second_factor::{
    AttemptLimits, AttemptState, FactorSummary, LiveFactor, PendingEnrolment, PendingRenewal,
    SealedSecret, SecondFactorStore,
};
pub use signing_keys::{SigningKeyRow, SigningKeyStore};

/// The schema every private table lives in.
pub const SCHEMA: &str = "sigillr_private";

/// The default pool size (`SIGILLR_PRIVATE_MAX_CONNECTIONS`): a placeholder; token traffic is
/// light next to lookups.
pub const DEFAULT_MAX_CONNECTIONS: u32 = 5;

/// The default retention of ended grants (`SIGILLR_PRIVATE_KEEP_ENDED_GRANTS`), decided on
/// 2026-11-22 (Q-26).
pub const DEFAULT_KEEP_ENDED_GRANTS: Duration = Duration::days(30);

/// The migrations embedded in the binary; the migration job (`sigillr migrate`) applies them.
static MIGRATOR: Migrator = sqlx::migrate!("./migrations");

/// How to reach the private store.
#[derive(Debug, Clone)]
pub struct PrivateConfig {
    /// The PostgreSQL URL, from the environment or a Secret file (B-045, B-046).
    pub database_url: SecretString,
    /// The pool size.
    pub max_connections: u32,
    /// How long an ended (revoked or expired) grant row is kept before `purge` deletes it.
    pub keep_ended_grants: Duration,
}

impl PrivateConfig {
    /// A configuration for `database_url` with the default pool size and retention.
    pub fn new(database_url: SecretString) -> PrivateConfig {
        PrivateConfig {
            database_url,
            max_connections: DEFAULT_MAX_CONNECTIONS,
            keep_ended_grants: DEFAULT_KEEP_ENDED_GRANTS,
        }
    }
}

/// What can go wrong in the private store.
#[derive(Debug, thiserror::Error)]
pub enum PrivateError {
    /// The database cannot be reached or a statement failed for a reason outside our data.
    #[error("the private store is unavailable: {0}")]
    Unavailable(#[source] sqlx::Error),
    /// Embedded migrations that the database has not applied yet.
    #[error("the private store has pending migrations: {pending:?}")]
    NotMigrated {
        /// The versions not applied.
        pending: Vec<i64>,
    },
    /// The request conflicts with the stored state (a unique key, or a migration that failed or
    /// differs from the one applied).
    #[error("conflict in the private store: {0}")]
    Conflict(String),
    /// A stored value that cannot be read back.
    #[error("corrupt row in the private store: {0}")]
    Corrupt(String),
}

impl From<sqlx::Error> for PrivateError {
    fn from(e: sqlx::Error) -> Self {
        match e {
            sqlx::Error::Database(ref d)
                if d.is_unique_violation() || d.is_foreign_key_violation() =>
            {
                PrivateError::Conflict(d.message().to_owned())
            }
            sqlx::Error::Decode(ref d) => PrivateError::Corrupt(d.to_string()),
            sqlx::Error::ColumnDecode {
                ref index,
                ref source,
            } => PrivateError::Corrupt(format!("column {index}: {source}")),
            other => PrivateError::Unavailable(other),
        }
    }
}

impl From<MigrateError> for PrivateError {
    fn from(e: MigrateError) -> Self {
        match e {
            MigrateError::Execute(e) => PrivateError::Unavailable(e),
            other => PrivateError::Conflict(other.to_string()),
        }
    }
}

/// The private store: a pool on the `sigillr_private` schema. Cheap to clone.
#[derive(Debug, Clone)]
pub struct PrivateStore {
    pool: PgPool,
    keep_ended_grants: Duration,
}

impl PrivateStore {
    /// Connects, creates the schema if it does not exist, and makes every connection use
    /// `search_path = sigillr_private, pg_catalog`.
    pub async fn connect(cfg: PrivateConfig) -> Result<Self, PrivateError> {
        let opts = PgConnectOptions::from_str(cfg.database_url.expose_secret())?
            .options([("search_path", format!("{SCHEMA},pg_catalog"))]);
        let pool = PgPoolOptions::new()
            .max_connections(cfg.max_connections.max(1))
            .connect_with(opts)
            .await?;
        sqlx::query("CREATE SCHEMA IF NOT EXISTS sigillr_private")
            .execute(&pool)
            .await?;
        Ok(PrivateStore {
            pool,
            keep_ended_grants: cfg.keep_ended_grants,
        })
    }

    /// Like [`PrivateStore::connect`] (the same pool settings) but makes no connection until
    /// first use, so the service can start while the private store is unreachable. The schema
    /// is created by [`PrivateStore::migrate`]. Needs a Tokio runtime.
    pub fn connect_lazy(cfg: PrivateConfig) -> Result<Self, PrivateError> {
        let opts = PgConnectOptions::from_str(cfg.database_url.expose_secret())?
            .options([("search_path", format!("{SCHEMA},pg_catalog"))]);
        let pool = PgPoolOptions::new()
            .max_connections(cfg.max_connections.max(1))
            .connect_lazy_with(opts);
        Ok(PrivateStore {
            pool,
            keep_ended_grants: cfg.keep_ended_grants,
        })
    }

    /// Applies every embedded migration not yet applied. The migration job calls it.
    pub async fn migrate(&self) -> Result<(), PrivateError> {
        sqlx::query("CREATE SCHEMA IF NOT EXISTS sigillr_private")
            .execute(&self.pool)
            .await?;
        MIGRATOR.run(&self.pool).await?;
        Ok(())
    }

    /// At service start: `NotMigrated` naming the versions if any embedded migration is not
    /// applied.
    pub async fn check_migrated(&self) -> Result<(), PrivateError> {
        let applied = self.applied_versions().await?;
        let pending: Vec<i64> = MIGRATOR
            .iter()
            .filter(|m| m.migration_type.is_up_migration())
            .map(|m| m.version)
            .filter(|v| !applied.contains(v))
            .collect();
        if pending.is_empty() {
            Ok(())
        } else {
            Err(PrivateError::NotMigrated { pending })
        }
    }

    /// The versions of every embedded migration, in order.
    pub fn migration_versions() -> Vec<i64> {
        MIGRATOR
            .iter()
            .filter(|m| m.migration_type.is_up_migration())
            .map(|m| m.version)
            .collect()
    }

    /// The versions applied successfully, from sqlx's bookkeeping table in our schema.
    async fn applied_versions(&self) -> Result<Vec<i64>, PrivateError> {
        let exists: Option<String> =
            sqlx::query_scalar("SELECT to_regclass('sigillr_private._sqlx_migrations')::text")
                .fetch_one(&self.pool)
                .await?;
        if exists.is_none() {
            return Ok(Vec::new());
        }
        Ok(sqlx::query_scalar(
            "SELECT version FROM _sqlx_migrations WHERE success ORDER BY version",
        )
        .fetch_all(&self.pool)
        .await?)
    }

    /// The grants and their consents.
    pub fn grants(&self) -> Grants<'_> {
        Grants::new(&self.pool)
    }

    /// The back-channel logout outbox (FEAT-028).
    pub fn logout_outbox(&self) -> LogoutOutbox<'_> {
        LogoutOutbox::new(&self.pool)
    }

    /// The last verified registry head and the restores (DEF-008).
    pub fn registry_head(&self) -> RegistryHeadStore<'_> {
        RegistryHeadStore::new(&self.pool)
    }

    /// The OIDC clients registered through Dynamic Client Registration (FEAT-018).
    pub fn oidc_clients(&self) -> OidcClients<'_> {
        OidcClients::new(&self.pool)
    }

    /// The OIDC provider's signing keys (FEAT-018).
    pub fn signing_keys(&self) -> SigningKeyStore<'_> {
        SigningKeyStore::new(&self.pool)
    }

    /// Deletes every row of the user in every private table, in one transaction, and returns
    /// how many it deleted (rows removed by `ON DELETE CASCADE` are not counted). Used when an
    /// identity's disable becomes irrevocable (FEAT-036).
    ///
    /// It finds the tables itself: every table of `sigillr_private` with a `user_id` column,
    /// children first by their foreign keys. A later item adds no line here; it gives its table
    /// a `user_id` column, or `ON DELETE CASCADE` from a table that has one.
    pub async fn delete_user(&self, user_id: &UserId) -> Result<u64, PrivateError> {
        let mut tx = self.pool.begin().await?;
        let tables: Vec<String> = sqlx::query_scalar(
            "SELECT c.table_name::text FROM information_schema.columns c \
             JOIN information_schema.tables t \
               ON t.table_schema = c.table_schema AND t.table_name = c.table_name \
             WHERE c.table_schema = 'sigillr_private' AND c.column_name = 'user_id' \
               AND t.table_type = 'BASE TABLE' ORDER BY 1",
        )
        .fetch_all(&mut *tx)
        .await?;
        // (child, parent): child has a foreign key referencing parent.
        let edges: Vec<(String, String)> = sqlx::query_as(
            "SELECT ch.relname::text, pa.relname::text FROM pg_constraint k \
             JOIN pg_class ch ON ch.oid = k.conrelid \
             JOIN pg_class pa ON pa.oid = k.confrelid \
             JOIN pg_namespace n ON n.oid = ch.relnamespace \
             WHERE k.contype = 'f' AND n.nspname = 'sigillr_private' AND ch.oid <> pa.oid",
        )
        .fetch_all(&mut *tx)
        .await?;
        let mut deleted = 0u64;
        for table in children_first(&tables, &edges)? {
            let sql = format!(
                "DELETE FROM \"{}\" WHERE user_id = $1",
                table.replace('"', "\"\"")
            );
            deleted += sqlx::query(sqlx::AssertSqlSafe(sql))
                .bind(user_id.as_str())
                .execute(&mut *tx)
                .await?
                .rows_affected();
        }
        tx.commit().await?;
        tracing::info!(rows = deleted, "deleted a user's private data");
        Ok(deleted)
    }

    /// The interactive authorisations awaiting a decision (FEAT-019).
    pub fn auth_txns(&self) -> AuthTxns<'_> {
        AuthTxns::new(&self.pool)
    }

    /// The authorisation codes, stored only as hashes (FEAT-019).
    pub fn codes(&self) -> Codes<'_> {
        Codes::new(&self.pool)
    }

    /// The access tokens issued (FEAT-019).
    pub fn access_tokens(&self) -> AccessTokens<'_> {
        AccessTokens::new(&self.pool)
    }

    /// The single-use DPoP proof and client-assertion ids (FEAT-019).
    pub fn replay(&self) -> Replay<'_> {
        Replay::new(&self.pool)
    }

    /// The pushed authorisation requests, keyed by the hash of their reference (FTR-009).
    pub fn pushed_requests(&self) -> PushedRequests<'_> {
        PushedRequests::new(&self.pool)
    }

    /// The hourly `oidc-gc` job's work: deletes expired codes, authorisation transactions,
    /// pushed authorisation requests (used or not) and replay entries, and access-token rows that expired more than a day before `now`.
    /// Idempotent. Returns how many rows it deleted.
    pub async fn oidc_gc(&self, now: OffsetDateTime) -> Result<u64, PrivateError> {
        let mut n = 0;
        for sql in [
            "DELETE FROM oidc_codes WHERE expires_at < $1",
            "DELETE FROM oidc_auth_txns WHERE expires_at < $1",
            "DELETE FROM oauth_replay WHERE expires_at < $1",
            "DELETE FROM oidc_pushed_requests WHERE expires_at < $1",
        ] {
            n += sqlx::query(sql)
                .bind(now)
                .execute(&self.pool)
                .await?
                .rows_affected();
        }
        n += sqlx::query("DELETE FROM access_tokens WHERE expires_at < $1")
            .bind(now - Duration::days(1))
            .execute(&self.pool)
            .await?
            .rows_affected();
        tracing::info!(rows = n, "oidc-gc deleted expired flow rows");
        Ok(n)
    }

    /// The key tickets (FEAT-016), codes stored only as hashes.
    pub fn key_tickets(&self) -> KeyTickets<'_> {
        KeyTickets::new(&self.pool)
    }

    /// The refresh tokens, stored only as hashes.
    pub fn refresh_tokens(&self) -> RefreshTokens<'_> {
        RefreshTokens::new(&self.pool)
    }

    /// The op outbox: registry operations still to commit (FEAT-034).
    pub fn op_outbox(&self) -> OpOutbox<'_> {
        OpOutbox::new(&self.pool)
    }

    /// The second factor's tables (FEAT-032): pending enrolments, the live factor, recovery-code
    /// hashes and the attempt counter.
    pub fn second_factor(&self) -> SecondFactorStore<'_> {
        SecondFactorStore::new(&self.pool)
    }

    /// The passkey tables (FTR-010): credentials, user handles and ceremony challenges.
    pub fn passkeys(&self) -> Passkeys<'_> {
        Passkeys::new(&self.pool)
    }

    /// What a CA revocation check needs when no certificate is presented (FEAT-017).
    pub fn revocation_inputs(&self) -> RevocationInputsTable<'_> {
        RevocationInputsTable::new(&self.pool)
    }

    /// The last CA revocation answer per key, shared by every replica (FEAT-017); also the
    /// `SharedStatus` a `RevocationChecker` is built with.
    pub fn ca_status(&self) -> CaStatusTable {
        CaStatusTable::new(self.pool.clone())
    }

    /// The keys their CA has put on hold (FTR-013); private, never published. `delete_user`
    /// covers it by its `user_id` column.
    pub fn ca_holds(&self) -> CaHolds<'_> {
        CaHolds::new(&self.pool)
    }
}

/// `tables` ordered so a table comes before every table it references (children first), using
/// the `(child, parent)` foreign-key `edges`. `Corrupt` on a cycle among them.
fn children_first(
    tables: &[String],
    edges: &[(String, String)],
) -> Result<Vec<String>, PrivateError> {
    let mut left: Vec<&String> = tables.iter().collect();
    let mut out = Vec::with_capacity(tables.len());
    while !left.is_empty() {
        // A table is ready when no table still left references it.
        let ready = left.iter().position(|t| {
            !edges
                .iter()
                .any(|(child, parent)| parent == *t && left.contains(&child))
        });
        let Some(i) = ready else {
            return Err(PrivateError::Corrupt(format!(
                "foreign-key cycle among private tables {left:?}"
            )));
        };
        out.push(left.remove(i).clone());
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::children_first;

    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|x| x.to_string()).collect()
    }

    #[test]
    fn children_first_orders_referencing_tables_first() {
        let tables = s(&["a", "b", "c"]);
        // c references b, b references a.
        let edges = vec![
            ("c".to_owned(), "b".to_owned()),
            ("b".to_owned(), "a".to_owned()),
            ("x".to_owned(), "a".to_owned()),
        ];
        assert_eq!(
            children_first(&tables, &edges).unwrap(),
            s(&["c", "b", "a"])
        );
        let cycle = vec![
            ("a".to_owned(), "b".to_owned()),
            ("b".to_owned(), "a".to_owned()),
        ];
        assert!(children_first(&tables, &cycle).is_err());
    }
}
