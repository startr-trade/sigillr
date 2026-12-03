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

use std::fmt;

use secrecy::SecretString;
use sigillr_model::UserId;
use sigillr_pg::{
    DbConfigError, DbError, DbTls, GenericClient, Pool, PoolOptions, Row, SearchPath,
};
use time::{Duration, OffsetDateTime};
use tokio_postgres::row::RowIndex;
use tokio_postgres::types::FromSql;

mod access_tokens;
mod auth_txns;
mod ca_holds;
mod ca_status;
mod codes;
mod disable_completion;
mod domain_proofs;
mod grants;
mod key_challenges;
mod key_tickets;
mod lock;
mod logout_outbox;
#[doc(hidden)]
pub mod migrate;
mod moderation;
mod oidc_clients;
mod op_outbox;
mod org_codes;
mod org_invites;
mod passkeys;
mod pending_key_revocations;
mod provisional;
mod purge;
mod pushed_requests;
mod refresh;
mod registry_head;
mod replay;
mod signing_keys;
mod token_state;

pub use access_tokens::{AccessTokenRow, AccessTokens, NewAccessToken};
pub use auth_txns::{AuthTxn, AuthTxns};
pub use codes::{CodeRow, Codes, NewCode, Redemption};
mod revocation_inputs;
mod second_factor;

pub use ca_holds::{CaHold, CaHolds, HoldReason};
pub use ca_status::{CaKeyState, CaStatusTable};
pub use disable_completion::{CompletionRow, DisableCompletion};
pub use domain_proofs::{DomainProofRow, DomainProofState, DomainProofs, MarkError};
pub use grants::{Grant, GrantId, Grants, NewGrant, RevokeReason};
pub use key_challenges::{ConsumeOutcome, KeyChallenges, NewKeyChallenge};
pub use key_tickets::{
    ClaimOutcome, KeyTicket, KeyTickets, MAX_CLAIM_ATTEMPTS, NewTicket, TicketId, TicketState,
};
pub use lock::AdvisoryGuard;
pub use logout_outbox::{DueLogout, LogoutOutbox};
pub use moderation::{
    AppealRow, AppealStatus, DecisionKind, Moderation, NewAppeal, NewReport, OpenReports,
    PurgeCount, ReportReason, ReportRow, ReportStatus, field_as_str, parse_field,
};
pub use oidc_clients::{OidcClientRow, OidcClients};
pub use op_outbox::{NewOutboxRow, OpOutbox, OutboxRow};
pub use org_codes::{IssueError, OrgCodeRow, OrgCodes};
pub use org_invites::{Invite, OrgInvites, TakeError};
pub use passkeys::{
    ChallengePurpose, ChallengeRow, PasskeyRow, PasskeySummary, Passkeys,
    short_id as passkey_short_id,
};
pub use pending_key_revocations::PendingKeyRevocations;
pub use provisional::{
    NewProvisional, ProvisionalError, ProvisionalRow, ProvisionalStore, ProvisionalTake, reserve_in,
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
pub use token_state::{TokenState, TokenStates};

/// The schema every private table lives in.
pub const SCHEMA: &str = "sigillr_private";

/// The default pool size (`SIGILLR_PRIVATE_MAX_CONNECTIONS`): a placeholder; token traffic is
/// light next to lookups.
pub const DEFAULT_MAX_CONNECTIONS: u32 = 5;

/// The default retention of ended grants (`SIGILLR_PRIVATE_KEEP_ENDED_GRANTS`), decided on
/// 2026-11-22 (Q-26).
pub const DEFAULT_KEEP_ENDED_GRANTS: Duration = Duration::days(30);

/// How to reach the private store.
#[derive(Debug, Clone)]
pub struct PrivateConfig {
    /// The PostgreSQL URL, from the environment or a Secret file (B-045, B-046).
    pub database_url: SecretString,
    /// Verified TLS to the database, or none (MNT-004).
    pub tls: DbTls,
    /// The pool size.
    pub max_connections: u32,
    /// How long an ended (revoked or expired) grant row is kept before `purge` deletes it.
    pub keep_ended_grants: Duration,
}

impl PrivateConfig {
    /// A configuration for `database_url` under `tls` with the default pool size and
    /// retention.
    pub fn new(database_url: SecretString, tls: DbTls) -> PrivateConfig {
        PrivateConfig {
            database_url,
            tls,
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
    Unavailable(#[source] DbError),
    /// The database URL or TLS setting is refused (no connection was tried).
    #[error("the private store database setting is refused: {0}")]
    Config(#[source] DbConfigError),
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

impl From<DbError> for PrivateError {
    fn from(e: DbError) -> Self {
        if e.is_unique_violation() || e.is_foreign_key_violation() {
            return PrivateError::Conflict(e.message().unwrap_or_default().to_owned());
        }
        PrivateError::Unavailable(e)
    }
}

impl From<tokio_postgres::Error> for PrivateError {
    fn from(e: tokio_postgres::Error) -> Self {
        PrivateError::from(DbError::from(e))
    }
}

impl From<sigillr_pg::PoolError> for PrivateError {
    fn from(e: sigillr_pg::PoolError) -> Self {
        PrivateError::from(DbError::from(e))
    }
}

/// Column `c` of `row` as a `T`; a value that does not decode is `Corrupt`, as sqlx's
/// `ColumnDecode` was.
pub(crate) fn col<'a, I, T>(row: &'a Row, c: I) -> Result<T, PrivateError>
where
    I: RowIndex + fmt::Display,
    T: FromSql<'a>,
{
    row.try_get(&c).map_err(|e| {
        let reason = std::error::Error::source(&e).map_or_else(|| e.to_string(), |s| s.to_string());
        PrivateError::Corrupt(format!("column {c}: {reason}"))
    })
}

/// The private store: a pool on the `sigillr_private` schema. Cheap to clone.
#[derive(Clone)]
pub struct PrivateStore {
    pool: Pool,
    keep_ended_grants: Duration,
}

/// No pool or configuration detail is printed, so no URL can be (B-031).
impl fmt::Debug for PrivateStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PrivateStore")
            .field("keep_ended_grants", &self.keep_ended_grants)
            .finish_non_exhaustive()
    }
}

/// The pool for `cfg`; it makes no connection.
fn store_pool(cfg: &PrivateConfig) -> Result<Pool, PrivateError> {
    sigillr_pg::pool(
        &cfg.database_url,
        &cfg.tls,
        PoolOptions {
            name: "private store",
            max_size: cfg.max_connections.max(1) as usize,
            search_path: SearchPath::Startup("sigillr_private,pg_catalog"),
        },
    )
    .map_err(PrivateError::Config)
}

impl PrivateStore {
    /// Connects, creates the schema if it does not exist, and makes every connection use
    /// `search_path = sigillr_private, pg_catalog`.
    pub async fn connect(cfg: PrivateConfig) -> Result<Self, PrivateError> {
        let pool = store_pool(&cfg)?;
        let first = sigillr_pg::first_connection(&pool).await?;
        first
            .batch_execute("CREATE SCHEMA IF NOT EXISTS sigillr_private")
            .await?;
        drop(first);
        Ok(PrivateStore {
            pool,
            keep_ended_grants: cfg.keep_ended_grants,
        })
    }

    /// Like [`PrivateStore::connect`] (the same pool settings) but makes no connection until
    /// first use, so the service can start while the private store is unreachable. The schema
    /// is created by [`PrivateStore::migrate`].
    pub fn connect_lazy(cfg: PrivateConfig) -> Result<Self, PrivateError> {
        let pool = store_pool(&cfg)?;
        Ok(PrivateStore {
            pool,
            keep_ended_grants: cfg.keep_ended_grants,
        })
    }

    /// The state of the pool (MNT-008): read from atomics, never blocks on the database.
    pub fn pool_status(&self) -> sigillr_pg::PoolStatus {
        sigillr_pg::status(&self.pool)
    }

    /// Applies every embedded migration not yet applied. The migration job calls it.
    pub async fn migrate(&self) -> Result<(), PrivateError> {
        migrate::run(&self.pool).await
    }

    /// At service start: `NotMigrated` naming the versions if any embedded migration is not
    /// applied.
    pub async fn check_migrated(&self) -> Result<(), PrivateError> {
        let applied = self.applied_versions().await?;
        let pending: Vec<i64> = migrate::MIGRATIONS
            .iter()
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
        migrate::MIGRATIONS.iter().map(|m| m.version).collect()
    }

    /// The versions applied successfully, from sqlx's bookkeeping table in our schema.
    async fn applied_versions(&self) -> Result<Vec<i64>, PrivateError> {
        let c = self.pool.get().await?;
        let st = c
            .prepare_cached("SELECT to_regclass('sigillr_private._sqlx_migrations')::text")
            .await?;
        let exists: Option<String> = col(&c.query_one(&st, &[]).await?, 0)?;
        if exists.is_none() {
            return Ok(Vec::new());
        }
        let st = c
            .prepare_cached("SELECT version FROM _sqlx_migrations WHERE success ORDER BY version")
            .await?;
        c.query(&st, &[]).await?.iter().map(|r| col(r, 0)).collect()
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
        let mut c = self.pool.get().await?;
        let tx = c.transaction().await?;
        let deleted = Self::delete_user_in(&tx, user_id).await?;
        tx.commit().await?;
        tracing::info!(rows = deleted, "deleted a user's private data");
        Ok(deleted)
    }

    /// The deletions of [`PrivateStore::delete_user`] inside the caller's transaction (FTR-022:
    /// the provisional purge deletes a user's rows and reserves the name in one transaction).
    pub async fn delete_user_in(
        tx: &impl GenericClient,
        user_id: &UserId,
    ) -> Result<u64, PrivateError> {
        let st = tx
            .prepare_cached(
                "SELECT c.table_name::text FROM information_schema.columns c \
             JOIN information_schema.tables t \
               ON t.table_schema = c.table_schema AND t.table_name = c.table_name \
             WHERE c.table_schema = 'sigillr_private' AND c.column_name = 'user_id' \
               AND t.table_type = 'BASE TABLE' ORDER BY 1",
            )
            .await?;
        let tables: Vec<String> = tx
            .query(&st, &[])
            .await?
            .iter()
            .map(|r| col(r, 0))
            .collect::<Result<_, _>>()?;
        // (child, parent): child has a foreign key referencing parent.
        let st = tx
            .prepare_cached(
                "SELECT ch.relname::text, pa.relname::text FROM pg_constraint k \
             JOIN pg_class ch ON ch.oid = k.conrelid \
             JOIN pg_class pa ON pa.oid = k.confrelid \
             JOIN pg_namespace n ON n.oid = ch.relnamespace \
             WHERE k.contype = 'f' AND n.nspname = 'sigillr_private' AND ch.oid <> pa.oid",
            )
            .await?;
        let edges: Vec<(String, String)> = tx
            .query(&st, &[])
            .await?
            .iter()
            .map(|r| Ok((col(r, 0)?, col(r, 1)?)))
            .collect::<Result<_, PrivateError>>()?;
        let mut deleted = 0u64;
        for table in children_first(&tables, &edges)? {
            let sql = format!(
                "DELETE FROM \"{}\" WHERE user_id = $1",
                table.replace('"', "\"\"")
            );
            deleted += tx.execute(sql.as_str(), &[&user_id.as_str()]).await?;
        }
        // FTR-030: the domain proof is keyed by the organisation (`org`), not `user_id`.
        let st = tx
            .prepare_cached("DELETE FROM domain_proofs WHERE org = $1")
            .await?;
        deleted += tx.execute(&st, &[&user_id.as_str()]).await?;
        Ok(deleted)
    }

    /// The provisional registrations and the reserved names (FTR-022).
    pub fn provisional(&self) -> ProvisionalStore<'_> {
        ProvisionalStore::new(&self.pool)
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
        let c = self.pool.get().await?;
        let mut n = 0;
        for sql in [
            "DELETE FROM oidc_codes WHERE expires_at < $1",
            "DELETE FROM oidc_auth_txns WHERE expires_at < $1",
            "DELETE FROM oauth_replay WHERE expires_at < $1",
            "DELETE FROM oidc_pushed_requests WHERE expires_at < $1",
        ] {
            let st = c.prepare_cached(sql).await?;
            n += c.execute(&st, &[&now]).await?;
        }
        let st = c
            .prepare_cached("DELETE FROM access_tokens WHERE expires_at < $1")
            .await?;
        n += c.execute(&st, &[&(now - Duration::days(1))]).await?;
        tracing::info!(rows = n, "oidc-gc deleted expired flow rows");
        Ok(n)
    }

    /// The key tickets (FEAT-016), codes stored only as hashes.
    pub fn key_tickets(&self) -> KeyTickets<'_> {
        KeyTickets::new(&self.pool)
    }

    /// The pending organisation invitations (FEAT-046); `delete_user` covers the invited
    /// person's rows by their `user_id`.
    pub fn org_invites(&self) -> OrgInvites<'_> {
        OrgInvites::new(&self.pool)
    }

    /// The organisation invite codes (FEAT-046), stored only as hashes; `delete_user` covers
    /// the issuer's rows by their `user_id`.
    pub fn org_codes(&self) -> OrgCodes<'_> {
        OrgCodes::new(&self.pool)
    }

    /// The intent rows of disable completions (FEAT-036); `delete_user` covers them by their
    /// `user_id`.
    pub fn disable_completion(&self) -> DisableCompletion<'_> {
        DisableCompletion::new(&self.pool)
    }

    /// The signing-key challenges (FEAT-041); `delete_user` covers them by their `user_id`.
    pub fn key_challenges(&self) -> KeyChallenges<'_> {
        KeyChallenges::new(&self.pool)
    }

    /// Impersonation reports, name-refusal appeals and allowances (FEAT-048). No table has a
    /// `user_id` column, so `delete_user` leaves them to their own retention.
    pub fn moderation(&self) -> Moderation<'_> {
        Moderation::new(&self.pool)
    }

    /// The state of one presented token, and the single-token revoke (FEAT-029).
    pub fn token_state(&self) -> TokenStates<'_> {
        TokenStates::new(&self.pool)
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

    /// The organisations' domain proofs (FTR-030); `delete_user` removes the organisation's row.
    pub fn domain_proofs(&self) -> DomainProofs<'_> {
        DomainProofs::new(&self.pool)
    }

    /// The passkey tables (FTR-010): credentials, user handles and ceremony challenges.
    pub fn passkeys(&self) -> Passkeys<'_> {
        Passkeys::new(&self.pool)
    }

    /// The intents of users' key revocations (FEAT-030); `delete_user` covers them by their
    /// `user_id`.
    pub fn pending_key_revocations(&self) -> PendingKeyRevocations<'_> {
        PendingKeyRevocations::new(&self.pool)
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
