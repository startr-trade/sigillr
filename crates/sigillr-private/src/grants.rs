//! Grants: the consent a person gave a client, and the lifetime of its refresh tokens.
//!
//! One grant per (person, client) is live at a time (Q-8): a new login supersedes the earlier
//! one. Every revocation goes through [`end_grants`], which also deletes the grants' refresh
//! tokens in the caller's transaction, so none can be used again.

use std::fmt;
use std::str::FromStr;

use sigillr_model::{Fingerprint, UserId};
use sqlx::postgres::PgRow;
use sqlx::{PgConnection, PgPool, Row};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::PrivateError;

/// The columns of a grant row, in the order [`grant_from_row`] reads them.
pub(crate) const GRANT_COLUMNS: &str = "id, user_id, client_id, scopes, login_key, consented_at, \
     last_used_at, expires_at, revoked_at, revoked_reason, dpop_jkt, resource";

/// A grant's id (a random UUID; it is never published).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct GrantId(Uuid);

impl GrantId {
    /// The UUID.
    pub fn as_uuid(&self) -> Uuid {
        self.0
    }
}

impl From<Uuid> for GrantId {
    fn from(u: Uuid) -> Self {
        GrantId(u)
    }
}

impl FromStr for GrantId {
    type Err = uuid::Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Uuid::parse_str(s).map(GrantId)
    }
}

impl fmt::Display for GrantId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

/// Why a grant ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RevokeReason {
    /// The person revoked it on the site.
    User,
    /// A newer login to the same client replaced it.
    Superseded,
    /// The login key was revoked in the registry.
    KeyRevoked,
    /// The certificate's issuing CA revoked it (CRL or OCSP).
    CaRevoked,
    /// A used refresh token was presented again.
    TokenReuse,
    /// No refresh within the idle limit.
    Idle,
    /// The identity was disabled.
    IdentityDisabled,
    /// The provider's signing key was compromised.
    SigningKeyCompromised,
    /// The client revoked it (RFC 7009, FEAT-029).
    ClientRevoked,
    /// The client sent the person to the end-session endpoint and they confirmed
    /// (RP-Initiated Logout, FTR-009).
    RpLogout,
}

impl RevokeReason {
    /// The value stored in `revoked_reason`.
    pub fn as_str(&self) -> &'static str {
        match self {
            RevokeReason::User => "user",
            RevokeReason::Superseded => "superseded",
            RevokeReason::KeyRevoked => "key_revoked",
            RevokeReason::CaRevoked => "ca_revoked",
            RevokeReason::TokenReuse => "token_reuse",
            RevokeReason::Idle => "idle",
            RevokeReason::IdentityDisabled => "identity_disabled",
            RevokeReason::SigningKeyCompromised => "signing_key_compromised",
            RevokeReason::ClientRevoked => "client_revoked",
            RevokeReason::RpLogout => "rp_logout",
        }
    }

    /// Reads a stored `revoked_reason`.
    pub fn parse(s: &str) -> Option<RevokeReason> {
        Some(match s {
            "user" => RevokeReason::User,
            "superseded" => RevokeReason::Superseded,
            "key_revoked" => RevokeReason::KeyRevoked,
            "ca_revoked" => RevokeReason::CaRevoked,
            "token_reuse" => RevokeReason::TokenReuse,
            "idle" => RevokeReason::Idle,
            "identity_disabled" => RevokeReason::IdentityDisabled,
            "signing_key_compromised" => RevokeReason::SigningKeyCompromised,
            "client_revoked" => RevokeReason::ClientRevoked,
            "rp_logout" => RevokeReason::RpLogout,
            _ => return None,
        })
    }
}

impl fmt::Display for RevokeReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A grant to create, at consent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewGrant {
    /// The person.
    pub user_id: UserId,
    /// The OIDC client.
    pub client_id: String,
    /// The consent: the scopes the person approved.
    pub scopes: Vec<String>,
    /// The fingerprint of the certificate key used at login.
    pub login_key: Fingerprint,
    /// Set by the caller: min(created + absolute limit, certificate not_after).
    pub expires_at: OffsetDateTime,
    /// The resource (RFC 8707) the authorisation request named; `None`: the client's first
    /// allowed resource (MNT-006).
    pub resource: Option<String>,
}

/// A stored grant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Grant {
    /// The id.
    pub id: GrantId,
    /// The person.
    pub user_id: UserId,
    /// The OIDC client.
    pub client_id: String,
    /// The consent.
    pub scopes: Vec<String>,
    /// The login key's fingerprint.
    pub login_key: Fingerprint,
    /// When the person consented (the grant's creation).
    pub consented_at: OffsetDateTime,
    /// Creation or last refresh.
    pub last_used_at: OffsetDateTime,
    /// The absolute end.
    pub expires_at: OffsetDateTime,
    /// When and why it was revoked, if it was.
    pub revoked: Option<(OffsetDateTime, RevokeReason)>,
    /// A public client's DPoP key thumbprint (FEAT-020); `None` for a confidential client.
    pub dpop_jkt: Option<String>,
    /// The resource the authorisation request named, the audience of every access token of
    /// the grant; `None`: the client's first allowed resource (MNT-006).
    pub resource: Option<String>,
}

impl Grant {
    /// Not revoked, and `now` is before `expires_at`.
    pub fn is_live(&self, now: OffsetDateTime) -> bool {
        self.revoked.is_none() && now < self.expires_at
    }
}

/// Reads a row selected with [`GRANT_COLUMNS`].
pub(crate) fn grant_from_row(row: &PgRow) -> Result<Grant, PrivateError> {
    let user: String = row.try_get("user_id")?;
    let key: String = row.try_get("login_key")?;
    let revoked_at: Option<OffsetDateTime> = row.try_get("revoked_at")?;
    let reason: Option<String> = row.try_get("revoked_reason")?;
    let revoked = match (revoked_at, reason) {
        (None, _) => None,
        (Some(at), Some(r)) => Some((
            at,
            RevokeReason::parse(&r)
                .ok_or_else(|| PrivateError::Corrupt(format!("unknown revoked_reason {r:?}")))?,
        )),
        (Some(_), None) => {
            return Err(PrivateError::Corrupt(
                "revoked_at without revoked_reason".to_owned(),
            ));
        }
    };
    Ok(Grant {
        id: GrantId(row.try_get("id")?),
        user_id: UserId::from_registry(&user)
            .map_err(|e| PrivateError::Corrupt(format!("user_id {user:?}: {e}")))?,
        client_id: row.try_get("client_id")?,
        scopes: row.try_get("scopes")?,
        login_key: Fingerprint::from_str(&key)
            .map_err(|e| PrivateError::Corrupt(format!("login_key {key:?}: {e}")))?,
        consented_at: row.try_get("consented_at")?,
        last_used_at: row.try_get("last_used_at")?,
        expires_at: row.try_get("expires_at")?,
        revoked,
        dpop_jkt: row.try_get("dpop_jkt")?,
        resource: row.try_get("resource")?,
    })
}

/// The one function every revocation goes through: sets `revoked_at` and `revoked_reason` on
/// the grants not yet revoked and deletes their refresh tokens, in the caller's transaction.
/// Returns the grants it ended.
///
/// Later items add statements here, in the same transaction: FEAT-027 marks the grants' access
/// tokens revoked, FEAT-028 enqueues back-channel logout rows.
pub(crate) async fn end_grants(
    tx: &mut PgConnection,
    ids: &[GrantId],
    why: RevokeReason,
    now: OffsetDateTime,
) -> Result<Vec<Grant>, PrivateError> {
    if ids.is_empty() {
        return Ok(Vec::new());
    }
    let uuids: Vec<Uuid> = ids.iter().map(GrantId::as_uuid).collect();
    let sql = format!(
        "UPDATE grants SET revoked_at = $2, revoked_reason = $3 \
         WHERE id = ANY($1) AND revoked_at IS NULL RETURNING {GRANT_COLUMNS}"
    );
    let rows = sqlx::query(sqlx::AssertSqlSafe(sql))
        .bind(&uuids)
        .bind(now)
        .bind(why.as_str())
        .fetch_all(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM refresh_tokens WHERE grant_id = ANY($1)")
        .bind(&uuids)
        .execute(&mut *tx)
        .await?;
    let ended = rows
        .iter()
        .map(grant_from_row)
        .collect::<Result<Vec<_>, _>>()?;
    for g in &ended {
        tracing::info!(grant_id = %g.id, reason = why.as_str(), "grant ended");
    }
    // FEAT-028: the clients are told in the same transaction, so a logout is queued if and
    // only if the grant was revoked.
    crate::logout_outbox::enqueue_in(&mut *tx, &ended, why, now).await?;
    Ok(ended)
}

/// Creates a grant in the caller's transaction, revoking any live grant of the same (user,
/// client) as `Superseded` (Q-8). [`Grants::create`] and the code exchange (FEAT-019) use it.
pub(crate) async fn create_grant(
    tx: &mut PgConnection,
    g: NewGrant,
    now: OffsetDateTime,
) -> Result<Grant, PrivateError> {
    // Serialise concurrent logins of the same person to the same client.
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext('grant:' || $1 || ':' || $2))")
        .bind(g.user_id.as_str())
        .bind(&g.client_id)
        .execute(&mut *tx)
        .await?;
    let earlier: Vec<Uuid> = sqlx::query_scalar(
        "SELECT id FROM grants WHERE user_id = $1 AND client_id = $2 \
         AND revoked_at IS NULL AND expires_at > $3 FOR UPDATE",
    )
    .bind(g.user_id.as_str())
    .bind(&g.client_id)
    .bind(now)
    .fetch_all(&mut *tx)
    .await?;
    let earlier: Vec<GrantId> = earlier.into_iter().map(GrantId).collect();
    end_grants(&mut *tx, &earlier, RevokeReason::Superseded, now).await?;
    let sql = format!(
        "INSERT INTO grants (id, user_id, client_id, scopes, login_key, consented_at, \
         last_used_at, expires_at, resource) VALUES ($1, $2, $3, $4, $5, $6, $6, $7, $8) \
         RETURNING {GRANT_COLUMNS}"
    );
    let row = sqlx::query(sqlx::AssertSqlSafe(sql))
        .bind(Uuid::new_v4())
        .bind(g.user_id.as_str())
        .bind(&g.client_id)
        .bind(&g.scopes)
        .bind(g.login_key.to_string())
        .bind(now)
        .bind(g.expires_at)
        .bind(&g.resource)
        .fetch_one(&mut *tx)
        .await?;
    grant_from_row(&row)
}

/// Locks the live grants matching `filter` (a SQL condition over `$1`) and ends them.
async fn end_matching(
    pool: &PgPool,
    filter: &str,
    value: &str,
    why: RevokeReason,
    now: OffsetDateTime,
) -> Result<Vec<Grant>, PrivateError> {
    let mut tx = pool.begin().await?;
    let sql = format!(
        "SELECT id FROM grants WHERE {filter} AND revoked_at IS NULL AND expires_at > $2 \
         FOR UPDATE"
    );
    let ids: Vec<Uuid> = sqlx::query_scalar(sqlx::AssertSqlSafe(sql))
        .bind(value)
        .bind(now)
        .fetch_all(&mut *tx)
        .await?;
    let ids: Vec<GrantId> = ids.into_iter().map(GrantId).collect();
    let ended = end_grants(&mut tx, &ids, why, now).await?;
    tx.commit().await?;
    Ok(ended)
}

/// The grants table.
#[derive(Debug, Clone, Copy)]
pub struct Grants<'a> {
    pool: &'a PgPool,
}

impl<'a> Grants<'a> {
    pub(crate) fn new(pool: &'a PgPool) -> Self {
        Grants { pool }
    }

    /// Creates a grant at consent. Any live grant of the same (user, client) is revoked as
    /// `Superseded` in the same transaction, so at most one is live (Q-8).
    pub async fn create(&self, g: NewGrant, now: OffsetDateTime) -> Result<Grant, PrivateError> {
        let mut tx = self.pool.begin().await?;
        let grant = create_grant(&mut tx, g, now).await?;
        tx.commit().await?;
        tracing::info!(grant_id = %grant.id, "grant created");
        Ok(grant)
    }

    /// The grant with this id, live or ended.
    pub async fn get(&self, id: GrantId) -> Result<Option<Grant>, PrivateError> {
        let sql = format!("SELECT {GRANT_COLUMNS} FROM grants WHERE id = $1");
        let row = sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(id.as_uuid())
            .fetch_optional(self.pool)
            .await?;
        row.as_ref().map(grant_from_row).transpose()
    }

    /// The live grant of (user, client), if there is one.
    pub async fn find_live(
        &self,
        user: &UserId,
        client_id: &str,
        now: OffsetDateTime,
    ) -> Result<Option<Grant>, PrivateError> {
        let sql = format!(
            "SELECT {GRANT_COLUMNS} FROM grants WHERE user_id = $1 AND client_id = $2 \
             AND revoked_at IS NULL AND expires_at > $3 ORDER BY consented_at DESC LIMIT 1"
        );
        let row = sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(user.as_str())
            .bind(client_id)
            .bind(now)
            .fetch_optional(self.pool)
            .await?;
        row.as_ref().map(grant_from_row).transpose()
    }

    /// Every grant of the person, live and ended, newest first.
    pub async fn list_for_user(&self, user: &UserId) -> Result<Vec<Grant>, PrivateError> {
        let sql = format!(
            "SELECT {GRANT_COLUMNS} FROM grants WHERE user_id = $1 \
             ORDER BY consented_at DESC, id"
        );
        let rows = sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(user.as_str())
            .fetch_all(self.pool)
            .await?;
        rows.iter().map(grant_from_row).collect()
    }

    /// Revokes one grant. `false` if it was already revoked or does not exist.
    pub async fn revoke(
        &self,
        id: GrantId,
        why: RevokeReason,
        now: OffsetDateTime,
    ) -> Result<bool, PrivateError> {
        let mut tx = self.pool.begin().await?;
        let ended = end_grants(&mut tx, &[id], why, now).await?;
        tx.commit().await?;
        Ok(!ended.is_empty())
    }

    /// Binds the grant to a public client's DPoP key (its RFC 7638 thumbprint), so its refresh
    /// tokens are accepted only with a proof from that key (FEAT-020). `Conflict` if there is no
    /// such grant.
    pub async fn set_dpop_jkt(&self, id: GrantId, jkt: &str) -> Result<(), PrivateError> {
        let done = sqlx::query("UPDATE grants SET dpop_jkt = $2 WHERE id = $1")
            .bind(id.as_uuid())
            .bind(jkt)
            .execute(self.pool)
            .await?;
        if done.rows_affected() == 0 {
            return Err(PrivateError::Conflict(format!("no grant {id}")));
        }
        Ok(())
    }

    /// Ends every live grant whose login key is `fp`, and returns them.
    pub async fn revoke_for_key(
        &self,
        fp: &Fingerprint,
        why: RevokeReason,
        now: OffsetDateTime,
    ) -> Result<Vec<Grant>, PrivateError> {
        end_matching(self.pool, "login_key = $1", &fp.to_string(), why, now).await
    }

    /// Ends every live grant of (`user`, `client_id`) in one transaction through
    /// [`end_grants`], and returns them (empty: nothing to end, not an error).
    pub async fn revoke_for_client(
        &self,
        user: &UserId,
        client_id: &str,
        why: RevokeReason,
        now: OffsetDateTime,
    ) -> Result<Vec<Grant>, PrivateError> {
        let mut tx = self.pool.begin().await?;
        let ids: Vec<Uuid> = sqlx::query_scalar(
            "SELECT id FROM grants WHERE user_id = $1 AND client_id = $2 \
             AND revoked_at IS NULL AND expires_at > $3 FOR UPDATE",
        )
        .bind(user.as_str())
        .bind(client_id)
        .bind(now)
        .fetch_all(&mut *tx)
        .await?;
        let ids: Vec<GrantId> = ids.into_iter().map(GrantId).collect();
        let ended = end_grants(&mut tx, &ids, why, now).await?;
        tx.commit().await?;
        Ok(ended)
    }

    /// Ends every live grant of the person, and returns them.
    pub async fn revoke_for_user(
        &self,
        user: &UserId,
        why: RevokeReason,
        now: OffsetDateTime,
    ) -> Result<Vec<Grant>, PrivateError> {
        end_matching(self.pool, "user_id = $1", user.as_str(), why, now).await
    }
}
