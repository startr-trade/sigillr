//! Grants: the consent a person gave a client, and the lifetime of its refresh tokens.
//!
//! One grant per (person, client) is live at a time (Q-8): a new login supersedes the earlier
//! one. Every revocation goes through [`end_grants`], which also deletes the grants' refresh
//! tokens in the caller's transaction, so none can be used again.

use std::fmt;
use std::str::FromStr;

use sigillr_model::{Fingerprint, UserId};
use sigillr_pg::{GenericClient, Pool, Row};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::{PrivateError, col};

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
pub(crate) fn grant_from_row(row: &Row) -> Result<Grant, PrivateError> {
    let user: String = col(row, "user_id")?;
    let key: String = col(row, "login_key")?;
    let revoked_at: Option<OffsetDateTime> = col(row, "revoked_at")?;
    let reason: Option<String> = col(row, "revoked_reason")?;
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
        id: GrantId(col(row, "id")?),
        user_id: UserId::from_registry(&user)
            .map_err(|e| PrivateError::Corrupt(format!("user_id {user:?}: {e}")))?,
        client_id: col(row, "client_id")?,
        scopes: col(row, "scopes")?,
        login_key: Fingerprint::from_str(&key)
            .map_err(|e| PrivateError::Corrupt(format!("login_key {key:?}: {e}")))?,
        consented_at: col(row, "consented_at")?,
        last_used_at: col(row, "last_used_at")?,
        expires_at: col(row, "expires_at")?,
        revoked,
        dpop_jkt: col(row, "dpop_jkt")?,
        resource: col(row, "resource")?,
    })
}

/// The one function every revocation goes through: sets `revoked_at` and `revoked_reason` on
/// the grants not yet revoked and deletes their refresh tokens, in the caller's transaction.
/// Returns the grants it ended.
///
/// Later items add statements here, in the same transaction: FEAT-027 marks the grants' access
/// tokens revoked, FEAT-028 enqueues back-channel logout rows.
pub(crate) async fn end_grants(
    tx: &impl GenericClient,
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
    let rows = tx
        .query(sql.as_str(), &[&uuids, &now, &why.as_str()])
        .await?;
    let st = tx
        .prepare_cached("DELETE FROM refresh_tokens WHERE grant_id = ANY($1)")
        .await?;
    tx.execute(&st, &[&uuids]).await?;
    // FEAT-027: the grants' access tokens are marked revoked in the same transaction. They are
    // refused already through the grant join; the mark is on the rows themselves.
    let st = tx
        .prepare_cached(
            "UPDATE access_tokens SET revoked_at = $2 \
             WHERE grant_id = ANY($1) AND revoked_at IS NULL",
        )
        .await?;
    tx.execute(&st, &[&uuids, &now]).await?;
    let ended = rows
        .iter()
        .map(grant_from_row)
        .collect::<Result<Vec<_>, _>>()?;
    for g in &ended {
        tracing::info!(grant_id = %g.id, reason = why.as_str(), "grant ended");
    }
    // FEAT-028: the clients are told in the same transaction, so a logout is queued if and
    // only if the grant was revoked.
    crate::logout_outbox::enqueue_in(tx, &ended, why, now).await?;
    Ok(ended)
}

/// Creates a grant in the caller's transaction, revoking any live grant of the same (user,
/// client) as `Superseded` (Q-8). [`Grants::create`] and the code exchange (FEAT-019) use it.
pub(crate) async fn create_grant(
    tx: &impl GenericClient,
    g: NewGrant,
    now: OffsetDateTime,
) -> Result<Grant, PrivateError> {
    // Serialise concurrent logins of the same person to the same client.
    let st = tx
        .prepare_cached(
            "SELECT pg_advisory_xact_lock(hashtext('grant:' || $1::text || ':' || $2::text))",
        )
        .await?;
    tx.execute(&st, &[&g.user_id.as_str(), &g.client_id])
        .await?;
    let st = tx
        .prepare_cached(
            "SELECT id FROM grants WHERE user_id = $1 AND client_id = $2 \
             AND revoked_at IS NULL AND expires_at > $3 FOR UPDATE",
        )
        .await?;
    let earlier = tx
        .query(&st, &[&g.user_id.as_str(), &g.client_id, &now])
        .await?
        .iter()
        .map(|row| col(row, 0).map(GrantId))
        .collect::<Result<Vec<_>, _>>()?;
    end_grants(tx, &earlier, RevokeReason::Superseded, now).await?;
    let sql = format!(
        "INSERT INTO grants (id, user_id, client_id, scopes, login_key, consented_at, \
         last_used_at, expires_at, resource) VALUES ($1, $2, $3, $4, $5, $6, $6, $7, $8) \
         RETURNING {GRANT_COLUMNS}"
    );
    let id = Uuid::new_v4();
    let login_key = g.login_key.to_string();
    let row = tx
        .query_one(
            sql.as_str(),
            &[
                &id,
                &g.user_id.as_str(),
                &g.client_id,
                &g.scopes,
                &login_key,
                &now,
                &g.expires_at,
                &g.resource,
            ],
        )
        .await?;
    grant_from_row(&row)
}

/// Locks the live grants matching `filter` (a SQL condition over `$1`) and ends them.
async fn end_matching(
    pool: &Pool,
    filter: &str,
    value: &str,
    why: RevokeReason,
    now: OffsetDateTime,
) -> Result<Vec<Grant>, PrivateError> {
    let mut c = pool.get().await?;
    let tx = c.transaction().await?;
    let sql = format!(
        "SELECT id FROM grants WHERE {filter} AND revoked_at IS NULL AND expires_at > $2 \
         FOR UPDATE"
    );
    let ids = tx
        .query(sql.as_str(), &[&value, &now])
        .await?
        .iter()
        .map(|row| col(row, 0).map(GrantId))
        .collect::<Result<Vec<_>, _>>()?;
    let ended = end_grants(&tx, &ids, why, now).await?;
    tx.commit().await?;
    Ok(ended)
}

/// The grants table.
#[derive(Debug, Clone, Copy)]
pub struct Grants<'a> {
    pool: &'a Pool,
}

impl<'a> Grants<'a> {
    pub(crate) fn new(pool: &'a Pool) -> Self {
        Grants { pool }
    }

    /// Creates a grant at consent. Any live grant of the same (user, client) is revoked as
    /// `Superseded` in the same transaction, so at most one is live (Q-8).
    pub async fn create(&self, g: NewGrant, now: OffsetDateTime) -> Result<Grant, PrivateError> {
        let mut c = self.pool.get().await?;
        let tx = c.transaction().await?;
        let grant = create_grant(&tx, g, now).await?;
        tx.commit().await?;
        tracing::info!(grant_id = %grant.id, "grant created");
        Ok(grant)
    }

    /// The grant with this id, live or ended.
    pub async fn get(&self, id: GrantId) -> Result<Option<Grant>, PrivateError> {
        let sql = format!("SELECT {GRANT_COLUMNS} FROM grants WHERE id = $1");
        let c = self.pool.get().await?;
        let row = c.query_opt(sql.as_str(), &[&id.as_uuid()]).await?;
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
        let c = self.pool.get().await?;
        let row = c
            .query_opt(sql.as_str(), &[&user.as_str(), &client_id, &now])
            .await?;
        row.as_ref().map(grant_from_row).transpose()
    }

    /// Every grant of the person, live and ended, newest first.
    pub async fn list_for_user(&self, user: &UserId) -> Result<Vec<Grant>, PrivateError> {
        let sql = format!(
            "SELECT {GRANT_COLUMNS} FROM grants WHERE user_id = $1 \
             ORDER BY consented_at DESC, id"
        );
        let c = self.pool.get().await?;
        let rows = c.query(sql.as_str(), &[&user.as_str()]).await?;
        rows.iter().map(grant_from_row).collect()
    }

    /// Revokes one grant. `false` if it was already revoked or does not exist.
    pub async fn revoke(
        &self,
        id: GrantId,
        why: RevokeReason,
        now: OffsetDateTime,
    ) -> Result<bool, PrivateError> {
        let mut c = self.pool.get().await?;
        let tx = c.transaction().await?;
        let ended = end_grants(&tx, &[id], why, now).await?;
        tx.commit().await?;
        Ok(!ended.is_empty())
    }

    /// Binds the grant to a public client's DPoP key (its RFC 7638 thumbprint), so its refresh
    /// tokens are accepted only with a proof from that key (FEAT-020). `Conflict` if there is no
    /// such grant.
    pub async fn set_dpop_jkt(&self, id: GrantId, jkt: &str) -> Result<(), PrivateError> {
        let c = self.pool.get().await?;
        let st = c
            .prepare_cached("UPDATE grants SET dpop_jkt = $2 WHERE id = $1")
            .await?;
        let done = c.execute(&st, &[&id.as_uuid(), &jkt]).await?;
        if done == 0 {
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
        let mut c = self.pool.get().await?;
        let tx = c.transaction().await?;
        let st = tx
            .prepare_cached(
                "SELECT id FROM grants WHERE user_id = $1 AND client_id = $2 \
                 AND revoked_at IS NULL AND expires_at > $3 FOR UPDATE",
            )
            .await?;
        let ids = tx
            .query(&st, &[&user.as_str(), &client_id, &now])
            .await?
            .iter()
            .map(|row| col(row, 0).map(GrantId))
            .collect::<Result<Vec<_>, _>>()?;
        let ended = end_grants(&tx, &ids, why, now).await?;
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

#[cfg(test)]
mod tests {
    use std::str::FromStr;

    use secrecy::SecretString;
    use sigillr_model::Fingerprint;
    use sigillr_testkit::pg::TestDb;
    use time::Duration;

    use super::*;
    use crate::{NewAccessToken, PrivateConfig, PrivateStore};

    fn now() -> OffsetDateTime {
        let t = OffsetDateTime::now_utc();
        t.replace_nanosecond(t.nanosecond() / 1000 * 1000)
            .expect("a valid nanosecond")
    }

    async fn store(db: &TestDb) -> PrivateStore {
        let s = PrivateStore::connect(PrivateConfig::new(
            SecretString::from(db.url().to_owned()),
            db.tls(),
        ))
        .await
        .expect("connect");
        s.migrate().await.expect("migrate");
        s
    }

    /// A live grant of (`user`, `client`) with one refresh token and one access token.
    async fn grant_with_tokens(
        s: &PrivateStore,
        user: &UserId,
        client: &str,
        jti: &str,
        t: OffsetDateTime,
    ) -> Grant {
        let g = s
            .grants()
            .create(
                NewGrant {
                    user_id: user.clone(),
                    client_id: client.to_owned(),
                    scopes: vec!["openid".to_owned(), "offline_access".to_owned()],
                    login_key: Fingerprint::from_str(&format!("sha256:{}", "cd".repeat(32)))
                        .expect("a fingerprint"),
                    expires_at: t + Duration::days(30),
                    resource: None,
                },
                t,
            )
            .await
            .expect("create");
        s.refresh_tokens().issue(g.id, t).await.expect("issue");
        s.access_tokens()
            .insert(
                g.id,
                &NewAccessToken {
                    jti: jti.to_owned(),
                    client_id: client.to_owned(),
                    kid: "k1".to_owned(),
                    issued_at: t,
                    expires_at: t + Duration::minutes(10),
                },
            )
            .await
            .expect("access token");
        g
    }

    /// (grant revoked_at, refresh-token rows, access-token revoked_at) of one grant.
    async fn state(
        s: &PrivateStore,
        g: GrantId,
    ) -> (Option<OffsetDateTime>, i64, Option<OffsetDateTime>) {
        let c = s.pool.get().await.expect("connection");
        let row = c
            .query_one(
                "SELECT (SELECT revoked_at FROM grants WHERE id = $1), \
                 (SELECT count(*) FROM refresh_tokens WHERE grant_id = $1), \
                 (SELECT revoked_at FROM access_tokens WHERE grant_id = $1)",
                &[&g.as_uuid()],
            )
            .await
            .expect("state");
        (row.get(0), row.get(1), row.get(2))
    }

    /// R-2 support: revoking a user's grants of one client changes the grant, its refresh
    /// tokens and its access-token rows together; a failure later in the same transaction
    /// leaves all three as they were; another client's grant is untouched.
    #[tokio::test]
    #[ignore = "needs PostgreSQL: make test-pg"]
    async fn revoke_authorisation_is_one_transaction() {
        let db = TestDb::new();
        let s = store(&db).await;
        let t = now();
        let user = UserId::from_registry("txn-alice").expect("a user id");
        let a = grant_with_tokens(&s, &user, "client-a", "jti-a", t).await;
        let b = grant_with_tokens(&s, &user, "client-b", "jti-b", t).await;
        assert_eq!(state(&s, a.id).await, (None, 1, None));

        // A forced failure after end_grants rolls everything back.
        {
            let mut c = s.pool.get().await.expect("connection");
            let tx = c.transaction().await.expect("begin");
            let ended = end_grants(&tx, &[a.id], RevokeReason::User, t)
                .await
                .expect("end");
            assert_eq!(ended.len(), 1);
            assert!(
                tx.execute("SELECT 1 / 0", &[]).await.is_err(),
                "the forced failure"
            );
            drop(tx);
        }
        assert_eq!(
            state(&s, a.id).await,
            (None, 1, None),
            "a failed transaction changes nothing"
        );

        let later = t + Duration::seconds(1);
        let ended = s
            .grants()
            .revoke_for_client(&user, "client-a", RevokeReason::User, later)
            .await
            .expect("revoke");
        assert_eq!(ended.iter().map(|g| g.id).collect::<Vec<_>>(), [a.id]);
        assert_eq!(
            state(&s, a.id).await,
            (Some(later), 0, Some(later)),
            "grant, refresh tokens and access tokens change together"
        );
        let got = s.grants().get(a.id).await.expect("get").expect("a row");
        assert_eq!(
            got.revoked.map(|r| r.1),
            Some(RevokeReason::User),
            "revoked with reason user"
        );
        assert_eq!(
            state(&s, b.id).await,
            (None, 1, None),
            "another client is untouched"
        );
    }
}
