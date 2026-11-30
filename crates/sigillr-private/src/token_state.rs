//! The state of one presented token for introspection and revocation (FEAT-029): the token's
//! row joined to its grant, read only, and the single-token revoke of an access token.

use std::str::FromStr;

use sigillr_model::{Fingerprint, UserId};
use sigillr_pg::{Pool, Row};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::grants::GrantId;
use crate::refresh::TokenHash;
use crate::{PrivateError, col};

/// A token's row and its grant, as introspection reads them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TokenState {
    /// The grant the token was issued from.
    pub grant_id: GrantId,
    /// The client the token was issued to.
    pub client_id: String,
    /// The person.
    pub user_id: UserId,
    /// The grant's consent.
    pub scopes: Vec<String>,
    /// The grant's login key.
    pub login_key: Fingerprint,
    /// The grant's creation or last refresh.
    pub last_used_at: OffsetDateTime,
    /// The grant's absolute end.
    pub expires_at: OffsetDateTime,
    /// Whether the grant is revoked.
    pub grant_revoked: bool,
    /// Whether the token itself is revoked (an access token revoked on its own, or with its
    /// grant). Always `false` for a refresh token: its row is deleted when it is revoked.
    pub token_revoked: bool,
}

/// The read-only token queries and the single-token revoke.
#[derive(Debug, Clone, Copy)]
pub struct TokenStates<'a> {
    pool: &'a Pool,
}

const STATE_COLUMNS: &str = "g.id AS grant_id, g.user_id, g.scopes, g.login_key, \
     g.last_used_at, g.expires_at, (g.revoked_at IS NOT NULL) AS grant_revoked";

impl<'a> TokenStates<'a> {
    pub(crate) fn new(pool: &'a Pool) -> Self {
        TokenStates { pool }
    }

    /// The state of the access token `jti` (`access_tokens` joined to `grants`); `None` if
    /// there is no such row (never issued, or gone with its grant).
    pub async fn access(&self, jti: &str) -> Result<Option<TokenState>, PrivateError> {
        let c = self.pool.get().await?;
        let sql = format!(
            "SELECT a.client_id, (a.revoked_at IS NOT NULL) AS token_revoked, {STATE_COLUMNS} \
             FROM access_tokens a JOIN grants g ON g.id = a.grant_id WHERE a.jti = $1"
        );
        let row = c.query_opt(sql.as_str(), &[&jti]).await?;
        row.as_ref().map(state_from_row).transpose()
    }

    /// The state of the refresh token with `hash` (`refresh_tokens` joined to `grants`), and
    /// whether it was used (`used_at` set); `None` if there is no such row.
    pub async fn refresh(
        &self,
        hash: &TokenHash,
    ) -> Result<Option<(TokenState, bool)>, PrivateError> {
        let c = self.pool.get().await?;
        let sql = format!(
            "SELECT g.client_id, false AS token_revoked, (t.used_at IS NOT NULL) AS used, \
             {STATE_COLUMNS} \
             FROM refresh_tokens t JOIN grants g ON g.id = t.grant_id WHERE t.hash = $1"
        );
        let hash: &[u8] = &hash.as_bytes()[..];
        let row = c.query_opt(sql.as_str(), &[&hash]).await?;
        row.as_ref()
            .map(|r| Ok((state_from_row(r)?, col::<_, bool>(r, "used")?)))
            .transpose()
    }

    /// Marks the access token `jti` revoked, once: `true` if this call set `revoked_at`,
    /// `false` if it was already revoked or there is no such row.
    pub async fn revoke_access(
        &self,
        jti: &str,
        now: OffsetDateTime,
    ) -> Result<bool, PrivateError> {
        let c = self.pool.get().await?;
        let st = c
            .prepare_cached(
                "UPDATE access_tokens SET revoked_at = $2 WHERE jti = $1 AND revoked_at IS NULL",
            )
            .await?;
        let done = c.execute(&st, &[&jti, &now]).await?;
        if done > 0 {
            tracing::info!("access token revoked by its client");
        }
        Ok(done > 0)
    }
}

fn state_from_row(r: &Row) -> Result<TokenState, PrivateError> {
    let grant: Uuid = col(r, "grant_id")?;
    let user: String = col(r, "user_id")?;
    let key: String = col(r, "login_key")?;
    Ok(TokenState {
        grant_id: GrantId::from(grant),
        client_id: col(r, "client_id")?,
        user_id: UserId::from_registry(&user)
            .map_err(|e| PrivateError::Corrupt(format!("user_id {user:?}: {e}")))?,
        scopes: col(r, "scopes")?,
        login_key: Fingerprint::from_str(&key)
            .map_err(|e| PrivateError::Corrupt(format!("login_key {key:?}: {e}")))?,
        last_used_at: col(r, "last_used_at")?,
        expires_at: col(r, "expires_at")?,
        grant_revoked: col(r, "grant_revoked")?,
        token_revoked: col(r, "token_revoked")?,
    })
}

#[cfg(test)]
mod tests {
    use std::str::FromStr;

    use secrecy::SecretString;
    use sigillr_model::Fingerprint;
    use sigillr_testkit::pg::TestDb;
    use time::Duration;

    use super::*;
    use crate::{
        NewAccessToken, NewGrant, PrivateConfig, PrivateStore, RefreshPolicy, RevokeReason,
    };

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

    /// R-3 support: the access and refresh queries read the token's row with its grant; a
    /// single-token revoke marks only that token, once; a grant revocation shows on both; a
    /// used refresh token reads as used; an unknown token reads as none.
    #[tokio::test]
    #[ignore = "needs PostgreSQL: make test-pg"]
    async fn token_state_reads_grant_and_flags() {
        let db = TestDb::new();
        let s = store(&db).await;
        let t = now();
        let user = UserId::from_registry("state-alice").expect("a user id");
        let key = Fingerprint::from_str(&format!("sha256:{}", "ab".repeat(32))).expect("a fp");
        let g = s
            .grants()
            .create(
                NewGrant {
                    user_id: user.clone(),
                    client_id: "client-a".to_owned(),
                    scopes: vec!["openid".to_owned(), "offline_access".to_owned()],
                    login_key: key.clone(),
                    expires_at: t + Duration::days(30),
                    resource: None,
                },
                t,
            )
            .await
            .expect("create");
        let rt = s.refresh_tokens().issue(g.id, t).await.expect("issue");
        for jti in ["jti-1", "jti-2"] {
            s.access_tokens()
                .insert(
                    g.id,
                    &NewAccessToken {
                        jti: jti.to_owned(),
                        client_id: "client-a".to_owned(),
                        kid: "k1".to_owned(),
                        issued_at: t,
                        expires_at: t + Duration::minutes(10),
                    },
                )
                .await
                .expect("access token");
        }
        let states = s.token_state();

        let a = states
            .access("jti-1")
            .await
            .expect("access")
            .expect("a row");
        assert_eq!(a.grant_id, g.id);
        assert_eq!(a.client_id, "client-a");
        assert_eq!(a.user_id, user);
        assert_eq!(a.scopes, ["openid", "offline_access"]);
        assert_eq!(a.login_key, key);
        assert_eq!(a.last_used_at, t);
        assert_eq!(a.expires_at, t + Duration::days(30));
        assert!(!a.grant_revoked && !a.token_revoked);
        assert_eq!(states.access("jti-none").await.expect("access"), None);

        let (r, used) = states
            .refresh(&rt.hash())
            .await
            .expect("refresh")
            .expect("a row");
        assert_eq!(r, a, "the refresh token reads the same grant");
        assert!(!used);
        assert_eq!(
            states
                .refresh(&TokenHash::of("srt_unknown"))
                .await
                .expect("refresh"),
            None
        );

        // One access token revoked on its own: only it, and only once.
        assert!(states.revoke_access("jti-1", t).await.expect("revoke"));
        assert!(!states.revoke_access("jti-1", t).await.expect("again"));
        assert!(!states.revoke_access("jti-none", t).await.expect("unknown"));
        let a1 = states
            .access("jti-1")
            .await
            .expect("access")
            .expect("a row");
        assert!(a1.token_revoked && !a1.grant_revoked);
        let a2 = states
            .access("jti-2")
            .await
            .expect("access")
            .expect("a row");
        assert!(!a2.token_revoked, "the other token is untouched");
        assert!(
            s.access_tokens()
                .get("jti-1")
                .await
                .expect("get")
                .expect("a row")
                .token_revoked,
            "AccessTokens::get reports the token's own revocation"
        );

        // A used refresh token reads as used.
        let policy = RefreshPolicy {
            idle: Duration::days(7),
        };
        s.refresh_tokens()
            .rotate(rt.expose(), &policy, t + Duration::seconds(1))
            .await
            .expect("rotate");
        let (_, used) = states
            .refresh(&rt.hash())
            .await
            .expect("refresh")
            .expect("still a row");
        assert!(used, "a rotated token reads as used");

        // The grant revoked: both access tokens read so.
        s.grants()
            .revoke(g.id, RevokeReason::ClientRevoked, t + Duration::seconds(2))
            .await
            .expect("revoke grant");
        let a2 = states
            .access("jti-2")
            .await
            .expect("access")
            .expect("a row");
        assert!(a2.grant_revoked && a2.token_revoked);
    }
}
