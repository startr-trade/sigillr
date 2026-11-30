//! Passkeys (FTR-010): WebAuthn credentials kept as a recovery factor beside TOTP, their
//! per-identity user handle and the single-use ceremony challenges (migration
//! `0910_passkeys.sql`). Nothing here reaches the registry.
//!
//! Public keys arrive already sealed (`SealPurpose::PasskeyKey`); this module never sees a raw
//! key. The WebAuthn checks and the lockout live in `sigillr-account` (`webauthn`, `passkey`).
//! Both passkey tables reference `second_factor ON DELETE RESTRICT`: a passkey exists only beside
//! a live TOTP factor, and the TOTP row cannot be deleted while passkeys exist.

use sigillr_model::UserId;
use sigillr_pg::{Pool, Row};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::{PrivateError, col};

/// What a challenge was issued for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChallengePurpose {
    /// Enrolment of a passkey by a logged-in person (`register`).
    Register,
    /// Recovery with a passkey (`recover`).
    Recover,
}

impl ChallengePurpose {
    /// The stored word.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Register => "register",
            Self::Recover => "recover",
        }
    }
}

/// A ceremony challenge, stored only as its SHA-256.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChallengeRow {
    /// SHA-256 of the 32 challenge bytes.
    pub challenge_sha256: [u8; 32],
    /// What it is for.
    pub purpose: ChallengePurpose,
    /// The certificate session the page was served to.
    pub session: String,
    /// The identity, for `register`; `None` for `recover` (not yet known).
    pub user_id: Option<UserId>,
    /// When it stops being takeable.
    pub expires_at: OffsetDateTime,
}

/// A stored passkey.
#[derive(Clone, PartialEq, Eq)]
pub struct PasskeyRow {
    /// The row id used in URLs, never the credential id.
    pub id: Uuid,
    /// Whose passkey.
    pub user_id: UserId,
    /// The WebAuthn credential id (≤ 1023 bytes).
    pub credential_id: Vec<u8>,
    /// The sealed public key: `alg (i16 BE) || key`.
    pub public_key_ct: Vec<u8>,
    /// The sealer scheme and key reference, as `second_factor.totp_key_id`.
    pub public_key_scheme: String,
    /// The last accepted signature counter.
    pub sign_count: u32,
    /// When it was added.
    pub created_at: OffsetDateTime,
}

impl std::fmt::Debug for PasskeyRow {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PasskeyRow")
            .field("id", &self.id)
            .field("sign_count", &self.sign_count)
            .finish_non_exhaustive()
    }
}

/// What `/me/passkeys` lists.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PasskeySummary {
    /// The row id.
    pub id: Uuid,
    /// When it was added.
    pub created_at: OffsetDateTime,
    /// 8 hex digits: the first 4 bytes of SHA-256 of the credential id.
    pub short_id: String,
}

/// The passkey tables.
pub struct Passkeys<'a> {
    pool: &'a Pool,
}

fn count_of(v: i64) -> Result<u32, PrivateError> {
    u32::try_from(v).map_err(|_| PrivateError::Corrupt(format!("sign_count {v}")))
}

fn row_of(r: &Row) -> Result<PasskeyRow, PrivateError> {
    let user: String = col(r, "user_id")?;
    Ok(PasskeyRow {
        id: col(r, "id")?,
        user_id: UserId::from_registry(&user).map_err(|e| PrivateError::Corrupt(e.to_string()))?,
        credential_id: col(r, "credential_id")?,
        public_key_ct: col(r, "public_key_ct")?,
        public_key_scheme: col(r, "public_key_scheme")?,
        sign_count: count_of(col(r, "sign_count")?)?,
        created_at: col(r, "created_at")?,
    })
}

impl<'a> Passkeys<'a> {
    pub(crate) fn new(pool: &'a Pool) -> Self {
        Self { pool }
    }

    /// The identity's WebAuthn user handle, if it has one.
    pub async fn handle(&self, user: &UserId) -> Result<Option<Vec<u8>>, PrivateError> {
        let c = self.pool.get().await?;
        let st = c
            .prepare_cached("SELECT handle FROM passkey_user_handles WHERE user_id = $1")
            .await?;
        c.query_opt(&st, &[&user.as_str()])
            .await?
            .map(|r| col(&r, 0))
            .transpose()
    }

    /// The identity's handle, storing `fresh` first if it has none (insert-or-get). Fails with
    /// `Conflict` when the identity has no live TOTP factor (the foreign key).
    pub async fn ensure_handle(
        &self,
        user: &UserId,
        fresh: &[u8; 32],
        now: OffsetDateTime,
    ) -> Result<Vec<u8>, PrivateError> {
        {
            let c = self.pool.get().await?;
            let st = c
                .prepare_cached(
                    "INSERT INTO passkey_user_handles (user_id, handle, created_at) VALUES ($1, $2, $3) \
                     ON CONFLICT (user_id) DO NOTHING",
                )
                .await?;
            let fresh: &[u8] = &fresh[..];
            c.execute(&st, &[&user.as_str(), &fresh, &now]).await?;
        }
        self.handle(user)
            .await?
            .ok_or_else(|| PrivateError::Corrupt("passkey user handle vanished".into()))
    }

    /// Stores a challenge.
    pub async fn put_challenge(&self, c: &ChallengeRow) -> Result<(), PrivateError> {
        let conn = self.pool.get().await?;
        let st = conn
            .prepare_cached(
                "INSERT INTO passkey_challenges (challenge_sha256, purpose, session, user_id, expires_at) \
                 VALUES ($1, $2, $3, $4, $5)",
            )
            .await?;
        let sha: &[u8] = &c.challenge_sha256[..];
        let user: Option<&str> = c.user_id.as_ref().map(UserId::as_str);
        conn.execute(
            &st,
            &[&sha, &c.purpose.as_str(), &c.session, &user, &c.expires_at],
        )
        .await?;
        Ok(())
    }

    /// Takes (deletes and returns) the challenge with this hash, purpose and session that is
    /// unexpired at `now`: `Some(user_id)` once, `None` when there is no such row (missing,
    /// expired, used, or another session's). Single use across connections.
    pub async fn take_challenge(
        &self,
        sha: &[u8; 32],
        purpose: ChallengePurpose,
        session: &str,
        now: OffsetDateTime,
    ) -> Result<Option<Option<UserId>>, PrivateError> {
        let c = self.pool.get().await?;
        let st = c
            .prepare_cached(
                "DELETE FROM passkey_challenges WHERE challenge_sha256 = $1 AND purpose = $2 \
                 AND session = $3 AND expires_at > $4 RETURNING user_id",
            )
            .await?;
        let sha: &[u8] = &sha[..];
        let row: Option<Option<String>> = c
            .query_opt(&st, &[&sha, &purpose.as_str(), &session, &now])
            .await?
            .map(|r| col(&r, 0))
            .transpose()?;
        row.map(|u| {
            u.map(|u| UserId::from_registry(&u).map_err(|e| PrivateError::Corrupt(e.to_string())))
                .transpose()
        })
        .transpose()
    }

    /// How many passkeys the identity has.
    pub async fn count(&self, user: &UserId) -> Result<u32, PrivateError> {
        let c = self.pool.get().await?;
        let st = c
            .prepare_cached("SELECT count(*) FROM passkeys WHERE user_id = $1")
            .await?;
        let n: i64 = col(&c.query_one(&st, &[&user.as_str()]).await?, 0)?;
        count_of(n)
    }

    /// Whether any identity has registered this credential id.
    pub async fn credential_known(&self, credential_id: &[u8]) -> Result<bool, PrivateError> {
        let c = self.pool.get().await?;
        let st = c
            .prepare_cached("SELECT EXISTS (SELECT 1 FROM passkeys WHERE credential_id = $1)")
            .await?;
        col(&c.query_one(&st, &[&credential_id]).await?, 0)
    }

    /// Stores a passkey; `false` when its id or credential id is already stored.
    pub async fn insert(&self, row: &PasskeyRow) -> Result<bool, PrivateError> {
        let c = self.pool.get().await?;
        let st = c
            .prepare_cached(
                "INSERT INTO passkeys (id, user_id, credential_id, public_key_ct, public_key_scheme, \
                   sign_count, created_at) VALUES ($1, $2, $3, $4, $5, $6, $7) ON CONFLICT DO NOTHING",
            )
            .await?;
        let n = c
            .execute(
                &st,
                &[
                    &row.id,
                    &row.user_id.as_str(),
                    &row.credential_id,
                    &row.public_key_ct,
                    &row.public_key_scheme,
                    &i64::from(row.sign_count),
                    &row.created_at,
                ],
            )
            .await?;
        Ok(n == 1)
    }

    /// The identity's passkey with this credential id (another identity's is `None`).
    pub async fn by_credential(
        &self,
        user: &UserId,
        credential_id: &[u8],
    ) -> Result<Option<PasskeyRow>, PrivateError> {
        let c = self.pool.get().await?;
        let st = c
            .prepare_cached(
                "SELECT id, user_id, credential_id, public_key_ct, public_key_scheme, sign_count, \
                   created_at FROM passkeys WHERE user_id = $1 AND credential_id = $2",
            )
            .await?;
        c.query_opt(&st, &[&user.as_str(), &credential_id])
            .await?
            .as_ref()
            .map(row_of)
            .transpose()
    }

    /// The identity's passkeys, oldest first.
    pub async fn list(&self, user: &UserId) -> Result<Vec<PasskeySummary>, PrivateError> {
        let c = self.pool.get().await?;
        let st = c
            .prepare_cached(
                "SELECT id, credential_id, created_at FROM passkeys WHERE user_id = $1 \
                 ORDER BY created_at, id",
            )
            .await?;
        let rows = c.query(&st, &[&user.as_str()]).await?;
        rows.iter()
            .map(|r| {
                let cred: Vec<u8> = col(r, "credential_id")?;
                Ok(PasskeySummary {
                    id: col(r, "id")?,
                    created_at: col(r, "created_at")?,
                    short_id: short_id(&cred),
                })
            })
            .collect()
    }

    /// All credential ids of the identity (the options' `excludeCredentials`).
    pub async fn credential_ids(&self, user: &UserId) -> Result<Vec<Vec<u8>>, PrivateError> {
        let c = self.pool.get().await?;
        let st = c
            .prepare_cached(
                "SELECT credential_id FROM passkeys WHERE user_id = $1 ORDER BY created_at, id",
            )
            .await?;
        c.query(&st, &[&user.as_str()])
            .await?
            .iter()
            .map(|r| col(r, 0))
            .collect()
    }

    /// Compare-and-set of the signature counter: `true` when it was `old` and is now `new`.
    pub async fn set_count(&self, id: Uuid, old: u32, new: u32) -> Result<bool, PrivateError> {
        let c = self.pool.get().await?;
        let st = c
            .prepare_cached("UPDATE passkeys SET sign_count = $3 WHERE id = $1 AND sign_count = $2")
            .await?;
        let n = c
            .execute(&st, &[&id, &i64::from(old), &i64::from(new)])
            .await?;
        Ok(n == 1)
    }

    /// Deletes the identity's passkey `id`; `false` when it has none with that id.
    pub async fn remove(&self, user: &UserId, id: Uuid) -> Result<bool, PrivateError> {
        let c = self.pool.get().await?;
        let st = c
            .prepare_cached("DELETE FROM passkeys WHERE id = $1 AND user_id = $2")
            .await?;
        let n = c.execute(&st, &[&id, &user.as_str()]).await?;
        Ok(n == 1)
    }

    /// Deletes the challenges that expired before `now`; returns how many.
    pub async fn delete_expired_challenges(
        &self,
        now: OffsetDateTime,
    ) -> Result<u64, PrivateError> {
        let c = self.pool.get().await?;
        let st = c
            .prepare_cached("DELETE FROM passkey_challenges WHERE expires_at < $1")
            .await?;
        Ok(c.execute(&st, &[&now]).await?)
    }
}

/// The 8-hex short id shown for a credential: the first 4 bytes of its SHA-256.
pub fn short_id(credential_id: &[u8]) -> String {
    use sha2::Digest as _;
    let h = sha2::Sha256::digest(credential_id);
    h[..4].iter().map(|b| format!("{b:02x}")).collect()
}
