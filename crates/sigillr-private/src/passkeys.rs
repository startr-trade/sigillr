//! Passkeys (FTR-010): WebAuthn credentials kept as a recovery factor beside TOTP, their
//! per-identity user handle and the single-use ceremony challenges (migration
//! `0910_passkeys.sql`). Nothing here reaches the registry.
//!
//! Public keys arrive already sealed (`SealPurpose::PasskeyKey`); this module never sees a raw
//! key. The WebAuthn checks and the lockout live in `sigillr-account` (`webauthn`, `passkey`).
//! Both passkey tables reference `second_factor ON DELETE RESTRICT`: a passkey exists only beside
//! a live TOTP factor, and the TOTP row cannot be deleted while passkeys exist.

use sigillr_model::UserId;
use sqlx::{PgPool, Row as _};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::PrivateError;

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
    pool: &'a PgPool,
}

fn count_of(v: i64) -> Result<u32, PrivateError> {
    u32::try_from(v).map_err(|_| PrivateError::Corrupt(format!("sign_count {v}")))
}

fn row_of(r: &sqlx::postgres::PgRow) -> Result<PasskeyRow, PrivateError> {
    let user: String = r.try_get("user_id")?;
    Ok(PasskeyRow {
        id: r.try_get("id")?,
        user_id: UserId::from_registry(&user).map_err(|e| PrivateError::Corrupt(e.to_string()))?,
        credential_id: r.try_get("credential_id")?,
        public_key_ct: r.try_get("public_key_ct")?,
        public_key_scheme: r.try_get("public_key_scheme")?,
        sign_count: count_of(r.try_get("sign_count")?)?,
        created_at: r.try_get("created_at")?,
    })
}

impl<'a> Passkeys<'a> {
    pub(crate) fn new(pool: &'a PgPool) -> Self {
        Self { pool }
    }

    /// The identity's WebAuthn user handle, if it has one.
    pub async fn handle(&self, user: &UserId) -> Result<Option<Vec<u8>>, PrivateError> {
        Ok(
            sqlx::query_scalar("SELECT handle FROM passkey_user_handles WHERE user_id = $1")
                .bind(user.as_str())
                .fetch_optional(self.pool)
                .await?,
        )
    }

    /// The identity's handle, storing `fresh` first if it has none (insert-or-get). Fails with
    /// `Conflict` when the identity has no live TOTP factor (the foreign key).
    pub async fn ensure_handle(
        &self,
        user: &UserId,
        fresh: &[u8; 32],
        now: OffsetDateTime,
    ) -> Result<Vec<u8>, PrivateError> {
        sqlx::query(
            "INSERT INTO passkey_user_handles (user_id, handle, created_at) VALUES ($1, $2, $3) \
             ON CONFLICT (user_id) DO NOTHING",
        )
        .bind(user.as_str())
        .bind(&fresh[..])
        .bind(now)
        .execute(self.pool)
        .await?;
        self.handle(user)
            .await?
            .ok_or_else(|| PrivateError::Corrupt("passkey user handle vanished".into()))
    }

    /// Stores a challenge.
    pub async fn put_challenge(&self, c: &ChallengeRow) -> Result<(), PrivateError> {
        sqlx::query(
            "INSERT INTO passkey_challenges (challenge_sha256, purpose, session, user_id, expires_at) \
             VALUES ($1, $2, $3, $4, $5)",
        )
        .bind(&c.challenge_sha256[..])
        .bind(c.purpose.as_str())
        .bind(&c.session)
        .bind(c.user_id.as_ref().map(UserId::as_str))
        .bind(c.expires_at)
        .execute(self.pool)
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
        let row: Option<Option<String>> = sqlx::query_scalar(
            "DELETE FROM passkey_challenges WHERE challenge_sha256 = $1 AND purpose = $2 \
             AND session = $3 AND expires_at > $4 RETURNING user_id",
        )
        .bind(&sha[..])
        .bind(purpose.as_str())
        .bind(session)
        .bind(now)
        .fetch_optional(self.pool)
        .await?;
        row.map(|u| {
            u.map(|u| UserId::from_registry(&u).map_err(|e| PrivateError::Corrupt(e.to_string())))
                .transpose()
        })
        .transpose()
    }

    /// How many passkeys the identity has.
    pub async fn count(&self, user: &UserId) -> Result<u32, PrivateError> {
        let n: i64 = sqlx::query_scalar("SELECT count(*) FROM passkeys WHERE user_id = $1")
            .bind(user.as_str())
            .fetch_one(self.pool)
            .await?;
        count_of(n)
    }

    /// Whether any identity has registered this credential id.
    pub async fn credential_known(&self, credential_id: &[u8]) -> Result<bool, PrivateError> {
        Ok(
            sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM passkeys WHERE credential_id = $1)")
                .bind(credential_id)
                .fetch_one(self.pool)
                .await?,
        )
    }

    /// Stores a passkey; `false` when its id or credential id is already stored.
    pub async fn insert(&self, row: &PasskeyRow) -> Result<bool, PrivateError> {
        let n = sqlx::query(
            "INSERT INTO passkeys (id, user_id, credential_id, public_key_ct, public_key_scheme, \
               sign_count, created_at) VALUES ($1, $2, $3, $4, $5, $6, $7) ON CONFLICT DO NOTHING",
        )
        .bind(row.id)
        .bind(row.user_id.as_str())
        .bind(&row.credential_id)
        .bind(&row.public_key_ct)
        .bind(&row.public_key_scheme)
        .bind(i64::from(row.sign_count))
        .bind(row.created_at)
        .execute(self.pool)
        .await?
        .rows_affected();
        Ok(n == 1)
    }

    /// The identity's passkey with this credential id (another identity's is `None`).
    pub async fn by_credential(
        &self,
        user: &UserId,
        credential_id: &[u8],
    ) -> Result<Option<PasskeyRow>, PrivateError> {
        sqlx::query(
            "SELECT id, user_id, credential_id, public_key_ct, public_key_scheme, sign_count, \
               created_at FROM passkeys WHERE user_id = $1 AND credential_id = $2",
        )
        .bind(user.as_str())
        .bind(credential_id)
        .fetch_optional(self.pool)
        .await?
        .as_ref()
        .map(row_of)
        .transpose()
    }

    /// The identity's passkeys, oldest first.
    pub async fn list(&self, user: &UserId) -> Result<Vec<PasskeySummary>, PrivateError> {
        let rows = sqlx::query(
            "SELECT id, credential_id, created_at FROM passkeys WHERE user_id = $1 \
             ORDER BY created_at, id",
        )
        .bind(user.as_str())
        .fetch_all(self.pool)
        .await?;
        rows.iter()
            .map(|r| {
                let cred: Vec<u8> = r.try_get("credential_id")?;
                Ok(PasskeySummary {
                    id: r.try_get("id")?,
                    created_at: r.try_get("created_at")?,
                    short_id: short_id(&cred),
                })
            })
            .collect()
    }

    /// All credential ids of the identity (the options' `excludeCredentials`).
    pub async fn credential_ids(&self, user: &UserId) -> Result<Vec<Vec<u8>>, PrivateError> {
        Ok(sqlx::query_scalar(
            "SELECT credential_id FROM passkeys WHERE user_id = $1 ORDER BY created_at, id",
        )
        .bind(user.as_str())
        .fetch_all(self.pool)
        .await?)
    }

    /// Compare-and-set of the signature counter: `true` when it was `old` and is now `new`.
    pub async fn set_count(&self, id: Uuid, old: u32, new: u32) -> Result<bool, PrivateError> {
        let n =
            sqlx::query("UPDATE passkeys SET sign_count = $3 WHERE id = $1 AND sign_count = $2")
                .bind(id)
                .bind(i64::from(old))
                .bind(i64::from(new))
                .execute(self.pool)
                .await?
                .rows_affected();
        Ok(n == 1)
    }

    /// Deletes the identity's passkey `id`; `false` when it has none with that id.
    pub async fn remove(&self, user: &UserId, id: Uuid) -> Result<bool, PrivateError> {
        let n = sqlx::query("DELETE FROM passkeys WHERE id = $1 AND user_id = $2")
            .bind(id)
            .bind(user.as_str())
            .execute(self.pool)
            .await?
            .rows_affected();
        Ok(n == 1)
    }

    /// Deletes the challenges that expired before `now`; returns how many.
    pub async fn delete_expired_challenges(
        &self,
        now: OffsetDateTime,
    ) -> Result<u64, PrivateError> {
        Ok(
            sqlx::query("DELETE FROM passkey_challenges WHERE expires_at < $1")
                .bind(now)
                .execute(self.pool)
                .await?
                .rows_affected(),
        )
    }
}

/// The 8-hex short id shown for a credential: the first 4 bytes of its SHA-256.
pub fn short_id(credential_id: &[u8]) -> String {
    use sha2::Digest as _;
    let h = sha2::Sha256::digest(credential_id);
    h[..4].iter().map(|b| format!("{b:02x}")).collect()
}
