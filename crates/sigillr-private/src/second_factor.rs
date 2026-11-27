//! The second factor's private tables (FEAT-032): the pending enrolment, the live TOTP factor,
//! the recovery-code hashes and the shared attempt counter (migration `0106_second_factor.sql`).
//!
//! TOTP secrets arrive here already sealed by the KMS and recovery codes already hashed
//! (Argon2id PHC strings): no method of this module takes a plaintext secret or code. The service
//! logic (sealing, TOTP, hashing, the lockout policy) lives in `sigillr-account::second_factor`.
//! FEAT-034 adds its renewal methods to [`SecondFactorStore`].

use sigillr_model::UserId;
use sqlx::{PgPool, Row as _};
use time::{Duration, OffsetDateTime};

use crate::PrivateError;

/// A TOTP secret sealed by the KMS, and the scheme and key reference that open it.
#[derive(Clone, PartialEq, Eq)]
pub struct SealedSecret {
    /// The sealed bytes (for Transit, the `vault:vN:…` ciphertext).
    pub ct: Vec<u8>,
    /// `<scheme>:<key reference>`, e.g. `transit-v1:transit/sigillr-totp`.
    pub key_id: String,
}

impl std::fmt::Debug for SealedSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SealedSecret")
            .field("key_id", &self.key_id)
            .finish_non_exhaustive()
    }
}

/// A secret shown but not yet confirmed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingEnrolment {
    /// The sealed secret.
    pub secret: SealedSecret,
    /// When it was created.
    pub created_at: OffsetDateTime,
    /// When it stops being confirmable.
    pub expires_at: OffsetDateTime,
}

/// The live factor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LiveFactor {
    /// The sealed secret.
    pub secret: SealedSecret,
    /// The last accepted time step, against replay.
    pub last_step: Option<i64>,
    /// The generation (FEAT-034 increments it).
    pub generation: i32,
    /// When the factor was confirmed.
    pub enrolled_at: OffsetDateTime,
}

/// What the `/me/2fa` page shows: whether a factor is live, and how many codes are left.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FactorSummary {
    /// When the factor was confirmed, `None` when not enrolled.
    pub enrolled_at: Option<OffsetDateTime>,
    /// The generation, 0 when not enrolled.
    pub generation: i32,
    /// Unused recovery codes.
    pub codes_left: i64,
}

/// The attempt limits (`SIGILLR_2FA_MAX_FAILURES`, `_WINDOW`, `_LOCKOUT`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AttemptLimits {
    /// Failures within the window that lock.
    pub max_failures: u32,
    /// The counting window.
    pub window: Duration,
    /// How long a lock lasts.
    pub lockout: Duration,
}

/// The counter after a recorded failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AttemptState {
    /// Failures in the current window, this one included.
    pub failures: u32,
    /// Set when this failure reached the limit.
    pub locked_until: Option<OffsetDateTime>,
}

/// The four second-factor tables.
#[derive(Debug, Clone, Copy)]
pub struct SecondFactorStore<'a> {
    pool: &'a PgPool,
}

fn sealed_from(row: &sqlx::postgres::PgRow) -> Result<SealedSecret, PrivateError> {
    Ok(SealedSecret {
        ct: row.try_get("totp_secret_ct")?,
        key_id: row.try_get("totp_key_id")?,
    })
}

impl<'a> SecondFactorStore<'a> {
    pub(crate) fn new(pool: &'a PgPool) -> Self {
        SecondFactorStore { pool }
    }

    /// Stores a pending enrolment, replacing any earlier one of the user.
    pub async fn upsert_enrolment(
        &self,
        user: &UserId,
        secret: &SealedSecret,
        now: OffsetDateTime,
        expires_at: OffsetDateTime,
    ) -> Result<(), PrivateError> {
        sqlx::query(
            "INSERT INTO second_factor_enrolment (user_id, totp_secret_ct, totp_key_id, created_at, expires_at) \
             VALUES ($1, $2, $3, $4, $5) \
             ON CONFLICT (user_id) DO UPDATE SET totp_secret_ct = EXCLUDED.totp_secret_ct, \
               totp_key_id = EXCLUDED.totp_key_id, created_at = EXCLUDED.created_at, \
               expires_at = EXCLUDED.expires_at",
        )
        .bind(user.as_str())
        .bind(&secret.ct)
        .bind(&secret.key_id)
        .bind(now)
        .bind(expires_at)
        .execute(self.pool)
        .await?;
        Ok(())
    }

    /// The user's pending enrolment, if one exists and has not expired at `now`.
    pub async fn pending_enrolment(
        &self,
        user: &UserId,
        now: OffsetDateTime,
    ) -> Result<Option<PendingEnrolment>, PrivateError> {
        let row = sqlx::query(
            "SELECT totp_secret_ct, totp_key_id, created_at, expires_at \
             FROM second_factor_enrolment WHERE user_id = $1 AND expires_at > $2",
        )
        .bind(user.as_str())
        .bind(now)
        .fetch_optional(self.pool)
        .await?;
        row.map(|r| {
            Ok(PendingEnrolment {
                secret: sealed_from(&r)?,
                created_at: r.try_get("created_at")?,
                expires_at: r.try_get("expires_at")?,
            })
        })
        .transpose()
    }

    /// Confirms an enrolment in one transaction: inserts the live factor (with `last_step`),
    /// deletes the pending row, and inserts the recovery-code hashes `(slot, PHC)`. Returns
    /// `false`, writing nothing, when the user already has a live factor (a concurrent confirm won).
    pub async fn confirm(
        &self,
        user: &UserId,
        secret: &SealedSecret,
        last_step: i64,
        codes: &[(i16, String)],
        now: OffsetDateTime,
    ) -> Result<bool, PrivateError> {
        let mut tx = self.pool.begin().await?;
        let inserted = sqlx::query(
            "INSERT INTO second_factor (user_id, totp_secret_ct, totp_key_id, totp_last_step, enrolled_at) \
             VALUES ($1, $2, $3, $4, $5) ON CONFLICT (user_id) DO NOTHING",
        )
        .bind(user.as_str())
        .bind(&secret.ct)
        .bind(&secret.key_id)
        .bind(last_step)
        .bind(now)
        .execute(&mut *tx)
        .await?
        .rows_affected();
        if inserted == 0 {
            tx.rollback().await?;
            return Ok(false);
        }
        sqlx::query("DELETE FROM second_factor_enrolment WHERE user_id = $1")
            .bind(user.as_str())
            .execute(&mut *tx)
            .await?;
        sqlx::query("DELETE FROM recovery_codes WHERE user_id = $1")
            .bind(user.as_str())
            .execute(&mut *tx)
            .await?;
        for (slot, phc) in codes {
            sqlx::query("INSERT INTO recovery_codes (user_id, slot, phc) VALUES ($1, $2, $3)")
                .bind(user.as_str())
                .bind(*slot)
                .bind(phc)
                .execute(&mut *tx)
                .await?;
        }
        tx.commit().await?;
        tracing::info!("second factor enrolled");
        Ok(true)
    }

    /// The user's live factor.
    pub async fn live(&self, user: &UserId) -> Result<Option<LiveFactor>, PrivateError> {
        let row = sqlx::query(
            "SELECT totp_secret_ct, totp_key_id, totp_last_step, generation, enrolled_at \
             FROM second_factor WHERE user_id = $1",
        )
        .bind(user.as_str())
        .fetch_optional(self.pool)
        .await?;
        row.map(|r| {
            Ok(LiveFactor {
                secret: sealed_from(&r)?,
                last_step: r.try_get("totp_last_step")?,
                generation: r.try_get("generation")?,
                enrolled_at: r.try_get("enrolled_at")?,
            })
        })
        .transpose()
    }

    /// Accepts time step `step` once: `true` when it is later than the last accepted step (and
    /// records it), `false` on a replay or when the user has no live factor.
    pub async fn accept_step(&self, user: &UserId, step: i64) -> Result<bool, PrivateError> {
        let changed = sqlx::query(
            "UPDATE second_factor SET totp_last_step = $2 \
             WHERE user_id = $1 AND (totp_last_step IS NULL OR totp_last_step < $2)",
        )
        .bind(user.as_str())
        .bind(step)
        .execute(self.pool)
        .await?
        .rows_affected();
        Ok(changed == 1)
    }

    /// The PHC string of the user's unused recovery code in `slot`.
    pub async fn unused_code(
        &self,
        user: &UserId,
        slot: i16,
    ) -> Result<Option<String>, PrivateError> {
        Ok(sqlx::query_scalar(
            "SELECT phc FROM recovery_codes WHERE user_id = $1 AND slot = $2 AND used_at IS NULL",
        )
        .bind(user.as_str())
        .bind(slot)
        .fetch_optional(self.pool)
        .await?)
    }

    /// Marks the code in `slot` used: `true` for the one caller that used it (single use).
    pub async fn use_code(
        &self,
        user: &UserId,
        slot: i16,
        now: OffsetDateTime,
    ) -> Result<bool, PrivateError> {
        let changed = sqlx::query(
            "UPDATE recovery_codes SET used_at = $3 \
             WHERE user_id = $1 AND slot = $2 AND used_at IS NULL",
        )
        .bind(user.as_str())
        .bind(slot)
        .bind(now)
        .execute(self.pool)
        .await?
        .rows_affected();
        Ok(changed == 1)
    }

    /// Sets a used code back to unused; only for FEAT-033's compensation when its commit fails.
    pub async fn release_code(&self, user: &UserId, slot: i16) -> Result<bool, PrivateError> {
        let changed = sqlx::query(
            "UPDATE recovery_codes SET used_at = NULL \
             WHERE user_id = $1 AND slot = $2 AND used_at IS NOT NULL",
        )
        .bind(user.as_str())
        .bind(slot)
        .execute(self.pool)
        .await?
        .rows_affected();
        Ok(changed == 1)
    }

    /// Whether a factor is live, its generation and how many codes are left.
    pub async fn summary(&self, user: &UserId) -> Result<FactorSummary, PrivateError> {
        let row = sqlx::query(
            "SELECT f.enrolled_at, f.generation, \
               (SELECT count(*) FROM recovery_codes c WHERE c.user_id = $1 AND c.used_at IS NULL) AS left_ \
             FROM (SELECT 1) AS one LEFT JOIN second_factor f ON f.user_id = $1",
        )
        .bind(user.as_str())
        .fetch_one(self.pool)
        .await?;
        let generation: Option<i32> = row.try_get("generation")?;
        Ok(FactorSummary {
            enrolled_at: row.try_get("enrolled_at")?,
            generation: generation.unwrap_or(0),
            codes_left: row.try_get("left_")?,
        })
    }

    /// The end of the lock on `subject`, if it is locked at `now`.
    pub async fn locked_until(
        &self,
        subject: &str,
        now: OffsetDateTime,
    ) -> Result<Option<OffsetDateTime>, PrivateError> {
        Ok(sqlx::query_scalar(
            "SELECT locked_until FROM second_factor_attempts WHERE subject = $1 AND locked_until > $2",
        )
        .bind(subject)
        .bind(now)
        .fetch_optional(self.pool)
        .await?
        .flatten())
    }

    /// Records one failure on `subject`: a window older than `limits.window` restarts at 1; when
    /// the count reaches `limits.max_failures` the subject is locked until `now + limits.lockout`.
    pub async fn record_failure(
        &self,
        subject: &str,
        user: &UserId,
        limits: AttemptLimits,
        now: OffsetDateTime,
    ) -> Result<AttemptState, PrivateError> {
        let mut tx = self.pool.begin().await?;
        let failures: i32 = sqlx::query_scalar(
            "INSERT INTO second_factor_attempts (subject, user_id, failures, window_started_at) \
             VALUES ($1, $2, 1, $3) \
             ON CONFLICT (subject) DO UPDATE SET \
               failures = CASE WHEN second_factor_attempts.window_started_at + $4 <= $3 THEN 1 \
                               ELSE second_factor_attempts.failures + 1 END, \
               window_started_at = CASE WHEN second_factor_attempts.window_started_at + $4 <= $3 THEN $3 \
                                        ELSE second_factor_attempts.window_started_at END \
             RETURNING failures",
        )
        .bind(subject)
        .bind(user.as_str())
        .bind(now)
        .bind(limits.window)
        .fetch_one(&mut *tx)
        .await?;
        let failures = u32::try_from(failures).unwrap_or(0);
        let mut locked_until = None;
        if failures >= limits.max_failures {
            let until = now + limits.lockout;
            sqlx::query("UPDATE second_factor_attempts SET locked_until = $2 WHERE subject = $1")
                .bind(subject)
                .bind(until)
                .execute(&mut *tx)
                .await?;
            locked_until = Some(until);
        }
        tx.commit().await?;
        Ok(AttemptState {
            failures,
            locked_until,
        })
    }

    /// Clears the counter of `subject` after a success.
    pub async fn clear_attempts(&self, subject: &str) -> Result<(), PrivateError> {
        sqlx::query("DELETE FROM second_factor_attempts WHERE subject = $1")
            .bind(subject)
            .execute(self.pool)
            .await?;
        Ok(())
    }

    /// Deletes pending enrolments expired at `now` (for `oidc-gc`, FEAT-019); returns how many.
    pub async fn delete_expired_enrolments(
        &self,
        now: OffsetDateTime,
    ) -> Result<u64, PrivateError> {
        Ok(
            sqlx::query("DELETE FROM second_factor_enrolment WHERE expires_at <= $1")
                .bind(now)
                .execute(self.pool)
                .await?
                .rows_affected(),
        )
    }
}
