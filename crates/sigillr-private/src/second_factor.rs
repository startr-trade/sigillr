//! The second factor's private tables (FEAT-032): the pending enrolment, the live TOTP factor,
//! the recovery-code hashes and the shared attempt counter (migration `0106_second_factor.sql`).
//!
//! TOTP secrets arrive here already sealed by the KMS and recovery codes already hashed
//! (Argon2id PHC strings): no method of this module takes a plaintext secret or code. The service
//! logic (sealing, TOTP, hashing, the lockout policy) lives in `sigillr-account::second_factor`.
//! FEAT-034 adds its renewal methods to [`SecondFactorStore`].

use sigillr_model::UserId;
use sigillr_pg::Row;
use time::{Duration, OffsetDateTime};

use crate::op_outbox::{NewOutboxRow, insert_in};
use crate::{PrivateError, col};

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

/// New factors shown but not yet confirmed (FEAT-034).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingRenewal {
    /// The new secret, sealed.
    pub secret: SealedSecret,
    /// The 10 new recovery-code PHC strings, in slot order.
    pub recovery_phc: Vec<String>,
    /// When it was created.
    pub created_at: OffsetDateTime,
    /// When it stops being confirmable.
    pub expires_at: OffsetDateTime,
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
    pool: &'a sigillr_pg::Pool,
}

fn sealed_from(row: &Row) -> Result<SealedSecret, PrivateError> {
    Ok(SealedSecret {
        ct: col(row, "totp_secret_ct")?,
        key_id: col(row, "totp_key_id")?,
    })
}

impl<'a> SecondFactorStore<'a> {
    pub(crate) fn new(pool: &'a sigillr_pg::Pool) -> Self {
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
        let c = self.pool.get().await?;
        let st = c
            .prepare_cached(
                "INSERT INTO second_factor_enrolment (user_id, totp_secret_ct, totp_key_id, created_at, expires_at) \
                 VALUES ($1, $2, $3, $4, $5) \
                 ON CONFLICT (user_id) DO UPDATE SET totp_secret_ct = EXCLUDED.totp_secret_ct, \
                   totp_key_id = EXCLUDED.totp_key_id, created_at = EXCLUDED.created_at, \
                   expires_at = EXCLUDED.expires_at",
            )
            .await?;
        c.execute(
            &st,
            &[
                &user.as_str(),
                &secret.ct,
                &secret.key_id,
                &now,
                &expires_at,
            ],
        )
        .await?;
        Ok(())
    }

    /// The user's pending enrolment, if one exists and has not expired at `now`.
    pub async fn pending_enrolment(
        &self,
        user: &UserId,
        now: OffsetDateTime,
    ) -> Result<Option<PendingEnrolment>, PrivateError> {
        let c = self.pool.get().await?;
        let st = c
            .prepare_cached(
                "SELECT totp_secret_ct, totp_key_id, created_at, expires_at \
                 FROM second_factor_enrolment WHERE user_id = $1 AND expires_at > $2",
            )
            .await?;
        let row = c.query_opt(&st, &[&user.as_str(), &now]).await?;
        row.map(|r| {
            Ok(PendingEnrolment {
                secret: sealed_from(&r)?,
                created_at: col(&r, "created_at")?,
                expires_at: col(&r, "expires_at")?,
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
        let mut c = self.pool.get().await?;
        let tx = c.transaction().await?;
        let st = tx
            .prepare_cached(
                "INSERT INTO second_factor (user_id, totp_secret_ct, totp_key_id, totp_last_step, enrolled_at) \
                 VALUES ($1, $2, $3, $4, $5) ON CONFLICT (user_id) DO NOTHING",
            )
            .await?;
        let inserted = tx
            .execute(
                &st,
                &[&user.as_str(), &secret.ct, &secret.key_id, &last_step, &now],
            )
            .await?;
        if inserted == 0 {
            tx.rollback().await?;
            return Ok(false);
        }
        let st = tx
            .prepare_cached("DELETE FROM second_factor_enrolment WHERE user_id = $1")
            .await?;
        tx.execute(&st, &[&user.as_str()]).await?;
        let st = tx
            .prepare_cached("DELETE FROM recovery_codes WHERE user_id = $1")
            .await?;
        tx.execute(&st, &[&user.as_str()]).await?;
        let st = tx
            .prepare_cached("INSERT INTO recovery_codes (user_id, slot, phc) VALUES ($1, $2, $3)")
            .await?;
        for (slot, phc) in codes {
            tx.execute(&st, &[&user.as_str(), slot, phc]).await?;
        }
        tx.commit().await?;
        tracing::info!("second factor enrolled");
        Ok(true)
    }

    /// The user's live factor.
    pub async fn live(&self, user: &UserId) -> Result<Option<LiveFactor>, PrivateError> {
        let c = self.pool.get().await?;
        let st = c
            .prepare_cached(
                "SELECT totp_secret_ct, totp_key_id, totp_last_step, generation, enrolled_at \
                 FROM second_factor WHERE user_id = $1",
            )
            .await?;
        let row = c.query_opt(&st, &[&user.as_str()]).await?;
        row.map(|r| {
            Ok(LiveFactor {
                secret: sealed_from(&r)?,
                last_step: col(&r, "totp_last_step")?,
                generation: col(&r, "generation")?,
                enrolled_at: col(&r, "enrolled_at")?,
            })
        })
        .transpose()
    }

    /// Accepts time step `step` once: `true` when it is later than the last accepted step (and
    /// records it), `false` on a replay or when the user has no live factor.
    pub async fn accept_step(&self, user: &UserId, step: i64) -> Result<bool, PrivateError> {
        let c = self.pool.get().await?;
        let st = c
            .prepare_cached(
                "UPDATE second_factor SET totp_last_step = $2 \
                 WHERE user_id = $1 AND (totp_last_step IS NULL OR totp_last_step < $2)",
            )
            .await?;
        let changed = c.execute(&st, &[&user.as_str(), &step]).await?;
        Ok(changed == 1)
    }

    /// The PHC string of the user's unused recovery code in `slot`.
    pub async fn unused_code(
        &self,
        user: &UserId,
        slot: i16,
    ) -> Result<Option<String>, PrivateError> {
        let c = self.pool.get().await?;
        let st = c
            .prepare_cached(
                "SELECT phc FROM recovery_codes WHERE user_id = $1 AND slot = $2 AND used_at IS NULL",
            )
            .await?;
        let row = c.query_opt(&st, &[&user.as_str(), &slot]).await?;
        row.map(|r| -> Result<String, PrivateError> { col(&r, 0) })
            .transpose()
    }

    /// Marks the code in `slot` used: `true` for the one caller that used it (single use).
    pub async fn use_code(
        &self,
        user: &UserId,
        slot: i16,
        now: OffsetDateTime,
    ) -> Result<bool, PrivateError> {
        let c = self.pool.get().await?;
        let st = c
            .prepare_cached(
                "UPDATE recovery_codes SET used_at = $3 \
                 WHERE user_id = $1 AND slot = $2 AND used_at IS NULL",
            )
            .await?;
        let changed = c.execute(&st, &[&user.as_str(), &slot, &now]).await?;
        Ok(changed == 1)
    }

    /// Sets a used code back to unused; only for FEAT-033's compensation when its commit fails.
    pub async fn release_code(&self, user: &UserId, slot: i16) -> Result<bool, PrivateError> {
        let c = self.pool.get().await?;
        let st = c
            .prepare_cached(
                "UPDATE recovery_codes SET used_at = NULL \
                 WHERE user_id = $1 AND slot = $2 AND used_at IS NOT NULL",
            )
            .await?;
        let changed = c.execute(&st, &[&user.as_str(), &slot]).await?;
        Ok(changed == 1)
    }

    /// Whether a factor is live, its generation and how many codes are left.
    pub async fn summary(&self, user: &UserId) -> Result<FactorSummary, PrivateError> {
        let c = self.pool.get().await?;
        let st = c
            .prepare_cached(
                "SELECT f.enrolled_at, f.generation, \
                   (SELECT count(*) FROM recovery_codes c WHERE c.user_id = $1 AND c.used_at IS NULL) AS left_ \
                 FROM (SELECT 1) AS one LEFT JOIN second_factor f ON f.user_id = $1",
            )
            .await?;
        let row = c.query_one(&st, &[&user.as_str()]).await?;
        let generation: Option<i32> = col(&row, "generation")?;
        Ok(FactorSummary {
            enrolled_at: col(&row, "enrolled_at")?,
            generation: generation.unwrap_or(0),
            codes_left: col(&row, "left_")?,
        })
    }

    /// The end of the lock on `subject`, if it is locked at `now`.
    pub async fn locked_until(
        &self,
        subject: &str,
        now: OffsetDateTime,
    ) -> Result<Option<OffsetDateTime>, PrivateError> {
        let c = self.pool.get().await?;
        let st = c
            .prepare_cached(
                "SELECT locked_until FROM second_factor_attempts WHERE subject = $1 AND locked_until > $2",
            )
            .await?;
        let row = c.query_opt(&st, &[&subject, &now]).await?;
        Ok(row
            .map(|r| -> Result<Option<OffsetDateTime>, PrivateError> { col(&r, 0) })
            .transpose()?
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
        let mut c = self.pool.get().await?;
        let tx = c.transaction().await?;
        // The window is compared as `window_started_at <= now - window` (the same instants as
        // `window_started_at + window <= now`): an interval has no tokio-postgres binding.
        let st = tx
            .prepare_cached(
                "INSERT INTO second_factor_attempts (subject, user_id, failures, window_started_at) \
                 VALUES ($1, $2, 1, $3) \
                 ON CONFLICT (subject) DO UPDATE SET \
                   failures = CASE WHEN second_factor_attempts.window_started_at <= $4 THEN 1 \
                                   ELSE second_factor_attempts.failures + 1 END, \
                   window_started_at = CASE WHEN second_factor_attempts.window_started_at <= $4 THEN $3 \
                                            ELSE second_factor_attempts.window_started_at END \
                 RETURNING failures",
            )
            .await?;
        let window_open = now - limits.window;
        let failures: i32 = col(
            &tx.query_one(&st, &[&subject, &user.as_str(), &now, &window_open])
                .await?,
            0,
        )?;
        let failures = u32::try_from(failures).unwrap_or(0);
        let mut locked_until = None;
        if failures >= limits.max_failures {
            let until = now + limits.lockout;
            let st = tx
                .prepare_cached(
                    "UPDATE second_factor_attempts SET locked_until = $2 WHERE subject = $1",
                )
                .await?;
            tx.execute(&st, &[&subject, &until]).await?;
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
        let c = self.pool.get().await?;
        let st = c
            .prepare_cached("DELETE FROM second_factor_attempts WHERE subject = $1")
            .await?;
        c.execute(&st, &[&subject]).await?;
        Ok(())
    }

    // ---- FEAT-034: renewal (migration `0334_second_factor_renewal.sql`) ----

    /// Stores new factors for confirmation, replacing any earlier pending renewal of the user
    /// (expiring at `now + ttl`), and records one start for the hourly limit; start rows of the
    /// user older than one hour are deleted. One transaction.
    pub async fn put_renewal(
        &self,
        user: &UserId,
        secret: &SealedSecret,
        phc: &[String],
        now: OffsetDateTime,
        ttl: Duration,
    ) -> Result<(), PrivateError> {
        let mut c = self.pool.get().await?;
        let tx = c.transaction().await?;
        let st = tx
            .prepare_cached(
                "DELETE FROM second_factor_renewal_starts WHERE user_id = $1 AND started_at < $2",
            )
            .await?;
        tx.execute(&st, &[&user.as_str(), &(now - Duration::hours(1))])
            .await?;
        let st = tx
            .prepare_cached(
                "INSERT INTO second_factor_renewal_starts (user_id, started_at) VALUES ($1, $2)",
            )
            .await?;
        tx.execute(&st, &[&user.as_str(), &now]).await?;
        let st = tx
            .prepare_cached(
                "INSERT INTO second_factor_renewal \
                   (user_id, totp_secret_ct, totp_key_id, recovery_phc, created_at, expires_at) \
                 VALUES ($1, $2, $3, $4, $5, $6) \
                 ON CONFLICT (user_id) DO UPDATE SET totp_secret_ct = EXCLUDED.totp_secret_ct, \
                   totp_key_id = EXCLUDED.totp_key_id, recovery_phc = EXCLUDED.recovery_phc, \
                   created_at = EXCLUDED.created_at, expires_at = EXCLUDED.expires_at",
            )
            .await?;
        tx.execute(
            &st,
            &[
                &user.as_str(),
                &secret.ct,
                &secret.key_id,
                &phc,
                &now,
                &(now + ttl),
            ],
        )
        .await?;
        tx.commit().await?;
        Ok(())
    }

    /// The user's pending renewal, expired or not.
    pub async fn renewal(&self, user: &UserId) -> Result<Option<PendingRenewal>, PrivateError> {
        let c = self.pool.get().await?;
        let st = c
            .prepare_cached(
                "SELECT totp_secret_ct, totp_key_id, recovery_phc, created_at, expires_at \
                 FROM second_factor_renewal WHERE user_id = $1",
            )
            .await?;
        let row = c.query_opt(&st, &[&user.as_str()]).await?;
        row.map(|r| {
            Ok(PendingRenewal {
                secret: sealed_from(&r)?,
                recovery_phc: col(&r, "recovery_phc")?,
                created_at: col(&r, "created_at")?,
                expires_at: col(&r, "expires_at")?,
            })
        })
        .transpose()
    }

    /// Swaps in the pending renewal, in one transaction: takes the pending row `FOR UPDATE`
    /// (unexpired at `now`), replaces the live secret and sets its last step to `matched_step`,
    /// adds 1 to `generation`, replaces all recovery codes with the pending ones, deletes the
    /// pending row and queues `outbox` (its payload's `generation`, when it is an object, set to
    /// the new generation). Returns the new generation; `None`, writing nothing, when there is no
    /// unexpired pending row (a concurrent confirm won) or no live factor.
    pub async fn complete_renewal(
        &self,
        user: &UserId,
        matched_step: i64,
        outbox: NewOutboxRow,
        now: OffsetDateTime,
    ) -> Result<Option<u32>, PrivateError> {
        let mut c = self.pool.get().await?;
        let tx = c.transaction().await?;
        let st = tx
            .prepare_cached(
                "SELECT totp_secret_ct, totp_key_id, recovery_phc FROM second_factor_renewal \
                 WHERE user_id = $1 AND expires_at > $2 FOR UPDATE",
            )
            .await?;
        let Some(pending) = tx.query_opt(&st, &[&user.as_str(), &now]).await? else {
            tx.rollback().await?;
            return Ok(None);
        };
        let secret = sealed_from(&pending)?;
        let phc: Vec<String> = col(&pending, "recovery_phc")?;
        let st = tx
            .prepare_cached(
                "UPDATE second_factor SET totp_secret_ct = $2, totp_key_id = $3, totp_last_step = $4, \
                   generation = generation + 1 WHERE user_id = $1 RETURNING generation",
            )
            .await?;
        let Some(generation) = tx
            .query_opt(
                &st,
                &[&user.as_str(), &secret.ct, &secret.key_id, &matched_step],
            )
            .await?
        else {
            tx.rollback().await?;
            return Ok(None);
        };
        let generation: i32 = col(&generation, 0)?;
        let st = tx
            .prepare_cached("DELETE FROM recovery_codes WHERE user_id = $1")
            .await?;
        tx.execute(&st, &[&user.as_str()]).await?;
        let st = tx
            .prepare_cached("INSERT INTO recovery_codes (user_id, slot, phc) VALUES ($1, $2, $3)")
            .await?;
        for (slot, p) in phc.iter().enumerate() {
            let slot = i16::try_from(slot)
                .map_err(|_| PrivateError::Corrupt("too many recovery codes".into()))?;
            tx.execute(&st, &[&user.as_str(), &slot, p]).await?;
        }
        let st = tx
            .prepare_cached("DELETE FROM second_factor_renewal WHERE user_id = $1")
            .await?;
        tx.execute(&st, &[&user.as_str()]).await?;
        let generation = u32::try_from(generation)
            .map_err(|_| PrivateError::Corrupt(format!("generation {generation}")))?;
        let mut outbox = outbox;
        if let Some(o) = outbox.payload.as_object_mut() {
            o.insert("generation".into(), generation.into());
        }
        insert_in(&tx, &outbox).await?;
        tx.commit().await?;
        tracing::info!(generation, "second factor renewed");
        Ok(Some(generation))
    }

    /// How many renewals the user started at or after `since`.
    pub async fn renewals_started_since(
        &self,
        user: &UserId,
        since: OffsetDateTime,
    ) -> Result<u32, PrivateError> {
        let c = self.pool.get().await?;
        let st = c
            .prepare_cached(
                "SELECT count(*) FROM second_factor_renewal_starts WHERE user_id = $1 AND started_at >= $2",
            )
            .await?;
        let row = c.query_one(&st, &[&user.as_str(), &since]).await?;
        let n: i64 = col(&row, 0)?;
        Ok(u32::try_from(n).unwrap_or(u32::MAX))
    }

    /// Deletes pending enrolments expired at `now` (for `oidc-gc`, FEAT-019); returns how many.
    pub async fn delete_expired_enrolments(
        &self,
        now: OffsetDateTime,
    ) -> Result<u64, PrivateError> {
        let c = self.pool.get().await?;
        let st = c
            .prepare_cached("DELETE FROM second_factor_enrolment WHERE expires_at <= $1")
            .await?;
        Ok(c.execute(&st, &[&now]).await?)
    }
}

#[cfg(test)]
mod tests {
    //! FEAT-034's renewal statements against PostgreSQL (`make test-pg`).

    use super::*;
    use crate::{PrivateConfig, PrivateStore};
    use secrecy::SecretString;
    use sigillr_testkit::fixtures::user_id;
    use sigillr_testkit::pg::TestDb;
    use uuid::Uuid;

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

    fn sealed(tag: &str) -> SealedSecret {
        SealedSecret {
            ct: format!("vault:v1:{tag}").into_bytes(),
            key_id: "transit-v1:transit/sigillr-totp".to_owned(),
        }
    }

    fn phc(tag: &str) -> Vec<String> {
        (0..10)
            .map(|i| format!("$argon2id$v=19${tag}{i}"))
            .collect()
    }

    fn outbox(user: &UserId, at: OffsetDateTime) -> NewOutboxRow {
        NewOutboxRow {
            id: Uuid::new_v4(),
            user_id: user.clone(),
            kind: "renew-2fa".into(),
            payload: serde_json::json!({"authorised_by": "sha256:k", "generation": 0, "ack": null}),
            created_at: at,
        }
    }

    /// An enrolled user with the `old` secret and codes.
    async fn enrolled(s: &PrivateStore, u: &UserId, t: OffsetDateTime) {
        let codes: Vec<(i16, String)> = phc("old")
            .into_iter()
            .enumerate()
            .map(|(i, p)| (i16::try_from(i).unwrap(), p))
            .collect();
        assert!(
            s.second_factor()
                .confirm(u, &sealed("old"), 100, &codes, t)
                .await
                .unwrap()
        );
    }

    async fn codes_of(s: &PrivateStore, u: &UserId) -> Vec<Option<String>> {
        let mut out = Vec::new();
        for slot in 0..10 {
            out.push(s.second_factor().unused_code(u, slot).await.unwrap());
        }
        out
    }

    #[tokio::test]
    #[ignore = "needs PostgreSQL: make test-pg"]
    async fn renewal_swap_is_atomic() {
        let db = TestDb::new();
        let s = store(&db).await;
        let sf = s.second_factor();
        let u = user_id(1);
        let t = now();
        enrolled(&s, &u, t).await;
        sf.use_code(&u, 4, t).await.unwrap();
        sf.put_renewal(&u, &sealed("new"), &phc("new"), t, Duration::minutes(10))
            .await
            .unwrap();
        // The old factors still work while the renewal is pending.
        assert_eq!(sf.live(&u).await.unwrap().unwrap().secret, sealed("old"));

        // A failing outbox insert (a duplicate id) rolls the whole swap back.
        let dup = outbox(&u, t);
        s.op_outbox().insert(&dup).await.unwrap();
        let err = sf.complete_renewal(&u, 200, dup.clone(), t).await;
        assert!(matches!(err, Err(PrivateError::Conflict(_))), "{err:?}");
        let live = sf.live(&u).await.unwrap().unwrap();
        assert_eq!(live.secret, sealed("old"));
        assert_eq!(live.generation, 1);
        assert_eq!(live.last_step, Some(100));
        let mut old = phc("old").into_iter().map(Some).collect::<Vec<_>>();
        old[4] = None;
        assert_eq!(codes_of(&s, &u).await, old);
        assert!(sf.renewal(&u).await.unwrap().is_some());

        // The swap: secret, step, generation, every code, the pending row and the outbox row.
        let row = outbox(&u, t);
        assert_eq!(
            sf.complete_renewal(&u, 200, row.clone(), t).await.unwrap(),
            Some(2)
        );
        let live = sf.live(&u).await.unwrap().unwrap();
        assert_eq!(live.secret, sealed("new"));
        assert_eq!(live.generation, 2);
        assert_eq!(live.last_step, Some(200));
        assert_eq!(
            codes_of(&s, &u).await,
            phc("new").into_iter().map(Some).collect::<Vec<_>>()
        );
        assert!(sf.renewal(&u).await.unwrap().is_none());
        let queued = s.op_outbox().get(row.id).await.unwrap().unwrap();
        assert_eq!(queued.payload["generation"], 2);
        assert_eq!(queued.committed_at, None);
        // A second confirm (the loser of a race) finds nothing pending and writes nothing.
        assert_eq!(
            sf.complete_renewal(&u, 300, outbox(&u, t), t)
                .await
                .unwrap(),
            None
        );
        assert_eq!(sf.live(&u).await.unwrap().unwrap().generation, 2);
        // Without a live factor nothing is swapped.
        let v = user_id(2);
        sf.put_renewal(&v, &sealed("x"), &phc("x"), t, Duration::minutes(10))
            .await
            .unwrap();
        assert_eq!(
            sf.complete_renewal(&v, 1, outbox(&v, t), t).await.unwrap(),
            None
        );
        assert!(sf.renewal(&v).await.unwrap().is_some());
        // delete_user removes the renewal tables' rows too.
        s.delete_user(&v).await.unwrap();
        assert!(sf.renewal(&v).await.unwrap().is_none());
        assert_eq!(
            sf.renewals_started_since(&v, t - Duration::days(1))
                .await
                .unwrap(),
            0
        );
    }

    #[tokio::test]
    #[ignore = "needs PostgreSQL: make test-pg"]
    async fn pending_renewal_expires() {
        let db = TestDb::new();
        let s = store(&db).await;
        let sf = s.second_factor();
        let u = user_id(1);
        let t = now();
        enrolled(&s, &u, t).await;
        let ttl = Duration::minutes(10);
        sf.put_renewal(&u, &sealed("a"), &phc("a"), t, ttl)
            .await
            .unwrap();
        let p = sf.renewal(&u).await.unwrap().unwrap();
        assert_eq!(p.expires_at, t + ttl);
        assert_eq!(p.recovery_phc, phc("a"));
        // Past its expiry it cannot be confirmed, and the old factor stands.
        let late = t + ttl;
        assert_eq!(
            sf.complete_renewal(&u, 5, outbox(&u, late), late)
                .await
                .unwrap(),
            None
        );
        assert_eq!(sf.live(&u).await.unwrap().unwrap().secret, sealed("old"));
        // A new begin replaces it.
        let t2 = late + Duration::seconds(1);
        sf.put_renewal(&u, &sealed("b"), &phc("b"), t2, ttl)
            .await
            .unwrap();
        let p = sf.renewal(&u).await.unwrap().unwrap();
        assert_eq!(p.secret, sealed("b"));
        assert_eq!(p.expires_at, t2 + ttl);
        assert_eq!(
            sf.complete_renewal(&u, 5, outbox(&u, t2), t2)
                .await
                .unwrap(),
            Some(2)
        );
        assert_eq!(sf.live(&u).await.unwrap().unwrap().secret, sealed("b"));
    }

    #[tokio::test]
    #[ignore = "needs PostgreSQL: make test-pg"]
    async fn renewal_rate_limited() {
        let db = TestDb::new();
        let s = store(&db).await;
        let sf = s.second_factor();
        let u = user_id(1);
        let other = user_id(2);
        let t = now();
        let ttl = Duration::minutes(10);
        for i in 0..3 {
            sf.put_renewal(&u, &sealed("a"), &phc("a"), t + Duration::minutes(i), ttl)
                .await
                .unwrap();
        }
        let hour = Duration::hours(1);
        let at = t + Duration::minutes(2);
        assert_eq!(sf.renewals_started_since(&u, at - hour).await.unwrap(), 3);
        assert_eq!(
            sf.renewals_started_since(&other, at - hour).await.unwrap(),
            0
        );
        // Starts older than an hour stop counting, and the next start deletes them.
        let later = t + Duration::minutes(61);
        assert_eq!(
            sf.renewals_started_since(&u, later - hour).await.unwrap(),
            2
        );
        sf.put_renewal(&u, &sealed("a"), &phc("a"), later, ttl)
            .await
            .unwrap();
        assert_eq!(
            sf.renewals_started_since(&u, t - Duration::days(1))
                .await
                .unwrap(),
            3
        );
    }
}
