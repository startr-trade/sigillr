//! Renewing the second factor with the certificate (FEAT-034).
//!
//! A person logged in with a bound, valid certificate replaces their TOTP secret and recovery
//! codes in two steps: [`begin_renewal`] shows new factors once (the old ones keep working);
//! [`complete_renewal`], with a code from the new entry, swaps them in FEAT-032's tables in one
//! transaction together with an op-outbox row, then [`flush_op_outbox`] commits the public
//! `renew-2fa` operation. If the registry is unavailable the swap stands and the
//! `op-outbox-flush` job ([`outbox_job`]) commits it later.

use std::sync::Arc;

use sigillr_model::{Actor, AuditEvent, By, Mapping, OpKind, Subject, UserId};
use sigillr_pki::{SealPurpose, SealerKind};
use sigillr_private::{NewOutboxRow, OutboxRow, PrivateError, SealedSecret};
use sigillr_store::StoreError;
use time::{Duration, OffsetDateTime};
use zeroize::Zeroizing;

use crate::login::LoggedIn;
use crate::notice::{self, NoticeAck};
use crate::publish::{PublishTarget, ack_state, publish};
use crate::second_factor::{
    self, AttemptScope, FactorError, SecondFactor, TOTP_SECRET_BYTES, generate_recovery_codes_with,
    totp_shaped,
};
use crate::totp::matching_step;
use crate::{AccountDeps, Job, JobError};

/// The op kind of a second-factor renewal.
pub const RENEW_2FA: OpKind = OpKind::new_static("renew-2fa");

/// The audit kind of a completed renewal.
pub const TWO_FA_RENEWED: &str = "2fa.renewed";

/// The scheduler job that commits queued operations (`sigillr jobs run op-outbox-flush`).
pub const OUTBOX_JOB: &str = "op-outbox-flush";

/// How often [`outbox_job`] runs.
pub const OUTBOX_EVERY: std::time::Duration = std::time::Duration::from_secs(30);

/// Rows read per flush.
const FLUSH_BATCH: i64 = 100;

/// The default of `SIGILLR_2FA_RENEW_PENDING_TTL_SECS`: long enough to scan a QR code and type a
/// code (a placeholder).
pub const DEFAULT_PENDING_TTL: Duration = Duration::seconds(600);

/// The default of `SIGILLR_2FA_RENEW_PER_HOUR`: stops a stolen certificate cycling factors (a
/// placeholder; no benchmark applies).
pub const DEFAULT_PER_HOUR: u32 = 3;

/// The renewal settings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RenewalConfig {
    /// How long new factors can be confirmed (`SIGILLR_2FA_RENEW_PENDING_TTL_SECS`).
    pub pending_ttl: Duration,
    /// Renewal starts allowed per identity per hour (`SIGILLR_2FA_RENEW_PER_HOUR`).
    pub per_hour: u32,
}

impl Default for RenewalConfig {
    fn default() -> Self {
        RenewalConfig {
            pending_ttl: DEFAULT_PENDING_TTL,
            per_hour: DEFAULT_PER_HOUR,
        }
    }
}

/// The new factors, shown once by the begin step.
pub struct NewFactors {
    /// The `otpauth://` URI of the new secret.
    pub totp_uri: Zeroizing<String>,
    /// Its QR code, an inline SVG.
    pub qr_svg: Zeroizing<String>,
    /// The 10 new recovery codes.
    pub recovery_codes: Zeroizing<Vec<String>>,
}

impl std::fmt::Debug for NewFactors {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("NewFactors(…redacted)")
    }
}

/// Why a renewal step was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RenewalError {
    /// The identity has no second factor to renew (it enrols instead).
    #[error("no second factor is set up")]
    NotEnrolled,
    /// No renewal was begun (or another confirm took it).
    #[error("no renewal is waiting for confirmation")]
    NoPending,
    /// The new factors were shown too long ago; begin again.
    #[error("the renewal expired; start again")]
    Expired,
    /// The code is not from the new entry (or not a code).
    #[error("the code is not valid")]
    WrongCode,
    /// Too many failed second-factor checks.
    #[error("too many attempts; locked until {until}")]
    Locked {
        /// When the lock ends.
        until: OffsetDateTime,
    },
    /// Too many renewals begun in the last hour.
    #[error("too many renewals; try again later")]
    RateLimited,
    /// The current permanence notice must be acknowledged first; nothing changed.
    #[error("the permanence notice must be acknowledged first")]
    NoticeRequired,
    /// The TOTP sealer is not a KMS: two-factor is not available on this instance.
    #[error("two-factor is not available on this instance")]
    KmsRequired,
    /// The private store, the key service or the registry could not be read; nothing changed.
    #[error("unavailable")]
    StoreUnavailable,
}

impl From<FactorError> for RenewalError {
    fn from(e: FactorError) -> Self {
        match e {
            FactorError::NotEnrolled => RenewalError::NotEnrolled,
            FactorError::WrongCode => RenewalError::WrongCode,
            FactorError::Locked { until } => RenewalError::Locked { until },
            FactorError::KmsRequired => RenewalError::KmsRequired,
            FactorError::NoPendingEnrolment => RenewalError::NoPending,
            FactorError::AlreadyEnrolled | FactorError::Kms(_) | FactorError::Store(_) => {
                tracing::warn!(error = %e, "second-factor renewal unavailable");
                RenewalError::StoreUnavailable
            }
        }
    }
}

fn unavailable(e: impl std::fmt::Display) -> RenewalError {
    tracing::warn!(error = %e, "second-factor renewal unavailable");
    RenewalError::StoreUnavailable
}

/// The begin step: refuses an identity with no live factor (`NotEnrolled`), a sealer that is not
/// a KMS (`KmsRequired`) and more than `per_hour` starts in the last hour (`RateLimited`); then
/// makes a 20-byte secret sealed by the KMS sealer (purpose `TotpSecret`, context the user_id) and
/// 10 recovery codes (FEAT-032's generator and cost), and stores them pending (replacing any
/// earlier pending renewal, expiring after `pending_ttl`). The old factors are untouched.
pub async fn begin_renewal(d: &AccountDeps, who: &LoggedIn) -> Result<NewFactors, RenewalError> {
    let user = &who.user_id;
    let sf = SecondFactor::of(d);
    if !second_factor::status(d, user)
        .await
        .map_err(unavailable)?
        .enrolled()
    {
        return Err(RenewalError::NotEnrolled);
    }
    if d.sealer.kind() != SealerKind::Kms {
        return Err(RenewalError::KmsRequired);
    }
    let now = d.clock.now();
    let cfg = d.cfg.renewal;
    let started = d
        .private
        .second_factor()
        .renewals_started_since(user, now - Duration::hours(1))
        .await
        .map_err(unavailable)?;
    if started >= cfg.per_hour {
        tracing::info!(result = "rate_limited", "second-factor renewal refused");
        return Err(RenewalError::RateLimited);
    }
    let secret = Zeroizing::new(sigillr_pki::crypto::random_bytes::<TOTP_SECRET_BYTES>());
    let sealed = d
        .sealer
        .seal(
            SealPurpose::TotpSecret,
            user.as_str().as_bytes(),
            &secret[..],
        )
        .await
        .map_err(unavailable)?;
    let stored = SealedSecret {
        key_id: format!("{}:{}", sealed.scheme, d.cfg.second_factor.key_ref),
        ct: sealed.bytes,
    };
    let params = d.cfg.second_factor.hash;
    let (codes, mut rows) = sf.slow(move || generate_recovery_codes_with(&params)).await;
    rows.sort_by_key(|(slot, _)| *slot);
    let phc: Vec<String> = rows.into_iter().map(|(_, p)| p).collect();
    d.private
        .second_factor()
        .put_renewal(user, &stored, &phc, now, cfg.pending_ttl)
        .await
        .map_err(unavailable)?;
    let shown = sf.enrolment_of(user, &secret[..]);
    tracing::info!(result = "begun", "second-factor renewal begun");
    Ok(NewFactors {
        totp_uri: shown.uri,
        qr_svg: shown.qr_svg,
        recovery_codes: codes,
    })
}

/// The confirm step: the permanence notice first (`NoticeRequired`), then the shared lockout
/// (`AttemptScope::Signed`, `Locked`); the pending renewal (`NoPending`, `Expired`); a code not
/// of six digits is refused without counting, a code that does not match the new secret (one
/// 30 s step either side) counts as a failure (`WrongCode`, or `Locked` on the attempt that
/// locks). Then one transaction swaps the secret and its last step, all 10 recovery codes and
/// `generation + 1`, deletes the pending row and queues the `renew-2fa` op; the op is then
/// committed by [`flush_op_outbox`] (or later by the job), `2fa.renewed` is emitted and the
/// renewal counted. Returns the new generation.
pub async fn complete_renewal(
    d: &AccountDeps,
    who: &LoggedIn,
    code: &str,
    ack: Option<&NoticeAck>,
) -> Result<u32, RenewalError> {
    let user = &who.user_id;
    let (acknowledged, _) = ack_state(d, user).await.map_err(unavailable)?;
    notice::require(acknowledged, ack).map_err(|_| RenewalError::NoticeRequired)?;
    let sf = SecondFactor::of(d);
    let now = d.clock.now();
    let subject = AttemptScope::Signed.subject(user);
    sf.guard(&subject, now).await?;
    let pending = d
        .private
        .second_factor()
        .renewal(user)
        .await
        .map_err(unavailable)?
        .ok_or(RenewalError::NoPending)?;
    if pending.expires_at <= now {
        return Err(RenewalError::Expired);
    }
    let code = code.trim();
    if !totp_shaped(code) {
        return Err(RenewalError::WrongCode);
    }
    let secret = sf.open(user, &pending.secret).await?;
    let Some(step) = matching_step(&secret, code, now) else {
        return Err(sf.fail(&subject, user, now).await.into());
    };
    let payload = RenewPayload {
        authorised_by: who.key_fingerprint.to_string(),
        generation: 0,
        ack: ack.cloned(),
    };
    let row = NewOutboxRow {
        id: uuid::Uuid::new_v4(),
        user_id: user.clone(),
        kind: RENEW_2FA.as_str().to_owned(),
        payload: payload.to_json(),
        created_at: now,
    };
    let step = i64::try_from(step).unwrap_or(i64::MAX);
    let generation = d
        .private
        .second_factor()
        .complete_renewal(user, step, row, now)
        .await
        .map_err(unavailable)?
        .ok_or(RenewalError::NoPending)?;
    if let Err(e) = d.private.second_factor().clear_attempts(&subject).await {
        tracing::warn!(error = %e, "attempt counter not cleared after a renewal");
    }
    match flush_op_outbox(d, Some(user)).await {
        Ok(_) => {}
        Err(e) => tracing::warn!(error = %e, "renew-2fa op left to the outbox job"),
    }
    d.metrics.second_factor_renewal();
    d.audit.emit(AuditEvent {
        kind: TWO_FA_RENEWED,
        at: now,
        actor: Actor::User(user.clone()),
        subjects: vec![Subject::User(user.clone())],
        correlation_id: None,
    });
    tracing::info!(result = "ok", generation, "second factor renewed");
    Ok(generation)
}

/// Whether `user` has no queued operation left to commit (what the confirm answer reports as
/// `op_committed`).
pub async fn ops_committed(d: &AccountDeps, user: &UserId) -> Result<bool, RenewalError> {
    Ok(d.private
        .op_outbox()
        .pending(Some(user), 1)
        .await
        .map_err(unavailable)?
        .is_empty())
}

/// What an op-outbox row of kind `renew-2fa` holds: the published fields and the notice
/// acknowledgement to commit with them. No secret, nothing derived from one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RenewPayload {
    /// The bound key the person logged in with.
    pub authorised_by: String,
    /// The second factor's generation after the renewal.
    pub generation: u32,
    /// The notice acknowledgement the confirm request sent, if the identity needed one.
    pub ack: Option<NoticeAck>,
}

impl RenewPayload {
    /// The row's `payload`: `{authorised_by, generation, ack}`.
    pub(crate) fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "authorised_by": self.authorised_by,
            "generation": self.generation,
            "ack": self.ack.as_ref().map(|a| serde_json::json!({
                "version": a.version,
                "sha256": a.sha256,
            })),
        })
    }

    /// The payload of a stored row; `None` when it is not one.
    pub(crate) fn from_json(v: &serde_json::Value) -> Option<RenewPayload> {
        let ack = match v.get("ack") {
            None | Some(serde_json::Value::Null) => None,
            Some(a) => Some(NoticeAck {
                version: u32::try_from(a.get("version")?.as_u64()?).ok()?,
                sha256: a.get("sha256")?.as_str()?.to_owned(),
            }),
        };
        Some(RenewPayload {
            authorised_by: v.get("authorised_by")?.as_str()?.to_owned(),
            generation: u32::try_from(v.get("generation")?.as_u64()?).ok()?,
            ack,
        })
    }

    /// The published `detail` of the `renew-2fa` op: `authorised_by` and `generation` only.
    pub(crate) fn detail(&self) -> Mapping {
        let mut m = Mapping::new();
        m.insert("authorised_by", self.authorised_by.clone());
        m.insert("generation", self.generation);
        m
    }
}

fn store_error(e: PrivateError) -> StoreError {
    StoreError::Io(std::io::Error::other(format!("private store: {e}")))
}

/// Commits the pending op-outbox rows of `user` (or of everyone), oldest first per user. Each is
/// published with [`publish`] (`edit.push_op(RENEW_2FA, …)`, with the acknowledgement it
/// carries) and marked committed; a failure bumps its attempts and stops that user's rows, so
/// their order is kept. Each user's rows are flushed under the advisory lock
/// `op-outbox:<user_id>`, so the inline flush and the job never commit one row twice. Returns how
/// many rows were committed; an error only when the private store fails.
pub async fn flush_op_outbox(d: &AccountDeps, user: Option<&UserId>) -> Result<usize, StoreError> {
    let rows = d
        .private
        .op_outbox()
        .pending(user, FLUSH_BATCH)
        .await
        .map_err(store_error)?;
    let mut users: Vec<UserId> = Vec::new();
    for r in rows {
        if !users.contains(&r.user_id) {
            users.push(r.user_id);
        }
    }
    let mut committed = 0;
    for u in &users {
        let lock = format!("op-outbox:{}", u.as_str());
        committed += d
            .private
            .with_advisory_lock(&lock, || flush_user(d, u))
            .await
            .map_err(store_error)??;
    }
    Ok(committed)
}

/// One user's pending rows, in order, until one fails.
async fn flush_user(d: &AccountDeps, user: &UserId) -> Result<usize, StoreError> {
    let outbox = d.private.op_outbox();
    let rows = outbox
        .pending(Some(user), FLUSH_BATCH)
        .await
        .map_err(store_error)?;
    let mut committed = 0;
    for row in rows {
        match commit_row(d, &row).await {
            Ok(()) => {
                outbox
                    .mark_committed(row.id, d.clock.now())
                    .await
                    .map_err(store_error)?;
                committed += 1;
            }
            Err(reason) => {
                tracing::warn!(
                    outbox = %row.id,
                    kind = %row.kind,
                    attempts = row.attempts + 1,
                    error = %reason,
                    "queued operation not committed; retried later"
                );
                outbox.bump_attempts(row.id).await.map_err(store_error)?;
                break;
            }
        }
    }
    Ok(committed)
}

/// Publishes one row's operation.
async fn commit_row(d: &AccountDeps, row: &OutboxRow) -> Result<(), String> {
    if row.kind != RENEW_2FA.as_str() {
        return Err(format!("unknown queued op kind {:?}", row.kind));
    }
    let payload = RenewPayload::from_json(&row.payload).ok_or("unreadable payload")?;
    let detail = payload.detail();
    publish(
        d,
        PublishTarget::Existing(row.user_id.clone()),
        payload.ack.as_ref(),
        move |edit| edit.push_op(RENEW_2FA, By::User, None, detail).map(|_| ()),
    )
    .await
    .map(|_| ())
    .map_err(|e| e.to_string())
}

/// The scheduler job `op-outbox-flush`: [`flush_op_outbox`] for everyone, every 30 s.
pub fn outbox_job(d: Arc<AccountDeps>) -> Job {
    Job {
        name: OUTBOX_JOB,
        every: OUTBOX_EVERY,
        run: Arc::new(move || {
            let d = Arc::clone(&d);
            Box::pin(async move {
                flush_op_outbox(&d, None)
                    .await
                    .map(|_| ())
                    .map_err(|e| JobError::Failed(e.to_string()))
            })
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn render_renew_op_has_no_secret_fields() {
        let p = RenewPayload {
            authorised_by: "sha256:abcd".into(),
            generation: 3,
            ack: Some(NoticeAck::of(&crate::notice::CURRENT)),
        };
        // The row round-trips.
        assert_eq!(RenewPayload::from_json(&p.to_json()), Some(p.clone()));
        let no_ack = RenewPayload {
            ack: None,
            ..p.clone()
        };
        assert_eq!(RenewPayload::from_json(&no_ack.to_json()), Some(no_ack));
        // The published detail holds exactly the two public fields.
        let detail = p.detail();
        let keys: Vec<&str> = detail.iter().map(|(k, _)| k).collect();
        assert_eq!(keys, vec!["authorised_by", "generation"]);
        let yaml = String::from_utf8(sigillr_model::to_yaml(&detail)).unwrap();
        assert!(yaml.contains("authorised_by: sha256:abcd"), "{yaml}");
        assert!(yaml.contains("generation: 3"), "{yaml}");
        for secret_word in [
            "otpauth", "secret", "argon2", "recovery", "totp", "code", "ack",
        ] {
            assert!(!yaml.contains(secret_word), "{secret_word} in {yaml}");
        }
        assert!(
            !yaml.contains(&p.ack.unwrap().sha256),
            "no notice hash in the op"
        );
    }
}
