//! CA revocations (FEAT-017 T5): the inputs a check needs when no certificate is presented, the
//! publication of a CA's revocation (one revoke op naming the CA, then every grant made with the
//! key revoked, then the audit event), the hourly sweep, and [`CaChecks`], the
//! [`RevocationCheck`] that [`crate::LoginCheck`] asks.
//!
//! A CA's hold (certificateHold, FTR-013) is private state: it is recorded in `ca_holds`, it
//! suspends the key (logins refused, lookups `suspended`), and nothing is published. Only a final
//! revocation is published; a lifted hold restores the key.
//!
//! The issuing CA's distinguished name is the only part of the CA's answer besides its time,
//! reason and source that is published; the serial and the responder URLs stay in the private
//! `revocation_inputs` table (Q-4).

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use futures::StreamExt;
use sigillr_model::{
    Actor, AuditEvent, By, CommitId, Fingerprint, KeyStatus, Mapping, OpKind, Revocation, Subject,
    UserId, format::rfc3339,
};
use sigillr_pki::revocation::{
    CaStatus, CrlReason, RevocationChecker, RevocationInputs, RevocationSubject, Source,
};
use sigillr_pki::{ClientCert, VerifiedIssuer};
use sigillr_private::{CaHold, HoldReason, PrivateError, RevokeReason};
use sigillr_store::StoreError;
use sigillr_telemetry::HoldEvent;
use tokio::sync::Semaphore;

use crate::AccountDeps;
use crate::jobs::{Job, JobError};
use crate::login::RevocationCheck;

/// The sweep's job name (`sigillr jobs run ca-revocation-sweep`).
pub const SWEEP_JOB: &str = "ca-revocation-sweep";

/// The default of `SIGILLR_REVOCATION_SWEEP_INTERVAL`: equal to the cache bound, so each sweep
/// sees fresh answers.
pub const DEFAULT_SWEEP_INTERVAL: Duration = Duration::from_secs(3600);

/// At most this many keys are checked at once in a sweep.
const SWEEP_CONCURRENCY: usize = 8;

/// At most this many checks at once against one responder host.
const PER_HOST: usize = 2;

/// The reason written in the key record when the CA gives none (RFC 5280: an absent reasonCode
/// means `unspecified`). The op's `detail.reason` is omitted then.
const UNSPECIFIED: &str = "unspecified";

/// Stores what a later check of `cert` needs when no certificate is presented: the serial, the
/// issuing CA's certificate and the responder URLs, all private. Called when a CA-issued key is
/// bound to `user`.
pub async fn record_revocation_inputs(
    deps: &AccountDeps,
    user: &UserId,
    cert: &ClientCert,
    issuer: &VerifiedIssuer,
) -> Result<(), PrivateError> {
    let row = RevocationInputs {
        fingerprint: cert.fingerprint,
        user_id: user.clone(),
        serial: cert.serial.clone(),
        issuer_der: issuer.issuer_der.clone(),
        ocsp_urls: cert
            .ocsp_urls
            .iter()
            .map(|u| u.as_str().to_owned())
            .collect(),
        crl_urls: cert
            .crl_urls
            .iter()
            .map(|u| u.as_str().to_owned())
            .collect(),
        cert_not_after: cert.not_after,
        created_at: deps.clock.now(),
    };
    deps.private.revocation_inputs().put(&row).await
}

/// What [`apply_ca_status`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CaOutcome {
    /// A final revocation was published in this commit.
    Published(CommitId),
    /// A final revocation, but the key was already revoked: nothing committed.
    AlreadyRevoked,
    /// The recorded certificate is on hold: the hold is recorded (nothing is published).
    Held,
    /// The hold on the recorded certificate was lifted.
    Lifted,
    /// Nothing changed (good with no hold, unknown, or an answer about another certificate).
    Unchanged,
}

/// Applies a CA answer `status` for `user`'s key `fp` (FTR-013). `checked_serial` is the serial
/// of the certificate the answer is about; the key's recorded serial is the one in
/// `revocation_inputs`. Under the lock `revoke:<fp>`:
/// - `Held` for the recorded serial: the hold is recorded (`ca_holds`, keeping `held_since`); on
///   its first sighting the audit event `key.held_by_ca` and the metric `held`. Nothing is
///   published. `Held` for another serial stores nothing; the caller refuses that certificate.
/// - `Good` for the recorded serial: a hold, if any, is lifted (`key.hold_lifted`, `lifted`).
/// - `Revoked` (final): by the reason rule ([`revoked_rule`], FTR-011). A compromise, or any
///   reason but `superseded` for the recorded serial: the revoke op is published with the CA's
///   reason, the key's grants ended and `key.revoked_by_ca` emitted; then the hold, if any, is
///   removed (metric `final`, no lifted event). A failed publication keeps the hold.
///   `superseded` for the recorded serial: a hold with reason `superseded`, nothing published.
///   Any other reason for another serial: nothing (the caller refuses that certificate).
/// - `Unknown`: nothing (a hold stays: a responder being down never restores a key).
///
/// A private store failure while recording or lifting a hold is logged and changes nothing; the
/// caller still refuses a held answer, and the sweep retries.
pub async fn apply_ca_status(
    deps: &AccountDeps,
    user: &UserId,
    fp: &Fingerprint,
    checked_serial: &[u8],
    status: &CaStatus,
) -> Result<CaOutcome, StoreError> {
    if matches!(status, CaStatus::Unknown { .. }) {
        return Ok(CaOutcome::Unchanged);
    }
    let lock = format!("revoke:{fp}");
    deps.private
        .with_advisory_lock(&lock, || {
            apply_locked(deps, user, fp, checked_serial, status)
        })
        .await
        .map_err(|e| StoreError::Io(std::io::Error::other(format!("lock {lock}: {e}"))))?
}

/// The hold on `fp`, if its CA has put its recorded certificate on hold.
pub async fn hold_of(deps: &AccountDeps, fp: &Fingerprint) -> Result<Option<CaHold>, PrivateError> {
    deps.private.ca_holds().get(fp).await
}

async fn apply_locked(
    deps: &AccountDeps,
    user: &UserId,
    fp: &Fingerprint,
    checked_serial: &[u8],
    status: &CaStatus,
) -> Result<CaOutcome, StoreError> {
    let holds = deps.private.ca_holds();
    match status {
        CaStatus::Unknown { .. } => Ok(CaOutcome::Unchanged),
        CaStatus::Revoked { source, reason, .. } => {
            let recorded = is_recorded(deps, fp, checked_serial).await;
            match revoked_rule(recorded, reason.as_ref()) {
                RevokedRule::RefuseOnly => return Ok(CaOutcome::Unchanged),
                RevokedRule::HoldSuperseded => {
                    record_hold(
                        deps,
                        user,
                        fp,
                        checked_serial,
                        HoldReason::Superseded,
                        source,
                    )
                    .await;
                    return Ok(CaOutcome::Held);
                }
                RevokedRule::Publish => {}
            }
            let outcome = match revoke_locked(deps, user, fp, status).await? {
                Some(commit) => CaOutcome::Published(commit),
                None => CaOutcome::AlreadyRevoked,
            };
            match holds.lift(fp).await {
                Ok(true) => deps.metrics.hold_event(HoldEvent::Final),
                Ok(false) => {}
                Err(e) => tracing::warn!(error = %e, "hold of a CA-revoked key not removed"),
            }
            Ok(outcome)
        }
        CaStatus::Held { source, .. } => {
            if !is_recorded(deps, fp, checked_serial).await {
                return Ok(CaOutcome::Unchanged);
            }
            record_hold(
                deps,
                user,
                fp,
                checked_serial,
                HoldReason::CertificateHold,
                source,
            )
            .await;
            Ok(CaOutcome::Held)
        }
        CaStatus::Good { .. } => {
            if !is_recorded(deps, fp, checked_serial).await {
                return Ok(CaOutcome::Unchanged);
            }
            match holds.lift(fp).await {
                Ok(true) => {
                    deps.metrics.hold_event(HoldEvent::Lifted);
                    emit_hold(deps, "key.hold_lifted", user, fp);
                    Ok(CaOutcome::Lifted)
                }
                Ok(false) => Ok(CaOutcome::Unchanged),
                Err(e) => {
                    tracing::warn!(error = %e, "CA hold not lifted; the next check retries");
                    Ok(CaOutcome::Unchanged)
                }
            }
        }
    }
}

/// What a CA's final revocation of a certificate over a bound key does (one place for the
/// reason rule; FTR-011, decided by the person on 2026-11-29, and FTR-013).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RevokedRule {
    /// The key's revocation is published (`by: ca`, the CA's reason).
    Publish,
    /// The key is suspended by a `superseded` hold; nothing is published. A renewal lifts it.
    HoldSuperseded,
    /// Only that certificate is refused; nothing is published or changed.
    RefuseOnly,
}

/// The rule for a revoked answer about the recorded certificate (`recorded`) or another one over
/// the same key, with the CA's `reason`. A compromise (`keyCompromise`, `cACompromise`,
/// `aACompromise`) revokes the key whichever certificate it names: the key cannot be trusted.
/// For the recorded certificate `superseded` suspends (the CA renewed it; the person records the
/// renewal) and every other reason revokes. For another certificate any other reason, or none,
/// refuses that certificate only.
fn revoked_rule(recorded: bool, reason: Option<&CrlReason>) -> RevokedRule {
    match reason {
        Some(CrlReason::KeyCompromise | CrlReason::CaCompromise | CrlReason::AaCompromise) => {
            RevokedRule::Publish
        }
        Some(CrlReason::Superseded) if recorded => RevokedRule::HoldSuperseded,
        _ if recorded => RevokedRule::Publish,
        _ => RevokedRule::RefuseOnly,
    }
}

/// Records the hold of `fp`'s recorded certificate `serial` for `reason` (FTR-013): on its first
/// sighting the metric `held` and the audit event `key.held_by_ca`. A store failure is logged;
/// the caller refuses the certificate anyway.
async fn record_hold(
    deps: &AccountDeps,
    user: &UserId,
    fp: &Fingerprint,
    serial: &[u8],
    reason: HoldReason,
    source: &Source,
) {
    let now = deps.clock.now();
    match deps
        .private
        .ca_holds()
        .put_held(fp, serial, reason, source, now)
        .await
    {
        Ok(true) => {
            deps.metrics.hold_event(HoldEvent::Held);
            emit_hold(deps, "key.held_by_ca", user, fp);
        }
        Ok(false) => {}
        Err(e) => {
            tracing::warn!(error = %e, "CA hold not recorded; the login is refused anyway");
        }
    }
}

/// Whether `serial` is the recorded certificate of `fp` (its `revocation_inputs` row). An
/// unreadable store answers no, which changes nothing.
async fn is_recorded(deps: &AccountDeps, fp: &Fingerprint, serial: &[u8]) -> bool {
    match deps.private.revocation_inputs().get(fp).await {
        Ok(Some(row)) => row.serial == serial,
        Ok(None) => false,
        Err(e) => {
            tracing::warn!(error = %e, "revocation inputs unavailable; hold unchanged");
            false
        }
    }
}

/// The private audit event of a hold's start or end (never public).
fn emit_hold(deps: &AccountDeps, kind: &'static str, user: &UserId, fp: &Fingerprint) {
    deps.audit.emit(AuditEvent {
        kind,
        at: deps.clock.now(),
        actor: Actor::Ca,
        subjects: vec![Subject::User(user.clone()), Subject::Key(*fp)],
        correlation_id: None,
    });
}

async fn revoke_locked(
    deps: &AccountDeps,
    user: &UserId,
    fp: &Fingerprint,
    status: &CaStatus,
) -> Result<Option<CommitId>, StoreError> {
    let CaStatus::Revoked {
        source,
        revoked_at,
        reason,
        issuer_dn,
    } = status
    else {
        return Ok(None);
    };
    match deps.index.key(fp).await {
        Ok((Some(answer), _))
            if answer.key.status == KeyStatus::Revoked || answer.key.revoked.is_some() =>
        {
            return Ok(None);
        }
        Ok(_) => {}
        // The commit below re-reads the registry, which is the source of truth.
        Err(e) => tracing::warn!(error = %e, "index unavailable; the registry decides"),
    }

    let mut detail = Mapping::new();
    detail.insert("issuer", issuer_dn.as_str());
    detail.insert("source", source.name());
    detail.insert(
        "revoked_at",
        rfc3339(*revoked_at).unwrap_or_else(|_| revoked_at.to_string()),
    );
    if let Some(r) = reason {
        detail.insert("reason", r.name());
    }
    let record_reason = reason.as_ref().map_or(UNSPECIFIED, |r| r.name()).to_owned();
    let key_fp = *fp;
    let committed = deps
        .commit_and_index(user, move |e| {
            let mut key = e
                .key(&key_fp)
                .cloned()
                .ok_or(StoreError::UnknownKey(key_fp))?;
            if key.status == KeyStatus::Revoked {
                return Err(StoreError::KeyAlreadyRevoked);
            }
            let at = e.now();
            let seq = e.push_op(OpKind::REVOKE, By::Ca, Some(key_fp), detail)?;
            key.status = KeyStatus::Revoked;
            key.revoked = Some(Revocation {
                at,
                by: By::Ca,
                reason: record_reason,
                op: seq,
            });
            e.put_key(key)
        })
        .await;
    let committed = match committed {
        Ok(c) => c,
        Err(StoreError::KeyAlreadyRevoked) => return Ok(None),
        Err(e) => return Err(e),
    };

    // Once per committed CA revocation; `Registry::revoke_key` records only its own commits.
    deps.metrics.revocation(sigillr_telemetry::RevokedBy::Ca);

    let now = deps.clock.now();
    match deps
        .private
        .grants()
        .revoke_for_key(fp, RevokeReason::CaRevoked, now)
        .await
    {
        Ok(ended) => tracing::info!(grants = ended.len(), "grants of a CA-revoked key ended"),
        Err(e) => tracing::error!(error = %e, "grants of a CA-revoked key not ended"),
    }
    deps.audit.emit(AuditEvent {
        kind: "key.revoked_by_ca",
        at: now,
        actor: Actor::Ca,
        subjects: vec![
            Subject::User(user.clone()),
            Subject::Key(*fp),
            Subject::Commit(committed.commit),
        ],
        correlation_id: None,
    });
    Ok(Some(committed.commit))
}

/// The sweep job: every `every`, check each active, unexpired, CA-issued key from its stored
/// inputs (at most 8 at once, 2 per responder host) and publish what its CA revoked.
pub fn sweep_job(deps: Arc<AccountDeps>, every: Duration) -> Job {
    Job {
        name: SWEEP_JOB,
        every,
        run: Arc::new(move || {
            let deps = Arc::clone(&deps);
            Box::pin(async move { sweep(&deps).await })
        }),
    }
}

async fn sweep(deps: &AccountDeps) -> Result<(), JobError> {
    let Some(checker) = deps.ca_checks.clone() else {
        tracing::warn!("no CA revocation checker configured; sweep skipped");
        return Ok(());
    };
    let keys = deps
        .index
        .active_ca_keys()
        .await
        .map_err(|e| JobError::Failed(format!("index: {e}")))?;
    let owners: HashMap<Fingerprint, UserId> = keys.into_iter().map(|(u, f)| (f, u)).collect();
    let fps: Vec<Fingerprint> = owners.keys().copied().collect();
    let inputs = deps
        .private
        .revocation_inputs()
        .get_many(&fps)
        .await
        .map_err(|e| JobError::Failed(format!("revocation inputs: {e}")))?;
    let now = deps.clock.now();
    let missing = fps.len().saturating_sub(inputs.len());
    if missing > 0 {
        tracing::warn!(
            keys = missing,
            "CA-issued keys without revocation inputs: status unknown"
        );
    }

    let hosts: HashMap<String, Arc<Semaphore>> = inputs
        .iter()
        .map(host_of)
        .map(|h| (h, Arc::new(Semaphore::new(PER_HOST))))
        .collect();
    let work = inputs
        .into_iter()
        .filter(|row| row.cert_not_after > now)
        .filter_map(|row| {
            let user = owners.get(&row.fingerprint)?.clone();
            let gate = Arc::clone(hosts.get(&host_of(&row))?);
            Some((row, user, gate))
        });
    let results: Vec<Outcome> = futures::stream::iter(work)
        .map(|(row, user, gate)| {
            let checker = Arc::clone(&checker);
            async move {
                let _permit = gate.acquire_owned().await.ok();
                sweep_one(deps, &checker, &row, &user).await
            }
        })
        .buffer_unordered(SWEEP_CONCURRENCY)
        .collect()
        .await;

    let count = |o: Outcome| results.iter().filter(|r| **r == o).count();
    let failed = count(Outcome::PublishFailed);
    // Keys with no fresh answer, those without stored inputs included (FEAT-017's
    // `CaStatusUnknown` alert reads it); set, not added, at the end of each sweep.
    deps.metrics
        .ca_status_unknown_keys((count(Outcome::Unknown) + missing) as u64);
    match deps.private.ca_holds().count().await {
        Ok(n) => deps.metrics.ca_held_keys(n),
        Err(e) => tracing::warn!(error = %e, "keys on hold not counted"),
    }
    tracing::info!(
        good = count(Outcome::Good),
        held = count(Outcome::Held),
        revoked = count(Outcome::Revoked),
        unknown = count(Outcome::Unknown) + missing,
        publish_failed = failed,
        "CA revocation sweep"
    );
    if failed > 0 {
        return Err(JobError::Failed(format!(
            "{failed} CA revocation(s) not published; retried next tick"
        )));
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Outcome {
    Good,
    Held,
    Revoked,
    Unknown,
    PublishFailed,
}

async fn sweep_one(
    deps: &AccountDeps,
    checker: &RevocationChecker,
    row: &RevocationInputs,
    user: &UserId,
) -> Outcome {
    let Ok(subject) = RevocationSubject::from_inputs(row) else {
        tracing::warn!("stored revocation inputs do not parse; status unknown");
        return Outcome::Unknown;
    };
    let status = checker.check(&subject, None).await;
    record_check(deps, &status);
    let applied = apply_ca_status(deps, user, &row.fingerprint, &row.serial, &status).await;
    match (&status, applied) {
        (CaStatus::Unknown { .. }, _) => Outcome::Unknown,
        (CaStatus::Revoked { .. }, Err(e)) => {
            tracing::warn!(error = %e, "CA revocation not published");
            Outcome::PublishFailed
        }
        (CaStatus::Revoked { .. }, Ok(_)) => Outcome::Revoked,
        (CaStatus::Held { .. }, applied) => {
            if let Err(e) = applied {
                tracing::warn!(error = %e, "CA hold not recorded; retried next tick");
            }
            Outcome::Held
        }
        (CaStatus::Good { .. }, applied) => {
            if let Err(e) = applied {
                tracing::warn!(error = %e, "CA hold not lifted; retried next tick");
            }
            Outcome::Good
        }
    }
}

/// The responder host a row's checks go to first (OCSP, else the CRL).
fn host_of(row: &RevocationInputs) -> String {
    row.ocsp_urls
        .first()
        .or_else(|| row.crl_urls.first())
        .and_then(|u| url::Url::parse(u).ok())
        .and_then(|u| u.host_str().map(str::to_owned))
        .unwrap_or_default()
}

/// The CA revocation source [`crate::LoginCheck`] asks: the account's [`RevocationChecker`] for a
/// presented certificate, and for a bound key the same checker over its stored inputs. Every
/// answer for a bound key is applied ([`apply_ca_status`]) before it is returned, so a
/// revocation first seen at login is also public, and a hold first seen there is recorded. With no checker configured, or
/// no stored inputs, the status is unknown and the login is refused.
#[derive(Debug, Clone)]
pub struct CaChecks {
    deps: Arc<AccountDeps>,
}

impl CaChecks {
    /// The checks over `deps.ca_checks`.
    pub fn new(deps: Arc<AccountDeps>) -> Self {
        CaChecks { deps }
    }

    async fn apply(&self, user: &UserId, fp: &Fingerprint, serial: &[u8], status: &CaStatus) {
        if let Err(e) = apply_ca_status(&self.deps, user, fp, serial, status).await {
            tracing::warn!(error = %e, "CA answer seen at login not applied; the sweep retries");
        }
    }
}

/// Counts one finished CA revocation check in `sigillr_revocation_checks_total{source,result}`
/// (FEAT-017): the answer's source, or `none` when no source gave a fresh answer.
fn record_check(deps: &AccountDeps, status: &CaStatus) {
    use sigillr_telemetry::{CheckResult, CheckSource};
    let source = |s: &Source| match s {
        Source::Staple => CheckSource::Staple,
        Source::Ocsp => CheckSource::Ocsp,
        Source::Crl => CheckSource::Crl,
    };
    let (source, result) = match status {
        CaStatus::Good { source: s, .. } => (source(s), CheckResult::Good),
        CaStatus::Revoked { source: s, .. } => (source(s), CheckResult::Revoked),
        CaStatus::Held { source: s, .. } => (source(s), CheckResult::Held),
        CaStatus::Unknown { .. } => (CheckSource::None, CheckResult::Unknown),
    };
    deps.metrics.revocation_check(source, result);
}

fn unknown() -> CaStatus {
    CaStatus::Unknown { tried: Vec::new() }
}

#[async_trait]
impl RevocationCheck for CaChecks {
    async fn check_presented(
        &self,
        cert: &ClientCert,
        issuer: &VerifiedIssuer,
        staple: Option<&[u8]>,
    ) -> CaStatus {
        let Some(checker) = &self.deps.ca_checks else {
            return unknown();
        };
        let status = checker
            .check(&RevocationSubject::from_presented(cert, issuer), staple)
            .await;
        record_check(&self.deps, &status);
        if !matches!(status, CaStatus::Unknown { .. })
            && let Ok((Some(answer), _)) = self.deps.index.key(&cert.fingerprint).await
        {
            let user = answer.identity.record.user_id.clone();
            self.apply(&user, &cert.fingerprint, &cert.serial, &status)
                .await;
        }
        status
    }

    async fn check_bound(&self, fp: &Fingerprint) -> CaStatus {
        let Some(checker) = &self.deps.ca_checks else {
            return unknown();
        };
        let row = match self.deps.private.revocation_inputs().get(fp).await {
            Ok(Some(row)) => row,
            Ok(None) => return unknown(),
            Err(e) => {
                tracing::warn!(error = %e, "revocation inputs unavailable: status unknown");
                return unknown();
            }
        };
        let Ok(subject) = RevocationSubject::from_inputs(&row) else {
            return unknown();
        };
        let status = checker.check(&subject, None).await;
        record_check(&self.deps, &status);
        self.apply(&row.user_id, fp, &row.serial, &status).await;
        status
    }

    async fn suspended(&self, fp: &Fingerprint) -> Result<bool, ()> {
        match hold_of(&self.deps, fp).await {
            Ok(hold) => Ok(hold.is_some()),
            Err(e) => {
                tracing::warn!(error = %e, "ca_holds unreadable: CA-issued login refused");
                Err(())
            }
        }
    }
}

#[cfg(test)]
mod reason_tests {
    use super::*;

    #[test]
    fn revocation_of_another_certificate_publishes_only_compromise() {
        use CrlReason::*;
        // A compromise revokes the key, whichever certificate over it the CA names.
        for r in [KeyCompromise, CaCompromise, AaCompromise] {
            assert_eq!(revoked_rule(true, Some(&r)), RevokedRule::Publish, "{r:?}");
            assert_eq!(revoked_rule(false, Some(&r)), RevokedRule::Publish, "{r:?}");
        }
        // The recorded certificate: superseded suspends, every other reason (and none) revokes.
        assert_eq!(
            revoked_rule(true, Some(&Superseded)),
            RevokedRule::HoldSuperseded
        );
        for r in [
            Unspecified,
            AffiliationChanged,
            CessationOfOperation,
            PrivilegeWithdrawn,
        ] {
            assert_eq!(revoked_rule(true, Some(&r)), RevokedRule::Publish, "{r:?}");
        }
        assert_eq!(revoked_rule(true, None), RevokedRule::Publish);
        // Another certificate: anything but a compromise refuses that certificate only.
        for r in [
            Unspecified,
            AffiliationChanged,
            Superseded,
            CessationOfOperation,
            PrivilegeWithdrawn,
        ] {
            assert_eq!(
                revoked_rule(false, Some(&r)),
                RevokedRule::RefuseOnly,
                "{r:?}"
            );
        }
        assert_eq!(
            revoked_rule(false, None),
            RevokedRule::RefuseOnly,
            "no reason"
        );
    }
}
