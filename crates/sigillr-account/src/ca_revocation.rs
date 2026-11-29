//! CA revocations (FEAT-017 T5): the inputs a check needs when no certificate is presented, the
//! publication of a CA's revocation (one revoke op naming the CA, then every grant made with the
//! key revoked, then the audit event), the hourly sweep, and [`CaChecks`], the
//! [`RevocationCheck`] that [`crate::LoginCheck`] asks.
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
    CaStatus, CrlReason, RevocationChecker, RevocationInputs, RevocationSubject,
};
use sigillr_pki::{ClientCert, VerifiedIssuer};
use sigillr_private::{PrivateError, RevokeReason};
use sigillr_store::StoreError;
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

/// Publishes a CA's revocation of `user`'s key `fp`. Only a `Revoked` status does anything: under
/// the lock `revoke:<fp>`, if the index already shows the key revoked nothing is done; otherwise
/// one commit with the revoke op naming the CA, then every grant made with the key revoked, then
/// the audit event `key.revoked_by_ca`. Returns the commit, or `None` when nothing was committed.
///
/// A failed grant revocation is logged and does not undo the commit (the refresh re-check refuses
/// a revoked key). If the lock cannot be had nothing is written and the next sweep retries.
pub async fn apply_ca_revocation(
    deps: &AccountDeps,
    user: &UserId,
    fp: &Fingerprint,
    status: &CaStatus,
) -> Result<Option<CommitId>, StoreError> {
    let CaStatus::Revoked { .. } = status else {
        return Ok(None);
    };
    let lock = format!("revoke:{fp}");
    deps.private
        .with_advisory_lock(&lock, || revoke_locked(deps, user, fp, status))
        .await
        .map_err(|e| StoreError::Io(std::io::Error::other(format!("lock {lock}: {e}"))))?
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
    tracing::info!(
        good = count(Outcome::Good),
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
    match &status {
        CaStatus::Good { .. } => Outcome::Good,
        CaStatus::Unknown { .. } => Outcome::Unknown,
        CaStatus::Revoked { .. } => {
            match apply_ca_revocation(deps, user, &row.fingerprint, &status).await {
                Ok(_) => Outcome::Revoked,
                Err(e) => {
                    tracing::warn!(error = %e, "CA revocation not published");
                    Outcome::PublishFailed
                }
            }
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
/// presented certificate, and for a bound key the same checker over its stored inputs. A
/// `Revoked` answer for a bound key is published ([`apply_ca_revocation`]) before it is
/// returned, so a revocation first seen at login is also public. With no checker configured, or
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

    async fn publish(&self, user: &UserId, fp: &Fingerprint, status: &CaStatus) {
        if let Err(e) = apply_ca_revocation(&self.deps, user, fp, status).await {
            tracing::warn!(error = %e, "CA revocation seen at login not published; the sweep retries");
        }
    }
}

impl CaChecks {
    /// Whether `cert` is the key's recorded certificate: the serial and issuer of its stored
    /// revocation inputs. With no inputs row, or the private store unreadable, it cannot be
    /// told apart and counts as recorded (the behaviour before FTR-011).
    async fn is_recorded(&self, cert: &ClientCert, issuer: &VerifiedIssuer) -> bool {
        match self
            .deps
            .private
            .revocation_inputs()
            .get(&cert.fingerprint)
            .await
        {
            Ok(Some(row)) => row.serial == cert.serial && row.issuer_der == issuer.issuer_der,
            Ok(None) => true,
            Err(e) => {
                tracing::warn!(error = %e, "revocation inputs unavailable: taken as recorded");
                true
            }
        }
    }
}

/// Whether a CA's revoked answer for a presented certificate is published as its key's
/// revocation (FTR-011, the person, 2026-11-29). For the recorded certificate it always is
/// (FTR-013 makes `superseded` and `certificateHold` a hold). For another certificate over the
/// same key only a compromise (`keyCompromise`, `cACompromise`, `aACompromise`) is: the key
/// cannot be trusted. Any other reason, or none, only refuses that certificate.
fn publishes_revocation(recorded: bool, reason: Option<&CrlReason>) -> bool {
    recorded
        || matches!(
            reason,
            Some(CrlReason::KeyCompromise | CrlReason::CaCompromise | CrlReason::AaCompromise)
        )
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
        if let CaStatus::Revoked { reason, .. } = &status
            && let Ok((Some(answer), _)) = self.deps.index.key(&cert.fingerprint).await
        {
            // FTR-011 (the person, 2026-11-29): a revoked answer for a certificate over the
            // key that is not the recorded one is published as the key's revocation only for a
            // reason that makes the key itself untrustworthy; otherwise the certificate is
            // refused and nothing changes.
            let recorded = self.is_recorded(cert, issuer).await;
            if publishes_revocation(recorded, reason.as_ref()) {
                let user = answer.identity.record.user_id.clone();
                self.publish(&user, &cert.fingerprint, &status).await;
            }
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
        if matches!(status, CaStatus::Revoked { .. }) {
            self.publish(&row.user_id, fp, &status).await;
        }
        status
    }
}

#[cfg(test)]
mod reason_tests {
    use super::*;

    #[test]
    fn revocation_of_another_certificate_publishes_only_compromise() {
        use CrlReason::*;
        // The recorded certificate: every reason, and none, is published as today.
        for r in [KeyCompromise, Superseded, CessationOfOperation, Unspecified] {
            assert!(publishes_revocation(true, Some(&r)), "{r:?}");
        }
        assert!(publishes_revocation(true, None));
        // Another certificate over the key: only a compromise.
        for r in [KeyCompromise, CaCompromise, AaCompromise] {
            assert!(publishes_revocation(false, Some(&r)), "{r:?}");
        }
        for r in [
            Unspecified,
            AffiliationChanged,
            Superseded,
            CessationOfOperation,
            CertificateHold,
            RemoveFromCrl,
            PrivilegeWithdrawn,
        ] {
            assert!(!publishes_revocation(false, Some(&r)), "{r:?}");
        }
        assert!(!publishes_revocation(false, None), "no reason given");
    }
}
