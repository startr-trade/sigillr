//! Parking (FTR-022): an active identity whose keys all stopped being valid the park period ago
//! leaves the current registry tree for a compact tombstone, one signed commit per identity, in
//! small batches; its history stays and its user_id stays taken. The owner restores it with an
//! unrevoked key of it ([`unpark`]).

use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use sigillr_model::{
    Actor, AuditEvent, By, CommitId, EffectiveKeyStatus, IdentityStatus, Mapping, OpKind,
    ParkedKey, ParkedRecord, Subject, UserId, format::rfc3339,
};
use sigillr_store::{Edit, Snapshot, StoreError};
use time::OffsetDateTime;

use crate::binding::LifecycleConfig;
use crate::jobs::{Job, JobError};
use crate::login::CheckedCert;
use crate::notice::{self, NoticeAck, NoticeRequired};
use crate::{AccountDeps, blocking};

/// The park job's name; its lock is `job:identity-park`.
pub const PARK_JOB: &str = "identity-park";

/// The tombstone for the identity `e` edits, if the park rule holds at head: the identity is
/// active, has at least one key, and every key's validity ended at or before `cutoff`.
fn tombstone(e: &Edit<'_>, cutoff: OffsetDateTime) -> Result<Option<ParkedRecord>, StoreError> {
    let Some(id) = e.identity() else {
        return Ok(None);
    };
    if id.status != IdentityStatus::Active {
        return Ok(None);
    }
    let policy = e.snapshot().lifecycle()?;
    let now = e.now();
    let keys: Vec<_> = e.keys().cloned().collect();
    if keys.is_empty() {
        return Ok(None);
    }
    let mut latest: Option<OffsetDateTime> = None;
    for k in &keys {
        let Some(end) = k.valid_until(policy.as_ref()) else {
            return Ok(None);
        };
        latest = Some(latest.map_or(end, |l| l.max(end)));
    }
    let Some(since) = latest.filter(|l| *l <= cutoff) else {
        return Ok(None);
    };
    Ok(Some(ParkedRecord {
        user_id: id.user_id.clone(),
        kind: id.kind,
        // a verified organisation's proof lapses with the park: the tombstone holds no proof,
        // so it holds no verified level (DEF-042)
        proofing: sigillr_model::Proofing::SelfAsserted,
        parked_at: now,
        no_valid_key_since: since,
        parked_from: e.snapshot().commit,
        last_op: sigillr_model::OpSeq::FIRST,
        keys: keys
            .iter()
            .map(|k| ParkedKey {
                fingerprint: k.fingerprint,
                key_type: k.key_type,
                usage: k.usage,
                algorithm: k.algorithm.clone(),
                public_key: k.public_key.clone(),
                not_before: k.not_before,
                not_after: k.not_after,
                binding_until: k.binding_end(policy.as_ref()),
                issuer: k.issuer.clone(),
                status: match k.effective_status(now, policy.as_ref()) {
                    s @ (EffectiveKeyStatus::Revoked
                    | EffectiveKeyStatus::Expired
                    | EffectiveKeyStatus::Lapsed) => s,
                    // the rule holds, so no key is valid; a key not valid yet counts as lapsed
                    EffectiveKeyStatus::Active | EffectiveKeyStatus::NotYetValid => {
                        EffectiveKeyStatus::Lapsed
                    }
                },
                revoked: k.revoked.clone(),
            })
            .collect(),
    }))
}

/// What one park run needs: the candidates and one park commit (a seam for unit tests).
#[async_trait]
pub(crate) trait Parker: Send + Sync {
    /// The candidates, oldest first, at most `limit`.
    async fn candidates(&self, cutoff: OffsetDateTime, limit: u32) -> Result<Vec<UserId>, String>;
    /// Parks `user` if the rule still holds at head: `Ok(true)` parked, `Ok(false)` nothing to
    /// do; `Err` a failed commit.
    async fn park_one(&self, user: &UserId, cutoff: OffsetDateTime) -> Result<bool, String>;
}

/// What a run did.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct RunReport {
    pub parked: u64,
    pub skipped: u64,
    pub failed: u64,
}

/// One park run: the candidates at `cutoff`, at most `batch`, each parked in its own commit; a
/// failed or refused one is skipped and the run goes on. After each commit the run sleeps as
/// long as that commit took, so it never holds the writer twice in a row.
pub(crate) async fn park_run(
    p: &dyn Parker,
    cutoff: OffsetDateTime,
    batch: u32,
) -> Result<RunReport, String> {
    let mut report = RunReport::default();
    for user in p.candidates(cutoff, batch).await? {
        let started = tokio::time::Instant::now();
        match p.park_one(&user, cutoff).await {
            Ok(true) => report.parked += 1,
            Ok(false) => report.skipped += 1,
            Err(e) => {
                tracing::warn!(error = %e, "an identity was not parked; the run goes on");
                report.failed += 1;
            }
        }
        tokio::time::sleep(started.elapsed()).await;
    }
    Ok(report)
}

struct DepsParker(Arc<AccountDeps>);

#[async_trait]
impl Parker for DepsParker {
    async fn candidates(&self, cutoff: OffsetDateTime, limit: u32) -> Result<Vec<UserId>, String> {
        self.0
            .index
            .park_candidates(cutoff, limit)
            .await
            .map_err(|e| e.to_string())
    }

    async fn park_one(&self, user: &UserId, cutoff: OffsetDateTime) -> Result<bool, String> {
        let d = &self.0;
        let committed = d
            .commit_and_index(user, move |e| match tombstone(e, cutoff)? {
                Some(rec) => e.park(rec).map(|_| ()),
                // the index lagged, or a confirmation since: nothing to do
                None => Err(StoreError::NotLater),
            })
            .await;
        match committed {
            Ok(c) => {
                d.metrics.identity_parked();
                d.audit.emit(AuditEvent {
                    kind: "identity.parked",
                    at: d.clock.now(),
                    actor: Actor::Service,
                    subjects: vec![Subject::User(user.clone()), Subject::Commit(c.commit)],
                    correlation_id: None,
                });
                Ok(true)
            }
            Err(StoreError::NotLater | StoreError::PreconditionFailed(_)) => Ok(false),
            Err(e) => Err(e.to_string()),
        }
    }
}

/// The park job: every `lifecycle.park_every`, under its job lock, parks at most
/// `lifecycle.park_batch` identities whose keys all stopped being valid `lifecycle.park_after`
/// ago. Metrics `sigillr.lifecycle.parked` and `sigillr.lifecycle.park_backlog`.
pub fn park_job(d: Arc<AccountDeps>) -> Job {
    let every = d.cfg.lifecycle.park_every;
    Job {
        name: PARK_JOB,
        every,
        run: Arc::new(move || {
            let d = Arc::clone(&d);
            Box::pin(async move {
                let cfg: LifecycleConfig = d.cfg.lifecycle.clone();
                let cutoff = d.clock.now() - cfg.park_after;
                let parker = DepsParker(Arc::clone(&d));
                let report = park_run(&parker, cutoff, cfg.park_batch)
                    .await
                    .map_err(JobError::Failed)?;
                let left = parker
                    .candidates(cutoff, 10_000)
                    .await
                    .map_err(JobError::Failed)?
                    .len() as u64;
                d.metrics.park_backlog(left);
                tracing::info!(
                    parked = report.parked,
                    skipped = report.skipped,
                    failed = report.failed,
                    left,
                    "park run"
                );
                Ok(())
            })
        }),
    }
}

/// A restored identity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unparked {
    /// The identity.
    pub user_id: UserId,
    /// The unpark commit.
    pub commit: CommitId,
    /// The presented key's new binding end.
    pub binding_until: OffsetDateTime,
}

/// Why an identity was not restored. Nothing was committed.
#[derive(Debug, thiserror::Error)]
pub enum UnparkError {
    /// The key's identity is not parked.
    #[error("the identity is not parked")]
    NotParked,
    /// The key is revoked.
    #[error("the key is revoked")]
    KeyRevoked,
    /// The key is not one of a parked identity's.
    #[error("the key is not one of this identity's")]
    NotThisIdentity,
    /// The current permanence notice must be acknowledged first.
    #[error("the permanence notice must be acknowledged first")]
    NoticeRequired(NoticeRequired),
    /// The registry or the index failed.
    #[error("the registry failed: {0}")]
    Store(StoreError),
}

/// The notice version a parked identity's history acknowledged (at `parked_from`, or after the
/// park op on its directory), and its ops head at the registry's head (FTR-022).
pub(crate) async fn parked_ack_state(
    d: &AccountDeps,
    user: &UserId,
) -> Result<(Option<u32>, Option<sigillr_model::OpSeq>), StoreError> {
    let reader = d.reader.clone();
    let u = user.clone();
    blocking(move || {
        let snap = reader.snapshot(reader.head()?)?;
        let Some(p) = snap.parked(&u)? else {
            return Err(StoreError::UnknownIdentity(u));
        };
        let mut ops = reader
            .snapshot(p.parked_from)?
            .identity(&u)?
            .map(|dir| dir.ops)
            .unwrap_or_default();
        let after = snap.ops_of(&u)?;
        let head = after.last().map(|o| o.seq);
        ops.extend(after);
        Ok((notice::acknowledged_version(&ops), head))
    })
    .await
}

/// The staging half of [`unpark`]: restores the parked identity's records from `from` (the
/// `parked_from` snapshot) with their stored bytes. Shared with recovery.
pub fn unpark_in(edit: &mut Edit<'_>, from: &Snapshot) -> Result<(), StoreError> {
    edit.unpark(from)
}

/// Restores the parked identity of the checked certificate's key, in one commit: its records as
/// at `parked_from`, the acknowledgement if the notice changed since, the `unpark` op (`by:
/// user`, `key`, detail `restored_from` and `binding_until`) and the key stamped. The other keys
/// come back as they were, lapsed until each is confirmed. Audit `identity.unparked`.
pub async fn unpark(
    d: &AccountDeps,
    cert: &CheckedCert,
    ack: Option<&NoticeAck>,
) -> Result<Unparked, UnparkError> {
    let fp = cert.cert.fingerprint;
    let store = |e: sigillr_index::IndexError| UnparkError::Store(StoreError::Git(e.to_string()));
    let parked = match d.index.parked_key(&fp).await.map_err(store)?.0 {
        Some(p) => p,
        None => {
            return Err(match d.index.key(&fp).await.map_err(store)?.0 {
                Some(_) => UnparkError::NotParked,
                None => UnparkError::NotThisIdentity,
            });
        }
    };
    if parked.status == EffectiveKeyStatus::Revoked {
        return Err(UnparkError::KeyRevoked);
    }
    let user = parked.user_id.clone();
    // The acknowledged notice version is in the identity's history, at `parked_from`.
    let reader = d.reader.clone();
    let (u, head) = (user.clone(), d.registry.head());
    let version = blocking(move || {
        let snap = reader.snapshot(head)?;
        let Some(p) = snap.parked(&u)? else {
            return Ok(None);
        };
        let from = reader.snapshot(p.parked_from)?;
        Ok(from
            .identity(&u)?
            .and_then(|dir| notice::acknowledged_version(&dir.ops)))
    })
    .await
    .map_err(UnparkError::Store)?;
    let record = notice::require(version, ack).map_err(UnparkError::NoticeRequired)?;

    let life = d.cfg.lifecycle.binding_life;
    let refused: Arc<Mutex<Option<UnparkError>>> = Arc::new(Mutex::new(None));
    let end: Arc<Mutex<Option<OffsetDateTime>>> = Arc::new(Mutex::new(None));
    let (refused_in, end_in, reader) = (Arc::clone(&refused), Arc::clone(&end), d.reader.clone());
    let result = d
        .commit_and_index(&user, move |e| {
            let halt = |r: UnparkError| {
                *refused_in.lock().unwrap_or_else(|p| p.into_inner()) = Some(r);
                Err(StoreError::NotLater)
            };
            let Some(from) = e.parked().map(|p| p.parked_from) else {
                return halt(UnparkError::NotParked);
            };
            let snap = reader.snapshot(from)?;
            unpark_in(e, &snap)?;
            let Some(mut key) = e.key(&fp).cloned() else {
                return halt(UnparkError::NotThisIdentity);
            };
            if key.status == sigillr_model::KeyStatus::Revoked || key.revoked.is_some() {
                return halt(UnparkError::KeyRevoked);
            }
            if let Some(version) = record {
                let mut detail = Mapping::new();
                detail.insert("notice_version", version);
                e.push_op(OpKind::ACKNOWLEDGE, By::User, None, detail)?;
            }
            let until = e.now() + life;
            let mut detail = Mapping::new();
            detail.insert("restored_from", from.to_string());
            detail.insert(
                "binding_until",
                rfc3339(until).map_err(|e| StoreError::Git(e.to_string()))?,
            );
            e.push_op(OpKind::UNPARK, By::User, Some(fp), detail)?;
            key.binding_until = Some(until);
            e.put_key(key)?;
            *end_in.lock().unwrap_or_else(|p| p.into_inner()) = Some(until);
            Ok(())
        })
        .await;
    match result {
        Ok(c) => {
            d.audit.emit(AuditEvent {
                kind: "identity.unparked",
                at: d.clock.now(),
                actor: Actor::User(user.clone()),
                subjects: vec![
                    Subject::User(user.clone()),
                    Subject::Key(fp),
                    Subject::Commit(c.commit),
                ],
                correlation_id: None,
            });
            let binding_until = (*end.lock().unwrap_or_else(|p| p.into_inner()))
                .unwrap_or_else(|| d.clock.now() + life);
            Ok(Unparked {
                user_id: user,
                commit: c.commit,
                binding_until,
            })
        }
        Err(e) => match refused.lock().unwrap_or_else(|p| p.into_inner()).take() {
            Some(r) => Err(r),
            None => Err(UnparkError::Store(e)),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::binding::identity_life;
    use sigillr_model::{
        Bound, Fingerprint, Issuer, KeyRecord, KeyStatus, KeyType, KeyUsage, LifecyclePolicy,
        OpSeq, Revocation,
    };
    use time::Duration;
    use time::macros::datetime;

    const T0: OffsetDateTime = datetime!(2026-01-01 00:00 UTC);

    fn key(n: u8, usage: KeyUsage, end: OffsetDateTime) -> KeyRecord {
        KeyRecord {
            fingerprint: Fingerprint::of_spki(&[n; 8]),
            key_type: KeyType::X509,
            usage,
            algorithm: "ecdsa-p256".into(),
            public_key: String::new(),
            not_before: T0,
            not_after: Some(T0 + Duration::days(3650)),
            issuer: Issuer::SelfSigned,
            status: KeyStatus::Active,
            bound: Bound {
                at: T0,
                op: OpSeq::FIRST,
            },
            binding_until: Some(end),
            revoked: None,
            subkeys: vec![],
        }
    }

    /// FTR-022: a login key revoked and a signing key still valid: not parked until the signing
    /// key's binding end plus the park period.
    #[test]
    fn identity_with_only_signing_key_is_parked_after_lapse() {
        let cfg = LifecycleConfig::default();
        let p = LifecyclePolicy {
            legacy_binding_until: T0,
            binding_life_days: 395,
            confirm_window_days: 60,
            park_after_days: 365,
            written: T0,
        };
        let mut login = key(1, KeyUsage::Login, T0 + Duration::days(395));
        login.status = KeyStatus::Revoked;
        login.revoked = Some(Revocation {
            at: T0 + Duration::days(10),
            by: By::User,
            reason: "user".into(),
            op: OpSeq::new(2),
        });
        let signing_end = T0 + Duration::days(300);
        let signing = key(2, KeyUsage::Signing, signing_end);
        let keys = [login, signing];
        let before = identity_life(&keys, Some(&p), signing_end - Duration::days(1), &cfg);
        assert_eq!(before.park_on, None, "the signing key is still valid");
        let after = identity_life(&keys, Some(&p), signing_end, &cfg);
        assert_eq!(after.no_valid_key_since, Some(signing_end));
        assert_eq!(after.park_on, Some(signing_end + Duration::days(365)));
    }

    /// A parker whose commits take `took` (paused time) and fail for the names in `fail`.
    struct Stub {
        users: Vec<UserId>,
        fail: Vec<UserId>,
        took: std::time::Duration,
        parked: Mutex<Vec<UserId>>,
        spans: Mutex<Vec<(tokio::time::Instant, tokio::time::Instant)>>,
    }

    #[async_trait]
    impl Parker for Stub {
        async fn candidates(&self, _: OffsetDateTime, limit: u32) -> Result<Vec<UserId>, String> {
            Ok(self.users.iter().take(limit as usize).cloned().collect())
        }
        async fn park_one(&self, user: &UserId, _: OffsetDateTime) -> Result<bool, String> {
            let start = tokio::time::Instant::now();
            tokio::time::sleep(self.took).await;
            self.spans
                .lock()
                .unwrap()
                .push((start, tokio::time::Instant::now()));
            if self.fail.contains(user) {
                return Err("precondition failed".into());
            }
            self.parked.lock().unwrap().push(user.clone());
            Ok(true)
        }
    }

    fn stub(fail: &[&str], took_ms: u64) -> Stub {
        let id = |s: &str| UserId::from_registry(s).unwrap();
        Stub {
            users: ["a1", "b2", "c3"].iter().map(|s| id(s)).collect(),
            fail: fail.iter().map(|s| id(s)).collect(),
            took: std::time::Duration::from_millis(took_ms),
            parked: Mutex::new(Vec::new()),
            spans: Mutex::new(Vec::new()),
        }
    }

    /// FTR-022: of three candidates the second fails; the first and third are parked.
    #[tokio::test(start_paused = true)]
    async fn park_job_skips_failed_identity_and_goes_on() {
        let s = stub(&["b2"], 1);
        let r = park_run(&s, T0, 100).await.unwrap();
        assert_eq!(r.parked, 2);
        assert_eq!(r.failed, 1);
        let parked: Vec<String> = s
            .parked
            .lock()
            .unwrap()
            .iter()
            .map(|u| u.to_string())
            .collect();
        assert_eq!(parked, ["a1", "c3"]);
        // the batch size bounds a run
        let s = stub(&[], 1);
        assert_eq!(park_run(&s, T0, 1).await.unwrap().parked, 1);
    }

    /// FTR-022: each commit starts at least as long after the previous one ended as that one
    /// took (300 ms here).
    #[tokio::test(start_paused = true)]
    async fn park_run_yields_between_commits() {
        let s = stub(&[], 300);
        park_run(&s, T0, 100).await.unwrap();
        let spans = s.spans.lock().unwrap().clone();
        assert_eq!(spans.len(), 3);
        for w in spans.windows(2) {
            let gap = w[1].0 - w[0].1;
            assert!(gap >= std::time::Duration::from_millis(300), "{gap:?}");
        }
    }
}
