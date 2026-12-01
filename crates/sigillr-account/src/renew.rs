//! Renewing a bound key's validity from a renewed certificate over the same key (FTR-011).
//!
//! The person confirms each renewal on `/keys/renew` (or its JSON route); nothing is published
//! at login. [`renew`] moves the private revocation inputs to the new certificate, then publishes
//! one signed `renew` op through the publishing gate, which sets the key record's `not_after`
//! and `issuer`. A renewal never shortens validity.

use sigillr_model::{
    Actor, AuditEvent, By, CommitId, Fingerprint, Issuer, KeyStatus, Mapping, OpKind, OpSeq,
    Subject, format::rfc3339,
};
use sigillr_private::HoldReason;
use sigillr_store::{Edit, StoreError};
use time::OffsetDateTime;

use crate::AccountDeps;
use crate::ca_revocation::record_revocation_inputs;
use crate::login::{Refusal, RenewalCandidate, RenewalOffer};
use crate::notice::{self, NoticeAck, NoticeRequired};
use crate::publish::{self, PublishError, PublishTarget};

/// What the renew form or JSON body sends.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenewRequest {
    /// The key the person confirms; must be the presented certificate's.
    pub fingerprint: Fingerprint,
    /// The permanence notice acknowledgement, when the identity is not at the current version.
    pub notice: Option<NoticeAck>,
}

/// A renewal done, or already current.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Renewed {
    /// The renew commit; `None` when the record was already current (a concurrent request).
    pub commit: Option<CommitId>,
    /// The key record's end of validity now.
    pub not_after: OffsetDateTime,
}

/// Why a renewal was refused or failed. Nothing was committed.
#[derive(Debug, thiserror::Error)]
pub enum RenewError {
    /// The certificate or key does not allow it.
    #[error("renewal refused: {0:?}")]
    Refused(Refusal),
    /// The form names another key than the presented certificate's.
    #[error("the form names another key than the presented certificate's")]
    Mismatch,
    /// The current permanence notice must be acknowledged first.
    #[error("the permanence notice must be acknowledged first")]
    NoticeRequired(NoticeRequired),
    /// The registry could not be written.
    #[error("the registry failed: {0}")]
    Store(StoreError),
    /// The identity is a provisional registration, not published yet (FTR-022).
    #[error("the identity is not published yet")]
    NotPublished,
}

/// The published spelling of an issuer in the op detail: the CA's DN, or `self-signed`.
fn issuer_name(i: &Issuer) -> String {
    match i {
        Issuer::SelfSigned => "self-signed".to_owned(),
        Issuer::Ca { dn } => dn.clone(),
    }
}

fn ts(t: OffsetDateTime) -> String {
    rfc3339(t).unwrap_or_else(|_| t.to_string())
}

/// The `renew` op's detail: the new and previous `not_after`, the certificate's `notBefore`
/// (history only), the issuer, and `previous_issuer` only when it changed. Nothing else of the
/// certificate (no serial, subject or URL) is published.
pub(crate) fn renew_detail(offer: &RenewalOffer, cert_not_before: OffsetDateTime) -> Mapping {
    let mut detail = Mapping::new();
    detail.insert("not_after", ts(offer.presented_not_after));
    detail.insert("previous_not_after", ts(offer.recorded_not_after));
    detail.insert("cert_not_before", ts(cert_not_before));
    detail.insert("issuer", issuer_name(&offer.presented_issuer));
    if offer.presented_issuer != offer.recorded_issuer {
        detail.insert("previous_issuer", issuer_name(&offer.recorded_issuer));
    }
    detail
}

/// The renewal's edit, against head: the key must still be unrevoked and end before the
/// certificate (else `KeyAlreadyRevoked` or `NotLater`, nothing written); then the `renew` op
/// and the key record with the new `not_after` and `issuer`. `not_before` and `bound` stay.
pub(crate) fn apply_renew(
    e: &mut Edit<'_>,
    offer: &RenewalOffer,
    detail: Mapping,
    binding_life: time::Duration,
) -> Result<OpSeq, StoreError> {
    let fp = offer.fingerprint;
    let mut key = e.key(&fp).cloned().ok_or(StoreError::UnknownKey(fp))?;
    if key.status == KeyStatus::Revoked || key.revoked.is_some() {
        return Err(StoreError::KeyAlreadyRevoked);
    }
    if key
        .not_after
        .is_some_and(|n| n >= offer.presented_not_after)
    {
        return Err(StoreError::NotLater);
    }
    let seq = e.push_op(OpKind::RENEW, By::User, Some(fp), detail)?;
    key.not_after = Some(offer.presented_not_after);
    key.issuer = offer.presented_issuer.clone();
    // FTR-022: a renewal also renews the binding.
    key.binding_until = Some(e.now() + binding_life);
    e.put_key(key)?;
    Ok(seq)
}

/// Renews `cand`'s key. The form's fingerprint must be the presented one (else `Mismatch`,
/// nothing done) and the notice is pre-checked. Under the advisory lock `revoke:<fp>` (the lock
/// a CA revocation takes, so the two never interleave): the revocation inputs move to the new
/// certificate (a self-signed one has none), the old certificate's `ca_status` row goes, and a
/// `superseded` hold is lifted, all before the commit (a `certificateHold` refuses the renewal,
/// `HeldByCa`); then one commit through the publishing gate; then the audit event
/// `key.renewed`. A record already current answers `commit: None`.
pub async fn renew(
    deps: &AccountDeps,
    cand: RenewalCandidate,
    req: RenewRequest,
) -> Result<Renewed, RenewError> {
    let fp = cand.offer.fingerprint;
    if req.fingerprint != fp {
        return Err(RenewError::Mismatch);
    }
    let user = cand.user_id.clone();
    let (version, _) = publish::ack_state(deps, &user)
        .await
        .map_err(RenewError::Store)?;
    notice::require(version, req.notice.as_ref()).map_err(RenewError::NoticeRequired)?;

    let lock = format!("revoke:{fp}");
    let outcome = deps
        .private
        .with_advisory_lock(&lock, || renew_locked(deps, &cand, req.notice.as_ref()))
        .await
        .map_err(|e| {
            tracing::warn!(error = %e, "renewal lock unavailable");
            RenewError::Refused(Refusal::Unavailable)
        })??;
    tracing::info!(
        key = %sigillr_pki::fingerprint::short(&fp),
        outcome = if outcome.commit.is_some() { "renewed" } else { "already current" },
        "key renewal"
    );
    Ok(outcome)
}

async fn renew_locked(
    deps: &AccountDeps,
    cand: &RenewalCandidate,
    ack: Option<&NoticeAck>,
) -> Result<Renewed, RenewError> {
    let fp = cand.offer.fingerprint;
    let user = &cand.user_id;
    let unavailable = |e: sigillr_private::PrivateError| {
        tracing::warn!(error = %e, "private store unavailable; renewal refused");
        RenewError::Refused(Refusal::Unavailable)
    };
    // FTR-013 / FTR-011 T8: a CA's certificateHold suspends the key and refuses a renewal; a
    // `superseded` hold (the CA revoked the recorded certificate because it renewed it) is what
    // a renewal lifts, below.
    let superseded = match crate::ca_revocation::hold_of(deps, &fp).await {
        Ok(Some(h)) if h.hold_reason == HoldReason::Superseded => true,
        Ok(Some(_)) => return Err(RenewError::Refused(Refusal::HeldByCa)),
        Ok(None) => false,
        Err(e) => return Err(unavailable(e)),
    };
    // 1. The private revocation inputs follow the new certificate, before the commit. If the
    //    commit then fails, they name a newer valid certificate over the same key, which is
    //    still a correct revocation subject.
    match &cand.checked.issuer {
        Some(issuer) => record_revocation_inputs(deps, user, &cand.checked.cert, issuer)
            .await
            .map_err(unavailable)?,
        None => {
            deps.private
                .revocation_inputs()
                .delete(&fp, user)
                .await
                .map_err(unavailable)?;
        }
    }
    deps.private
        .ca_status()
        .delete(&fp)
        .await
        .map_err(unavailable)?;
    // The `superseded` hold goes with the old certificate (FTR-011 T8).
    if superseded {
        deps.private
            .ca_holds()
            .lift(&fp)
            .await
            .map_err(unavailable)?;
        deps.metrics
            .hold_event(sigillr_telemetry::HoldEvent::Lifted);
    }

    // 2. One commit through the publishing gate.
    let detail = renew_detail(&cand.offer, cand.checked.cert.not_before);
    let offer = cand.offer.clone();
    let life = deps.cfg.lifecycle.binding_life;
    let committed = publish::publish(deps, PublishTarget::Existing(user.clone()), ack, move |e| {
        apply_renew(e, &offer, detail, life).map(|_| ())
    })
    .await;
    // 3. A concurrent renewal already did it; a revocation got there first.
    let committed = match committed {
        Ok(c) => c,
        Err(PublishError::Store(StoreError::NotLater)) => {
            return Ok(Renewed {
                commit: None,
                not_after: cand.offer.presented_not_after,
            });
        }
        Err(PublishError::Store(StoreError::KeyAlreadyRevoked)) => {
            return Err(RenewError::Refused(Refusal::KeyRevoked));
        }
        Err(PublishError::Store(e)) => return Err(RenewError::Store(e)),
        Err(PublishError::NoticeRequired(n)) => return Err(RenewError::NoticeRequired(n)),
        Err(PublishError::NotPublished) => return Err(RenewError::NotPublished),
    };

    // 4. Audit, once per committed renewal.
    deps.audit.emit(AuditEvent {
        kind: "key.renewed",
        at: deps.clock.now(),
        actor: Actor::User(user.clone()),
        subjects: vec![
            Subject::User(user.clone()),
            Subject::Key(fp),
            Subject::Commit(committed.commit),
        ],
        correlation_id: None,
    });
    Ok(Renewed {
        commit: Some(committed.commit),
        not_after: cand.offer.presented_not_after,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use sigillr_testkit::TempRegistry;
    use sigillr_testkit::fixtures::register_request;
    use time::macros::datetime;

    const NOW: OffsetDateTime = datetime!(2026-06-01 00:00 UTC);

    fn offer(fp: Fingerprint, recorded: Issuer, presented: Issuer) -> RenewalOffer {
        RenewalOffer {
            fingerprint: fp,
            recorded_not_after: NOW + time::Duration::days(365),
            presented_not_after: datetime!(2027-09-01 00:00 UTC),
            recorded_issuer: recorded,
            presented_issuer: presented,
        }
    }

    #[test]
    fn renew_op_detail_is_complete() {
        let reg = TempRegistry::new();
        let req = register_request(1, NOW);
        let user = req.user_id.clone();
        let fp = req.key.fingerprint;
        let not_before = req.key.not_before;
        reg.registry().register(req, NOW).expect("register");
        let cert_not_before = datetime!(2026-05-30 00:00 UTC);

        // Self-signed to self-signed: no previous_issuer, `self-signed` spelled out.
        let same = offer(fp, Issuer::SelfSigned, Issuer::SelfSigned);
        let detail = renew_detail(&same, cert_not_before);
        assert_eq!(
            detail.get("not_after").and_then(|v| v.as_str()),
            Some("2027-09-01T00:00:00Z")
        );
        assert_eq!(
            detail.get("previous_not_after").and_then(|v| v.as_str()),
            Some("2027-06-01T00:00:00Z")
        );
        assert_eq!(
            detail.get("cert_not_before").and_then(|v| v.as_str()),
            Some("2026-05-30T00:00:00Z")
        );
        assert_eq!(
            detail.get("issuer").and_then(|v| v.as_str()),
            Some("self-signed")
        );
        assert!(detail.get("previous_issuer").is_none());
        assert_eq!(detail.len(), 4, "nothing else of the certificate");

        // An issuer change publishes both.
        let ca = Issuer::Ca {
            dn: "CN=Example CA,O=Example".into(),
        };
        let changed = offer(fp, Issuer::SelfSigned, ca.clone());
        let d2 = renew_detail(&changed, cert_not_before);
        assert_eq!(
            d2.get("issuer").and_then(|v| v.as_str()),
            Some("CN=Example CA,O=Example")
        );
        assert_eq!(
            d2.get("previous_issuer").and_then(|v| v.as_str()),
            Some("self-signed")
        );

        // The edit: the renew op, then the record with the new end and issuer.
        reg.registry()
            .commit(&user, NOW, |e| {
                let seq = apply_renew(e, &changed, d2.clone(), time::Duration::days(395))?;
                let op = e.ops().last().expect("op");
                assert_eq!(op.seq, seq);
                assert_eq!(op.op, OpKind::RENEW);
                assert_eq!(op.by, By::User);
                assert_eq!(op.key, Some(fp));
                assert_eq!(op.detail, d2);
                let key = e.key(&fp).expect("key");
                assert_eq!(key.not_after, Some(changed.presented_not_after));
                assert_eq!(key.issuer, ca);
                assert_eq!(key.not_before, not_before, "not_before is kept");
                assert_eq!(key.binding_until, Some(NOW + time::Duration::days(395)));
                Ok(())
            })
            .expect("renew commit");

        // Again at head: the record is current, NotLater, nothing written.
        let head = reg.registry().head();
        let again = reg.registry().commit(&user, NOW, |e| {
            apply_renew(e, &changed, d2.clone(), time::Duration::days(395)).map(|_| ())
        });
        assert!(matches!(again, Err(StoreError::NotLater)));
        assert_eq!(reg.registry().head(), head);
    }
}
