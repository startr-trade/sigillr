//! Voluntary, irrevocable disable with a cancellation window (FEAT-036).
//!
//! A logged-in owner asks to disable; a `disable_requested` op is published and the identity is
//! `disabling` until `effective_at` (the request's time plus `SIGILLR_WAITING_WINDOW`). Until
//! then any still-valid bound key, the TOTP code or a recovery code cancels it with a
//! `disable_cancelled` op. When the window has passed, the completion job revokes every key and
//! commits `status: disabled` with one `disable_effective` op, queues back-channel logout and
//! then deletes every private row of the person. Each step is idempotent and resumable from the
//! intent row of the private store.
//!
//! "Already pending", "cooling down" and "not pending" are decided from a read at the
//! registry's head before anything is committed: `publish` writes a commit whenever its closure
//! succeeds, so the planners below only re-check the status and the ops head they were planned
//! against.

use sigillr_model::{
    By, Fingerprint, IdentityRecord, IdentityStatus, KeyStatus, OpRecord, OpSeq, Revocation,
};
use sigillr_private::PrivateError;
use sigillr_store::{Edit, Precondition, StoreError};
use time::{Duration, OffsetDateTime};

pub use sigillr_index::disable::{
    DISABLE_CANCELLED, DISABLE_EFFECTIVE, DISABLE_REQUESTED, DisableCancelled, DisableEffective,
    DisableRequested,
};

use crate::notice::{self, NoticeRequired};
use crate::second_factor::FactorError;

/// The scheduler job that completes disables past their deadline.
pub const DISABLE_JOB: &str = "disable-finaliser";

/// The reason written into each key revoked by a completed disable.
pub const REVOKED_REASON: &str = "identity_disabled";

/// Where an identity stands with respect to a disable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DisableState {
    /// No disable is pending and none took effect.
    None,
    /// A disable waits for its deadline.
    Pending {
        /// When it was asked for (the op's time).
        requested_at: OffsetDateTime,
        /// When it takes effect.
        effective_at: OffsetDateTime,
        /// The key the request was made with.
        by_key: Fingerprint,
        /// The `disable_requested` op.
        seq: OpSeq,
    },
    /// The identity is disabled for good.
    Disabled {
        /// When the disable took effect.
        at: OffsetDateTime,
    },
}

/// How a cancel is proved.
#[derive(Debug, Clone, Copy)]
pub enum CancelBy<'a> {
    /// A still-valid bound key, logged in.
    BoundKey(Fingerprint),
    /// A code: six digits are the TOTP code, anything else a recovery code.
    Code(&'a str),
}

/// How far [`complete_if_due`] got.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompletionStep {
    /// The deadline has not passed.
    NotDue,
    /// A cancel landed before the completion's commit.
    CancelledFirst,
    /// Every step is done; the private data is deleted.
    Done,
    /// The public commit and the logout are done; the purge waits for the logout outbox.
    Waiting,
}

/// Why a disable step was refused or failed.
#[derive(Debug, thiserror::Error)]
pub enum DisableError {
    /// The identity is already disabled.
    #[error("the identity is already disabled")]
    AlreadyDisabled,
    /// A disable was cancelled less than the cooldown ago.
    #[error("a disable was cancelled recently; another may start after {until}")]
    CoolingDown {
        /// When a new request is allowed.
        until: OffsetDateTime,
    },
    /// No disable is pending.
    #[error("no disable is pending")]
    NotPending,
    /// The deadline has not passed.
    #[error("the disable is not yet due")]
    NotYetDue,
    /// The typed user_id is not the logged-in identity's.
    #[error("the typed user_id does not match")]
    TypedUserIdMismatch,
    /// No such identity, or one whose status allows no disable.
    #[error("the identity cannot be disabled")]
    NotUsable,
    /// The permanence notice must be acknowledged first.
    #[error("the permanence notice must be acknowledged first")]
    Notice(NoticeRequired),
    /// The second factor was refused.
    #[error("second factor: {0}")]
    Factor(FactorError),
    /// The identity changed between every read and its commit.
    #[error("the identity changed meanwhile")]
    Conflict,
    /// The registry failed.
    #[error("the registry failed: {0}")]
    Store(StoreError),
    /// The private store failed.
    #[error("the private store failed: {0}")]
    Private(PrivateError),
}

/// Folds the record and its ops: status `disabling` with a readable last `disable_requested` op
/// is `Pending`; status `disabled` is `Disabled` (at the last `disable_effective` op, else the
/// last op); anything else is `None`.
pub fn disable_state(identity: &IdentityRecord, ops: &[OpRecord]) -> DisableState {
    match identity.status {
        IdentityStatus::Disabled => DisableState::Disabled {
            at: ops
                .iter()
                .rev()
                .find(|o| o.op == DISABLE_EFFECTIVE)
                .or(ops.last())
                .map_or(identity.created, |o| o.at),
        },
        IdentityStatus::Disabling => {
            let Some(op) = sigillr_index::disable::last_request(ops) else {
                return DisableState::None;
            };
            match (DisableRequested::from_detail(&op.detail), op.key) {
                (Some(d), Some(by_key)) => DisableState::Pending {
                    requested_at: op.at,
                    effective_at: d.effective_at,
                    by_key,
                    seq: op.seq,
                },
                _ => {
                    tracing::error!(user = %identity.user_id, seq = %op.seq, "unreadable disable_requested op");
                    DisableState::None
                }
            }
        }
        IdentityStatus::Active | IdentityStatus::Retired => DisableState::None,
    }
}

/// When a new request is allowed again: the last `disable_cancelled` op's time plus `cooldown`,
/// if that is after `now`.
pub fn cooling_until(
    ops: &[OpRecord],
    now: OffsetDateTime,
    cooldown: Duration,
) -> Option<OffsetDateTime> {
    let until = ops.iter().rev().find(|o| o.op == DISABLE_CANCELLED)?.at + cooldown;
    (until > now).then_some(until)
}

/// Blanks the profile at the head: no pseudonym, no tags. FEAT-039's retire calls it too.
pub fn blank_profile(r: &mut IdentityRecord) {
    r.pseudonym = None;
    r.tags.clear();
}

fn identity_of(edit: &Edit<'_>) -> Result<IdentityRecord, StoreError> {
    edit.identity()
        .cloned()
        .ok_or_else(|| StoreError::UnknownIdentity(edit.user_id().clone()))
}

/// Edit closure of a request: requires `IdentityStatusIs(Active)` and `OpsHeadIs(seen)`; writes
/// status `disabling` and one `disable_requested` op by `by_key` with
/// `effective_at = now + window` and the current notice version. Decides nothing else.
pub fn plan_request(
    edit: &mut Edit<'_>,
    seen: Option<OpSeq>,
    now: OffsetDateTime,
    window: Duration,
    by_key: &Fingerprint,
) -> Result<(), StoreError> {
    edit.require(&Precondition::IdentityStatusIs(IdentityStatus::Active))?;
    edit.require(&Precondition::OpsHeadIs(seen))?;
    let mut r = identity_of(edit)?;
    let detail = DisableRequested {
        effective_at: now + window,
        notice: notice::CURRENT.version,
    };
    edit.push_op(
        DISABLE_REQUESTED,
        By::User,
        Some(*by_key),
        detail.to_detail(),
    )?;
    r.status = IdentityStatus::Disabling;
    edit.put_identity(r)
}

/// Edit closure of a cancel: requires `IdentityStatusIs(Disabling)` and `OpsHeadIs(seen)`;
/// writes status `active` and one `disable_cancelled` op (`via` `bound_key`, `totp` or
/// `recovery_code`), naming `key` when a bound key cancelled.
pub fn plan_cancel(
    edit: &mut Edit<'_>,
    seen: Option<OpSeq>,
    key: Option<&Fingerprint>,
    via: &'static str,
) -> Result<(), StoreError> {
    edit.require(&Precondition::IdentityStatusIs(IdentityStatus::Disabling))?;
    edit.require(&Precondition::OpsHeadIs(seen))?;
    let mut r = identity_of(edit)?;
    let detail = DisableCancelled {
        via: via.to_owned(),
    };
    edit.push_op(
        DISABLE_CANCELLED,
        By::User,
        key.copied(),
        detail.to_detail(),
    )?;
    r.status = IdentityStatus::Active;
    edit.put_identity(r)
}

/// Edit closure of the completion: requires `IdentityStatusIs(Disabling)`, `OpsHeadIs(seen)`
/// and `now` at or after the pending request's `effective_at` (else `PreconditionFailed` of
/// `IdentityStatusIs(Disabling)`). In one change: one `disable_effective` op, every key not yet
/// revoked put revoked by the service with reason `identity_disabled`, the identity `disabled`
/// with its profile blanked. Returns the keys it revoked.
pub fn plan_complete(
    edit: &mut Edit<'_>,
    seen: Option<OpSeq>,
    now: OffsetDateTime,
) -> Result<Vec<Fingerprint>, StoreError> {
    let not_due = || {
        StoreError::PreconditionFailed(Precondition::IdentityStatusIs(IdentityStatus::Disabling))
    };
    edit.require(&Precondition::IdentityStatusIs(IdentityStatus::Disabling))?;
    edit.require(&Precondition::OpsHeadIs(seen))?;
    let mut r = identity_of(edit)?;
    let effective_at = sigillr_index::disable::last_request(edit.ops())
        .and_then(|o| DisableRequested::from_detail(&o.detail))
        .map(|d| d.effective_at)
        .ok_or_else(not_due)?;
    if now < effective_at {
        return Err(not_due());
    }
    let keys: Vec<_> = edit
        .keys()
        .filter(|k| k.status != KeyStatus::Revoked)
        .cloned()
        .collect();
    let revoked_keys: Vec<Fingerprint> = keys.iter().map(|k| k.fingerprint).collect();
    let detail = DisableEffective {
        revoked_keys: revoked_keys.clone(),
    };
    let seq = edit.push_op(DISABLE_EFFECTIVE, By::Service, None, detail.to_detail())?;
    for mut k in keys {
        k.status = KeyStatus::Revoked;
        k.revoked = Some(Revocation {
            at: now,
            by: By::Service,
            reason: REVOKED_REASON.to_owned(),
            op: seq,
        });
        edit.put_key(k)?;
    }
    r.status = IdentityStatus::Disabled;
    blank_profile(&mut r);
    edit.put_identity(r)?;
    Ok(revoked_keys)
}

#[cfg(test)]
mod tests {
    use sigillr_model::{
        Bound, Issuer, KeyRecord, KeyType, KeyUsage, Mapping, OpKind, UserId, from_yaml, to_yaml,
    };
    use sigillr_testkit::TempRegistry;
    use sigillr_testkit::fixtures::register_request;
    use time::macros::datetime;

    use super::*;

    const NOW: OffsetDateTime = datetime!(2026-11-22 10:00 UTC);

    fn fp(n: u8) -> Fingerprint {
        format!("sha256:{}", hex(n)).parse().unwrap()
    }

    fn hex(n: u8) -> String {
        format!("{n:02x}").repeat(32)
    }

    fn op(
        seq: u32,
        kind: OpKind,
        at: OffsetDateTime,
        key: Option<Fingerprint>,
        detail: Mapping,
    ) -> OpRecord {
        OpRecord {
            seq: OpSeq::new(seq),
            op: kind,
            at,
            user_id: UserId::from_registry("alice").unwrap(),
            by: By::User,
            key,
            detail,
            prev: None,
        }
    }

    fn identity(status: IdentityStatus) -> IdentityRecord {
        let mut rec = IdentityRecord::new(
            UserId::from_registry("alice").unwrap(),
            sigillr_model::Kind::Person,
            sigillr_model::Pseudonym::from_registry("Alice").unwrap(),
            vec!["tag".into()],
            NOW,
        );
        rec.status = status;
        rec
    }

    /// Each op's detail survives the op file's YAML, as the registry writes and reads it.
    #[test]
    fn disable_op_yaml_roundtrip() {
        let requested = DisableRequested {
            effective_at: NOW + Duration::hours(48),
            notice: 2,
        };
        let cancelled = DisableCancelled {
            via: "recovery_code".into(),
        };
        let effective = DisableEffective {
            revoked_keys: vec![fp(1), fp(2)],
        };
        let ops = [
            op(
                1,
                DISABLE_REQUESTED,
                NOW,
                Some(fp(1)),
                requested.to_detail(),
            ),
            op(2, DISABLE_CANCELLED, NOW, None, cancelled.to_detail()),
            op(3, DISABLE_EFFECTIVE, NOW, None, effective.to_detail()),
        ];
        let back: Vec<OpRecord> = ops
            .iter()
            .map(|o| from_yaml::<OpRecord>(&to_yaml(o)).expect("reads back"))
            .collect();
        assert_eq!(back[0].op.as_str(), "disable_requested");
        assert_eq!(back[1].op.as_str(), "disable_cancelled");
        assert_eq!(back[2].op.as_str(), "disable_effective");
        assert_eq!(back[0].key, Some(fp(1)));
        assert_eq!(
            DisableRequested::from_detail(&back[0].detail),
            Some(requested)
        );
        assert_eq!(
            DisableCancelled::from_detail(&back[1].detail),
            Some(cancelled)
        );
        assert_eq!(
            DisableEffective::from_detail(&back[2].detail),
            Some(effective)
        );
        let yaml = String::from_utf8(to_yaml(&ops[0])).unwrap();
        assert!(
            yaml.contains("effective_at: \"2026-11-24T10:00:00Z\""),
            "{yaml}"
        );
        assert!(yaml.contains("notice: 2"), "{yaml}");
        // A malformed detail is not read as a request.
        assert_eq!(DisableRequested::from_detail(&Mapping::new()), None);
    }

    #[test]
    fn disable_state_from_ops() {
        let effective_at = NOW + Duration::hours(48);
        let req = op(
            4,
            DISABLE_REQUESTED,
            NOW,
            Some(fp(1)),
            DisableRequested {
                effective_at,
                notice: 2,
            }
            .to_detail(),
        );
        // Active: nothing, whatever the ops say.
        assert_eq!(
            disable_state(
                &identity(IdentityStatus::Active),
                std::slice::from_ref(&req)
            ),
            DisableState::None
        );
        // Disabling with its request: pending, with the request's times, key and seq.
        assert_eq!(
            disable_state(
                &identity(IdentityStatus::Disabling),
                std::slice::from_ref(&req)
            ),
            DisableState::Pending {
                requested_at: NOW,
                effective_at,
                by_key: fp(1),
                seq: OpSeq::new(4),
            }
        );
        // The last request counts.
        let later = NOW + Duration::hours(30);
        let req2 = op(
            6,
            DISABLE_REQUESTED,
            later,
            Some(fp(2)),
            DisableRequested {
                effective_at: later + Duration::hours(48),
                notice: 2,
            }
            .to_detail(),
        );
        let cancel = op(
            5,
            DISABLE_CANCELLED,
            NOW + Duration::hours(1),
            None,
            DisableCancelled { via: "totp".into() }.to_detail(),
        );
        match disable_state(
            &identity(IdentityStatus::Disabling),
            &[req.clone(), cancel.clone(), req2],
        ) {
            DisableState::Pending { by_key, seq, .. } => {
                assert_eq!((by_key, seq), (fp(2), OpSeq::new(6)));
            }
            other => panic!("{other:?}"),
        }
        // Disabled: at the disable_effective op.
        let done_at = effective_at + Duration::minutes(1);
        let eff = op(
            7,
            DISABLE_EFFECTIVE,
            done_at,
            None,
            DisableEffective {
                revoked_keys: vec![],
            }
            .to_detail(),
        );
        assert_eq!(
            disable_state(&identity(IdentityStatus::Disabled), &[req.clone(), eff]),
            DisableState::Disabled { at: done_at }
        );
        // The cooldown runs from the last cancel.
        let cooldown = Duration::hours(24);
        let c_at = NOW + Duration::hours(1);
        assert_eq!(
            cooling_until(
                &[req.clone(), cancel.clone()],
                c_at + Duration::hours(2),
                cooldown
            ),
            Some(c_at + cooldown)
        );
        assert_eq!(
            cooling_until(&[req.clone(), cancel], c_at + cooldown, cooldown),
            None
        );
        assert_eq!(cooling_until(&[req], NOW, cooldown), None);
    }

    fn signing_key(n: u8, at: OffsetDateTime) -> KeyRecord {
        KeyRecord {
            fingerprint: fp(n),
            key_type: KeyType::Ssh,
            usage: KeyUsage::Signing,
            algorithm: "ssh-ed25519".into(),
            public_key: format!("ssh-ed25519 AAAA{n}"),
            not_before: at,
            not_after: None,
            issuer: Issuer::SelfSigned,
            status: KeyStatus::Active,
            bound: Bound {
                at,
                op: OpSeq::FIRST,
            },
            revoked: None,
            subkeys: vec![],
        }
    }

    #[test]
    fn plan_complete_revokes_every_key_in_one_change() {
        let reg = TempRegistry::new();
        let req = register_request(1, NOW);
        let user = req.user_id.clone();
        let login = req.key.fingerprint;
        reg.registry().register(req, NOW).expect("register");
        // Two more keys: one active, one already revoked by the user.
        reg.registry()
            .commit(&user, NOW, |e| {
                e.put_key(signing_key(1, NOW))?;
                e.put_key(signing_key(2, NOW))
            })
            .expect("bind");
        reg.registry()
            .revoke_key(&user, &fp(2), By::User, "user", None, NOW)
            .expect("revoke");
        let window = Duration::hours(48);
        let head = |reg: &TempRegistry| {
            let r = reg.registry().reader();
            r.snapshot(r.head().unwrap())
                .unwrap()
                .identity(&user)
                .unwrap()
                .unwrap()
        };
        let seen = head(&reg).ops.last().map(|o| o.seq);
        reg.registry()
            .commit(&user, NOW, |e| plan_request(e, seen, NOW, window, &login))
            .expect("request");

        // Before the deadline: refused, nothing written.
        let seen = head(&reg).ops.last().map(|o| o.seq);
        let early = NOW + window - Duration::seconds(1);
        let err = reg
            .registry()
            .commit(&user, early, |e| plan_complete(e, seen, early).map(|_| ()))
            .unwrap_err();
        assert!(
            matches!(
                err,
                StoreError::PreconditionFailed(Precondition::IdentityStatusIs(
                    IdentityStatus::Disabling
                ))
            ),
            "{err:?}"
        );
        // A stale head: refused.
        let late = NOW + window;
        let err = reg
            .registry()
            .commit(&user, late, |e| {
                plan_complete(e, Some(OpSeq::FIRST), late).map(|_| ())
            })
            .unwrap_err();
        assert!(
            matches!(
                err,
                StoreError::PreconditionFailed(Precondition::OpsHeadIs(_))
            ),
            "{err:?}"
        );

        let before = reg.registry().head();
        let mut revoked = Vec::new();
        let out = &mut revoked;
        reg.registry()
            .commit(&user, late, |e| {
                *out = plan_complete(e, seen, late)?;
                Ok(())
            })
            .expect("complete");
        let dir = head(&reg);
        // One commit.
        let r = reg.registry().reader();
        assert_eq!(
            r.verify_chain(Some(before), reg.registry().head()).unwrap(),
            1
        );
        let mut expect = vec![login, fp(1)];
        expect.sort();
        let mut got = revoked.clone();
        got.sort();
        assert_eq!(got, expect, "the two unrevoked keys");
        let last = dir.ops.last().unwrap();
        assert_eq!(last.op, DISABLE_EFFECTIVE);
        assert_eq!(last.by, By::Service);
        assert_eq!(
            DisableEffective::from_detail(&last.detail)
                .unwrap()
                .revoked_keys,
            revoked
        );
        for k in &dir.keys {
            assert_eq!(k.status, KeyStatus::Revoked, "{}", k.fingerprint);
            let rv = k.revoked.as_ref().unwrap();
            if k.fingerprint == fp(2) {
                assert_eq!(rv.reason, "user", "an earlier revocation stays");
            } else {
                assert_eq!(
                    (rv.reason.as_str(), rv.by, rv.op),
                    (REVOKED_REASON, By::Service, last.seq)
                );
            }
        }
        assert_eq!(dir.identity.status, IdentityStatus::Disabled);
        assert_eq!(dir.identity.pseudonym, None);
        assert!(dir.identity.tags.is_empty());
        assert!(
            matches!(disable_state(&dir.identity, &dir.ops), DisableState::Disabled { at } if at == late)
        );
    }
}
