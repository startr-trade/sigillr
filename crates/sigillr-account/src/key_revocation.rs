//! A user revokes one of their bound keys (FEAT-030): one service-signed commit through the
//! publishing gate with the holder's reason (`user` when the key is no longer used,
//! `key_compromise` when it may be compromised), then every grant made with the key ends. An
//! intent row in the private store, written under the lock `revoke:<fingerprint>` before the
//! commit, lets the `key-revocation-resume` job finish a revoke that crashed between the two
//! stores.

use sigillr_model::{By, EffectiveKeyStatus, Fingerprint, KeyRecord, KeyStatus, KeyUsage, OpSeq};
use sigillr_store::{Edit, StoreError, revoke_in};
use time::OffsetDateTime;

use crate::notice::NoticeRequired;

/// The revocation code a holder writes when the key is no longer used.
pub const REASON_USER: &str = "user";
/// The revocation code a holder writes when the key may be compromised.
pub const REASON_KEY_COMPROMISE: &str = "key_compromise";
/// The audit kind of a user's key revocation.
pub const KEY_REVOKED: &str = "key.revoked";

/// Why the holder revokes a key; the only two codes a holder can publish.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HolderReason {
    /// The key is no longer used (`user`).
    NoLongerUsed,
    /// The key may be compromised (`key_compromise`).
    Compromised,
}

impl HolderReason {
    /// The code written to the registry.
    pub fn as_str(self) -> &'static str {
        match self {
            HolderReason::NoLongerUsed => REASON_USER,
            HolderReason::Compromised => REASON_KEY_COMPROMISE,
        }
    }

    /// The reason a code names; `None` for anything but the two codes.
    pub fn parse(s: &str) -> Option<HolderReason> {
        match s {
            REASON_USER => Some(HolderReason::NoLongerUsed),
            REASON_KEY_COMPROMISE => Some(HolderReason::Compromised),
            _ => None,
        }
    }
}

/// Why a revoke or a mark was refused or failed.
#[derive(Debug, thiserror::Error)]
pub enum KeyRevokeError {
    /// No such key, or another identity's key (one answer, so it is not an oracle).
    #[error("no such key")]
    NotYours,
    /// The key is already revoked.
    #[error("the key is already revoked")]
    AlreadyRevoked,
    /// The key is the identity's last active login key and the person did not confirm.
    #[error("the key is the last active login key")]
    LastKeyNeedsConfirmation,
    /// A mark of a key that is not revoked.
    #[error("the key is not revoked")]
    NotRevoked,
    /// A mark of a key already revoked as compromised.
    #[error("the key is already marked compromised")]
    AlreadyCompromised,
    /// A mark of a key revoked by its CA or by a disable.
    #[error("the key's revocation cannot be marked")]
    NotMarkable,
    /// The identity changed meanwhile, three times running.
    #[error("the identity changed meanwhile")]
    Conflict,
    /// The current permanence notice is not acknowledged; nothing was committed.
    #[error("the permanence notice must be acknowledged first")]
    NoticeRequired(NoticeRequired),
    /// The registry or the index cannot be read or written; nothing was committed.
    #[error("the registry is unavailable")]
    RegistryUnavailable,
    /// The private store cannot be reached; nothing was committed.
    #[error("the private store is unavailable")]
    StoreUnavailable,
}

/// The one status rule of a key for the account pages, the list route and
/// [`plan_user_revoke`].
pub fn key_status(k: &KeyRecord, now: OffsetDateTime) -> EffectiveKeyStatus {
    k.effective_status(now)
}

/// Checks a revoke before anything is written: `NotYours` if `key` is not among `keys`,
/// `AlreadyRevoked` if its stored status is revoked, `LastKeyNeedsConfirmation` if it is an
/// active login key, no other login key is active, and the person did not confirm. A lapsed,
/// expired or not-yet-valid key never counts as active, and revoking one is allowed.
pub fn plan_user_revoke(
    keys: &[KeyRecord],
    key: &Fingerprint,
    confirm_last_key: bool,
    now: OffsetDateTime,
) -> Result<(), KeyRevokeError> {
    let k = keys
        .iter()
        .find(|k| k.fingerprint == *key)
        .ok_or(KeyRevokeError::NotYours)?;
    if k.status == KeyStatus::Revoked {
        return Err(KeyRevokeError::AlreadyRevoked);
    }
    let active_login = |k: &KeyRecord| {
        k.usage == KeyUsage::Login && key_status(k, now) == EffectiveKeyStatus::Active
    };
    if active_login(k)
        && !keys
            .iter()
            .any(|o| o.fingerprint != *key && active_login(o))
        && !confirm_last_key
    {
        return Err(KeyRevokeError::LastKeyNeedsConfirmation);
    }
    Ok(())
}

/// The registry half of a user's revoke: a `revoke` op `by: user` whose detail holds only the
/// holder's code and the key that authorised it.
pub fn apply_user_revoke(
    e: &mut Edit<'_>,
    key: &Fingerprint,
    reason: HolderReason,
    authorised_by: &Fingerprint,
) -> Result<OpSeq, StoreError> {
    revoke_in(e, key, By::User, reason.as_str(), Some(authorised_by))
}

#[cfg(test)]
mod tests {
    use sigillr_model::{OpKind, UserId};
    use sigillr_store::Registry;
    use sigillr_testkit::TempRegistry;
    use sigillr_testkit::fixtures::register_request;
    use sigillr_testkit::keys::{Alg, new_key};
    use time::Duration;
    use time::macros::datetime;

    use super::*;

    const NOW: OffsetDateTime = datetime!(2026-12-01 10:00:00 UTC);

    /// A registry with one identity; its user_id and its login key.
    fn one_identity(tr: &TempRegistry) -> (UserId, Fingerprint) {
        let req = register_request(1, NOW);
        let ids = (req.user_id.clone(), req.key.fingerprint);
        tr.registry().register(req, NOW).expect("register");
        ids
    }

    fn keys_of(reg: &Registry, user: &UserId) -> Vec<KeyRecord> {
        let snap = reg.reader().snapshot(reg.head()).expect("snapshot");
        snap.identity(user).expect("read").expect("identity").keys
    }

    /// R-1 support: the op detail holds only the holder's code and `authorised_by`.
    #[test]
    fn render_revoke_op_has_no_free_text() {
        for reason in [HolderReason::NoLongerUsed, HolderReason::Compromised] {
            let tr = TempRegistry::new();
            let (user, fp) = one_identity(&tr);
            let later = NOW + Duration::hours(1);
            let c = tr
                .registry()
                .commit(&user, later, move |e| {
                    apply_user_revoke(e, &fp, reason, &fp).map(|_| ())
                })
                .expect("revoke");
            let snap = tr.registry().reader().snapshot(c.commit).expect("snapshot");
            let dir = snap.identity(&user).expect("read").expect("identity");
            let op = dir.ops.last().expect("an op");
            assert_eq!(
                (op.op.clone(), op.by, op.key),
                (OpKind::REVOKE, By::User, Some(fp))
            );
            let mut fields: Vec<(String, String)> = op
                .detail
                .iter()
                .map(|(k, v)| (k.to_owned(), v.as_str().expect("a string").to_owned()))
                .collect();
            fields.sort();
            assert_eq!(
                fields,
                vec![
                    ("authorised_by".to_owned(), fp.to_string()),
                    ("reason".to_owned(), reason.as_str().to_owned()),
                ]
            );
            let r = dir.keys[0].revoked.as_ref().expect("revoked");
            assert_eq!(
                (r.by, r.reason.as_str(), r.at),
                (By::User, reason.as_str(), later)
            );
        }
    }

    /// R-1 support: a second revoke of the same key is refused and the head does not move.
    #[test]
    fn revoke_twice_is_409_no_second_commit() {
        let tr = TempRegistry::new();
        let (user, fp) = one_identity(&tr);
        let reason = HolderReason::NoLongerUsed;
        tr.registry()
            .commit(&user, NOW, move |e| {
                apply_user_revoke(e, &fp, reason, &fp).map(|_| ())
            })
            .expect("first revoke");
        let head = tr.registry().head();
        let again = tr.registry().commit(&user, NOW, move |e| {
            apply_user_revoke(e, &fp, HolderReason::Compromised, &fp).map(|_| ())
        });
        assert!(matches!(again, Err(StoreError::KeyAlreadyRevoked)));
        assert_eq!(tr.registry().head(), head);
        assert!(matches!(
            plan_user_revoke(&keys_of(tr.registry(), &user), &fp, true, NOW),
            Err(KeyRevokeError::AlreadyRevoked)
        ));
    }

    /// R-1 support: only active keys of usage login count; an expired second login key does not
    /// save the last active one, and revoking the expired one is allowed.
    #[test]
    fn last_key_needs_confirmation() {
        let tr = TempRegistry::new();
        let (user, fp) = one_identity(&tr);
        let only = keys_of(tr.registry(), &user);
        assert!(matches!(
            plan_user_revoke(&only, &fp, false, NOW),
            Err(KeyRevokeError::LastKeyNeedsConfirmation)
        ));
        assert!(plan_user_revoke(&only, &fp, true, NOW).is_ok());

        let mut expired = only[0].clone();
        expired.fingerprint = new_key(Alg::P256, NOW).fingerprint;
        expired.not_after = Some(NOW - Duration::days(1));
        let mut signing = only[0].clone();
        signing.fingerprint = new_key(Alg::Ed25519, NOW).fingerprint;
        signing.usage = KeyUsage::Signing;
        let keys = vec![only[0].clone(), expired.clone(), signing.clone()];
        assert!(matches!(
            plan_user_revoke(&keys, &fp, false, NOW),
            Err(KeyRevokeError::LastKeyNeedsConfirmation)
        ));
        assert!(plan_user_revoke(&keys, &expired.fingerprint, false, NOW).is_ok());
        assert!(plan_user_revoke(&keys, &signing.fingerprint, false, NOW).is_ok());

        let mut second = only[0].clone();
        second.fingerprint = new_key(Alg::P256, NOW).fingerprint;
        let keys = vec![only[0].clone(), second];
        assert!(plan_user_revoke(&keys, &fp, false, NOW).is_ok());

        let stranger = new_key(Alg::P256, NOW).fingerprint;
        assert!(matches!(
            plan_user_revoke(&keys, &stranger, true, NOW),
            Err(KeyRevokeError::NotYours)
        ));
    }
}
