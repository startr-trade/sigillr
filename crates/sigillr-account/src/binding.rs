//! Binding life (FTR-022): a key's binding lasts until its certificate's end or the binding life
//! after it was last bound, renewed, claimed or confirmed, whichever comes first. A login inside
//! the confirmation window before the end commits one `confirm` op; an identity with no valid
//! key for the park period is parked ([`crate::park`]).
//!
//! [`key_life`] and [`identity_life`] are what the account page and the dashboard read; the
//! sentences they show are the constants of [`texts`], and no other wording.

use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use sigillr_index::ParkedKeyAnswer;
use sigillr_model::{
    Actor, AuditEvent, By, CommitId, Fingerprint, KeyRecord, KeyStatus, KeyUsage, LifecyclePolicy,
    Mapping, OpKind, Subject, UserId, Value, format::rfc3339,
};
use sigillr_store::StoreError;
use time::{Duration, OffsetDateTime};

use crate::AccountDeps;

/// The lifecycle settings (`SIGILLR_BINDING_LIFE` and the eight that follow it).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LifecycleConfig {
    /// How long a binding lasts after it is written (`SIGILLR_BINDING_LIFE`, 395 days).
    pub binding_life: Duration,
    /// A login confirms only when the binding ends within this (`SIGILLR_BINDING_CONFIRM_WINDOW`,
    /// 60 days).
    pub confirm_window: Duration,
    /// An identity with no valid key for this long is parked (`SIGILLR_PARK_AFTER`, 365 days).
    pub park_after: Duration,
    /// How often the park job runs (`SIGILLR_PARK_EVERY`, 1 hour).
    pub park_every: std::time::Duration,
    /// Identities parked per run, at most (`SIGILLR_PARK_BATCH`, 100).
    pub park_batch: u32,
    /// A later login publishes a provisional registration from this long after sign-up
    /// (`SIGILLR_PROVISIONAL_CONFIRM_AFTER`, 24 hours).
    pub provisional_confirm_after: Duration,
    /// An unpublished registration is purged after this (`SIGILLR_PROVISIONAL_LIFETIME`, 7 days).
    pub provisional_lifetime: Duration,
    /// Registrations held at once (`SIGILLR_PROVISIONAL_MAX`, 50 000).
    pub provisional_max: u32,
    /// Reserved names at which provisional identities stop signing in and answering lookups
    /// (`SIGILLR_RESERVED_NAMES_MAX`, 1 000 000).
    pub reserved_names_max: u64,
}

impl Default for LifecycleConfig {
    fn default() -> Self {
        LifecycleConfig {
            binding_life: Duration::days(395),
            confirm_window: Duration::days(60),
            park_after: Duration::days(365),
            park_every: std::time::Duration::from_secs(3600),
            park_batch: 100,
            provisional_confirm_after: Duration::hours(24),
            provisional_lifetime: Duration::days(7),
            provisional_max: 50_000,
            reserved_names_max: 1_000_000,
        }
    }
}

/// Whether a key's binding asks for a confirmation now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Due {
    /// Nothing to do (no policy, revoked, expired, or the end is further than the window).
    NotDue,
    /// The binding ends within the window, at `until`.
    Due {
        /// The binding's end.
        until: OffsetDateTime,
    },
    /// The binding ended at `since`.
    Lapsed {
        /// The binding's end.
        since: OffsetDateTime,
    },
}

/// Whether `key` is due for confirmation at `now`: `NotDue` when the policy is absent, when the
/// key is revoked or its `not_after` has passed, or when its binding ends further than `window`
/// away; `Lapsed` when the end has passed; else `Due`.
pub fn due(
    key: &KeyRecord,
    policy: Option<&LifecyclePolicy>,
    now: OffsetDateTime,
    window: Duration,
) -> Due {
    let Some(policy) = policy else {
        return Due::NotDue;
    };
    if key.status == KeyStatus::Revoked
        || key.revoked.is_some()
        || key.not_after.is_some_and(|na| now >= na)
    {
        return Due::NotDue;
    }
    let Some(end) = key.binding_end(Some(policy)) else {
        return Due::NotDue;
    };
    if end <= now {
        Due::Lapsed { since: end }
    } else if end - now > window {
        Due::NotDue
    } else {
        Due::Due { until: end }
    }
}

/// Sets `key`'s binding end to `now` plus the binding life: every path that binds, renews or
/// claims a key calls it on the record it writes.
pub fn stamp(key: &mut KeyRecord, now: OffsetDateTime, cfg: &LifecycleConfig) {
    key.binding_until = Some(now + cfg.binding_life);
}

/// A confirmation, or none needed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Confirmed {
    /// The confirm commit; `None` when the key was not due (or a parallel request confirmed it).
    pub commit: Option<CommitId>,
    /// The key's binding end now; `None` on a registry without a lifecycle policy.
    pub binding_until: Option<OffsetDateTime>,
}

/// Why a key was not confirmed. Nothing was committed.
#[derive(Debug, thiserror::Error)]
pub enum ConfirmError {
    /// The key is not one of the identity's.
    #[error("the key is not one of this identity's")]
    NotYours,
    /// The key is revoked.
    #[error("the key is revoked")]
    Revoked,
    /// The key's certificate has expired: a login cannot confirm it.
    #[error("the key's certificate has expired")]
    CertificateExpired,
    /// The identity is not published (provisional or parked).
    #[error("the identity is not published")]
    NotPublished,
    /// The registry could not be written.
    #[error("the registry failed: {0}")]
    Store(StoreError),
}

/// What the confirm closure found, carried out of the commit.
enum Stop {
    Refused(ConfirmError),
    NotDue(Option<OffsetDateTime>),
}

/// Confirms `fp`, one of `user`'s keys, in one commit: one `confirm` op (`by: user`, `key: fp`,
/// detail `binding_until`, `previous_binding_until` and `also`, the signing keys confirmed with
/// it) and each named key record with the new end. Against head: the key must be the user's,
/// unrevoked, its certificate not expired, the identity published, and the key still due (else
/// nothing is written and the current end is answered: two requests at once write once). The
/// signing keys confirmed with it are every unrevoked, unexpired signing key of the identity
/// whose binding ends before the new end (R-2). Audit `key.confirmed`.
pub async fn confirm(
    d: &AccountDeps,
    user: &UserId,
    fp: &Fingerprint,
) -> Result<Confirmed, ConfirmError> {
    let cfg = d.cfg.lifecycle.clone();
    let stop: Arc<Mutex<Option<Stop>>> = Arc::new(Mutex::new(None));
    let new_end: Arc<Mutex<Option<OffsetDateTime>>> = Arc::new(Mutex::new(None));
    let (fp_in, stop_in, end_in) = (*fp, Arc::clone(&stop), Arc::clone(&new_end));
    let result = d
        .commit_and_index(user, move |e| {
            let halt = |s: Stop| {
                *stop_in.lock().unwrap_or_else(|p| p.into_inner()) = Some(s);
                Err(StoreError::NotLater)
            };
            if e.identity().is_none() {
                return halt(Stop::Refused(ConfirmError::NotPublished));
            }
            let Some(key) = e.key(&fp_in).cloned() else {
                return halt(Stop::Refused(ConfirmError::NotYours));
            };
            let now = e.now();
            if key.status == KeyStatus::Revoked || key.revoked.is_some() {
                return halt(Stop::Refused(ConfirmError::Revoked));
            }
            if key.not_after.is_some_and(|na| now >= na) {
                return halt(Stop::Refused(ConfirmError::CertificateExpired));
            }
            let policy = e.snapshot().lifecycle()?;
            match due(&key, policy.as_ref(), now, cfg.confirm_window) {
                Due::NotDue => {
                    return halt(Stop::NotDue(key.binding_end(policy.as_ref())));
                }
                Due::Due { .. } | Due::Lapsed { .. } => {}
            }
            let end = now + cfg.binding_life;
            let also: Vec<KeyRecord> = e
                .keys()
                .filter(|k| {
                    k.fingerprint != fp_in
                        && k.usage == KeyUsage::Signing
                        && k.status != KeyStatus::Revoked
                        && k.revoked.is_none()
                        && !k.not_after.is_some_and(|na| now >= na)
                        && k.binding_end(policy.as_ref()).is_some_and(|b| b < end)
                })
                .cloned()
                .collect();
            let mut detail = Mapping::new();
            detail.insert("binding_until", ts(end)?);
            if let Some(prev) = key.binding_end(policy.as_ref()) {
                detail.insert("previous_binding_until", ts(prev)?);
            }
            detail.insert(
                "also",
                Value::Seq(
                    also.iter()
                        .map(|k| Value::String(k.fingerprint.to_string()))
                        .collect(),
                ),
            );
            e.push_op(OpKind::CONFIRM, By::User, Some(fp_in), detail)?;
            for mut k in std::iter::once(key).chain(also) {
                k.binding_until = Some(end);
                e.put_key(k)?;
            }
            *end_in.lock().unwrap_or_else(|p| p.into_inner()) = Some(end);
            Ok(())
        })
        .await;
    match result {
        Ok(committed) => {
            d.audit.emit(AuditEvent {
                kind: "key.confirmed",
                at: d.clock.now(),
                actor: Actor::User(user.clone()),
                subjects: vec![
                    Subject::User(user.clone()),
                    Subject::Key(*fp),
                    Subject::Commit(committed.commit),
                ],
                correlation_id: None,
            });
            let end = *new_end.lock().unwrap_or_else(|p| p.into_inner());
            Ok(Confirmed {
                commit: Some(committed.commit),
                binding_until: end,
            })
        }
        Err(e) => match stop.lock().unwrap_or_else(|p| p.into_inner()).take() {
            Some(Stop::Refused(r)) => Err(r),
            Some(Stop::NotDue(end)) => Ok(Confirmed {
                commit: None,
                binding_until: end,
            }),
            None => Err(ConfirmError::Store(e)),
        },
    }
}

fn ts(t: OffsetDateTime) -> Result<String, StoreError> {
    rfc3339(t).map_err(|e| StoreError::Git(e.to_string()))
}

/// A key's binding as the account page shows it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyLife {
    /// The binding's end; `None`: no binding end.
    pub binding_end: Option<OffsetDateTime>,
    /// Whether it asks for a confirmation now.
    pub due: Due,
}

/// `key`'s binding end and whether it is due, at `now`.
pub fn key_life(
    key: &KeyRecord,
    policy: Option<&LifecyclePolicy>,
    now: OffsetDateTime,
    cfg: &LifecycleConfig,
) -> KeyLife {
    KeyLife {
        binding_end: key.binding_end(policy),
        due: due(key, policy, now, cfg.confirm_window),
    }
}

/// How close an identity is to being parked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IdentityLife {
    /// Since when no key is valid; `None` while one is.
    pub no_valid_key_since: Option<OffsetDateTime>,
    /// When the park job parks it; `None` while a key is valid.
    pub park_on: Option<OffsetDateTime>,
}

/// When no key of `keys` is valid at `now` and at least one exists: the latest `valid_until`
/// and that plus the park period; otherwise both `None`.
pub fn identity_life(
    keys: &[KeyRecord],
    policy: Option<&LifecyclePolicy>,
    now: OffsetDateTime,
    cfg: &LifecycleConfig,
) -> IdentityLife {
    let none = IdentityLife {
        no_valid_key_since: None,
        park_on: None,
    };
    if keys.is_empty() {
        return none;
    }
    let mut latest: Option<OffsetDateTime> = None;
    for k in keys {
        match k.valid_until(policy) {
            None => return none,
            Some(end) if end > now => return none,
            Some(end) => latest = Some(latest.map_or(end, |l| l.max(end))),
        }
    }
    IdentityLife {
        no_valid_key_since: latest,
        park_on: latest.map(|l| l + cfg.park_after),
    }
}

/// A provisional registration as the login check sees it (built from the private store's row).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProvisionalKey {
    /// The held user_id.
    pub user_id: UserId,
    /// From when a login publishes it.
    pub confirmable_at: OffsetDateTime,
    /// When it is purged unless published.
    pub expires_at: OffsetDateTime,
    /// Whether it signed in somewhere or answered a lookup.
    pub used: bool,
}

/// What the login check asks about binding life, parked keys and provisional registrations.
#[async_trait]
pub trait BindingLife: Send + Sync {
    /// The registry's lifecycle policy, read at start.
    fn policy(&self) -> Option<LifecyclePolicy>;
    /// The confirmation window.
    fn window(&self) -> Duration;
    /// Confirms `fp`; `Ok(Some(end))` when this call wrote, `Ok(None)` when nothing was due.
    async fn confirm(&self, user: &UserId, fp: &Fingerprint) -> Result<Option<OffsetDateTime>, ()>;
    /// The parked key `fp`, if any.
    async fn parked(&self, fp: &Fingerprint) -> Result<Option<ParkedKeyAnswer>, ()>;
    /// The provisional registration that holds `fp`, if any.
    async fn provisional(&self, fp: &Fingerprint) -> Result<Option<ProvisionalKey>, ()>;
    /// Publishes the provisional registration that holds `fp`.
    async fn publish_provisional(&self, fp: &Fingerprint) -> Result<(), ()>;
    /// Marks `user`'s provisional registration used.
    async fn mark_used(&self, user: &UserId);
}

/// No binding life: never confirms, knows no parked or provisional key.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoLife;

#[async_trait]
impl BindingLife for NoLife {
    fn policy(&self) -> Option<LifecyclePolicy> {
        None
    }
    fn window(&self) -> Duration {
        Duration::ZERO
    }
    async fn confirm(&self, _: &UserId, _: &Fingerprint) -> Result<Option<OffsetDateTime>, ()> {
        Ok(None)
    }
    async fn parked(&self, _: &Fingerprint) -> Result<Option<ParkedKeyAnswer>, ()> {
        Ok(None)
    }
    async fn provisional(&self, _: &Fingerprint) -> Result<Option<ProvisionalKey>, ()> {
        Ok(None)
    }
    async fn publish_provisional(&self, _: &Fingerprint) -> Result<(), ()> {
        Ok(())
    }
    async fn mark_used(&self, _: &UserId) {}
}

/// The service's binding life: the account functions over its dependencies, and the policy
/// read at start (the policy file never changes once written).
pub struct Life {
    deps: Arc<AccountDeps>,
    policy: Option<LifecyclePolicy>,
}

impl Life {
    /// Binding life over `deps` with the policy read at start.
    pub fn new(deps: Arc<AccountDeps>, policy: Option<LifecyclePolicy>) -> Life {
        Life { deps, policy }
    }
}

impl std::fmt::Debug for Life {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Life")
            .field("policy", &self.policy)
            .finish_non_exhaustive()
    }
}

#[async_trait]
impl BindingLife for Life {
    fn policy(&self) -> Option<LifecyclePolicy> {
        self.policy.clone()
    }

    fn window(&self) -> Duration {
        self.deps.cfg.lifecycle.confirm_window
    }

    async fn confirm(&self, user: &UserId, fp: &Fingerprint) -> Result<Option<OffsetDateTime>, ()> {
        match confirm(&self.deps, user, fp).await {
            Ok(c) => Ok(c.commit.and(c.binding_until)),
            Err(e) => {
                tracing::warn!(error = %e, "binding confirmation failed");
                Err(())
            }
        }
    }

    async fn parked(&self, fp: &Fingerprint) -> Result<Option<ParkedKeyAnswer>, ()> {
        self.deps
            .index
            .parked_key(fp)
            .await
            .map(|r| r.0)
            .map_err(|e| {
                tracing::warn!(error = %e, "index unavailable: parked key not read");
            })
    }

    async fn provisional(&self, fp: &Fingerprint) -> Result<Option<ProvisionalKey>, ()> {
        match self.deps.private.provisional().by_fingerprint(fp).await {
            Ok(r) => Ok(r.map(|r| ProvisionalKey {
                user_id: r.row.user_id,
                confirmable_at: r.row.confirmable_at,
                expires_at: r.row.expires_at,
                used: r.used,
            })),
            Err(e) => {
                tracing::warn!(error = %e, "private store unavailable: provisional key not read");
                Err(())
            }
        }
    }

    async fn publish_provisional(&self, fp: &Fingerprint) -> Result<(), ()> {
        crate::provisional::publish(&self.deps, fp)
            .await
            .map(|_| ())
            .map_err(|e| {
                tracing::warn!(error = %e, "provisional registration not published");
            })
    }

    async fn mark_used(&self, user: &UserId) {
        if let Err(e) = self.deps.private.provisional().mark_used(user).await {
            tracing::warn!(error = %e, "provisional registration not marked used");
        }
    }
}

/// The sentences the account page and the dashboard show for binding life, each with a `{date}`
/// placeholder filled by [`fill`]. Frozen by `account_page_texts_are_frozen`: no other wording.
pub mod texts {
    use time::Date;

    /// On each key.
    pub const BOUND_UNTIL: &str = "Bound until {date}.";
    /// A login key within the window, other than the one in use.
    pub const DUE_OTHER_KEY: &str =
        "This key's binding ends on {date}. Log in with this certificate before then to keep it.";
    /// The key in use, after this login confirmed it.
    pub const CONFIRMED: &str = "Confirmed until {date}.";
    /// A lapsed key.
    pub const LAPSED: &str = "Lapsed on {date}. Log in with this certificate to confirm it again.";
    /// No valid key left.
    pub const PARK_WARNING: &str =
        "Your identity will be parked on {date} unless you confirm a key.";
    /// A key whose certificate has expired.
    pub const EXPIRED_CERTIFICATE: &str = "This key's certificate has expired, so logging in cannot confirm it. Renew the certificate over the same key, add a key from another certificate, or recover the identity.";
    /// A provisional identity.
    pub const PROVISIONAL: &str =
        "Not published yet. Log in again from {date}, or add a second key, to publish it.";
    /// A provisional identity's expiry.
    pub const PROVISIONAL_EXPIRY: &str =
        "If neither happens by {date}, the registration is deleted.";

    /// `text` with `{date}` replaced by `date` as `2026-06-01`.
    pub fn fill(text: &str, date: Date) -> String {
        let d = format!(
            "{:04}-{:02}-{:02}",
            date.year(),
            u8::from(date.month()),
            date.day()
        );
        text.replace("{date}", &d)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sigillr_model::{Bound, Issuer, KeyType, OpSeq};
    use time::macros::datetime;

    const T0: OffsetDateTime = datetime!(2026-01-01 00:00 UTC);

    fn policy() -> LifecyclePolicy {
        LifecyclePolicy {
            legacy_binding_until: T0 + Duration::days(395),
            binding_life_days: 395,
            confirm_window_days: 60,
            park_after_days: 365,
            written: T0,
        }
    }

    fn key(n: u8, usage: KeyUsage, bound: OffsetDateTime) -> KeyRecord {
        KeyRecord {
            fingerprint: Fingerprint::of_spki(&[n; 8]),
            key_type: KeyType::X509,
            usage,
            algorithm: "ecdsa-p256".into(),
            public_key: String::new(),
            not_before: T0,
            not_after: Some(T0 + Duration::days(3650 * 3)),
            issuer: Issuer::SelfSigned,
            status: KeyStatus::Active,
            bound: Bound {
                at: bound,
                op: OpSeq::FIRST,
            },
            binding_until: Some(bound + Duration::days(395)),
            revoked: None,
            subkeys: vec![],
        }
    }

    /// The write rule `confirm` applies to the keys of one identity at a login at `now`: the
    /// login key when due, and every signing key ending before the new end.
    fn login_at(keys: &mut [KeyRecord], login: usize, now: OffsetDateTime) -> bool {
        let cfg = LifecycleConfig::default();
        let p = policy();
        if due(&keys[login], Some(&p), now, cfg.confirm_window) == Due::NotDue {
            return false;
        }
        let end = now + cfg.binding_life;
        for (i, k) in keys.iter_mut().enumerate() {
            let rides =
                k.usage == KeyUsage::Signing && k.binding_end(Some(&p)).is_some_and(|b| b < end);
            if i == login || rides {
                k.binding_until = Some(end);
            }
        }
        true
    }

    /// FTR-022 R-3: a login every day for 10 years confirms at most 11 times, never twice
    /// within 335 days.
    #[test]
    fn confirmations_at_most_one_per_key_per_335_days() {
        let mut keys = vec![key(1, KeyUsage::Login, T0)];
        let mut writes = Vec::new();
        for day in 0..3650 {
            let now = T0 + Duration::days(day);
            if login_at(&mut keys, 0, now) {
                writes.push(now);
            }
        }
        assert!(!writes.is_empty());
        assert!(writes.len() <= 11, "{} confirmations", writes.len());
        for w in writes.windows(2) {
            assert!(w[1] - w[0] >= Duration::days(335), "{:?}", w);
        }
    }

    /// FTR-022 R-2: a signing key bound 180 days after the login key, with one login a year in
    /// each window for 3 years, is never lapsed. With the rule "signing keys also within the
    /// window" it lapses at t0 + 575 days.
    #[test]
    fn signing_key_bound_later_never_lapses() {
        let p = policy();
        let mut keys = vec![
            key(1, KeyUsage::Login, T0),
            key(2, KeyUsage::Signing, T0 + Duration::days(180)),
        ];
        let mut next_login = T0 + Duration::days(340);
        for day in 0..(3 * 365) {
            let now = T0 + Duration::days(day);
            if now >= next_login && login_at(&mut keys, 0, now) {
                next_login = now + Duration::days(340);
            }
            assert_ne!(
                keys[1].effective_status(now, Some(&p)),
                sigillr_model::EffectiveKeyStatus::Lapsed,
                "day {day}"
            );
        }
    }

    #[test]
    fn due_follows_the_window() {
        let p = policy();
        let cfg = LifecycleConfig::default();
        let k = key(1, KeyUsage::Login, T0);
        let end = T0 + Duration::days(395);
        assert_eq!(due(&k, None, end, cfg.confirm_window), Due::NotDue);
        assert_eq!(
            due(&k, Some(&p), end - Duration::days(61), cfg.confirm_window),
            Due::NotDue
        );
        assert_eq!(
            due(&k, Some(&p), end - Duration::days(59), cfg.confirm_window),
            Due::Due { until: end }
        );
        assert_eq!(
            due(&k, Some(&p), end, cfg.confirm_window),
            Due::Lapsed { since: end }
        );
        let mut revoked = k.clone();
        revoked.status = KeyStatus::Revoked;
        assert_eq!(
            due(&revoked, Some(&p), end, cfg.confirm_window),
            Due::NotDue
        );
    }

    /// FTR-022: the identity's park date follows its latest valid key; a signing key alone keeps
    /// it for one binding life.
    #[test]
    fn identity_life_parks_after_latest_key() {
        let p = policy();
        let cfg = LifecycleConfig::default();
        let k = key(1, KeyUsage::Login, T0);
        let end = T0 + Duration::days(395);
        assert_eq!(
            identity_life(
                std::slice::from_ref(&k),
                Some(&p),
                end - Duration::days(1),
                &cfg
            ),
            IdentityLife {
                no_valid_key_since: None,
                park_on: None
            }
        );
        let life = identity_life(std::slice::from_ref(&k), Some(&p), end, &cfg);
        assert_eq!(life.no_valid_key_since, Some(end));
        assert_eq!(life.park_on, Some(end + Duration::days(365)));
        assert_eq!(identity_life(&[], Some(&p), end, &cfg).park_on, None);
    }

    /// The account page's sentences, exactly; any edit fails here (and the dashboard quotes
    /// them).
    #[test]
    fn account_page_texts_are_frozen() {
        assert_eq!(texts::BOUND_UNTIL, "Bound until {date}.");
        assert_eq!(
            texts::DUE_OTHER_KEY,
            "This key's binding ends on {date}. Log in with this certificate before then to keep it."
        );
        assert_eq!(texts::CONFIRMED, "Confirmed until {date}.");
        assert_eq!(
            texts::LAPSED,
            "Lapsed on {date}. Log in with this certificate to confirm it again."
        );
        assert_eq!(
            texts::PARK_WARNING,
            "Your identity will be parked on {date} unless you confirm a key."
        );
        assert_eq!(
            texts::EXPIRED_CERTIFICATE,
            "This key's certificate has expired, so logging in cannot confirm it. Renew the \
             certificate over the same key, add a key from another certificate, or recover the \
             identity."
        );
        assert_eq!(
            texts::PROVISIONAL,
            "Not published yet. Log in again from {date}, or add a second key, to publish it."
        );
        assert_eq!(
            texts::PROVISIONAL_EXPIRY,
            "If neither happens by {date}, the registration is deleted."
        );
        assert_eq!(
            texts::fill(texts::BOUND_UNTIL, time::macros::date!(2027 - 02 - 01)),
            "Bound until 2027-02-01."
        );
    }
}
