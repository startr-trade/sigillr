//! Binding a signing key by a signed challenge (FEAT-041): the key record, the commit plan and
//! the whole flow ([`bind`]).
//!
//! One commit per bind: the key's record, its fingerprint file (by `put_key`) and one `bind` op
//! whose detail names the challenge id and the login key, never key bytes or the signature.

use sigillr_model::{
    Actor, AuditEvent, Bound, By, Fingerprint, IdentityStatus, Issuer, KeyRecord, KeyStatus,
    KeyUsage, Mapping, OpKind, OpSeq, Subject,
};
use sigillr_store::{Edit, Precondition, StoreError};
use sigillr_telemetry::KeyBindOutcome;
use time::OffsetDateTime;
use uuid::Uuid;

use super::challenge::{self, ChallengeError};
use super::ssh::{SshKey, parse_ssh, verify_ssh};
use super::{KeyError, SigningKind};
use crate::guard::identity_usable;
use crate::login::LoggedIn;
use crate::notice::{NoticeAck, NoticeRequired};
use crate::publish::{PublishError, PublishTarget, publish};
use crate::{AccountDeps, blocking};

/// A verified key, ready to bind.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BoundKeyInput {
    /// An SSH key.
    Ssh(SshKey),
}

impl BoundKeyInput {
    /// The key's fingerprint.
    pub fn fingerprint(&self) -> Fingerprint {
        match self {
            BoundKeyInput::Ssh(k) => k.fingerprint,
        }
    }

    /// The key's kind.
    pub fn kind(&self) -> SigningKind {
        match self {
            BoundKeyInput::Ssh(_) => SigningKind::Ssh,
        }
    }
}

/// Why a bind was refused; nothing was committed.
#[derive(Debug, thiserror::Error)]
pub enum BindError {
    /// The challenge was unknown, expired, used, for another kind, or the store failed.
    #[error("{0}")]
    Challenge(ChallengeError),
    /// The key or the signature was refused.
    #[error("{0}")]
    Key(KeyError),
    /// The identity holds `SIGILLR_MAX_KEYS_PER_IDENTITY` keys.
    #[error("the identity holds the most keys allowed")]
    TooManyKeys,
    /// The key is already bound (to this or another identity) or was revoked.
    #[error("this key is already bound (to this or another identity) or was revoked")]
    AlreadyBound,
    /// The current permanence notice was not acknowledged.
    #[error("the permanence notice must be acknowledged first")]
    Notice(NoticeRequired),
    /// The identity is not one that may change (login would refuse it).
    #[error("the identity cannot be changed")]
    NotUsable,
    /// The registry could not be read or written.
    #[error("the registry failed: {0}")]
    Store(StoreError),
    /// The identity is a provisional registration, not published yet (FTR-022).
    #[error("the identity is not published yet")]
    NotPublished,
}

impl BindError {
    /// The audit reason literal of a refusal.
    pub fn reason(&self) -> &'static str {
        match self {
            BindError::Challenge(ChallengeError::RateLimited) => "rate_limited",
            BindError::Challenge(ChallengeError::Unknown) => "unknown_challenge",
            BindError::Challenge(ChallengeError::Expired) => "expired_challenge",
            BindError::Challenge(ChallengeError::Reused) => "reused_challenge",
            BindError::Challenge(ChallengeError::WrongKind) => "wrong_kind",
            BindError::Challenge(ChallengeError::Unavailable | ChallengeError::Private(_)) => {
                "unavailable"
            }
            BindError::NotPublished => "not_published",
            BindError::Key(KeyError::Malformed) => "malformed",
            BindError::Key(KeyError::UnsupportedAlgorithm(_)) => "unsupported_algorithm",
            BindError::Key(KeyError::RsaTooSmall(_)) => "rsa_too_small",
            BindError::Key(KeyError::Expired) => "key_expired",
            BindError::Key(KeyError::Revoked) => "key_revoked",
            BindError::Key(KeyError::NoSigningKey) => "no_signing_key",
            BindError::Key(KeyError::SignatureInvalid) => "bad_signature",
            BindError::Key(KeyError::WrongNamespace) => "wrong_namespace",
            BindError::Key(KeyError::KeyMismatch) => "key_mismatch",
            BindError::Key(KeyError::TooLarge) => "too_large",
            BindError::Key(KeyError::HashTooWeak) => "hash_too_weak",
            BindError::TooManyKeys => "too_many_keys",
            BindError::AlreadyBound => "already_bound",
            BindError::Notice(_) => "notice_required",
            BindError::NotUsable => "not_usable",
            BindError::Store(_) => "unavailable",
        }
    }

    /// The `outcome` label of `sigillr_key_bind_total`, for the refusals the metric names;
    /// `None` for the others, which are not counted there.
    fn outcome(&self) -> Option<KeyBindOutcome> {
        match self {
            BindError::Key(
                KeyError::SignatureInvalid
                | KeyError::WrongNamespace
                | KeyError::KeyMismatch
                | KeyError::HashTooWeak,
            ) => Some(KeyBindOutcome::BadSignature),
            BindError::Key(_) => Some(KeyBindOutcome::RefusedKey),
            BindError::Challenge(ChallengeError::Expired) => Some(KeyBindOutcome::Expired),
            BindError::Challenge(ChallengeError::Reused) => Some(KeyBindOutcome::Reused),
            BindError::AlreadyBound => Some(KeyBindOutcome::AlreadyBound),
            _ => None,
        }
    }
}

/// The registry record of a verified key, bound at `now`. `bound.op` is set by [`plan_bind`]
/// once the op has its seq.
pub fn key_record(key: &BoundKeyInput, now: OffsetDateTime) -> KeyRecord {
    match key {
        BoundKeyInput::Ssh(k) => KeyRecord {
            fingerprint: k.fingerprint,
            key_type: SigningKind::Ssh.key_type(),
            usage: KeyUsage::Signing,
            algorithm: k.algorithm.clone(),
            public_key: k.openssh.clone(),
            not_before: now,
            not_after: None,
            issuer: Issuer::SelfSigned,
            status: KeyStatus::Active,
            bound: Bound {
                at: now,
                op: OpSeq::FIRST,
            },
            binding_until: None,
            revoked: None,
            subkeys: Vec::new(),
        },
    }
}

/// The edit of one bind: requires `KeyUnbound(fp)` and `OpsHeadIs(seen)`, re-checks the cap
/// against the identity's keys (exceeded: `PreconditionFailed(OpsHeadIs(seen))`, the error of a
/// stale read, since keys change only with an op), then one `bind` op and the key record. No
/// other write.
pub fn plan_bind(
    edit: &mut Edit<'_>,
    seen: Option<OpSeq>,
    login_key: &Fingerprint,
    key: &BoundKeyInput,
    challenge: Uuid,
    now: OffsetDateTime,
    max_keys: usize,
) -> Result<(), StoreError> {
    let fp = key.fingerprint();
    edit.require(&Precondition::KeyUnbound(fp))?;
    edit.require(&Precondition::OpsHeadIs(seen))?;
    if edit.keys().count() >= max_keys {
        return Err(StoreError::PreconditionFailed(Precondition::OpsHeadIs(
            seen,
        )));
    }
    let mut detail = Mapping::new();
    detail.insert("via", "challenge");
    detail.insert("challenge", challenge.hyphenated().to_string());
    detail.insert("login_key", login_key.to_string());
    let seq = edit.push_op(OpKind::BIND, By::User, Some(fp), detail)?;
    let mut record = key_record(key, now);
    record.bound = Bound { at: now, op: seq };
    edit.put_key(record)
}

/// What a bind reads at head: the identity's status, its key count and its last op.
async fn head_state(
    d: &AccountDeps,
    who: &LoggedIn,
) -> Result<Option<(IdentityStatus, usize, Option<OpSeq>)>, StoreError> {
    let reader = d.reader.clone();
    let user = who.user_id.clone();
    blocking(move || {
        let snap = reader.snapshot(reader.head()?)?;
        Ok(snap.identity(&user)?.map(|dir| {
            (
                dir.identity.status,
                dir.keys.len(),
                dir.ops.last().map(|o| o.seq),
            )
        }))
    })
    .await
}

/// Parses the key and verifies the signature over the stored message, off the async threads.
async fn verify(
    d: &AccountDeps,
    public_key: &str,
    message: String,
    signature: &str,
) -> Result<BoundKeyInput, KeyError> {
    let policy = d.cfg.signing_keys.policy;
    let public_key = public_key.to_owned();
    let signature = signature.to_owned();
    tokio::task::spawn_blocking(move || {
        let key = parse_ssh(&public_key, &policy)?;
        verify_ssh(&key, &message, &signature)?;
        Ok(BoundKeyInput::Ssh(key))
    })
    .await
    .unwrap_or_else(|e| {
        tracing::error!(error = %e, "key verification task failed");
        Err(KeyError::Malformed)
    })
}

async fn bind_inner(
    d: &AccountDeps,
    who: &LoggedIn,
    challenge_id: Uuid,
    public_key: &str,
    signature: &str,
    ack: Option<&NoticeAck>,
    fp: &mut Option<Fingerprint>,
) -> Result<(sigillr_model::CommitId, Fingerprint), BindError> {
    let kind = SigningKind::Ssh;
    let cfg = &d.cfg.signing_keys;
    let Some((status, key_count, seen)) = head_state(d, who).await.map_err(BindError::Store)?
    else {
        return Err(BindError::NotUsable);
    };
    if !identity_usable(status) {
        return Err(BindError::NotUsable);
    }
    if public_key.len() > cfg.policy.max_key_bytes || signature.len() > cfg.policy.max_sig_bytes {
        return Err(BindError::Key(KeyError::TooLarge));
    }
    // Spent now: a failed attempt needs a new challenge.
    let message = challenge::consume(d, challenge_id, &who.user_id, kind)
        .await
        .map_err(BindError::Challenge)?;
    let key = verify(d, public_key, message, signature)
        .await
        .map_err(BindError::Key)?;
    let key_fp = key.fingerprint();
    *fp = Some(key_fp);
    if key_count >= cfg.max_keys {
        return Err(BindError::TooManyKeys);
    }
    let login_key = who.key_fingerprint;
    let max_keys = cfg.max_keys;
    let now = d.clock.now();
    let life = d.cfg.lifecycle.binding_life;
    let committed = publish(
        d,
        PublishTarget::Existing(who.user_id.clone()),
        ack,
        move |edit| {
            plan_bind(edit, seen, &login_key, &key, challenge_id, now, max_keys)?;
            // FTR-022: a bound signing key's binding starts now.
            let fp = key.fingerprint();
            let mut record = edit.key(&fp).cloned().ok_or(StoreError::UnknownKey(fp))?;
            record.binding_until = Some(now + life);
            edit.put_key(record)
        },
    )
    .await
    .map_err(|e| match e {
        PublishError::NoticeRequired(n) => BindError::Notice(n),
        PublishError::Store(
            StoreError::PreconditionFailed(Precondition::KeyUnbound(_))
            | StoreError::KeyAlreadyBound { .. },
        ) => BindError::AlreadyBound,
        PublishError::Store(other) => BindError::Store(other),
        PublishError::NotPublished => BindError::NotPublished,
    })?;
    Ok((committed.commit, key_fp))
}

/// Binds a signing key to the logged-in identity by its signature over challenge
/// `challenge_id`: the identity must be usable, the sizes within the policy, the challenge the
/// identity's, unused and unexpired (it is spent here, whatever follows), the key accepted and
/// the signature valid over the stored message; then one commit through [`publish`] (the
/// permanence notice), with `KeyUnbound`, `OpsHeadIs` and the per-identity cap. Returns the
/// bound key's fingerprint. Records `sigillr_key_bind_total` and the audit event `key.bound` or
/// `key.bind_refused`, neither with key bytes or the signature.
///
/// # Errors
/// [`BindError`]; nothing is committed.
pub async fn bind(
    d: &AccountDeps,
    who: &LoggedIn,
    challenge_id: Uuid,
    public_key: &str,
    signature: &str,
    ack: Option<&NoticeAck>,
) -> Result<Fingerprint, BindError> {
    let kind = SigningKind::Ssh;
    let mut fp = None;
    let result = bind_inner(d, who, challenge_id, public_key, signature, ack, &mut fp).await;
    let mut subjects = vec![Subject::User(who.user_id.clone())];
    if let Some(fp) = fp {
        subjects.push(Subject::Key(fp));
    }
    let at = d.clock.now();
    match result {
        Ok((commit, key_fp)) => {
            d.metrics.key_bind(kind.label(), KeyBindOutcome::Bound);
            subjects.push(Subject::Other("kind", kind.as_str().to_owned()));
            subjects.push(Subject::Commit(commit));
            d.audit.emit(AuditEvent {
                kind: "key.bound",
                at,
                actor: Actor::User(who.user_id.clone()),
                subjects,
                correlation_id: None,
            });
            Ok(key_fp)
        }
        Err(e) => {
            if let Some(outcome) = e.outcome() {
                d.metrics.key_bind(kind.label(), outcome);
            }
            subjects.push(Subject::Other("reason", e.reason().to_owned()));
            d.audit.emit(AuditEvent {
                kind: "key.bind_refused",
                at,
                actor: Actor::User(who.user_id.clone()),
                subjects,
                correlation_id: None,
            });
            Err(e)
        }
    }
}
