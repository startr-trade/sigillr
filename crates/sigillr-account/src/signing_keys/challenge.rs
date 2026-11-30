//! Challenges a logged-in person signs to bind a signing key (FEAT-041), over
//! [`sigillr_private::KeyChallenges`].
//!
//! The message binds the instance, the user, the kind and a fresh nonce, so a signature cannot be
//! reused for another instance, user or purpose. The service verifies against its stored copy,
//! never the person's. A challenge is spent by its first [`consume`], valid signature or not.

use data_encoding::BASE64URL_NOPAD;
use sigillr_model::{Actor, AuditEvent, Subject, UserId};
use sigillr_private::{ConsumeOutcome, NewKeyChallenge, PrivateError};
use time::format_description::well_known::Rfc3339;
use time::{Duration, OffsetDateTime};
pub use uuid::Uuid;

use super::SigningKind;
use crate::AccountDeps;

/// The first line of every challenge message.
pub const MESSAGE_VERSION: &str = "sigillr-bind-v1";

/// An issued challenge.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Challenge {
    /// Its id, sent back with the signature.
    pub id: Uuid,
    /// The exact bytes to sign: UTF-8, LF line ends, one final LF.
    pub message: String,
    /// When it stops being accepted.
    pub expires_at: OffsetDateTime,
}

/// Why a challenge could not be issued or consumed.
#[derive(Debug, thiserror::Error)]
pub enum ChallengeError {
    /// The identity was issued `SIGILLR_KEY_CHALLENGES_PER_HOUR` challenges in the last hour.
    #[error("too many challenges in the last hour")]
    RateLimited,
    /// No challenge with this id was issued to this identity.
    #[error("no such challenge")]
    Unknown,
    /// The challenge is past its end.
    #[error("the challenge has expired")]
    Expired,
    /// The challenge was already used.
    #[error("the challenge was already used")]
    Reused,
    /// The challenge was issued for another kind of key.
    #[error("the challenge is for another kind of key")]
    WrongKind,
    /// The operating system's random source failed; nothing was stored.
    #[error("no random bytes: the challenge was not issued")]
    Unavailable,
    /// The private store failed.
    #[error("the private store failed: {0}")]
    Private(PrivateError),
}

impl From<PrivateError> for ChallengeError {
    fn from(e: PrivateError) -> Self {
        ChallengeError::Private(e)
    }
}

/// The 43-character nonce: base64url (no padding) of 32 bytes from the OS random source. The
/// one place a challenge draws random bytes; a failed draw is refused as key tickets refuse
/// theirs.
fn nonce() -> Result<String, ChallengeError> {
    let mut b = [0u8; 32];
    getrandom::getrandom(&mut b).map_err(|e| {
        tracing::error!(error = %e, "no randomness: key challenge refused");
        ChallengeError::Unavailable
    })?;
    Ok(BASE64URL_NOPAD.encode(&b))
}

fn rfc3339(t: OffsetDateTime) -> String {
    t.format(&Rfc3339).unwrap_or_default()
}

/// The challenge message, exactly as signed.
pub fn message(
    instance: &str,
    user: &UserId,
    kind: SigningKind,
    id: Uuid,
    nonce: &str,
    issued: OffsetDateTime,
    expires: OffsetDateTime,
) -> String {
    format!(
        "{MESSAGE_VERSION}\ninstance: {instance}\nuser: {user}\nkind: {kind}\nid: {id}\n\
         nonce: {nonce}\nissued: {issued}\nexpires: {expires}\n",
        user = user.as_str(),
        kind = kind.as_str(),
        id = id.hyphenated(),
        issued = rfc3339(issued),
        expires = rfc3339(expires),
    )
}

/// Issues a challenge to `user` for `kind`, valid for `SIGILLR_KEY_CHALLENGE_TTL`.
///
/// # Errors
/// [`ChallengeError::RateLimited`] once `user` was issued `SIGILLR_KEY_CHALLENGES_PER_HOUR`
/// challenges in the hour before now; [`ChallengeError::Unavailable`] without random bytes;
/// [`ChallengeError::Private`] when the store fails.
pub async fn issue(
    d: &AccountDeps,
    user: &UserId,
    kind: SigningKind,
) -> Result<Challenge, ChallengeError> {
    let cfg = &d.cfg.signing_keys;
    // Whole seconds, so the stored times and the message's agree.
    let now = d.clock.now().replace_nanosecond(0).unwrap_or(d.clock.now());
    let store = d.private.key_challenges();
    let recent = store.issued_since(user, now - Duration::HOUR).await?;
    if recent >= i64::from(cfg.challenges_per_hour) {
        return Err(ChallengeError::RateLimited);
    }
    let id = Uuid::new_v4();
    let expires_at = now + cfg.challenge_ttl;
    let message = message(&cfg.instance, user, kind, id, &nonce()?, now, expires_at);
    store
        .insert(&NewKeyChallenge {
            id,
            user_id: user.clone(),
            kind: kind.as_str().to_owned(),
            message: message.clone(),
            issued_at: now,
            expires_at,
        })
        .await?;
    d.metrics.key_challenge(kind.label());
    d.audit.emit(AuditEvent {
        kind: "key.challenge.issued",
        at: now,
        actor: Actor::User(user.clone()),
        subjects: vec![
            Subject::User(user.clone()),
            Subject::Other("kind", kind.as_str().to_owned()),
        ],
        correlation_id: None,
    });
    Ok(Challenge {
        id,
        message,
        expires_at,
    })
}

/// Spends challenge `id` and returns its stored message: one statement that sets `used_at` where
/// the id, user and kind match, it is unused and not expired. Of two racing calls at most one
/// succeeds. Another identity's challenge is [`ChallengeError::Unknown`].
///
/// # Errors
/// [`ChallengeError::Unknown`], [`ChallengeError::Expired`], [`ChallengeError::Reused`],
/// [`ChallengeError::WrongKind`], or [`ChallengeError::Private`].
pub async fn consume(
    d: &AccountDeps,
    id: Uuid,
    user: &UserId,
    kind: SigningKind,
) -> Result<String, ChallengeError> {
    match d
        .private
        .key_challenges()
        .consume(id, user, kind.as_str(), d.clock.now())
        .await?
    {
        ConsumeOutcome::Spent(message) => Ok(message),
        ConsumeOutcome::Unknown => Err(ChallengeError::Unknown),
        ConsumeOutcome::WrongKind => Err(ChallengeError::WrongKind),
        ConsumeOutcome::Reused => Err(ChallengeError::Reused),
        ConsumeOutcome::Expired => Err(ChallengeError::Expired),
    }
}
