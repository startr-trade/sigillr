//! Optional NIP-05 names (FEAT-044): a user may point the name `user_id@<host>` at a Nostr
//! public key, served by the public API at `/.well-known/nostr.json`.
//!
//! The flag and the key live in `identity.yaml` (`nip05`, `nip05_pubkey`); one commit sets them
//! with one `nip05_set` op whose detail says only whether the name is on. The key is public by
//! nature but is never logged or placed in an audit event. No proof of possession of the Nostr
//! key is asked: the name says only that this user pointed it at that key.
//!
//! Every user_id is already a valid NIP-05 local part (`a-z0-9-_.`), so no eligibility check
//! exists; `nip05_local_part_alphabet_matches_user_ids` fails if the user_id grammar widens.

use k256::AffinePoint;
use k256::elliptic_curve::point::DecompactPoint;
use sigillr_model::{
    Actor, AuditEvent, By, CommitId, Fingerprint, IdentityStatus, Mapping, OpKind, OpSeq, Subject,
};
use sigillr_store::{Edit, Precondition, StoreError};

use crate::login::LoggedIn;
use crate::notice::{NoticeAck, NoticeRequired};
use crate::publish::{PublishError, PublishTarget, publish};
use crate::{AccountDeps, blocking};

/// The op written when a user turns the name on or off.
pub const NIP05_SET: OpKind = OpKind::new_static("nip05_set");

/// A Nostr public key: the 32-byte x-coordinate of a secp256k1 point (BIP-340, x-only).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NostrKey([u8; 32]);

impl NostrKey {
    /// The key as 64 lower-case hexadecimal characters, the form NIP-05 serves.
    #[must_use]
    pub fn hex(&self) -> String {
        data_encoding::HEXLOWER.encode(&self.0)
    }
}

/// Why a NIP-05 change was refused or failed.
#[derive(Debug, thiserror::Error)]
pub enum Nip05Error {
    /// Neither 64 hexadecimal characters nor a valid `npub`.
    #[error("not a Nostr public key: 64 hexadecimal characters or an npub")]
    NotAKey,
    /// Well formed, but not the x-coordinate of a point on secp256k1.
    #[error("not a point on the secp256k1 curve")]
    NotOnCurve,
    /// Turning the name on needs a key.
    #[error("a key is required to turn the name on")]
    KeyRequired,
    /// The identity changed since the page was read; nothing was committed.
    #[error("the identity changed meanwhile")]
    Conflict,
    /// The permanence notice must be acknowledged first; nothing was committed.
    #[error("the permanence notice must be acknowledged first")]
    Notice(NoticeRequired),
    /// The identity is not active (or disabling) or does not exist.
    #[error("the identity is not usable")]
    NotUsable,
    /// The registry failed; nothing was committed.
    #[error("the registry failed: {0}")]
    Store(StoreError),
}

/// Parses a Nostr public key: 64 hexadecimal characters (either case) or an `npub1…` string
/// (NIP-19: plain bech32, the BIP-173 checksum with constant 1, human-readable part `npub`, 32
/// data bytes). Surrounding white space is ignored.
///
/// # Errors
/// [`Nip05Error::NotAKey`] for anything else; [`Nip05Error::NotOnCurve`] when the value is not
/// the x-coordinate of a point on secp256k1 (BIP-340 x-only decompaction, which also refuses an
/// x not below the field prime).
pub fn parse_nostr_key(s: &str) -> Result<NostrKey, Nip05Error> {
    let s = s.trim();
    let bytes = if s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()) {
        data_encoding::HEXLOWER_PERMISSIVE
            .decode(s.as_bytes())
            .map_err(|_| Nip05Error::NotAKey)?
    } else {
        npub_bytes(s).ok_or(Nip05Error::NotAKey)?
    };
    let key: [u8; 32] = bytes.try_into().map_err(|_| Nip05Error::NotAKey)?;
    let on_curve: bool = AffinePoint::decompact(&key.into()).is_some().into();
    if !on_curve {
        return Err(Nip05Error::NotOnCurve);
    }
    Ok(NostrKey(key))
}

const BECH32_CHARSET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";

fn bech32_polymod(values: impl Iterator<Item = u8>) -> u32 {
    const GEN: [u32; 5] = [
        0x3b6a_57b2,
        0x2650_8e6d,
        0x1ea1_19fa,
        0x3d42_33dd,
        0x2a14_62b3,
    ];
    let mut chk: u32 = 1;
    for v in values {
        let top = chk >> 25;
        chk = ((chk & 0x01ff_ffff) << 5) ^ u32::from(v);
        for (i, g) in GEN.iter().enumerate() {
            if (top >> i) & 1 == 1 {
                chk ^= g;
            }
        }
    }
    chk
}

/// The data bytes of a bech32 string (BIP-173) whose human-readable part is `npub`, or `None`.
fn npub_bytes(s: &str) -> Option<Vec<u8>> {
    if s.len() > 90 || !s.is_ascii() {
        return None;
    }
    let lower = s.to_ascii_lowercase();
    if lower != s && s.to_ascii_uppercase() != s {
        return None; // mixed case
    }
    let (hrp, data) = lower.rsplit_once('1')?;
    if hrp != "npub" || data.len() < 6 {
        return None;
    }
    let values: Vec<u8> = data
        .bytes()
        .map(|c| {
            BECH32_CHARSET
                .iter()
                .position(|&x| x == c)
                .and_then(|p| u8::try_from(p).ok())
        })
        .collect::<Option<_>>()?;
    let expanded = hrp
        .bytes()
        .map(|c| c >> 5)
        .chain(std::iter::once(0))
        .chain(hrp.bytes().map(|c| c & 31))
        .chain(values.iter().copied());
    if bech32_polymod(expanded) != 1 {
        return None;
    }
    let payload = &values[..values.len() - 6];
    let mut out = Vec::with_capacity(payload.len() * 5 / 8);
    let mut acc: u32 = 0;
    let mut bits = 0u32;
    for v in payload {
        acc = (acc << 5) | u32::from(*v);
        bits += 5;
        while bits >= 8 {
            bits -= 8;
            out.push(u8::try_from((acc >> bits) & 0xff).ok()?);
        }
        acc &= (1 << bits) - 1;
    }
    // At most four bits of padding, all zero.
    if bits >= 5 || acc != 0 {
        return None;
    }
    Some(out)
}

/// The edit closure for [`crate::publish::publish`]. Requires `OpsHeadIs(seen)`. Enabling writes
/// `nip05: true` and `nip05_pubkey` (the key's hex); disabling writes `nip05: false` and no key;
/// then one `nip05_set` op by the user, with the login key and `detail: { enabled }`.
///
/// # Errors
/// `PreconditionFailed(OpsHeadIs)` on a stale read; `UnknownIdentity` when the identity is
/// missing or when enabling without a key (the caller checks the key first).
pub fn plan_set(
    edit: &mut Edit<'_>,
    seen: Option<OpSeq>,
    enabled: bool,
    key: Option<&NostrKey>,
    by_key: &Fingerprint,
) -> Result<(), StoreError> {
    edit.require(&Precondition::OpsHeadIs(seen))?;
    let Some(mut record) = edit.identity().cloned() else {
        return Err(StoreError::UnknownIdentity(edit.user_id().clone()));
    };
    if enabled {
        let Some(key) = key else {
            return Err(StoreError::UnknownIdentity(edit.user_id().clone()));
        };
        record.nip05 = true;
        record.nip05_pubkey = Some(key.hex());
    } else {
        record.nip05 = false;
        record.nip05_pubkey = None;
    }
    edit.put_identity(record)?;
    let mut detail = Mapping::new();
    detail.insert("enabled", enabled);
    edit.push_op(NIP05_SET, By::User, Some(*by_key), detail)?;
    Ok(())
}

/// What `set` reads at head: the identity's status, flag, key and last op.
async fn head_state(
    d: &AccountDeps,
    user: &sigillr_model::UserId,
) -> Result<Option<(IdentityStatus, bool, Option<String>)>, StoreError> {
    let reader = d.reader.clone();
    let user = user.clone();
    blocking(move || {
        let snap = reader.snapshot(reader.head()?)?;
        Ok(snap.identity(&user)?.map(|dir| {
            (
                dir.identity.status,
                dir.identity.nip05,
                dir.identity.nip05_pubkey,
            )
        }))
    })
    .await
}

/// Turns the logged-in user's NIP-05 name on (with `key`) or off. The identity at head must be
/// `Active` or `Disabling` (else [`Nip05Error::NotUsable`]). When nothing would change (same
/// flag and same key) it returns `Ok(None)`: no commit, no acknowledgement needed. Otherwise one
/// commit through [`publish`] (the permanence notice, then [`plan_set`] with `OpsHeadIs(seen)`),
/// the audit event `nip05.enabled` or `nip05.disabled` (the user and the commit; never the key),
/// and the commit.
///
/// # Errors
/// [`Nip05Error`]; nothing is committed.
pub async fn set(
    d: &AccountDeps,
    who: &LoggedIn,
    seen: Option<OpSeq>,
    enabled: bool,
    key: Option<NostrKey>,
    ack: Option<&NoticeAck>,
) -> Result<Option<CommitId>, Nip05Error> {
    if enabled && key.is_none() {
        return Err(Nip05Error::KeyRequired);
    }
    let Some((status, on, stored)) = head_state(d, &who.user_id)
        .await
        .map_err(Nip05Error::Store)?
    else {
        return Err(Nip05Error::NotUsable);
    };
    if !matches!(status, IdentityStatus::Active | IdentityStatus::Disabling) {
        return Err(Nip05Error::NotUsable);
    }
    let wanted = if enabled {
        key.as_ref().map(NostrKey::hex)
    } else {
        None
    };
    if on == enabled && stored == wanted {
        return Ok(None);
    }
    let login_key = who.key_fingerprint;
    let committed = publish(
        d,
        PublishTarget::Existing(who.user_id.clone()),
        ack,
        move |edit| plan_set(edit, seen, enabled, key.as_ref(), &login_key),
    )
    .await
    .map_err(|e| match e {
        PublishError::NoticeRequired(n) => Nip05Error::Notice(n),
        PublishError::Store(StoreError::PreconditionFailed(_)) => Nip05Error::Conflict,
        PublishError::Store(other) => Nip05Error::Store(other),
        PublishError::NotPublished => Nip05Error::NotUsable,
    })?;
    d.audit.emit(AuditEvent {
        kind: if enabled {
            "nip05.enabled"
        } else {
            "nip05.disabled"
        },
        at: d.clock.now(),
        actor: Actor::User(who.user_id.clone()),
        subjects: vec![
            Subject::User(who.user_id.clone()),
            Subject::Commit(committed.commit),
        ],
        correlation_id: None,
    });
    Ok(Some(committed.commit))
}
