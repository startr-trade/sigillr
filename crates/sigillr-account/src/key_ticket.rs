//! Key tickets: adding a key to a logged-in identity (R-3).
//!
//! One TLS connection carries one certificate, so the new key's possession and the bound key's
//! authority are proven on two connections and joined by a ticket:
//!
//! 1. Bound key A: [`open_ticket`] returns the ticket id and an 8-character code (Crockford
//!    base32, 40 bits), valid for `AccountConfig::key_ticket_ttl`.
//! 2. New certificate B: [`claim`] with the ticket id and the code. B must not be bound
//!    anywhere. Wrong codes count against that ticket, and the fifth voids it.
//! 3. A again: [`confirm`] (the `LoggedIn` identity must be the ticket's) makes one commit that
//!    binds B, authorised by A's fingerprint; or [`reject`].
//!
//! The code is kept only as its SHA-256 hash and never logged.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sigillr_model::{
    Bound, By, CommitId, Fingerprint, Issuer, KeyRecord, KeyStatus, KeyType, KeyUsage, Mapping,
    OpKind, OpSeq,
};
use sigillr_private::{ClaimOutcome, NewTicket, PrivateError};
use sigillr_store::{NewKey, StoreError};
use time::OffsetDateTime;

pub use sigillr_private::TicketId;

use crate::AccountDeps;
use crate::ca_revocation::record_revocation_inputs;
use crate::login::{CheckedCert, LoggedIn, Refusal};
use crate::notice::{NoticeAck, NoticeRequired};
use crate::publish::{PublishError, PublishTarget, publish};
use crate::register::new_key;

/// Crockford's base32 alphabet (no I, L, O, U).
const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// The characters of a code.
pub const CODE_LEN: usize = 8;

/// A ticket code: 8 Crockford base32 characters (40 random bits). Shown once, to the person
/// who opened the ticket; only its hash is stored.
#[derive(Clone, PartialEq, Eq)]
pub struct TicketCode(String);

impl TicketCode {
    /// A new random code.
    pub fn random() -> Result<TicketCode, getrandom::Error> {
        let mut b = [0u8; 5];
        getrandom::getrandom(&mut b)?;
        let mut bits: u64 = b.iter().fold(0, |acc, x| (acc << 8) | u64::from(*x));
        let mut out = [0u8; CODE_LEN];
        for c in out.iter_mut().rev() {
            *c = ALPHABET[(bits & 31) as usize];
            bits >>= 5;
        }
        Ok(TicketCode(out.iter().map(|&c| char::from(c)).collect()))
    }

    /// Reads a typed code: case is ignored, spaces and hyphens are dropped, and `I`/`L` read
    /// as `1`, `O` as `0` (Crockford). `None` unless 8 alphabet characters remain.
    pub fn parse(typed: &str) -> Option<TicketCode> {
        let mut out = String::with_capacity(CODE_LEN);
        for ch in typed.chars() {
            let c = match ch.to_ascii_uppercase() {
                ' ' | '-' => continue,
                'I' | 'L' => '1',
                'O' => '0',
                c => c,
            };
            if !c.is_ascii() || !ALPHABET.contains(&(c as u8)) {
                return None;
            }
            out.push(c);
        }
        (out.len() == CODE_LEN).then_some(TicketCode(out))
    }

    /// The code, to show the person.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// SHA-256 of the code: what the private store keeps.
    pub fn hash(&self) -> [u8; 32] {
        Sha256::digest(self.0.as_bytes()).into()
    }
}

impl fmt::Debug for TicketCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TicketCode(..)")
    }
}

/// Why a ticket step was refused.
#[derive(Debug, thiserror::Error)]
pub enum TicketError {
    /// No open ticket has this id, or the code is not its code. A page shows the same refusal
    /// for this, [`TicketError::Expired`] and [`TicketError::TooManyAttempts`], so it does not
    /// reveal which ids exist.
    #[error("no open ticket matches")]
    NotFound,
    /// The ticket is past its end.
    #[error("the ticket has expired")]
    Expired,
    /// The logged-in identity is not the ticket's.
    #[error("the ticket belongs to another identity")]
    WrongIdentity,
    /// The new key is already bound.
    #[error("the key is already bound")]
    AlreadyBound,
    /// This wrong code was the fifth against the ticket, which is now void.
    #[error("too many wrong codes: the ticket is void")]
    TooManyAttempts,
    /// The certificate (or the service) refused.
    #[error("refused: {}", .0.code())]
    Refused(Refusal),
    /// The current permanence notice was not acknowledged; nothing was committed (FEAT-037).
    #[error("the permanence notice must be acknowledged first")]
    NoticeRequired(NoticeRequired),
    /// The registry could not be written; nothing was committed.
    #[error("the registry could not be written: {0}")]
    Store(StoreError),
    /// The identity is a provisional registration, not published yet (FTR-022).
    #[error("the identity is not published yet")]
    NotPublished,
}

impl From<PrivateError> for TicketError {
    fn from(e: PrivateError) -> Self {
        tracing::warn!(error = %e, "private store failed: key ticket refused");
        TicketError::Refused(Refusal::Unavailable)
    }
}

/// The claimed key as the ticket keeps it (`claimed_key`): the public parts of the registry's
/// key record, never the certificate or its subject.
#[derive(Debug, Serialize, Deserialize)]
struct StoredKey {
    fingerprint: String,
    public_key: String,
    algorithm: String,
    not_before: i64,
    not_after: Option<i64>,
    /// `None` for a self-signed certificate; the CA's DN otherwise.
    issuer_dn: Option<String>,
}

impl StoredKey {
    fn of(k: &NewKey) -> StoredKey {
        StoredKey {
            fingerprint: k.fingerprint.to_string(),
            public_key: k.public_key.clone(),
            algorithm: k.algorithm.clone(),
            not_before: k.not_before.unix_timestamp(),
            not_after: k.not_after.map(OffsetDateTime::unix_timestamp),
            issuer_dn: match &k.issuer {
                Issuer::SelfSigned => None,
                Issuer::Ca { dn } => Some(dn.clone()),
            },
        }
    }

    fn record(&self, at: OffsetDateTime, op: OpSeq) -> Option<KeyRecord> {
        let ts = |t: i64| OffsetDateTime::from_unix_timestamp(t).ok();
        Some(KeyRecord {
            fingerprint: Fingerprint::from_str(&self.fingerprint).ok()?,
            key_type: KeyType::X509,
            usage: KeyUsage::Login,
            algorithm: self.algorithm.clone(),
            public_key: self.public_key.clone(),
            not_before: ts(self.not_before)?,
            not_after: match self.not_after {
                Some(t) => Some(ts(t)?),
                None => None,
            },
            issuer: match &self.issuer_dn {
                None => Issuer::SelfSigned,
                Some(dn) => Issuer::Ca { dn: dn.clone() },
            },
            status: KeyStatus::Active,
            bound: Bound { at, op },
            binding_until: None,
            revoked: None,
            subkeys: Vec::new(),
        })
    }
}

/// Opens a ticket for the logged-in identity and returns its id and code.
pub async fn open_ticket(
    deps: &AccountDeps,
    who: &LoggedIn,
) -> Result<(TicketId, TicketCode), TicketError> {
    let now = deps.clock.now();
    // A code hash colliding with another ticket's is a unique violation; draw again.
    for _ in 0..3 {
        let code = TicketCode::random().map_err(|e| {
            tracing::error!(error = %e, "no randomness: key ticket refused");
            TicketError::Refused(Refusal::Unavailable)
        })?;
        let t = NewTicket {
            id: TicketId::random(),
            user_id: who.user_id.clone(),
            code_hash: code.hash(),
            created_by: who.key_fingerprint,
            created_at: now,
            expires_at: now + deps.cfg.key_ticket_ttl,
        };
        match deps.private.key_tickets().open(&t).await {
            Ok(()) => return Ok((t.id, code)),
            Err(PrivateError::Conflict(_)) => continue,
            Err(e) => return Err(e.into()),
        }
    }
    Err(TicketError::Refused(Refusal::Unavailable))
}

/// Claims ticket `ticket` with `code` for the checked certificate's key, which must not be
/// bound anywhere. A wrong (or unreadable) code counts against that ticket; the fifth voids it
/// ([`TicketError::TooManyAttempts`]). An unknown or no longer open ticket is
/// [`TicketError::NotFound`], as is a wrong code.
pub async fn claim(
    deps: &AccountDeps,
    cert: CheckedCert,
    ticket: TicketId,
    code: &str,
) -> Result<TicketId, TicketError> {
    let key = new_key(&cert.cert);
    match deps.index.key(&key.fingerprint).await {
        Ok((Some(_), _)) => return Err(TicketError::AlreadyBound),
        Ok((None, _)) => {}
        Err(e) => {
            tracing::warn!(error = %e, "index unavailable: key claim refused");
            return Err(TicketError::Refused(Refusal::Unavailable));
        }
    }
    // An unreadable code is a wrong code: hash something that is no code's hash.
    let hash = TicketCode::parse(code).map_or([0u8; 32], |c| c.hash());
    let json = serde_json::to_string(&StoredKey::of(&key)).map_err(|e| {
        tracing::error!(error = %e, "key record not serialisable");
        TicketError::Refused(Refusal::Unavailable)
    })?;
    // A CA-issued key: its revocation inputs are stored as sign-up stores them (FEAT-016,
    // FEAT-017), before the claim, so the key the confirmation binds is covered by the periodic
    // CA check. If the write fails the claim is refused with nothing claimed. A row left for a
    // key that is then not bound is harmless: it holds no public data, the sweep reads only bound
    // keys, and `PrivateStore::delete_user` removes it with the ticket identity's private data.
    if let Some(issuer) = &cert.issuer {
        let Some(open) = deps.private.key_tickets().get(ticket).await? else {
            return Err(TicketError::NotFound);
        };
        if let Err(e) = record_revocation_inputs(deps, &open.user_id, &cert.cert, issuer).await {
            tracing::error!(error = %e, "revocation inputs not stored: key claim refused");
            return Err(TicketError::Refused(Refusal::Unavailable));
        }
    }
    let outcome = deps
        .private
        .key_tickets()
        .claim(ticket, &hash, &key.fingerprint, &json, deps.clock.now())
        .await?;
    match outcome {
        ClaimOutcome::Claimed => Ok(ticket),
        ClaimOutcome::NotOpen | ClaimOutcome::WrongCode => Err(TicketError::NotFound),
        ClaimOutcome::Expired => Err(TicketError::Expired),
        ClaimOutcome::Voided => Err(TicketError::TooManyAttempts),
    }
}

/// Confirms the claimed ticket: `who` must be the ticket's identity (else
/// [`TicketError::WrongIdentity`], nothing committed). Then one commit binds the claimed key
/// (a `bind` op with `detail.authorised_by` naming `who`'s key). Of two racing confirmations
/// only one commits; a failed commit leaves the ticket claimed. The commit goes through
/// [`publish`]: an identity not at the current permanence notice must send `ack`, which is then
/// recorded first in the same commit (else [`TicketError::NoticeRequired`], nothing committed).
pub async fn confirm(
    deps: &AccountDeps,
    who: &LoggedIn,
    ticket: TicketId,
    ack: Option<&NoticeAck>,
) -> Result<CommitId, TicketError> {
    let tickets = deps.private.key_tickets();
    let t = tickets.get(ticket).await?.ok_or(TicketError::NotFound)?;
    if t.user_id != who.user_id {
        return Err(TicketError::WrongIdentity);
    }
    if t.expires_at <= deps.clock.now() {
        return Err(TicketError::Expired);
    }
    let stored: StoredKey = match t.claimed_key.as_deref().map(serde_json::from_str) {
        Some(Ok(k)) => k,
        Some(Err(e)) => {
            tracing::error!(error = %e, ticket = %ticket, "unreadable claimed key");
            return Err(TicketError::Refused(Refusal::Unavailable));
        }
        None => return Err(TicketError::NotFound),
    };
    // FTR-022: a provisional identity is published by its second key, first, in a commit of
    // its own; the bind below is then the second commit.
    if who
        .notices
        .iter()
        .any(|n| matches!(n, crate::login::LoginNotice::Provisional { .. }))
    {
        match crate::provisional::publish_now(deps, &who.key_fingerprint).await {
            Ok(_) => {}
            Err(crate::provisional::PublishProvisionalError::NoticeRequired(n)) => {
                return Err(TicketError::NoticeRequired(n));
            }
            Err(e) => {
                tracing::warn!(error = %e, "provisional registration not published by its second key");
                return Err(TicketError::Refused(Refusal::Unavailable));
            }
        }
    }
    // `bound` is set inside the commit, once the bind op has its seq.
    let Some(mut record) = stored.record(deps.clock.now(), OpSeq::FIRST) else {
        tracing::error!(ticket = %ticket, "unreadable claimed key");
        return Err(TicketError::Refused(Refusal::Unavailable));
    };
    if !tickets.begin_confirm(ticket, &who.user_id).await? {
        return Err(TicketError::NotFound);
    }
    let authorised_by = who.key_fingerprint;
    let life = deps.cfg.lifecycle.binding_life;
    let result = publish(
        deps,
        PublishTarget::Existing(who.user_id.clone()),
        ack,
        move |edit| {
            let mut detail = Mapping::new();
            detail.insert("authorised_by", authorised_by.to_string());
            let seq = edit.push_op(OpKind::BIND, By::User, Some(record.fingerprint), detail)?;
            record.bound = Bound {
                at: edit.now(),
                op: seq,
            };
            // FTR-022: a claimed key's binding starts now.
            record.binding_until = Some(edit.now() + life);
            edit.put_key(record)
        },
    )
    .await;
    match result {
        Ok(done) => Ok(done.commit),
        Err(e) => {
            if let Err(u) = tickets.undo_confirm(ticket).await {
                tracing::error!(error = %u, ticket = %ticket, "could not set the ticket back to claimed");
            }
            Err(match e {
                PublishError::NoticeRequired(n) => TicketError::NoticeRequired(n),
                PublishError::Store(StoreError::KeyAlreadyBound { .. }) => {
                    TicketError::AlreadyBound
                }
                PublishError::Store(other) => TicketError::Store(other),
                PublishError::NotPublished => TicketError::NotPublished,
            })
        }
    }
}

/// Rejects the open or claimed ticket; `who` must be its identity.
pub async fn reject(
    deps: &AccountDeps,
    who: &LoggedIn,
    ticket: TicketId,
) -> Result<(), TicketError> {
    let tickets = deps.private.key_tickets();
    let t = tickets.get(ticket).await?.ok_or(TicketError::NotFound)?;
    if t.user_id != who.user_id {
        return Err(TicketError::WrongIdentity);
    }
    if tickets.reject(ticket, &who.user_id).await? {
        Ok(())
    } else {
        Err(TicketError::NotFound)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn random_code_is_eight_crockford_characters() {
        let c = TicketCode::random().expect("random");
        assert_eq!(c.as_str().len(), CODE_LEN);
        assert!(c.as_str().bytes().all(|b| ALPHABET.contains(&b)));
        assert_eq!(TicketCode::parse(c.as_str()), Some(c));
    }

    #[test]
    fn parse_reads_typed_forms() {
        let c = TicketCode::parse("ab1c-0def").expect("parsed");
        assert_eq!(c.as_str(), "AB1C0DEF");
        assert_eq!(TicketCode::parse("aBlC oDEF"), Some(c.clone()));
        assert_eq!(TicketCode::parse("ABIC0DEF"), Some(c));
        assert_eq!(TicketCode::parse("AB1C0DE"), None);
        assert_eq!(TicketCode::parse("AB1C0DEU"), None);
        assert_eq!(TicketCode::parse("AB1C0DEFG"), None);
    }

    #[test]
    fn code_debug_hides_the_code() {
        let c = TicketCode::parse("AB1C0DEF").expect("parsed");
        assert!(!format!("{c:?}").contains("AB1C"));
    }
}
