//! Key tickets: adding a key to an identity over two connections (FEAT-016).
//!
//! The bound key A opens a ticket ([`KeyTickets::open`]); the new certificate B claims it with
//! the ticket id and its code ([`KeyTickets::claim`]); A confirms ([`KeyTickets::begin_confirm`])
//! before the registry commit binds B. Codes are kept only as SHA-256 hashes. Wrong codes count
//! against the ticket named, and the [`MAX_CLAIM_ATTEMPTS`]th voids it.

use std::fmt;
use std::str::FromStr;

use sigillr_model::{Fingerprint, UserId};
use sigillr_pg::{Pool, Row};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::{PrivateError, col};

/// Wrong codes against one ticket that void it.
pub const MAX_CLAIM_ATTEMPTS: i32 = 5;

const COLUMNS: &str = "id, user_id, created_by, created_at, expires_at, claim_attempts, \
     claimed_fp, claimed_key::text AS claimed_key, state";

/// A ticket's id (a random UUID).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct TicketId(Uuid);

impl TicketId {
    /// A new random id.
    pub fn random() -> TicketId {
        TicketId(Uuid::new_v4())
    }

    /// The UUID.
    pub fn as_uuid(&self) -> Uuid {
        self.0
    }
}

impl From<Uuid> for TicketId {
    fn from(u: Uuid) -> Self {
        TicketId(u)
    }
}

impl FromStr for TicketId {
    type Err = uuid::Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Uuid::parse_str(s.trim()).map(TicketId)
    }
}

impl fmt::Display for TicketId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

/// Where a ticket is in its life.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TicketState {
    /// Waiting for the new certificate's claim.
    Open,
    /// Claimed by a new key; waiting for the bound key's confirmation.
    Claimed,
    /// Confirmed (the bind commit is being made, or was made).
    Confirmed,
    /// Rejected by the bound key.
    Rejected,
    /// Voided by too many wrong codes.
    Void,
}

impl TicketState {
    /// The value stored in `state`.
    pub fn as_str(&self) -> &'static str {
        match self {
            TicketState::Open => "open",
            TicketState::Claimed => "claimed",
            TicketState::Confirmed => "confirmed",
            TicketState::Rejected => "rejected",
            TicketState::Void => "void",
        }
    }

    fn parse(s: &str) -> Option<TicketState> {
        Some(match s {
            "open" => TicketState::Open,
            "claimed" => TicketState::Claimed,
            "confirmed" => TicketState::Confirmed,
            "rejected" => TicketState::Rejected,
            "void" => TicketState::Void,
            _ => return None,
        })
    }
}

/// A stored ticket (never its code).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyTicket {
    /// Its id.
    pub id: TicketId,
    /// The identity the new key would join.
    pub user_id: UserId,
    /// The bound key that opened it.
    pub created_by: Fingerprint,
    /// When it was opened.
    pub created_at: OffsetDateTime,
    /// When it stops accepting a claim or a confirmation.
    pub expires_at: OffsetDateTime,
    /// Wrong codes so far.
    pub claim_attempts: i32,
    /// The claiming key, once claimed.
    pub claimed_fp: Option<Fingerprint>,
    /// The claiming key's record (JSON text, the caller's format), once claimed.
    pub claimed_key: Option<String>,
    /// Its state.
    pub state: TicketState,
}

/// A ticket to open.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewTicket {
    /// Its id.
    pub id: TicketId,
    /// The identity.
    pub user_id: UserId,
    /// SHA-256 of the code.
    pub code_hash: [u8; 32],
    /// The bound key opening it.
    pub created_by: Fingerprint,
    /// Now.
    pub created_at: OffsetDateTime,
    /// The end of its life.
    pub expires_at: OffsetDateTime,
}

/// What a claim did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClaimOutcome {
    /// The ticket is now claimed by the key.
    Claimed,
    /// No ticket with this id is open (unknown, claimed, confirmed, rejected or void).
    NotOpen,
    /// The ticket is open but past its end; nothing changed.
    Expired,
    /// The code is wrong; the attempt was counted and the ticket stays open.
    WrongCode,
    /// The code is wrong and this attempt voided the ticket.
    Voided,
}

/// The key tickets table.
#[derive(Debug, Clone, Copy)]
pub struct KeyTickets<'a> {
    pool: &'a Pool,
}

fn ticket_from_row(row: &Row) -> Result<KeyTicket, PrivateError> {
    let user: String = col(row, "user_id")?;
    let by: String = col(row, "created_by")?;
    let fp: Option<String> = col(row, "claimed_fp")?;
    let state: String = col(row, "state")?;
    let fingerprint = |s: &str| {
        Fingerprint::from_str(s)
            .map_err(|e| PrivateError::Corrupt(format!("fingerprint {s:?}: {e}")))
    };
    Ok(KeyTicket {
        id: TicketId(col(row, "id")?),
        user_id: UserId::from_registry(&user)
            .map_err(|e| PrivateError::Corrupt(format!("user_id {user:?}: {e}")))?,
        created_by: fingerprint(&by)?,
        created_at: col(row, "created_at")?,
        expires_at: col(row, "expires_at")?,
        claim_attempts: col(row, "claim_attempts")?,
        claimed_fp: fp.as_deref().map(fingerprint).transpose()?,
        claimed_key: col(row, "claimed_key")?,
        state: TicketState::parse(&state)
            .ok_or_else(|| PrivateError::Corrupt(format!("unknown ticket state {state:?}")))?,
    })
}

impl<'a> KeyTickets<'a> {
    pub(crate) fn new(pool: &'a Pool) -> Self {
        KeyTickets { pool }
    }

    /// Stores a new open ticket. `Conflict` if the id or the code hash is in use.
    pub async fn open(&self, t: &NewTicket) -> Result<(), PrivateError> {
        let c = self.pool.get().await?;
        let st = c
            .prepare_cached(
                "INSERT INTO key_tickets (id, user_id, code_hash, created_by, created_at, \
                 expires_at, state) VALUES ($1, $2, $3, $4, $5, $6, 'open')",
            )
            .await?;
        let created_by = t.created_by.to_string();
        c.execute(
            &st,
            &[
                &t.id.0,
                &t.user_id.as_str(),
                &&t.code_hash[..],
                &created_by,
                &t.created_at,
                &t.expires_at,
            ],
        )
        .await?;
        Ok(())
    }

    /// The ticket with `id`, in any state.
    pub async fn get(&self, id: TicketId) -> Result<Option<KeyTicket>, PrivateError> {
        let sql = format!("SELECT {COLUMNS} FROM key_tickets WHERE id = $1");
        let c = self.pool.get().await?;
        c.query_opt(sql.as_str(), &[&id.0])
            .await?
            .as_ref()
            .map(ticket_from_row)
            .transpose()
    }

    /// Claims the open ticket `id` for `fp` if `code_hash` is its code's hash. A wrong code
    /// counts against this ticket, and the [`MAX_CLAIM_ATTEMPTS`]th voids it. One transaction,
    /// the row locked, so racing claims count every attempt and at most one succeeds.
    pub async fn claim(
        &self,
        id: TicketId,
        code_hash: &[u8; 32],
        fp: &Fingerprint,
        key_json: &str,
        now: OffsetDateTime,
    ) -> Result<ClaimOutcome, PrivateError> {
        let mut c = self.pool.get().await?;
        let tx = c.transaction().await?;
        let st = tx
            .prepare_cached(
                "SELECT code_hash, expires_at, claim_attempts, state FROM key_tickets \
                 WHERE id = $1 FOR UPDATE",
            )
            .await?;
        let row = tx.query_opt(&st, &[&id.0]).await?;
        let Some(row) = row else {
            return Ok(ClaimOutcome::NotOpen);
        };
        let state: String = col(&row, "state")?;
        if state != TicketState::Open.as_str() {
            return Ok(ClaimOutcome::NotOpen);
        }
        let expires_at: OffsetDateTime = col(&row, "expires_at")?;
        if expires_at <= now {
            return Ok(ClaimOutcome::Expired);
        }
        let stored: Vec<u8> = col(&row, "code_hash")?;
        let outcome = if stored.as_slice() == code_hash.as_slice() {
            let st = tx
                .prepare_cached(
                    "UPDATE key_tickets SET state = 'claimed', claimed_fp = $2, \
                     claimed_key = $3::text::jsonb WHERE id = $1",
                )
                .await?;
            let fp = fp.to_string();
            tx.execute(&st, &[&id.0, &fp, &key_json]).await?;
            ClaimOutcome::Claimed
        } else {
            let prior: i32 = col(&row, "claim_attempts")?;
            let attempts = prior + 1;
            let void = attempts >= MAX_CLAIM_ATTEMPTS;
            let st = tx
                .prepare_cached(
                    "UPDATE key_tickets SET claim_attempts = $2, \
                     state = CASE WHEN $3::boolean THEN 'void' ELSE state END WHERE id = $1",
                )
                .await?;
            tx.execute(&st, &[&id.0, &attempts, &void]).await?;
            if void {
                ClaimOutcome::Voided
            } else {
                ClaimOutcome::WrongCode
            }
        };
        tx.commit().await?;
        Ok(outcome)
    }

    /// The user's claimed tickets still inside their life, oldest first: what `/me` lists for
    /// confirmation.
    pub async fn claimed_for(
        &self,
        user_id: &UserId,
        now: OffsetDateTime,
    ) -> Result<Vec<KeyTicket>, PrivateError> {
        let sql = format!(
            "SELECT {COLUMNS} FROM key_tickets WHERE user_id = $1 AND state = 'claimed' \
             AND expires_at > $2 ORDER BY created_at, id"
        );
        let c = self.pool.get().await?;
        c.query(sql.as_str(), &[&user_id.as_str(), &now])
            .await?
            .iter()
            .map(ticket_from_row)
            .collect()
    }

    /// Moves the user's claimed ticket `id` to `confirmed`; true when this call did it, so of
    /// two racing confirmations only one goes on to commit.
    pub async fn begin_confirm(
        &self,
        id: TicketId,
        user_id: &UserId,
    ) -> Result<bool, PrivateError> {
        let c = self.pool.get().await?;
        let st = c
            .prepare_cached(
                "UPDATE key_tickets SET state = 'confirmed' \
                 WHERE id = $1 AND user_id = $2 AND state = 'claimed'",
            )
            .await?;
        let done = c.execute(&st, &[&id.0, &user_id.as_str()]).await?;
        Ok(done == 1)
    }

    /// Sets a confirmed ticket back to `claimed`, after its bind commit failed.
    pub async fn undo_confirm(&self, id: TicketId) -> Result<(), PrivateError> {
        let c = self.pool.get().await?;
        let st = c
            .prepare_cached(
                "UPDATE key_tickets SET state = 'claimed' WHERE id = $1 AND state = 'confirmed'",
            )
            .await?;
        c.execute(&st, &[&id.0]).await?;
        Ok(())
    }

    /// Rejects the user's open or claimed ticket `id`; true when this call did it.
    pub async fn reject(&self, id: TicketId, user_id: &UserId) -> Result<bool, PrivateError> {
        let c = self.pool.get().await?;
        let st = c
            .prepare_cached(
                "UPDATE key_tickets SET state = 'rejected' \
                 WHERE id = $1 AND user_id = $2 AND state IN ('open', 'claimed')",
            )
            .await?;
        let done = c.execute(&st, &[&id.0, &user_id.as_str()]).await?;
        Ok(done == 1)
    }
}
