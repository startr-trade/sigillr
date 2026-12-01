//! The recovery projection (FEAT-033): fills `identities.pending_recovery` from the identity's
//! `recovery` operations. The last `state: pending` op whose `recovery_id` no later
//! `state: effective` or `state: cancelled` op names is the pending recovery; its JSON is
//! `{recovery_id, new_key, authorised_by, requested_at, effective_after}`, with `new_key` the
//! new key's fingerprint and the times in RFC 3339. `authorised_by` is copied as written:
//! `totp`, `recovery_code` or `passkey` (FTR-010), which the contract's `RecoveryFactor` reads.

use sigillr_model::format::{Mapping, Value};
use sigillr_model::{OpKind, OpRecord, UserId};
use sigillr_pg::{GenericClient, Pool};
use sigillr_store::IdentityDir;
use time::OffsetDateTime;

use crate::IndexError;
use crate::core::user_id;

/// The op kind of every recovery operation.
pub const RECOVERY: OpKind = OpKind::new_static("recovery");

/// A recovery's id: 128 random bits in Crockford base32 (26 characters).
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct RecoveryId(String);

impl RecoveryId {
    /// The id as published.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// An id as read from an operation or a URL: 26 Crockford base32 characters (upper case).
    pub fn parse(s: &str) -> Option<RecoveryId> {
        const CROCKFORD: &[u8] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
        (s.len() == 26 && s.bytes().all(|b| CROCKFORD.contains(&b)))
            .then(|| RecoveryId(s.to_owned()))
    }

    /// The id of 16 random bytes.
    pub fn from_bytes(b: [u8; 16]) -> RecoveryId {
        const CROCKFORD: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
        let n = u128::from_be_bytes(b);
        let s = (0..26)
            .rev()
            .map(|i| char::from(CROCKFORD[((n >> (i * 5)) & 0x1f) as usize]))
            .collect();
        RecoveryId(s)
    }
}

impl std::fmt::Display for RecoveryId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

fn text<'a>(d: &'a Mapping, k: &str) -> Option<&'a str> {
    d.get(k).and_then(Value::as_str)
}

/// The pending recovery the ops leave, as the JSON the index stores; `None` when there is none.
pub fn pending_of(ops: &[OpRecord]) -> Option<serde_json::Value> {
    let mut pending: Option<&Mapping> = None;
    for op in ops.iter().filter(|o| o.op == RECOVERY) {
        let d = &op.detail;
        match text(d, "state") {
            Some("pending") => pending = Some(d),
            Some("effective" | "cancelled")
                if pending.is_some_and(|p| text(p, "recovery_id") == text(d, "recovery_id")) =>
            {
                pending = None;
            }
            _ => {}
        }
    }
    let p = pending?;
    let new_key = match p.get("new_key") {
        Some(Value::Map(m)) => text(m, "fingerprint"),
        _ => None,
    };
    Some(serde_json::json!({
        "recovery_id": text(p, "recovery_id"),
        "new_key": new_key,
        "authorised_by": text(p, "authorised_by"),
        "requested_at": text(p, "requested_at"),
        "effective_after": text(p, "effective_after"),
    }))
}

/// Clears `pending_recovery` of `ids` (their rows are deleted next by the core projection).
pub(crate) async fn delete(tx: &impl GenericClient, ids: &[UserId]) -> Result<(), IndexError> {
    if ids.is_empty() {
        return Ok(());
    }
    let ids: Vec<&str> = ids.iter().map(UserId::as_str).collect();
    let st = tx
        .prepare_cached(
            "UPDATE identities SET pending_recovery = NULL WHERE user_id = ANY($1::text[])",
        )
        .await?;
    tx.execute(&st, &[&ids]).await?;
    Ok(())
}

/// Sets `pending_recovery` for each of `dirs` that has one.
pub(crate) async fn insert(
    tx: &impl GenericClient,
    dirs: &[IdentityDir],
) -> Result<(), IndexError> {
    let mut users = Vec::new();
    let mut values = Vec::new();
    for d in dirs {
        if let Some(v) = pending_of(&d.ops) {
            users.push(d.identity.user_id.as_str().to_owned());
            values.push(v);
        }
    }
    if users.is_empty() {
        return Ok(());
    }
    let st = tx
        .prepare_cached(
            "UPDATE identities i SET pending_recovery = x.p \
             FROM UNNEST($1::text[], $2::jsonb[]) AS x(u, p) WHERE i.user_id = x.u",
        )
        .await?;
    tx.execute(&st, &[&users, &values]).await?;
    Ok(())
}

/// Every pending recovery whose `effective_after` is at or before `now`, by user_id.
pub(crate) async fn due(
    pool: &Pool,
    now: OffsetDateTime,
) -> Result<Vec<(UserId, RecoveryId)>, IndexError> {
    let c = pool.get().await?;
    let st = c
        .prepare_cached(
            "SELECT user_id, pending_recovery->>'recovery_id' AS rid FROM identities \
             WHERE pending_recovery IS NOT NULL \
             AND (pending_recovery->>'effective_after')::timestamptz <= $1 \
             UNION ALL \
             SELECT user_id, pending_recovery->>'recovery_id' AS rid FROM parked \
             WHERE pending_recovery IS NOT NULL \
             AND (pending_recovery->>'effective_after')::timestamptz <= $1 ORDER BY user_id",
        )
        .await?;
    let rows = c.query(&st, &[&now]).await?;
    rows.iter()
        .map(|r| {
            let rid: Option<String> = r.try_get("rid")?;
            let rid = rid.as_deref().and_then(RecoveryId::parse).ok_or_else(|| {
                IndexError::Corrupt(format!("bad recovery_id `{}`", rid.unwrap_or_default()))
            })?;
            Ok((user_id(r.try_get("user_id")?)?, rid))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use sigillr_model::{By, OpSeq};

    use super::*;

    fn op(seq: u32, detail: Mapping) -> OpRecord {
        OpRecord {
            seq: OpSeq::new(seq),
            op: RECOVERY,
            at: OffsetDateTime::UNIX_EPOCH,
            user_id: UserId::from_registry("alice").unwrap(),
            by: By::User,
            key: None,
            detail,
            prev: None,
        }
    }

    fn state(s: &str, id: &str) -> Mapping {
        let mut m = Mapping::new();
        m.insert("state", s);
        m.insert("recovery_id", id);
        if s == "pending" {
            let mut k = Mapping::new();
            k.insert("fingerprint", "sha256:77ad");
            m.insert("new_key", k);
            m.insert("authorised_by", "totp");
            m.insert("requested_at", "2026-11-22T10:00:00Z");
            m.insert("effective_after", "2026-11-24T10:00:00Z");
        }
        m
    }

    #[test]
    fn pending_until_effective_or_cancelled() {
        let a = "AAAAAAAAAAAAAAAAAAAAAAAAAA";
        let b = "BBBBBBBBBBBBBBBBBBBBBBBBBB";
        assert_eq!(pending_of(&[]), None);
        let p = pending_of(&[op(1, state("pending", a))]).unwrap();
        assert_eq!(p["recovery_id"], a);
        assert_eq!(p["new_key"], "sha256:77ad");
        assert_eq!(p["effective_after"], "2026-11-24T10:00:00Z");
        assert_eq!(
            pending_of(&[op(1, state("pending", a)), op(2, state("cancelled", a))]),
            None
        );
        assert_eq!(
            pending_of(&[op(1, state("pending", a)), op(2, state("effective", a))]),
            None
        );
        // A terminal op for another recovery leaves this one pending.
        let p = pending_of(&[
            op(1, state("pending", a)),
            op(2, state("cancelled", a)),
            op(3, state("pending", b)),
            op(4, state("cancelled", a)),
        ])
        .unwrap();
        assert_eq!(p["recovery_id"], b);
    }

    #[test]
    fn recovery_ids_are_26_crockford_characters() {
        let id = RecoveryId::from_bytes([0xff; 16]);
        assert_eq!(id.as_str().len(), 26);
        assert_eq!(RecoveryId::parse(id.as_str()), Some(id));
        assert_eq!(RecoveryId::parse("not-an-id"), None);
    }
}
