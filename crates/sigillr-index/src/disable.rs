//! The disable operations (FEAT-036) and the `pending_disable` projection.
//!
//! Three op kinds: `disable_requested` (by the user, with the login key, `detail`
//! `effective_at` and `notice`), `disable_cancelled` (by the user, `detail` `via`) and
//! `disable_effective` (by the service, `detail` `revoked_keys`). They are declared here because
//! the index folds them and cannot depend on the account crate, which re-exports them.

use sigillr_model::format::{Mapping, Value, parse_rfc3339, rfc3339};
use sigillr_model::{Fingerprint, IdentityStatus, OpKind, OpRecord, UserId};
use sigillr_pg::{GenericClient, Pool};
use sigillr_store::IdentityDir;
use time::OffsetDateTime;

use crate::core::user_id;
use crate::{Index, IndexError};

/// A disable was asked for; the identity is `disabling` until `effective_at`.
pub const DISABLE_REQUESTED: OpKind = OpKind::new_static("disable_requested");
/// A pending disable was cancelled; the identity is `active` again.
pub const DISABLE_CANCELLED: OpKind = OpKind::new_static("disable_cancelled");
/// The disable took effect: every key revoked, the identity `disabled`.
pub const DISABLE_EFFECTIVE: OpKind = OpKind::new_static("disable_effective");

/// The `detail` of a `disable_requested` op.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DisableRequested {
    /// When the disable takes effect: the request's time plus the waiting window.
    pub effective_at: OffsetDateTime,
    /// The version of the permanence notice acknowledged.
    pub notice: u32,
}

impl DisableRequested {
    /// The op's `detail` mapping.
    pub fn to_detail(&self) -> Mapping {
        let mut m = Mapping::new();
        m.insert(
            "effective_at",
            rfc3339(self.effective_at).unwrap_or_default(),
        );
        m.insert("notice", self.notice);
        m
    }

    /// Reads a `detail` mapping; `None` when a field is missing or malformed.
    pub fn from_detail(d: &Mapping) -> Option<DisableRequested> {
        Some(DisableRequested {
            effective_at: parse_rfc3339(text(d, "effective_at")?).ok()?,
            notice: u32::try_from(d.get("notice")?.as_u64()?).ok()?,
        })
    }
}

/// The `detail` of a `disable_cancelled` op.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DisableCancelled {
    /// How the owner proved it: `bound_key`, `totp` or `recovery_code`.
    pub via: String,
}

impl DisableCancelled {
    /// The op's `detail` mapping.
    pub fn to_detail(&self) -> Mapping {
        let mut m = Mapping::new();
        m.insert("via", self.via.clone());
        m
    }

    /// Reads a `detail` mapping; `None` when `via` is missing.
    pub fn from_detail(d: &Mapping) -> Option<DisableCancelled> {
        Some(DisableCancelled {
            via: text(d, "via")?.to_owned(),
        })
    }
}

/// The `detail` of a `disable_effective` op.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DisableEffective {
    /// The keys this op revoked, by fingerprint.
    pub revoked_keys: Vec<Fingerprint>,
}

impl DisableEffective {
    /// The op's `detail` mapping.
    pub fn to_detail(&self) -> Mapping {
        let mut m = Mapping::new();
        m.insert(
            "revoked_keys",
            Value::Seq(
                self.revoked_keys
                    .iter()
                    .map(|f| Value::String(f.to_string()))
                    .collect(),
            ),
        );
        m
    }

    /// Reads a `detail` mapping; `None` when `revoked_keys` is missing or holds a value that is
    /// not a fingerprint.
    pub fn from_detail(d: &Mapping) -> Option<DisableEffective> {
        let Some(Value::Seq(items)) = d.get("revoked_keys") else {
            return None;
        };
        let revoked_keys = items
            .iter()
            .map(|v| v.as_str().and_then(|s| s.parse().ok()))
            .collect::<Option<Vec<_>>>()?;
        Some(DisableEffective { revoked_keys })
    }
}

fn text<'a>(d: &'a Mapping, k: &str) -> Option<&'a str> {
    d.get(k).and_then(Value::as_str)
}

/// The last `disable_requested` op of `ops`.
pub fn last_request(ops: &[OpRecord]) -> Option<&OpRecord> {
    ops.iter().rev().find(|o| o.op == DISABLE_REQUESTED)
}

/// The pending disable of an identity, as the index stores it and every lookup answers it:
/// for an identity whose status is `disabling`, its last `disable_requested` op as
/// `{"requested_at": <RFC 3339>, "effective_at": <RFC 3339>}`; `None` otherwise. Pure, so a
/// lookup source that reads the registry's records fills the field the same way.
pub fn pending_disable(dir: &IdentityDir) -> Option<serde_json::Value> {
    if dir.identity.status != IdentityStatus::Disabling {
        return None;
    }
    let op = last_request(&dir.ops)?;
    let d = DisableRequested::from_detail(&op.detail)?;
    Some(serde_json::json!({
        "requested_at": rfc3339(op.at).ok()?,
        "effective_at": rfc3339(d.effective_at).ok()?,
    }))
}

/// Clears `pending_disable` of `ids` (their rows are deleted next by the core projection).
pub(crate) async fn delete(tx: &impl GenericClient, ids: &[UserId]) -> Result<(), IndexError> {
    if ids.is_empty() {
        return Ok(());
    }
    let ids: Vec<&str> = ids.iter().map(UserId::as_str).collect();
    let st = tx
        .prepare_cached(
            "UPDATE identities SET pending_disable = NULL WHERE user_id = ANY($1::text[])",
        )
        .await?;
    tx.execute(&st, &[&ids]).await?;
    Ok(())
}

/// Sets `pending_disable` for each of `dirs` that has one.
pub(crate) async fn insert(
    tx: &impl GenericClient,
    dirs: &[IdentityDir],
) -> Result<(), IndexError> {
    let mut users = Vec::new();
    let mut values = Vec::new();
    for d in dirs {
        if let Some(v) = pending_disable(d) {
            users.push(d.identity.user_id.as_str().to_owned());
            values.push(v);
        }
    }
    if users.is_empty() {
        return Ok(());
    }
    let st = tx
        .prepare_cached(
            "UPDATE identities i SET pending_disable = x.p \
             FROM UNNEST($1::text[], $2::jsonb[]) AS x(u, p) WHERE i.user_id = x.u",
        )
        .await?;
    tx.execute(&st, &[&users, &values]).await?;
    Ok(())
}

async fn due(pool: &Pool, now: OffsetDateTime) -> Result<Vec<UserId>, IndexError> {
    let c = pool.get().await?;
    let st = c
        .prepare_cached(
            "SELECT user_id FROM identities WHERE pending_disable IS NOT NULL \
             AND (pending_disable->>'effective_at')::timestamptz <= $1 ORDER BY user_id",
        )
        .await?;
    let rows = c.query(&st, &[&now]).await?;
    rows.iter()
        .map(|r| user_id(r.try_get("user_id")?))
        .collect()
}

async fn backlog(
    pool: &Pool,
    now: OffsetDateTime,
) -> Result<(u64, Option<OffsetDateTime>), IndexError> {
    let c = pool.get().await?;
    let st = c
        .prepare_cached(
            "SELECT count(*) AS n, min((pending_disable->>'effective_at')::timestamptz) \
             FILTER (WHERE (pending_disable->>'effective_at')::timestamptz <= $1) AS oldest \
             FROM identities WHERE pending_disable IS NOT NULL",
        )
        .await?;
    let row = c.query_one(&st, &[&now]).await?;
    let n: i64 = row.try_get("n")?;
    Ok((u64::try_from(n).unwrap_or(0), row.try_get("oldest")?))
}

impl Index {
    /// Every identity whose pending disable's `effective_at` is at or before `now` (FEAT-036's
    /// completion job), ordered by user_id.
    pub async fn disable_due(&self, now: OffsetDateTime) -> Result<Vec<UserId>, IndexError> {
        due(&self.pool(), now).await
    }

    /// How many identities are in their disable window, and the earliest deadline at or
    /// before `now` among them (`None` when none is overdue), for the completion job's gauges.
    pub async fn disable_backlog(
        &self,
        now: OffsetDateTime,
    ) -> Result<(u64, Option<OffsetDateTime>), IndexError> {
        backlog(&self.pool(), now).await
    }
}

#[cfg(test)]
mod tests {
    use sigillr_model::{By, Kind, OpSeq, Pseudonym};

    use super::*;

    fn dir(status: IdentityStatus, ops: Vec<OpRecord>) -> IdentityDir {
        let user = UserId::from_registry("alice").unwrap();
        let mut identity = sigillr_model::IdentityRecord::new(
            user,
            Kind::Person,
            Pseudonym::from_registry("Alice").unwrap(),
            vec![],
            OffsetDateTime::from_unix_timestamp(1_767_225_600).unwrap(),
        );
        identity.status = status;
        IdentityDir {
            identity,
            keys: vec![],
            ops,
        }
    }

    fn op(seq: u32, kind: OpKind, at: OffsetDateTime, detail: Mapping) -> OpRecord {
        OpRecord {
            seq: OpSeq::new(seq),
            op: kind,
            at,
            user_id: UserId::from_registry("alice").unwrap(),
            by: By::User,
            key: None,
            detail,
            prev: None,
        }
    }

    #[test]
    fn pending_disable_only_while_disabling() {
        let at = OffsetDateTime::from_unix_timestamp(1_795_341_600).unwrap();
        let req = DisableRequested {
            effective_at: at + time::Duration::hours(48),
            notice: 2,
        };
        let ops = vec![op(1, DISABLE_REQUESTED, at, req.to_detail())];
        let v = pending_disable(&dir(IdentityStatus::Disabling, ops.clone())).unwrap();
        assert_eq!(
            v,
            serde_json::json!({
                "requested_at": "2026-11-22T10:00:00Z",
                "effective_at": "2026-11-24T10:00:00Z",
            })
        );
        assert_eq!(
            pending_disable(&dir(IdentityStatus::Active, ops.clone())),
            None
        );
        assert_eq!(pending_disable(&dir(IdentityStatus::Disabled, ops)), None);
        assert_eq!(
            pending_disable(&dir(IdentityStatus::Disabling, vec![])),
            None
        );
    }
}
