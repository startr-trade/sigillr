//! The last verified registry head (DEF-008), kept here, off the registry volume, so that a
//! writer of the volume cannot move the server back to an older head. One row
//! (`registry_head`), first written by `registry init` or `registry adopt`, advanced by the
//! service after every verified apply, and moved back only by `registry restore`, which also
//! keeps a row in `registry_restores`.
//!
//! Commit ids are stored as 40 lowercase hex digits and parsed into `sigillr_model::CommitId`;
//! this crate never depends on `sigillr-store`.

use std::str::FromStr;

use sigillr_model::CommitId;
use sqlx::{PgPool, Row};
use time::OffsetDateTime;

use crate::PrivateError;

/// The audit event a start still owes for the last change of the record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HeadEvent {
    /// `registry init` created the registry (`registry.initialised`).
    Initialised,
    /// `registry adopt` recorded an existing registry (`registry.adopted`).
    Adopted,
    /// `registry restore` (or `adopt --from`) moved the record back (`registry.restored`).
    Restored {
        /// The recorded head the restore discarded.
        from: CommitId,
        /// The restored head.
        to: CommitId,
    },
}

/// The recorded head.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordedHead {
    /// The instance the registry belongs to.
    pub origin: String,
    /// The last verified head.
    pub head: CommitId,
    /// When the record last changed.
    pub advanced_at: OffsetDateTime,
    /// The audit event not yet emitted, if any.
    pub pending: Option<HeadEvent>,
}

/// The `registry_head` and `registry_restores` tables.
#[derive(Debug, Clone, Copy)]
pub struct RegistryHeadStore<'a> {
    pool: &'a PgPool,
}

fn parse_commit(column: &str, s: &str) -> Result<CommitId, PrivateError> {
    CommitId::from_str(s).map_err(|_| PrivateError::Corrupt(format!("{column} is not a commit id")))
}

fn pending_of(
    pending: Option<String>,
    from: Option<String>,
    to: Option<String>,
) -> Result<Option<HeadEvent>, PrivateError> {
    match (pending.as_deref(), from, to) {
        (None, None, None) => Ok(None),
        (Some("initialised"), None, None) => Ok(Some(HeadEvent::Initialised)),
        (Some("adopted"), None, None) => Ok(Some(HeadEvent::Adopted)),
        (Some("restored"), Some(f), Some(t)) => Ok(Some(HeadEvent::Restored {
            from: parse_commit("restored_from", &f)?,
            to: parse_commit("restored_to", &t)?,
        })),
        _ => Err(PrivateError::Corrupt(
            "registry_head.pending does not match restored_from and restored_to".into(),
        )),
    }
}

fn pending_name(p: &Option<HeadEvent>) -> Option<&'static str> {
    p.as_ref().map(|e| match e {
        HeadEvent::Initialised => "initialised",
        HeadEvent::Adopted => "adopted",
        HeadEvent::Restored { .. } => "restored",
    })
}

impl<'a> RegistryHeadStore<'a> {
    pub(crate) fn new(pool: &'a PgPool) -> Self {
        RegistryHeadStore { pool }
    }

    /// The record, or `None` if no head is recorded.
    pub async fn get(&self) -> Result<Option<RecordedHead>, PrivateError> {
        let row = sqlx::query(
            "SELECT origin, head, advanced_at, pending, restored_from, restored_to \
             FROM registry_head",
        )
        .fetch_optional(self.pool)
        .await?;
        let Some(row) = row else { return Ok(None) };
        let head: String = row.try_get("head")?;
        Ok(Some(RecordedHead {
            origin: row.try_get("origin")?,
            head: parse_commit("head", &head)?,
            advanced_at: row.try_get("advanced_at")?,
            pending: pending_of(
                row.try_get("pending")?,
                row.try_get("restored_from")?,
                row.try_get("restored_to")?,
            )?,
        }))
    }

    /// The first record (INSERT). `Conflict("registry head already recorded: {head}")` if a row
    /// exists. `pending`: init passes `Initialised`, adopt passes `Adopted`, test harnesses pass
    /// `None`; a `Restored` event goes through [`RegistryHeadStore::adopt_restored`] instead.
    pub async fn record_first(
        &self,
        origin: &str,
        head: CommitId,
        pending: Option<HeadEvent>,
    ) -> Result<(), PrivateError> {
        let (from, to) = match &pending {
            Some(HeadEvent::Restored { from, to }) => {
                (Some(from.to_string()), Some(to.to_string()))
            }
            _ => (None, None),
        };
        let n = sqlx::query(
            "INSERT INTO registry_head (singleton, origin, head, advanced_at, pending, \
             restored_from, restored_to) VALUES (true, $1, $2, now(), $3, $4, $5) \
             ON CONFLICT (singleton) DO NOTHING",
        )
        .bind(origin)
        .bind(head.to_string())
        .bind(pending_name(&pending))
        .bind(from)
        .bind(to)
        .execute(self.pool)
        .await?
        .rows_affected();
        if n == 0 {
            return Err(self.already_recorded().await);
        }
        Ok(())
    }

    async fn already_recorded(&self) -> PrivateError {
        match self.get().await {
            Ok(Some(r)) => {
                PrivateError::Conflict(format!("registry head already recorded: {}", r.head))
            }
            Ok(None) => PrivateError::Conflict("registry head already recorded".into()),
            Err(e) => e,
        }
    }

    /// Compare-and-set. Zero rows updated: `Conflict("recorded head is not {expected}")`.
    pub async fn advance(&self, expected: CommitId, to: CommitId) -> Result<(), PrivateError> {
        let n =
            sqlx::query("UPDATE registry_head SET head = $2, advanced_at = now() WHERE head = $1")
                .bind(expected.to_string())
                .bind(to.to_string())
                .execute(self.pool)
                .await?
                .rows_affected();
        if n == 0 {
            return Err(PrivateError::Conflict(format!(
                "recorded head is not {expected}"
            )));
        }
        Ok(())
    }

    /// One transaction: the row (locked) must record `from`; it then records `notice`, with the
    /// pending `restored` event, and a `registry_restores` row is added. No row, or another
    /// head: `Conflict`, and nothing changes.
    pub async fn restore(
        &self,
        from: CommitId,
        to: CommitId,
        notice: CommitId,
        at: OffsetDateTime,
    ) -> Result<(), PrivateError> {
        let mut tx = self.pool.begin().await?;
        let head: Option<String> = sqlx::query_scalar("SELECT head FROM registry_head FOR UPDATE")
            .fetch_optional(&mut *tx)
            .await?;
        match head {
            None => {
                return Err(PrivateError::Conflict(
                    "no registry head is recorded".into(),
                ));
            }
            Some(h) if h != from.to_string() => {
                return Err(PrivateError::Conflict(format!(
                    "recorded head is not {from}"
                )));
            }
            Some(_) => {}
        }
        sqlx::query(
            "UPDATE registry_head SET head = $1, advanced_at = $2, pending = 'restored', \
             restored_from = $3, restored_to = $4",
        )
        .bind(notice.to_string())
        .bind(at)
        .bind(from.to_string())
        .bind(to.to_string())
        .execute(&mut *tx)
        .await?;
        insert_restore(&mut tx, from, to, notice, at).await?;
        tx.commit().await?;
        Ok(())
    }

    /// For `adopt --from` only. One transaction: the first record (head = `notice`, pending
    /// `restored`, from and to) and the `registry_restores` row. A row already there:
    /// `Conflict`, and nothing changes.
    pub async fn adopt_restored(
        &self,
        origin: &str,
        from: CommitId,
        to: CommitId,
        notice: CommitId,
        at: OffsetDateTime,
    ) -> Result<(), PrivateError> {
        let mut tx = self.pool.begin().await?;
        let n = sqlx::query(
            "INSERT INTO registry_head (singleton, origin, head, advanced_at, pending, \
             restored_from, restored_to) VALUES (true, $1, $2, $3, 'restored', $4, $5) \
             ON CONFLICT (singleton) DO NOTHING",
        )
        .bind(origin)
        .bind(notice.to_string())
        .bind(at)
        .bind(from.to_string())
        .bind(to.to_string())
        .execute(&mut *tx)
        .await?
        .rows_affected();
        if n == 0 {
            drop(tx);
            return Err(self.already_recorded().await);
        }
        insert_restore(&mut tx, from, to, notice, at).await?;
        tx.commit().await?;
        Ok(())
    }

    /// Sets pending, restored_from and restored_to to NULL.
    pub async fn clear_pending(&self) -> Result<(), PrivateError> {
        sqlx::query(
            "UPDATE registry_head SET pending = NULL, restored_from = NULL, restored_to = NULL",
        )
        .execute(self.pool)
        .await?;
        Ok(())
    }

    /// Every restore: (from, to, notice, at), oldest first.
    pub async fn restores(
        &self,
    ) -> Result<Vec<(CommitId, CommitId, CommitId, OffsetDateTime)>, PrivateError> {
        let rows = sqlx::query(
            "SELECT from_head, to_head, notice, restored_at FROM registry_restores ORDER BY id",
        )
        .fetch_all(self.pool)
        .await?;
        rows.iter()
            .map(|r| {
                let from: String = r.try_get("from_head")?;
                let to: String = r.try_get("to_head")?;
                let notice: String = r.try_get("notice")?;
                Ok((
                    parse_commit("from_head", &from)?,
                    parse_commit("to_head", &to)?,
                    parse_commit("notice", &notice)?,
                    r.try_get("restored_at")?,
                ))
            })
            .collect()
    }
}

async fn insert_restore(
    tx: &mut sqlx::PgConnection,
    from: CommitId,
    to: CommitId,
    notice: CommitId,
    at: OffsetDateTime,
) -> Result<(), PrivateError> {
    sqlx::query(
        "INSERT INTO registry_restores (from_head, to_head, notice, restored_at) \
         VALUES ($1, $2, $3, $4)",
    )
    .bind(from.to_string())
    .bind(to.to_string())
    .bind(notice.to_string())
    .bind(at)
    .execute(&mut *tx)
    .await?;
    Ok(())
}
