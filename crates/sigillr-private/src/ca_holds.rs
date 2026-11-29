//! `ca_holds`: the keys whose recorded certificate their CA has put on hold (FTR-013). Private
//! state only: nothing about a hold is published. A row is sticky; it goes only when the hold is
//! lifted (a fresh good for the recorded serial) or becomes a final revocation.

use std::str::FromStr;

use sigillr_model::{Fingerprint, UserId};
use sigillr_pki::revocation::Source;
use sqlx::postgres::PgRow;
use sqlx::{PgPool, Row};
use time::OffsetDateTime;

use crate::PrivateError;

/// Why a key is suspended: the CA's certificateHold, or (FTR-011) a `superseded` revocation of
/// the recorded certificate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HoldReason {
    /// `certificateHold`
    CertificateHold,
    /// `superseded`
    Superseded,
}

impl HoldReason {
    /// The stored spelling.
    pub fn name(self) -> &'static str {
        match self {
            HoldReason::CertificateHold => "certificateHold",
            HoldReason::Superseded => "superseded",
        }
    }

    /// The reason a stored spelling names.
    pub fn from_name(name: &str) -> Option<HoldReason> {
        match name {
            "certificateHold" => Some(HoldReason::CertificateHold),
            "superseded" => Some(HoldReason::Superseded),
            _ => None,
        }
    }
}

/// One `ca_holds` row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CaHold {
    /// The held key.
    pub fingerprint: Fingerprint,
    /// Its owner.
    pub user_id: UserId,
    /// The serial of the held certificate (the recorded one).
    pub serial: Vec<u8>,
    /// Why it is held.
    pub hold_reason: HoldReason,
    /// Where the last answer that said held came from.
    pub source: Source,
    /// When the hold was first seen; kept while it lasts.
    pub held_since: OffsetDateTime,
    /// The last answer that said held.
    pub last_seen_at: OffsetDateTime,
}

const COLUMNS: &str = "fingerprint, user_id, serial, hold_reason, source, held_since, last_seen_at";

/// The `ca_holds` table.
#[derive(Debug, Clone, Copy)]
pub struct CaHolds<'a> {
    pool: &'a PgPool,
}

impl<'a> CaHolds<'a> {
    pub(crate) fn new(pool: &'a PgPool) -> Self {
        CaHolds { pool }
    }

    /// Records that `fp`'s certificate with `serial` is held, seen at `now`. A new row starts
    /// `held_since` at `now`; an existing one keeps it and moves `last_seen_at` and `source`.
    /// The owner is the one in `revocation_inputs`, and only for the recorded serial: a key with
    /// no inputs row (sign-up) or another serial gets no row. `true` if a row was inserted.
    pub async fn put_held(
        &self,
        fp: &Fingerprint,
        serial: &[u8],
        reason: HoldReason,
        source: &Source,
        now: OffsetDateTime,
    ) -> Result<bool, PrivateError> {
        let inserted: Option<bool> = sqlx::query_scalar(
            "INSERT INTO ca_holds (fingerprint, user_id, serial, hold_reason, source, \
             held_since, last_seen_at) \
             SELECT fingerprint, user_id, serial, $3, $4, $5, $5 \
             FROM revocation_inputs WHERE fingerprint = $1 AND serial = $2 \
             ON CONFLICT (fingerprint) DO UPDATE SET last_seen_at = EXCLUDED.last_seen_at, \
             source = EXCLUDED.source \
             RETURNING (xmax = 0)",
        )
        .bind(fp.to_string())
        .bind(serial)
        .bind(reason.name())
        .bind(source.name())
        .bind(now)
        .fetch_optional(self.pool)
        .await?;
        Ok(inserted.unwrap_or(false))
    }

    /// Removes `fp`'s hold; `true` if there was one.
    pub async fn lift(&self, fp: &Fingerprint) -> Result<bool, PrivateError> {
        let n = sqlx::query("DELETE FROM ca_holds WHERE fingerprint = $1")
            .bind(fp.to_string())
            .execute(self.pool)
            .await?
            .rows_affected();
        Ok(n > 0)
    }

    /// `fp`'s hold, if it has one.
    pub async fn get(&self, fp: &Fingerprint) -> Result<Option<CaHold>, PrivateError> {
        let sql = format!("SELECT {COLUMNS} FROM ca_holds WHERE fingerprint = $1");
        let row = sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(fp.to_string())
            .fetch_optional(self.pool)
            .await?;
        row.as_ref().map(hold_from_row).transpose()
    }

    /// How many keys are on hold.
    pub async fn count(&self) -> Result<u64, PrivateError> {
        let n: i64 = sqlx::query_scalar("SELECT count(*) FROM ca_holds")
            .fetch_one(self.pool)
            .await?;
        Ok(u64::try_from(n).unwrap_or(0))
    }
}

fn hold_from_row(row: &PgRow) -> Result<CaHold, PrivateError> {
    let fp: String = row.try_get("fingerprint")?;
    let user: String = row.try_get("user_id")?;
    let reason: String = row.try_get("hold_reason")?;
    let source: String = row.try_get("source")?;
    Ok(CaHold {
        fingerprint: Fingerprint::from_str(&fp)
            .map_err(|_| PrivateError::Corrupt(format!("ca_holds fingerprint {fp:?}")))?,
        user_id: UserId::from_registry(&user)
            .map_err(|_| PrivateError::Corrupt("ca_holds user_id".into()))?,
        serial: row.try_get("serial")?,
        hold_reason: HoldReason::from_name(&reason)
            .ok_or_else(|| PrivateError::Corrupt(format!("ca_holds hold_reason {reason:?}")))?,
        source: Source::from_name(&source)
            .ok_or_else(|| PrivateError::Corrupt(format!("ca_holds source {source:?}")))?,
        held_since: row.try_get("held_since")?,
        last_seen_at: row.try_get("last_seen_at")?,
    })
}
