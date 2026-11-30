//! `ca_holds`: the keys whose recorded certificate their CA has put on hold (FTR-013). Private
//! state only: nothing about a hold is published. A row is sticky; it goes only when the hold is
//! lifted (a fresh good for the recorded serial) or becomes a final revocation.

use std::str::FromStr;

use sigillr_model::{Fingerprint, UserId};
use sigillr_pg::{Pool, Row};
use sigillr_pki::revocation::Source;
use time::OffsetDateTime;

use crate::{PrivateError, col};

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
    pool: &'a Pool,
}

impl<'a> CaHolds<'a> {
    pub(crate) fn new(pool: &'a Pool) -> Self {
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
        let c = self.pool.get().await?;
        let st = c
            .prepare_cached(
                "INSERT INTO ca_holds (fingerprint, user_id, serial, hold_reason, source, \
                 held_since, last_seen_at) \
                 SELECT fingerprint, user_id, serial, $3::text, $4::text, $5::timestamptz, \
                 $5::timestamptz \
                 FROM revocation_inputs WHERE fingerprint = $1 AND serial = $2 \
                 ON CONFLICT (fingerprint) DO UPDATE SET last_seen_at = EXCLUDED.last_seen_at, \
                 source = EXCLUDED.source \
                 RETURNING (xmax = 0)",
            )
            .await?;
        let inserted: Option<bool> = c
            .query_opt(
                &st,
                &[
                    &fp.to_string(),
                    &serial,
                    &reason.name(),
                    &source.name(),
                    &now,
                ],
            )
            .await?
            .map(|r| col(&r, 0))
            .transpose()?;
        Ok(inserted.unwrap_or(false))
    }

    /// Removes `fp`'s hold; `true` if there was one.
    pub async fn lift(&self, fp: &Fingerprint) -> Result<bool, PrivateError> {
        let c = self.pool.get().await?;
        let st = c
            .prepare_cached("DELETE FROM ca_holds WHERE fingerprint = $1")
            .await?;
        let n = c.execute(&st, &[&fp.to_string()]).await?;
        Ok(n > 0)
    }

    /// `fp`'s hold, if it has one.
    pub async fn get(&self, fp: &Fingerprint) -> Result<Option<CaHold>, PrivateError> {
        let sql = format!("SELECT {COLUMNS} FROM ca_holds WHERE fingerprint = $1");
        let c = self.pool.get().await?;
        let row = c.query_opt(sql.as_str(), &[&fp.to_string()]).await?;
        row.as_ref().map(hold_from_row).transpose()
    }

    /// How many keys are on hold.
    pub async fn count(&self) -> Result<u64, PrivateError> {
        let c = self.pool.get().await?;
        let st = c.prepare_cached("SELECT count(*) FROM ca_holds").await?;
        let n: i64 = col(&c.query_one(&st, &[]).await?, 0)?;
        Ok(u64::try_from(n).unwrap_or(0))
    }
}

fn hold_from_row(row: &Row) -> Result<CaHold, PrivateError> {
    let fp: String = col(row, "fingerprint")?;
    let user: String = col(row, "user_id")?;
    let reason: String = col(row, "hold_reason")?;
    let source: String = col(row, "source")?;
    Ok(CaHold {
        fingerprint: Fingerprint::from_str(&fp)
            .map_err(|_| PrivateError::Corrupt(format!("ca_holds fingerprint {fp:?}")))?,
        user_id: UserId::from_registry(&user)
            .map_err(|_| PrivateError::Corrupt("ca_holds user_id".into()))?,
        serial: col(row, "serial")?,
        hold_reason: HoldReason::from_name(&reason)
            .ok_or_else(|| PrivateError::Corrupt(format!("ca_holds hold_reason {reason:?}")))?,
        source: Source::from_name(&source)
            .ok_or_else(|| PrivateError::Corrupt(format!("ca_holds source {source:?}")))?,
        held_since: col(row, "held_since")?,
        last_seen_at: col(row, "last_seen_at")?,
    })
}
