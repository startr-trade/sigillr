//! Impersonation reports, name-refusal appeals and the allowances an upheld appeal grants
//! (FEAT-048). Private data: nothing here is written to git. Dates are days only, never times,
//! and no row holds anything about the reporter or the appellant.

use sigillr_model::UserId;
use sigillr_model::names::{self, Field};
use sigillr_pg::{Pool, Row};
use time::{Date, Duration};
use uuid::Uuid;

use crate::{PrivateError, col};

const REPORT_COLUMNS: &str =
    "report_id, target, reason, note, created_day, status, decided_day, decision_note";
const APPEAL_COLUMNS: &str = "appeal_id, token_hash, kind, value, refusal_code, note, \
     created_day, status, decided_day, decision_note";

/// Why a report was filed. Stored as `'impersonation'`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ReportReason {
    /// The target pretends to be someone else.
    Impersonation,
}

impl ReportReason {
    /// The stored value.
    pub fn as_str(&self) -> &'static str {
        match self {
            ReportReason::Impersonation => "impersonation",
        }
    }

    /// The reason stored as `s`.
    pub fn parse(s: &str) -> Option<ReportReason> {
        match s {
            "impersonation" => Some(ReportReason::Impersonation),
            _ => None,
        }
    }
}

/// Where a report is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ReportStatus {
    /// Not decided yet.
    Open,
    /// A maintainer found nothing to act on.
    Dismissed,
    /// A maintainer found the report right.
    Upheld,
}

impl ReportStatus {
    /// The stored value.
    pub fn as_str(&self) -> &'static str {
        match self {
            ReportStatus::Open => "open",
            ReportStatus::Dismissed => "dismissed",
            ReportStatus::Upheld => "upheld",
        }
    }

    /// The status stored as `s`.
    pub fn parse(s: &str) -> Option<ReportStatus> {
        Some(match s {
            "open" => ReportStatus::Open,
            "dismissed" => ReportStatus::Dismissed,
            "upheld" => ReportStatus::Upheld,
            _ => return None,
        })
    }
}

/// Where an appeal is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AppealStatus {
    /// Not decided yet.
    Open,
    /// A maintainer allowed the value once.
    Upheld,
    /// A maintainer kept the refusal.
    Rejected,
}

impl AppealStatus {
    /// The stored value.
    pub fn as_str(&self) -> &'static str {
        match self {
            AppealStatus::Open => "open",
            AppealStatus::Upheld => "upheld",
            AppealStatus::Rejected => "rejected",
        }
    }

    /// The status stored as `s`.
    pub fn parse(s: &str) -> Option<AppealStatus> {
        Some(match s {
            "open" => AppealStatus::Open,
            "upheld" => AppealStatus::Upheld,
            "rejected" => AppealStatus::Rejected,
            _ => return None,
        })
    }
}

/// The stored value of a [`Field`]: `'user_id'` or `'pseudonym'`.
pub fn field_as_str(f: Field) -> &'static str {
    match f {
        Field::UserId => "user_id",
        Field::Pseudonym => "pseudonym",
    }
}

/// The [`Field`] stored as `s`.
pub fn parse_field(s: &str) -> Option<Field> {
    match s {
        "user_id" => Some(Field::UserId),
        "pseudonym" => Some(Field::Pseudonym),
        _ => None,
    }
}

/// A report to store.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewReport {
    /// The reported identity.
    pub target: UserId,
    /// Why.
    pub reason: ReportReason,
    /// The reporter's note, already screened.
    pub note: Option<String>,
    /// The day it is filed.
    pub day: Date,
}

/// An appeal to store; only the token's hash, never the token.
#[derive(Clone, PartialEq, Eq)]
pub struct NewAppeal {
    /// Which value was refused.
    pub kind: Field,
    /// The refused value, as typed.
    pub value: String,
    /// `Reason::code()` of the rule that refuses it.
    pub refusal_code: String,
    /// The appellant's note, already screened.
    pub note: Option<String>,
    /// SHA-256 of the token shown once.
    pub token_hash: [u8; 32],
    /// The day it is filed.
    pub day: Date,
}

impl std::fmt::Debug for NewAppeal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NewAppeal")
            .field("kind", &self.kind)
            .field("refusal_code", &self.refusal_code)
            .field("day", &self.day)
            .finish_non_exhaustive()
    }
}

/// What the open reports are: how many, and the day the oldest was filed (FTR-029).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OpenReports {
    /// How many reports are not decided yet.
    pub count: i64,
    /// The day the oldest of them was filed; `None` when none is open.
    pub oldest_day: Option<Date>,
}

/// A stored report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReportRow {
    /// Its id.
    pub id: Uuid,
    /// The reported identity.
    pub target: UserId,
    /// Why.
    pub reason: ReportReason,
    /// The reporter's note.
    pub note: Option<String>,
    /// The day it was filed.
    pub created_day: Date,
    /// Where it is.
    pub status: ReportStatus,
    /// The day it was decided.
    pub decided_day: Option<Date>,
    /// The maintainer's note.
    pub decision_note: Option<String>,
}

/// A stored appeal.
#[derive(Clone, PartialEq, Eq)]
pub struct AppealRow {
    /// Its id.
    pub id: Uuid,
    /// Which value was refused.
    pub kind: Field,
    /// The refused value, as typed.
    pub value: String,
    /// The code of the rule that refused it.
    pub refusal_code: String,
    /// The appellant's note.
    pub note: Option<String>,
    /// The day it was filed.
    pub created_day: Date,
    /// SHA-256 of its token.
    pub token_hash: [u8; 32],
    /// Where it is.
    pub status: AppealStatus,
    /// The day it was decided.
    pub decided_day: Option<Date>,
    /// The maintainer's note.
    pub decision_note: Option<String>,
}

impl std::fmt::Debug for AppealRow {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AppealRow")
            .field("id", &self.id)
            .field("kind", &self.kind)
            .field("refusal_code", &self.refusal_code)
            .field("created_day", &self.created_day)
            .field("status", &self.status)
            .field("decided_day", &self.decided_day)
            .finish_non_exhaustive()
    }
}

/// What one purge removed.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PurgeCount {
    /// Decided and audited reports past their retention.
    pub reports: u64,
    /// Decided and audited appeals past their retention.
    pub appeals: u64,
    /// Unused allowances past their life.
    pub allowances: u64,
}

/// Which kind of decision a row holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DecisionKind {
    /// A report's.
    Report,
    /// An appeal's.
    Appeal,
}

/// The reports, appeals and allowances tables.
#[derive(Debug, Clone, Copy)]
pub struct Moderation<'a> {
    pool: &'a Pool,
}

fn report_from_row(row: &Row) -> Result<ReportRow, PrivateError> {
    let target: String = col(row, "target")?;
    let reason: String = col(row, "reason")?;
    let status: String = col(row, "status")?;
    Ok(ReportRow {
        id: col(row, "report_id")?,
        target: UserId::from_registry(&target)
            .map_err(|e| PrivateError::Corrupt(format!("report target: {e}")))?,
        reason: ReportReason::parse(&reason)
            .ok_or_else(|| PrivateError::Corrupt(format!("unknown report reason {reason:?}")))?,
        note: col(row, "note")?,
        created_day: col(row, "created_day")?,
        status: ReportStatus::parse(&status)
            .ok_or_else(|| PrivateError::Corrupt(format!("unknown report status {status:?}")))?,
        decided_day: col(row, "decided_day")?,
        decision_note: col(row, "decision_note")?,
    })
}

fn appeal_from_row(row: &Row) -> Result<AppealRow, PrivateError> {
    let kind: String = col(row, "kind")?;
    let status: String = col(row, "status")?;
    let hash: Vec<u8> = col(row, "token_hash")?;
    Ok(AppealRow {
        id: col(row, "appeal_id")?,
        kind: parse_field(&kind)
            .ok_or_else(|| PrivateError::Corrupt(format!("unknown appeal kind {kind:?}")))?,
        value: col(row, "value")?,
        refusal_code: col(row, "refusal_code")?,
        note: col(row, "note")?,
        created_day: col(row, "created_day")?,
        token_hash: hash
            .try_into()
            .map_err(|_| PrivateError::Corrupt("appeal token hash is not 32 bytes".into()))?,
        status: AppealStatus::parse(&status)
            .ok_or_else(|| PrivateError::Corrupt(format!("unknown appeal status {status:?}")))?,
        decided_day: col(row, "decided_day")?,
        decision_note: col(row, "decision_note")?,
    })
}

fn cutoff(today: Date, days: u32) -> Date {
    today
        .checked_sub(Duration::days(i64::from(days)))
        .unwrap_or(Date::MIN)
}

impl<'a> Moderation<'a> {
    pub(crate) fn new(pool: &'a Pool) -> Self {
        Moderation { pool }
    }

    /// Stores a new open report; returns its id.
    pub async fn insert_report(&self, r: &NewReport) -> Result<Uuid, PrivateError> {
        let id = Uuid::new_v4();
        let c = self.pool.get().await?;
        let st = c
            .prepare_cached(
                "INSERT INTO abuse_reports (report_id, target, reason, note, created_day) \
                 VALUES ($1, $2, $3, $4, $5)",
            )
            .await?;
        c.execute(
            &st,
            &[&id, &r.target.as_str(), &r.reason.as_str(), &r.note, &r.day],
        )
        .await?;
        Ok(id)
    }

    /// Stores a new open appeal (the token's hash only); returns its id.
    pub async fn insert_appeal(&self, a: &NewAppeal) -> Result<Uuid, PrivateError> {
        let id = Uuid::new_v4();
        let c = self.pool.get().await?;
        let st = c
            .prepare_cached(
                "INSERT INTO appeals (appeal_id, token_hash, kind, value, refusal_code, note, \
                 created_day) VALUES ($1, $2, $3, $4, $5, $6, $7)",
            )
            .await?;
        c.execute(
            &st,
            &[
                &id,
                &&a.token_hash[..],
                &field_as_str(a.kind),
                &a.value,
                &a.refusal_code,
                &a.note,
                &a.day,
            ],
        )
        .await?;
        Ok(id)
    }

    /// The appeal `id`, in any state.
    pub async fn appeal(&self, id: Uuid) -> Result<Option<AppealRow>, PrivateError> {
        let sql = format!("SELECT {APPEAL_COLUMNS} FROM appeals WHERE appeal_id = $1");
        let c = self.pool.get().await?;
        c.query_opt(sql.as_str(), &[&id])
            .await?
            .as_ref()
            .map(appeal_from_row)
            .transpose()
    }

    /// The report `id`, in any state.
    pub async fn report(&self, id: Uuid) -> Result<Option<ReportRow>, PrivateError> {
        let sql = format!("SELECT {REPORT_COLUMNS} FROM abuse_reports WHERE report_id = $1");
        let c = self.pool.get().await?;
        c.query_opt(sql.as_str(), &[&id])
            .await?
            .as_ref()
            .map(report_from_row)
            .transpose()
    }

    /// Reports, oldest first, all or only those in `status`.
    pub async fn list_reports(
        &self,
        status: Option<ReportStatus>,
    ) -> Result<Vec<ReportRow>, PrivateError> {
        let sql = format!(
            "SELECT {REPORT_COLUMNS} FROM abuse_reports \
             WHERE $1::text IS NULL OR status = $1 ORDER BY created_day, report_id"
        );
        let s = status.map(|s| s.as_str());
        let c = self.pool.get().await?;
        c.query(sql.as_str(), &[&s])
            .await?
            .iter()
            .map(report_from_row)
            .collect()
    }

    /// Appeals, oldest first, all or only those in `status`.
    pub async fn list_appeals(
        &self,
        status: Option<AppealStatus>,
    ) -> Result<Vec<AppealRow>, PrivateError> {
        let sql = format!(
            "SELECT {APPEAL_COLUMNS} FROM appeals \
             WHERE $1::text IS NULL OR status = $1 ORDER BY created_day, appeal_id"
        );
        let s = status.map(|s| s.as_str());
        let c = self.pool.get().await?;
        c.query(sql.as_str(), &[&s])
            .await?
            .iter()
            .map(appeal_from_row)
            .collect()
    }

    /// Decides the open report `id`. `Conflict` if no open report has that id (unknown, or
    /// decided already: a decision is final and audited once).
    pub async fn decide_report(
        &self,
        id: Uuid,
        s: ReportStatus,
        note: Option<&str>,
        day: Date,
    ) -> Result<(), PrivateError> {
        if s == ReportStatus::Open {
            return Err(PrivateError::Conflict("a decision cannot be open".into()));
        }
        let c = self.pool.get().await?;
        let st = c
            .prepare_cached(
                "UPDATE abuse_reports SET status = $2, decision_note = $3, decided_day = $4, \
                 audited = false WHERE report_id = $1 AND status = 'open'",
            )
            .await?;
        let n = c.execute(&st, &[&id, &s.as_str(), &note, &day]).await?;
        if n == 0 {
            return Err(PrivateError::Conflict(format!("report {id} is not open")));
        }
        Ok(())
    }

    /// Decides the open appeal `id`. `Upheld` also grants the allowance for the appealed value
    /// and its refusal code, in the same transaction. `Conflict` if no open appeal has that id.
    pub async fn decide_appeal(
        &self,
        id: Uuid,
        s: AppealStatus,
        note: Option<&str>,
        day: Date,
    ) -> Result<(), PrivateError> {
        if s == AppealStatus::Open {
            return Err(PrivateError::Conflict("a decision cannot be open".into()));
        }
        let mut c = self.pool.get().await?;
        let tx = c.transaction().await?;
        let st = tx
            .prepare_cached(
                "UPDATE appeals SET status = $2, decision_note = $3, decided_day = $4, \
                 audited = false WHERE appeal_id = $1 AND status = 'open' \
                 RETURNING kind, value, refusal_code",
            )
            .await?;
        let Some(row) = tx.query_opt(&st, &[&id, &s.as_str(), &note, &day]).await? else {
            return Err(PrivateError::Conflict(format!("appeal {id} is not open")));
        };
        if s == AppealStatus::Upheld {
            let kind: String = col(&row, "kind")?;
            let value: String = col(&row, "value")?;
            let code: String = col(&row, "refusal_code")?;
            let st = tx
                .prepare_cached(
                    "INSERT INTO name_allowances (kind, value_fold, refusal_code, granted_day) \
                     VALUES ($1, $2, $3, $4) ON CONFLICT (kind, value_fold) DO UPDATE \
                     SET refusal_code = EXCLUDED.refusal_code, granted_day = EXCLUDED.granted_day",
                )
                .await?;
            tx.execute(&st, &[&kind, &names::fold(&value), &code, &day])
                .await?;
        }
        tx.commit().await?;
        Ok(())
    }

    /// The refusal code an allowance for `(kind, value_fold)` overrides, if one is granted.
    pub async fn allowance(
        &self,
        kind: Field,
        value_fold: &str,
    ) -> Result<Option<String>, PrivateError> {
        let c = self.pool.get().await?;
        let st = c
            .prepare_cached(
                "SELECT refusal_code FROM name_allowances WHERE kind = $1 AND value_fold = $2",
            )
            .await?;
        c.query_opt(&st, &[&field_as_str(kind), &value_fold])
            .await?
            .map(|r| col(&r, "refusal_code"))
            .transpose()
    }

    /// Spends the allowance for `(kind, value_fold)`; true when this call removed it.
    pub async fn consume_allowance(
        &self,
        kind: Field,
        value_fold: &str,
    ) -> Result<bool, PrivateError> {
        let c = self.pool.get().await?;
        let st = c
            .prepare_cached(
                "DELETE FROM name_allowances WHERE kind = $1 AND value_fold = $2 RETURNING kind",
            )
            .await?;
        Ok(c.query_opt(&st, &[&field_as_str(kind), &value_fold])
            .await?
            .is_some())
    }

    /// Decided rows whose audit event has not been emitted yet.
    pub async fn unaudited(&self) -> Result<Vec<(DecisionKind, Uuid)>, PrivateError> {
        let c = self.pool.get().await?;
        let mut out = Vec::new();
        for row in c
            .query(
                "SELECT report_id FROM abuse_reports WHERE status <> 'open' AND NOT audited \
                 ORDER BY decided_day, report_id",
                &[],
            )
            .await?
        {
            out.push((DecisionKind::Report, col(&row, "report_id")?));
        }
        for row in c
            .query(
                "SELECT appeal_id FROM appeals WHERE status <> 'open' AND NOT audited \
                 ORDER BY decided_day, appeal_id",
                &[],
            )
            .await?
        {
            out.push((DecisionKind::Appeal, col(&row, "appeal_id")?));
        }
        Ok(out)
    }

    /// Records that the decision of row `id` was audited.
    pub async fn mark_audited(&self, kind: DecisionKind, id: Uuid) -> Result<(), PrivateError> {
        let sql = match kind {
            DecisionKind::Report => "UPDATE abuse_reports SET audited = true WHERE report_id = $1",
            DecisionKind::Appeal => "UPDATE appeals SET audited = true WHERE appeal_id = $1",
        };
        let c = self.pool.get().await?;
        c.execute(sql, &[&id]).await?;
        Ok(())
    }

    /// How many reports are not decided yet, and the day the oldest of them was filed, read in
    /// one statement so both come from one snapshot (FTR-029). Names no report, target or
    /// reporter.
    pub async fn open_reports_summary(&self) -> Result<OpenReports, PrivateError> {
        let c = self.pool.get().await?;
        let row = c
            .query_one(
                "SELECT count(*) AS n, min(created_day) AS oldest \
                 FROM abuse_reports WHERE status = 'open'",
                &[],
            )
            .await?;
        Ok(OpenReports {
            count: col(&row, "n")?,
            oldest_day: col(&row, "oldest")?,
        })
    }

    /// Reports not decided yet.
    pub async fn open_report_count(&self) -> Result<i64, PrivateError> {
        let c = self.pool.get().await?;
        let row = c
            .query_one(
                "SELECT count(*) AS n FROM abuse_reports WHERE status = 'open'",
                &[],
            )
            .await?;
        col(&row, "n")
    }

    /// Deletes decided and audited reports and appeals whose decision is older than their
    /// retention, and allowances older than theirs. Undecided and unaudited rows stay.
    pub async fn purge_decided(
        &self,
        today: Date,
        report_days: u32,
        appeal_days: u32,
        allowance_days: u32,
    ) -> Result<PurgeCount, PrivateError> {
        let c = self.pool.get().await?;
        let reports = c
            .execute(
                "DELETE FROM abuse_reports WHERE status <> 'open' AND audited \
                 AND decided_day < $1",
                &[&cutoff(today, report_days)],
            )
            .await?;
        let appeals = c
            .execute(
                "DELETE FROM appeals WHERE status <> 'open' AND audited AND decided_day < $1",
                &[&cutoff(today, appeal_days)],
            )
            .await?;
        let allowances = c
            .execute(
                "DELETE FROM name_allowances WHERE granted_day < $1",
                &[&cutoff(today, allowance_days)],
            )
            .await?;
        Ok(PurgeCount {
            reports,
            appeals,
            allowances,
        })
    }
}
