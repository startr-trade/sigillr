//! Abuse handling (FEAT-048): impersonation reports, appeals against a refused user_id or
//! pseudonym, the allowance an upheld appeal grants, and the jobs that purge and audit them.
//!
//! Nothing here is about the reporter or the appellant: no address, certificate or time of day
//! is taken or kept, only the day. A refused value is never logged or put in a URL.

use std::sync::Arc;

use data_encoding::HEXLOWER;
use sigillr_index::{Index, IndexError};
use sigillr_model::id::sha256;
use sigillr_model::names::{self, Field, Reason};
use sigillr_model::{Actor, AuditEvent, Clock, Subject, UserId};
pub use sigillr_private::{
    AppealRow, AppealStatus, PurgeCount, ReportReason, ReportRow, ReportStatus,
};
use sigillr_private::{DecisionKind, NewAppeal, NewReport, PrivateError, PrivateStore};
use sigillr_telemetry::Metrics;
use subtle::ConstantTimeEq;
use time::{Date, OffsetDateTime, UtcOffset};
pub use uuid::Uuid;

use crate::AccountDeps;
use crate::jobs::{Job, JobError};

/// The longest report or appeal note, in characters.
pub const NOTE_MAX_CHARS: usize = 500;
/// The longest appealed value, in bytes.
pub const VALUE_MAX_BYTES: usize = 128;
/// The purge job's name.
pub const PURGE_JOB: &str = "moderation-purge";
/// The audit job's name.
pub const AUDIT_JOB: &str = "moderation-audit";

/// How long decided reports and appeals, and unused allowances, are kept.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModerationConfig {
    /// Days a decided report is kept (`SIGILLR_REPORT_RETENTION_DAYS`, 90).
    pub report_retention_days: u32,
    /// Days a decided appeal is kept (`SIGILLR_APPEAL_RETENTION_DAYS`, 30).
    pub appeal_retention_days: u32,
    /// Days an unused allowance is kept (`SIGILLR_ALLOWANCE_DAYS`, 30).
    pub allowance_days: u32,
}

impl Default for ModerationConfig {
    fn default() -> Self {
        ModerationConfig {
            report_retention_days: 90,
            appeal_retention_days: 30,
            allowance_days: 30,
        }
    }
}

/// What the moderation rules need: no registry, so the CLI can build one over the index alone.
#[derive(Clone)]
pub struct ModerationDeps {
    /// The private store.
    pub private: PrivateStore,
    /// The index, to tell registered user_ids.
    pub index: Index,
    /// The clock; only its day is used.
    pub clock: Arc<dyn Clock>,
    /// The recorders.
    pub metrics: Metrics,
    /// The retention settings.
    pub cfg: ModerationConfig,
}

impl From<&AccountDeps> for ModerationDeps {
    fn from(d: &AccountDeps) -> Self {
        ModerationDeps {
            private: d.private.clone(),
            index: d.index.clone(),
            clock: Arc::clone(&d.clock),
            metrics: d.metrics.clone(),
            cfg: d.cfg.moderation.clone(),
        }
    }
}

/// A maintainer's decision on a report.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReportOutcome {
    /// Nothing to act on.
    Dismissed,
    /// The report is right.
    Upheld,
}

/// A maintainer's decision on an appeal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AppealOutcome {
    /// The value may be registered once.
    Upheld,
    /// The refusal stands.
    Rejected,
}

/// Why a moderation request was refused.
#[derive(Debug, thiserror::Error)]
pub enum ModerationError {
    /// No such registered user_id, report or appeal (or the appeal token does not match).
    #[error("not found")]
    NotFound,
    /// The note is too long or carries contact details.
    #[error("the note is too long or carries contact details")]
    NoteRejected,
    /// The value is not refused by the rules now, so there is nothing to appeal.
    #[error("the value is not refused")]
    NotRefused,
    /// The refusal cannot be appealed, for `reason`.
    #[error("this refusal cannot be appealed: {}", .0.code())]
    NotAppealable(NotAppealable),
    /// The appealed value is longer than [`VALUE_MAX_BYTES`].
    #[error("the value is too long")]
    TooLong,
    /// The decision was already taken (a decision is final).
    #[error("already decided")]
    Decided,
    /// No random bytes for the appeal token.
    #[error("no randomness for the appeal token")]
    Random,
    /// The private store failed.
    #[error(transparent)]
    Private(PrivateError),
    /// The index failed.
    #[error(transparent)]
    Index(IndexError),
}

impl From<PrivateError> for ModerationError {
    fn from(e: PrivateError) -> Self {
        ModerationError::Private(e)
    }
}

impl From<IndexError> for ModerationError {
    fn from(e: IndexError) -> Self {
        ModerationError::Index(e)
    }
}

/// Why an appeal cannot be filed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotAppealable {
    /// Hidden characters or the user_id grammar: no appeal overrides them.
    RuleNeverOverridden,
    /// More than one rule refuses the value; an upheld appeal overrides one rule only, so the
    /// value could never be registered (the person's decision, 2026-11-30).
    RefusedBySeveralRules,
    /// The user_id belongs to an identity: a user_id is never reused.
    UserIdNeverReused,
}

impl NotAppealable {
    /// The stable reason code.
    pub fn code(self) -> &'static str {
        match self {
            NotAppealable::RuleNeverOverridden => "rule_never_overridden",
            NotAppealable::RefusedBySeveralRules => "refused_by_several_rules",
            NotAppealable::UserIdNeverReused => "user_id_never_reused",
        }
    }
}

/// What the holder of an appeal's token may read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppealView {
    /// Where the appeal is.
    pub status: AppealStatus,
    /// The maintainer's note, once decided.
    pub decision_note: Option<String>,
}

/// A report or appeal id as written in a path or a command line; `None` if it is not a UUID.
pub fn parse_id(s: &str) -> Option<Uuid> {
    Uuid::parse_str(s.trim()).ok()
}

fn today(d: &ModerationDeps) -> Date {
    d.clock.now().to_offset(UtcOffset::UTC).date()
}

/// `None` for an empty note; `NoteRejected` if it is too long or names an email address or a
/// phone number.
fn screened_note(note: Option<&str>) -> Result<Option<String>, ModerationError> {
    let Some(n) = note.map(str::trim).filter(|n| !n.is_empty()) else {
        return Ok(None);
    };
    if n.chars().count() > NOTE_MAX_CHARS || names::screen_text(n).is_err() {
        return Err(ModerationError::NoteRejected);
    }
    Ok(Some(n.to_owned()))
}

async fn registered(d: &ModerationDeps, value: &str) -> Result<bool, ModerationError> {
    let Ok(id) = UserId::from_registry(&value.trim().to_lowercase()) else {
        return Ok(false);
    };
    Ok(d.index.identity(&id).await?.0.is_some())
}

/// Files an impersonation report against the registered `target`.
pub async fn file_report(
    d: &ModerationDeps,
    target: &str,
    reason: ReportReason,
    note: Option<&str>,
) -> Result<Uuid, ModerationError> {
    let id = UserId::from_registry(&target.trim().to_lowercase())
        .map_err(|_| ModerationError::NotFound)?;
    if d.index.identity(&id).await?.0.is_none() {
        return Err(ModerationError::NotFound);
    }
    let note = screened_note(note)?;
    let rid = d
        .private
        .moderation()
        .insert_report(&NewReport {
            target: id,
            reason,
            note,
            day: today(d),
        })
        .await?;
    d.metrics.report_filed();
    Ok(rid)
}

/// The refusal the rules give `value` now, if any.
fn refusal(kind: Field, value: &str) -> Option<Reason> {
    match kind {
        Field::UserId => names::check_user_id(value).err(),
        Field::Pseudonym => names::check_pseudonym(value).err(),
    }
    .map(|r| r.reason)
}

/// Files an appeal against the refusal of `value`; returns its id and the token that reads its
/// status, shown once (only the token's SHA-256 is kept).
pub async fn file_appeal(
    d: &ModerationDeps,
    kind: Field,
    value: &str,
    note: Option<&str>,
) -> Result<(Uuid, String), ModerationError> {
    if value.len() > VALUE_MAX_BYTES {
        return Err(ModerationError::TooLong);
    }
    let note = screened_note(note)?;
    let Some(reason) = refusal(kind, value) else {
        return Err(ModerationError::NotRefused);
    };
    if !reason.is_allowable() {
        return Err(ModerationError::NotAppealable(
            NotAppealable::RuleNeverOverridden,
        ));
    }
    // An allowance overrides one rule; a value another rule also refuses could never register.
    let still_refused = match kind {
        Field::UserId => names::check_user_id_allowing(value, &reason).is_err(),
        Field::Pseudonym => names::check_pseudonym_allowing(value, &reason).is_err(),
    };
    if still_refused {
        return Err(ModerationError::NotAppealable(
            NotAppealable::RefusedBySeveralRules,
        ));
    }
    if kind == Field::UserId && registered(d, value).await? {
        return Err(ModerationError::NotAppealable(
            NotAppealable::UserIdNeverReused,
        ));
    }
    let mut secret = [0u8; 32];
    getrandom::getrandom(&mut secret).map_err(|e| {
        tracing::error!(error = %e, "no randomness: appeal refused");
        ModerationError::Random
    })?;
    let token = HEXLOWER.encode(&secret);
    let id = d
        .private
        .moderation()
        .insert_appeal(&NewAppeal {
            kind,
            value: value.to_owned(),
            refusal_code: reason.code().to_owned(),
            note,
            token_hash: sha256(token.as_bytes()),
            day: today(d),
        })
        .await?;
    d.metrics.appeal_filed();
    Ok((id, token))
}

/// The status of appeal `id` for the holder of its `token`. `NotFound` for an unknown or purged
/// appeal and for a wrong token alike; the hashes are compared in constant time.
pub async fn appeal_status(
    d: &ModerationDeps,
    id: Uuid,
    token: &str,
) -> Result<AppealView, ModerationError> {
    let Some(a) = d.private.moderation().appeal(id).await? else {
        return Err(ModerationError::NotFound);
    };
    let given = sha256(token.trim().as_bytes());
    if !bool::from(given.ct_eq(&a.token_hash)) {
        return Err(ModerationError::NotFound);
    }
    Ok(AppealView {
        status: a.status,
        decision_note: a.decision_note,
    })
}

/// Records a maintainer's decision on report `id`. The audit event is the `moderation-audit`
/// job's, never the caller's.
pub async fn resolve_report(
    d: &ModerationDeps,
    id: Uuid,
    outcome: ReportOutcome,
    note: Option<&str>,
) -> Result<(), ModerationError> {
    let m = d.private.moderation();
    let Some(r) = m.report(id).await? else {
        return Err(ModerationError::NotFound);
    };
    if r.status != ReportStatus::Open {
        return Err(ModerationError::Decided);
    }
    let s = match outcome {
        ReportOutcome::Dismissed => ReportStatus::Dismissed,
        ReportOutcome::Upheld => ReportStatus::Upheld,
    };
    m.decide_report(id, s, note, today(d)).await?;
    Ok(())
}

/// Records a maintainer's decision on appeal `id`; `Upheld` grants the allowance with it. The
/// audit event is the `moderation-audit` job's, never the caller's.
pub async fn resolve_appeal(
    d: &ModerationDeps,
    id: Uuid,
    outcome: AppealOutcome,
    note: Option<&str>,
) -> Result<(), ModerationError> {
    let m = d.private.moderation();
    let Some(a) = m.appeal(id).await? else {
        return Err(ModerationError::NotFound);
    };
    if a.status != AppealStatus::Open {
        return Err(ModerationError::Decided);
    }
    let s = match outcome {
        AppealOutcome::Upheld => AppealStatus::Upheld,
        AppealOutcome::Rejected => AppealStatus::Rejected,
    };
    m.decide_appeal(id, s, note, today(d)).await?;
    Ok(())
}

/// Whether an upheld appeal allows `value` despite the rule that `refused` it.
pub async fn allowed_name(
    d: &ModerationDeps,
    kind: Field,
    value: &str,
    refused: &Reason,
) -> Result<bool, ModerationError> {
    let code = d
        .private
        .moderation()
        .allowance(kind, &names::fold(value))
        .await?;
    Ok(code.as_deref() == Some(refused.code()))
}

/// Spends the allowance for `value`, after the registration it allowed was committed.
pub async fn consume_allowance(
    d: &ModerationDeps,
    kind: Field,
    value: &str,
) -> Result<bool, ModerationError> {
    Ok(d.private
        .moderation()
        .consume_allowance(kind, &names::fold(value))
        .await?)
}

/// One purge: decided and audited reports and appeals past their retention, and unused
/// allowances past theirs.
pub async fn purge(d: &ModerationDeps) -> Result<PurgeCount, ModerationError> {
    let c = &d.cfg;
    Ok(d.private
        .moderation()
        .purge_decided(
            today(d),
            c.report_retention_days,
            c.appeal_retention_days,
            c.allowance_days,
        )
        .await?)
}

/// The scheduler job `moderation-purge`, every `every`.
pub fn purge_job(d: Arc<ModerationDeps>, every: std::time::Duration) -> Job {
    Job {
        name: PURGE_JOB,
        every,
        run: Arc::new(move || {
            let d = Arc::clone(&d);
            Box::pin(async move {
                purge(&d)
                    .await
                    .map(|_| ())
                    .map_err(|e| JobError::Failed(e.to_string()))
            })
        }),
    }
}

/// Seconds from the start (00:00 UTC) of `created` to `now`; 0 if `created` is in the future.
/// The store keeps the day a report was filed, never the time, so the age is overstated by up to
/// a day and never understated (FTR-029).
pub fn report_age_seconds(now: OffsetDateTime, created: Date) -> u64 {
    let start = created.midnight().assume_utc();
    u64::try_from((now - start).whole_seconds()).unwrap_or(0)
}

/// Emits the audit event of every decision not yet audited, then marks it; at least once (a
/// crash between the two emits it again). Sets the open-report gauge and the gauge of the
/// oldest open report's age from one read. Returns the events emitted.
pub async fn audit_decisions(d: &AccountDeps) -> Result<usize, ModerationError> {
    let m = d.private.moderation();
    let pending = m.unaudited().await?;
    for (kind, id) in &pending {
        let (event, label) = match kind {
            DecisionKind::Report => ("moderation.report_resolved", "report"),
            DecisionKind::Appeal => ("moderation.appeal_resolved", "appeal"),
        };
        d.audit.emit(AuditEvent {
            kind: event,
            at: d.clock.now(),
            actor: Actor::Operator,
            subjects: vec![Subject::Other(label, id.to_string())],
            correlation_id: None,
        });
        m.mark_audited(*kind, *id).await?;
    }
    let open = m.open_reports_summary().await?;
    d.metrics
        .reports_open(u64::try_from(open.count).unwrap_or(0));
    d.metrics.reports_oldest_open_age(
        open.oldest_day
            .map_or(0, |day| report_age_seconds(d.clock.now(), day)),
    );
    Ok(pending.len())
}

/// The scheduler job `moderation-audit`, every `every`.
pub fn audit_job(d: Arc<AccountDeps>, every: std::time::Duration) -> Job {
    Job {
        name: AUDIT_JOB,
        every,
        run: Arc::new(move || {
            let d = Arc::clone(&d);
            Box::pin(async move {
                audit_decisions(&d)
                    .await
                    .map(|_| ())
                    .map_err(|e| JobError::Failed(e.to_string()))
            })
        }),
    }
}

#[cfg(test)]
mod age_tests {
    use super::report_age_seconds;
    use time::macros::{date, datetime};

    /// FTR-029 R-1: the age counts from the start of the day the report was filed.
    #[test]
    fn report_age_seconds_counts_from_the_start_of_the_day() {
        let day = 86_400;
        // Now 03:00 on day D+4, filed on D: four days and three hours.
        assert_eq!(
            report_age_seconds(datetime!(2026-06-05 03:00 UTC), date!(2026 - 06 - 01)),
            4 * day + 3 * 3600
        );
        // Filed today: the seconds since midnight.
        assert_eq!(
            report_age_seconds(datetime!(2026-06-05 00:00:42 UTC), date!(2026 - 06 - 05)),
            42
        );
        // A future day gives 0.
        assert_eq!(
            report_age_seconds(datetime!(2026-06-05 12:00 UTC), date!(2026 - 06 - 06)),
            0
        );
    }
}
