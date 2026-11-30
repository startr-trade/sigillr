//! `sigillr moderation …` (FEAT-048): the maintainers' view of impersonation reports and
//! name-refusal appeals, and their decisions.
//!
//! Run on the host with the service's settings: it opens the private store and the index,
//! never the registry. A decision is recorded here; the running service's `moderation-audit`
//! job emits its audit event within its interval (the audit spool belongs to the service).

use std::process::ExitCode;
use std::sync::Arc;

use sigillr_account::moderation::{
    self, AppealOutcome, AppealRow, AppealStatus, ModerationConfig, ModerationDeps,
    ModerationError, ReportOutcome, ReportRow, ReportStatus,
};
use sigillr_index::{Index, IndexConfig};
use sigillr_model::SystemClock;
use sigillr_private::{PrivateConfig, PrivateStore, field_as_str};
use sigillr_telemetry::Metrics;

use crate::cli::EXIT_CONFIG;
use crate::config::Database;

/// The `moderation` subcommands.
#[derive(clap::Subcommand)]
pub enum ModerationCommand {
    /// Impersonation reports.
    Reports {
        #[command(subcommand)]
        command: ReportsCommand,
    },
    /// Appeals against a refused user_id or pseudonym.
    Appeals {
        #[command(subcommand)]
        command: AppealsCommand,
    },
}

/// `sigillr moderation reports …`.
#[derive(clap::Subcommand)]
pub enum ReportsCommand {
    /// List reports, oldest first: id, day, status, target, reason.
    List {
        /// Only reports in this status.
        #[arg(long, value_parser = ["open", "dismissed", "upheld"])]
        status: Option<String>,
    },
    /// Show one report with its note.
    Show {
        /// The report's id.
        id: String,
    },
    /// Decide an open report.
    Resolve {
        /// The report's id.
        id: String,
        /// The decision.
        #[arg(long, value_parser = ["dismissed", "upheld"])]
        outcome: String,
        /// The decision's note.
        #[arg(long)]
        note: Option<String>,
    },
}

/// `sigillr moderation appeals …`.
#[derive(clap::Subcommand)]
pub enum AppealsCommand {
    /// List appeals, oldest first: id, day, status, kind, refusal code.
    List {
        /// Only appeals in this status.
        #[arg(long, value_parser = ["open", "upheld", "rejected"])]
        status: Option<String>,
    },
    /// Show one appeal with the refused value and its note.
    Show {
        /// The appeal's id.
        id: String,
    },
    /// Decide an open appeal. `upheld` lets the person register the value once; it then stays
    /// in the public registry permanently, so it asks for `--yes`.
    Resolve {
        /// The appeal's id.
        id: String,
        /// The decision.
        #[arg(long, value_parser = ["upheld", "rejected"])]
        outcome: String,
        /// The decision's note, shown to the appellant.
        #[arg(long)]
        note: Option<String>,
        /// Confirm an `upheld` decision.
        #[arg(long)]
        yes: bool,
    },
}

/// What a run prints, or why it failed.
enum Failure {
    /// Exit 1 with this message.
    Refused(String),
    /// Exit 1: a store failed.
    Store(String),
}

impl From<ModerationError> for Failure {
    fn from(e: ModerationError) -> Self {
        match e {
            ModerationError::Private(_) | ModerationError::Index(_) | ModerationError::Random => {
                Failure::Store(e.to_string())
            }
            other => Failure::Refused(other.to_string()),
        }
    }
}

impl From<sigillr_private::PrivateError> for Failure {
    fn from(e: sigillr_private::PrivateError) -> Self {
        Failure::Store(e.to_string())
    }
}

/// The warning `appeals resolve --outcome upheld` prints.
pub const UPHOLD_WARNING: &str = "Upholding lets the person register this value once. Once registered, it is published in the public registry permanently (history is never rewritten).";

fn report_line(r: &ReportRow) -> String {
    format!(
        "{}  {}  {}  {}  {}",
        r.id,
        r.created_day,
        r.status.as_str(),
        r.target,
        r.reason.as_str()
    )
}

fn appeal_line(a: &AppealRow) -> String {
    format!(
        "{}  {}  {}  {}  {}",
        a.id,
        a.created_day,
        a.status.as_str(),
        field_as_str(a.kind),
        a.refusal_code
    )
}

fn decided(day: Option<time::Date>, note: Option<&str>) -> String {
    match day {
        Some(d) => format!("decided: {d}\ndecision note: {}\n", note.unwrap_or("-")),
        None => String::new(),
    }
}

fn id(s: &str) -> Result<moderation::Uuid, Failure> {
    moderation::parse_id(s).ok_or_else(|| Failure::Refused(format!("{s:?} is not an id")))
}

async fn reports(d: &ModerationDeps, cmd: ReportsCommand) -> Result<String, Failure> {
    let m = d.private.moderation();
    match cmd {
        ReportsCommand::List { status } => {
            let status = status.as_deref().and_then(ReportStatus::parse);
            let rows = m.list_reports(status).await?;
            Ok(rows.iter().map(report_line).collect::<Vec<_>>().join("\n"))
        }
        ReportsCommand::Show { id: s } => {
            let r = m
                .report(id(&s)?)
                .await?
                .ok_or_else(|| Failure::Refused(format!("no report {s}")))?;
            Ok(format!(
                "report: {}\ntarget: {}\nreason: {}\nfiled: {}\nstatus: {}\nnote: {}\n{}",
                r.id,
                r.target,
                r.reason.as_str(),
                r.created_day,
                r.status.as_str(),
                r.note.as_deref().unwrap_or("-"),
                decided(r.decided_day, r.decision_note.as_deref())
            )
            .trim_end()
            .to_owned())
        }
        ReportsCommand::Resolve {
            id: s,
            outcome,
            note,
        } => {
            let outcome = match outcome.as_str() {
                "upheld" => ReportOutcome::Upheld,
                _ => ReportOutcome::Dismissed,
            };
            moderation::resolve_report(d, id(&s)?, outcome, note.as_deref()).await?;
            Ok(format!(
                "report {s} resolved; the service audits the decision within a minute"
            ))
        }
    }
}

async fn appeals(d: &ModerationDeps, cmd: AppealsCommand) -> Result<String, Failure> {
    let m = d.private.moderation();
    match cmd {
        AppealsCommand::List { status } => {
            let status = status.as_deref().and_then(AppealStatus::parse);
            let rows = m.list_appeals(status).await?;
            Ok(rows.iter().map(appeal_line).collect::<Vec<_>>().join("\n"))
        }
        AppealsCommand::Show { id: s } => {
            let a = m
                .appeal(id(&s)?)
                .await?
                .ok_or_else(|| Failure::Refused(format!("no appeal {s}")))?;
            Ok(format!(
                "appeal: {}\nkind: {}\nvalue: {}\nrefused as: {}\nfiled: {}\nstatus: {}\nnote: {}\n{}",
                a.id,
                field_as_str(a.kind),
                a.value,
                a.refusal_code,
                a.created_day,
                a.status.as_str(),
                a.note.as_deref().unwrap_or("-"),
                decided(a.decided_day, a.decision_note.as_deref())
            )
            .trim_end()
            .to_owned())
        }
        AppealsCommand::Resolve {
            id: s,
            outcome,
            note,
            yes,
        } => {
            let outcome = match outcome.as_str() {
                "upheld" => AppealOutcome::Upheld,
                _ => AppealOutcome::Rejected,
            };
            if outcome == AppealOutcome::Upheld && !yes {
                return Err(Failure::Refused(format!(
                    "{UPHOLD_WARNING}\nNothing was changed; run again with --yes to uphold."
                )));
            }
            moderation::resolve_appeal(d, id(&s)?, outcome, note.as_deref()).await?;
            Ok(format!(
                "appeal {s} resolved; the service audits the decision within a minute"
            ))
        }
    }
}

/// Runs a `moderation` subcommand. Exit 78 for a bad setting, 1 for a refusal or a store error.
pub fn run(cmd: ModerationCommand) -> ExitCode {
    let dbs = crate::config::database_from_env(Database::Private)
        .and_then(|p| crate::config::database_from_env(Database::Index).map(|i| (p, i)));
    let ((private_url, private_tls), (index_url, index_tls)) = match dbs {
        Ok(v) => v,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(EXIT_CONFIG);
        }
    };
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(r) => r,
        Err(e) => {
            eprintln!("cannot start the async runtime: {e}");
            return ExitCode::FAILURE;
        }
    };
    let result = runtime.block_on(async {
        let private = PrivateStore::connect(PrivateConfig::new(private_url, private_tls))
            .await
            .map_err(|e| Failure::Store(e.to_string()))?;
        let index = Index::connect(IndexConfig::new(index_url, index_tls))
            .await
            .map_err(|e| Failure::Store(e.to_string()))?;
        let d = ModerationDeps {
            private,
            index,
            clock: Arc::new(SystemClock),
            metrics: Metrics::noop(),
            cfg: ModerationConfig::default(),
        };
        match cmd {
            ModerationCommand::Reports { command } => reports(&d, command).await,
            ModerationCommand::Appeals { command } => appeals(&d, command).await,
        }
    });
    match result {
        Ok(text) => {
            if !text.is_empty() {
                println!("{text}");
            }
            ExitCode::SUCCESS
        }
        Err(Failure::Refused(m)) => {
            eprintln!("{m}");
            ExitCode::FAILURE
        }
        Err(Failure::Store(m)) => {
            eprintln!("store error: {m}");
            ExitCode::FAILURE
        }
    }
}
