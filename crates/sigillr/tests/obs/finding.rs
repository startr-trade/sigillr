//! The findings of the observability check (FTR-007): what failed, what is a known gap, and what
//! is only worth a note, each naming the panel, rule or scenario step and the metric.

use std::fmt;

/// How much a finding weighs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    /// The check fails.
    Fail,
    /// A known gap (`kind: missing` in `known-gaps.yaml`): the check passes, the release gate
    /// is refused.
    Gap,
    /// Worth knowing, never a failure.
    Note,
}

impl Level {
    /// The line prefix, padded to four characters.
    pub fn tag(self) -> &'static str {
        match self {
            Level::Fail => "FAIL",
            Level::Gap => "GAP ",
            Level::Note => "NOTE",
        }
    }
}

/// What a finding is about.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Subject {
    /// A dashboard panel.
    Panel {
        dashboard_uid: String,
        panel_id: u64,
        title: String,
    },
    /// An alert rule.
    Rule { group: String, alert: String },
    /// The scripted traffic, or the check's own setup.
    Scenario,
}

impl fmt::Display for Subject {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Subject::Panel {
                dashboard_uid,
                panel_id,
                title,
            } => write!(f, "panel {dashboard_uid}#{panel_id} \"{title}\""),
            Subject::Rule { group, alert } => write!(f, "rule {group}/{alert}"),
            Subject::Scenario => f.write_str("scenario"),
        }
    }
}

/// One finding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    /// How much it weighs.
    pub level: Level,
    /// What it is about.
    pub subject: Subject,
    /// The metric (or selector, or attribute) it names, if any.
    pub metric: Option<String>,
    /// What was found, as the report line says it.
    pub what: String,
}

impl Finding {
    /// A `Fail` about `subject`.
    pub fn fail(subject: Subject, metric: Option<&str>, what: impl Into<String>) -> Finding {
        Finding {
            level: Level::Fail,
            subject,
            metric: metric.map(str::to_owned),
            what: what.into(),
        }
    }
}

impl fmt::Display for Finding {
    /// `FAIL panel sigillr-service-health#6 "Title": what`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {}: {}", self.level.tag(), self.subject, self.what)
    }
}
