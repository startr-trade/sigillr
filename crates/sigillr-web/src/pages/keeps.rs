//! `GET /keeps` on both hosts: what this instance keeps, as facts from the running
//! configuration (FTR-037). The page itself is added with its tests.

use std::time::Duration;

use url::Url;

/// The figures the keeps page states, taken from the loaded configuration. Immutable, held in an
/// `Arc` in both host states.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeepsInfo {
    /// `SIGILLR_AUDIT_RETENTION`.
    pub audit_retention: Duration,
    /// `SIGILLR_REPORT_RETENTION_DAYS`.
    pub report_days: u32,
    /// `SIGILLR_APPEAL_RETENTION_DAYS`.
    pub appeal_days: u32,
    /// `SIGILLR_ALLOWANCE_DAYS`.
    pub allowance_days: u32,
    /// `SIGILLR_PRIVATE_KEEP_ENDED_GRANTS`.
    pub ended_grants: Duration,
    /// `SIGILLR_OPERATOR_NAME`.
    pub operator_name: Option<String>,
    /// `SIGILLR_OPERATOR_PRIVACY_URL`.
    pub privacy_url: Option<Url>,
}

impl Default for KeepsInfo {
    /// The settings' defaults, for tests.
    fn default() -> Self {
        KeepsInfo {
            audit_retention: Duration::from_secs(2557 * 86_400),
            report_days: 90,
            appeal_days: 30,
            allowance_days: 30,
            ended_grants: Duration::from_secs(30 * 86_400),
            operator_name: None,
            privacy_url: None,
        }
    }
}
