//! The observability check (FTR-007): the shipped dashboards and alert rules, proven against a
//! running instance on a local one-container Grafana stack or on a given Grafana.
#![allow(dead_code, unused_imports)]

pub mod check;
pub mod dashboards;
pub mod finding;
pub mod grafana;
pub mod known_gaps;
pub mod lgtm;
pub mod not_driven;
pub mod promql;
pub mod rules;
pub mod scenario;
pub mod selectors;

pub use check::{CheckInput, Report, check, check_given, check_local};
pub use dashboards::{DsKind, PanelQuery, dashboard_queries, load_repo_dashboards};
pub use finding::{Finding, Level, Subject};
pub use grafana::{
    Auth, Datasource, DsQuery, Grafana, GrafanaError, GrafanaTarget, QueryResult, Secret,
    target_from_env,
};
pub use known_gaps::{Gap, GapKind, load_known_gaps};
pub use lgtm::{IMAGE, Lgtm};
pub use promql::{ExtractError, PromRefs, promql_refs};
pub use rules::{AlertRule, load_rules};
pub use scenario::{DRIVEN, Driven, Gauge};
pub use selectors::{logql_selectors, traceql_attributes};
