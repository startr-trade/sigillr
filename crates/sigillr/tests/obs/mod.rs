//! The observability check (FTR-007): the shipped dashboards and alert rules, proven against a
//! running instance on a local one-container Grafana stack or on a given Grafana.
#![allow(dead_code, unused_imports)]

pub mod promql;
pub mod selectors;

pub use promql::{ExtractError, PromRefs, promql_refs};
pub use selectors::{logql_selectors, traceql_attributes};
