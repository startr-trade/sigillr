//! sigillr: a public identity registry with nothing personal behind it.
//!
//! The binary is a thin `main.rs` that calls [`cli::run`]; the modules live in this
//! library so that tests can reach them.

pub mod cli;
pub mod cmd;
pub mod config;
pub mod contract;
pub mod domain_check;
pub mod git;
#[cfg(test)]
mod guide_commands;
pub mod instance;
pub mod mirror;
pub mod oidc_cmd;
mod readiness;
pub mod registry_client;
pub mod serve;
pub mod service;
pub mod start_progress;
pub mod sync;
