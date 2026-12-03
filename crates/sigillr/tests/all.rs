//! The crate's one integration-test program (MNT-005): every file under `tests/all/` is a module
//! here, so a full test run builds and links this crate's tests once. Each file is also a test
//! program of its own, declared in `Cargo.toml` with `test = false`, and built only when named:
//! `cargo test -p sigillr --test <file>`. One file's tests in this program:
//! `cargo test -p sigillr --test all <file>::`. A new test file goes under `tests/all/`, with
//! its module lines here and a `[[test]]` entry.

// Each file declares its own helper modules, as it must to build alone, so the same helper
// file is a module more than once in this program.
#![allow(clippy::duplicate_mod)]

#[path = "all/abuse.rs"]
mod abuse;

#[path = "all/audit_gate.rs"]
mod audit_gate;

#[path = "all/authorisations.rs"]
mod authorisations;

#[path = "all/backchannel_logout.rs"]
mod backchannel_logout;

#[path = "all/ca_hold.rs"]
mod ca_hold;

#[path = "all/ca_revocation.rs"]
mod ca_revocation;

#[path = "all/cli.rs"]
mod cli;

#[path = "all/config.rs"]
mod config;

#[path = "all/db_tls.rs"]
mod db_tls;

#[path = "all/directory.rs"]
mod directory;

#[path = "all/disable.rs"]
mod disable;

#[path = "all/domain_check.rs"]
mod domain_check;

#[path = "all/git_parse.rs"]
mod git_parse;

#[path = "all/git_revocation_codes.rs"]
mod git_revocation_codes;

#[path = "all/git_verify.rs"]
mod git_verify;

#[path = "all/healthcheck.rs"]
mod healthcheck;

#[path = "all/instance.rs"]
mod instance;

#[path = "all/key_revocation.rs"]
mod key_revocation;

#[path = "all/keys.rs"]
mod keys;

#[path = "all/lifecycle.rs"]
mod lifecycle;

#[path = "all/login.rs"]
mod login;

#[path = "all/lookup_served.rs"]
mod lookup_served;

#[path = "all/migrate_clone.rs"]
mod migrate_clone;

#[path = "all/mirror.rs"]
mod mirror;

#[path = "all/moderation_cli.rs"]
mod moderation_cli;

#[path = "all/nip05.rs"]
mod nip05;

#[path = "all/observability.rs"]
mod observability;

#[path = "all/oidc_binding.rs"]
mod oidc_binding;

#[path = "all/oidc_clients.rs"]
mod oidc_clients;

#[path = "all/oidc_discovery.rs"]
mod oidc_discovery;

#[path = "all/oidc_end_session.rs"]
mod oidc_end_session;

#[path = "all/oidc_flow.rs"]
mod oidc_flow;

#[path = "all/oidc_par.rs"]
mod oidc_par;

#[path = "all/oidc_refresh.rs"]
mod oidc_refresh;

#[path = "all/openapi_contract.rs"]
mod openapi_contract;

#[path = "all/orgs.rs"]
mod orgs;

#[path = "all/passkey.rs"]
mod passkey;

#[path = "all/permanence.rs"]
mod permanence;

#[path = "all/profile.rs"]
mod profile;

#[path = "all/provisional.rs"]
mod provisional;

#[path = "all/public_cas.rs"]
mod public_cas;

#[path = "all/recovery.rs"]
mod recovery;

#[path = "all/registration.rs"]
mod registration;

#[path = "all/registry.rs"]
mod registry;

#[path = "all/renewal.rs"]
mod renewal;

#[path = "all/request_metrics.rs"]
mod request_metrics;

#[path = "all/rollback.rs"]
mod rollback;

#[path = "all/second_factor.rs"]
mod second_factor;

#[path = "all/second_factor_renewal.rs"]
mod second_factor_renewal;

#[path = "all/sigstore_local.rs"]
mod sigstore_local;

#[path = "all/sync.rs"]
mod sync;

#[path = "all/telemetry_start.rs"]
mod telemetry_start;

#[path = "all/token_endpoints.rs"]
mod token_endpoints;

#[path = "all/transit_sealer.rs"]
mod transit_sealer;

#[path = "all/walkthrough_signup.rs"]
mod walkthrough_signup;
