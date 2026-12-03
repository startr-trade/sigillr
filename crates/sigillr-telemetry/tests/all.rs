//! The crate's one integration-test program (MNT-005): every file under `tests/all/` is a module
//! here, so a full test run builds and links this crate's tests once. Each file is also a test
//! program of its own, declared in `Cargo.toml` with `test = false`, and built only when named:
//! `cargo test -p sigillr-telemetry --test <file>`. One file's tests in this program:
//! `cargo test -p sigillr-telemetry --test all <file>::`. A new test file goes under `tests/all/`, with
//! its module lines here and a `[[test]]` entry.

#[path = "all/abuse_metrics.rs"]
mod abuse_metrics;

#[path = "all/domain_proof_metrics.rs"]
mod domain_proof_metrics;

#[path = "all/metrics_exposed.rs"]
mod metrics_exposed;
