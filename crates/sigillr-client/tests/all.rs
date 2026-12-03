//! The crate's one integration-test program (MNT-005): every file under `tests/all/` is a module
//! here, so a full test run builds and links this crate's tests once. Each file is also a test
//! program of its own, declared in `Cargo.toml` with `test = false`, and built only when named:
//! `cargo test -p sigillr-client --test <file>`. One file's tests in this program:
//! `cargo test -p sigillr-client --test all <file>::`. A new test file goes under `tests/all/`, with
//! its module lines here and a `[[test]]` entry.

#[path = "all/cache.rs"]
mod cache;

#[path = "all/conformance.rs"]
mod conformance;

#[path = "all/delegation.rs"]
mod delegation;

#[path = "all/membership.rs"]
mod membership;

#[path = "all/mirror.rs"]
mod mirror;

#[path = "all/online.rs"]
mod online;

#[path = "all/pin.rs"]
mod pin;

#[path = "all/trusted_time.rs"]
mod trusted_time;

#[path = "all/wire.rs"]
mod wire;
