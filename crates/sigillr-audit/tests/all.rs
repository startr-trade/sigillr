//! The crate's one integration-test program (MNT-005): every file under `tests/all/` is a module
//! here, so a full test run builds and links this crate's tests once. Each file is also a test
//! program of its own, declared in `Cargo.toml` with `test = false`, and built only when named:
//! `cargo test -p sigillr-audit --test <file>`. One file's tests in this program:
//! `cargo test -p sigillr-audit --test all <file>::`. A new test file goes under `tests/all/`, with
//! its module lines here and a `[[test]]` entry.

// Each file declares its own helper modules, as it must to build alone, so the same helper
// file is a module more than once in this program.
#![allow(clippy::duplicate_mod)]

#[path = "all/provision.rs"]
mod provision;

#[path = "all/s3.rs"]
mod s3;
