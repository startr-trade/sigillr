//! The crate's one integration-test program (MNT-005): every file under `tests/all/` is a module
//! here, so a full test run builds and links this crate's tests once. Each file is also a test
//! program of its own, declared in `Cargo.toml` with `test = false`, and built only when named:
//! `cargo test -p sigillr-index --test <file>`. One file's tests in this program:
//! `cargo test -p sigillr-index --test all <file>::`. A new test file goes under `tests/all/`, with
//! its module lines here and a `[[test]]` entry.

#[path = "all/directory.rs"]
mod directory;

#[path = "all/index.rs"]
mod index;

#[path = "all/memberships.rs"]
mod memberships;
