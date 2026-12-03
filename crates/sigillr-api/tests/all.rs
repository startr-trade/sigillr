//! The crate's one integration-test program (MNT-005): every file under `tests/all/` is a module
//! here, so a full test run builds and links this crate's tests once. Each file is also a test
//! program of its own, declared in `Cargo.toml` with `test = false`, and built only when named:
//! `cargo test -p sigillr-api --test <file>`. One file's tests in this program:
//! `cargo test -p sigillr-api --test all <file>::`. A new test file goes under `tests/all/`, with
//! its module lines here and a `[[test]]` entry.

// Each file declares its own helper modules, as it must to build alone, so the same helper
// file is a module more than once in this program.
#![allow(clippy::duplicate_mod)]

#[path = "all/client_contract.rs"]
mod client_contract;

#[path = "all/did_web.rs"]
mod did_web;

#[path = "all/directory.rs"]
mod directory;

#[path = "all/jwk.rs"]
mod jwk;

#[path = "all/lookup.rs"]
mod lookup;

#[path = "all/lookup_keys.rs"]
mod lookup_keys;

#[path = "all/mirror.rs"]
mod mirror;

#[path = "all/nip05.rs"]
mod nip05;

#[path = "all/openapi.rs"]
mod openapi;

#[path = "all/orgs.rs"]
mod orgs;

#[path = "all/registry_git.rs"]
mod registry_git;

#[path = "all/sigstore.rs"]
mod sigstore;
