//! The crate's one integration-test program (MNT-005): every file under `tests/all/` is a module
//! here, so a full test run builds and links this crate's tests once. Each file is also a test
//! program of its own, declared in `Cargo.toml` with `test = false`, and built only when named:
//! `cargo test -p sigillr-store --test <file>`. One file's tests in this program:
//! `cargo test -p sigillr-store --test all <file>::`. A new test file goes under `tests/all/`, with
//! its module lines here and a `[[test]]` entry.

#[path = "all/caps.rs"]
mod caps;

#[path = "all/layout.rs"]
mod layout;

#[path = "all/names_reuse.rs"]
mod names_reuse;

#[path = "all/pack.rs"]
mod pack;

#[path = "all/pack_probe.rs"]
mod pack_probe;

#[path = "all/registry.rs"]
mod registry;

#[path = "all/verify_with_git.rs"]
mod verify_with_git;
