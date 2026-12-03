//! The crate's one integration-test program (MNT-005): every file under `tests/all/` is a module
//! here, so a full test run builds and links this crate's tests once. Each file is also a test
//! program of its own, declared in `Cargo.toml` with `test = false`, and built only when named:
//! `cargo test -p sigillr-web --test <file>`. One file's tests in this program:
//! `cargo test -p sigillr-web --test all <file>::`. A new test file goes under `tests/all/`, with
//! its module lines here and a `[[test]]` entry.

#[path = "all/a11y.rs"]
mod a11y;

#[path = "all/abuse_pages.rs"]
mod abuse_pages;

#[path = "all/directory_pages.rs"]
mod directory_pages;

#[path = "all/domain_proof.rs"]
mod domain_proof;

#[path = "all/icons.rs"]
mod icons;

#[path = "all/identicon.rs"]
mod identicon;

#[path = "all/org_find.rs"]
mod org_find;

#[path = "all/pages.rs"]
mod pages;

#[path = "all/public.rs"]
mod public;
