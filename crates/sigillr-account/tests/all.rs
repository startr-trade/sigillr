//! The crate's one integration-test program (MNT-005): every file under `tests/all/` is a module
//! here, so a full test run builds and links this crate's tests once. Each file is also a test
//! program of its own, declared in `Cargo.toml` with `test = false`, and built only when named:
//! `cargo test -p sigillr-account --test <file>`. One file's tests in this program:
//! `cargo test -p sigillr-account --test all <file>::`. A new test file goes under `tests/all/`, with
//! its module lines here and a `[[test]]` entry.

// Each file declares its own helper modules, as it must to build alone, so the same helper
// file is a module more than once in this program.
#![allow(clippy::duplicate_mod)]

#[path = "all/domain_proof.rs"]
mod domain_proof;

#[path = "all/key_revocation.rs"]
mod key_revocation;

#[path = "all/keys_interop.rs"]
mod keys_interop;

#[path = "all/key_ticket.rs"]
mod key_ticket;

#[path = "all/moderation.rs"]
mod moderation;

#[path = "all/nip05.rs"]
mod nip05;

#[path = "all/passkey_parser.rs"]
mod passkey_parser;

#[path = "all/profile.rs"]
mod profile;

#[path = "all/register.rs"]
mod register;

#[path = "all/renewal.rs"]
mod renewal;

#[path = "all/second_factor_store.rs"]
mod second_factor_store;

#[path = "all/signing_keys.rs"]
mod signing_keys;
