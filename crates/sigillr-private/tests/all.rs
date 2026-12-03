//! The crate's one integration-test program (MNT-005): every file under `tests/all/` is a module
//! here, so a full test run builds and links this crate's tests once. Each file is also a test
//! program of its own, declared in `Cargo.toml` with `test = false`, and built only when named:
//! `cargo test -p sigillr-private --test <file>`. One file's tests in this program:
//! `cargo test -p sigillr-private --test all <file>::`. A new test file goes under `tests/all/`, with
//! its module lines here and a `[[test]]` entry.

#[path = "all/ca_revocation.rs"]
mod ca_revocation;

#[path = "all/domain_proofs.rs"]
mod domain_proofs;

#[path = "all/hashing.rs"]
mod hashing;

#[path = "all/moderation.rs"]
mod moderation;

#[path = "all/oidc_flow.rs"]
mod oidc_flow;

#[path = "all/org_invites.rs"]
mod org_invites;

#[path = "all/passkeys.rs"]
mod passkeys;

#[path = "all/private.rs"]
mod private;

#[path = "all/provisional.rs"]
mod provisional;

#[path = "all/refresh_lock_order.rs"]
mod refresh_lock_order;

#[path = "all/second_factor.rs"]
mod second_factor;
