//! sigillr-store: the only writer of the registry repository, and its verifying reader.
//!
//! The registry is a bare git repository of YAML records and public keys. Every commit and every
//! op is signed with the service key (ADR-0001); readers refuse anything else.

mod checked;
pub mod clone;
mod delta;
mod edit;
mod error;
pub mod layout;
pub mod memory;
pub mod notice;
mod pack;
mod pack_plan;
pub mod publish;
mod reader;
mod registry;
pub mod sign;

pub use checked::{Fault, Integrity};
#[doc(hidden)]
pub use edit::EDIT_OPERATIONS;
pub use edit::{Edit, Precondition};
pub use error::StoreError;
pub use pack::{PackPolicy, PackReport, SUPERSEDED_DIR};
pub use reader::{IdentityDir, MAIN, Reader, Snapshot};
pub use registry::{
    Allow, Committed, LOCK_FILE, NewKey, Register, Registry, RegistryConfig, VERIFIED_MARKER,
    revoke_in,
};
pub use sign::{
    AllowedSigner, AllowedSigners, PublishedSigner, Signer, SignerRole, published_signers,
};
