//! sigillr-store: the only writer of the registry repository, and its verifying reader.
//!
//! The registry is a bare git repository of YAML records and public keys. Every commit and every
//! op is signed with the service key (ADR-0001); readers refuse anything else.

mod error;
pub mod layout;
mod reader;
pub mod sign;

pub use error::StoreError;
pub use reader::{IdentityDir, MAIN, Reader, Snapshot};
pub use sign::{AllowedSigner, AllowedSigners, Signer};
