//! sigillr-model: the shared record types and on-disk formats of the registry.
//!
//! It does no I/O. Every other crate takes its identifiers, records, clock and audit interface
//! from here (`architecture/components.md` on the sigillr board).

pub mod format;
pub mod id;
pub mod record;

pub use format::{FormatError, Versioned, from_yaml, to_yaml};
pub use id::{CommitId, Fingerprint, FingerprintError, FpAlg, IdError, OpSeq, Pseudonym, UserId};
pub use record::{
    Bound, By, EffectiveKeyStatus, IdentityRecord, IdentityStatus, Issuer, KeyRecord, KeyStatus,
    KeyType, KeyUsage, Kind, OpKind, OpRecord, Proofing, Revocation,
};
