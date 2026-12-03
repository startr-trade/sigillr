//! sigillr-model: the shared record types and on-disk formats of the registry.
//!
//! It does no I/O. Every other crate takes its identifiers, records, clock and audit interface
//! from here (`architecture/components.md` on the sigillr board).

pub mod audit;
pub mod caps;
pub mod clock;
pub mod format;
pub mod id;
pub mod membership;
pub mod names;
pub mod proof;
pub mod record;
pub mod restore;

pub use audit::{Actor, AuditEvent, AuditSink, MemoryAuditSink, Subject, TracingAuditSink};
pub use clock::{Clock, FixedClock, SystemClock};
pub use format::{FormatError, Mapping, Value, Versioned, from_yaml, to_yaml};
pub use id::{CommitId, Fingerprint, FingerprintError, FpAlg, IdError, OpSeq, Pseudonym, UserId};
pub use membership::{EffectiveTimeError, Removal, RemovalReason};
pub use proof::{
    DomainRefusal, Proof, ProofBasis, check_proofing, effective_proofing, normalise_domain,
};
pub use record::{
    Bound, By, EffectiveKeyStatus, IdentityRecord, IdentityStatus, Issuer, KeyRecord, KeyStatus,
    KeyType, KeyUsage, Kind, LifecyclePolicy, OpKind, OpRecord, ParkedKey, ParkedRecord, Proofing,
    Revocation,
};
pub use restore::RestoreNotice;
