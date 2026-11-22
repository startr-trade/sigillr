//! sigillr-audit: the durable audit sink (FTR-001, ADR-0032, B-078, B-079).
//!
//! Every event goes first to an append-only local spool ([`spool`]), chained per instance by
//! sequence number and hash ([`verify`]), and is then uploaded to an S3-compatible bucket under
//! compliance-mode object lock.

use std::io;

pub mod spool;
pub mod verify;

pub use spool::{Segment, Spool};
pub use verify::{ChainError, verify_chain};

/// What can go wrong while starting or running the audit sink.
#[derive(Debug, thiserror::Error)]
pub enum AuditError {
    /// The configuration is incomplete or invalid.
    #[error("audit configuration: {0}")]
    Config(String),
    /// The local spool cannot be read or written (disk full, I/O error, spool over its limit,
    /// or locked by another process).
    #[error("audit spool: {0}")]
    Spool(#[from] io::Error),
    /// The chain of the spooled events is broken at `seq`.
    #[error("audit spool chain broken at seq {seq}")]
    Chain {
        /// The first sequence number that does not follow the chain.
        seq: u64,
    },
}

/// Lower-case hex of `bytes`.
pub(crate) fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push(DIGITS[(b >> 4) as usize] as char);
        s.push(DIGITS[(b & 0x0f) as usize] as char);
    }
    s
}

/// SHA-256 of `bytes`.
pub(crate) fn sha256(bytes: &[u8]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    Sha256::digest(bytes).into()
}
