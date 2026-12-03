//! [`TimeError`]: every way a trusted time can fail to be made or used.

use crate::error::Error;

/// Why evidence gave no trusted time, or a time could not be judged.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, thiserror::Error)]
pub enum TimeError {
    /// The evidence is larger than its cap; it was not parsed.
    #[error("the {what} is larger than {max} bytes")]
    TooLarge {
        /// What was too large.
        what: &'static str,
        /// The cap, in bytes (in hashes for an inclusion proof).
        max: usize,
    },
    /// The evidence does not parse as its format.
    #[error("the evidence is malformed: {0}")]
    Malformed(&'static str),
    /// No TSA root is configured, so no RFC 3161 time can be accepted.
    #[error("no TSA root is configured: an RFC 3161 time is not accepted")]
    NoTsaConfigured,
    /// The token's signer does not chain to a configured TSA root at the token's time.
    #[error("the time-stamp is not from a configured TSA")]
    UnknownTsa,
    /// The signer certificate does not carry the time-stamping extended key usage alone.
    #[error("the signer certificate is not for time-stamping")]
    NotTimestamping,
    /// A signature does not verify.
    #[error("the signature does not verify")]
    BadSignature,
    /// The evidence is about other bytes than the subject.
    #[error("the evidence names another digest than the subject's")]
    ImprintMismatch,
    /// A hash algorithm other than SHA-256, SHA-384 or SHA-512.
    #[error("the hash algorithm is not supported")]
    UnsupportedHash,
    /// No transparency log key is configured and the bundle has no RFC 3161 timestamp.
    #[error("no transparency log key is configured and the bundle has no RFC 3161 timestamp")]
    NoLogKeyConfigured,
    /// The log entry is from a log whose key is not configured.
    #[error("the log entry is from a log whose key is not configured")]
    UnknownLog,
    /// The signed entry timestamp (inclusion promise) does not verify.
    #[error("the inclusion promise does not verify")]
    BadPromise,
    /// The inclusion proof does not lead to the checkpoint's root.
    #[error("the inclusion proof does not verify")]
    BadInclusionProof,
    /// The checkpoint is not signed by the same log, or does not match the proof.
    #[error("the checkpoint does not verify")]
    BadCheckpoint,
    /// The bundle carries neither an integrated time nor an RFC 3161 timestamp.
    #[error("the bundle carries no time")]
    NoTimeInBundle,
    /// The forge statement's key is not in the registry.
    #[error("the forge key is not registered")]
    ForgeKeyUnknown,
    /// The key is not one the organisation designated for its forge.
    #[error("the key is not designated for the organisation's forge")]
    NotAForgeKey,
    /// The forge key is not valid now (revoked, expired or lapsed): its statements are void.
    #[error("the forge key is not valid now")]
    ForgeKeyNotValid,
    /// The forge key was bound after the time it attests.
    #[error("the forge key was bound after the attested time")]
    ForgeKeyBoundAfter,
    /// A forge time of one organisation used for another.
    #[error("the forge time holds for another organisation")]
    WrongOrg,
    /// The spans answer was truncated and the time is older than the spans it holds.
    #[error("the membership history is too long to judge a time this old")]
    SpansTruncated,
    /// A registry lookup gave no usable answer.
    #[error(transparent)]
    Lookup(Error),
}
