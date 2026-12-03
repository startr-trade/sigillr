//! [`DelegationError`]: every way a delegation check ends without an acceptance.

use std::time::Duration;

use time::OffsetDateTime;

use crate::{Error, IdentityStatus, KeyStatus};

/// Why [`Client::verify_delegation`](crate::Client::verify_delegation) did not accept. Every
/// variant but [`DelegationError::Lookup`] is a refusal; `Lookup` means the registry could not
/// answer, so no verdict was reached. A verifier fails closed on both.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, thiserror::Error)]
pub enum DelegationError {
    /// The statement, the envelope or a signature is not well formed.
    #[error("malformed delegation: {detail}")]
    Malformed {
        /// What is wrong, for people.
        detail: String,
    },
    /// The statement's `v` is not a version this client reads.
    #[error("unsupported delegation statement version {v}")]
    UnsupportedVersion {
        /// The statement's `v`.
        v: u64,
    },
    /// The statement's window is longer than the verifier's cap (R-3).
    #[error("the statement's window of {} s is longer than the cap of {} s", .window.as_secs(), .cap.as_secs())]
    WindowOverCap {
        /// `not_after - not_before`.
        window: Duration,
        /// The verifier's cap.
        cap: Duration,
    },
    /// The statement names another audience than the verifier's.
    #[error("the statement is for another audience")]
    WrongAudience,
    /// The verifier's time is before the statement's `not_before`.
    #[error("the statement is not valid before {not_before}")]
    NotYetValid {
        /// The statement's `not_before`.
        not_before: OffsetDateTime,
    },
    /// The verifier's time is at or after the statement's `not_after`.
    #[error("the statement expired at {not_after}")]
    Expired {
        /// The statement's `not_after`.
        not_after: OffsetDateTime,
    },
    /// The policy's work namespace is one of Sigillr's own.
    #[error("the work namespace {namespace:?} is reserved")]
    WorkNamespaceNotAllowed {
        /// The refused namespace.
        namespace: String,
    },
    /// The statement's delegate key is of a type the registry does not bind.
    #[error("the delegate key type {algorithm} is not allowed")]
    DelegateKeyNotAllowed {
        /// The key's algorithm name.
        algorithm: String,
    },
    /// The work was signed by another key than the statement's delegate key.
    #[error("the work was not signed by the delegate key")]
    WorkNotByDelegate,
    /// The work signature is in another namespace, uses SHA-1, or does not verify.
    #[error("the work signature is not valid")]
    WorkSignatureInvalid,
    /// The statement's signature is in another namespace, uses SHA-1, or does not verify.
    #[error("the statement's signature is not valid")]
    StatementSignatureInvalid,
    /// The statement was signed by another key than the one it names as `delegator.key`.
    #[error("the statement was not signed by the key it names")]
    DelegatorKeyMismatch,
    /// The registry holds no key with the statement's `delegator.key`.
    #[error("the delegator key is not registered")]
    UnknownDelegatorKey,
    /// The delegator key is not an SSH signing key.
    #[error("the delegator key is not an SSH signing key")]
    DelegatorKeyNotAllowed,
    /// The delegator key's status at the verifier's time is not `active`.
    #[error("the delegator key is {0:?}")]
    DelegatorKeyNotValid(KeyStatus),
    /// The delegator's identity is neither `active` nor `disabling`.
    #[error("the delegator's identity is {0:?}")]
    DelegatorIdentityNotActive(IdentityStatus),
    /// The key's owner is not the named delegator, nor an admin of the named organisation.
    #[error("the signer may not delegate on behalf of the named delegator")]
    NotOnBehalfOf,
    /// An admin's statement names a user_id that is not a registered organisation.
    #[error("the named delegator is not an organisation")]
    NotAnOrganisation,
    /// The delegate key is not a registered key of a member of the organisation.
    #[error("the delegate is not a member of the organisation")]
    DelegateNotMember,
    /// The member's key is not a valid SSH signing key at the verifier's time. Carries the
    /// key's recomputed status, or [`KeyStatus::Active`] when only its identity is not active.
    #[error("the delegate's registered key is not valid ({0:?})")]
    DelegateKeyNotValid(KeyStatus),
    /// The registry could not answer: no verdict.
    #[error("the registry could not answer: {0}")]
    Lookup(Error),
}

impl DelegationError {
    /// True for every variant but `Lookup`: the work was refused, not left unchecked.
    pub fn is_refusal(&self) -> bool {
        !matches!(self, DelegationError::Lookup(_))
    }

    pub(crate) fn malformed(detail: impl Into<String>) -> DelegationError {
        DelegationError::Malformed {
            detail: detail.into(),
        }
    }
}
