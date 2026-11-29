//! The store's one error type.

use std::io;

use sigillr_model::{CommitId, Fingerprint, FormatError, UserId};

/// Why a registry operation failed.
#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    /// The path holds no registry (no repository, or no `refs/heads/main`).
    #[error("no registry here")]
    NotInitialised,
    /// `init` was given a directory that is not empty.
    #[error("the directory is not empty; the registry is already initialised")]
    AlreadyInitialised,
    /// Another writer holds the registry's lock file.
    #[error("the registry is locked by another writer")]
    Locked,
    /// The user_id or pseudonym breaks a naming rule (FEAT-013), e.g. it reads as an email
    /// address.
    #[error("{0}")]
    NameRefused(sigillr_model::names::Refusal),
    /// The user_id is already registered (user_ids are never reused).
    #[error("user_id `{0}` is taken")]
    UserIdTaken(UserId),
    /// No such identity at head.
    #[error("no identity `{0}`")]
    UnknownIdentity(UserId),
    /// The key is not one of the identity's keys.
    #[error("no key {0} on this identity")]
    UnknownKey(Fingerprint),
    /// The key is (or was) bound to an identity; a key is bound at most once, ever.
    #[error("the key is already bound to `{owner}`")]
    KeyAlreadyBound {
        /// The identity it is bound to.
        owner: UserId,
    },
    /// The key is already revoked.
    #[error("the key is already revoked")]
    KeyAlreadyRevoked,
    /// A renewal (FTR-011) would not extend the key: its recorded validity already ends at or
    /// after the certificate's. Nothing was written.
    #[error("the key's recorded validity already ends at or after the certificate's")]
    NotLater,
    /// A precondition of the write did not hold at head; nothing was written.
    #[error("precondition failed: {0:?}")]
    PreconditionFailed(crate::edit::Precondition),
    /// A commit in the chain has no signature.
    #[error("commit {0} is not signed")]
    Unsigned(CommitId),
    /// A commit in the chain is signed by a key that is not trusted.
    #[error("commit {0} is signed by an untrusted key")]
    UntrustedSigner(CommitId),
    /// A commit's signature does not verify.
    #[error("commit {0} has a bad signature")]
    BadSignature(CommitId),
    /// A commit in the chain has more than one parent.
    #[error("commit {0} is a merge; the registry's history is linear")]
    MergeCommit(CommitId),
    /// `refs/heads/main` is not where the store left it, or a verified commit is no longer an
    /// ancestor of head.
    #[error("not a fast-forward: expected {expected}, found {found}")]
    NotFastForward {
        /// Where the store expected the ref.
        expected: CommitId,
        /// Where it is.
        found: CommitId,
    },
    /// The registry belongs to another instance.
    #[error("the registry belongs to `{registry}`, not to `{configured}`")]
    InstanceMismatch {
        /// The origin in `.sigillr/format`.
        registry: String,
        /// The configured `SIGILLR_PUBLIC_ORIGIN`.
        configured: String,
    },
    /// A record or the format marker could not be read.
    #[error(transparent)]
    Format(#[from] FormatError),
    /// A file-system error.
    #[error(transparent)]
    Io(#[from] io::Error),
    /// An object's content does not hash to its id.
    #[error("object {id} does not match its content")]
    ObjectMismatch {
        /// The id it was fetched as.
        id: String,
    },
    /// A fetched object is larger than the limit, by its header.
    #[error("object {id} is {size} bytes, over the limit")]
    ObjectTooLarge {
        /// The object.
        id: String,
        /// Its size by its header.
        size: u64,
    },
    /// The upstream does not have an object the history needs.
    #[error("the upstream does not have object {id}")]
    MissingObject {
        /// The object.
        id: String,
    },
    /// The registry was found not to match its content earlier in this process; nothing more is
    /// read from it until it is repaired and the process restarts.
    #[error("the registry is not verified: object {id} does not match its content")]
    NotVerified {
        /// The first object found not to match.
        id: String,
    },
    /// A git object or ref error.
    #[error("git: {0}")]
    Git(String),
}

impl StoreError {
    /// The commit a chain-verification error names, if any.
    pub fn commit(&self) -> Option<CommitId> {
        match self {
            StoreError::Unsigned(c)
            | StoreError::UntrustedSigner(c)
            | StoreError::BadSignature(c)
            | StoreError::MergeCommit(c) => Some(*c),
            _ => None,
        }
    }
}

/// Maps any gix error into [`StoreError::Git`].
pub(crate) fn git(e: impl std::fmt::Display) -> StoreError {
    StoreError::Git(e.to_string())
}
