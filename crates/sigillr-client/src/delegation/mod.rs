//! Delegation: work signed by a delegate (an agent, or an organisation's member) on behalf of a
//! registered identity or organisation, under a signed and expiring statement (FTR-028).
//!
//! The delegator signs a small JSON statement with a registered SSH signing key, in the SSH
//! namespace [`NAMESPACE`]. The statement names the delegator's key by its registry
//! fingerprint, the delegate's public key, an audience and a window. The delegate signs its
//! work with its own key. A verifier passes the statement, its signature, the work, the work's
//! signature and its own [`Policy`] to [`Client::verify_delegation`](crate::Client::verify_delegation),
//! which checks the statement offline first, then looks the delegator's key up in the registry
//! at the verifier's own time. The delegate's key never enters the registry unless the
//! delegate is an organisation's member.
//!
//! Enabled by the crate feature `delegation`.

use std::time::Duration;

use time::OffsetDateTime;

mod envelope;
mod error;
mod sig;
mod statement;
mod verify;

pub use envelope::Envelope;
pub use error::DelegationError;
pub use statement::Statement;

/// The SSH signature namespace a delegation statement is signed in.
pub const NAMESPACE: &str = "sigillr-delegation";

/// The default cap on a statement's window (`not_after - not_before`): 24 hours.
pub const DEFAULT_MAX_WINDOW: Duration = Duration::from_secs(24 * 60 * 60);

/// Namespaces a work signature may never be made in: a statement, a registry operation and a
/// binding challenge can never pass as work.
pub(crate) const RESERVED_NAMESPACES: [&str; 3] = [NAMESPACE, "sigillr-op", "sigillr"];

/// The verifier's choices for a delegation check.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Policy {
    pub(crate) audience: String,
    pub(crate) max_window: Duration,
    pub(crate) work_namespace: String,
}

impl Policy {
    /// The verifier's audience; `max_window` 24 h; `work_namespace` "git".
    pub fn new(audience: impl Into<String>) -> Policy {
        Policy {
            audience: audience.into(),
            max_window: DEFAULT_MAX_WINDOW,
            work_namespace: "git".to_owned(),
        }
    }

    /// The cap on `not_after - not_before` (R-3). Any value is taken; a smaller cap refuses more.
    pub fn max_window(mut self, cap: Duration) -> Policy {
        self.max_window = cap;
        self
    }

    /// The SSH namespace the delegate's work signature is made in ("git" for commits, "file"
    /// for `ssh-keygen -Y sign` over a file). `sigillr-delegation`, `sigillr-op` and `sigillr`
    /// are refused at check time (`WorkNamespaceNotAllowed`), so a statement or a registry
    /// signature can never pass as work.
    pub fn work_namespace(mut self, ns: impl Into<String>) -> Policy {
        self.work_namespace = ns.into();
        self
    }
}

/// An accepted delegation: on whose behalf the work was done, and what the check read.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq)]
pub struct Accepted {
    /// The statement's `id`.
    pub id: String,
    /// The statement's `purpose`.
    pub purpose: String,
    /// The delegator's user_id as the registry spells it.
    pub delegator: String,
    /// How the delegator's authority was established.
    pub on_behalf: OnBehalf,
    /// The registry fingerprint of the delegate's key.
    pub delegate_fingerprint: String,
    /// The delegate's user_id when the delegate is a registered member (R-2), else None.
    pub delegate_user_id: Option<String>,
    /// The statement's `not_after`.
    pub not_after: OffsetDateTime,
    /// The verifier's time the check was made at.
    pub checked_at: OffsetDateTime,
    /// The registry commits the lookups were read at, in lookup order.
    pub registry_commits: Vec<String>,
}

/// On whose behalf, and by whose key, a delegation was signed.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OnBehalf {
    /// A person's key signed for that person.
    Person,
    /// An organisation's own key signed for it; the delegate is a member.
    Organisation,
    /// An admin of the organisation signed for it; the delegate is a member.
    OrganisationByAdmin,
}
