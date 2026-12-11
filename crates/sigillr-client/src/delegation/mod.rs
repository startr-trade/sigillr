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
//!
//! # Example
//!
//! A person's key delegates to an agent's key, which is not registered; the agent signs a
//! commit. Here the keys come from fixed seeds and the `testing` fakes stand in for the
//! registry; a real verifier reads the statement from the commit's trailers
//! ([`Envelope::from_commit_message`]) and leaves out `transport` and `clock`.
//!
//! ```
//! # #[cfg(feature = "testing")] {
//! use sigillr_client::delegation::NAMESPACE;
//! use sigillr_client::testing::{FakeClock, FakeTransport};
//! use sigillr_client::{Client, Envelope, HttpResponse, OnBehalf, Policy};
//! use ssh_key::private::Ed25519Keypair;
//! use ssh_key::{HashAlg, LineEnding, PrivateKey, PublicKey};
//!
//! let alice = PrivateKey::from(Ed25519Keypair::from_seed(&[1; 32]));
//! let agent = PrivateKey::from(Ed25519Keypair::from_seed(&[2; 32]));
//! let alice_fp = "ssh:".to_owned()
//!     + &alice.public_key().fingerprint(HashAlg::Sha256).as_bytes().iter()
//!         .map(|b| format!("{b:02x}")).collect::<String>();
//! let agent_line = PublicKey::new(agent.public_key().key_data().clone(), "")
//!     .to_openssh().unwrap();
//!
//! // The delegator makes and signs the statement (`ssh-keygen -Y sign -n sigillr-delegation`).
//! // The fake clock reads 1970-01-01T00:16:40Z.
//! let statement = serde_json::to_vec(&serde_json::json!({
//!     "v": 1, "id": "d-2026-12-03-01",
//!     "delegator": {"user_id": "alice", "key": alice_fp},
//!     "delegate": {"key": agent_line},
//!     "purpose": "push to the site", "audience": "verifier:example",
//!     "not_before": "1970-01-01T00:00:00Z", "not_after": "1970-01-01T08:00:00Z",
//! })).unwrap();
//! let statement_sig = alice.sign(NAMESPACE, HashAlg::Sha512, &statement).unwrap()
//!     .to_pem(LineEnding::LF).unwrap();
//! let envelope = Envelope::new(statement, statement_sig);
//!
//! // The agent signs its work in the namespace `git` uses for commits.
//! let work = b"tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\n\nwork\n";
//! let work_sig = agent.sign("git", HashAlg::Sha512, work).unwrap()
//!     .to_pem(LineEnding::LF).unwrap();
//!
//! // The registry's answer for Alice's key.
//! let registry = FakeTransport::new();
//! registry.push(Ok(HttpResponse::new(200, vec![], serde_json::to_vec(&serde_json::json!({
//!     "fingerprint": alice_fp, "key_type": "ssh", "usage": "signing", "status": "active",
//!     "not_before": "1970-01-01T00:00:00Z", "issuer": "self-signed", "user_id": "alice",
//!     "identity": {"user_id": "alice", "kind": "person", "proofing": "self-asserted",
//!                  "status": "active"},
//!     "registry_commit": "3f2a9c1e5b7d4f6a8c0e2b4d6f8a1c3e5b7d9f0a",
//!     "checked_at": "1970-01-01T00:16:00Z", "cache_max_age": 60,
//!     "instance": "https://sigillr.example.org",
//! })).unwrap())));
//! let client = Client::builder("https://sigillr.example.org")
//!     .transport(registry.clone())
//!     .clock(FakeClock::new())
//!     .build()
//!     .unwrap();
//!
//! let accepted = client
//!     .verify_delegation(&envelope, work, &work_sig, &Policy::new("verifier:example"))
//!     .expect("accepted");
//! assert_eq!(accepted.delegator, "alice");
//! assert_eq!(accepted.on_behalf, OnBehalf::Person);
//! assert_eq!(registry.calls(), 1);
//! # }
//! ```

use std::time::Duration;

use time::OffsetDateTime;

mod envelope;
mod error;
pub(crate) mod sig;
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
pub(crate) const RESERVED_NAMESPACES: [&str; 4] =
    [NAMESPACE, "sigillr-op", "sigillr", "sigillr-forge-time"];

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
