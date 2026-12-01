//! Sigstore signatures resolved to sigillr identities (FEAT-043).
//!
//! A Sigstore signing certificate that a Fulcio trusting this instance issued for a sigillr login
//! names the identity in a `username` SAN (`<user_id>!<subject domain>`) and this instance in its
//! issuer extension. [`cert`] reads it, [`chain`] checks it leads to a configured Fulcio root.

pub mod cert;
pub mod chain;
pub mod resolve;

pub use cert::{FulcioCert, parse_leaf};
pub use chain::{RootsError, TrustRoots, verify_chain};
pub use resolve::{Claim, RESOLVE_PATH, ResolveRequest, Resolved, SigstoreCfg, check_certificate};

/// Why a certificate did not resolve to an identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResolveError {
    /// The body or the certificate is not of the expected form (400 `invalid_request`).
    Malformed,
    /// The body or the certificate is over the cap (413 `request_too_large`).
    TooLarge,
    /// Not a code-signing leaf (422, reason `not_code_signing`).
    NotCodeSigning,
    /// No path to a configured root at issue time (422, reason `untrusted_chain`).
    UntrustedChain,
    /// The issuer extension is not this instance's origin (422, reason `wrong_issuer`).
    WrongIssuer,
    /// Not exactly one `username` SAN naming a user_id of this host (422, `no_identity_in_san`).
    NoIdentityInSan,
    /// No identity with that user_id (404 `identity_not_found`).
    IdentityNotFound,
    /// No trust roots are configured (501 `sigstore_not_configured`).
    NotConfigured,
}

impl ResolveError {
    /// The `reason` of a 422 `certificate_not_accepted`, for the four refusals of the certificate.
    pub fn reason(self) -> Option<&'static str> {
        match self {
            ResolveError::NotCodeSigning => Some("not_code_signing"),
            ResolveError::UntrustedChain => Some("untrusted_chain"),
            ResolveError::WrongIssuer => Some("wrong_issuer"),
            ResolveError::NoIdentityInSan => Some("no_identity_in_san"),
            _ => None,
        }
    }
}

impl std::fmt::Display for ResolveError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            ResolveError::Malformed => "malformed request or certificate",
            ResolveError::TooLarge => "request too large",
            ResolveError::NotCodeSigning => "not a code-signing certificate",
            ResolveError::UntrustedChain => "no path to a configured root",
            ResolveError::WrongIssuer => "issued for another issuer",
            ResolveError::NoIdentityInSan => "no identity of this instance in the certificate",
            ResolveError::IdentityNotFound => "no such identity",
            ResolveError::NotConfigured => "the resolver is not configured",
        })
    }
}

impl std::error::Error for ResolveError {}
