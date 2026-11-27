//! A CA-issued certificate's revocation status, as the login check consumes it.
//!
//! Only the types live here for now (FEAT-016 T4). FEAT-017 owns this module and adds the
//! checker, the OCSP and CRL fetches and the caches.

use time::OffsetDateTime;

/// Where a status answer came from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Source {
    /// An OCSP response stapled in the request.
    Staple,
    /// The OCSP responder named in Authority Information Access.
    Ocsp,
    /// A CRL named in CRL Distribution Points.
    Crl,
}

/// The revocation status of a CA-issued certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CaStatus {
    /// Not revoked.
    Good {
        /// Where the answer came from.
        source: Source,
        /// Until when the answer may be reused; `None`: not reusable.
        fresh_until: Option<OffsetDateTime>,
    },
    /// Revoked by its issuing CA.
    Revoked {
        /// Where the answer came from.
        source: Source,
        /// When the CA revoked it.
        revoked_at: OffsetDateTime,
        /// The CA's reason, when it gave one.
        reason: Option<CrlReason>,
        /// The issuing CA's distinguished name.
        issuer_dn: String,
    },
    /// No source gave a fresh answer.
    Unknown {
        /// Why each source gave no fresh answer, for logs and metrics.
        tried: Vec<Attempt>,
    },
}

/// The CRLReason codes of RFC 5280 §5.3.1.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CrlReason {
    /// `unspecified`
    Unspecified,
    /// `keyCompromise`
    KeyCompromise,
    /// `cACompromise`
    CaCompromise,
    /// `affiliationChanged`
    AffiliationChanged,
    /// `superseded`
    Superseded,
    /// `cessationOfOperation`
    CessationOfOperation,
    /// `certificateHold`
    CertificateHold,
    /// `removeFromCRL`
    RemoveFromCrl,
    /// `privilegeWithdrawn`
    PrivilegeWithdrawn,
    /// `aACompromise`
    AaCompromise,
}

impl CrlReason {
    /// The RFC 5280 spelling, as stored (`keyCompromise`).
    pub fn name(&self) -> &'static str {
        match self {
            CrlReason::Unspecified => "unspecified",
            CrlReason::KeyCompromise => "keyCompromise",
            CrlReason::CaCompromise => "cACompromise",
            CrlReason::AffiliationChanged => "affiliationChanged",
            CrlReason::Superseded => "superseded",
            CrlReason::CessationOfOperation => "cessationOfOperation",
            CrlReason::CertificateHold => "certificateHold",
            CrlReason::RemoveFromCrl => "removeFromCRL",
            CrlReason::PrivilegeWithdrawn => "privilegeWithdrawn",
            CrlReason::AaCompromise => "aACompromise",
        }
    }
}

/// One source that gave no fresh answer, and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attempt {
    /// The source tried.
    pub source: Source,
    /// Why it gave no answer.
    pub why: NoAnswer,
}

/// Why a source gave no fresh answer.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum NoAnswer {
    /// The source could not be reached.
    Unreachable,
    /// The source did not answer in time.
    Timeout,
    /// The answer was larger than allowed.
    TooLarge,
    /// The answer's signature did not verify.
    BadSignature,
    /// The answer was no longer fresh.
    Stale,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crl_reason_names_follow_rfc_5280() {
        assert_eq!(CrlReason::KeyCompromise.name(), "keyCompromise");
        assert_eq!(CrlReason::CaCompromise.name(), "cACompromise");
        assert_eq!(CrlReason::RemoveFromCrl.name(), "removeFromCRL");
        assert_eq!(CrlReason::AaCompromise.name(), "aACompromise");
    }
}
