//! A CA-issued certificate's revocation status, as the login check consumes it.
//!
//! The types were made by FEAT-016 T4; FEAT-017 adds the freshness rule and caches ([`cache`]),
//! the fetchers ([`fetch`]), and the checker.

use std::time::Duration;

use time::OffsetDateTime;

pub mod cache;
pub mod fetch;

/// The revocation settings (`SIGILLR_REVOCATION_*`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevocationConfig {
    /// The longest an answer is reused, whatever its nextUpdate (`SIGILLR_REVOCATION_CACHE_MAX`).
    pub max_cache_age: Duration,
    /// The clock skew allowed on an answer's thisUpdate (`SIGILLR_REVOCATION_SKEW`).
    pub skew: Duration,
    /// The limit for one request (`SIGILLR_REVOCATION_FETCH_TIMEOUT`).
    pub fetch_timeout: Duration,
    /// The limit for a whole check, every source together (`SIGILLR_REVOCATION_TOTAL_TIMEOUT`).
    pub total_timeout: Duration,
    /// The largest OCSP response read.
    pub ocsp_max_bytes: usize,
    /// The largest CRL read.
    pub crl_max_bytes: usize,
    /// The memory the parsed CRLs may take (`SIGILLR_REVOCATION_CRL_CACHE_BYTES`).
    pub crl_cache_bytes: u64,
    /// Whether responders on internal addresses may be reached
    /// (`SIGILLR_REVOCATION_ALLOW_PRIVATE_ADDRESSES`).
    pub allow_private_addresses: bool,
}

impl RevocationConfig {
    /// The upper bound of `max_cache_age`: never raised by configuration (Q-28).
    pub const MAX_CACHE_AGE_BOUND: Duration = Duration::from_secs(3600);
}

impl Default for RevocationConfig {
    fn default() -> Self {
        RevocationConfig {
            max_cache_age: Self::MAX_CACHE_AGE_BOUND,
            skew: Duration::from_secs(5 * 60),
            fetch_timeout: Duration::from_secs(3),
            total_timeout: Duration::from_secs(6),
            ocsp_max_bytes: 64 * 1024,
            crl_max_bytes: 20 * 1024 * 1024,
            crl_cache_bytes: 64 * 1024 * 1024,
            allow_private_addresses: false,
        }
    }
}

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

impl Source {
    /// The stored spelling (`ocsp`, `crl`, `staple`).
    pub fn name(&self) -> &'static str {
        match self {
            Source::Staple => "staple",
            Source::Ocsp => "ocsp",
            Source::Crl => "crl",
        }
    }

    /// The source a stored spelling names.
    pub fn from_name(name: &str) -> Option<Source> {
        match name {
            "staple" => Some(Source::Staple),
            "ocsp" => Some(Source::Ocsp),
            "crl" => Some(Source::Crl),
            _ => None,
        }
    }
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
    /// The URL was refused before any request: not http or https, a redirect, or an address the
    /// guard refuses (loopback, private, link-local, unique-local, unspecified).
    Refused,
    /// The answer could not be parsed, or is not a successful basic OCSP response.
    Malformed,
    /// A valid answer that does not cover the certificate: OCSP `unknown`, no matching
    /// `SingleResponse`, or a CRL whose scope is not the full CRL of the issuer (delta, indirect,
    /// partitioned).
    NotCovered,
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
