//! The proof behind a `verified` proofing level (FTR-030).
//!
//! A verified identity's record holds a [`Proof`]: the basis (today only `domain`), the basis
//! reference (the normalised domain the organisation chose to name) and the dates the proof was
//! made and ends. The rules are checked on the write side ([`check_proofing`]); reads stay
//! lenient. A lookup computes the level at the request's time ([`effective_proofing`]), so a
//! proof past its end reads as self-asserted before the lapse is committed.

use std::fmt;

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

use crate::record::{IdentityRecord, Proofing};

/// What the proof rests on: a closed list (later issuer-qualified, issuer-smime, eudiw).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ProofBasis {
    /// `domain`: the organisation proved control of the domain named in `basis_ref`.
    Domain,
}

impl ProofBasis {
    /// The word used in the record and in answers.
    pub fn as_str(self) -> &'static str {
        match self {
            ProofBasis::Domain => "domain",
        }
    }
}

/// The proof block of a verified identity's `identity.yaml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Proof {
    /// The basis.
    pub basis: ProofBasis,
    /// The basis reference: for `domain`, the normalised domain.
    pub basis_ref: String,
    /// When the proof was made (or last renewed).
    #[serde(with = "crate::record::ts")]
    pub verified_at: OffsetDateTime,
    /// When the proof ends unless it is renewed.
    #[serde(with = "crate::record::ts")]
    pub expires_at: OffsetDateTime,
}

/// Why a domain or a proof was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DomainRefusal(&'static str);

impl DomainRefusal {
    /// The reason, in words.
    pub fn reason(&self) -> &'static str {
        self.0
    }
}

impl fmt::Display for DomainRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}

impl std::error::Error for DomainRefusal {}

/// The longest domain, in bytes.
const MAX_DOMAIN: usize = 253;
/// The longest label, in bytes.
const MAX_LABEL: usize = 63;

/// Normalise a domain: IDNA to punycode, lower case, at least two labels of ASCII letters,
/// digits and hyphens (each at most 63 bytes, at most 253 in all), not an IP address, the last
/// label not all digits. Refuses anything with `@`, `/`, `:`, `?`, `%` or white space, so an email
/// address, a URL or a name with spaces can never become a basis reference.
pub fn normalise_domain(raw: &str) -> Result<String, DomainRefusal> {
    if raw.is_empty() {
        return Err(DomainRefusal("the domain is empty"));
    }
    if raw
        .chars()
        .any(|c| c.is_whitespace() || matches!(c, '@' | '/' | ':' | '?' | '%' | '#' | '\\'))
    {
        return Err(DomainRefusal(
            "a domain holds no space, @, /, :, ?, % or # (not an email address, URL or name)",
        ));
    }
    let host = url::Host::parse(raw).map_err(|_| DomainRefusal("not a valid domain name"))?;
    let domain = match host {
        url::Host::Domain(d) => d,
        url::Host::Ipv4(_) | url::Host::Ipv6(_) => {
            return Err(DomainRefusal("an IP address is not a domain"));
        }
    };
    if domain.len() > MAX_DOMAIN {
        return Err(DomainRefusal("a domain is at most 253 bytes"));
    }
    let labels: Vec<&str> = domain.split('.').collect();
    if labels.len() < 2 {
        return Err(DomainRefusal("a domain has at least two labels"));
    }
    for label in &labels {
        if label.is_empty() {
            return Err(DomainRefusal("a domain has no empty label"));
        }
        if label.len() > MAX_LABEL {
            return Err(DomainRefusal("a domain label is at most 63 bytes"));
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return Err(DomainRefusal(
                "a domain holds only letters, digits and hyphens",
            ));
        }
    }
    if labels
        .last()
        .is_some_and(|l| l.bytes().all(|b| b.is_ascii_digit()))
    {
        return Err(DomainRefusal("a domain's last label is not all digits"));
    }
    Ok(domain)
}

/// Level and proof must agree: `Verified` needs a proof whose `basis_ref` passes
/// [`normalise_domain`] unchanged and whose `expires_at > verified_at`; `SelfAsserted` must have
/// none.
pub fn check_proofing(level: Proofing, proof: Option<&Proof>) -> Result<(), DomainRefusal> {
    match (level, proof) {
        (Proofing::SelfAsserted, None) => Ok(()),
        (Proofing::SelfAsserted, Some(_)) => {
            Err(DomainRefusal("a self-asserted identity carries no proof"))
        }
        (Proofing::Verified, None) => Err(DomainRefusal(
            "a verified identity needs a proof with its basis",
        )),
        (Proofing::Verified, Some(p)) => {
            match p.basis {
                ProofBasis::Domain => {
                    let n = normalise_domain(&p.basis_ref)?;
                    if n != p.basis_ref {
                        return Err(DomainRefusal("the basis reference is not normalised"));
                    }
                }
            }
            if p.expires_at <= p.verified_at {
                return Err(DomainRefusal("a proof ends after it was made"));
            }
            Ok(())
        }
    }
}

/// `Verified` only if the record says verified, a proof exists and `expires_at > now`; else
/// `SelfAsserted`.
pub fn effective_proofing(r: &IdentityRecord, now: OffsetDateTime) -> Proofing {
    match (r.proofing, &r.proof) {
        (Proofing::Verified, Some(p)) if p.expires_at > now => Proofing::Verified,
        _ => Proofing::SelfAsserted,
    }
}
