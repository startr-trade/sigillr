//! Trusted times (FTR-036, feature `trusted-time`): a time a membership claim about the past
//! may be judged at, made only by verifying evidence nobody can backdate against the verifier's
//! own anchors. Three sources: an RFC 3161 time-stamp token ([`TrustedTime::from_rfc3161`]), a
//! Sigstore bundle ([`TrustedTime::from_sigstore_bundle`]) and an organisation's forge
//! statement ([`crate::Client::trusted_time_from_forge`]). There is no other way to make one:
//!
//! ```compile_fail
//! // trusted_time_cannot_be_built_from_a_date (FTR-036 R-7): a date, a commit's own date or
//! // any other unverified value never becomes a TrustedTime.
//! use sigillr_client::trusted_time::TrustedTime;
//! let t: TrustedTime = time::OffsetDateTime::now_utc().into();
//! ```
//!
//! ```compile_fail
//! // trusted_time_cannot_be_built_from_a_date: no struct literal either (private fields).
//! use sigillr_client::trusted_time::{TimeSource, TrustedTime};
//! let now = time::OffsetDateTime::now_utc();
//! let t = TrustedTime { earliest: now, latest: now, source: TimeSource::Rfc3161 { tsa: String::new() }, subject_sha256: [0; 32] };
//! ```
//!
//! ```compile_fail
//! // trusted_time_cannot_be_built_from_a_date: nor from JSON.
//! let t: sigillr_client::trusted_time::TrustedTime = serde_json::from_str("{}").unwrap();
//! ```
//!
//! Every verifier binds the SHA-256 of the subject bytes the caller passes; for a git commit the
//! subject is the raw commit object (`git cat-file commit <id>`), signature included. TSA
//! certificate revocation is not checked.

mod anchors;
mod bundle;
mod error;
mod forge;
mod merkle;
mod rfc3161;

use sha2::{Digest, Sha256};
use time::OffsetDateTime;

pub use anchors::TimeAnchors;
pub use error::TimeError;
pub use forge::FORGE_NAMESPACE;

use crate::answer::{Lookup, Source};
use crate::membership::{AtRefusal, MemberAtVerdict, verdict_at};
use crate::wire::{IdentityStatus, MembershipSpans};
use crate::{Client, Error};

/// Where a trusted time came from.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TimeSource {
    /// An RFC 3161 time-stamp token.
    Rfc3161 {
        /// The subject of the TSA's signing certificate.
        tsa: String,
    },
    /// A Sigstore transparency log (Rekor v1) entry's integrated time.
    Rekor {
        /// The log's id (hex SHA-256 of its public key).
        log_id: String,
        /// The entry's index in the log.
        log_index: u64,
    },
    /// The RFC 3161 timestamp inside a Sigstore bundle.
    BundleRfc3161 {
        /// The subject of the TSA's signing certificate.
        tsa: String,
    },
    /// An organisation's forge statement.
    Forge {
        /// The organisation the time holds for.
        org: String,
        /// The forge's origin.
        forge: String,
        /// `push` or `merge`.
        event: String,
    },
}

impl std::fmt::Display for TimeSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            TimeSource::Rfc3161 { tsa } => write!(f, "RFC 3161 timestamp by {tsa}"),
            TimeSource::Rekor { log_id, log_index } => {
                write!(f, "transparency log {log_id} entry {log_index}")
            }
            TimeSource::BundleRfc3161 { tsa } => {
                write!(f, "RFC 3161 timestamp in a Sigstore bundle by {tsa}")
            }
            TimeSource::Forge { org, forge, event } => {
                write!(f, "{event} recorded by the forge {forge} of {org}")
            }
        }
    }
}

/// A time made by verifying evidence: an interval `[earliest, latest]` (an RFC 3161 accuracy
/// widens it; the other sources are exact), its source, and the SHA-256 of the bytes it was
/// verified for. It has no public constructor besides the three verifiers, and no `From`,
/// `Default` or `Deserialize`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustedTime {
    earliest: OffsetDateTime,
    latest: OffsetDateTime,
    source: TimeSource,
    subject_sha256: [u8; 32],
}

impl TrustedTime {
    pub(crate) fn verified(
        earliest: OffsetDateTime,
        latest: OffsetDateTime,
        source: TimeSource,
        subject: &[u8],
    ) -> TrustedTime {
        TrustedTime {
            earliest,
            latest,
            source,
            subject_sha256: Sha256::digest(subject).into(),
        }
    }

    /// The interval's start.
    pub fn earliest(&self) -> OffsetDateTime {
        self.earliest
    }

    /// The interval's end.
    pub fn latest(&self) -> OffsetDateTime {
        self.latest
    }

    /// Where the time came from.
    pub fn source(&self) -> &TimeSource {
        &self.source
    }

    /// The SHA-256 of the subject bytes the evidence was verified for.
    pub fn subject_sha256(&self) -> [u8; 32] {
        self.subject_sha256
    }

    /// R-8: the time of an RFC 3161 token over `subject`. `token` is a DER `TimeStampResp`
    /// (status granted) or a bare `TimeStampToken` (`ContentInfo`), at most 16 KiB; PEM is
    /// refused. The signer must chain to one of `anchors`' TSA roots at the token's time and
    /// carry the time-stamping extended key usage alone.
    pub fn from_rfc3161(
        token: &[u8],
        subject: &[u8],
        anchors: &TimeAnchors,
    ) -> Result<TrustedTime, TimeError> {
        let v = rfc3161::verify(token, subject, anchors)?;
        Ok(TrustedTime::verified(
            v.earliest,
            v.latest,
            TimeSource::Rfc3161 { tsa: v.tsa },
            subject,
        ))
    }

    /// R-9: the time of a Sigstore bundle (JSON, media types v0.1 to v0.3, at most 128 KiB)
    /// over `subject`: a Rekor v1 entry's integrated time when one of `anchors`' log keys signed
    /// its promise and checkpoint and its inclusion proof holds; otherwise the bundle's RFC 3161
    /// timestamp over its message signature, which must verify over `subject`.
    pub fn from_sigstore_bundle(
        bundle: &[u8],
        subject: &[u8],
        anchors: &TimeAnchors,
    ) -> Result<TrustedTime, TimeError> {
        bundle::verify(bundle, subject, anchors)
    }
}

/// The verdict of `member_at` and what it was read from.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemberAt {
    /// Member at the time, or why not.
    pub verdict: MemberAtVerdict,
    /// The organisation's status now: a library user decides whether an organisation that is
    /// no longer active still counts.
    pub org_status_now: IdentityStatus,
    /// The registry commit the spans were read at.
    pub registry_commit: String,
    /// When the spans were computed.
    pub checked_at: OffsetDateTime,
    /// The online service or a mirror.
    pub source: Source,
}

/// R-12, pure: whether the spans `s` make the identity a member over the whole interval of
/// `t`, and if not why. A forge time holds only for its own organisation.
pub fn member_at_spans(s: &MembershipSpans, t: &TrustedTime) -> Result<MemberAtVerdict, TimeError> {
    let forge_org = match &t.source {
        TimeSource::Forge { org, .. } => Some(org.as_str()),
        _ => None,
    };
    verdict_at(s, t.earliest, t.latest, forge_org).map_err(|e| match e {
        AtRefusal::WrongOrg => TimeError::WrongOrg,
        AtRefusal::SpansTruncated => TimeError::SpansTruncated,
    })
}

impl Client {
    /// R-12: whether `user_id` was a member of `org` at the trusted time `t`. One
    /// `membership_spans` request (cached), then [`member_at_spans`]. An organisation that does
    /// not exist answers `Lookup(Error::Protocol)`.
    pub fn member_at(
        &self,
        org: &str,
        user_id: &str,
        t: &TrustedTime,
    ) -> Result<MemberAt, TimeError> {
        let a = self
            .membership_spans(org, user_id)
            .map_err(TimeError::Lookup)?;
        let source = a.source;
        let s = match a.result {
            Lookup::Found(s) => s,
            Lookup::NotFound(nf) => {
                return Err(TimeError::Lookup(Error::Protocol {
                    detail: format!("{org} is not an organisation ({})", nf.code),
                }));
            }
        };
        let verdict = member_at_spans(&s, t)?;
        Ok(MemberAt {
            verdict,
            org_status_now: s.org_status,
            registry_commit: s.registry_commit,
            checked_at: s.checked_at,
            source,
        })
    }
}
