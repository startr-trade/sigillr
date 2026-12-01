//! The CA status of CA-issued keys in lookup answers (FEAT-017 T10): where it comes from.
//!
//! The service implements [`CaStatusSource`] over the private store's `ca_status` table. A key
//! whose status cannot be read (no row, a stale row, the private store down, or no source
//! configured) answers `unknown`, never `good`. Self-signed keys carry no CA status.
//!
//! A key whose CA has put its certificate on hold (FTR-013) is `suspended`, from the private
//! `ca_holds` row, whatever the freshness of the CA's last answer: a hold is sticky.

use sigillr_model::Fingerprint;
use time::OffsetDateTime;
pub use tonic::async_trait;

/// What the last CA revocation check of a key found, as far as it may still be relied on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CaVerdict {
    /// Not revoked, by an answer that is still fresh.
    Good {
        /// When the CA's answer was checked.
        checked_at: OffsetDateTime,
    },
    /// Revoked by the issuing CA.
    Revoked,
    /// No fresh answer.
    Unknown,
    /// On hold by the issuing CA (certificateHold), by an answer that is still fresh (FTR-013).
    Held,
}

/// What lookups report about a CA-issued key's CA (FTR-013).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CaState {
    /// The CA's last answer, as far as it may still be relied on.
    pub verdict: CaVerdict,
    /// Whether the key is suspended by a hold (sticky: kept when the answer goes stale).
    pub suspended: bool,
}

impl CaState {
    /// Nothing could be read: unknown, not suspended (the client treats unknown as not valid).
    pub const UNKNOWN: CaState = CaState {
        verdict: CaVerdict::Unknown,
        suspended: false,
    };
}

/// Where lookups read a CA-issued key's revocation status.
#[async_trait]
pub trait CaStatusSource: Send + Sync {
    /// The state of the key `fp`; anything unreadable is [`CaState::UNKNOWN`].
    async fn state(&self, fp: &Fingerprint) -> CaState;
}
