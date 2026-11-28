//! The CA status of CA-issued keys in lookup answers (FEAT-017 T10): where it comes from.
//!
//! The service implements [`CaStatusSource`] over the private store's `ca_status` table. A key
//! whose status cannot be read (no row, a stale row, the private store down, or no source
//! configured) answers `unknown`, never `good`. Self-signed keys carry no CA status.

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
}

/// Where lookups read a CA-issued key's revocation status.
#[async_trait]
pub trait CaStatusSource: Send + Sync {
    /// The status of the key `fp`; anything unreadable is [`CaVerdict::Unknown`].
    async fn status(&self, fp: &Fingerprint) -> CaVerdict;
}
