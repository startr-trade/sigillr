//! Provisional registrations in lookups (FTR-022): a sign-up held in the private store, not
//! published yet, answers lookups with the status `provisional`. The service's source reads the
//! private store; a mirror has none (it answers `key_not_found` for such a key).

use sigillr_model::{Fingerprint, KeyRecord, Kind, UserId};
use time::OffsetDateTime;

/// A provisional registration a lookup found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProvisionalHit {
    /// The held user_id.
    pub user_id: UserId,
    /// Person or organisation.
    pub kind: Kind,
    /// The key as its record will hold it.
    pub key: KeyRecord,
    /// When the registration is deleted unless published; an answer is cached no longer.
    pub expires_at: OffsetDateTime,
}

/// Where lookups find provisional registrations. `Err(())`: the store cannot be read (the
/// lookup answers as if none were held).
#[tonic::async_trait]
pub trait ProvisionalSource: Send + Sync {
    /// The registration that holds the key `fp`.
    async fn by_fingerprint(&self, fp: &Fingerprint) -> Result<Option<ProvisionalHit>, ()>;
    /// The registration that holds the user_id `id`.
    async fn by_user_id(&self, id: &UserId) -> Result<Option<ProvisionalHit>, ()>;
}
