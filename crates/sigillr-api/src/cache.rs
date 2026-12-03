//! How long an answer may be cached.

use std::time::Duration;

use sigillr_model::KeyRecord;
use time::OffsetDateTime;

/// `secs` cut to the seconds until `r`'s proof ends (FTR-030), so no answer is cached past the
/// moment its level turns `self-asserted`.
pub fn cut_to_proof(secs: u32, r: &sigillr_model::IdentityRecord, now: OffsetDateTime) -> u32 {
    match &r.proof {
        Some(p) if p.expires_at > now => {
            let until = (p.expires_at - now).whole_seconds();
            secs.min(u32::try_from(until.max(0)).unwrap_or(u32::MAX))
        }
        _ => secs,
    }
}

/// The cache lifetime of an answer about `keys` at `now`, in whole seconds: the configured
/// lifetime, cut to the seconds until the earliest future `not_before`, `not_after` or binding
/// end (FTR-022) among `keys`, so no answer is cached past a key's next status change from time
/// alone. Floor 0.
pub fn max_age(configured: Duration, now: OffsetDateTime, keys: &[&KeyRecord]) -> u32 {
    let mut secs = u32::try_from(configured.as_secs()).unwrap_or(u32::MAX);
    let edges = keys
        .iter()
        .flat_map(|k| [Some(k.not_before), k.not_after, k.binding_until])
        .flatten()
        .filter(|edge| *edge > now);
    for edge in edges {
        let until = (edge - now).whole_seconds();
        let until = u32::try_from(until.max(0)).unwrap_or(u32::MAX);
        secs = secs.min(until);
    }
    secs
}
