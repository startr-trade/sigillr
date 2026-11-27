//! The refresh grant (FEAT-020, ADR-0003): the first refresh token at the code exchange, and
//! the refresh itself.
//!
//! A refresh token is single-use and rotates on every refresh; a used one presented again ends
//! the whole grant ([`sigillr_private::RefreshTokens::rotate`]). A grant ends after
//! `SIGILLR_REFRESH_IDLE` without a refresh, or at its `expires_at`, the earlier of
//! `SIGILLR_REFRESH_ABSOLUTE` after login and the login certificate's end. Before every rotation
//! the login key is checked again in the registry, and a CA-issued key with its CA; a key that
//! is no longer usable ends the grant, and a CA status without a fresh answer refuses with `503`
//! and changes nothing, so the same token works once the CA answers.

use sigillr_private::{Grant, RefreshToken};
use time::Duration;

use crate::Provider;
use crate::authorize::OidcError;
use crate::client_auth::Binding;
use crate::tokens::LifetimeError;

/// The decided idle limit (ADR-0003); a setting may only shorten it (Q-28).
pub const MAX_REFRESH_IDLE: Duration = Duration::days(7);

/// The decided absolute limit (ADR-0003); a setting may only shorten it (Q-28).
pub const MAX_REFRESH_ABSOLUTE: Duration = Duration::days(30);

/// The refresh limits `(idle, absolute)`, refused when one is not positive or is longer than its
/// decided bound (7 d, 30 d).
pub fn refresh_limits(
    idle: Duration,
    absolute: Duration,
) -> Result<(Duration, Duration), LifetimeError> {
    let check = |d: Duration, max: Duration, env: &'static str, bound: &'static str| {
        if d <= Duration::ZERO {
            Err(LifetimeError::NotPositive(env))
        } else if d > max {
            Err(LifetimeError::TooLong(env, bound))
        } else {
            Ok(d)
        }
    };
    Ok((
        check(idle, MAX_REFRESH_IDLE, "SIGILLR_REFRESH_IDLE", "7d")?,
        check(
            absolute,
            MAX_REFRESH_ABSOLUTE,
            "SIGILLR_REFRESH_ABSOLUTE",
            "30d",
        )?,
    ))
}

/// The first refresh token of a grant just made at the code exchange. A DPoP binding (a public
/// client) is recorded on the grant first, so the grant's refreshes need a proof from that key.
pub async fn issue_first(
    p: &Provider,
    grant: &Grant,
    binding: &Binding,
) -> Result<RefreshToken, OidcError> {
    let store = &p.account.private;
    if let Binding::Dpop { jkt } = binding {
        store
            .grants()
            .set_dpop_jkt(grant.id, jkt)
            .await
            .map_err(|e| {
                tracing::warn!(error = %e, grant_id = %grant.id, "grant DPoP key not recorded");
                OidcError::Unavailable
            })?;
    }
    let token = store
        .refresh_tokens()
        .issue(grant.id, p.account.clock.now())
        .await
        .map_err(|e| {
            tracing::warn!(error = %e, grant_id = %grant.id, "refresh token not issued");
            OidcError::Unavailable
        })?;
    Ok(token)
}
