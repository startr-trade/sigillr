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

use std::collections::BTreeSet;
use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use sigillr_account::{CaChecks, LoginCheck, Refusal};
use sigillr_model::{Actor, AuditEvent, Subject};
use sigillr_pki::crypto::random_bytes;
use sigillr_private::{
    Grant, NewAccessToken, RefreshPolicy, RefreshRefusal, RefreshToken, RevokeReason, RotateOutcome,
};
use time::Duration;
use url::Url;

use crate::Provider;
use crate::authorize::OidcError;
use crate::client_auth::{Binding, ClientAuth};
use crate::clients::{AuthMethod, ClientId, ClientType};
use crate::jws::{Alg, peek_header};
use crate::rs::AT_TYP;
use crate::token::{OAuthError, TokenResponse, token_type};
use crate::tokens::{LifetimeError, Scope, access_token_claims, scope_text};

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

/// What a refresh answered.
#[derive(Debug)]
pub enum RefreshOutcome {
    /// A new access token and the next refresh token; the presented one is used.
    Issued(TokenResponse),
    /// `400`: `invalid_grant` or `invalid_scope`.
    Refused(OAuthError),
    /// `503 temporarily_unavailable` with `Retry-After`: nothing was revoked or rotated, so the
    /// same refresh token can be presented again.
    Unavailable {
        /// How long the client should wait.
        retry_after: Duration,
    },
}

/// The answer the client is asked to retry after.
const RETRY_AFTER: Duration = Duration::seconds(60);

/// What the person is told when their authorisation is over (R-3).
const ENDED: &str = "the authorisation has ended; log in again";

fn refused(error: &str, description: &str) -> RefreshOutcome {
    RefreshOutcome::Refused(OAuthError {
        error: error.to_owned(),
        error_description: description.to_owned(),
    })
}

fn unavailable() -> RefreshOutcome {
    RefreshOutcome::Unavailable {
        retry_after: RETRY_AFTER,
    }
}

/// `sigillr_oidc_refresh_total{result}`; no identifying label.
fn counted(result: &'static str) {
    tracing::info!(target: "sigillr_oidc_refresh_total", result, "refresh");
}

fn is_public(auth: &ClientAuth) -> bool {
    auth.client.client_type == ClientType::Public || auth.client.auth_method == AuthMethod::None
}

fn audit(p: &Provider, kind: &'static str, grant: &Grant, why: Option<RevokeReason>) {
    tracing::info!(
        grant_id = %grant.id,
        reason = why.map(|r| r.as_str()),
        kind,
        "audited"
    );
    p.account.audit.emit(AuditEvent {
        kind,
        at: p.account.clock.now(),
        actor: Actor::Service,
        subjects: vec![
            Subject::Client(grant.client_id.clone()),
            Subject::Grant(grant.id.to_string()),
        ],
        correlation_id: None,
    });
}

/// The grant ended because its login key is no longer usable: revoke it with `why`, then
/// `invalid_grant`. A failed revoke is logged; the refresh is refused either way.
async fn end_for_key(p: &Provider, grant: &Grant, why: RevokeReason) -> RefreshOutcome {
    let now = p.account.clock.now();
    match p.account.private.grants().revoke(grant.id, why, now).await {
        Ok(true) => audit(p, "oidc.grant_revoked", grant, Some(why)),
        Ok(false) => {}
        Err(e) => tracing::warn!(error = %e, grant_id = %grant.id, "grant not revoked"),
    }
    counted("key_refused");
    tracing::info!(grant_id = %grant.id, reason = why.as_str(), "refresh refused: login key");
    refused("invalid_grant", ENDED)
}

/// What a refused login-key re-check does to the refresh.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum KeyRefused {
    /// End the grant with this reason, then `invalid_grant`.
    End(RevokeReason),
    /// The key's certificate is on hold (FTR-013): `invalid_grant`, the grant kept.
    Held,
    /// The login key's binding has lapsed (FTR-022): `invalid_grant`, the grant kept, so the
    /// same refresh token works again once the owner confirms the key by logging in.
    Lapsed,
    /// No fresh answer, or the store is down: `503`, nothing changes.
    Defer,
}

fn key_refused(why: &Refusal) -> KeyRefused {
    match why {
        Refusal::NotBound | Refusal::KeyRevoked | Refusal::KeyExpired { .. } => {
            KeyRefused::End(RevokeReason::KeyRevoked)
        }
        Refusal::IdentityNotActive => KeyRefused::End(RevokeReason::IdentityDisabled),
        // `CaChecks::check_bound` has already published the CA's revocation.
        Refusal::RevokedByCa => KeyRefused::End(RevokeReason::CaRevoked),
        Refusal::HeldByCa => KeyRefused::Held,
        Refusal::KeyLapsed { .. } => KeyRefused::Lapsed,
        // a parked key has no index row, so `recheck_key` reports `NotBound`; kept explicit
        Refusal::IdentityParked { .. } => KeyRefused::End(RevokeReason::KeyRevoked),
        // RevocationUnknown or Unavailable (the others are about a presented certificate and
        // are not answered here): unknown is never good, and nothing changes.
        _ => KeyRefused::Defer,
    }
}

/// The answer to a refresh while the login key's binding has lapsed (FTR-022).
fn lapsed_refusal() -> RefreshOutcome {
    refused("invalid_grant", "the login key's binding has lapsed")
}

/// The answer to a refresh while the login key's certificate is on hold (FTR-013).
fn held_refusal() -> RefreshOutcome {
    refused("invalid_grant", "the login key's certificate is on hold")
}

/// The refresh grant (`grant_type=refresh_token`) for an authenticated client.
///
/// 1. the client is authenticated by the caller ([`crate::authenticate`]);
/// 2. the token's grant ([`sigillr_private::RefreshTokens::grant_of`], read only) is this
///    client's, and for a public client the DPoP proof's key is the grant's;
/// 3. the login key is checked again ([`LoginCheck::recheck_key`]): a key no longer usable ends
///    the grant; a CA status without a fresh answer, or the index unreachable, is `503` and
///    changes nothing;
/// 4. a `scope` sent is a subset of the grant's, and a `resource` sent is the grant's own (the
///    audience chosen at login; any other is `invalid_target`);
/// 5. the access token is signed first (so a rotation never happens without a token to hand
///    out), then the token is rotated: a reused one ends the grant, an ended or idle grant is
///    refused.
pub async fn refresh(
    p: &Provider,
    auth: &ClientAuth,
    presented: &str,
    scope: Option<&str>,
    resource: Option<&str>,
) -> RefreshOutcome {
    let store = &p.account.private;
    let client_id = auth.client.client_id.as_str();

    // 2. The grant, read only.
    let grant = match store.refresh_tokens().grant_of(presented).await {
        Ok(Some(g)) if g.client_id == client_id => g,
        Ok(Some(_)) => return refused("invalid_grant", "the refresh token is another client's"),
        Ok(None) => {
            counted("ended");
            return refused("invalid_grant", ENDED);
        }
        Err(e) => {
            tracing::warn!(error = %e, "refresh tokens unavailable");
            return unavailable();
        }
    };
    if is_public(auth) {
        let same_key = match (&auth.dpop, &grant.dpop_jkt) {
            (Some(proof), Some(jkt)) => &proof.jkt == jkt,
            _ => false,
        };
        if !same_key {
            tracing::info!(grant_id = %grant.id, "refresh refused: another DPoP key");
            return refused(
                "invalid_grant",
                "the refresh token is bound to another DPoP key",
            );
        }
    }

    // 3. Re-check the login key, before any lock: a CA check can take seconds.
    let check = LoginCheck::new(
        p.account.index.clone(),
        Arc::clone(&p.person_trust),
        Arc::new(CaChecks::new(Arc::clone(&p.account))),
        Arc::clone(&p.account.clock),
    );
    match check.recheck_key(&grant.user_id, &grant.login_key).await {
        Ok(()) => {}
        Err(why) => match key_refused(&why) {
            KeyRefused::End(reason) => return end_for_key(p, &grant, reason).await,
            KeyRefused::Held => {
                // FTR-013: the grant is kept and no logout notice is sent; the same refresh
                // token works again once the CA lifts the hold.
                counted("held");
                tracing::info!(grant_id = %grant.id, "refresh refused: login key on hold");
                return held_refusal();
            }
            KeyRefused::Lapsed => {
                // FTR-022: the grant is kept; a login with the key confirms it again.
                counted("lapsed");
                tracing::info!(grant_id = %grant.id, "refresh refused: login key binding lapsed");
                return lapsed_refusal();
            }
            KeyRefused::Defer => {
                counted("unknown");
                tracing::info!(grant_id = %grant.id, refusal = ?why, "refresh deferred: no fresh answer");
                return unavailable();
            }
        },
    }

    // 4. The scopes of the new access token: those asked for, a subset of the grant's.
    let granted: BTreeSet<Scope> = grant
        .scopes
        .iter()
        .filter_map(|s| Scope::from_name(s))
        .collect();
    let scopes: BTreeSet<Scope> = match scope {
        None => granted,
        Some(text) => {
            let mut asked = BTreeSet::new();
            for name in text.split(' ').filter(|n| !n.is_empty()) {
                match Scope::from_name(name).filter(|s| granted.contains(s)) {
                    Some(s) => {
                        asked.insert(s);
                    }
                    None => {
                        return refused(
                            "invalid_scope",
                            "scope must be a subset of the scopes granted",
                        );
                    }
                }
            }
            if asked.is_empty() {
                return refused(
                    "invalid_scope",
                    "scope must be a subset of the scopes granted",
                );
            }
            asked
        }
    };

    // Signing readiness: sign before rotating, so a rotated token is never lost to a signing
    // failure (the client's next refresh with the old token would be a reuse).
    let now = p.account.clock.now();
    let life = &p.cfg.flow.lifetimes;
    // The audience chosen at login, kept on the grant (MNT-006); a grant without one (made
    // before it was kept) has the client's first allowed resource, as it always had.
    let aud: Url = match grant.resource.as_deref().and_then(|r| r.parse().ok()) {
        Some(r) => r,
        None => auth
            .client
            .allowed_resources
            .first()
            .cloned()
            .unwrap_or_else(|| p.cfg.issuer.clone()),
    };
    if let Some(asked) = resource
        && Url::parse(asked).ok().as_ref() != Some(&aud)
    {
        tracing::info!(grant_id = %grant.id, "refresh refused: another resource");
        return refused(
            "invalid_target",
            "the resource must be the one the authorization was granted for",
        );
    }
    let jti = URL_SAFE_NO_PAD.encode(random_bytes::<16>());
    let claims = access_token_claims(
        &p.cfg.issuer,
        &grant.user_id,
        &aud,
        &ClientId(client_id.to_owned()),
        &scopes,
        &jti,
        now,
        life,
        &auth.binding,
    );
    let access_token = match p.keys.sign(Alg::ES256, Some(AT_TYP), &claims).await {
        Ok(t) => t,
        Err(e) => {
            tracing::warn!(error = %e, grant_id = %grant.id, "no signing key; nothing rotated");
            return unavailable();
        }
    };

    // 5. Rotate.
    let policy = RefreshPolicy {
        idle: p.cfg.flow.refresh_idle,
    };
    let rotated = match store.refresh_tokens().rotate(presented, &policy, now).await {
        Ok(o) => o,
        Err(e) => {
            tracing::warn!(error = %e, grant_id = %grant.id, "refresh not rotated");
            return unavailable();
        }
    };
    match rotated {
        RotateOutcome::Rotated { token, grant } => {
            let kid = peek_header(&access_token)
                .ok()
                .and_then(|h| h.get("kid").and_then(|k| k.as_str()).map(str::to_owned))
                .unwrap_or_default();
            let row = NewAccessToken {
                jti: jti.clone(),
                client_id: client_id.to_owned(),
                kid,
                issued_at: now,
                expires_at: now + life.access_token,
            };
            // The rotation is committed: the new refresh token is handed out even if the access
            // token's row is not written (that token is then refused by userinfo).
            if let Err(e) = store.access_tokens().insert(grant.id, &row).await {
                tracing::warn!(error = %e, grant_id = %grant.id, "access token row not written");
            }
            counted("issued");
            tracing::info!(grant_id = %grant.id, jti = %jti, "refreshed");
            RefreshOutcome::Issued(TokenResponse {
                access_token,
                token_type: token_type(&auth.binding).to_owned(),
                expires_in: life.access_token.whole_seconds(),
                id_token: None,
                refresh_token: Some(token.expose().to_owned()),
                scope: scope_text(&scopes),
            })
        }
        RotateOutcome::Reused { grant } => {
            counted("reused");
            audit(
                p,
                "oidc.refresh_reuse",
                &grant,
                Some(RevokeReason::TokenReuse),
            );
            refused("invalid_grant", ENDED)
        }
        RotateOutcome::Refused { grant, why } => {
            if why == RefreshRefusal::Idle {
                audit(p, "oidc.grant_revoked", &grant, Some(RevokeReason::Idle));
            }
            counted("ended");
            tracing::info!(grant_id = %grant.id, why = ?why, "refresh refused: grant ended");
            refused("invalid_grant", ENDED)
        }
        RotateOutcome::Unknown => {
            counted("ended");
            refused("invalid_grant", ENDED)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// FTR-013 R-1: a hold refuses the refresh with `invalid_grant` and keeps the grant (it is
    /// not ended, unlike a final revocation), so renewal works again once the hold is lifted.
    #[test]
    fn refresh_refused_during_hold_keeps_grant() {
        assert_eq!(key_refused(&Refusal::HeldByCa), KeyRefused::Held);
        assert_eq!(
            key_refused(&Refusal::RevokedByCa),
            KeyRefused::End(RevokeReason::CaRevoked)
        );
        assert_eq!(key_refused(&Refusal::RevocationUnknown), KeyRefused::Defer);
        let RefreshOutcome::Refused(e) = held_refusal() else {
            panic!("a hold is a refusal, not a 503");
        };
        assert_eq!(e.error, "invalid_grant");
        assert_eq!(
            e.error_description,
            "the login key's certificate is on hold"
        );
    }

    /// FTR-022: a lapsed login key refuses the refresh with `invalid_grant` and keeps the grant;
    /// with the wildcard (`Defer`) it would be a 503 for ever.
    #[test]
    fn lapsed_key_refresh_is_refused_and_grant_kept() {
        let since = time::OffsetDateTime::UNIX_EPOCH;
        assert_eq!(
            key_refused(&Refusal::KeyLapsed { since }),
            KeyRefused::Lapsed
        );
        assert_eq!(
            key_refused(&Refusal::IdentityParked {
                since,
                last_status: sigillr_model::EffectiveKeyStatus::Lapsed
            }),
            KeyRefused::End(RevokeReason::KeyRevoked)
        );
        let RefreshOutcome::Refused(e) = lapsed_refusal() else {
            panic!("a lapse is a refusal, not a 503");
        };
        assert_eq!(e.error, "invalid_grant");
        assert_eq!(e.error_description, "the login key's binding has lapsed");
    }
}
