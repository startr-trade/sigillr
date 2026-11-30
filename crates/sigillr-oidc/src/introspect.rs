//! The token introspection endpoint (`POST /oauth2/introspect`, RFC 7662, FEAT-029), on the
//! public host and as the certificate host's mTLS alias, for confidential clients only.
//!
//! A token is active only when its signature and `exp` hold (access) or it is unused
//! (refresh), neither it nor its grant is revoked, the grant is before its end and not idle,
//! and its login key passes [`LoginCheck::recheck_key`] now. Any refusal, including no answer
//! (the index unreachable, a CA's answer missing), reads inactive: introspection fails closed
//! and never ends the grant. The active answer is exactly `active`, `sub`, `client_id`, `scope`
//! and `exp`; the inactive one is exactly `{"active":false}`, for an unknown token, an expired
//! one and another client's alike (no oracle).

use std::collections::HashMap;
use std::sync::Arc;

use axum::Extension;
use axum::extract::{Form, State};
use axum::response::{IntoResponse, Response};
use http::HeaderMap;
use serde_json::{Value, json};
use sigillr_account::{CaChecks, LoginCheck};
use sigillr_private::TokenState;
use sigillr_web::ConnInfo;
use time::OffsetDateTime;

use crate::Provider;
use crate::client_auth::ClientAuthError;
use crate::clients::{AuthMethod, ClientType};
use crate::revoke::{client_of, hint_of, store_unavailable, token_of};
use crate::token::{client_auth_error, uncached};
use crate::token_lookup::{PresentedToken, classify};

/// An introspection answer (RFC 7662 §2.2): `active`, and only when it is true `sub`,
/// `client_id`, `scope` and `exp`; nothing else (R-2, B-044).
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct IntrospectionResponse {
    /// Whether the token is active.
    pub active: bool,
    /// The user_id.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sub: Option<String>,
    /// The client the token was issued to.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,
    /// The scopes, space-separated.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    /// When the token stops being active, in Unix seconds.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exp: Option<i64>,
}

/// The active answer: exactly these five members (R-2, B-044).
pub(crate) fn active_body(sub: &str, client_id: &str, scope: &str, exp: OffsetDateTime) -> Value {
    to_value(IntrospectionResponse {
        active: true,
        sub: Some(sub.to_owned()),
        client_id: Some(client_id.to_owned()),
        scope: Some(scope.to_owned()),
        exp: Some(exp.unix_timestamp()),
    })
}

/// The inactive answer.
pub(crate) fn inactive_body() -> Value {
    to_value(IntrospectionResponse {
        active: false,
        sub: None,
        client_id: None,
        scope: None,
        exp: None,
    })
}

fn to_value(r: IntrospectionResponse) -> Value {
    serde_json::to_value(r).unwrap_or_else(|_| json!({ "active": false }))
}

/// Whether client `me` may introspect a token issued to `client_id` for the audiences `aud`:
/// its own token, or one whose audience names it (a resource server registered as a client).
pub(crate) fn may_introspect(me: &str, client_id: &str, aud: &[String]) -> bool {
    client_id == me || aud.iter().any(|a| a == me)
}

/// The grant-level rules on `st` at `now`: neither the token nor the grant revoked, the grant
/// before its end and used within `idle`.
pub(crate) fn grant_live(st: &TokenState, now: OffsetDateTime, idle: time::Duration) -> bool {
    !st.token_revoked && !st.grant_revoked && now < st.expires_at && now - st.last_used_at < idle
}

fn answer(p: &Provider, body: Option<Value>) -> Response {
    p.account.metrics.introspection(body.is_some());
    uncached(axum::Json(body.unwrap_or_else(inactive_body)).into_response())
}

/// `POST /oauth2/introspect`.
#[utoipa::path(
    post,
    path = "/oauth2/introspect",
    tag = "oidc",
    operation_id = "introspect",
    description = "Token introspection (RFC 7662), for confidential clients only, on the \
                   certificate host's alias (`mtls_endpoint_aliases.introspection_endpoint`) \
                   over mTLS. A client may introspect its own tokens, and tokens whose audience \
                   names it. An active token is answered with exactly `active`, `sub` (the \
                   user_id), `client_id`, `scope` and `exp`; anything else (unknown, expired, \
                   revoked, its grant or login key revoked, idle, another client's, or not \
                   vouched for now) is exactly `{\"active\":false}`. Never cached. Limited per \
                   client (`SIGILLR_OIDC_CLIENT_RPS`).",
    request_body(content = crate::revoke::PresentedTokenForm, content_type = "application/x-www-form-urlencoded"),
    responses(
        (status = 200, description = "Whether the token is active and, if it is, only `sub`, `client_id`, `scope` and `exp`.", body = IntrospectionResponse),
        (status = 400, description = "`invalid_request` (no `token`, or a confidential client on the public host) or `invalid_dpop_proof`", body = crate::token::OAuthError),
        (status = 401, description = "`invalid_client`, also for a public client", body = crate::token::OAuthError),
        (status = 429, description = "Over the client's request rate (with `Retry-After`)", body = crate::token::OAuthError),
        (status = 503, description = "`temporarily_unavailable` (with `Retry-After`): the private store cannot be reached", body = crate::token::OAuthError)
    )
)]
pub async fn introspect(
    State(p): State<Arc<Provider>>,
    conn: Option<Extension<ConnInfo>>,
    headers: HeaderMap,
    Form(form): Form<HashMap<String, String>>,
) -> Response {
    let conn = conn.as_ref().map(|c| &c.0);
    let auth = match client_of(&p, conn, &headers, &form, "/oauth2/introspect").await {
        Ok(a) => a,
        Err(res) => return *res,
    };
    if auth.client.client_type == ClientType::Public || auth.client.auth_method == AuthMethod::None
    {
        tracing::info!(client_id = %auth.client.client_id, "introspection refused: a public client");
        return client_auth_error(&ClientAuthError::InvalidClient(
            "introspection is for confidential clients",
        ));
    }
    let raw = match token_of(&form) {
        Ok(t) => t,
        Err(res) => return *res,
    };
    let me = auth.client.client_id.as_str();
    let now = p.account.clock.now();
    let idle = p.cfg.flow.refresh_idle;
    let state = p.account.private.token_state();
    // The token's state and the `exp` and `scope` to answer with, if the stored rules hold.
    let found = match classify(&p, raw, hint_of(&form)).await {
        None => None,
        Some(PresentedToken::Access {
            jti,
            client_id,
            aud,
            scope,
            exp,
            ..
        }) => {
            if !may_introspect(me, &client_id, &aud) {
                None
            } else {
                match state.access(&jti).await {
                    Ok(Some(st)) if st.client_id == client_id && grant_live(&st, now, idle) => {
                        Some((st, exp, scope))
                    }
                    Ok(_) => None,
                    Err(e) => return store_unavailable(&e),
                }
            }
        }
        Some(PresentedToken::Refresh { hash }) => match state.refresh(&hash).await {
            Ok(Some((st, used)))
                if !used
                    && may_introspect(me, &st.client_id, &[])
                    && grant_live(&st, now, idle) =>
            {
                let exp = st.expires_at.min(st.last_used_at + idle);
                let scope = st.scopes.join(" ");
                Some((st, exp, scope))
            }
            Ok(_) => None,
            Err(e) => return store_unavailable(&e),
        },
    };
    let Some((st, exp, scope)) = found else {
        return answer(&p, None);
    };
    // The login key, as the refresh re-checks it; any refusal or no answer is inactive.
    let check = LoginCheck::new(
        p.account.index.clone(),
        Arc::clone(&p.person_trust),
        Arc::new(CaChecks::new(Arc::clone(&p.account))),
        Arc::clone(&p.account.clock),
    );
    if let Err(why) = check.recheck_key(&st.user_id, &st.login_key).await {
        tracing::info!(grant_id = %st.grant_id, refusal = ?why, "introspection: login key not vouched for");
        return answer(&p, None);
    }
    answer(
        &p,
        Some(active_body(st.user_id.as_str(), &st.client_id, &scope, exp)),
    )
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::str::FromStr;

    use sigillr_model::{Fingerprint, UserId};
    use sigillr_private::GrantId;
    use time::Duration;
    use time::macros::datetime;

    use super::*;

    /// R-2 support (B-044): the active answer has exactly `active`, `sub`, `client_id`,
    /// `scope` and `exp`, and the inactive one exactly `active`; a client may introspect only
    /// its own token or one whose audience names it.
    #[test]
    fn introspection_active_has_exactly_five_members() {
        let exp = datetime!(2026-12-01 00:00 UTC);
        let body = active_body("alice", "server", "openid offline_access", exp);
        let keys: BTreeSet<&str> = body
            .as_object()
            .expect("an object")
            .keys()
            .map(String::as_str)
            .collect();
        assert_eq!(
            keys,
            BTreeSet::from(["active", "sub", "client_id", "scope", "exp"])
        );
        assert_eq!(body["active"], true);
        assert_eq!(body["sub"], "alice");
        assert_eq!(body["exp"], exp.unix_timestamp());
        assert_eq!(inactive_body().to_string(), r#"{"active":false}"#);

        assert!(may_introspect("server", "server", &[]));
        assert!(may_introspect("rs", "server", &["rs".to_owned()]));
        assert!(!may_introspect("other", "server", &["rs".to_owned()]));
    }

    /// R-3 support: the stored rules: a revoked token or grant, a grant at its end or idle
    /// for the policy's limit is not live.
    #[test]
    fn introspection_grant_rules() {
        let now = datetime!(2026-11-30 12:00 UTC);
        let live = TokenState {
            grant_id: GrantId::from_str("00000000-0000-0000-0000-000000000000")
                .expect("a grant id"),
            client_id: "server".to_owned(),
            user_id: UserId::from_registry("alice").expect("a user id"),
            scopes: vec!["openid".to_owned()],
            login_key: Fingerprint::from_str(&format!("sha256:{}", "ab".repeat(32)))
                .expect("a fingerprint"),
            last_used_at: now - Duration::days(1),
            expires_at: now + Duration::days(29),
            grant_revoked: false,
            token_revoked: false,
        };
        let idle = Duration::days(7);
        assert!(grant_live(&live, now, idle));
        let with = |f: fn(&mut TokenState)| {
            let mut s = live.clone();
            f(&mut s);
            s
        };
        assert!(!grant_live(&with(|s| s.token_revoked = true), now, idle));
        assert!(!grant_live(&with(|s| s.grant_revoked = true), now, idle));
        assert!(!grant_live(&live, live.expires_at, idle), "at its end");
        assert!(!grant_live(&live, live.last_used_at + idle, idle), "idle");
    }
}
