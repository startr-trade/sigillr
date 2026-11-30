//! The token revocation endpoint (`POST /oauth2/revoke`, RFC 7009, FEAT-029), on the public
//! host and as the certificate host's mTLS alias, authenticated as at the token endpoint.
//!
//! A refresh token ends its grant ([`RevokeReason::ClientRevoked`], which also marks the
//! grant's access tokens revoked and sends no logout); an access token is revoked on its own.
//! A token that is not recognised, expired, or another client's is answered `200` exactly like
//! a revoked one and nothing changes (RFC 7009 §2.2: no oracle). The token is never logged.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Instant;

use axum::Extension;
use axum::extract::{Form, State};
use axum::response::{IntoResponse, Response};
use http::header::{HeaderValue, RETRY_AFTER};
use http::{HeaderMap, Method, StatusCode};
use sigillr_private::{PrivateError, RevokeReason};
use sigillr_telemetry::TokenKind;
use sigillr_web::ConnInfo;

use crate::Provider;
use crate::client_auth::{ClientAuth, ClientRequest, authenticate};
use crate::token::{client_auth_error, endpoint, oauth_error, uncached};
use crate::token_lookup::{PresentedToken, TokenTypeHint, classify};

/// The form of a revocation (RFC 7009 §2.1) or an introspection (RFC 7662 §2.1).
#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
pub struct PresentedTokenForm {
    /// The token.
    pub token: String,
    /// `access_token` or `refresh_token`: which kind to look for first. Any other value is
    /// ignored.
    pub token_type_hint: Option<String>,
    /// The client (a public client always sends it; an mTLS client names itself).
    pub client_id: Option<String>,
    /// `urn:ietf:params:oauth:client-assertion-type:jwt-bearer` (`private_key_jwt`).
    pub client_assertion_type: Option<String>,
    /// The client assertion (`private_key_jwt`).
    pub client_assertion: Option<String>,
}

/// Authenticates the client of a revocation or introspection at `path`, then takes one
/// request from its rate. The error answer is complete.
pub(crate) async fn client_of(
    p: &Provider,
    conn: Option<&ConnInfo>,
    headers: &HeaderMap,
    form: &HashMap<String, String>,
    path: &str,
) -> Result<ClientAuth, Box<Response>> {
    let url = endpoint(p, conn, path);
    let auth = authenticate(
        p,
        ClientRequest {
            conn,
            headers,
            method: &Method::POST,
            endpoint: &url,
            form,
        },
    )
    .await
    .map_err(|e| {
        tracing::info!(error = e.code(), path, "client authentication refused");
        Box::new(client_auth_error(&e))
    })?;
    if let Err(wait) = p
        .limiter
        .check(auth.client.client_id.as_str(), Instant::now())
    {
        tracing::info!(client_id = %auth.client.client_id, path, "client over its request rate");
        return Err(Box::new(too_many(wait)));
    }
    Ok(auth)
}

/// `429` with `Retry-After` in whole seconds, at least one.
fn too_many(wait: std::time::Duration) -> Response {
    let mut res = oauth_error(
        StatusCode::TOO_MANY_REQUESTS,
        "temporarily_unavailable",
        "too many requests from this client; retry later",
    );
    let secs = wait.as_secs() + u64::from(wait.subsec_nanos() > 0);
    if let Ok(v) = HeaderValue::from_str(&secs.max(1).to_string()) {
        res.headers_mut().insert(RETRY_AFTER, v);
    }
    res
}

/// `503` with `Retry-After: 5`: the private store cannot be reached.
pub(crate) fn store_unavailable(e: &PrivateError) -> Response {
    tracing::warn!(error = %e, "private store unavailable");
    let mut res = oauth_error(
        StatusCode::SERVICE_UNAVAILABLE,
        "temporarily_unavailable",
        "try again later",
    );
    res.headers_mut()
        .insert(RETRY_AFTER, HeaderValue::from_static("5"));
    res
}

/// The `token` field, or the `400 invalid_request` answer.
pub(crate) fn token_of(form: &HashMap<String, String>) -> Result<&str, Box<Response>> {
    form.get("token")
        .map(String::as_str)
        .filter(|t| !t.is_empty())
        .ok_or_else(|| {
            Box::new(oauth_error(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                "token is required",
            ))
        })
}

/// The `token_type_hint` field, an unknown one ignored.
pub(crate) fn hint_of(form: &HashMap<String, String>) -> Option<TokenTypeHint> {
    form.get("token_type_hint")
        .and_then(|h| TokenTypeHint::parse(h))
}

fn done() -> Response {
    uncached(StatusCode::OK.into_response())
}

/// `POST /oauth2/revoke`.
#[utoipa::path(
    post,
    path = "/oauth2/revoke",
    tag = "oidc",
    operation_id = "revoke",
    description = "Token revocation (RFC 7009). The client authenticates as at the token \
                   endpoint: a public client on the public host with `client_id` and a DPoP \
                   proof, a confidential client on the certificate host's alias \
                   (`mtls_endpoint_aliases.revocation_endpoint`) over mTLS. A refresh token ends \
                   the whole authorisation, its access tokens included; an access token is \
                   revoked on its own. An unknown, expired or another client's token is \
                   answered the same `200` and changes nothing. Limited per client \
                   (`SIGILLR_OIDC_CLIENT_RPS`).",
    request_body(content = PresentedTokenForm, content_type = "application/x-www-form-urlencoded"),
    responses(
        (status = 200, description = "Revoked, or nothing to revoke; the body is empty."),
        (status = 400, description = "`invalid_request` (no `token`, or a confidential client on the public host) or `invalid_dpop_proof`", body = crate::token::OAuthError),
        (status = 401, description = "`invalid_client`", body = crate::token::OAuthError),
        (status = 429, description = "Over the client's request rate (with `Retry-After`)", body = crate::token::OAuthError),
        (status = 503, description = "`temporarily_unavailable` (with `Retry-After`): the private store cannot be reached", body = crate::token::OAuthError)
    )
)]
pub async fn revoke(
    State(p): State<Arc<Provider>>,
    conn: Option<Extension<ConnInfo>>,
    headers: HeaderMap,
    Form(form): Form<HashMap<String, String>>,
) -> Response {
    let conn = conn.as_ref().map(|c| &c.0);
    let auth = match client_of(&p, conn, &headers, &form, "/oauth2/revoke").await {
        Ok(a) => a,
        Err(res) => return *res,
    };
    let raw = match token_of(&form) {
        Ok(t) => t,
        Err(res) => return *res,
    };
    let me = auth.client.client_id.as_str();
    let now = p.account.clock.now();
    let state = p.account.private.token_state();
    match classify(&p, raw, hint_of(&form)).await {
        None => done(),
        Some(PresentedToken::Access { jti, .. }) => match state.access(&jti).await {
            Ok(Some(st)) if st.client_id == me => match state.revoke_access(&jti, now).await {
                Ok(changed) => {
                    if changed {
                        p.account.metrics.token_revocation(TokenKind::Access);
                    }
                    done()
                }
                Err(e) => store_unavailable(&e),
            },
            Ok(_) => done(),
            Err(e) => store_unavailable(&e),
        },
        Some(PresentedToken::Refresh { hash }) => match state.refresh(&hash).await {
            Ok(Some((st, _))) if st.client_id == me => {
                match p
                    .account
                    .private
                    .grants()
                    .revoke(st.grant_id, RevokeReason::ClientRevoked, now)
                    .await
                {
                    Ok(changed) => {
                        if changed {
                            p.account.metrics.token_revocation(TokenKind::Refresh);
                            tracing::info!(grant_id = %st.grant_id, client_id = me, "grant revoked by its client");
                        }
                        done()
                    }
                    Err(e) => store_unavailable(&e),
                }
            }
            Ok(_) => done(),
            Err(e) => store_unavailable(&e),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// R-1 support: an unknown `token_type_hint` is ignored, never an error (RFC 7009 §2.1);
    /// a missing token is `invalid_request`.
    #[test]
    fn revoke_unknown_hint_ignored() {
        let form = |pairs: &[(&str, &str)]| -> HashMap<String, String> {
            pairs
                .iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .collect()
        };
        assert_eq!(hint_of(&form(&[("token_type_hint", "id_token")])), None);
        assert_eq!(hint_of(&form(&[("token_type_hint", "")])), None);
        assert_eq!(hint_of(&form(&[])), None);
        assert_eq!(
            hint_of(&form(&[("token_type_hint", "refresh_token")])),
            Some(TokenTypeHint::RefreshToken)
        );
        assert_eq!(
            hint_of(&form(&[("token_type_hint", "access_token")])),
            Some(TokenTypeHint::AccessToken)
        );
        assert!(token_of(&form(&[("token", "x"), ("token_type_hint", "bogus")])).is_ok());
        let res = token_of(&form(&[("token_type_hint", "bogus")])).expect_err("no token");
        assert_eq!(res.status(), StatusCode::BAD_REQUEST);
        let res = token_of(&form(&[("token", "")])).expect_err("empty token");
        assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    }
}
