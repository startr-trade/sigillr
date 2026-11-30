//! Userinfo (R-4), `GET` or `POST /oauth2/userinfo`: on the public host for DPoP-bound tokens
//! and on the certificate host's alias for certificate-bound ones. The token must pass
//! [`crate::rs::verify_bound_token`] with the issuer as its audience, and its row must be present
//! with neither it (FEAT-029) nor its grant revoked. The body is exactly `{"sub":"<user_id>"}`.
//! Any origin may read it; nothing is cached. A failure is `401` with `WWW-Authenticate`.

use std::sync::Arc;

use axum::Extension;
use axum::extract::State;
use axum::response::{IntoResponse, Response};
use http::header::{AUTHORIZATION, HeaderValue, WWW_AUTHENTICATE};
use http::{HeaderMap, Method, StatusCode};
use serde_json::json;
use sigillr_pki::parse_client_cert;
use sigillr_web::{ConnInfo, HostRole};

use crate::Provider;
use crate::dpop::{DpopError, single_header, verify_proof};
use crate::rs::{Presented, verify_bound_token};
use crate::token::{endpoint, uncached};

/// What `sub` userinfo answers: the user_id only.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct UserInfo {
    /// The user_id.
    pub sub: String,
}

fn refused(dpop: bool) -> Response {
    let mut res = uncached(
        (
            StatusCode::UNAUTHORIZED,
            axum::Json(json!({ "error": "invalid_token" })),
        )
            .into_response(),
    );
    let challenge = if dpop {
        "DPoP error=\"invalid_token\", algs=\"ES256 RS256\""
    } else {
        "Bearer error=\"invalid_token\""
    };
    res.headers_mut()
        .insert(WWW_AUTHENTICATE, HeaderValue::from_static(challenge));
    res
}

fn unavailable() -> Response {
    uncached(
        (
            StatusCode::SERVICE_UNAVAILABLE,
            axum::Json(json!({ "error": "temporarily_unavailable" })),
        )
            .into_response(),
    )
}

/// `GET /oauth2/userinfo`.
#[utoipa::path(
    get,
    path = "/oauth2/userinfo",
    tag = "oidc",
    description = "OpenID Connect userinfo (R-4): only `sub`, the user_id. The access token is \
                   sender-constrained: `Authorization: DPoP` with a DPoP proof on the public \
                   host, or `Authorization: Bearer` over the TLS client certificate it is bound \
                   to on the certificate host's alias.",
    responses(
        (status = 200, description = "Exactly the user_id.", body = UserInfo),
        (status = 401, description = "No valid bound token; `WWW-Authenticate` says why."),
        (status = 503, description = "The private store or the keys cannot be reached."),
    )
)]
pub async fn userinfo_get(
    State(p): State<Arc<Provider>>,
    conn: Option<Extension<ConnInfo>>,
    headers: HeaderMap,
) -> Response {
    userinfo(&p, conn.as_ref().map(|c| &c.0), &headers, &Method::GET).await
}

/// `POST /oauth2/userinfo`.
#[utoipa::path(
    post,
    path = "/oauth2/userinfo",
    tag = "oidc",
    description = "As `GET /oauth2/userinfo`.",
    responses(
        (status = 200, description = "Exactly the user_id.", body = UserInfo),
        (status = 401, description = "No valid bound token; `WWW-Authenticate` says why."),
        (status = 503, description = "The private store or the keys cannot be reached."),
    )
)]
pub async fn userinfo_post(
    State(p): State<Arc<Provider>>,
    conn: Option<Extension<ConnInfo>>,
    headers: HeaderMap,
) -> Response {
    userinfo(&p, conn.as_ref().map(|c| &c.0), &headers, &Method::POST).await
}

async fn userinfo(
    p: &Provider,
    conn: Option<&ConnInfo>,
    headers: &HeaderMap,
    method: &Method,
) -> Response {
    let Some(auth) = headers.get(AUTHORIZATION).and_then(|v| v.to_str().ok()) else {
        return refused(false);
    };
    let (scheme, token) = auth.split_once(' ').unwrap_or((auth, ""));
    let token = token.trim();
    let dpop = scheme.eq_ignore_ascii_case("dpop");
    if token.is_empty() || !(dpop || scheme.eq_ignore_ascii_case("bearer")) {
        return refused(dpop);
    }
    let url = endpoint(p, conn, "/oauth2/userinfo");
    let proof = if dpop {
        let header = match single_header(headers) {
            Ok(h) => h,
            Err(_) => return refused(true),
        };
        match verify_proof(p, header, method, &url, Some(token)).await {
            Ok(proof) => Some(proof),
            Err(DpopError::Unavailable) => return unavailable(),
            Err(e) => {
                tracing::info!(error = %e, "userinfo DPoP proof refused");
                return refused(true);
            }
        }
    } else {
        None
    };
    let presented = match &proof {
        Some(proof) => Presented::Dpop { proof },
        None => Presented::Bearer {
            tls_cert_sha256: conn
                .filter(|c| c.role == HostRole::Certificate)
                .and_then(|c| c.chain.as_deref())
                .and_then(|chain| parse_client_cert(chain).ok())
                .map(|c| c.cert_sha256),
        },
    };
    let jwks = match p.keys.jwks().await {
        Ok(j) => j,
        Err(e) => {
            tracing::warn!(error = %e, "no key set for userinfo");
            return unavailable();
        }
    };
    let now = p.account.clock.now();
    let claims =
        match verify_bound_token(token, &jwks, &p.cfg.issuer, &p.cfg.issuer, presented, now) {
            Ok(c) => c,
            Err(e) => {
                tracing::info!(error = %e, "userinfo token refused");
                return refused(dpop);
            }
        };
    match p.account.private.access_tokens().get(&claims.jti).await {
        Ok(Some(row)) if !row.grant_revoked && !row.token_revoked => {}
        Ok(_) => return refused(dpop),
        Err(e) => {
            tracing::warn!(error = %e, "access token rows unavailable");
            return unavailable();
        }
    }
    tracing::info!(client_id = %claims.client_id, jti = %claims.jti, "userinfo");
    uncached(axum::Json(UserInfo { sub: claims.sub }).into_response())
}
