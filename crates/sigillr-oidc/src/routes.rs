//! The provider's routes. On the public host: `/oauth2/register` (Dynamic Client Registration,
//! [`crate::dcr`]), and `/.well-known/openid-configuration` and `/oauth2/jwks.json`, both `Cache-Control: public, max-age=3600` and
//! `Access-Control-Allow-Origin: *` (ADR-0023); `/oauth2/token` and `/oauth2/userinfo`
//! (FEAT-019); `/oauth2/par` (FTR-009); `/oauth2/revoke` and `/oauth2/introspect` (FEAT-029). On
//! the certificate host: `/oauth2/authorize` with its decision, `/oauth2/logout` with its
//! decision (RP-Initiated Logout, FTR-009), and the mTLS aliases of the token, PAR, userinfo,
//! revocation and introspection endpoints; the user's authorisations (FEAT-027):
//! `/me/authorisations` with its revoke confirmation and `POST`, and `GET /v1/me/authorisations`
//! and `DELETE /v1/me/authorisations/{client_id}`.

use std::sync::Arc;

use axum::Json;
use axum::Router;
use axum::extract::{DefaultBodyLimit, State};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use http::StatusCode;
use http::header::{ACCESS_CONTROL_ALLOW_ORIGIN, CACHE_CONTROL, HeaderValue};

use sigillr_web::{AppState, audit_gate, csrf};

use crate::authorisations;
use crate::authorize::{self, CertState};
use crate::end_session;
use crate::{Discovery, Provider};

/// How long discovery and the JWKS may be cached.
const CACHE: &str = "public, max-age=3600";

pub(crate) struct PublicState {
    provider: Arc<Provider>,
    discovery: Discovery,
}

/// The public host's routes.
pub fn public_routes(p: Arc<Provider>) -> Router {
    let discovery = Discovery::new(&p.cfg);
    let state = Arc::new(PublicState {
        provider: Arc::clone(&p),
        discovery,
    });
    let register = Router::new()
        .route("/oauth2/register", post(crate::dcr::register))
        .with_state(Arc::clone(&p));
    let flow = Router::new()
        .route("/oauth2/token", post(crate::token::token))
        .route(
            "/oauth2/userinfo",
            get(crate::userinfo::userinfo_get).post(crate::userinfo::userinfo_post),
        )
        .route("/oauth2/par", par_route())
        .route("/oauth2/revoke", post(crate::revoke::revoke))
        .route("/oauth2/introspect", post(crate::introspect::introspect))
        .with_state(Arc::clone(&p));
    Router::new()
        .route("/.well-known/openid-configuration", get(discovery_doc))
        .route("/oauth2/jwks.json", get(jwks))
        .with_state(state)
        .merge(register)
        .merge(flow)
}

/// The certificate host's routes: the authorisation endpoint (`GET` and `POST
/// /oauth2/authorize`) and the consent decision (`POST /oauth2/authorize/decision`), the
/// end-session endpoint (`GET` and `POST /oauth2/logout`) and its decision (`POST
/// /oauth2/logout/decision`), both decisions behind the same-origin guard, with the security
/// headers (`frame-ancestors 'none'`, `no-store`).
pub fn cert_host_routes(p: Arc<Provider>, app: AppState) -> Router {
    // The mTLS endpoint aliases (RFC 8705 §5).
    let aliases = Router::new()
        .route("/oauth2/token", post(crate::token::token))
        .route(
            "/oauth2/userinfo",
            get(crate::userinfo::userinfo_get).post(crate::userinfo::userinfo_post),
        )
        .route("/oauth2/par", par_route())
        .route("/oauth2/revoke", post(crate::revoke::revoke))
        .route("/oauth2/introspect", post(crate::introspect::introspect))
        .with_state(Arc::clone(&p));
    let state = CertState { app, provider: p };
    let decision = Router::new()
        .route("/oauth2/authorize/decision", post(authorize::decision))
        .route("/oauth2/logout/decision", post(end_session::decision))
        .layer(axum::middleware::from_fn(csrf::same_origin_guard));
    // FEAT-027: the user's authorisations. The state-changing routes carry the same-origin guard
    // and the audit gate (these routes are mounted outside the web router's gate).
    let audit = Arc::clone(&state.provider.account.audit);
    let authorisations_write = Router::new()
        .route(
            "/me/authorisations/{client_id}/revoke",
            post(authorisations::revoke_post),
        )
        .route(
            "/v1/me/authorisations/{client_id}",
            delete(authorisations::api_revoke),
        )
        .layer(axum::middleware::from_fn(csrf::same_origin_guard))
        .layer(axum::middleware::from_fn_with_state(audit, audit_gate));
    let authorisations_read = Router::new()
        .route("/me/authorisations", get(authorisations::list_get))
        .route(
            "/me/authorisations/{client_id}/revoke",
            get(authorisations::confirm_get),
        )
        .route("/v1/me/authorisations", get(authorisations::api_list));
    Router::new()
        .route(
            "/oauth2/authorize",
            get(authorize::authorize_get).post(authorize::authorize_post),
        )
        .route(
            "/oauth2/logout",
            get(end_session::end_session_get).post(end_session::end_session_post),
        )
        .merge(decision)
        .merge(authorisations_read)
        .merge(authorisations_write)
        .layer(axum::middleware::from_fn(csrf::security_headers))
        .with_state(state)
        .merge(aliases)
}

/// `POST /oauth2/par`, with its 16 KiB body limit (`413` above it); other methods get `405`.
fn par_route() -> axum::routing::MethodRouter<Arc<Provider>> {
    post(crate::par::push).layer(DefaultBodyLimit::max(crate::par::PAR_BODY_LIMIT))
}

/// A cacheable answer any origin may read.
fn cacheable(body: impl IntoResponse) -> Response {
    let mut res = body.into_response();
    let h = res.headers_mut();
    h.insert(CACHE_CONTROL, HeaderValue::from_static(CACHE));
    h.insert(ACCESS_CONTROL_ALLOW_ORIGIN, HeaderValue::from_static("*"));
    res
}

/// `GET /.well-known/openid-configuration`.
#[utoipa::path(
    get,
    path = "/.well-known/openid-configuration",
    tag = "oidc",
    operation_id = "openid_configuration",
    description = "The discovery document (OpenID Connect Discovery 1.0, RFC 8414), on the public \
                   host; cacheable for an hour, readable from any origin.",
    responses(
        (status = 200, description = "The provider's metadata.", body = crate::discovery::Discovery)
    )
)]
pub(crate) async fn discovery_doc(State(s): State<Arc<PublicState>>) -> Response {
    cacheable(Json(s.discovery.clone()))
}

/// The JWKS from the keys' snapshot; `503` when there is none to answer from.
#[utoipa::path(
    get,
    path = "/oauth2/jwks.json",
    tag = "oidc",
    operation_id = "jwks",
    description = "The public keys that sign ID tokens and access tokens (ES256 and RS256), \
                   including the next key from 7 days before it signs; cacheable for an hour, \
                   readable from any origin.",
    responses(
        (status = 200, description = "The JWK Set; no private member is ever present.", body = crate::jwks::JwkSet),
        (status = 503, description = "`temporarily_unavailable`: no key snapshot to answer from")
    )
)]
pub(crate) async fn jwks(State(s): State<Arc<PublicState>>) -> Response {
    match s.provider.keys.jwks().await {
        Ok(set) => cacheable(Json(set)),
        Err(e) => {
            tracing::warn!(error = %e, "JWKS unavailable");
            let mut res = (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(serde_json::json!({ "error": "temporarily_unavailable" })),
            )
                .into_response();
            res.headers_mut()
                .insert(ACCESS_CONTROL_ALLOW_ORIGIN, HeaderValue::from_static("*"));
            res
        }
    }
}
