//! The provider's routes. On the public host: `/oauth2/register` (Dynamic Client Registration,
//! [`crate::dcr`]), and `/.well-known/openid-configuration` and `/oauth2/jwks.json`, both `Cache-Control: public, max-age=3600` and
//! `Access-Control-Allow-Origin: *` (ADR-0023). The certificate host has none yet; the flow
//! items add the authorisation endpoint and the mTLS aliases there.

use std::sync::Arc;

use axum::Json;
use axum::Router;
use axum::extract::State;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use http::StatusCode;
use http::header::{ACCESS_CONTROL_ALLOW_ORIGIN, CACHE_CONTROL, HeaderValue};

use sigillr_web::{AppState, csrf};

use crate::authorize::{self, CertState};
use crate::{Discovery, Provider};

/// How long discovery and the JWKS may be cached.
const CACHE: &str = "public, max-age=3600";

struct PublicState {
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
        .with_state(p);
    Router::new()
        .route("/.well-known/openid-configuration", get(discovery_doc))
        .route("/oauth2/jwks.json", get(jwks))
        .with_state(state)
        .merge(register)
}

/// The certificate host's routes: the authorisation endpoint (`GET` and `POST
/// /oauth2/authorize`) and the consent decision (`POST /oauth2/authorize/decision`, behind the
/// same-origin guard), with the security headers (`frame-ancestors 'none'`, `no-store`).
pub fn cert_host_routes(p: Arc<Provider>, app: AppState) -> Router {
    let state = CertState { app, provider: p };
    let decision = Router::new()
        .route("/oauth2/authorize/decision", post(authorize::decision))
        .layer(axum::middleware::from_fn(csrf::same_origin_guard));
    Router::new()
        .route(
            "/oauth2/authorize",
            get(authorize::authorize_get).post(authorize::authorize_post),
        )
        .merge(decision)
        .layer(axum::middleware::from_fn(csrf::security_headers))
        .with_state(state)
}

/// A cacheable answer any origin may read.
fn cacheable(body: impl IntoResponse) -> Response {
    let mut res = body.into_response();
    let h = res.headers_mut();
    h.insert(CACHE_CONTROL, HeaderValue::from_static(CACHE));
    h.insert(ACCESS_CONTROL_ALLOW_ORIGIN, HeaderValue::from_static("*"));
    res
}

async fn discovery_doc(State(s): State<Arc<PublicState>>) -> Response {
    cacheable(Json(s.discovery.clone()))
}

/// The JWKS from the keys' snapshot; `503` when there is none to answer from.
async fn jwks(State(s): State<Arc<PublicState>>) -> Response {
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
