//! The one public contract (`/openapi.json`, `sigillr openapi`, the committed
//! `crates/sigillr-api/openapi.json`), assembled here because its areas sit in crates that do not
//! all see each other: the lookup API and the certificate host's JSON routes
//! (`sigillr_web::api::openapi()`), and the OpenID Connect provider's discovery document, JWKS,
//! client registration, token endpoint and userinfo (`sigillr_oidc::openapi()`). Each crate describes its own real handlers; an area
//! above the web crate adds one merge line to [`openapi`].

use axum::Router;
use axum::response::IntoResponse;
use axum::routing::get;
use http::{HeaderValue, header};
use utoipa::openapi::OpenApi;

/// The merged contract.
pub fn openapi() -> OpenApi {
    let mut doc = sigillr_web::api::openapi();
    doc.merge(sigillr_oidc::openapi());
    doc
}

/// The documents [`openapi`] merges, each on its own (`sigillr_web::api::openapi_parts()` and
/// `sigillr_oidc::openapi()`), for the contract test's check that no two schemas share a name.
pub fn parts() -> Vec<OpenApi> {
    let mut parts = sigillr_web::api::openapi_parts();
    parts.push(sigillr_oidc::openapi());
    parts
}

/// [`openapi`] as the committed `openapi.json` holds it: pretty-printed, with a final newline.
pub fn openapi_json() -> String {
    let mut s = openapi().to_pretty_json().unwrap_or_default();
    s.push('\n');
    s
}

/// `GET /openapi.json` serving [`openapi`]; mounted on both hosts.
pub fn contract_router() -> Router {
    let body = openapi_json();
    Router::new().route(
        "/openapi.json",
        get(move || {
            let body = body.clone();
            async move {
                (
                    [(
                        header::CONTENT_TYPE,
                        HeaderValue::from_static("application/json"),
                    )],
                    body,
                )
                    .into_response()
            }
        }),
    )
}
