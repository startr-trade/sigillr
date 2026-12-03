//! The certificate host's JSON routes and their place in the one contract.
//!
//! [`routes`] is the OpenAPI-described part of [`crate::cert_host_routes`]; [`openapi`] merges
//! it into `sigillr_api::openapi()`, so `/openapi.json` (on both hosts) and `sigillr openapi`
//! describe the lookup API and these routes together. A later item that adds JSON routes adds
//! one line to the list in [`route_list`].

use axum::Router;
use axum::http::{HeaderValue, header};
use axum::response::IntoResponse;
use axum::routing::get;
use utoipa::openapi::OpenApi;
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

use crate::AppState;
use crate::pages::{keys, notice, signup};

pub mod binding;
pub mod key_revocation;
pub mod moderation;
pub mod orgs;
pub mod second_factor;

/// Each JSON route of the certificate host, with its description, on its own.
fn route_list() -> Vec<OpenApiRouter<AppState>> {
    vec![
        OpenApiRouter::new().routes(routes!(signup::submit)),
        OpenApiRouter::new().routes(routes!(keys::claim_submit)),
        OpenApiRouter::new().routes(routes!(keys::renew_submit)),
        OpenApiRouter::new().routes(routes!(notice::show)),
        OpenApiRouter::new().routes(routes!(second_factor::renew)),
        OpenApiRouter::new().routes(routes!(second_factor::confirm)),
        OpenApiRouter::new().routes(routes!(moderation::file_report)),
        OpenApiRouter::new().routes(routes!(moderation::file_appeal)),
        OpenApiRouter::new().routes(routes!(moderation::appeal_status)),
        OpenApiRouter::new().routes(routes!(orgs::invite)),
        OpenApiRouter::new().routes(routes!(orgs::sent)),
        OpenApiRouter::new().routes(routes!(orgs::mine)),
        OpenApiRouter::new().routes(routes!(orgs::accept)),
        OpenApiRouter::new().routes(routes!(orgs::decline)),
        OpenApiRouter::new().routes(routes!(orgs::remove)),
        OpenApiRouter::new().routes(routes!(orgs::leave)),
        OpenApiRouter::new().routes(routes!(orgs::role)),
        OpenApiRouter::new().routes(routes!(orgs::set_forge_key)),
        OpenApiRouter::new().routes(routes!(orgs::issue_code)),
        OpenApiRouter::new().routes(routes!(orgs::codes)),
        OpenApiRouter::new().routes(routes!(
            orgs::domain_start,
            orgs::domain_status,
            orgs::domain_remove
        )),
        OpenApiRouter::new().routes(routes!(orgs::domain_check)),
        OpenApiRouter::new().routes(routes!(key_revocation::list)),
        OpenApiRouter::new().routes(routes!(key_revocation::revoke)),
        OpenApiRouter::new().routes(routes!(key_revocation::mark)),
        OpenApiRouter::new().routes(routes!(binding::confirm)),
        OpenApiRouter::new().routes(routes!(crate::pages::lifecycle::unpark_submit)),
        OpenApiRouter::new().routes(routes!(crate::pages::lifecycle::provisional_cancel)),
    ]
}

/// The JSON routes of the certificate host, with their descriptions.
pub fn routes() -> OpenApiRouter<AppState> {
    route_list()
        .into_iter()
        .fold(OpenApiRouter::new(), OpenApiRouter::merge)
}

/// The documents [`openapi`] merges, each on its own: `sigillr_api::openapi()` and one per
/// route. A merge keeps one schema of a name, so the contract test compares the schemas of
/// these parts to find two types that share a name with different shapes (MNT-006).
pub fn openapi_parts() -> Vec<OpenApi> {
    let mut parts = vec![sigillr_api::openapi()];
    parts.extend(route_list().into_iter().map(|r| r.split_for_parts().1));
    parts
}

/// `sigillr_api::openapi()` merged with the paths and schemas of [`routes`]: the one contract.
pub fn openapi() -> OpenApi {
    let mut doc = sigillr_api::openapi();
    doc.merge(routes().split_for_parts().1);
    doc
}

/// [`openapi`] as the committed `openapi.json` holds it: pretty-printed, with a final newline.
pub fn openapi_json() -> String {
    let mut s = openapi().to_pretty_json().unwrap_or_default();
    s.push('\n');
    s
}

/// `GET /openapi.json` serving the merged contract; mounted on both hosts.
pub fn contract_router<S: Clone + Send + Sync + 'static>() -> Router<S> {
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

/// Every method (upper case) and path [`routes`] registers, for the contract test.
pub fn route_table() -> Vec<(&'static str, String)> {
    let doc = routes().split_for_parts().1;
    let mut out = Vec::new();
    for (path, item) in &doc.paths.paths {
        for (m, op) in [
            ("GET", &item.get),
            ("PUT", &item.put),
            ("POST", &item.post),
            ("DELETE", &item.delete),
            ("PATCH", &item.patch),
        ] {
            if op.is_some() {
                out.push((m, path.clone()));
            }
        }
    }
    out
}
