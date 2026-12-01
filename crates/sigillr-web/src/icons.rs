//! FEAT-047: the icon route, `GET /icons/v1/{user_id}.svg` (R-3).
//!
//! It answers for any user_id of the registry grammar, registered or not, so it needs no lookup
//! and tells nothing about who exists. It is merged beside the public pages, outside their
//! headers layer and outside the directory's rate limiter: an icon is pure CPU and cached for good.

use axum::Router;
use axum::extract::Path;
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use sigillr_model::UserId;

use crate::identicon::{etag, identicon_svg};

/// The icon route, with no state.
pub fn router() -> Router {
    Router::new().route("/icons/v1/{file}", get(icon))
}

// fault: a scratch upload handler would take axum::extract::Multipart here
async fn icon(Path(file): Path<String>) -> Response {
    let Some(id) = file.strip_suffix(".svg") else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let Ok(id) = UserId::from_registry(id) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let id = id.as_str();
    let tag = HeaderValue::from_str(&etag(id)).expect("hex etag is a valid header value");
    (
        StatusCode::OK,
        [
            (
                header::CONTENT_TYPE,
                HeaderValue::from_static("image/svg+xml"),
            ),
            (
                header::CACHE_CONTROL,
                HeaderValue::from_static("public, max-age=31536000, immutable"),
            ),
            (header::ETAG, tag),
            (
                header::CONTENT_SECURITY_POLICY,
                HeaderValue::from_static("default-src 'none'; style-src 'unsafe-inline'"),
            ),
            (
                header::X_CONTENT_TYPE_OPTIONS,
                HeaderValue::from_static("nosniff"),
            ),
        ],
        identicon_svg(id),
    )
        .into_response()
}
