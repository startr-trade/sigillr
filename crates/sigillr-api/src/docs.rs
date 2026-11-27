//! `/openapi.json`, the contract, and `/docs`, rendered by the vendored Redoc (no third-party
//! request).

use std::sync::LazyLock;

use axum::Router;
use axum::response::{Html, IntoResponse, Response};
use axum::routing::get;
use http::{HeaderValue, header};

/// Redoc v2.5.4 (MIT), vendored: `assets/redoc.standalone.js`, with `assets/LICENSE.redoc` and
/// its SHA-256 in `assets/SHA256SUMS`.
pub const REDOC_JS: &[u8] = include_bytes!("../assets/redoc.standalone.js");

/// The `Content-Security-Policy` of `/docs`: nothing but this origin's script.
pub const DOCS_CSP: &str =
    "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'";

/// The `/docs` page: it loads only `/docs/redoc.js`, which renders `/openapi.json`.
const DOCS_HTML: &str = r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>sigillr lookup API</title>
</head>
<body>
<redoc spec-url="/openapi.json"></redoc>
<script src="/docs/redoc.js"></script>
</body>
</html>
"#;

static OPENAPI_JSON: LazyLock<String> = LazyLock::new(crate::openapi_json);

async fn openapi_json() -> Response {
    (
        [(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        )],
        OPENAPI_JSON.as_str(),
    )
        .into_response()
}

async fn docs_page() -> Response {
    let mut r = Html(DOCS_HTML).into_response();
    r.headers_mut().insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(DOCS_CSP),
    );
    r
}

async fn redoc_js() -> Response {
    (
        [(
            header::CONTENT_TYPE,
            HeaderValue::from_static("text/javascript; charset=utf-8"),
        )],
        REDOC_JS,
    )
        .into_response()
}

/// `/openapi.json`, `/docs` and `/docs/redoc.js`; needs no state.
pub fn router() -> Router {
    Router::new()
        .route("/openapi.json", get(openapi_json))
        .route("/docs", get(docs_page))
        .route("/docs/redoc.js", get(redoc_js))
}
