//! FEAT-047 R-3: the icon route's headers and the ids it answers for.

use axum::body::{Body, to_bytes};
use http::{Request, StatusCode, header};
use sigillr_web::icons;
use sigillr_web::identicon::identicon_svg;
use tower::ServiceExt;

async fn get(path: &str) -> (StatusCode, http::HeaderMap, Vec<u8>) {
    let res = icons::router()
        .oneshot(Request::get(path).body(Body::empty()).unwrap())
        .await
        .unwrap();
    let status = res.status();
    let headers = res.headers().clone();
    let body = to_bytes(res.into_body(), 1 << 20).await.unwrap().to_vec();
    (status, headers, body)
}

#[tokio::test]
async fn icon_route_headers_and_scope() {
    // Any id of the registry grammar, registered or not.
    let (status, h, body) = get("/icons/v1/ada-lovelace.svg").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, identicon_svg("ada-lovelace").into_bytes());
    assert_eq!(h[header::CONTENT_TYPE], "image/svg+xml");
    assert_eq!(
        h[header::CACHE_CONTROL],
        "public, max-age=31536000, immutable"
    );
    assert_eq!(h[header::ETAG], "\"v1-ae758c91\"");
    assert_eq!(
        h[header::CONTENT_SECURITY_POLICY],
        "default-src 'none'; style-src 'unsafe-inline'"
    );
    assert_eq!(h[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
    // These are the headers sent (besides the body's length).
    let mut names: Vec<&str> = h.keys().map(http::HeaderName::as_str).collect();
    names.sort_unstable();
    assert_eq!(
        names,
        vec![
            "cache-control",
            "content-length",
            "content-security-policy",
            "content-type",
            "etag",
            "x-content-type-options",
        ]
    );

    // Outside the grammar, or not an .svg: 404 with no body.
    for path in [
        "/icons/v1/Ada.svg",
        "/icons/v1/.hidden.svg",
        "/icons/v1/a%20b.svg",
        "/icons/v1/ada-lovelace",
        "/icons/v1/ada-lovelace.png",
        "/icons/v1/.svg",
        "/icons/v2/ada-lovelace.svg",
    ] {
        let (status, _, body) = get(path).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{path}");
        assert!(body.is_empty(), "{path}");
    }
}
