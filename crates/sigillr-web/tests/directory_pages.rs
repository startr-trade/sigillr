//! FEAT-047 R-3: the icons are outside the directory's rate limit. On the public router with the
//! icon router merged as `serve::run` merges it, a client that spent its directory budget on the
//! directory pages still gets its icons.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use http::{Request, StatusCode};
use sigillr_api::ApiState;
use sigillr_api::ratelimit::{
    Class, ClientAddr, Limit, RateLimitConfig, RateLimiter, SystemMonotonic,
};
use sigillr_model::FixedClock;
use sigillr_telemetry::Metrics;
use sigillr_testkit::TempRegistry;
use sigillr_web::{Origins, PublicState, icons, public_page_routes};
use time::OffsetDateTime;
use tower::ServiceExt;

fn limiter(max: u32) -> Arc<RateLimiter> {
    let mut limits = HashMap::new();
    limits.insert(
        Class::Directory,
        Limit {
            max,
            window: Duration::from_secs(3600),
        },
    );
    Arc::new(RateLimiter::new(
        RateLimitConfig {
            limits,
            v4_prefix: 32,
            v6_prefix: 64,
            max_entries: 100,
        },
        Arc::new(SystemMonotonic),
        Metrics::noop(),
    ))
}

async fn status(app: &Router, path: &str) -> StatusCode {
    let mut req = Request::get(path).body(Body::empty()).unwrap();
    req.extensions_mut()
        .insert(ClientAddr(std::net::IpAddr::from([203, 0, 113, 7])));
    app.clone().oneshot(req).await.unwrap().status()
}

#[tokio::test]
async fn icons_not_counted_by_directory_limit() {
    let tr = TempRegistry::new();
    let reader = tr.registry().reader().clone();
    let now = OffsetDateTime::now_utc();
    // A source with no index: the pages answer what they answer; the limiter counts them first.
    let api = ApiState::new(
        Arc::new(sigillr_api::SnapshotSource::for_tests(
            reader.clone(),
            FixedClock::new(now),
            "https://upstream.test/registry.git",
            now,
        )),
        reader,
        Arc::new(sigillr_api::health::AlwaysReady),
    )
    .with_limiter(limiter(3));
    let app = public_page_routes(PublicState {
        api,
        origins: Origins {
            public: "https://sigillr.test".to_owned(),
            cert: "https://cert.sigillr.test".to_owned(),
        },
    })
    .merge(icons::router());

    for path in ["/directory", "/tags/rust", "/search?q=ada"] {
        assert_ne!(
            status(&app, path).await,
            StatusCode::TOO_MANY_REQUESTS,
            "{path}"
        );
    }
    // The budget is spent: every directory page is refused ...
    for path in ["/directory", "/tags/rust", "/search?q=ada"] {
        assert_eq!(
            status(&app, path).await,
            StatusCode::TOO_MANY_REQUESTS,
            "{path}"
        );
    }
    // ... and the icons still answer, many times over.
    for i in 0..20 {
        let path = format!("/icons/v1/user-{i}.svg");
        assert_eq!(status(&app, &path).await, StatusCode::OK, "{path}");
    }
    // The other public pages are not counted either.
    assert_ne!(status(&app, "/").await, StatusCode::TOO_MANY_REQUESTS);
}
