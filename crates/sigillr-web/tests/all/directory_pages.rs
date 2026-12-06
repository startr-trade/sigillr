//! FEAT-047 R-3: the icons are outside the directory's rate limit. On the public router with the
//! icon router merged as `serve::run` merges it, a client that spent its directory budget on the
//! directory pages still gets its icons.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::body::{Body, to_bytes};
use http::{Request, StatusCode};
use sigillr_api::ApiState;
use sigillr_api::ratelimit::{
    Class, ClientAddr, Limit, RateLimitConfig, RateLimiter, SystemMonotonic,
};
use sigillr_model::FixedClock;
use sigillr_telemetry::Metrics;
use sigillr_testkit::TempRegistry;
use sigillr_testkit::pg::TestDb;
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
        operator: Default::default(),
        keeps: Default::default(),
        clock: std::sync::Arc::new(sigillr_model::SystemClock),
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

// FTR-035: the landing page, the jump box, the combined tag page and the country map.

fn origins() -> Origins {
    Origins {
        public: "https://sigillr.test".to_owned(),
        cert: "https://cert.sigillr.test".to_owned(),
    }
}

/// The public pages and the API over a source with no index, both behind a directory limit of
/// `max`.
fn mirror_app(max: u32) -> (Router, Router, TempRegistry) {
    let tr = TempRegistry::new();
    let reader = tr.registry().reader().clone();
    let now = OffsetDateTime::now_utc();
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
    .with_limiter(limiter(max));
    let public = public_page_routes(PublicState {
        operator: Default::default(),
        keeps: Default::default(),
        clock: std::sync::Arc::new(sigillr_model::SystemClock),
        api: api.clone(),
        origins: origins(),
    });
    (public, sigillr_api::router(api), tr)
}

async fn fetch(app: &Router, path: &str) -> (StatusCode, http::HeaderMap, String) {
    let mut req = Request::get(path).body(Body::empty()).unwrap();
    req.extensions_mut()
        .insert(ClientAddr(std::net::IpAddr::from([203, 0, 113, 9])));
    let r = app.clone().oneshot(req).await.unwrap();
    let (status, headers) = (r.status(), r.headers().clone());
    let body = to_bytes(r.into_body(), 1 << 22).await.unwrap();
    (status, headers, String::from_utf8_lossy(&body).into_owned())
}

/// FTR-035 R-2: a well-formed user_id, in any case and with spaces around it, is a `303` to its
/// identity page, with no lookup made.
#[tokio::test]
async fn jump_redirects_a_well_formed_user_id() {
    let (app, _, _tr) = mirror_app(100);
    let (st, h, _) = fetch(&app, "/go?user_id=%20Alice.B%20").await;
    assert_eq!(st, StatusCode::SEE_OTHER);
    assert_eq!(h["location"], "/id/alice.b");
    assert_eq!(h["cache-control"], "no-store");
}

/// FTR-035 R-2: what cannot be a user_id is a `400` page with the message and the box.
#[tokio::test]
async fn jump_refuses_a_malformed_user_id() {
    let (app, _, _tr) = mirror_app(100);
    for q in [
        "",
        "?user_id=",
        "?user_id=a%2Fb",
        "?user_id=.hidden",
        "?user_id=a+b",
    ] {
        let (st, _, body) = fetch(&app, &format!("/go{q}")).await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{q}");
        assert!(
            body.contains(
                "That is not a user_id: use lower-case letters, digits, dots, dashes and underscores, up to 32 characters."
            ),
            "{q}"
        );
        assert!(body.contains(r#"action="/go""#), "{q}");
    }
    let long = "a".repeat(33);
    let (st, ..) = fetch(&app, &format!("/go?user_id={long}")).await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
}

/// FTR-035 R-6: each new page and route is counted by the directory limit: after its budget the
/// next request is a 429.
#[tokio::test]
async fn new_directory_routes_are_behind_the_directory_limit() {
    for path in [
        "/go?user_id=alice",
        "/directory/map",
        "/tags/rust?also=chess",
        "/v1/directory/tags/rust/facets?also=chess",
        "/v1/directory/countries",
    ] {
        let (public, api, _tr) = mirror_app(3);
        let app = if path.starts_with("/v1/") {
            api
        } else {
            public
        };
        for _ in 0..3 {
            assert_ne!(
                fetch(&app, path).await.0,
                StatusCode::TOO_MANY_REQUESTS,
                "{path}"
            );
        }
        assert_eq!(
            fetch(&app, path).await.0,
            StatusCode::TOO_MANY_REQUESTS,
            "{path}"
        );
    }
}

/// An index of 14 identities created 30 days ago: all carry `rust`; 1 to 4 `chess`; 1 to 12
/// `geo:de`, 13 and 14 `geo:fr`; 1 to 11 `lang:de`.
async fn pg_app(page_size: u32) -> (Router, TempRegistry, TestDb) {
    use secrecy::SecretString;
    use sigillr_index::{Index, IndexConfig};
    use sigillr_testkit::fixtures::register_request;
    let tr = TempRegistry::new();
    let db = TestDb::new();
    let ix = Index::connect(IndexConfig::new(SecretString::from(db.url()), db.tls()))
        .await
        .expect("connect");
    let reg = tr.registry();
    let at = OffsetDateTime::now_utc() - time::Duration::days(30);
    for n in 1..=14usize {
        let mut req = register_request(n, at);
        let mut tags = vec!["rust"];
        if n <= 4 {
            tags.push("chess");
        }
        tags.push(if n <= 12 { "geo:de" } else { "geo:fr" });
        if n <= 11 {
            tags.push("lang:de");
        }
        req.tags = tags.into_iter().map(str::to_owned).collect();
        reg.register(req, at).expect("register");
    }
    ix.ensure(reg.reader(), reg.head()).await.expect("ensure");
    let api = ApiState::new(
        Arc::new(sigillr_api::IndexSource::new(
            ix.clone(),
            reg.reader().clone(),
            Duration::from_secs(2),
        )),
        reg.reader().clone(),
        Arc::new(sigillr_api::health::AlwaysReady),
    )
    .with_directory(sigillr_api::directory::DirectoryConfig {
        page_size,
        ..sigillr_api::directory::DirectoryConfig::default()
    });
    let app = public_page_routes(PublicState {
        operator: Default::default(),
        keeps: Default::default(),
        clock: std::sync::Arc::new(sigillr_model::SystemClock),
        api,
        origins: origins(),
    });
    (app, tr, db)
}

/// FTR-035 R-1: the landing page holds the three groups, the counts in titles and in the table,
/// and the link to the map; a country under 10 is absent.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn directory_landing_shows_the_cloud_and_the_list() {
    let (app, _tr, _db) = pg_app(50).await;
    let (st, _, body) = fetch(&app, "/directory").await;
    assert_eq!(st, StatusCode::OK, "{body}");
    for group in ["Interests", "Languages", "Countries"] {
        assert!(body.contains(&format!(">{group}</h3>")), "{group}");
    }
    assert!(
        body.contains(r#"href="/tags/rust" title="14 identities">rust</a>"#),
        "{body}"
    );
    assert!(body.contains(r#"href="/tags/geo%3Ade" title="12 identities">Germany</a>"#));
    assert!(body.contains(r#"href="/tags/lang%3Ade" title="11 identities">German</a>"#));
    assert!(
        !body.contains("France") && !body.contains("geo%3Afr"),
        "2 identities is under 10"
    );
    assert!(!body.contains(">chess</a>") || body.contains("title=\"4 identities\""));
    // The table behind the details element lists the same tags with their counts.
    assert!(body.contains("All tags with counts"));
    assert_eq!(body.matches("data-tag-row").count(), 4, "{body}");
    assert!(
        body.contains("<td>Germany</td>")
            || body.contains(">Germany</a></td><td>Countries</td><td>12</td>")
    );
    assert!(body.contains(r#"href="/directory/map""#));
}

/// FTR-035 R-2: the jump box is on the landing, tag, search and map pages.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn jump_box_is_on_every_directory_page() {
    let (app, _tr, _db) = pg_app(50).await;
    for path in [
        "/directory",
        "/tags/rust",
        "/search?q=user",
        "/directory/map",
    ] {
        let (st, _, body) = fetch(&app, path).await;
        assert_eq!(st, StatusCode::OK, "{path}");
        assert!(body.contains(r#"action="/go""#), "{path}");
        assert!(body.contains(r#"name="user_id""#), "{path}");
    }
}

/// FTR-035 R-3: a tag page with `also` shows the selected tags as chips that remove them, the
/// facets with counts, the add-a-tag box, and keeps the selection on Next.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn tag_page_shows_facets_and_selected_tags() {
    let (app, _tr, _db) = pg_app(2).await;
    // One tag: the facets are the other tags with enough identities.
    let (st, _, body) = fetch(&app, "/tags/rust").await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert!(
        body.contains(r#"href="/tags/rust?also=chess">+ chess (4)</a>"#),
        "{body}"
    );
    assert!(
        body.contains(r#"href="/tags/rust?also=geo%3Ade">+ Germany (12)</a>"#),
        "{body}"
    );
    assert!(
        body.contains(r#"href="/tags/rust?also=lang%3Ade">+ German (11)</a>"#),
        "{body}"
    );
    assert!(!body.contains("France"), "2 identities is under 10");
    // Two tags: the chips remove one tag each; Next keeps the selection.
    let (st, _, body) = fetch(&app, "/tags/rust?also=chess").await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(body.matches("data-chip").count(), 2, "{body}");
    assert!(
        body.contains(r#"href="/tags/chess" aria-label="Remove rust""#),
        "{body}"
    );
    assert!(
        body.contains(r#"href="/tags/rust" aria-label="Remove chess""#),
        "{body}"
    );
    assert!(body.contains(r#"name="also" value="chess""#), "{body}");
    assert!(body.contains(r#"label for="addtag""#) || body.contains(r#"for="addtag""#));
    assert!(
        ["&#38;", "&amp;", "&"]
            .iter()
            .any(|amp| body.contains(&format!(r#"href="/tags/rust?also=chess{amp}after="#))),
        "{body}"
    );
    // A combination under its threshold lists nobody and says so.
    let (st, _, body) = fetch(&app, "/tags/rust?also=geo%3Afr").await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert!(
        body.contains("Too few identities carry this combination to list."),
        "{body}"
    );
    assert_eq!(body.matches("data-row>").count(), 0);
    // A fourth tag is refused.
    let (st, _, body) = fetch(&app, "/tags/rust?also=a&also=b&also=c").await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{body}");
}

/// FTR-035 R-4: the map's table lists every shaded country with its count, and says what is left
/// out.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn map_table_lists_every_shaded_country() {
    let (app, _tr, _db) = pg_app(50).await;
    let (st, _, body) = fetch(&app, "/directory/map").await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(body.matches("data-country").count(), 1, "{body}");
    assert!(
        body.contains(r#"<a class="ui-link" href="/tags/geo%3Ade">Germany</a></td><td>12</td>"#),
        "{body}"
    );
    assert!(body.contains("Countries with fewer than 10 listed identities are not shown."));
    assert!(body.contains("<svg ") && body.contains("Germany: 12 identities"));
}

/// FTR-035 R-5: the landing, tag, map and error pages carry no script, no event attribute and no
/// style attribute.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn directory_pages_carry_no_script() {
    let (app, _tr, _db) = pg_app(50).await;
    for path in [
        "/directory",
        "/tags/rust",
        "/tags/rust?also=chess",
        "/directory/map",
        "/go?user_id=a%2Fb",
    ] {
        let (_, h, body) = fetch(&app, path).await;
        // The layout's own theme script (an external file the CSP allows) is the only one.
        let lower = body
            .to_lowercase()
            .replace("<script src=\"/assets/theme.js\"></script>", "");
        assert!(!lower.contains("<script"), "{path}");
        assert!(!lower.contains(" style="), "{path}");
        for ev in [
            " onclick=",
            " onload=",
            " onerror=",
            " onfocus=",
            " onchange=",
            " onsubmit=",
        ] {
            assert!(!lower.contains(ev), "{path}: {ev}");
        }
        assert_eq!(
            h["content-security-policy"], "default-src 'self'; frame-ancestors 'none'",
            "{path}"
        );
    }
}
