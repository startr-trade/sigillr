//! FTR-034: the organisation's member search, former-members drill-down and timelines, on the
//! public router over a PostgreSQL index (`make test-pg`), and the refusals that need no index.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::body::{Body, to_bytes};
use http::{Request, StatusCode};
use secrecy::SecretString;
use sigillr_api::ApiState;
use sigillr_api::ratelimit::{
    Class, ClientAddr, Limit, RateLimitConfig, RateLimiter, SystemMonotonic,
};
use sigillr_index::{Index, IndexConfig};
use sigillr_model::{By, FixedClock, Kind, Mapping, OpKind, Pseudonym, UserId};
use sigillr_store::Register;
use sigillr_telemetry::Metrics;
use sigillr_testkit::TempRegistry;
use sigillr_testkit::keys::{Alg, new_key};
use sigillr_testkit::pg::TestDb;
use sigillr_web::{Origins, PublicState, public_page_routes};
use time::OffsetDateTime;
use tower::ServiceExt;

fn now() -> OffsetDateTime {
    OffsetDateTime::now_utc()
        .replace_nanosecond(0)
        .expect("whole seconds")
}

fn uid(s: &str) -> UserId {
    UserId::from_registry(s).expect("user_id")
}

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

fn app_of(api: ApiState) -> Router {
    public_page_routes(PublicState {
        operator: Default::default(),
        keeps: Default::default(),
        clock: std::sync::Arc::new(sigillr_model::SystemClock),
        api,
        origins: Origins {
            public: "https://sigillr.test".to_owned(),
            cert: "https://cert.sigillr.test".to_owned(),
        },
    })
}

async fn get(app: &Router, path: &str) -> (StatusCode, String) {
    let mut req = Request::get(path).body(Body::empty()).unwrap();
    req.extensions_mut()
        .insert(ClientAddr(std::net::IpAddr::from([203, 0, 113, 7])));
    let r = app.clone().oneshot(req).await.unwrap();
    let status = r.status();
    let body = to_bytes(r.into_body(), 1 << 22).await.unwrap();
    (status, String::from_utf8_lossy(&body).into_owned())
}

/// A router with no index (a mirror source), for the checks made before any read.
fn mirror_app(tr: &TempRegistry, max: u32) -> Router {
    let reader = tr.registry().reader().clone();
    let api = ApiState::new(
        Arc::new(sigillr_api::SnapshotSource::for_tests(
            reader.clone(),
            FixedClock::new(now()),
            "https://upstream.test/registry.git",
            now(),
        )),
        reader,
        Arc::new(sigillr_api::health::AlwaysReady),
    )
    .with_limiter(limiter(max));
    app_of(api)
}

/// `acme` with current members sam (admin) and samira, and samuel, who left; `loner` belongs
/// nowhere. Returns the app over the index.
async fn acme(tr: &TempRegistry, db: &TestDb) -> Router {
    let reg = tr.registry();
    let ix = Index::connect(IndexConfig::new(SecretString::from(db.url()), db.tls()))
        .await
        .expect("connect");
    ix.ensure(reg.reader(), reg.head()).await.expect("ensure");
    for (id, kind, name) in [
        ("acme", Kind::Organisation, "Acme Works"),
        ("sam", Kind::Person, "Hidden Name"),
        ("samira", Kind::Person, "Samira Q"),
        ("samuel", Kind::Person, "Samuel Old"),
        ("loner", Kind::Person, "Lone Wolf"),
    ] {
        reg.register(
            Register {
                user_id: uid(id),
                kind,
                pseudonym: Some(Pseudonym::from_registry(name).expect("pseudonym")),
                tags: Vec::new(),
                key: new_key(Alg::P256, now()),
                notice_version: None,
                binding_until: None,
            },
            now(),
        )
        .expect("register");
    }
    reg.commit(&uid("acme"), now(), |e| {
        let mut r = e.identity().expect("acme").clone();
        r.members = vec![uid("sam"), uid("samira"), uid("samuel")];
        r.admins = vec![uid("sam")];
        e.put_identity(r)?;
        for m in ["sam", "samira", "samuel"] {
            let mut d = Mapping::new();
            d.insert("member", m);
            e.push_op(OpKind::new_static("member-add"), By::User, None, d)?;
        }
        Ok(())
    })
    .expect("members");
    reg.commit(&uid("acme"), now(), |e| {
        let mut r = e.identity().expect("acme").clone();
        r.members.retain(|m| m.as_str() != "samuel");
        e.put_identity(r)?;
        let mut d = Mapping::new();
        d.insert("member", "samuel");
        e.push_op(OpKind::new_static("member-leave"), By::User, None, d)?;
        Ok(())
    })
    .expect("leave");
    ix.apply(reg.reader(), reg.head()).await.expect("apply");
    let api = ApiState::new(
        Arc::new(sigillr_api::IndexSource::new(
            ix,
            reg.reader().clone(),
            Duration::from_secs(2),
        )),
        reg.reader().clone(),
        Arc::new(sigillr_api::health::AlwaysReady),
    )
    .with_limiter(limiter(1000));
    app_of(api)
}

/// FTR-034 R-7.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn member_search_page_renders_and_links() {
    let tr = TempRegistry::new();
    let db = TestDb::new();
    let app = acme(&tr, &db).await;
    let (st, html) = get(&app, "/o/acme/find?q=sam").await;
    assert_eq!(st, StatusCode::OK, "{html}");
    assert_eq!(html.matches("data-hit>").count(), 3, "{html}");
    assert!(html.contains(r#"href="/id/sam">sam</a>"#), "{html}");
    assert!(html.contains("current member, admin, since"), "{html}");
    assert!(html.contains("former member"), "{html}");
    assert!(html.contains(", left"), "{html}");
    assert!(html.contains("scope=former"), "{html}");
    assert!(!html.contains("Hidden Name"), "never a pseudonym: {html}");
    let (_, html) = get(&app, "/o/acme/find?q=samira&scope=former").await;
    assert_eq!(html.matches("data-hit>").count(), 0, "{html}");
    // The organisation's page carries the search box.
    let (_, html) = get(&app, "/o/acme").await;
    assert!(html.contains(r#"action="/o/acme/find""#), "{html}");
}

/// FTR-034 R-7: the search pages are behind the directory's limit.
#[tokio::test]
async fn member_search_page_is_rate_limited() {
    let tr = TempRegistry::new();
    let app = mirror_app(&tr, 2);
    for _ in 0..2 {
        assert_ne!(
            get(&app, "/o/acme/find?q=sam").await.0,
            StatusCode::TOO_MANY_REQUESTS
        );
    }
    assert_eq!(
        get(&app, "/o/acme/find?q=sam").await.0,
        StatusCode::TOO_MANY_REQUESTS
    );
    assert_eq!(get(&app, "/o/acme").await.0, StatusCode::TOO_MANY_REQUESTS);
}

/// FTR-034 R-8: each level renders a chart with its table and no script; filters travel.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn former_drilldown_pages_render_without_script() {
    let tr = TempRegistry::new();
    let db = TestDb::new();
    let app = acme(&tr, &db).await;
    let t = now();
    let (year, month) = (t.year(), u8::from(t.month()));
    let pages = [
        "/o/acme/former".to_owned(),
        format!("/o/acme/former/{year}"),
        format!("/o/acme/former/{year}/{month:02}"),
        format!("/o/acme/former/{year}?how=left&admin=1"),
    ];
    // The layout's own scripts only: the pages and their charts add none.
    let (_, home) = get(&app, "/").await;
    let layout_scripts = home.matches("<script").count();
    for p in &pages {
        let (st, html) = get(&app, p).await;
        assert_eq!(st, StatusCode::OK, "{p}: {html}");
        assert_eq!(html.matches("<script").count(), layout_scripts, "{p}");
        assert!(!html.contains(" style="), "{p}");
    }
    let (_, years) = get(&app, &pages[0]).await;
    assert!(
        years.contains("<svg") && years.contains("data-chart-table"),
        "{years}"
    );
    assert!(
        years.contains(&format!("href=\"/o/acme/former/{year}\"")),
        "{years}"
    );
    let (_, months) = get(&app, &pages[1]).await;
    assert!(months.contains("fewer than 3"), "{months}");
    assert!(months.contains("how=left"), "{months}");
    let (_, spans) = get(&app, &pages[2]).await;
    assert!(spans.contains(r#"href="/id/samuel">samuel</a>"#), "{spans}");
    let (_, filtered) = get(&app, &pages[3]).await;
    assert!(
        filtered.contains(&format!(
            "/o/acme/former/{year}/{month:02}?how=left&#38;admin=1"
        )) || filtered.contains("fewer than 3"),
        "{filtered}"
    );
}

/// FTR-034 R-8: a year or month that is not one is 404, a bad `how` 400, before any read.
#[tokio::test]
async fn drilldown_bad_year_or_month_is_404() {
    let tr = TempRegistry::new();
    let app = mirror_app(&tr, 100);
    for p in [
        "/o/acme/former/1999",
        "/o/acme/former/2026/13",
        "/o/acme/former/2026/00",
        "/o/acme/former/x",
    ] {
        assert_eq!(get(&app, p).await.0, StatusCode::NOT_FOUND, "{p}");
    }
    assert_eq!(
        get(&app, "/o/acme/former?how=gone").await.0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        get(&app, "/o/acme/find?q=s").await.0,
        StatusCode::BAD_REQUEST
    );
    let (_, html) = get(&app, "/o/acme/find?q=s").await;
    assert!(html.contains("Type at least 2 characters"), "{html}");
    assert_eq!(
        get(&app, "/o/acme/former/2026/03?after=nope").await.0,
        StatusCode::BAD_REQUEST
    );
}

/// FTR-034 R-10.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn org_page_shows_the_timeline() {
    let tr = TempRegistry::new();
    let db = TestDb::new();
    let app = acme(&tr, &db).await;
    let (st, html) = get(&app, "/o/acme").await;
    assert_eq!(st, StatusCode::OK, "{html}");
    assert!(html.contains("data-timeline"), "{html}");
    assert!(html.contains("Joins and endings per month"), "{html}");
    assert!(html.contains("data-chart-table"), "{html}");
    // Admins first, with the since column.
    let sam = html.find(r#"href="/id/sam">sam</a>"#).expect("sam");
    let samira = html
        .find(r#"href="/id/samira">samira</a>"#)
        .expect("samira");
    assert!(sam < samira);
    assert!(html.contains("Member since (UTC)"), "{html}");
}

/// FTR-034 R-10.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn identity_page_shows_the_membership_timeline() {
    let tr = TempRegistry::new();
    let db = TestDb::new();
    let app = acme(&tr, &db).await;
    let (st, html) = get(&app, "/id/samuel").await;
    assert_eq!(st, StatusCode::OK, "{html}");
    assert!(html.contains("data-membership-timeline"), "{html}");
    assert!(html.contains("Acme Works"), "{html}");
    assert!(html.contains(">left<"), "{html}");
    let (_, html) = get(&app, "/id/sam").await;
    assert!(html.contains("stroke-dasharray"), "an open span: {html}");
    let (_, html) = get(&app, "/id/loner").await;
    assert!(!html.contains("data-membership-timeline"), "{html}");
}
