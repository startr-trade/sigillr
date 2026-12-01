//! FEAT-047: the directory over the real listener, the binary's service, a temporary registry
//! and PostgreSQL. Needs PostgreSQL: `make test-pg`.

mod support;

use sigillr_model::{Clock as _, Kind, Pseudonym, UserId};
use sigillr_store::Register;
use sigillr_testkit::keys::{Alg, new_key};
use support::TestServer;
use support::public::PublicAnswer;

// ---- helpers ----

fn user(s: &str) -> UserId {
    UserId::from_registry(s).expect("user_id")
}

/// Registers `user_id` straight through the registry, with `pseudonym` and `tags`, as a
/// fixture; the index follows on the next answer.
fn register(
    server: &TestServer,
    user_id: &str,
    kind: Kind,
    pseudonym: Option<&str>,
    tags: &[&str],
) {
    let now = server.clock.now();
    server
        .service
        .account
        .registry
        .register(
            Register {
                user_id: user(user_id),
                kind,
                pseudonym: pseudonym.map(|p| Pseudonym::from_registry(p).expect("pseudonym")),
                tags: tags.iter().map(|t| (*t).to_owned()).collect(),
                key: new_key(Alg::P256, now),
                notice_version: None,
            },
            now,
        )
        .expect("register");
}

async fn get(server: &TestServer, path: &str) -> PublicAnswer {
    server.public().get_json(path).await
}

fn code(res: &PublicAnswer) -> String {
    res.json()["code"].as_str().unwrap_or_default().to_owned()
}

fn ids(res: &PublicAnswer) -> Vec<String> {
    res.json()["items"]
        .as_array()
        .expect("items")
        .iter()
        .map(|e| e["user_id"].as_str().expect("user_id").to_owned())
        .collect()
}

// ---- T5 ----

/// R-2: a search with no query, or a word under 2 characters, is `400 query_too_short`.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn search_short_query_is_400() {
    let server = TestServer::start().await;
    register(
        &server,
        "short-ada",
        Kind::Person,
        Some("Ada Byron"),
        &["maths"],
    );
    for path in [
        "/v1/directory/search",
        "/v1/directory/search?q=",
        "/v1/directory/search?q=a",
        "/v1/directory/search?q=a+b",
        "/v1/directory/search?q=ada+b",
        "/v1/directory/search?q=%25%25",
    ] {
        let res = get(&server, path).await;
        assert_eq!(res.status, 400, "{path}: {}", res.body);
        assert_eq!(code(&res), "query_too_short", "{path}");
        assert_eq!(res.header("content-type"), Some("application/problem+json"));
    }
    let res = get(&server, "/v1/directory/search?q=ad").await;
    assert_eq!(res.status, 200, "{}", res.body);
    assert_eq!(ids(&res), vec!["short-ada"]);
}

/// R-1: each error of the route table, the clamp of `limit`, `429` after the directory's
/// budget and `503` once the index cannot answer.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn directory_route_errors() {
    let server = TestServer::start_with_env(
        support::Options::default(),
        &[("SIGILLR_LIMIT_DIRECTORY", "60/3600")],
    )
    .await;
    // 101 identities carrying one tag: more than the longest page.
    for i in 0..101 {
        register(
            &server,
            &format!("err-{i:03}"),
            Kind::Person,
            Some(&format!("Person {i}")),
            &["crowd"],
        );
    }

    // A limit above the maximum is clamped to 100, and the page names its next cursor.
    let res = get(&server, "/v1/directory/tags/crowd?limit=1000").await;
    assert_eq!(res.status, 200, "{}", res.body);
    let page = res.json();
    assert_eq!(page["items"].as_array().expect("items").len(), 100);
    let next = page["next"].as_str().expect("a cursor").to_owned();
    assert!(
        res.header("cache-control")
            .is_some_and(|c| c.starts_with("public, max-age=")),
        "{:?}",
        res.headers
    );
    assert!(res.header("sigillr-registry-commit").is_some());
    let res = get(&server, &format!("/v1/directory/tags/crowd?after={next}")).await;
    assert_eq!(res.status, 200, "{}", res.body);
    assert_eq!(ids(&res), vec!["err-100"]);
    assert!(res.json()["next"].is_null());
    // The default page is 50.
    let res = get(&server, "/v1/directory/tags/crowd").await;
    assert_eq!(res.json()["items"].as_array().expect("items").len(), 50);

    for (path, want) in [
        ("/v1/directory/tags/%20", "invalid_tag"),
        (
            &*format!("/v1/directory/tags/{}", "x".repeat(65)),
            "invalid_tag",
        ),
        ("/v1/directory/tags/crowd?after=%21%21", "bad_cursor"),
        ("/v1/directory/tags/crowd?after=err-001", "bad_cursor"),
        ("/v1/directory/search?q=person&after=%21%21", "bad_cursor"),
        ("/v1/directory/tags/crowd?kind=robot", "bad_kind"),
        ("/v1/directory/search?q=person&kind=robot", "bad_kind"),
        ("/v1/directory/tags?limit=0", "bad_limit"),
        ("/v1/directory/tags?limit=x", "bad_limit"),
        ("/v1/directory/tags/crowd?limit=0", "bad_limit"),
        ("/v1/directory/tags/crowd?limit=x", "bad_limit"),
        ("/v1/directory/search?q=person&limit=0", "bad_limit"),
        ("/v1/directory/search?q=person&limit=x", "bad_limit"),
        (
            &*format!("/v1/directory/search?q={}", "a".repeat(129)),
            "query_too_long",
        ),
    ] {
        let res = get(&server, path).await;
        assert_eq!(res.status, 400, "{path}: {}", res.body);
        assert_eq!(code(&res), want, "{path}");
    }
    let res = get(&server, "/v1/directory/tags").await;
    assert_eq!(res.status, 200, "{}", res.body);
    assert_eq!(
        res.json()["tags"][0],
        serde_json::json!({"tag": "crowd", "count": 101})
    );

    // The index cannot answer: 503 with Retry-After, not cached.
    server.service.index.discard().await.expect("discard");
    let res = get(&server, "/v1/directory/tags/crowd").await;
    assert_eq!(res.status, 503, "{}", res.body);
    assert!(res.header("retry-after").is_some(), "{:?}", res.headers);
    assert_eq!(res.header("cache-control"), Some("no-store"));

    // Past the directory's budget: 429 with Retry-After and the rate_limited body.
    let mut refused = None;
    for _ in 0..60 {
        let res = get(&server, "/v1/directory/tags").await;
        if res.status == 429 {
            refused = Some(res);
            break;
        }
    }
    let res = refused.expect("refused within the budget");
    assert_eq!(code(&res), "rate_limited");
    assert!(
        res.header("retry-after")
            .and_then(|s| s.parse::<u64>().ok())
            .is_some_and(|s| s >= 1),
        "{:?}",
        res.headers
    );
}
