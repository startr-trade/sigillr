//! FEAT-047: the directory over the real listener, the binary's service, a temporary registry
//! and PostgreSQL. Needs PostgreSQL: `make test-pg`.

mod support;

use sigillr_model::{By, Clock as _, IdentityStatus, Kind, Mapping, OpKind, Pseudonym, UserId};
use sigillr_store::Register;
use sigillr_testkit::keys::{Alg, new_key};
use support::public::PublicAnswer;
use support::{Options, TestServer};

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
                binding_until: None,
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
        Options::default(),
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

// ---- T6 ----

/// A fixture commit setting `id`'s tags and status, with a `profile_edit` op as the profile
/// page writes one.
fn edit(server: &TestServer, id: &str, tags: Option<&[&str]>, status: Option<IdentityStatus>) {
    let tags: Option<Vec<String>> = tags.map(|t| t.iter().map(|s| (*s).to_owned()).collect());
    server
        .service
        .account
        .registry
        .commit(&user(id), server.clock.now(), move |e| {
            let mut r = e.identity().expect("identity").clone();
            if let Some(t) = tags {
                r.tags = t;
            }
            if let Some(s) = status {
                r.status = s;
            }
            e.put_identity(r)?;
            e.push_op(
                OpKind::new_static("profile_edit"),
                By::User,
                None,
                Mapping::new(),
            )?;
            Ok(())
        })
        .expect("fixture commit");
}

/// R-1: browsing a tag lists the active identities carrying it, by user_id, a page at a time;
/// one set to `disabled` leaves the list.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn browse_by_tag_lists_active_identities() {
    let server = TestServer::start().await;
    register(
        &server,
        "tag-carol",
        Kind::Person,
        Some("Carol"),
        &["Rust", "maths"],
    );
    register(&server, "tag-alice", Kind::Person, Some("Alice"), &["rust"]);
    register(
        &server,
        "tag-bob",
        Kind::Organisation,
        Some("Bob Works"),
        &["RUST"],
    );
    register(&server, "tag-dave", Kind::Person, Some("Dave"), &["go"]);

    let res = get(&server, "/v1/directory/tags/rust").await;
    assert_eq!(res.status, 200, "{}", res.body);
    assert_eq!(ids(&res), vec!["tag-alice", "tag-bob", "tag-carol"]);
    let alice = &res.json()["items"][0];
    assert_eq!(alice["pseudonym"], "Alice");
    assert_eq!(alice["kind"], "person");
    assert_eq!(alice["tags"], serde_json::json!(["rust"]));
    assert_eq!(alice["proofing"], "self-asserted");
    assert_eq!(alice["icon"], "/icons/v1/tag-alice.svg");

    // One is disabled by a fixture commit: the next answer lists the two active ones.
    edit(&server, "tag-bob", None, Some(IdentityStatus::Disabled));
    let res = get(&server, "/v1/directory/tags/rust").await;
    assert_eq!(ids(&res), vec!["tag-alice", "tag-carol"]);
    assert_eq!(
        res.header("sigillr-registry-commit"),
        Some(server.service.account.registry.head().to_string().as_str())
    );

    // The cursor pages through them, one at a time.
    let p1 = get(&server, "/v1/directory/tags/rust?limit=1").await;
    assert_eq!(ids(&p1), vec!["tag-alice"]);
    let next = p1.json()["next"].as_str().expect("a cursor").to_owned();
    let p2 = get(
        &server,
        &format!("/v1/directory/tags/rust?limit=1&after={next}"),
    )
    .await;
    assert_eq!(ids(&p2), vec!["tag-carol"]);
    let next = p2.json()["next"].as_str().expect("a cursor").to_owned();
    let p3 = get(
        &server,
        &format!("/v1/directory/tags/rust?limit=1&after={next}"),
    )
    .await;
    assert!(ids(&p3).is_empty());
    assert!(p3.json()["next"].is_null());

    // A kind filter, and the pages show the same list.
    let res = get(&server, "/v1/directory/tags/maths?kind=person").await;
    assert_eq!(ids(&res), vec!["tag-carol"]);
    let page = get(&server, "/tags/rust").await;
    assert_eq!(page.status, 200);
    assert!(
        page.body.contains(r#"href="/id/tag-alice""#),
        "{}",
        page.body
    );
    assert!(!page.body.contains("tag-bob"), "{}", page.body);
}

/// R-1: a change of tags (as the profile page commits it) moves the identity from the old tag
/// to the new one on the next answer, and the counts follow. The counts list only tags at or
/// above their aggregate threshold (FTR-035: 3 for an interest), so each tag counted here has
/// at least three holders.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn browse_by_tag_follows_tag_changes() {
    let server = TestServer::start().await;
    register(
        &server,
        "chg-ann",
        Kind::Person,
        Some("Ann"),
        &["chess", "lang:en"],
    );
    for (id, name) in [("chg-ben", "Ben"), ("chg-cy", "Cy"), ("chg-di", "Di")] {
        register(&server, id, Kind::Person, Some(name), &["chess"]);
    }
    for (id, name) in [("chg-eve", "Eve"), ("chg-fay", "Fay"), ("chg-gus", "Gus")] {
        register(&server, id, Kind::Person, Some(name), &["go"]);
    }
    let tags = get(&server, "/v1/directory/tags").await.json();
    let list = tags["tags"].as_array().expect("tags");
    assert!(
        list.contains(&serde_json::json!({"tag": "chess", "count": 4})),
        "{tags}"
    );
    assert!(
        list.contains(&serde_json::json!({"tag": "go", "count": 3})),
        "{tags}"
    );

    edit(&server, "chg-ann", Some(&["go", "lang:en"]), None);
    assert_eq!(
        ids(&get(&server, "/v1/directory/tags/chess").await),
        vec!["chg-ben", "chg-cy", "chg-di"]
    );
    assert_eq!(
        ids(&get(&server, "/v1/directory/tags/go").await),
        vec!["chg-ann", "chg-eve", "chg-fay", "chg-gus"]
    );
    assert_eq!(
        ids(&get(&server, "/v1/directory/tags/lang:en").await),
        vec!["chg-ann"]
    );
    let tags = get(&server, "/v1/directory/tags").await.json();
    let list = tags["tags"].as_array().expect("tags");
    assert!(
        list.contains(&serde_json::json!({"tag": "chess", "count": 3})),
        "{tags}"
    );
    assert!(
        list.contains(&serde_json::json!({"tag": "go", "count": 4})),
        "{tags}"
    );

    // Every tag removed: the identity is listed under none, and the counts follow.
    edit(&server, "chg-ann", Some(&[]), None);
    assert_eq!(
        ids(&get(&server, "/v1/directory/tags/go").await),
        vec!["chg-eve", "chg-fay", "chg-gus"]
    );
    assert!(ids(&get(&server, "/v1/directory/tags/lang:en").await).is_empty());
    let tags = get(&server, "/v1/directory/tags").await.json();
    let list = tags["tags"].as_array().expect("tags");
    assert!(
        list.contains(&serde_json::json!({"tag": "go", "count": 3})),
        "{tags}"
    );
    assert!(!list.iter().any(|t| t["tag"] == "lang:en"), "{tags}");
}

/// R-2: a search lists the active identities with a pseudonym word starting with each word
/// searched: a prefix, a second word, accented and unaccented spellings; not a disabled one.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn search_by_pseudonym() {
    let server = TestServer::start().await;
    register(&server, "srch-jose", Kind::Person, Some("José Núñez"), &[]);
    register(
        &server,
        "srch-josie",
        Kind::Person,
        Some("Josie Grant"),
        &[],
    );
    register(&server, "srch-mojo", Kind::Person, Some("Mojo Jojo"), &[]);
    register(&server, "srch-gone", Kind::Person, Some("Jose Gone"), &[]);
    edit(&server, "srch-gone", None, Some(IdentityStatus::Disabled));

    let find = |q: &'static str| {
        let server = &server;
        async move {
            let res = get(server, &format!("/v1/directory/search?q={q}")).await;
            assert_eq!(res.status, 200, "{q}: {}", res.body);
            ids(&res)
        }
    };
    // A prefix of a word (not the middle of one: Mojo is found by its second word only).
    assert_eq!(find("jos").await, vec!["srch-jose", "srch-josie"]);
    assert_eq!(
        find("jo").await,
        vec!["srch-jose", "srch-josie", "srch-mojo"]
    );
    // A second word narrows it.
    assert_eq!(find("jos+nu").await, vec!["srch-jose"]);
    assert_eq!(find("gra+jo").await, vec!["srch-josie"]);
    // Accented and unaccented spellings, any case.
    assert_eq!(find("NUNEZ").await, vec!["srch-jose"]);
    assert_eq!(find("n%C3%BA%C3%B1ez").await, vec!["srch-jose"]);
    assert_eq!(find("jos%C3%A9").await, vec!["srch-jose"]);
    // The disabled one is not found, and a word nobody has finds nothing.
    assert!(find("gone").await.is_empty());
    assert!(find("zz").await.is_empty());

    // The search page shows the same rows.
    let page = get(&server, "/search?q=nunez").await;
    assert_eq!(page.status, 200);
    assert!(
        page.body.contains(r#"href="/id/srch-jose""#),
        "{}",
        page.body
    );
    assert!(page.body.contains("Words match from their start"));
}

/// R-2: `%`, `_` and `\` are never wildcards: a search made of them finds nobody, and one that
/// holds them finds only what the words before and after them start.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn search_escapes_like_metacharacters() {
    let server = TestServer::start().await;
    register(&server, "esc-sure", Kind::Person, Some("100% sure"), &[]);
    register(&server, "esc-ab", Kind::Person, Some("a_b"), &[]);
    register(&server, "esc-back", Kind::Person, Some("back\\slash"), &[]);
    register(
        &server,
        "esc-plain",
        Kind::Person,
        Some("Plain Person"),
        &[],
    );

    // Made only of the three: nothing is searched, and nobody is listed.
    for q in ["%25", "%25%25", "_", "__", "%5C", "%5C%5C", "%25_%5C"] {
        let res = get(&server, &format!("/v1/directory/search?q={q}")).await;
        assert_eq!(res.status, 400, "{q}: {}", res.body);
        assert_eq!(code(&res), "query_too_short", "{q}");
        assert!(res.json()["items"].is_null());
    }
    // Next to a word, they are separators: only the word's start counts.
    for (q, want) in [
        ("10%25", vec!["esc-sure"]),
        ("%25su", vec!["esc-sure"]),
        ("ba%5C", vec!["esc-back"]),
        ("sl%25", vec!["esc-back"]),
        ("pl_pe", vec!["esc-plain"]),
        ("%25lain", vec![]),
    ] {
        let res = get(&server, &format!("/v1/directory/search?q={q}")).await;
        assert_eq!(res.status, 200, "{q}: {}", res.body);
        assert_eq!(ids(&res), want, "{q}");
    }
}

// ---- T9 ----

/// The tags of `user_id`'s `identity.yaml` at the registry head, if it is registered.
fn stored_tags(server: &TestServer, user_id: &str) -> Option<Vec<String>> {
    let reg = &server.service.account.registry;
    reg.reader()
        .snapshot(reg.head())
        .expect("snapshot")
        .identity(&user(user_id))
        .expect("read")
        .map(|d| d.identity.tags)
}

/// R-1: tags given at sign-up follow the profile page's rules (FEAT-039's `check_tags`): they
/// are stored in its encoding, and a refused tag refuses the sign-up with every error and
/// commits nothing.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn register_tags_follow_the_rules() {
    let server = TestServer::start().await;
    let typed = ["rust", "LANG:en", "geo:IN"];
    let res = server
        .client(Some("s1"))
        .post_json(
            "/signup",
            support::with_ack(serde_json::json!({ "user_id": "tagged-one", "tags": typed })),
        )
        .await;
    assert_eq!(res.status, 201, "{}", res.body);
    let want = sigillr_account::profile::check_tags(
        &typed.iter().map(|t| (*t).to_owned()).collect::<Vec<_>>(),
    )
    .expect("accepted");
    let stored = stored_tags(&server, "tagged-one").expect("registered");
    assert_eq!(stored, want);
    assert!(stored.contains(&"rust".to_owned()), "{stored:?}");
    assert!(stored.contains(&"lang:en".to_owned()), "{stored:?}");
    assert!(stored.iter().any(|t| t.starts_with("geo:")), "{stored:?}");
    // The directory lists it under each tag.
    assert_eq!(
        ids(&get(&server, "/v1/directory/tags/lang:en").await),
        vec!["tagged-one"]
    );

    // Refused: an email-like and a phone-like interest, a place finer than a country, and one
    // interest over the count limit; every error is named and nothing is committed.
    let head = server.service.account.registry.head();
    let mut bad: Vec<String> = vec![
        "me@example.com".into(),
        "+1 555 123 4567".into(),
        "geo:IN-KA".into(),
    ];
    bad.extend((0..=sigillr_account::profile::INTERESTS_MAX).map(|i| format!("topic{i}")));
    let res = server
        .client(Some("s2"))
        .post_json(
            "/signup",
            support::with_ack(serde_json::json!({ "user_id": "tagged-two", "tags": bad })),
        )
        .await;
    assert_eq!(res.status, 422, "{}", res.body);
    assert_eq!(res.error(), "invalid_tags");
    let errors = res.json()["errors"].as_array().expect("errors").clone();
    assert_eq!(errors.len(), 4, "{errors:?}");
    let text = res.json()["message"]
        .as_str()
        .unwrap_or_default()
        .to_owned();
    assert!(text.contains("me@example.com"), "{text}");
    assert!(text.contains("too many interests"), "{text}");
    assert_eq!(
        server.service.account.registry.head(),
        head,
        "nothing committed"
    );
    assert_eq!(stored_tags(&server, "tagged-two"), None);
}

// ---- FTR-031: probation ----

/// Registers `user_id` as created at `created`, as a fixture. Probation counts against the
/// wall clock (the API reads `now_utc`), not the test server's fixed clock.
fn register_at(
    server: &TestServer,
    user_id: &str,
    pseudonym: &str,
    tags: &[&str],
    created: time::OffsetDateTime,
) -> sigillr_model::Fingerprint {
    let key = new_key(Alg::P256, created);
    let fp = key.fingerprint;
    server
        .service
        .account
        .registry
        .register(
            Register {
                user_id: user(user_id),
                kind: Kind::Person,
                pseudonym: Some(Pseudonym::from_registry(pseudonym).expect("pseudonym")),
                tags: tags.iter().map(|t| (*t).to_owned()).collect(),
                key,
                notice_version: None,
                binding_until: None,
            },
            created,
        )
        .expect("register");
    fp
}

/// A server with probation `probation`, one identity eight days old (`prob-old`) and one just
/// registered (`prob-new`), both tagged `rust`.
async fn probation_server(probation: &str) -> (TestServer, sigillr_model::Fingerprint) {
    let server = TestServer::start_with_env(
        Options::default(),
        &[("SIGILLR_DIRECTORY_PROBATION", probation)],
    )
    .await;
    let now = time::OffsetDateTime::now_utc();
    register_at(
        &server,
        "prob-old",
        "Probe Old",
        &["rust"],
        now - time::Duration::days(8),
    );
    let fp = register_at(&server, "prob-new", "Probe New", &["rust"], now);
    (server, fp)
}

/// R-1: a just-registered identity is absent from the tag page and the search page; one eight
/// days old is listed.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn probation_hides_new_identity_from_the_pages() {
    let (server, _) = probation_server("1h").await;
    for path in ["/tags/rust", "/search?q=probe"] {
        let page = get(&server, path).await;
        assert_eq!(page.status, 200, "{path}");
        assert!(
            page.body.contains(r#"href="/id/prob-old""#),
            "{path}: {}",
            page.body
        );
        assert!(!page.body.contains("prob-new"), "{path}: {}", page.body);
    }
}

/// R-2: the identity under probation is still found by its key and by its user_id, active, and
/// is in neither listing.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn probation_identity_is_still_found_by_key_and_user_id() {
    let (server, fp) = probation_server("1h").await;
    let by_id = get(&server, "/v1/identities/prob-new").await;
    assert_eq!(by_id.status, 200, "{}", by_id.body);
    assert_eq!(by_id.json()["identity"]["status"], "active");
    let by_key = get(&server, &format!("/v1/keys/{fp}")).await;
    assert_eq!(by_key.status, 200, "{}", by_key.body);
    let tag = get(&server, "/v1/directory/tags/rust").await;
    assert_eq!(ids(&tag), vec!["prob-old"]);
    let search = get(&server, "/v1/directory/search?q=probe").await;
    assert_eq!(ids(&search), vec!["prob-old"]);
}

/// R-2: with probation `0s` the fresh identity is listed.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn probation_off_lists_every_identity() {
    let (server, _) = probation_server("0s").await;
    let tag = get(&server, "/v1/directory/tags/rust").await;
    assert_eq!(ids(&tag), vec!["prob-new", "prob-old"]);
}
