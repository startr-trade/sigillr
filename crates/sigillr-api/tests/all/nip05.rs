//! `GET /.well-known/nostr.json` (FEAT-044): the name's key while the user has it on, the empty
//! object for everyone else, 503 when the index cannot answer, 409 without a NIP-05 source.
//!
//! The tests read a real index and need PostgreSQL, as `make test-pg` does. The `Env`,
//! `register` and `get` helpers follow `tests/all/lookup.rs`.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use http::{HeaderMap, Request, StatusCode, header};
use http_body_util::BodyExt;
use secrecy::SecretString;
use serde_json::{Value, json};
use sigillr_api::{ApiState, router};
use sigillr_index::{Index, IndexConfig};
use sigillr_model::{By, CommitId, IdentityStatus, Kind, Mapping, OpKind, Pseudonym, UserId};
use sigillr_store::{Register, Registry};
use sigillr_telemetry::{Metrics, NIP05_REQUESTS};
use sigillr_testkit::TempRegistry;
use sigillr_testkit::keys::{Alg, new_key};
use sigillr_testkit::pg::TestDb;
use time::OffsetDateTime;
use tower::ServiceExt;

const MAX_AGE: u64 = 60;
const HEX: &str = "7e7e9c42a91bfef19fa929e5fda1b72e0ebc1a4c1141673e2794234d86addf4e";

fn now() -> OffsetDateTime {
    OffsetDateTime::now_utc()
        .replace_nanosecond(0)
        .expect("whole seconds")
}

fn uid(s: &str) -> UserId {
    UserId::from_registry(s).expect("a user_id")
}

struct Env {
    tr: TempRegistry,
    db: TestDb,
    ix: Index,
    app: Router,
}

impl Env {
    fn reg(&self) -> &Registry {
        self.tr.registry()
    }
}

fn state(ix: &Index, reader: sigillr_store::Reader) -> ApiState {
    ApiState::new(
        Arc::new(sigillr_api::IndexSource::new(
            ix.clone(),
            reader.clone(),
            Duration::from_secs(2),
        )),
        reader,
        Arc::new(sigillr_api::health::AlwaysReady),
    )
}

async fn env_with(metrics: Metrics, max_age: u64) -> Env {
    let tr = TempRegistry::new();
    let db = TestDb::new();
    let ix = Index::connect(IndexConfig::new(SecretString::from(db.url()), db.tls()))
        .await
        .expect("connect");
    let reader = tr.registry().reader().clone();
    ix.ensure(&reader, tr.registry().head())
        .await
        .expect("ensure");
    let app = router(
        state(&ix, reader)
            .with_cache_max_age(Duration::from_secs(max_age))
            .with_metrics(metrics)
            .with_nip05_source(ix.clone()),
    );
    Env { tr, db, ix, app }
}

async fn env() -> Env {
    env_with(Metrics::noop(), MAX_AGE).await
}

/// Registers `id` and applies the commit to the index.
async fn register(e: &Env, id: &str) {
    let c = e
        .reg()
        .register(
            Register {
                user_id: uid(id),
                kind: Kind::Person,
                pseudonym: Some(Pseudonym::from_registry("Alice").expect("pseudonym")),
                tags: Vec::new(),
                key: new_key(Alg::P256, now()),
                notice_version: None,
                binding_until: None,
            },
            now(),
        )
        .expect("register");
    e.ix.apply(e.reg().reader(), c.commit).await.expect("apply");
}

/// Commits `id`'s NIP-05 flag, key and status through the registry and applies the commit.
async fn set(e: &Env, id: &str, on: bool, key: Option<&str>, status: IdentityStatus) -> CommitId {
    let key = key.map(str::to_owned);
    let c = e
        .reg()
        .commit(&uid(id), now(), move |ed| {
            let mut r = ed.identity().cloned().expect("identity");
            r.nip05 = on;
            r.nip05_pubkey = key;
            r.status = status;
            ed.put_identity(r)?;
            let mut detail = Mapping::new();
            detail.insert("enabled", on);
            ed.push_op(OpKind::new_static("nip05_set"), By::User, None, detail)?;
            Ok(())
        })
        .expect("commit");
    e.ix.apply(e.reg().reader(), c.commit).await.expect("apply");
    c.commit
}

async fn get(app: &Router, uri: &str) -> (StatusCode, HeaderMap, Value) {
    let req = Request::get(uri)
        .header(header::ORIGIN, "https://nostr-client.example")
        .body(Body::empty())
        .expect("request");
    let r = app.clone().oneshot(req).await.expect("response");
    let status = r.status();
    let headers = r.headers().clone();
    let bytes = r.into_body().collect().await.expect("body").to_bytes();
    let body = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes).expect("a JSON body")
    };
    (status, headers, body)
}

fn hdr<'a>(h: &'a HeaderMap, name: &str) -> &'a str {
    h.get(name)
        .unwrap_or_else(|| panic!("header {name}"))
        .to_str()
        .expect("ascii header")
}

/// R-1: a user who turned the name on is answered with their key, in any case of the name,
/// with any origin allowed, the configured cache lifetime, the commit, and no redirect.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn nip05_served_when_on() {
    let e = env().await;
    register(&e, "alice").await;
    register(&e, "bob").await;
    let c = set(&e, "alice", true, Some(HEX), IdentityStatus::Active).await;
    for q in ["alice", "Alice", "ALICE"] {
        let (st, h, body) = get(&e.app, &format!("/.well-known/nostr.json?name={q}")).await;
        assert_eq!(st, StatusCode::OK, "{q}: {body}");
        assert_eq!(body, json!({"names": {"alice": HEX}}), "{q}");
        assert_eq!(hdr(&h, "content-type"), "application/json");
        assert_eq!(hdr(&h, "access-control-allow-origin"), "*");
        assert_eq!(
            hdr(&h, "cache-control"),
            format!("public, max-age={MAX_AGE}")
        );
        assert_eq!(hdr(&h, "sigillr-registry-commit"), c.to_string());
        assert!(h.get(header::LOCATION).is_none(), "a redirect");
    }
    // Only the name asked about: bob (off) is not listed beside alice.
    let (_, _, body) = get(&e.app, "/.well-known/nostr.json?name=bob").await;
    assert_eq!(body, json!({"names": {}}));
    // No path near it redirects.
    for p in [
        "/.well-known/nostr.json/",
        "/.well-known/nostr.json/?name=alice",
    ] {
        let (st, h, _) = get(&e.app, p).await;
        assert!(!st.is_redirection(), "{p} redirects");
        assert!(h.get(header::LOCATION).is_none(), "{p} redirects");
    }
}

/// R-2: whoever has the name off, or cannot be named, gets the same empty object, with 200.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn nip05_absent_when_off() {
    let e = env().await;
    register(&e, "alice").await;
    register(&e, "carol").await;
    let empty = json!({"names": {}});
    let ask = |q: &str| {
        let uri = format!("/.well-known/nostr.json{q}");
        let app = e.app.clone();
        async move {
            let (st, _, body) = get(&app, &uri).await;
            assert_eq!(st, StatusCode::OK, "{uri}: {body}");
            body
        }
    };
    // Off by default.
    assert_eq!(ask("?name=alice").await, empty);
    // On, then off.
    set(&e, "alice", true, Some(HEX), IdentityStatus::Active).await;
    assert_eq!(ask("?name=alice").await, json!({"names": {"alice": HEX}}));
    set(&e, "alice", false, None, IdentityStatus::Active).await;
    assert_eq!(ask("?name=alice").await, empty);
    // Off, with a key left in the record: the flag decides.
    set(&e, "alice", false, Some(HEX), IdentityStatus::Active).await;
    assert_eq!(ask("?name=alice").await, empty);
    // Disabled with the flag still set at its last commit.
    set(&e, "carol", true, Some(HEX), IdentityStatus::Disabled).await;
    assert_eq!(ask("?name=carol").await, empty);
    // An unknown name, a missing name, a 65-character name, a character outside the grammar,
    // and a query string that cannot be read.
    let long = "a".repeat(65);
    for q in [
        "?name=nobody".to_owned(),
        String::new(),
        "?other=alice".to_owned(),
        format!("?name={long}"),
        "?name=al%21ce".to_owned(),
        "?name=alice%40example.org".to_owned(),
        "?name=alice&name=alice".to_owned(),
        "?name=%FF".to_owned(),
    ] {
        assert_eq!(ask(&q).await, empty, "{q}");
    }
}

/// R-1 (supporting): `Cache-Control` follows the configured lifetime.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn nip05_cache_lifetime_header() {
    let e = env_with(Metrics::noop(), 17).await;
    register(&e, "alice").await;
    set(&e, "alice", true, Some(HEX), IdentityStatus::Active).await;
    for q in ["alice", "nobody"] {
        let (st, h, _) = get(&e.app, &format!("/.well-known/nostr.json?name={q}")).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(hdr(&h, "cache-control"), "public, max-age=17", "{q}");
    }
}

/// R-1 (supporting): an index that cannot answer gives 503 with `Retry-After` and
/// `no-store`, never an empty `names` object a client would cache.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn nip05_unavailable_index_is_503_not_empty() {
    let e = env().await;
    register(&e, "alice").await;
    set(&e, "alice", true, Some(HEX), IdentityStatus::Active).await;
    e.db.client()
        .await
        .batch_execute("DROP SCHEMA IF EXISTS sigillr_index CASCADE")
        .await
        .expect("drop schema");
    let (st, h, body) = get(&e.app, "/.well-known/nostr.json?name=alice").await;
    assert_eq!(st, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert_eq!(hdr(&h, "content-type"), "application/problem+json");
    assert_eq!(hdr(&h, "cache-control"), "no-store");
    assert!(h.get(header::RETRY_AFTER).is_some(), "Retry-After");
    assert!(body.get("names").is_none(), "{body}");
    assert_eq!(body["code"], "index_unavailable");
}

/// R-1 (supporting): each request is counted once by result; a state without a NIP-05 source
/// (a mirror) answers 409 `not_served_by_a_mirror`, counted as `unavailable`.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn nip05_counts_results() {
    use opentelemetry::metrics::MeterProvider as _;
    use opentelemetry_sdk::metrics::data::{AggregatedMetrics, MetricData};
    let exporter = opentelemetry_sdk::metrics::InMemoryMetricExporter::default();
    let provider = opentelemetry_sdk::metrics::SdkMeterProvider::builder()
        .with_reader(
            opentelemetry_sdk::metrics::PeriodicReader::builder(exporter.clone())
                .with_interval(Duration::from_secs(3600))
                .build(),
        )
        .build();
    let metrics = Metrics::new(&provider.meter("sigillr"));
    let e = env_with(metrics.clone(), MAX_AGE).await;
    register(&e, "alice").await;
    set(&e, "alice", true, Some(HEX), IdentityStatus::Active).await;
    let mirror = router(state(&e.ix, e.reg().reader().clone()).with_metrics(metrics));

    let (st, _, _) = get(&e.app, "/.well-known/nostr.json?name=alice").await;
    assert_eq!(st, StatusCode::OK);
    let (st, _, _) = get(&e.app, "/.well-known/nostr.json?name=nobody").await;
    assert_eq!(st, StatusCode::OK);
    let (st, _, body) = get(&mirror, "/.well-known/nostr.json?name=alice").await;
    assert_eq!(st, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["code"], "not_served_by_a_mirror");
    assert!(body.get("names").is_none());

    provider.force_flush().expect("flush");
    let rm = exporter
        .get_finished_metrics()
        .expect("metrics")
        .pop()
        .expect("one export");
    let mut counts: BTreeMap<String, u64> = BTreeMap::new();
    for m in rm.scope_metrics().flat_map(|s| s.metrics()) {
        if m.name() != NIP05_REQUESTS {
            continue;
        }
        let AggregatedMetrics::U64(MetricData::Sum(sum)) = m.data() else {
            panic!("{} is not a u64 sum", m.name());
        };
        for p in sum.data_points() {
            let label = p
                .attributes()
                .find(|kv| kv.key.as_str() == "result")
                .map(|kv| kv.value.as_str().into_owned())
                .expect("label");
            counts.insert(label, p.value());
        }
    }
    assert_eq!(counts.get("hit"), Some(&1), "{counts:?}");
    assert_eq!(counts.get("empty"), Some(&1), "{counts:?}");
    assert_eq!(counts.get("unavailable"), Some(&1), "{counts:?}");
}
