//! `sigillr serve --mirror` (FTR-002): a mirror serves the lookups from its verified copy, even
//! with the upstream gone (R-2), refuses everything else (R-4), follows the state file a sync
//! writes, and refuses a head that went back.

#[path = "support/forge.rs"]
mod forge;

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use http::{HeaderMap, Method, Request, StatusCode, header};
use serde_json::Value;
use sigillr::config::LogConfig;
use sigillr::mirror::{Mirror, MirrorError, MirrorOptions};
use sigillr::sync::{SyncOptions, state};
use sigillr_api::{ApiState, SnapshotSource};
use sigillr_model::{CommitId, FixedClock};
use sigillr_store::clone::STATE_FILE;
use sigillr_store::{AllowedSigners, Signer};
use sigillr_telemetry::Metrics;
use sigillr_testkit::TempRegistry;
use sigillr_testkit::fixtures::{register_request, user_id};
use sigillr_web::CertFiles;
use time::OffsetDateTime;
use tower::ServiceExt;
use url::Url;

use forge::Served;

const ORIGIN: &str = sigillr_testkit::TEST_ORIGIN;
const PROBLEM_TYPE: &str = "urn:sigillr:problem:mirror-read-only";

/// An upstream registry with registrations, served on loopback, and a mirror's options for it.
struct Fixture {
    tr: TempRegistry,
    served: Option<Served>,
    trusted: AllowedSigners,
    work: tempfile::TempDir,
    next: usize,
}

impl Fixture {
    async fn new(n: usize) -> Fixture {
        let tr = TempRegistry::new();
        let now = OffsetDateTime::now_utc();
        for i in 1..=n {
            tr.registry()
                .register(register_request(i, now), now)
                .expect("register");
        }
        let bare = sigillr_store::Reader::open(tr.path(), tr.registry().reader().trusted())
            .expect("reader");
        let served = Served::start(sigillr_api::registry_git::router(bare)).await;
        let signer = Signer::load(tr.signing_key_path()).expect("signer");
        Fixture {
            tr,
            served: Some(served),
            trusted: AllowedSigners::service(signer.public_key()),
            work: tempfile::tempdir().expect("tempdir"),
            next: n + 1,
        }
    }

    fn add(&mut self, k: usize) {
        let now = OffsetDateTime::now_utc();
        for _ in 0..k {
            self.tr
                .registry()
                .register(register_request(self.next, now), now)
                .expect("register");
            self.next += 1;
        }
    }

    fn head(&self) -> CommitId {
        self.tr.registry().reader().head().expect("head")
    }

    fn clone_dir(&self, name: &str) -> PathBuf {
        self.work.path().join(name)
    }

    /// A sync of `upstream` into the copy `name`.
    fn sync_opts(&self, upstream: &str, name: &str) -> SyncOptions {
        SyncOptions {
            upstream: Url::parse(upstream).expect("url"),
            clone: self.clone_dir(name),
            trusted: self.trusted.clone(),
            instance: ORIGIN.to_owned(),
            connect_to: None,
            ca_file: None,
            timeout: Duration::from_secs(60),
            connect_timeout: Duration::from_secs(5),
            max_bytes: 512 << 20,
            max_objects: 5_000_000,
            parallel: 8,
            full_check: false,
            full_check_every: Duration::from_secs(24 * 3600),
        }
    }

    fn upstream(&self) -> String {
        self.served.as_ref().expect("upstream served").url()
    }

    /// A mirror of the upstream in the copy `name`, polling its state file every 50 ms and
    /// with no sync task of its own.
    fn opts(&self, name: &str) -> MirrorOptions {
        MirrorOptions {
            sync: self.sync_opts(&self.upstream(), name),
            listen: SocketAddr::from(([127, 0, 0, 1], 0)),
            tls: CertFiles {
                cert_file: PathBuf::from("unused.crt"),
                key_file: PathBuf::from("unused.key"),
            },
            stale_after: Duration::from_secs(24 * 3600),
            sync_interval: Duration::ZERO,
            cache_max_age: Duration::from_secs(60),
            shutdown_grace: Duration::from_secs(1),
            state_poll: Duration::from_millis(50),
            log: LogConfig {
                filter: "info".into(),
                format: None,
            },
        }
    }
}

async fn send(app: &Router, method: Method, uri: &str) -> (StatusCode, HeaderMap, Value) {
    let r = app
        .clone()
        .oneshot(
            Request::builder()
                .method(method)
                .uri(uri)
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    let status = r.status();
    let headers = r.headers().clone();
    let bytes = axum::body::to_bytes(r.into_body(), usize::MAX)
        .await
        .expect("body");
    (
        status,
        headers,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

async fn get(app: &Router, uri: &str) -> (StatusCode, Value) {
    let (st, _, body) = send(app, Method::GET, uri).await;
    (st, body)
}

/// The rpc names of the lookup service, from its proto file.
fn lookup_rpcs() -> Vec<String> {
    let proto = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../sigillr-api/proto/sigillr/lookup/v1/lookup.proto"
    ))
    .expect("lookup.proto");
    proto
        .lines()
        .filter_map(|l| l.trim().strip_prefix("rpc "))
        .filter_map(|l| l.split('(').next())
        .map(|n| n.trim().to_owned())
        .collect()
}

/// Every (method, path) of the merged contract, each `{name}` segment filled with `x`.
fn contract_routes() -> Vec<(Method, String)> {
    let doc = sigillr::contract::openapi();
    let mut out = Vec::new();
    for (path, item) in &doc.paths.paths {
        let filled: String = path
            .split('/')
            .map(|seg| if seg.starts_with('{') { "x" } else { seg })
            .collect::<Vec<_>>()
            .join("/");
        for (m, op) in [
            (Method::GET, item.get.is_some()),
            (Method::PUT, item.put.is_some()),
            (Method::POST, item.post.is_some()),
            (Method::DELETE, item.delete.is_some()),
            (Method::PATCH, item.patch.is_some()),
            (Method::HEAD, item.head.is_some()),
            (Method::OPTIONS, item.options.is_some()),
        ] {
            if op {
                out.push((m, filled.clone()));
            }
        }
    }
    out
}

/// R-4: the guard's allowlist decides, for every route of the contract and every rpc of the
/// lookup service: only the two lookups (REST and gRPC), the contract, the docs and the
/// health routes are served; everything else, a route added later included, answers `409`
/// with the problem type and code and sets no cookie.
#[tokio::test(flavor = "multi_thread")]
async fn mirror_refuses_writes_and_logins() {
    let tr = TempRegistry::new();
    let reader = tr.registry().reader().clone();
    let state = ApiState::new(
        Arc::new(SnapshotSource::for_tests(
            reader.clone(),
            FixedClock::new(OffsetDateTime::now_utc()),
            "https://upstream.test/registry.git",
            OffsetDateTime::now_utc(),
        )),
        reader.clone(),
        Arc::new(sigillr::mirror::MirrorReadiness::new(reader)),
    );
    let app = sigillr::mirror::router(state);

    let served = [
        (Method::GET, "/v1/keys/x".to_owned()),
        (Method::GET, "/v1/identities/x".to_owned()),
        // one identity's membership spans are read from the registry (FTR-036 T5)
        (Method::GET, "/v1/orgs/x/members/x/spans".to_owned()),
    ];
    let mut cases: Vec<(Method, String, bool)> = contract_routes()
        .into_iter()
        .map(|(m, p)| {
            let ok = served.contains(&(m.clone(), p.clone()));
            (m, p, ok)
        })
        .collect();
    for rpc in lookup_rpcs() {
        let ok = matches!(rpc.as_str(), "GetKey" | "GetIdentity" | "MembershipSpans");
        cases.push((Method::POST, format!("/sigillr.lookup.v1.Lookup/{rpc}"), ok));
    }
    for (m, p) in [
        (Method::GET, "/openapi.json"),
        (Method::GET, "/docs"),
        (Method::GET, "/healthz"),
        (Method::GET, "/readyz"),
        (Method::GET, "/registry.git/info/refs"),
    ] {
        cases.push((m, p.to_owned(), true));
    }
    for (m, p) in [
        (Method::GET, "/"),
        (Method::POST, "/oauth2/token"),
        (Method::GET, "/.well-known/openid-configuration"),
        (Method::POST, "/signup"),
        (Method::GET, "/.well-known/sigillr-instance.json"),
        (Method::GET, "/u/x/did.json"),
        (Method::GET, "/.well-known/nostr.json"),
        (Method::POST, "/v1/sigstore/resolve"),
        (Method::DELETE, "/v1/keys/x"),
    ] {
        cases.push((m, p.to_owned(), false));
    }
    assert!(
        cases.iter().filter(|c| !c.2).count() > 10,
        "the contract lists the routes a mirror refuses"
    );

    for (m, p, ok) in cases {
        let (st, h, body) = send(&app, m.clone(), &p).await;
        if ok {
            assert_ne!(st, StatusCode::CONFLICT, "{m} {p} is served: {body}");
            continue;
        }
        assert_eq!(st, StatusCode::CONFLICT, "{m} {p} is refused");
        assert_eq!(body["type"], PROBLEM_TYPE, "{m} {p}");
        assert_eq!(body["code"], "not_served_by_a_mirror", "{m} {p}");
        assert!(
            body["detail"].as_str().unwrap_or_default().contains(ORIGIN),
            "{m} {p}: names the instance: {body}"
        );
        assert_eq!(
            h.get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok()),
            Some("application/problem+json"),
            "{m} {p}"
        );
        assert!(h.get(header::SET_COOKIE).is_none(), "{m} {p}: no cookie");
    }
}

/// R-2: with its upstream gone after the sync, the mirror still answers the lookups and serves
/// its copy at `/registry.git`.
#[tokio::test(flavor = "multi_thread")]
async fn mirror_serves_lookups_offline() {
    let mut fx = Fixture::new(3).await;
    let opts = fx.opts("copy.git");
    sigillr::sync::sync(&opts.sync).await.expect("sync");
    fx.served = None;

    let mirror = Mirror::start(&opts, Metrics::noop()).expect("mirror starts");
    let app = mirror.router();
    let id = user_id(2);
    let (st, body) = get(&app, &format!("/v1/identities/{id}")).await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(body["identity"]["user_id"], id.as_str());
    assert_eq!(body["registry_commit"], fx.head().to_string());
    assert_eq!(body["mirror"]["stale"], false);
    let fp = body["keys"][0]["fingerprint"].as_str().expect("a key");
    let (st, body) = get(&app, &format!("/v1/keys/{fp}")).await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(body["user_id"], id.as_str());
    let (st, _, _) = send(&app, Method::GET, "/registry.git/info/refs").await;
    assert_eq!(st, StatusCode::OK);
    let (st, _) = get(&app, "/readyz").await;
    assert_eq!(st, StatusCode::OK);
    mirror.stop().await;
}

/// DEF-044 R-2: a mirror whose copy keeps the packs it received (a packed upstream) answers
/// lookups from them, and picks up a head whose objects arrived in a new pack.
#[tokio::test(flavor = "multi_thread")]
async fn mirror_serves_from_a_pack_kept_copy() {
    let mut fx = Fixture::new(3).await;
    let mut cfg = fx.tr.config().clone();
    cfg.pack = sigillr_store::PackPolicy {
        grace: Duration::ZERO,
        merge_min_age: Duration::ZERO,
        ..sigillr_store::PackPolicy::default()
    };
    fx.tr.close();
    let reg = sigillr_store::Registry::open(&cfg).expect("open");
    assert_eq!(reg.housekeep().expect("pass").loose, 0);
    let opts = fx.opts("copy.git");
    sigillr::sync::sync(&opts.sync).await.expect("first sync");
    let pack_dir = opts.sync.clone.join("objects").join("pack");
    assert!(std::fs::read_dir(&pack_dir).expect("packs kept").count() >= 2);
    let mirror = Mirror::start(&opts, Metrics::noop()).expect("mirror starts");
    let app = mirror.router();
    let (st, body) = get(&app, &format!("/v1/identities/{}", user_id(2))).await;
    assert_eq!(st, StatusCode::OK, "{body}");
    tokio::time::sleep(Duration::from_millis(1100)).await;
    let now = OffsetDateTime::now_utc();
    reg.register(register_request(4, now), now)
        .expect("register");
    reg.housekeep().expect("second pass");
    sigillr::sync::sync(&opts.sync).await.expect("second sync");
    let head = reg.reader().head().expect("head");
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let (st, body) = get(&app, &format!("/v1/identities/{}", user_id(4))).await;
        if st == StatusCode::OK {
            assert_eq!(body["registry_commit"], head.to_string());
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "the mirror did not serve the new pack's identity: {st} {body}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    mirror.stop().await;
}

/// A mirror refuses to start (exit 6) with no state file, or with one it cannot read.
#[tokio::test(flavor = "multi_thread")]
async fn mirror_refuses_to_start_without_state_file() {
    let fx = Fixture::new(1).await;
    let opts = fx.opts("copy.git");
    let err = Mirror::start(&opts, Metrics::noop())
        .err()
        .expect("no state file");
    assert!(matches!(err, MirrorError::CopyInvalid(_)), "{err}");
    assert_eq!(err.exit_code(), 6);
    assert!(err.to_string().contains("sigillr sync"), "{err}");

    sigillr::sync::sync(&opts.sync).await.expect("sync");
    std::fs::write(opts.sync.clone.join(STATE_FILE), b"{ not json").expect("corrupt");
    let err = Mirror::start(&opts, Metrics::noop())
        .err()
        .expect("corrupt state file");
    assert_eq!(err.exit_code(), 6, "{err}");
}

/// A sync run outside the mirror (as from cron) moves the copy; the mirror answers at the new
/// head and, from its next poll of the state file, with the new sync time.
#[tokio::test(flavor = "multi_thread")]
async fn mirror_picks_up_a_new_head_from_the_state_file() {
    let mut fx = Fixture::new(2).await;
    let opts = fx.opts("copy.git");
    sigillr::sync::sync(&opts.sync).await.expect("first sync");
    let mirror = Mirror::start(&opts, Metrics::noop()).expect("mirror starts");
    let app = mirror.router();
    let first = state::read(&opts.sync.clone)
        .expect("state")
        .expect("present");

    // a later sync time than the first, whatever second the syncs fall in
    tokio::time::sleep(Duration::from_millis(1100)).await;
    fx.add(2);
    sigillr::sync::sync(&opts.sync).await.expect("second sync");
    let second = state::read(&opts.sync.clone)
        .expect("state")
        .expect("present");
    assert_ne!(first.synced_at, second.synced_at);

    let id = user_id(4);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let (st, body) = get(&app, &format!("/v1/identities/{id}")).await;
        if st == StatusCode::OK && body["mirror"]["synced_at"] == second.synced_at.as_str() {
            assert_eq!(body["registry_commit"], fx.head().to_string());
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "the mirror did not pick up the new state: {st} {body}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    mirror.stop().await;
}

/// A copy whose head went back (a restore it followed, or a ref moved on disk) makes the
/// reader refuse: lookups answer `503 registry_not_verified` and `/readyz` is not ready until
/// the mirror restarts.
#[tokio::test(flavor = "multi_thread")]
async fn mirror_refuses_a_head_that_went_back() {
    let fx = Fixture::new(3).await;
    let opts = fx.opts("copy.git");
    sigillr::sync::sync(&opts.sync).await.expect("sync");
    let mirror = Mirror::start(&opts, Metrics::noop()).expect("mirror starts");
    let app = mirror.router();
    let path = format!("/v1/identities/{}", user_id(1));
    let (st, body) = get(&app, &path).await;
    assert_eq!(st, StatusCode::OK, "{body}");

    let copy = &opts.sync.clone;
    forge::set_main(copy, forge::parent_of(copy, fx.head()));
    let (st, body) = get(&app, &path).await;
    assert_eq!(st, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert_eq!(body["code"], "registry_not_verified");
    let (st, body) = get(&app, "/readyz").await;
    assert_eq!(st, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert_eq!(body["registry"], false);
    mirror.stop().await;
}

/// R-5: mirrors chain. Mirror A syncs from the upstream and serves its copy at
/// `/registry.git`; mirror B syncs from A and verifies the same chain. A commit forged at A (a
/// signer B does not pin) is refused by B, which names it and does not move.
#[tokio::test(flavor = "multi_thread")]
async fn sync_through_relay_mirror_verifies_chain() {
    let mut fx = Fixture::new(3).await;
    let a_opts = fx.opts("a.git");
    sigillr::sync::sync(&a_opts.sync).await.expect("A syncs");
    let a = Mirror::start(&a_opts, Metrics::noop()).expect("A starts");
    let a_served = Served::start(a.router()).await;

    let b = fx.sync_opts(&a_served.url(), "b.git");
    let r = sigillr::sync::sync(&b).await.expect("B syncs from A");
    assert_eq!(r.head, fx.head());
    assert_eq!(r.new_commits, 4, "the root and three registrations");

    fx.add(2);
    sigillr::sync::sync(&a_opts.sync).await.expect("A follows");
    let r = sigillr::sync::sync(&b).await.expect("B follows A");
    assert_eq!(r.head, fx.head());
    assert_eq!(r.new_commits, 2);

    let a_copy = &a_opts.sync.clone;
    let k = fx.work.path().join("foreign_key");
    sigillr_testkit::write_ed25519_key(&k);
    let foreign = Signer::load(&k).expect("foreign signer");
    let forged = forge::commit_on(a_copy, fx.head(), Some(&foreign), "forged\n");
    forge::set_main(a_copy, forged);
    let b_head = std::fs::read_to_string(b.clone.join("refs/heads/main")).ok();
    // A itself verifies from the head it checked, so it does not serve the forged commit
    let err = sigillr::sync::sync(&b)
        .await
        .expect_err("A does not serve the forged commit");
    assert_ne!(err.exit_code(), 0, "{err}");
    assert_eq!(
        std::fs::read_to_string(b.clone.join("refs/heads/main")).ok(),
        b_head,
        "B did not move"
    );
    // B verifies the chain itself: A's copy served as it lies on disk, unchecked
    let bare = sigillr_store::Reader::open(a_copy, &fx.trusted).expect("bare reader");
    let raw = Served::start(sigillr_api::registry_git::router(bare)).await;
    let mut b_raw = fx.sync_opts(&raw.url(), "b.git");
    b_raw.clone = b.clone.clone();
    let err = sigillr::sync::sync(&b_raw)
        .await
        .expect_err("B refuses the forged commit");
    assert_eq!(err.exit_code(), 3, "{err}");
    assert!(err.to_string().contains(&forged.to_string()), "{err}");
    assert_eq!(
        std::fs::read_to_string(b.clone.join("refs/heads/main")).ok(),
        b_head,
        "B did not move"
    );
    drop(a_served);
    a.stop().await;
}
