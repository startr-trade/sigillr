//! The client against the lookup server as built (FTR-004 R-1): a registry, an index on
//! PostgreSQL, the router served on a loopback port by `LookupServer`. Run with `make test-pg`.

use std::sync::Arc;
use std::time::Duration;

use secrecy::SecretString;
use sigillr_api::ApiState;
use sigillr_api::testing::LookupServer;
use sigillr_client::{Client, KeyStatus, Proofing, Source};
use sigillr_index::{Index, IndexConfig};
use sigillr_model::{Kind, Pseudonym, UserId};
use sigillr_store::Register;
use sigillr_telemetry::Metrics;
use sigillr_testkit::keys::{Alg, new_key};
use sigillr_testkit::pg::TestDb;
use sigillr_testkit::{TEST_ORIGIN, TempRegistry};
use time::OffsetDateTime;

struct Ready;

#[sigillr_api::health::async_trait]
impl sigillr_api::health::ReadinessSource for Ready {
    async fn readiness(&self) -> sigillr_api::health::Readiness {
        sigillr_api::health::Readiness::new(true, true, true, Vec::new())
    }
}

fn now() -> OffsetDateTime {
    OffsetDateTime::now_utc()
        .replace_nanosecond(0)
        .expect("whole seconds")
}

/// R-1: a key lookup gives the bound user_id, its status, proofing and the registry commit,
/// online; an identity lookup by the user_id in another case gives the same commit and the key.
#[test]
#[ignore = "needs PostgreSQL: make test-pg"]
fn client_lookup_returns_identity_and_commit() {
    // The index's pool lives on this runtime; it stays alive for the whole test.
    let rt = tokio::runtime::Runtime::new().expect("runtime");
    let tr = TempRegistry::new();
    let db = TestDb::new();
    let key = new_key(Alg::P256, now());
    let fp = key.fingerprint;
    tr.registry()
        .register(
            Register {
                user_id: UserId::from_registry("alice").expect("user_id"),
                kind: Kind::Person,
                pseudonym: Some(Pseudonym::from_registry("Alice").expect("pseudonym")),
                tags: Vec::new(),
                key,
                notice_version: None,
            },
            now(),
        )
        .expect("register");
    let reader = tr.registry().reader().clone();
    let head = reader.head().expect("head");
    let index = rt.block_on(async {
        let ix = Index::connect(IndexConfig::new(SecretString::from(db.url()), db.tls()))
            .await
            .expect("connect");
        ix.ensure(&reader, head).await.expect("ensure");
        ix
    });
    let server = LookupServer::start(ApiState {
        index,
        reader,
        cache_max_age: Duration::from_secs(60),
        catchup_timeout: Duration::from_secs(2),
        metrics: Metrics::noop(),
        readiness: Arc::new(Ready),
        ca_status: None,
        limiter: sigillr_api::ratelimit::RateLimiter::unlimited(),
        instance: std::sync::Arc::new(sigillr_api::instance::NoInstance),
    });

    let client = Client::builder(TEST_ORIGIN)
        .online(&server.url)
        .build()
        .expect("client");
    let a = client
        .key(&format!("sha256:{}", fp.hex()))
        .expect("key lookup");
    assert_eq!(a.source, Source::Online);
    assert!(!a.from_cache);
    let k = a.found().expect("found");
    assert_eq!(k.user_id, "alice");
    assert_eq!(k.status, KeyStatus::Active);
    assert_eq!(k.identity.proofing, Proofing::SelfAsserted);
    assert_eq!(k.registry_commit, head.to_string());
    assert_eq!(k.instance, TEST_ORIGIN);
    assert!(k.is_valid());

    let i = client.identity("ALICE").expect("identity lookup");
    let id = i.found().expect("found");
    assert_eq!(id.identity.user_id, "alice");
    assert_eq!(id.registry_commit, head.to_string());
    assert!(id.keys.iter().any(|e| e.fingerprint == fp.to_string()));

    drop(client);
    drop(server);
    drop(rt);
}
