//! Back-channel logout dispatch (FEAT-028 performance budget, placeholders: from the commit of a
//! revoke to the POST leaving, p95 under 2 s with an idle queue; 100 deliveries per second on
//! one vCPU), against a local receiver on 127.0.0.1 and the private store on PostgreSQL.
//!
//! `latency`: one grant revoked at a time, then one `drain` (the job's run); the time from the
//! revoke's commit to the receiver getting the POST. The job runs every `poll_every` (1 s), so
//! the end-to-end bound is this plus at most one poll interval.
//! `throughput`: 2 000 queued logouts drained at once, for several `max_in_flight` values.
//!
//! Needs PostgreSQL (`SIGILLR_TEST_DATABASE_URL`, or Docker for the testkit's container).
//! Run on one vCPU: `taskset -c 0 cargo bench -p sigillr-oidc --bench logout_dispatch`.
//! The process runs on a current-thread runtime; PostgreSQL runs beside it.
//!
//! Measured 2026-11-28 (`taskset -c 0`, `nice -n 19`; the receiver shares the one vCPU, and
//! PostgreSQL 17 runs in the testkit's container beside it):
//! - latency, n = 200: p50 3.5 ms, p95 3.9 ms, max 8.9 ms; with the 1 s poll, p95 under 1.01 s
//!   end to end, inside the 2 s budget;
//! - throughput, 2 000 deliveries: `max_in_flight` 1: 129/s; 8: 255/s; 32: 160/s. The default 8
//!   is the best of these and meets the 100/s budget.

use std::sync::Arc;
use std::time::{Duration, Instant};

use secrecy::SecretString;
use sigillr_model::{Clock, Fingerprint, SystemClock, TracingAuditSink, UserId};
use sigillr_oidc::logout::{LogoutConfig, LogoutDispatcher};
use sigillr_oidc::{ClientRegistry, KeyPolicy, SigningKeys};
use sigillr_pki::LocalSealer;
use sigillr_private::{NewGrant, PrivateConfig, PrivateStore, RevokeReason};
use sigillr_telemetry::Metrics;
use sigillr_testkit::pg::TestDb;
use tokio::sync::mpsc;

const CLIENT: &str = "bench-rp";

async fn receiver() -> (u16, mpsc::UnboundedReceiver<Instant>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let (tx, rx) = mpsc::unbounded_channel();
    let app = axum::Router::new().route(
        "/logout",
        axum::routing::post(move || {
            let tx = tx.clone();
            async move {
                let _ = tx.send(Instant::now());
                axum::http::StatusCode::NO_CONTENT
            }
        }),
    );
    tokio::spawn(async move { axum::serve(listener, app).await.expect("receiver") });
    (port, rx)
}

fn grant(user: &UserId, now: time::OffsetDateTime) -> NewGrant {
    NewGrant {
        user_id: user.clone(),
        client_id: CLIENT.to_owned(),
        scopes: vec!["openid".to_owned()],
        login_key: Fingerprint::of_spki(&sigillr_testkit::keys::random_spki(
            sigillr_testkit::keys::Alg::P256,
        )),
        expires_at: now + time::Duration::days(30),
        resource: None,
    }
}

fn percentile(sorted: &[Duration], p: f64) -> Duration {
    let i = ((sorted.len() as f64 - 1.0) * p).round() as usize;
    sorted[i]
}

async fn run() {
    sigillr_pki::provider::install_default_provider();
    let db = TestDb::new();
    let store = PrivateStore::connect(PrivateConfig::new(
        SecretString::from(db.url().to_owned()),
        db.tls(),
    ))
    .await
    .expect("connect");
    store.migrate().await.expect("migrate");
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let sealer = Arc::new(
        LocalSealer::from_base64("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=").expect("key"),
    );
    let keys = Arc::new(SigningKeys::new(
        store.clone(),
        sealer,
        Arc::clone(&clock),
        KeyPolicy::default(),
    ));
    keys.rotate().await.expect("bootstrap keys");
    let (port, mut got) = receiver().await;
    let yaml = format!(
        "clients:\n  - client_id: {CLIENT}\n    client_name: Bench\n    token_endpoint_auth_method: none\n    redirect_uris: [https://rp.example/cb]\n    backchannel_logout_uri: http://127.0.0.1:{port}/logout\n"
    );
    let clients = Arc::new(
        ClientRegistry::from_yaml_with(yaml.as_bytes(), true)
            .expect("clients")
            .with_store(store.clone(), Arc::clone(&clock)),
    );
    let dispatcher = |max_in_flight: usize| {
        LogoutDispatcher::new(
            store.clone(),
            Arc::clone(&clients),
            Arc::clone(&keys),
            LogoutConfig {
                max_in_flight,
                allow_private_targets: true,
                ..LogoutConfig::default()
            },
            Arc::new(TracingAuditSink),
            Arc::clone(&clock),
            "https://sigillr.example".parse().expect("issuer"),
            Metrics::noop(),
        )
    };

    // Latency, idle queue.
    let d = dispatcher(8);
    let mut lat = Vec::new();
    for i in 0..200 {
        let user = UserId::from_registry(&format!("bench-lat-{i}")).expect("user");
        let now = clock.now();
        store
            .grants()
            .create(grant(&user, now), now)
            .await
            .expect("grant");
        store
            .grants()
            .revoke_for_user(&user, RevokeReason::User, now)
            .await
            .expect("revoke");
        let committed = Instant::now();
        assert_eq!(d.drain().await.expect("drain"), 1);
        let at = got.recv().await.expect("a POST");
        lat.push(at - committed);
    }
    lat.sort();
    println!(
        "latency (revoke commit -> POST received, one drain), n=200: p50 {:?}, p95 {:?}, max {:?}",
        percentile(&lat, 0.5),
        percentile(&lat, 0.95),
        lat[lat.len() - 1]
    );

    // Throughput.
    for max_in_flight in [1, 8, 32] {
        let n = 2000;
        let now = clock.now();
        for i in 0..n {
            let user =
                UserId::from_registry(&format!("bench-tp{max_in_flight}-{i}")).expect("user");
            store
                .grants()
                .create(grant(&user, now), now)
                .await
                .expect("grant");
            store
                .grants()
                .revoke_for_user(&user, RevokeReason::User, now)
                .await
                .expect("revoke");
        }
        let d = dispatcher(max_in_flight);
        let start = Instant::now();
        assert_eq!(d.drain().await.expect("drain"), n);
        let took = start.elapsed();
        for _ in 0..n {
            got.recv().await.expect("a POST");
        }
        println!(
            "throughput, max_in_flight {max_in_flight}: {n} deliveries in {took:?}, {:.0}/s",
            n as f64 / took.as_secs_f64()
        );
    }
}

fn main() {
    // `cargo test --benches` runs this with `--bench` absent; only measure under `cargo bench`.
    if !std::env::args().any(|a| a == "--bench") {
        return;
    }
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime")
        .block_on(run());
}
