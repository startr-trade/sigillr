//! `mirror_lookup_p95` (FTR-002 Performance budget): a mirror's key and identity lookups,
//! read by path from a registry of N identities (`SIGILLR_BENCH_IDENTITIES`, default 10 000;
//! the budget is set for 10^6), through the mirror's router as it serves them.
//!
//! Budget: p95 under 5 ms per lookup. If it fails, a per-head cache of decoded identities is
//! the first remedy, and that is a change to the Design.
//!
//! Run with `cargo bench -p sigillr --bench mirror` (outside the compile lock: it is long).

use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::body::Body;
use http::{Request, StatusCode};
use sigillr_api::{ApiState, SnapshotSource};
use sigillr_model::FixedClock;
use sigillr_testkit::TempRegistry;
use sigillr_testkit::fixtures::{register_request, user_id};
use time::OffsetDateTime;
use tower::ServiceExt;

const BUDGET: Duration = Duration::from_millis(5);

fn env_num(name: &str, default: usize) -> usize {
    std::env::var(name)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

fn p95(mut samples: Vec<Duration>) -> Duration {
    samples.sort();
    let i = (samples.len() * 95).div_ceil(100).saturating_sub(1);
    samples[i]
}

fn main() {
    let n = env_num("SIGILLR_BENCH_IDENTITIES", 10_000);
    let lookups = env_num("SIGILLR_BENCH_LOOKUPS", 1_000);
    let tr = TempRegistry::new();
    let now = OffsetDateTime::now_utc();
    let started = Instant::now();
    for i in 1..=n {
        tr.registry()
            .register(register_request(i, now), now)
            .expect("register");
    }
    println!(
        "registry of {n} identities built in {:?}",
        started.elapsed()
    );
    let reader = tr.registry().reader().clone();
    let app = sigillr::mirror::router(ApiState::new(
        Arc::new(SnapshotSource::for_tests(
            reader.clone(),
            FixedClock::new(now),
            "https://upstream.test/registry.git",
            now,
        )),
        reader.clone(),
        Arc::new(sigillr::mirror::MirrorReadiness::new(reader.clone())),
    ));
    let rt = tokio::runtime::Runtime::new().expect("runtime");
    let step = (n / lookups.max(1)).max(1);
    let ask = |uri: String| {
        let app = app.clone();
        let t = Instant::now();
        let st = rt.block_on(async move {
            app.oneshot(Request::get(uri).body(Body::empty()).expect("request"))
                .await
                .expect("response")
                .status()
        });
        assert_eq!(st, StatusCode::OK);
        t.elapsed()
    };
    let mut identity = Vec::new();
    let mut key = Vec::new();
    for i in (1..=n).step_by(step).take(lookups) {
        let id = user_id(i);
        identity.push(ask(format!("/v1/identities/{id}")));
        let dir = reader
            .snapshot(reader.head().expect("head"))
            .expect("snapshot")
            .identity(&id)
            .expect("read")
            .expect("present");
        key.push(ask(format!("/v1/keys/{}", dir.keys[0].fingerprint)));
    }
    let (pi, pk) = (p95(identity), p95(key));
    println!("mirror_lookup_p95: identity {pi:?}, key {pk:?} (budget {BUDGET:?})");
    if pi > BUDGET || pk > BUDGET {
        println!("mirror_lookup_p95: OVER BUDGET");
        std::process::exit(1);
    }
}
