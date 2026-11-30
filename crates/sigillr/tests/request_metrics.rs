//! MNT-008: every request is timed by host, route group and status class, and the database pools
//! and slow-hash permits are exported as gauges, on the running server. Needs PostgreSQL:
//! `make test-pg`.

mod support;

use std::collections::BTreeSet;

use opentelemetry::metrics::MeterProvider as _;
use opentelemetry_sdk::metrics::data::{AggregatedMetrics, MetricData, ResourceMetrics};
use opentelemetry_sdk::metrics::{InMemoryMetricExporter, PeriodicReader, SdkMeterProvider};
use serde_json::json;
use sigillr_telemetry::{DB_POOL_MAX, HTTP_SERVER_DURATION, Metrics, SLOW_HASH_LIMIT};
use support::{Options, TestCa, TestServer};

fn provider() -> (SdkMeterProvider, InMemoryMetricExporter) {
    let exporter = InMemoryMetricExporter::default();
    let reader = PeriodicReader::builder(exporter.clone())
        .with_interval(std::time::Duration::from_secs(3600))
        .build();
    (
        SdkMeterProvider::builder().with_reader(reader).build(),
        exporter,
    )
}

fn last(provider: &SdkMeterProvider, exporter: &InMemoryMetricExporter) -> ResourceMetrics {
    provider.force_flush().expect("flush");
    exporter
        .get_finished_metrics()
        .expect("metrics")
        .pop()
        .expect("one export")
}

/// The attribute sets of the request histogram's points, each as sorted `key=value` pairs.
fn request_points(rm: &ResourceMetrics) -> BTreeSet<Vec<String>> {
    let mut out = BTreeSet::new();
    for m in rm
        .scope_metrics()
        .flat_map(|s| s.metrics())
        .filter(|m| m.name() == HTTP_SERVER_DURATION)
    {
        if let AggregatedMetrics::F64(MetricData::Histogram(h)) = m.data() {
            for p in h.data_points() {
                let mut attrs: Vec<String> = p
                    .attributes()
                    .map(|kv| format!("{}={}", kv.key, kv.value))
                    .collect();
                attrs.sort();
                out.insert(attrs);
            }
        }
    }
    out
}

fn point(host: &str, route: &str, status: &str) -> Vec<String> {
    let mut v = vec![
        format!("host={host}"),
        format!("route={route}"),
        format!("status={status}"),
    ];
    v.sort();
    v
}

/// R-5: a lookup on the public host and a sign-up on the certificate host are timed with their
/// route groups and status classes, a lookup's 404 is timed as `4xx`, and an unknown path is
/// `other`.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn http_requests_are_timed_by_route_group() {
    let (provider, exporter) = provider();
    let server = TestServer::start_with(Options {
        metrics: Some(Metrics::new(&provider.meter("sigillr"))),
        ..Options::default()
    })
    .await;

    let signed = server
        .client(Some("s1"))
        .post_json("/signup", support::with_ack(json!({"user_id": "alice-1"})))
        .await;
    assert_eq!(signed.status, 201, "{}", signed.body);
    let fp = TestCa::fingerprint("s1");
    let found = server.public().get_json(&format!("/v1/keys/{fp}")).await;
    assert_eq!(found.status.as_u16(), 200, "{}", found.body);
    let absent = server
        .public()
        .get_json(
            "/v1/keys/sha256:0000000000000000000000000000000000000000000000000000000000000000",
        )
        .await;
    assert_eq!(absent.status.as_u16(), 404, "{}", absent.body);
    let unknown = server.public().get_json("/no-such-page").await;
    let unknown_class = format!("{}xx", unknown.status.as_u16() / 100);

    let points = request_points(&last(&provider, &exporter));
    for want in [
        point("cert", "signup", "2xx"),
        point("public", "lookup_key", "2xx"),
        point("public", "lookup_key", "4xx"),
        point("public", "other", &unknown_class),
    ] {
        assert!(points.contains(&want), "{want:?} not in {points:?}");
    }
    // No label value comes from the request's own text.
    let dump = format!("{points:?}");
    assert!(!dump.contains(&fp.to_string()), "{dump}");
    assert!(!dump.contains("no-such-page"), "{dump}");
}

fn u64_gauge(rm: &ResourceMetrics, name: &str, attr: Option<(&str, &str)>) -> Option<u64> {
    rm.scope_metrics()
        .flat_map(|s| s.metrics())
        .filter(|m| m.name() == name)
        .find_map(|m| match m.data() {
            AggregatedMetrics::U64(MetricData::Gauge(g)) => g
                .data_points()
                .find(|p| {
                    attr.is_none_or(|(k, v)| {
                        p.attributes()
                            .any(|kv| kv.key.as_str() == k && kv.value.as_str() == v)
                    })
                })
                .map(|p| p.value()),
            _ => None,
        })
}

/// R-6: a started service exports its index pool's maximum and the slow-hash limit (the
/// defaults: 10 and 2).
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn pool_and_slow_hash_gauges_are_exported() {
    let (provider, exporter) = provider();
    let server = TestServer::start_with(Options {
        metrics: Some(Metrics::new(&provider.meter("sigillr"))),
        ..Options::default()
    })
    .await;
    // One answered request: the server is past its start and serving.
    assert_eq!(
        server.public().get_json("/healthz").await.status.as_u16(),
        200
    );
    let rm = last(&provider, &exporter);
    assert_eq!(
        u64_gauge(&rm, DB_POOL_MAX, Some(("database", "index"))),
        Some(10)
    );
    assert!(u64_gauge(&rm, DB_POOL_MAX, Some(("database", "private"))).is_some());
    assert_eq!(u64_gauge(&rm, SLOW_HASH_LIMIT, None), Some(2));
}
