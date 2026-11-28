//! FEAT-024 T8: the server builds its metrics from the environment and shuts them down.

use sigillr::serve::{start_exporter, start_exporter_with};
use sigillr_telemetry::{Metrics, RegistrationOutcome, TelemetryConfig, TelemetryError};
use std::time::Duration;

fn cfg(endpoint: Option<&str>) -> TelemetryConfig {
    TelemetryConfig {
        endpoint: endpoint.map(|e| e.parse().unwrap()),
        export_interval: Duration::from_millis(100),
        service_version: "9.9.9-test",
    }
}

#[tokio::test]
async fn server_starts_without_otlp_endpoint() {
    let x = start_exporter_with(None, Ok(cfg(None))).expect("starts without an endpoint");
    let m = x
        .metrics
        .clone()
        .expect("metrics are handed to the service");
    m.registration(RegistrationOutcome::Accepted); // a no-op, never a panic
    x.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn server_builds_telemetry_from_endpoint_and_shuts_it_down() {
    // The channel connects lazily, so an endpoint nobody listens on still starts.
    let x = start_exporter_with(None, Ok(cfg(Some("http://127.0.0.1:1")))).expect("starts");
    assert!(x.metrics.is_some());
    x.metrics
        .clone()
        .unwrap()
        .registration(RegistrationOutcome::Refused);
    // The flush fails against the dead endpoint but is bounded and does not panic.
    tokio::time::timeout(Duration::from_secs(10), x.shutdown())
        .await
        .expect("shutdown is bounded");
}

#[tokio::test]
async fn injected_metrics_are_kept_and_no_exporter_starts() {
    let x = start_exporter_with(Some(Metrics::noop()), Ok(cfg(Some("http://127.0.0.1:1"))))
        .expect("ok");
    assert!(x.metrics.is_some());
    x.shutdown().await;
}

#[tokio::test]
async fn bad_endpoint_is_an_error_naming_the_setting() {
    let e = start_exporter_with(None, Err(TelemetryError::InvalidEndpoint("no host".into())))
        .err()
        .expect("error");
    assert!(e.to_string().contains("OTEL_EXPORTER_OTLP_ENDPOINT"));
    let _ = start_exporter; // the env-reading entry point used by `serve`
}
