//! sigillr's metrics: counters for registrations, revocations and lookups and gauges for the
//! last index rebuild, exported over OTLP to the operator's OpenTelemetry collector.
//!
//! No recorder takes free text: every label value is a variant of a closed enum, so a user_id,
//! fingerprint or certificate detail cannot become a label.

pub mod labels;
mod metrics;
mod progress;

pub use labels::CommitResult;
pub use labels::ResolveOutcome;
pub use labels::{
    CheckResult, CheckSource, DidKeyKind, DidOutcome, DisableEvent, DomainProofOutcome, HoldEvent,
    KeyBindOutcome, KmsOperation, LogoutResult, LookupKey, LookupResult, Nip05Result, RateClass,
    RecoveryResult, RegistrationOutcome, RevokedBy, SigningKeyKind, TokenKind,
};
pub use labels::{HostKind, PoolDatabase, RouteGroup, StatusClass};
pub use metrics::REGISTRY_PACK_OBJECTS;
pub use metrics::SIGSTORE_RESOLVE;
pub use metrics::{APPEALS, RATELIMIT_REFUSED, REPORTS, REPORTS_OLDEST_OPEN_AGE, REPORTS_OPEN};
pub use metrics::{
    AUDIT_OLDEST_UNUPLOADED_AGE, AUDIT_SPOOL_BYTES, CA_HELD_KEYS, CA_HOLD_EVENTS,
    CA_STATUS_UNKNOWN_KEYS, INDEX_REBUILD_DURATION, INDEX_REBUILD_LAST_SUCCESS, INTROSPECTION,
    KEY_BINDS, KEY_CHALLENGES, KMS_ERRORS, LOGOUT_DELIVERIES, LOOKUPS, Metrics, RECOVERIES,
    REGISTRATIONS, REGISTRY_REHASH_DURATION, REGISTRY_REHASH_LAST_SUCCESS, REGISTRY_VERIFIED,
    REVOCATION_CHECKS, REVOCATIONS, SECOND_FACTOR_RENEWALS, TOKEN_REVOCATIONS,
};
pub use metrics::{
    DB_POOL_CONNECTIONS, DB_POOL_MAX, DB_POOL_WAITING, GaugeSource, HTTP_SERVER_DURATION,
    HTTP_SERVER_DURATION_BOUNDARIES, Observers, PoolReading, SLOW_HASH_IN_USE, SLOW_HASH_LIMIT,
    SlowHashReading,
};
pub use metrics::{DID_KEY_SKIPPED, DID_REQUESTS, DOMAIN_PROOF_CHECKS, NIP05_REQUESTS};
pub use metrics::{DISABLE_EVENTS, DISABLE_OVERDUE, DISABLE_PENDING, DISABLE_PURGE_FAILURES};
pub use metrics::{INDEX_BUILD_DONE, INDEX_BUILD_TOTAL};
pub use metrics::{
    LIFECYCLE_PARK_BACKLOG, LIFECYCLE_PARKED, PROVISIONAL_HELD, PROVISIONAL_RESERVED_NAMES,
};
pub use metrics::{
    MIRROR_SYNC_FAILURES, REGISTRY_COMMIT_BOUNDARIES, REGISTRY_COMMIT_DURATION,
    REGISTRY_COMMIT_SYNC_BOUNDARIES, REGISTRY_COMMIT_SYNC_DURATION, REGISTRY_DISK_BYTES,
    REGISTRY_LOOSE_OBJECTS, REGISTRY_PACK_DURATION, REGISTRY_PACK_FAILURES,
    REGISTRY_PACK_LAST_SUCCESS, REGISTRY_PACKS,
};
pub use progress::{PULSE_MAX, Progress, ProgressSnapshot, Pulse, StartPhase};

use std::fmt::Display;
use std::time::Duration;

use opentelemetry::KeyValue;
use opentelemetry::metrics::MeterProvider as _;
use opentelemetry_otlp::{MetricExporter, WithExportConfig as _, WithTonicConfig as _};
use opentelemetry_sdk::Resource;
use opentelemetry_sdk::metrics::{PeriodicReader, SdkMeterProvider};
use opentelemetry_sdk::resource::TelemetryResourceDetector;

/// The service name when `OTEL_SERVICE_NAME` is unset.
pub const DEFAULT_SERVICE_NAME: &str = "sigillr";

/// The resource every export carries: `service.name` (`OTEL_SERVICE_NAME`, default `sigillr`),
/// `service.version` and a random `service.instance.id` per process, plus the SDK's
/// `telemetry.sdk.*`. Nothing else: no host name, nothing from `OTEL_RESOURCE_ATTRIBUTES`.
pub(crate) fn resource(service_version: &'static str) -> Resource {
    let name = std::env::var("OTEL_SERVICE_NAME")
        .ok()
        .filter(|n| !n.trim().is_empty())
        .unwrap_or_else(|| DEFAULT_SERVICE_NAME.to_owned());
    Resource::builder_empty()
        .with_detector(Box::new(TelemetryResourceDetector))
        .with_attributes([
            KeyValue::new("service.name", name),
            KeyValue::new("service.version", service_version),
            KeyValue::new("service.instance.id", uuid::Uuid::new_v4().to_string()),
        ])
        .build()
}

/// The collector endpoint; unset means metrics are off.
pub const ENV_ENDPOINT: &str = "OTEL_EXPORTER_OTLP_ENDPOINT";
/// The export interval in milliseconds.
pub const ENV_EXPORT_INTERVAL: &str = "OTEL_METRIC_EXPORT_INTERVAL";
/// Overrides `service.name`.
pub const ENV_SERVICE_NAME: &str = "OTEL_SERVICE_NAME";
/// Headers sent to the collector (credentials); read by the exporter, never logged or echoed.
pub const ENV_HEADERS: &str = "OTEL_EXPORTER_OTLP_HEADERS";
const ENV_METRICS_HEADERS: &str = "OTEL_EXPORTER_OTLP_METRICS_HEADERS";

/// The export interval when `OTEL_METRIC_EXPORT_INTERVAL` is unset (the SDK default).
pub const DEFAULT_EXPORT_INTERVAL: Duration = Duration::from_millis(60_000);
/// How long [`Telemetry::shutdown`] waits for the final flush.
pub const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(5);

/// Why telemetry could not start. No message carries a setting's value, only its name.
#[derive(thiserror::Error, Debug)]
pub enum TelemetryError {
    /// The endpoint setting is not an `http` or `https` URL.
    #[error("invalid {ENV_ENDPOINT}: {0}")]
    InvalidEndpoint(String),
    /// The export interval is not a positive whole number of milliseconds.
    #[error("invalid {ENV_EXPORT_INTERVAL}: {0}")]
    InvalidInterval(String),
    /// The OTLP exporter could not be built.
    #[error("the OTLP metric exporter could not be built: {0}")]
    Exporter(String),
}

/// Where and how often metrics are exported.
#[derive(Clone, Debug)]
pub struct TelemetryConfig {
    /// `None`: metrics off, [`Metrics::noop`].
    pub endpoint: Option<url::Url>,
    pub export_interval: Duration,
    /// `env!("CARGO_PKG_VERSION")` of the sigillr binary.
    pub service_version: &'static str,
}

impl TelemetryConfig {
    /// Reads `OTEL_EXPORTER_OTLP_ENDPOINT` (unset or empty: metrics off) and
    /// `OTEL_METRIC_EXPORT_INTERVAL` (milliseconds, default 60000).
    pub fn from_env(service_version: &'static str) -> Result<Self, TelemetryError> {
        Self::from_vars(|k| std::env::var(k).ok(), service_version)
    }

    fn from_vars(
        var: impl Fn(&str) -> Option<String>,
        service_version: &'static str,
    ) -> Result<Self, TelemetryError> {
        let endpoint = match var(ENV_ENDPOINT).filter(|v| !v.trim().is_empty()) {
            None => None,
            Some(v) => {
                let url = url::Url::parse(v.trim())
                    .map_err(|e| TelemetryError::InvalidEndpoint(e.to_string()))?;
                if !matches!(url.scheme(), "http" | "https") {
                    return Err(TelemetryError::InvalidEndpoint(
                        "the scheme must be http or https".to_owned(),
                    ));
                }
                if url.host_str().is_none() {
                    return Err(TelemetryError::InvalidEndpoint("no host".to_owned()));
                }
                Some(url)
            }
        };
        let export_interval = match var(ENV_EXPORT_INTERVAL).filter(|v| !v.trim().is_empty()) {
            None => DEFAULT_EXPORT_INTERVAL,
            Some(v) => match v.trim().parse::<u64>() {
                Ok(ms) if ms > 0 => Duration::from_millis(ms),
                _ => {
                    return Err(TelemetryError::InvalidInterval(
                        "expected a positive whole number of milliseconds".to_owned(),
                    ));
                }
            },
        };
        Ok(TelemetryConfig {
            endpoint,
            export_interval,
            service_version,
        })
    }
}

/// The running telemetry: the [`Metrics`] to hand to every crate, and the exporter behind it.
pub struct Telemetry {
    pub metrics: Metrics,
    provider: Option<SdkMeterProvider>,
}

impl std::fmt::Debug for Telemetry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Telemetry")
            .field("enabled", &self.provider.is_some())
            .finish()
    }
}

/// An exporter error as a [`TelemetryError`], with every header value read from the environment
/// replaced, so a credential never reaches a log line.
fn exporter_error(e: impl Display, headers: &[Option<String>]) -> TelemetryError {
    let mut msg = e.to_string();
    for raw in headers.iter().flatten() {
        msg = msg.replace(raw.as_str(), "<redacted>");
        for pair in raw.split(',') {
            if let Some((_, value)) = pair.split_once('=') {
                let value = value.trim();
                if !value.is_empty() {
                    msg = msg.replace(value, "<redacted>");
                }
            }
        }
    }
    TelemetryError::Exporter(msg)
}

impl Telemetry {
    /// Starts the OTLP/gRPC exporter on a periodic reader. Without an endpoint, returns
    /// [`Metrics::noop`] and logs that metrics are off. Must be called within a Tokio runtime
    /// when an endpoint is set.
    pub fn start(cfg: TelemetryConfig) -> Result<Telemetry, TelemetryError> {
        let Some(endpoint) = cfg.endpoint else {
            tracing::info!("metrics are off: {ENV_ENDPOINT} is not set");
            return Ok(Telemetry {
                metrics: Metrics::noop(),
                provider: None,
            });
        };
        let headers = [
            std::env::var(ENV_METRICS_HEADERS).ok(),
            std::env::var(ENV_HEADERS).ok(),
        ];
        let mut builder = MetricExporter::builder()
            .with_tonic()
            .with_endpoint(endpoint.as_str().trim_end_matches('/'));
        if endpoint.scheme() == "https" {
            // graviola, not ring or aws-lc: no C compiler in the build. Another crate may have
            // installed it already, which is fine.
            let _ = rustls::crypto::CryptoProvider::install_default(
                rustls_graviola::default_provider(),
            );
            builder = builder
                .with_tls_config(tonic::transport::ClientTlsConfig::new().with_native_roots());
        }
        let exporter = builder.build().map_err(|e| exporter_error(e, &headers))?;
        let reader = PeriodicReader::builder(exporter)
            .with_interval(cfg.export_interval)
            .build();
        let provider = SdkMeterProvider::builder()
            .with_resource(resource(cfg.service_version))
            .with_reader(reader)
            .build();
        let metrics = Metrics::new(&provider.meter("sigillr"));
        Ok(Telemetry {
            metrics,
            provider: Some(provider),
        })
    }

    /// Exports what is pending, then stops the exporter; gives up after [`SHUTDOWN_TIMEOUT`].
    pub async fn shutdown(self) {
        let Some(provider) = self.provider else {
            return;
        };
        let task = tokio::task::spawn_blocking(move || {
            if let Err(e) = provider.force_flush() {
                tracing::warn!("metrics flush at shutdown failed: {e}");
            }
            if let Err(e) = provider.shutdown() {
                tracing::warn!("metrics exporter shutdown failed: {e}");
            }
        });
        if tokio::time::timeout(SHUTDOWN_TIMEOUT, task).await.is_err() {
            tracing::warn!(
                "metrics shutdown gave up after {} s",
                SHUTDOWN_TIMEOUT.as_secs()
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vars<'a>(pairs: &'a [(&'a str, &'a str)]) -> impl Fn(&str) -> Option<String> + 'a {
        move |k| {
            pairs
                .iter()
                .find(|(n, _)| *n == k)
                .map(|(_, v)| (*v).to_owned())
        }
    }

    #[test]
    fn exporter_error_does_not_echo_headers() {
        let raw = "authorization=Bearer s3cr3t-t0ken,x-tenant=acme-secret-tenant";
        let e = exporter_error(
            format!("invalid metadata {raw}: value Bearer s3cr3t-t0ken rejected"),
            &[None, Some(raw.to_owned())],
        );
        let msg = e.to_string();
        assert!(!msg.contains("s3cr3t-t0ken"), "{msg}");
        assert!(!msg.contains("acme-secret-tenant"), "{msg}");
        assert!(matches!(e, TelemetryError::Exporter(_)));
    }

    #[test]
    fn from_env_defaults_to_off() {
        let cfg = TelemetryConfig::from_vars(vars(&[]), "1.2.3").expect("config");
        assert!(cfg.endpoint.is_none());
        assert_eq!(cfg.export_interval, DEFAULT_EXPORT_INTERVAL);
        assert_eq!(cfg.service_version, "1.2.3");
    }

    #[test]
    fn from_env_reads_endpoint_and_interval() {
        let cfg = TelemetryConfig::from_vars(
            vars(&[
                (ENV_ENDPOINT, "http://collector:4317"),
                (ENV_EXPORT_INTERVAL, "15000"),
            ]),
            "1.2.3",
        )
        .expect("config");
        assert_eq!(
            cfg.endpoint.map(|u| u.to_string()),
            Some("http://collector:4317/".to_owned())
        );
        assert_eq!(cfg.export_interval, Duration::from_secs(15));
    }

    #[test]
    fn from_env_refuses_bad_settings_naming_them() {
        for (pairs, name) in [
            (&[(ENV_ENDPOINT, "not a url")][..], ENV_ENDPOINT),
            (&[(ENV_ENDPOINT, "ftp://collector:4317")][..], ENV_ENDPOINT),
            (&[(ENV_EXPORT_INTERVAL, "0")][..], ENV_EXPORT_INTERVAL),
            (&[(ENV_EXPORT_INTERVAL, "1m")][..], ENV_EXPORT_INTERVAL),
        ] {
            let e = TelemetryConfig::from_vars(vars(pairs), "1").expect_err("refused");
            assert!(e.to_string().contains(name), "{e}");
        }
    }
}
