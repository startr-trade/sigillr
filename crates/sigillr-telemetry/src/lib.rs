//! sigillr's metrics: counters for registrations, revocations and lookups and gauges for the
//! last index rebuild, exported over OTLP to the operator's OpenTelemetry collector.
//!
//! No recorder takes free text: every label value is a variant of a closed enum, so a user_id,
//! fingerprint or certificate detail cannot become a label.

pub mod labels;
mod metrics;

pub use labels::{LookupKey, LookupResult, RegistrationOutcome, RevokedBy};
pub use metrics::{
    INDEX_REBUILD_DURATION, INDEX_REBUILD_LAST_SUCCESS, LOOKUPS, Metrics, REGISTRATIONS,
    REVOCATIONS,
};

use opentelemetry::KeyValue;
use opentelemetry_sdk::Resource;
use opentelemetry_sdk::resource::TelemetryResourceDetector;

/// The service name when `OTEL_SERVICE_NAME` is unset.
pub const DEFAULT_SERVICE_NAME: &str = "sigillr";

/// The resource every export carries: `service.name` (`OTEL_SERVICE_NAME`, default `sigillr`),
/// `service.version` and a random `service.instance.id` per process, plus the SDK's
/// `telemetry.sdk.*`. Nothing else: no host name, nothing from `OTEL_RESOURCE_ATTRIBUTES`.
#[cfg_attr(not(test), expect(dead_code, reason = "Telemetry::start uses it (T3)"))]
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
