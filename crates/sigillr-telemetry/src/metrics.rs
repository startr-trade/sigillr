//! The instruments and [`Metrics`], the only handle the other crates record through.

use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use opentelemetry::KeyValue;
use opentelemetry::metrics::{Counter, Gauge, Meter};

use crate::labels::{
    BY, KEY, LookupKey, LookupResult, OUTCOME, RESULT, RegistrationOutcome, RevokedBy,
};

/// `sigillr.registrations` (`sigillr_registrations_total`).
pub const REGISTRATIONS: &str = "sigillr.registrations";
/// `sigillr.revocations` (`sigillr_revocations_total`).
pub const REVOCATIONS: &str = "sigillr.revocations";
/// `sigillr.lookups` (`sigillr_lookups_total`).
pub const LOOKUPS: &str = "sigillr.lookups";
/// `sigillr.index.rebuild.duration` (`sigillr_index_rebuild_duration_seconds`).
pub const INDEX_REBUILD_DURATION: &str = "sigillr.index.rebuild.duration";
/// `sigillr.index.rebuild.last_success` (`sigillr_index_rebuild_last_success_timestamp_seconds`).
pub const INDEX_REBUILD_LAST_SUCCESS: &str = "sigillr.index.rebuild.last_success";

struct Instruments {
    registrations: Counter<u64>,
    revocations: Counter<u64>,
    lookups: Counter<u64>,
    rebuild_duration: Gauge<f64>,
    rebuild_last_success: Gauge<f64>,
}

/// The recorders. Cloning is cheap (one `Arc`); a [`Metrics::noop`] records nothing.
#[derive(Clone)]
pub struct Metrics {
    inner: Option<Arc<Instruments>>,
}

impl std::fmt::Debug for Metrics {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Metrics")
            .field("enabled", &self.inner.is_some())
            .finish()
    }
}

fn registration_attrs(outcome: RegistrationOutcome) -> [KeyValue; 1] {
    [KeyValue::new(OUTCOME, outcome.as_str())]
}

fn revocation_attrs(by: RevokedBy) -> [KeyValue; 1] {
    [KeyValue::new(BY, by.as_str())]
}

fn lookup_attrs(key: LookupKey, result: LookupResult) -> [KeyValue; 2] {
    [
        KeyValue::new(KEY, key.as_str()),
        KeyValue::new(RESULT, result.as_str()),
    ]
}

impl Metrics {
    /// Builds the instruments on `meter` and primes every series: each label combination of each
    /// counter is added 0 and both gauges are set to 0, so every series exists from the first
    /// export.
    pub fn new(meter: &Meter) -> Metrics {
        let i = Instruments {
            registrations: meter
                .u64_counter(REGISTRATIONS)
                .with_unit("{registration}")
                .with_description("Registration attempts that reached the decision point")
                .build(),
            revocations: meter
                .u64_counter(REVOCATIONS)
                .with_unit("{revocation}")
                .with_description("Keys revoked (revocation commits made)")
                .build(),
            lookups: meter
                .u64_counter(LOOKUPS)
                .with_unit("{lookup}")
                .with_description("Public lookups answered")
                .build(),
            rebuild_duration: meter
                .f64_gauge(INDEX_REBUILD_DURATION)
                .with_unit("s")
                .with_description("Wall time of the last finished index rebuild")
                .build(),
            rebuild_last_success: meter
                .f64_gauge(INDEX_REBUILD_LAST_SUCCESS)
                .with_unit("s")
                .with_description("Unix time the last index rebuild finished")
                .build(),
        };
        for o in RegistrationOutcome::ALL {
            i.registrations.add(0, &registration_attrs(o));
        }
        for b in RevokedBy::ALL {
            i.revocations.add(0, &revocation_attrs(b));
        }
        for k in LookupKey::ALL {
            for r in LookupResult::ALL {
                i.lookups.add(0, &lookup_attrs(k, r));
            }
        }
        i.rebuild_duration.record(0.0, &[]);
        i.rebuild_last_success.record(0.0, &[]);
        Metrics {
            inner: Some(Arc::new(i)),
        }
    }

    /// Metrics that record nothing: for tests and for metrics turned off.
    pub fn noop() -> Metrics {
        Metrics { inner: None }
    }

    /// A registration attempt reached the decision point.
    pub fn registration(&self, outcome: RegistrationOutcome) {
        if let Some(i) = &self.inner {
            i.registrations.add(1, &registration_attrs(outcome));
        }
    }

    /// A key was revoked (a revocation commit was made).
    pub fn revocation(&self, by: RevokedBy) {
        if let Some(i) = &self.inner {
            i.revocations.add(1, &revocation_attrs(by));
        }
    }

    /// A public lookup was answered.
    pub fn lookup(&self, key: LookupKey, result: LookupResult) {
        if let Some(i) = &self.inner {
            i.lookups.add(1, &lookup_attrs(key, result));
        }
    }

    /// An index rebuild finished: `took` is its wall time, `finished_at` when it finished. Both
    /// gauges are replaced.
    pub fn index_rebuild_finished(&self, took: Duration, finished_at: SystemTime) {
        if let Some(i) = &self.inner {
            let at = finished_at
                .duration_since(UNIX_EPOCH)
                .map_or(0.0, |d| d.as_secs_f64());
            i.rebuild_duration.record(took.as_secs_f64(), &[]);
            i.rebuild_last_success.record(at, &[]);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use opentelemetry::metrics::MeterProvider as _;
    use opentelemetry_sdk::metrics::data::{AggregatedMetrics, MetricData, ResourceMetrics};
    use opentelemetry_sdk::metrics::{InMemoryMetricExporter, PeriodicReader, SdkMeterProvider};

    use super::*;

    fn provider() -> (SdkMeterProvider, InMemoryMetricExporter) {
        let exporter = InMemoryMetricExporter::default();
        let reader = PeriodicReader::builder(exporter.clone())
            .with_interval(Duration::from_secs(3600))
            .build();
        let provider = SdkMeterProvider::builder()
            .with_resource(crate::resource("0.0.0-test"))
            .with_reader(reader)
            .build();
        (provider, exporter)
    }

    fn last(provider: &SdkMeterProvider, exporter: &InMemoryMetricExporter) -> ResourceMetrics {
        provider.force_flush().expect("flush");
        exporter
            .get_finished_metrics()
            .expect("metrics")
            .pop()
            .expect("one export")
    }

    fn gauge(rm: &ResourceMetrics, name: &str) -> f64 {
        let m = rm
            .scope_metrics()
            .flat_map(|s| s.metrics())
            .find(|m| m.name() == name)
            .expect("gauge exported");
        match m.data() {
            AggregatedMetrics::F64(MetricData::Gauge(g)) => {
                g.data_points().next().expect("one point").value()
            }
            _ => panic!("{name} is not an f64 gauge"),
        }
    }

    #[test]
    fn metrics_have_no_identifying_labels() {
        // Values a careless caller might hold; the API cannot take them, and the exported data
        // must not contain them.
        let user_id = "sentinel-user-7f3a";
        let fingerprint = "SHA256:sentinelFingerprint9c2e";
        let subject = "CN=Sentinel Subject,O=Sentinel Org";

        let (provider, exporter) = provider();
        let m = Metrics::new(&provider.meter("sigillr"));
        for o in RegistrationOutcome::ALL {
            m.registration(o);
        }
        for b in RevokedBy::ALL {
            m.revocation(b);
        }
        for k in LookupKey::ALL {
            for r in LookupResult::ALL {
                m.lookup(k, r);
            }
        }
        m.index_rebuild_finished(Duration::from_millis(1500), SystemTime::now());
        let rm = last(&provider, &exporter);

        let allowed_values: BTreeSet<&str> = RegistrationOutcome::ALL
            .iter()
            .map(|v| v.as_str())
            .chain(RevokedBy::ALL.iter().map(|v| v.as_str()))
            .chain(LookupKey::ALL.iter().map(|v| v.as_str()))
            .chain(LookupResult::ALL.iter().map(|v| v.as_str()))
            .collect();
        let mut keys = BTreeSet::new();
        let mut check = |attrs: &mut dyn Iterator<Item = &KeyValue>| {
            for kv in attrs {
                keys.insert(kv.key.as_str().to_owned());
                let v = kv.value.as_str();
                assert!(allowed_values.contains(v.as_ref()), "unknown value {v}");
            }
        };
        for metric in rm.scope_metrics().flat_map(|s| s.metrics()) {
            match metric.data() {
                AggregatedMetrics::U64(MetricData::Sum(s)) => {
                    for p in s.data_points() {
                        check(&mut p.attributes());
                    }
                }
                AggregatedMetrics::F64(MetricData::Gauge(g)) => {
                    for p in g.data_points() {
                        check(&mut p.attributes());
                    }
                }
                _ => panic!("unexpected kind for {}", metric.name()),
            }
        }
        let expected: BTreeSet<String> = [OUTCOME, BY, KEY, RESULT]
            .iter()
            .map(|k| k.to_string())
            .collect();
        assert_eq!(keys, expected);

        for (k, _) in rm.resource().iter() {
            let k = k.as_str();
            assert!(
                matches!(
                    k,
                    "service.name" | "service.version" | "service.instance.id"
                ) || k.starts_with("telemetry.sdk."),
                "resource attribute {k} is not allowed"
            );
        }

        let dump = format!("{rm:?}");
        for s in [user_id, fingerprint, subject] {
            assert!(!dump.contains(s), "exported data contains {s}");
        }
    }

    #[test]
    fn index_rebuild_gauge_reports_last_rebuild() {
        let (provider, exporter) = provider();
        let m = Metrics::new(&provider.meter("sigillr"));
        let t = UNIX_EPOCH + Duration::from_secs(1_800_000_000);
        m.index_rebuild_finished(Duration::from_secs(3), t);
        let rm = last(&provider, &exporter);
        assert_eq!(gauge(&rm, INDEX_REBUILD_DURATION), 3.0);
        assert_eq!(gauge(&rm, INDEX_REBUILD_LAST_SUCCESS), 1_800_000_000.0);

        let t2 = t + Duration::from_secs(60);
        m.index_rebuild_finished(Duration::from_millis(250), t2);
        let rm = last(&provider, &exporter);
        assert_eq!(gauge(&rm, INDEX_REBUILD_DURATION), 0.25);
        assert_eq!(gauge(&rm, INDEX_REBUILD_LAST_SUCCESS), 1_800_000_060.0);
    }

    #[test]
    fn noop_records_nothing_and_never_panics() {
        let m = Metrics::noop();
        m.registration(RegistrationOutcome::Accepted);
        m.revocation(RevokedBy::Ca);
        m.lookup(LookupKey::UserId, LookupResult::NotFound);
        m.index_rebuild_finished(Duration::ZERO, UNIX_EPOCH);
    }
}
