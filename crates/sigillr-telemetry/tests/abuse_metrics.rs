//! FEAT-048: the abuse recorders carry no client label. The rate-limit counter has the closed
//! `class` label only; the report, appeal and open-report series have none.

use std::collections::BTreeSet;
use std::time::Duration;

use opentelemetry::metrics::MeterProvider as _;
use opentelemetry_sdk::metrics::data::{AggregatedMetrics, MetricData};
use opentelemetry_sdk::metrics::{InMemoryMetricExporter, PeriodicReader, SdkMeterProvider};
use sigillr_telemetry::labels::CLASS;
use sigillr_telemetry::{
    APPEALS, Metrics, RATELIMIT_REFUSED, REPORTS, REPORTS_OLDEST_OPEN_AGE, REPORTS_OPEN, RateClass,
};

#[test]
fn abuse_metrics_have_no_client_label() {
    let exporter = InMemoryMetricExporter::default();
    let reader = PeriodicReader::builder(exporter.clone())
        .with_interval(Duration::from_secs(3600))
        .build();
    let provider = SdkMeterProvider::builder().with_reader(reader).build();
    let m = Metrics::new(&provider.meter("sigillr"));
    for c in RateClass::ALL {
        m.ratelimit_refused(c);
    }
    m.ratelimit_refused(RateClass::Signup);
    m.report_filed();
    m.appeal_filed();
    m.reports_open(2);
    provider.force_flush().expect("flush");
    let rm = exporter
        .get_finished_metrics()
        .expect("metrics")
        .pop()
        .expect("one export");

    let allowed_classes: BTreeSet<&str> = RateClass::ALL.iter().map(|c| c.as_str()).collect();
    let mut seen = BTreeSet::new();
    for metric in rm.scope_metrics().flat_map(|s| s.metrics()) {
        let name = metric.name();
        if ![RATELIMIT_REFUSED, REPORTS, APPEALS, REPORTS_OPEN].contains(&name) {
            continue;
        }
        seen.insert(name.to_owned());
        let points: Vec<(Vec<(String, String)>, u64)> = match metric.data() {
            AggregatedMetrics::U64(MetricData::Sum(s)) => s
                .data_points()
                .map(|p| {
                    let a = p
                        .attributes()
                        .map(|kv| (kv.key.as_str().to_owned(), kv.value.as_str().into_owned()))
                        .collect();
                    (a, p.value())
                })
                .collect(),
            AggregatedMetrics::U64(MetricData::Gauge(g)) => g
                .data_points()
                .map(|p| {
                    let a = p
                        .attributes()
                        .map(|kv| (kv.key.as_str().to_owned(), kv.value.as_str().into_owned()))
                        .collect();
                    (a, p.value())
                })
                .collect(),
            _ => panic!("unexpected kind for {name}"),
        };
        for (attrs, value) in &points {
            if name == RATELIMIT_REFUSED {
                assert_eq!(attrs.len(), 1, "{name}: {attrs:?}");
                assert_eq!(attrs[0].0, CLASS, "{name}: {attrs:?}");
                assert!(allowed_classes.contains(attrs[0].1.as_str()), "{attrs:?}");
                let want = if attrs[0].1 == "signup" { 2 } else { 1 };
                assert_eq!(*value, want, "{attrs:?}");
            } else {
                assert!(attrs.is_empty(), "{name} has labels {attrs:?}");
                assert_eq!(*value, if name == REPORTS_OPEN { 2 } else { 1 });
            }
        }
        if name == RATELIMIT_REFUSED {
            assert_eq!(points.len(), RateClass::ALL.len());
        }
    }
    assert_eq!(seen.len(), 4, "{seen:?}");
}

/// FTR-029 (R-2): the oldest-open-age gauge carries no label and nothing that identifies a report.
#[test]
fn oldest_open_age_gauge_has_no_label() {
    let exporter = InMemoryMetricExporter::default();
    let reader = PeriodicReader::builder(exporter.clone())
        .with_interval(Duration::from_secs(3600))
        .build();
    let provider = SdkMeterProvider::builder().with_reader(reader).build();
    let m = Metrics::new(&provider.meter("sigillr"));
    m.reports_oldest_open_age(345_600);
    provider.force_flush().expect("flush");
    let rm = exporter
        .get_finished_metrics()
        .expect("metrics")
        .pop()
        .expect("one export");
    let metric = rm
        .scope_metrics()
        .flat_map(|s| s.metrics())
        .find(|m| m.name() == REPORTS_OLDEST_OPEN_AGE)
        .expect("the gauge is exported");
    assert_eq!(metric.unit(), "s");
    let AggregatedMetrics::U64(MetricData::Gauge(g)) = metric.data() else {
        panic!("not a u64 gauge");
    };
    let points: Vec<_> = g.data_points().collect();
    assert_eq!(points.len(), 1);
    assert_eq!(points[0].attributes().count(), 0);
    assert_eq!(points[0].value(), 345_600);
}
