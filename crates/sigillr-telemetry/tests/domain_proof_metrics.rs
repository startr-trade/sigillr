//! FTR-030: the domain-proof counter exists at zero for every outcome from the start, and a
//! recorded outcome moves only its own series.

use std::collections::BTreeMap;
use std::time::Duration;

use opentelemetry::metrics::MeterProvider as _;
use opentelemetry_sdk::metrics::data::{AggregatedMetrics, MetricData};
use opentelemetry_sdk::metrics::{InMemoryMetricExporter, PeriodicReader, SdkMeterProvider};
use sigillr_telemetry::labels::OUTCOME;
use sigillr_telemetry::{DOMAIN_PROOF_CHECKS, DomainProofOutcome, Metrics};

fn series(exporter: &InMemoryMetricExporter) -> BTreeMap<String, u64> {
    let rm = exporter
        .get_finished_metrics()
        .expect("metrics")
        .pop()
        .expect("one export");
    let mut out = BTreeMap::new();
    for metric in rm.scope_metrics().flat_map(|s| s.metrics()) {
        if metric.name() != DOMAIN_PROOF_CHECKS {
            continue;
        }
        let AggregatedMetrics::U64(MetricData::Sum(s)) = metric.data() else {
            panic!("{DOMAIN_PROOF_CHECKS} is a u64 sum");
        };
        for p in s.data_points() {
            let attrs: Vec<_> = p.attributes().collect();
            assert_eq!(attrs.len(), 1, "one label only: {attrs:?}");
            assert_eq!(attrs[0].key.as_str(), OUTCOME);
            out.insert(attrs[0].value.as_str().into_owned(), p.value());
        }
    }
    out
}

#[test]
fn domain_proof_outcomes_exist_at_zero() {
    let exporter = InMemoryMetricExporter::default();
    let reader = PeriodicReader::builder(exporter.clone())
        .with_interval(Duration::from_secs(3600))
        .build();
    let provider = SdkMeterProvider::builder().with_reader(reader).build();
    let m = Metrics::new(&provider.meter("sigillr"));
    provider.force_flush().expect("flush");
    let at_start = series(&exporter);
    let want: BTreeMap<String, u64> = DomainProofOutcome::ALL
        .iter()
        .map(|o| (o.as_str().to_owned(), 0))
        .collect();
    assert_eq!(at_start, want, "every outcome at zero from the start");

    m.domain_proof_check(DomainProofOutcome::Renewed);
    provider.force_flush().expect("flush");
    let after = series(&exporter);
    assert_eq!(after.get("renewed"), Some(&1));
    assert_eq!(after.values().sum::<u64>(), 1);
}
