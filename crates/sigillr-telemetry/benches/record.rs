//! The cost of one recorder call, against a no-op `Metrics` and against a real SDK meter with an
//! in-memory exporter (FEAT-024 performance budget: at most 1 µs p99 per call).

use std::hint::black_box;
use std::time::{Duration, SystemTime};

use criterion::{Criterion, criterion_group, criterion_main};
use opentelemetry::metrics::MeterProvider as _;
use opentelemetry_sdk::metrics::{InMemoryMetricExporter, PeriodicReader, SdkMeterProvider};
use sigillr_telemetry::{LookupKey, LookupResult, Metrics, RegistrationOutcome};

fn sdk_metrics() -> (SdkMeterProvider, Metrics) {
    let reader = PeriodicReader::builder(InMemoryMetricExporter::default())
        .with_interval(Duration::from_secs(3600))
        .build();
    let provider = SdkMeterProvider::builder().with_reader(reader).build();
    let metrics = Metrics::new(&provider.meter("sigillr"));
    (provider, metrics)
}

fn record(c: &mut Criterion) {
    let (_provider, sdk) = sdk_metrics();
    for (name, m) in [("noop", Metrics::noop()), ("sdk", sdk)] {
        let mut g = c.benchmark_group(name);
        g.bench_function("registration", |b| {
            b.iter(|| m.registration(black_box(RegistrationOutcome::Accepted)))
        });
        g.bench_function("lookup", |b| {
            b.iter(|| {
                m.lookup(
                    black_box(LookupKey::Fingerprint),
                    black_box(LookupResult::Found),
                )
            })
        });
        let now = SystemTime::now();
        g.bench_function("index_rebuild_finished", |b| {
            b.iter(|| m.index_rebuild_finished(black_box(Duration::from_millis(1500)), now))
        });
        g.finish();
    }
}

criterion_group!(benches, record);
criterion_main!(benches);
