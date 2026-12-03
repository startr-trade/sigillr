//! R-1: the instruments are exported over OTLP/gRPC to a collector, with the resource attributes
//! and every series present from the first export.

use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use opentelemetry_proto::tonic::collector::metrics::v1::metrics_service_server::{
    MetricsService, MetricsServiceServer,
};
use opentelemetry_proto::tonic::collector::metrics::v1::{
    ExportMetricsServiceRequest, ExportMetricsServiceResponse,
};
use opentelemetry_proto::tonic::common::v1::any_value;
use opentelemetry_proto::tonic::metrics::v1::metric::Data;
use opentelemetry_proto::tonic::metrics::v1::number_data_point;
use sigillr_telemetry::{
    AUDIT_OLDEST_UNUPLOADED_AGE, AUDIT_SPOOL_BYTES, CA_HELD_KEYS, CA_HOLD_EVENTS,
    CA_STATUS_UNKNOWN_KEYS, CheckResult, CheckSource, CommitResult, DISABLE_EVENTS,
    DISABLE_OVERDUE, DISABLE_PENDING, DISABLE_PURGE_FAILURES, DisableEvent, HoldEvent,
    INDEX_REBUILD_DURATION, INDEX_REBUILD_LAST_SUCCESS, INTROSPECTION, KMS_ERRORS, KmsOperation,
    LOGOUT_DELIVERIES, LOOKUPS, LogoutResult, LookupKey, LookupResult, Metrics, RECOVERIES,
    REGISTRATIONS, REGISTRY_COMMIT_BOUNDARIES, REGISTRY_COMMIT_DURATION, REGISTRY_REHASH_DURATION,
    REGISTRY_REHASH_LAST_SUCCESS, REGISTRY_VERIFIED, REVOCATION_CHECKS, REVOCATIONS,
    RecoveryResult, RegistrationOutcome, RevokedBy, SECOND_FACTOR_RENEWALS, TOKEN_REVOCATIONS,
    Telemetry, TelemetryConfig, TokenKind,
};
use tonic::{Request, Response, Status};

#[derive(Clone, Default)]
struct Stub(Arc<Mutex<Vec<ExportMetricsServiceRequest>>>);

#[tonic::async_trait]
impl MetricsService for Stub {
    async fn export(
        &self,
        request: Request<ExportMetricsServiceRequest>,
    ) -> Result<Response<ExportMetricsServiceResponse>, Status> {
        self.0.lock().unwrap().push(request.into_inner());
        Ok(Response::new(ExportMetricsServiceResponse {
            partial_success: None,
        }))
    }
}

async fn collector() -> (Stub, url::Url) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let stub = Stub::default();
    let svc = MetricsServiceServer::new(stub.clone());
    tokio::spawn(async move {
        tonic::transport::Server::builder()
            .add_service(svc)
            .serve_with_incoming(tonic::transport::server::TcpIncoming::from(listener))
            .await
            .unwrap();
    });
    (stub, url::Url::parse(&format!("http://{addr}")).unwrap())
}

fn config(endpoint: url::Url) -> TelemetryConfig {
    TelemetryConfig {
        endpoint: Some(endpoint),
        export_interval: Duration::from_millis(100),
        service_version: "9.9.9-test",
    }
}

async fn first_request(stub: &Stub) -> ExportMetricsServiceRequest {
    for _ in 0..100 {
        if let Some(r) = stub.0.lock().unwrap().first().cloned() {
            return r;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("the collector received no export");
}

/// (name, unit, kind) of every metric in a request, kind being "sum" or "gauge".
fn shapes(r: &ExportMetricsServiceRequest) -> Vec<(String, String, &'static str)> {
    let mut v: Vec<_> = r
        .resource_metrics
        .iter()
        .flat_map(|rm| &rm.scope_metrics)
        .flat_map(|sm| &sm.metrics)
        .map(|m| {
            let kind = match &m.data {
                Some(Data::Sum(s)) if s.is_monotonic => "sum",
                Some(Data::Gauge(_)) => "gauge",
                Some(Data::Histogram(_)) => "histogram",
                _ => "other",
            };
            (m.name.clone(), m.unit.clone(), kind)
        })
        .collect();
    v.sort();
    v
}

/// The counter points of one metric: (sorted attribute pairs, value).
fn sum_points(r: &ExportMetricsServiceRequest, name: &str) -> Vec<(Vec<(String, String)>, i64)> {
    let mut out = Vec::new();
    for m in r
        .resource_metrics
        .iter()
        .flat_map(|rm| &rm.scope_metrics)
        .flat_map(|sm| &sm.metrics)
        .filter(|m| m.name == name)
    {
        let Some(Data::Sum(s)) = &m.data else {
            panic!("{name} is not a sum")
        };
        for p in &s.data_points {
            let mut attrs: Vec<(String, String)> = p
                .attributes
                .iter()
                .map(|kv| {
                    let v = match kv.value.as_ref().and_then(|v| v.value.as_ref()) {
                        Some(any_value::Value::StringValue(s)) => s.clone(),
                        other => panic!("non-string attribute {other:?}"),
                    };
                    (kv.key.clone(), v)
                })
                .collect();
            attrs.sort();
            let value = match p.value {
                Some(number_data_point::Value::AsInt(i)) => i,
                other => panic!("non-integer counter value {other:?}"),
            };
            out.push((attrs, value));
        }
    }
    out.sort();
    out
}

fn pairs(p: &[(&str, &str)]) -> Vec<(String, String)> {
    p.iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn metrics_exposed() {
    let (stub, endpoint) = collector().await;
    let telemetry = Telemetry::start(config(endpoint)).expect("start");
    let m = telemetry.metrics.clone();
    m.registration(RegistrationOutcome::Accepted);
    m.revocation(RevokedBy::Ca);
    m.lookup(LookupKey::Fingerprint, LookupResult::Found);
    m.index_rebuild_finished(Duration::from_secs(2), SystemTime::now());
    m.logout_delivery(LogoutResult::Retry);
    m.introspection(true);
    m.token_revocation(TokenKind::Refresh);
    m.second_factor_renewal();
    m.revocation_check(CheckSource::None, CheckResult::Unknown);
    m.ca_status_unknown_keys(3);
    m.ca_held_keys(1);
    m.hold_event(HoldEvent::Held);
    m.disable_event(DisableEvent::Requested);
    m.disable_backlog(1, 0);
    m.disable_purge_failure();
    m.kms_error(KmsOperation::Seal);
    m.recovery(RecoveryResult::Lapsed);
    m.registry_commit(Duration::from_millis(40), CommitResult::Committed);
    telemetry.shutdown().await;

    let requests = stub.0.lock().unwrap().clone();
    let last = requests.last().expect("an export");
    let resource = last.resource_metrics[0]
        .resource
        .as_ref()
        .expect("resource");
    let keys: Vec<&str> = resource
        .attributes
        .iter()
        .map(|kv| kv.key.as_str())
        .collect();
    for k in ["service.name", "service.version", "service.instance.id"] {
        assert!(keys.contains(&k), "resource lacks {k}: {keys:?}");
    }
    let version = resource
        .attributes
        .iter()
        .find(|kv| kv.key == "service.version")
        .and_then(|kv| kv.value.as_ref())
        .and_then(|v| v.value.as_ref());
    assert_eq!(
        version,
        Some(&any_value::Value::StringValue("9.9.9-test".to_owned()))
    );

    let mut expected = vec![
        (INDEX_REBUILD_DURATION.to_owned(), "s".to_owned(), "gauge"),
        (
            INDEX_REBUILD_LAST_SUCCESS.to_owned(),
            "s".to_owned(),
            "gauge",
        ),
        (
            sigillr_telemetry::INDEX_BUILD_DONE.to_owned(),
            "{identity}".to_owned(),
            "gauge",
        ),
        (
            sigillr_telemetry::INDEX_BUILD_TOTAL.to_owned(),
            "{identity}".to_owned(),
            "gauge",
        ),
        (LOOKUPS.to_owned(), "{lookup}".to_owned(), "sum"),
        (REGISTRATIONS.to_owned(), "{registration}".to_owned(), "sum"),
        (REVOCATIONS.to_owned(), "{revocation}".to_owned(), "sum"),
        (LOGOUT_DELIVERIES.to_owned(), "{delivery}".to_owned(), "sum"),
        (INTROSPECTION.to_owned(), "{request}".to_owned(), "sum"),
        (
            TOKEN_REVOCATIONS.to_owned(),
            "{revocation}".to_owned(),
            "sum",
        ),
        (
            SECOND_FACTOR_RENEWALS.to_owned(),
            "{renewal}".to_owned(),
            "sum",
        ),
        (REVOCATION_CHECKS.to_owned(), "{check}".to_owned(), "sum"),
        (
            CA_STATUS_UNKNOWN_KEYS.to_owned(),
            "{key}".to_owned(),
            "gauge",
        ),
        // FTR-013
        (CA_HELD_KEYS.to_owned(), "{key}".to_owned(), "gauge"),
        (CA_HOLD_EVENTS.to_owned(), "{event}".to_owned(), "sum"),
        // FEAT-036
        (DISABLE_EVENTS.to_owned(), "{event}".to_owned(), "sum"),
        (DISABLE_PENDING.to_owned(), "{identity}".to_owned(), "gauge"),
        (DISABLE_OVERDUE.to_owned(), "s".to_owned(), "gauge"),
        (
            DISABLE_PURGE_FAILURES.to_owned(),
            "{failure}".to_owned(),
            "sum",
        ),
        (KMS_ERRORS.to_owned(), "{error}".to_owned(), "sum"),
        (RECOVERIES.to_owned(), "{recovery}".to_owned(), "sum"),
        (AUDIT_SPOOL_BYTES.to_owned(), "By".to_owned(), "gauge"),
        (
            AUDIT_OLDEST_UNUPLOADED_AGE.to_owned(),
            "s".to_owned(),
            "gauge",
        ),
        // DEF-007
        (REGISTRY_VERIFIED.to_owned(), "".to_owned(), "gauge"),
        (REGISTRY_REHASH_DURATION.to_owned(), "s".to_owned(), "gauge"),
        (
            REGISTRY_REHASH_LAST_SUCCESS.to_owned(),
            "s".to_owned(),
            "gauge",
        ),
        // FEAT-041 and FEAT-048: primed at start
        (
            sigillr_telemetry::KEY_BINDS.to_owned(),
            "{bind}".to_owned(),
            "sum",
        ),
        (
            sigillr_telemetry::KEY_CHALLENGES.to_owned(),
            "{challenge}".to_owned(),
            "sum",
        ),
        (
            sigillr_telemetry::RATELIMIT_REFUSED.to_owned(),
            "{request}".to_owned(),
            "sum",
        ),
        (
            sigillr_telemetry::REPORTS.to_owned(),
            "{report}".to_owned(),
            "sum",
        ),
        (
            sigillr_telemetry::APPEALS.to_owned(),
            "{appeal}".to_owned(),
            "sum",
        ),
        (
            sigillr_telemetry::REPORTS_OPEN.to_owned(),
            "{report}".to_owned(),
            "gauge",
        ),
        // FTR-029: primed at start
        (
            sigillr_telemetry::REPORTS_OLDEST_OPEN_AGE.to_owned(),
            "s".to_owned(),
            "gauge",
        ),
        // FEAT-042: primed at start
        (
            sigillr_telemetry::DID_REQUESTS.to_owned(),
            "{request}".to_owned(),
            "sum",
        ),
        (
            sigillr_telemetry::DID_KEY_SKIPPED.to_owned(),
            "{key}".to_owned(),
            "sum",
        ),
        // FTR-030: primed at start
        (
            sigillr_telemetry::DOMAIN_PROOF_CHECKS.to_owned(),
            "{check}".to_owned(),
            "sum",
        ),
        // FEAT-044: primed at start
        (
            sigillr_telemetry::NIP05_REQUESTS.to_owned(),
            "{request}".to_owned(),
            "sum",
        ),
        // FTR-022: parking and provisional sign-ups, primed at start
        (
            sigillr_telemetry::LIFECYCLE_PARKED.to_owned(),
            "{identity}".to_owned(),
            "sum",
        ),
        (
            sigillr_telemetry::LIFECYCLE_PARK_BACKLOG.to_owned(),
            "{identity}".to_owned(),
            "gauge",
        ),
        (
            sigillr_telemetry::PROVISIONAL_HELD.to_owned(),
            "{registration}".to_owned(),
            "gauge",
        ),
        (
            sigillr_telemetry::PROVISIONAL_RESERVED_NAMES.to_owned(),
            "{name}".to_owned(),
            "gauge",
        ),
        // FEAT-043: primed at start, one point per outcome
        (
            sigillr_telemetry::SIGSTORE_RESOLVE.to_owned(),
            "{resolution}".to_owned(),
            "sum",
        ),
        // DEF-027
        (
            REGISTRY_COMMIT_DURATION.to_owned(),
            "s".to_owned(),
            "histogram",
        ),
        // DEF-026: the packing pass's gauges and failures, primed at start
        (
            sigillr_telemetry::REGISTRY_LOOSE_OBJECTS.to_owned(),
            "{object}".to_owned(),
            "gauge",
        ),
        (
            sigillr_telemetry::REGISTRY_PACKS.to_owned(),
            "{pack}".to_owned(),
            "gauge",
        ),
        (
            sigillr_telemetry::REGISTRY_DISK_BYTES.to_owned(),
            "By".to_owned(),
            "gauge",
        ),
        (
            sigillr_telemetry::REGISTRY_PACK_DURATION.to_owned(),
            "s".to_owned(),
            "gauge",
        ),
        (
            sigillr_telemetry::REGISTRY_PACK_LAST_SUCCESS.to_owned(),
            "s".to_owned(),
            "gauge",
        ),
        (
            sigillr_telemetry::REGISTRY_PACK_FAILURES.to_owned(),
            "{pass}".to_owned(),
            "sum",
        ),
    ];
    expected.sort();
    // DEF-027: one commit duration, labelled by result, in the designed buckets.
    let commit_points: Vec<_> = last
        .resource_metrics
        .iter()
        .flat_map(|rm| &rm.scope_metrics)
        .flat_map(|sm| &sm.metrics)
        .filter(|m| m.name == REGISTRY_COMMIT_DURATION)
        .filter_map(|m| match &m.data {
            Some(Data::Histogram(h)) => Some(h.data_points.clone()),
            _ => None,
        })
        .flatten()
        .collect();
    assert_eq!(commit_points.len(), 1, "{commit_points:?}");
    let p = &commit_points[0];
    assert_eq!(p.count, 1);
    assert_eq!(p.explicit_bounds, REGISTRY_COMMIT_BOUNDARIES.to_vec());
    assert_eq!(p.attributes.len(), 1);
    assert_eq!(p.attributes[0].key, "result");
    assert_eq!(
        p.attributes[0]
            .value
            .as_ref()
            .and_then(|v| v.value.as_ref()),
        Some(&any_value::Value::StringValue("committed".to_owned()))
    );
    assert_eq!(shapes(last), expected);
    assert!(
        sum_points(last, REGISTRATIONS).contains(&(pairs(&[("outcome", "accepted")]), 1)),
        "{:?}",
        sum_points(last, REGISTRATIONS)
    );
    assert!(sum_points(last, REVOCATIONS).contains(&(pairs(&[("by", "ca")]), 1)));
    assert!(
        sum_points(last, LOOKUPS)
            .contains(&(pairs(&[("key", "fingerprint"), ("result", "found")]), 1))
    );
    assert!(sum_points(last, LOGOUT_DELIVERIES).contains(&(pairs(&[("result", "retry")]), 1)));
    assert!(sum_points(last, INTROSPECTION).contains(&(pairs(&[("active", "true")]), 1)));
    assert!(sum_points(last, TOKEN_REVOCATIONS).contains(&(pairs(&[("kind", "refresh")]), 1)));
    assert_eq!(
        sum_points(last, SECOND_FACTOR_RENEWALS),
        vec![(Vec::new(), 1)]
    );
    assert!(
        sum_points(last, REVOCATION_CHECKS)
            .contains(&(pairs(&[("result", "unknown"), ("source", "none")]), 1))
    );
    assert!(sum_points(last, KMS_ERRORS).contains(&(pairs(&[("operation", "seal")]), 1)));
    assert!(sum_points(last, RECOVERIES).contains(&(pairs(&[("result", "lapsed")]), 1)));
    assert!(sum_points(last, CA_HOLD_EVENTS).contains(&(pairs(&[("event", "held")]), 1)));
    assert!(sum_points(last, DISABLE_EVENTS).contains(&(pairs(&[("event", "requested")]), 1)));
    assert_eq!(
        sum_points(last, DISABLE_PURGE_FAILURES),
        vec![(Vec::new(), 1)]
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn metrics_start_at_zero() {
    let (stub, endpoint) = collector().await;
    let telemetry = Telemetry::start(config(endpoint)).expect("start");
    let first = first_request(&stub).await;
    assert_eq!(
        sum_points(&first, REGISTRATIONS),
        vec![
            (pairs(&[("outcome", "accepted")]), 0),
            (pairs(&[("outcome", "refused")]), 0),
        ]
    );
    assert_eq!(
        sum_points(&first, REVOCATIONS),
        vec![(pairs(&[("by", "ca")]), 0), (pairs(&[("by", "user")]), 0)]
    );
    let lookups = sum_points(&first, LOOKUPS);
    assert_eq!(lookups.len(), 4, "{lookups:?}");
    assert!(lookups.iter().all(|(_, v)| *v == 0));
    let logout = sum_points(&first, LOGOUT_DELIVERIES);
    assert_eq!(logout.len(), 4, "{logout:?}");
    assert!(logout.iter().all(|(_, v)| *v == 0));
    assert_eq!(
        sum_points(&first, INTROSPECTION),
        vec![
            (pairs(&[("active", "false")]), 0),
            (pairs(&[("active", "true")]), 0),
        ]
    );
    assert_eq!(
        sum_points(&first, TOKEN_REVOCATIONS),
        vec![
            (pairs(&[("kind", "access")]), 0),
            (pairs(&[("kind", "refresh")]), 0),
        ]
    );
    assert_eq!(
        sum_points(&first, SECOND_FACTOR_RENEWALS),
        vec![(Vec::new(), 0)]
    );
    let checks = sum_points(&first, REVOCATION_CHECKS);
    assert_eq!(checks.len(), 16, "{checks:?}");
    assert!(checks.iter().all(|(_, v)| *v == 0));
    let kms = sum_points(&first, KMS_ERRORS);
    assert_eq!(kms.len(), 2, "{kms:?}");
    assert!(kms.iter().all(|(_, v)| *v == 0));
    let holds = sum_points(&first, CA_HOLD_EVENTS);
    assert_eq!(holds.len(), 3, "{holds:?}");
    assert!(holds.iter().all(|(_, v)| *v == 0));
    let disables = sum_points(&first, DISABLE_EVENTS);
    assert_eq!(disables.len(), 3, "{disables:?}");
    assert!(disables.iter().all(|(_, v)| *v == 0));
    let rec = sum_points(&first, RECOVERIES);
    assert_eq!(rec.len(), 4, "{rec:?}");
    assert!(rec.iter().all(|(_, v)| *v == 0));
    telemetry.shutdown().await;
}

#[test]
fn telemetry_off_without_endpoint() {
    let cfg = TelemetryConfig {
        endpoint: None,
        export_interval: Duration::from_millis(100),
        service_version: "9.9.9-test",
    };
    let telemetry = Telemetry::start(cfg).expect("start without endpoint");
    let m: Metrics = telemetry.metrics.clone();
    m.registration(RegistrationOutcome::Refused);
    m.revocation(RevokedBy::User);
    m.lookup(LookupKey::UserId, LookupResult::NotFound);
    m.index_rebuild_finished(Duration::ZERO, SystemTime::UNIX_EPOCH);
    m.logout_delivery(LogoutResult::Failed);
    m.introspection(true);
    m.token_revocation(TokenKind::Access);
    m.second_factor_renewal();
    m.revocation_check(CheckSource::Crl, CheckResult::Good);
    m.ca_status_unknown_keys(0);
    m.ca_held_keys(0);
    m.hold_event(HoldEvent::Final);
    m.disable_event(DisableEvent::Cancelled);
    m.disable_backlog(0, 0);
    m.disable_purge_failure();
    m.kms_error(KmsOperation::Open);
    m.recovery(RecoveryResult::Requested);
    tokio::runtime::Runtime::new()
        .unwrap()
        .block_on(telemetry.shutdown());
}
