//! FTR-013: a CA's certificateHold suspends the key and publishes nothing; a lifted hold restores
//! it; a hold that becomes a final revocation is published with the CA's reason. Over the real
//! listener and the binary's service, the CA's responders served in-process by `FixtureFetch`,
//! the clock at the hold fixtures' epoch plus one minute. Needs PostgreSQL: `make test-pg`.

mod support;

use std::sync::Arc;

use opentelemetry::metrics::MeterProvider as _;
use opentelemetry_sdk::metrics::data::{AggregatedMetrics, MetricData};
use opentelemetry_sdk::metrics::{InMemoryMetricExporter, PeriodicReader, SdkMeterProvider};
use serde_json::json;
use sigillr_account::record_revocation_inputs;
use sigillr_model::{Clock as _, Fingerprint, MemoryAuditSink, UserId};
use sigillr_private::{Grant, RevokeReason};
use sigillr_telemetry::{CA_HELD_KEYS, CA_HOLD_EVENTS, Metrics};
use support::oidc::{OidcAnswer, OidcTestClient, PUBLIC_CLIENT, REDIRECT, RpKind, verifier};
use support::{CertClient, Options, TestCa, TestServer};
use time::Duration;

const OFFLINE: &str = "openid offline_access";
const HELD: &str = "ca_held";
const USER: &str = "held-person";

/// The server, its clients file, the metrics it records and its audit events.
struct Held {
    s: TestServer,
    _dir: tempfile::TempDir,
    provider: SdkMeterProvider,
    exporter: InMemoryMetricExporter,
    audit: Arc<MemoryAuditSink>,
    rp: OidcTestClient,
    fp: Fingerprint,
}

/// A clients file whose public client `spa` may use the refresh grant.
fn refresh_clients_file() -> (tempfile::TempDir, std::path::PathBuf) {
    let dir = tempfile::tempdir().expect("temp dir");
    let file = dir.path().join("clients.yaml");
    let yaml = format!(
        "clients:\n\
         \x20 - client_id: {PUBLIC_CLIENT}\n\
         \x20   client_name: Single page app\n\
         \x20   client_type: public\n\
         \x20   token_endpoint_auth_method: none\n\
         \x20   grant_types: [authorization_code, refresh_token]\n\
         \x20   redirect_uris: [{REDIRECT}]\n"
    );
    std::fs::write(&file, yaml).expect("clients file");
    (dir, file)
}

/// A server accepting the test root at the hold epoch plus one minute, with in-memory metrics
/// and audit, and the CA answering good for `ca_held` (and `int.crl` served).
async fn server() -> Held {
    let exporter = InMemoryMetricExporter::default();
    let reader = PeriodicReader::builder(exporter.clone())
        .with_interval(std::time::Duration::from_secs(3600))
        .build();
    let provider = SdkMeterProvider::builder().with_reader(reader).build();
    let audit = Arc::new(MemoryAuditSink::new());
    let (dir, file) = refresh_clients_file();
    let s = TestServer::start_with_env(
        Options {
            accepted_issuers: Some(TestCa::root_path()),
            start: Some(TestCa::hold_epoch() + Duration::minutes(1)),
            metrics: Some(Metrics::new(&provider.meter("sigillr"))),
            audit: Some(audit.clone()),
            ..Options::default()
        },
        &[("SIGILLR_CLIENTS_FILE", file.to_str().expect("utf-8"))],
    )
    .await;
    TestCa::serve_ocsp(&s.fetch, HELD, "ocsp_good_ca_held.der");
    TestCa::serve_ocsp(&s.fetch, "ca_held_renewed", "ocsp_good_ca_held_renewed.der");
    s.fetch.serve(TestCa::CRL_URL, TestCa::bytes("int.crl"));
    let rp = OidcTestClient::new(s.addr, RpKind::Public).await;
    Held {
        s,
        _dir: dir,
        provider,
        exporter,
        audit,
        rp,
        fp: TestCa::fingerprint(HELD),
    }
}

fn user() -> UserId {
    UserId::from_registry(USER).expect("user id")
}

/// Moves the clock past every cached answer's freshness (at most 1 h).
fn past_cache(s: &TestServer) {
    s.clock.advance(Duration::minutes(61));
}

/// Signs `ca_held` up as `held-person` while its CA answers good, and stores its revocation
/// inputs (the recorded certificate is `ca_held`).
async fn bind(h: &Held) -> CertClient {
    let person = h.s.client(Some(HELD));
    let res = person
        .post_json("/signup", support::with_ack(json!({ "user_id": USER })))
        .await;
    assert_eq!(res.status, 201, "sign-up: {}", res.body);
    let checked = TestCa::checked(HELD, h.s.service.clock.now());
    record_revocation_inputs(
        &h.s.service.account,
        &user(),
        &checked.cert,
        checked.issuer.as_ref().expect("CA-issued"),
    )
    .await
    .expect("inputs stored");
    person
}

/// Logs `person` in to the public client with `offline_access`; returns the refresh token.
async fn oidc_login(h: &Held, person: &CertClient) -> String {
    let v = verifier(3);
    let code =
        h.rp.authorize_with(person, &v, "nn", &[("scope", OFFLINE)])
            .await;
    let res = h.rp.exchange(&code, &v, now_of(&h.s)).await;
    assert_eq!(res.status, 200, "{}", res.body);
    res.json()["refresh_token"]
        .as_str()
        .expect("refresh_token")
        .to_owned()
}

fn now_of(s: &TestServer) -> i64 {
    s.clock.now().unix_timestamp()
}

async fn refresh(h: &Held, rt: &str) -> OidcAnswer {
    h.rp.refresh(rt, None, None, now_of(&h.s)).await
}

async fn grant(h: &Held) -> Grant {
    h.s.service
        .private
        .grants()
        .list_for_user(&user())
        .await
        .expect("grants readable")
        .into_iter()
        .next()
        .expect("a grant")
}

/// Binds `ca_held`, logs in to the client, then the CA puts the certificate on hold and a login
/// sees it: returns the refresh token and the registry head after the bind.
async fn held_state(h: &Held) -> (String, sigillr_model::CommitId) {
    let person = bind(h).await;
    let rt = oidc_login(h, &person).await;
    let head = h.s.head();
    TestCa::serve_ocsp(&h.s.fetch, HELD, "ocsp_hold_ca_held.der");
    past_cache(&h.s);
    let res = person.get_json("/me").await;
    assert_eq!(res.status, 403, "{}", res.body);
    assert_eq!(res.error(), "certificate_on_hold");
    assert_eq!(res.json()["key_status"], "suspended");
    (rt, head)
}

async fn hold_row(h: &Held) -> Option<sigillr_private::CaHold> {
    h.s.service
        .private
        .ca_holds()
        .get(&h.fp)
        .await
        .expect("ca_holds readable")
}

/// The lookup API over the test server's service, with the CA state from the private store.
fn lookup_api(s: &TestServer) -> axum::Router {
    sigillr_api::router(sigillr_api::ApiState {
        index: s.service.index.clone(),
        reader: s.service.registry.reader().clone(),
        cache_max_age: std::time::Duration::from_secs(60),
        catchup_timeout: std::time::Duration::from_secs(2),
        metrics: sigillr_telemetry::Metrics::noop(),
        readiness: Arc::new(s.service.clone()),
        ca_status: Some(sigillr::serve::ca_status_source(&s.service)),
        limiter: sigillr_api::ratelimit::RateLimiter::unlimited(),
        instance: std::sync::Arc::new(sigillr_api::instance::NoInstance),
    })
}

async fn lookup_key(h: &Held) -> serde_json::Value {
    use tower::ServiceExt;
    let path = format!("/v1/keys/{}", h.fp);
    let req = axum::http::Request::get(&path)
        .body(axum::body::Body::empty())
        .expect("request");
    let res = lookup_api(&h.s).oneshot(req).await.expect("answer");
    assert_eq!(res.status(), 200, "GET {path}");
    let body = axum::body::to_bytes(res.into_body(), usize::MAX)
        .await
        .expect("body");
    serde_json::from_slice(&body).expect("JSON")
}

/// The last exported value of `name` (a counter summed over points whose attributes include
/// `attr`, or a gauge).
fn metric(h: &Held, name: &str, attr: Option<(&str, &str)>) -> u64 {
    h.provider.force_flush().expect("flush");
    let Some(last) = h.exporter.get_finished_metrics().expect("metrics").pop() else {
        return 0;
    };
    let matches = |attrs: &mut dyn Iterator<Item = &opentelemetry::KeyValue>| match attr {
        None => true,
        Some((k, v)) => {
            let mut found = false;
            for kv in attrs {
                found |= kv.key.as_str() == k && kv.value.as_str() == v;
            }
            found
        }
    };
    let mut total = 0;
    for m in last
        .scope_metrics()
        .flat_map(|s| s.metrics())
        .filter(|m| m.name() == name)
    {
        match m.data() {
            AggregatedMetrics::U64(MetricData::Sum(sum)) => {
                for p in sum.data_points() {
                    if matches(&mut p.attributes()) {
                        total += p.value();
                    }
                }
            }
            AggregatedMetrics::U64(MetricData::Gauge(g)) => {
                if let Some(p) = g.data_points().last() {
                    total = p.value();
                }
            }
            _ => panic!("{name}: unexpected kind"),
        }
    }
    total
}

fn audit_kinds(h: &Held) -> Vec<&'static str> {
    h.audit
        .events()
        .into_iter()
        .map(|e| e.kind)
        .filter(|k| {
            matches!(
                *k,
                "key.held_by_ca" | "key.hold_lifted" | "key.revoked_by_ca"
            )
        })
        .collect()
}

/// R-1: a hold refuses the login, records a private hold, publishes nothing; the lookup shows
/// `suspended` and `held`; a refresh is `invalid_grant` and the grant is kept; a sweep publishes
/// nothing and counts the key as held; a stale answer keeps the key suspended.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn ca_hold_refuses_login_and_publishes_nothing() {
    let h = server().await;
    let (rt, head) = held_state(&h).await;
    assert_eq!(h.s.head(), head, "no revoke op");
    let row = hold_row(&h).await.expect("a ca_holds row");
    assert_eq!(row.user_id, user());
    assert_eq!(row.serial, TestCa::serial(HELD));

    let key = lookup_key(&h).await;
    assert_eq!(key["status"], "suspended", "{key}");
    assert_eq!(key["ca_status"], "held", "{key}");
    assert!(key.get("ca_checked_at").is_none(), "{key}");

    let res = refresh(&h, &rt).await;
    assert_eq!(res.status, 400, "{}", res.body);
    assert_eq!(res.json()["error"], "invalid_grant", "{}", res.body);
    let g = grant(&h).await;
    assert_eq!(g.revoked, None, "the grant is kept: {g:?}");

    past_cache(&h.s);
    h.s.run_sweep().await.expect("sweep runs");
    assert_eq!(h.s.head(), head, "the sweep publishes nothing");
    assert_eq!(metric(&h, CA_HELD_KEYS, None), 1);
    assert_eq!(metric(&h, CA_HOLD_EVENTS, Some(("event", "held"))), 1);
    assert_eq!(audit_kinds(&h), vec!["key.held_by_ca"]);
    // Nothing about the hold is in the registry.
    let serial = sigillr_model::id::to_hex(&TestCa::serial(HELD));
    for private in [serial.as_str(), "certificateHold"] {
        assert_eq!(
            h.s.files_containing(private),
            Vec::<String>::new(),
            "{private}"
        );
    }

    // The responders down and the answer stale: still suspended, the CA status now unknown.
    h.s.fetch.set_down(TestCa::OCSP_HOST, true);
    h.s.fetch.set_down(TestCa::CRL_HOST, true);
    past_cache(&h.s);
    h.s.run_sweep().await.expect("sweep runs");
    let key = lookup_key(&h).await;
    assert_eq!(key["status"], "suspended", "{key}");
    assert_eq!(key["ca_status"], "unknown", "{key}");
    assert!(
        hold_row(&h).await.is_some(),
        "an unknown answer leaves the hold"
    );
}

/// R-2: when the CA lifts the hold, logins and refreshes work again, the hold row is gone, the
/// lookup shows the key active and good, the registry has nothing beyond the bind, and the
/// private audit has the hold then its lift.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn lifted_hold_restores_the_key() {
    let h = server().await;
    let (rt, head) = held_state(&h).await;
    TestCa::serve_ocsp(&h.s.fetch, HELD, "ocsp_good_ca_held.der");
    past_cache(&h.s);
    let res = h.s.client(Some(HELD)).get_json("/me").await;
    assert_eq!(res.status, 200, "{}", res.body);
    assert!(hold_row(&h).await.is_none(), "the hold is lifted");
    let key = lookup_key(&h).await;
    assert_eq!(key["status"], "active", "{key}");
    assert_eq!(key["ca_status"], "good", "{key}");
    let res = refresh(&h, &rt).await;
    assert_eq!(res.status, 200, "{}", res.body);
    assert!(res.json()["refresh_token"].is_string());
    assert_eq!(h.s.head(), head, "no op beyond the bind");
    assert_eq!(audit_kinds(&h), vec!["key.held_by_ca", "key.hold_lifted"]);
    assert_eq!(metric(&h, CA_HOLD_EVENTS, Some(("event", "lifted"))), 1);
}

/// R-3: a hold that becomes a final revocation (keyCompromise) is published by the sweep with
/// the CA's reason; the hold row goes, the lookup shows the key revoked, the grant is ended.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn hold_that_becomes_revocation_is_published() {
    let h = server().await;
    let (_rt, head) = held_state(&h).await;
    TestCa::serve_ocsp(&h.s.fetch, HELD, "ocsp_revoked_kc_ca_held.der");
    past_cache(&h.s);
    h.s.run_sweep().await.expect("sweep runs");
    assert_ne!(h.s.head(), head, "the sweep committed");
    let op =
        h.s.changed_by_head()
            .into_iter()
            .find(|p| p.contains("/ops/") && p.ends_with(".yaml"))
            .expect("the head commit adds an op");
    let op = String::from_utf8(h.s.read(&op).expect("op file")).expect("utf-8");
    for line in [
        "op: revoke",
        "by: ca",
        "reason: keyCompromise",
        "issuer: ",
        "Sigillr Test Intermediate CA",
    ] {
        assert!(op.contains(line), "{line:?} not in\n{op}");
    }
    assert!(hold_row(&h).await.is_none(), "the hold row is gone");
    let key = lookup_key(&h).await;
    assert_eq!(key["status"], "revoked", "{key}");
    let g = grant(&h).await;
    assert_eq!(g.revoked.map(|(_, r)| r), Some(RevokeReason::CaRevoked));
    assert_eq!(metric(&h, CA_HOLD_EVENTS, Some(("event", "final"))), 1);
    assert_eq!(audit_kinds(&h), vec!["key.held_by_ca", "key.revoked_by_ca"]);
}

/// Supporting: a CRL listing the certificate on hold suspends the key; the next full CRL without
/// it lifts the hold.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn crl_hold_then_absent_lifts() {
    let h = server().await;
    bind(&h).await;
    let head = h.s.head();
    h.s.fetch.set_down(TestCa::OCSP_HOST, true);
    h.s.fetch
        .serve(TestCa::CRL_URL, TestCa::bytes("int_hold.crl"));
    past_cache(&h.s);
    h.s.run_sweep().await.expect("sweep runs");
    let row = hold_row(&h).await.expect("held by the CRL");
    assert_eq!(row.source, sigillr_pki::revocation::Source::Crl);
    assert_eq!(h.s.head(), head, "nothing published");

    h.s.fetch.serve(TestCa::CRL_URL, TestCa::bytes("int.crl"));
    past_cache(&h.s);
    h.s.run_sweep().await.expect("sweep runs");
    assert!(
        hold_row(&h).await.is_none(),
        "absent from the next CRL: lifted"
    );
    let key = lookup_key(&h).await;
    assert_eq!(key["status"], "active", "{key}");
}

/// R-1 supporting: a newer certificate over a held key, which its CA calls good, is refused:
/// the hold suspends the key as a whole.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn newer_certificate_over_held_key_is_refused() {
    let h = server().await;
    let (_rt, head) = held_state(&h).await;
    assert_eq!(TestCa::fingerprint("ca_held_renewed"), h.fp, "the same key");
    let res = h.s.client(Some("ca_held_renewed")).get_json("/me").await;
    assert_eq!(res.status, 403, "{}", res.body);
    assert_eq!(res.error(), "certificate_on_hold");
    assert!(hold_row(&h).await.is_some(), "the hold stays");
    assert_eq!(h.s.head(), head);
}
