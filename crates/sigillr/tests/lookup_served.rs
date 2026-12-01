//! FEAT-021 T9: the lookup API on the running server's public host, reached with no client
//! certificate. Needs PostgreSQL: `make test-pg`.

mod support;

use rustls::{ClientConfig, RootCertStore};
use serde_json::{Value, json};
use support::client::PUBLIC_HOST;
use support::{TestCa, TestServer};

/// A client of the public host that presents no certificate.
fn anonymous(server: &TestServer) -> reqwest::Client {
    let mut roots = RootCertStore::empty();
    roots.add(TestCa::root()).expect("root");
    let tls = ClientConfig::builder_with_provider(sigillr_pki::provider::provider())
        .with_safe_default_protocol_versions()
        .expect("protocol versions")
        .with_root_certificates(roots)
        .with_no_client_auth();
    reqwest::Client::builder()
        .use_preconfigured_tls(tls)
        .resolve(PUBLIC_HOST, server.addr)
        .build()
        .expect("client")
}

async fn get(c: &reqwest::Client, server: &TestServer, path: &str) -> (u16, String) {
    let res = c
        .get(format!(
            "https://{PUBLIC_HOST}:{}{path}",
            server.addr.port()
        ))
        .send()
        .await
        .expect("request");
    let status = res.status().as_u16();
    (status, res.text().await.expect("body"))
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn served_lookup_finds_registered_key() {
    let server = TestServer::start().await;
    let res = server
        .client(Some("s1"))
        .post_json("/signup", support::with_ack(json!({"user_id": "alice-1"})))
        .await;
    assert_eq!(res.status, 201, "{}", res.body);

    let c = anonymous(&server);
    let fp = TestCa::fingerprint("s1");

    let (status, body) = get(&c, &server, &format!("/v1/keys/{fp}")).await;
    assert_eq!(status, 200, "{body}");
    let key: Value = serde_json::from_str(&body).expect("json");
    assert_eq!(key["user_id"], "alice-1", "{body}");
    assert_eq!(key["status"], "active", "{body}");
    assert_eq!(key["registry_commit"], server.head().to_string(), "{body}");

    let (status, body) = get(&c, &server, "/v1/identities/alice-1").await;
    assert_eq!(status, 200, "{body}");
    let id: Value = serde_json::from_str(&body).expect("json");
    assert_eq!(id["identity"]["user_id"], "alice-1", "{body}");
    assert!(body.contains("active"), "{body}");
    assert_eq!(id["registry_commit"], server.head().to_string(), "{body}");

    let (status, body) = get(&c, &server, "/readyz").await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(get(&c, &server, "/healthz").await.0, 200);

    // not on the certificate host
    let on_cert = server
        .client(Some("s1"))
        .get_json(&format!("/v1/keys/{fp}"))
        .await;
    assert_ne!(on_cert.status, 200, "{}", on_cert.body);
}

/// T10 over the running server: a CA-issued key shows its CA status in the lookup answer, `good`
/// while the OCSP answer recorded at registration is fresh and `unknown` once it is not and the
/// fixtures give no new one.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn served_lookup_reports_ca_status() {
    let server = TestServer::start_with(support::Options {
        accepted_issuers: Some(TestCa::root_path()),
        start: Some(TestCa::epoch() + time::Duration::minutes(1)),
        ..support::Options::default()
    })
    .await;
    TestCa::serve_all(&server.fetch);
    let fp = TestCa::fingerprint("ca_good");
    let res = server
        .client(Some("ca_good"))
        .post_json("/signup", support::with_ack(json!({"user_id": "erika-ca"})))
        .await;
    assert_eq!(res.status, 201, "{}", res.body);
    // The sign-up check ran before the key had its revocation inputs, so it left no `ca_status`
    // row (the login item stores the inputs at sign-up; here they are stored by hand); the next
    // login's check writes it.
    let checked = TestCa::checked("ca_good", server.service.clock.now());
    let issuer = checked.issuer.expect("CA-issued");
    let user = sigillr_model::UserId::from_registry("erika-ca").expect("user id");
    sigillr_account::record_revocation_inputs(
        &server.service.account,
        &user,
        &checked.cert,
        &issuer,
    )
    .await
    .expect("inputs stored");
    server.clock.advance(time::Duration::minutes(61));
    let me = server.client(Some("ca_good")).get("/me").await;
    assert_eq!(me.status, 200, "{}", me.body);
    let c = anonymous(&server);
    let (status, body) = get(&c, &server, &format!("/v1/keys/{fp}")).await;
    assert_eq!(status, 200, "{body}");
    let key: Value = serde_json::from_str(&body).expect("json");
    assert_eq!(key["ca_status"], "good", "{body}");

    // Past every cached answer's freshness, with nothing new to fetch.
    server.clock.advance(time::Duration::minutes(61));
    let (status, body) = get(&c, &server, &format!("/v1/keys/{fp}")).await;
    assert_eq!(status, 200, "{body}");
    let key: Value = serde_json::from_str(&body).expect("json");
    assert_eq!(key["ca_status"], "unknown", "{body}");
}

/// An HTTP/2 client of the public host with no certificate (gRPC needs HTTP/2).
fn anonymous_h2(server: &TestServer) -> reqwest::Client {
    let mut roots = RootCertStore::empty();
    roots.add(TestCa::root()).expect("root");
    let mut tls = ClientConfig::builder_with_provider(sigillr_pki::provider::provider())
        .with_safe_default_protocol_versions()
        .expect("protocol versions")
        .with_root_certificates(roots)
        .with_no_client_auth();
    tls.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    reqwest::Client::builder()
        .use_preconfigured_tls(tls)
        .resolve(PUBLIC_HOST, server.addr)
        .build()
        .expect("client")
}

/// The value of the gauge `name` last exported, whatever its number type.
fn gauge(
    provider: &opentelemetry_sdk::metrics::SdkMeterProvider,
    exporter: &opentelemetry_sdk::metrics::InMemoryMetricExporter,
    name: &str,
) -> Option<f64> {
    use opentelemetry_sdk::metrics::data::{AggregatedMetrics, MetricData};
    provider.force_flush().expect("flush");
    let last = exporter.get_finished_metrics().expect("metrics").pop()?;
    let m = last
        .scope_metrics()
        .flat_map(|s| s.metrics())
        .find(|m| m.name() == name)?;
    match m.data() {
        AggregatedMetrics::U64(MetricData::Gauge(g)) => {
            g.data_points().last().map(|p| p.value() as f64)
        }
        AggregatedMetrics::I64(MetricData::Gauge(g)) => {
            g.data_points().last().map(|p| p.value() as f64)
        }
        AggregatedMetrics::F64(MetricData::Gauge(g)) => g.data_points().last().map(|p| p.value()),
        _ => None,
    }
}

/// DEF-007 R-2: an altered record is never served. A revocation is undone on the volume by
/// overwriting k1's record blob with its record from before the revocation; the next read of
/// it stops the instance answering.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn altered_record_is_never_served() {
    use opentelemetry::metrics::MeterProvider as _;
    use opentelemetry_sdk::metrics::{InMemoryMetricExporter, PeriodicReader, SdkMeterProvider};
    use sigillr_model::{Bound, By, KeyRecord, KeyStatus, OpKind};
    use sigillr_store::layout;
    use sigillr_testkit::tamper;

    let exporter = InMemoryMetricExporter::default();
    let reader = PeriodicReader::builder(exporter.clone())
        .with_interval(std::time::Duration::from_secs(3600))
        .build();
    let provider = SdkMeterProvider::builder().with_reader(reader).build();
    let server = TestServer::start_with(support::Options {
        metrics: Some(sigillr_telemetry::Metrics::new(&provider.meter("sigillr"))),
        ..support::Options::default()
    })
    .await;
    let now = server.service.clock.now();
    let req = sigillr_testkit::fixtures::register_request(1, now);
    let a = req.user_id.clone();
    let k1 = req.key.fingerprint;
    let registry = std::sync::Arc::clone(&server.service.registry);
    let before = registry.register(req, now).expect("register A").commit;
    let k1_path = layout::key_file(&a, &k1);
    let active_blob = tamper::blob_at(server.repo(), before, &k1_path);
    let active_bytes = tamper::loose_bytes(server.repo(), &active_blob);
    let h = registry
        .revoke_key(&a, &k1, By::User, "user", None, now)
        .expect("revoke k1")
        .commit;
    server
        .service
        .index
        .apply(registry.reader(), h)
        .await
        .expect("applied");
    let c = anonymous_h2(&server);
    let (status, body) = get(&c, &server, &format!("/v1/keys/{k1}")).await;
    assert_eq!(status, 200, "{body}");
    let key: Value = serde_json::from_str(&body).expect("json");
    assert_eq!(key["status"], "revoked", "{body}");

    // undo the revocation on the volume
    let revoked_blob = tamper::blob_at(server.repo(), h, &k1_path);
    tamper::overwrite(server.repo(), &revoked_blob, &active_bytes);

    // a write for A reads A's directory, k1's record with it
    let k2 = sigillr_testkit::keys::new_key(sigillr_testkit::keys::Alg::Ed25519, now);
    let wrote = server
        .service
        .commit_and_index(&a, move |e| {
            let seq = e.push_op(
                OpKind::BIND,
                By::User,
                Some(k2.fingerprint),
                Default::default(),
            )?;
            let at = e.now();
            e.put_key(KeyRecord {
                fingerprint: k2.fingerprint,
                key_type: k2.key_type,
                usage: k2.usage,
                algorithm: k2.algorithm,
                public_key: k2.public_key,
                not_before: k2.not_before,
                not_after: k2.not_after,
                issuer: k2.issuer,
                status: KeyStatus::Active,
                bound: Bound { at, op: seq },
                binding_until: None,
                revoked: None,
                subkeys: k2.subkeys,
            })
        })
        .await;
    let blob = revoked_blob.to_string();
    match &wrote {
        Err(e) => assert!(
            e.to_string().contains(&blob),
            "the write names the blob: {e}"
        ),
        Ok(c) => panic!("the write over an altered record succeeded: {}", c.commit),
    }

    // (1) REST: 503 registry_not_verified, not stored
    let res = c
        .get(format!(
            "https://{PUBLIC_HOST}:{}/v1/keys/{k1}",
            server.addr.port()
        ))
        .send()
        .await
        .expect("request");
    assert_eq!(res.status().as_u16(), 503);
    assert_eq!(
        res.headers()
            .get("cache-control")
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    let body = res.text().await.expect("body");
    let problem: Value = serde_json::from_str(&body).expect("problem json");
    assert_eq!(problem["code"], "registry_not_verified", "{body}");

    // (2) gRPC GetKey: UNAVAILABLE with sigillr-code registry_not_verified
    let fp = k1.to_string();
    let mut msg = vec![0x0a, u8::try_from(fp.len()).expect("short")];
    msg.extend_from_slice(fp.as_bytes());
    let mut frame = vec![0u8];
    frame.extend_from_slice(&u32::try_from(msg.len()).expect("len").to_be_bytes());
    frame.extend_from_slice(&msg);
    let res = c
        .post(format!(
            "https://{PUBLIC_HOST}:{}/sigillr.lookup.v1.Lookup/GetKey",
            server.addr.port()
        ))
        .header("content-type", "application/grpc")
        .header("te", "trailers")
        .body(frame)
        .send()
        .await
        .expect("gRPC request");
    let header = |n: &str| {
        res.headers()
            .get(n)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned)
    };
    assert_eq!(header("grpc-status").as_deref(), Some("14"), "UNAVAILABLE");
    assert_eq!(
        header("sigillr-code").as_deref(),
        Some("registry_not_verified")
    );

    // (3) readiness fails, naming the blob
    let (status, body) = get(&c, &server, "/readyz").await;
    assert_eq!(status, 503, "{body}");
    let ready: Value = serde_json::from_str(&body).expect("json");
    assert_eq!(ready["registry"], false, "{body}");
    assert!(
        ready["problems"]
            .as_array()
            .expect("problems")
            .iter()
            .any(|p| p.as_str().is_some_and(|p| p.contains(&blob))),
        "{body}"
    );

    // (4) the clone route stops
    assert_eq!(get(&c, &server, "/registry.git/info/refs").await.0, 503);

    // (5) the gauge reads 0 within the integrity-metrics interval
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    loop {
        let v = gauge(&provider, &exporter, "sigillr.registry.verified");
        if v == Some(0.0) {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "sigillr_registry_verified is {v:?}, not 0"
        );
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    }

    // (6) a second server on the same volume, with a fresh index, refuses to start
    let err = server.start_on_copy().await.expect_err("start refused");
    assert!(err.contains(&blob), "the start error names the blob: {err}");
}

/// DEF-007: the in-process full rehash finds an altered object nobody reads at the head (an old
/// `identities` tree) and the instance stops answering.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn periodic_rehash_marks_not_verified() {
    use sigillr_store::layout;
    use sigillr_testkit::tamper;

    // the first pass waits long enough for the history below to be written and altered
    let server = TestServer::start_with(support::Options {
        rehash: Some(sigillr::service::RehashSchedule {
            first_after: std::time::Duration::from_secs(5),
            every: std::time::Duration::from_secs(3600),
        }),
        ..support::Options::default()
    })
    .await;
    let now = server.service.clock.now();
    let registry = std::sync::Arc::clone(&server.service.registry);
    let c1 = registry
        .register(sigillr_testkit::fixtures::register_request(1, now), now)
        .expect("register 1")
        .commit;
    let c2 = registry
        .register(sigillr_testkit::fixtures::register_request(2, now), now)
        .expect("register 2")
        .commit;
    let old = tamper::blob_at(server.repo(), c1, layout::IDENTITIES);
    let other = tamper::blob_at(server.repo(), c2, layout::IDENTITIES);
    tamper::substitute(server.repo(), &old, &other);
    assert_eq!(registry.reader().integrity().not_verified(), None);

    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    while registry.reader().integrity().not_verified().is_none() {
        assert!(
            std::time::Instant::now() < deadline,
            "the rehash did not find the altered tree"
        );
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    }
    assert_eq!(
        registry.reader().integrity().not_verified(),
        Some(sigillr_store::Fault::ObjectMismatch(old))
    );
    let c = anonymous(&server);
    let (status, body) = get(&c, &server, "/readyz").await;
    assert_eq!(status, 503, "{body}");
    assert!(body.contains(&old.to_string()), "{body}");
    let who = sigillr_testkit::fixtures::user_id(1);
    let (status, body) = get(&c, &server, &format!("/v1/identities/{}", who.as_str())).await;
    assert_eq!(status, 503, "{body}");
    assert!(body.contains("registry_not_verified"), "{body}");
}
