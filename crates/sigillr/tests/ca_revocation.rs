//! FEAT-017: CA revocation checks over the real listener and the binary's service, with the CA's
//! responders served in-process by `FixtureFetch` and the clock at the fixture epoch plus one
//! minute. Needs PostgreSQL: `make test-pg`.

mod support;

use opentelemetry::metrics::MeterProvider as _;
use opentelemetry_sdk::metrics::data::{AggregatedMetrics, MetricData};
use opentelemetry_sdk::metrics::{InMemoryMetricExporter, PeriodicReader, SdkMeterProvider};
use serde_json::json;
use sigillr_account::{SignUp, record_revocation_inputs, register};
use sigillr_model::{Fingerprint, KeyStatus, UserId};
use sigillr_pki::revocation::RowStatus;
use sigillr_pki::revocation::fetch::FetchKind;
use sigillr_private::{NewGrant, RevokeReason};
use sigillr_telemetry::{Metrics, REVOCATIONS};
use support::{CertClient, Options, TestCa, TestServer};
use time::Duration;

/// A server accepting the test root, at the fixture epoch plus one minute.
async fn server() -> TestServer {
    TestServer::start_with(Options {
        accepted_issuers: Some(TestCa::root_path()),
        start: Some(TestCa::epoch() + Duration::minutes(1)),
        ..Options::default()
    })
    .await
}

/// Moves the clock past every cached answer's freshness (at most 1 h).
fn past_cache(s: &TestServer) {
    s.clock.advance(Duration::minutes(61));
}

async fn sign_up(client: &CertClient, user_id: &str) {
    let res = client
        .post_json("/signup", support::with_ack(json!({ "user_id": user_id })))
        .await;
    assert_eq!(res.status, 201, "sign-up of {user_id}: {}", res.body);
}

/// Binds fixture `name` to a new identity `user_id` without a revocation check (its CA has not
/// revoked it yet, as far as sigillr knows), and stores its revocation inputs.
async fn bind_unchecked(s: &TestServer, name: &str, user_id: &str) -> (UserId, Fingerprint) {
    let deps = &s.service.account;
    let checked = TestCa::checked(name, s.service.clock.now());
    let (cert, issuer) = (
        checked.cert.clone(),
        checked.issuer.clone().expect("CA-issued"),
    );
    let form = SignUp {
        user_id: user_id.to_owned(),
        pseudonym: None,
        notice: Some(sigillr_account::NoticeAck::of(
            &sigillr_account::notice::CURRENT,
        )),
    };
    let done = register(deps, checked, form).await.expect("registered");
    record_revocation_inputs(deps, &done.user_id, &cert, &issuer)
        .await
        .expect("inputs stored");
    (done.user_id, cert.fingerprint)
}

/// Stores fixture `name`'s revocation inputs for `user`.
async fn store_inputs(s: &TestServer, name: &str, user: &UserId) {
    let checked = TestCa::checked(name, s.service.clock.now());
    let issuer = checked.issuer.expect("CA-issued");
    record_revocation_inputs(&s.service.account, user, &checked.cert, &issuer)
        .await
        .expect("inputs stored");
}

/// The text of the op file the head commit added.
fn head_op(s: &TestServer) -> String {
    let op = s
        .changed_by_head()
        .into_iter()
        .find(|p| p.contains("/ops/") && p.ends_with(".yaml"))
        .expect("the head commit adds an op");
    String::from_utf8(s.read(&op).expect("op file")).expect("utf-8")
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn ocsp_checked_then_crl() {
    let s = server().await;
    TestCa::serve_all(&s.fetch);
    let good = s.client(Some("ca_good"));
    sign_up(&good, "ocsp-good").await;

    // (a) OCSP answers good: asked first, and alone.
    past_cache(&s);
    s.fetch.clear_calls();
    let me = good.get("/me").await;
    assert_eq!(me.status, 200, "{}", me.body);
    assert_eq!(s.fetch.kinds(), vec![FetchKind::Ocsp]);

    // (b) The OCSP host is down: the CRL answers.
    past_cache(&s);
    s.fetch.clear_calls();
    s.fetch.set_down(TestCa::OCSP_HOST, true);
    let me = good.get("/me").await;
    assert_eq!(me.status, 200, "{}", me.body);
    assert_eq!(s.fetch.kinds(), vec![FetchKind::Ocsp, FetchKind::Crl]);
    s.fetch.set_down(TestCa::OCSP_HOST, false);

    // (c) OCSP answers unknown for ca_unknown: the CRL is consulted next.
    past_cache(&s);
    s.fetch.clear_calls();
    sign_up(&s.client(Some("ca_unknown")), "ocsp-unknown").await;
    assert_eq!(s.fetch.kinds(), vec![FetchKind::Ocsp, FetchKind::Crl]);

    // (d) A delegated responder's answer is accepted.
    past_cache(&s);
    s.fetch.clear_calls();
    TestCa::serve_ocsp(&s.fetch, "ca_good", "ocsp_good_ca_good_delegated.der");
    let me = good.get("/me").await;
    assert_eq!(me.status, 200, "{}", me.body);
    assert_eq!(s.fetch.kinds(), vec![FetchKind::Ocsp]);
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn no_fresh_answer_refuses_and_reports_unknown() {
    let s = server().await;
    TestCa::serve_all(&s.fetch);
    let good = s.client(Some("ca_good"));
    sign_up(&good, "status-unknown").await;
    // The revocation inputs sign-up stores (the login item's T10), so ca_status gets its row.
    let user = UserId::from_registry("status-unknown").expect("user id");
    store_inputs(&s, "ca_good", &user).await;
    let fp = TestCa::fingerprint("ca_good");
    let head = s.head();
    past_cache(&s);

    let refused = |case: &'static str| {
        let (s, good) = (&s, &good);
        async move {
            let res = good.get_json("/me").await;
            assert_eq!(res.status, 503, "({case}) {}", res.body);
            assert_eq!(res.error(), "certificate_status_unknown", "({case})");
            assert_eq!(res.json()["key_status"], "unknown", "({case})");
            let row = s
                .service
                .private
                .ca_status()
                .get(&fp)
                .await
                .expect("ca_status readable")
                .expect("a ca_status row");
            assert_eq!(row.status, RowStatus::Unknown, "({case})");
            assert_eq!(s.head(), head, "({case}) no registry commit");
        }
    };

    // (a) Both hosts down.
    s.fetch.set_down(TestCa::OCSP_HOST, true);
    s.fetch.set_down(TestCa::CRL_HOST, true);
    refused("a").await;

    // (b) OCSP down and only a stale CRL served.
    s.fetch.set_down(TestCa::CRL_HOST, false);
    s.fetch
        .serve(TestCa::CRL_URL, TestCa::bytes("int_stale.crl"));
    refused("b").await;

    // (c) An OCSP response signed by an unrelated key, and no CRL.
    s.fetch.set_down(TestCa::OCSP_HOST, false);
    s.fetch.set_down(TestCa::CRL_HOST, true);
    TestCa::serve_ocsp(&s.fetch, "ca_good", "ocsp_good_ca_good_unrelated.der");
    refused("c").await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn ca_revocation_commits_revoke_op_naming_ca() {
    let s = server().await;
    let (_user, fp) = bind_unchecked(&s, "ca_revoked", "revoked-by-ca").await;
    // The CA now answers revoked for it.
    TestCa::serve_all(&s.fetch);
    let before = s.head();
    s.run_sweep().await.expect("sweep runs");
    assert_ne!(s.head(), before, "the sweep committed");

    let op = head_op(&s);
    for line in [
        "op: revoke",
        "by: ca",
        "Sigillr Test Intermediate CA",
        "source: ocsp",
        "reason: keyCompromise",
        "revoked_at: ",
    ] {
        assert!(op.contains(line), "{line:?} not in\n{op}");
    }
    // Q-4: the serial and the responder URLs stay private.
    let serial = sigillr_model::id::to_hex(&TestCa::serial("ca_revoked"));
    for private in [serial.as_str(), TestCa::OCSP_HOST, TestCa::CRL_HOST] {
        assert_eq!(
            s.files_containing(private),
            Vec::<String>::new(),
            "{private}"
        );
    }
    let (answer, _) = s.service.index.key(&fp).await.expect("index");
    assert_eq!(answer.expect("indexed").key.status, KeyStatus::Revoked);

    let head = s.head();
    past_cache(&s);
    s.run_sweep().await.expect("second sweep runs");
    assert_eq!(s.head(), head, "a second sweep adds no commit");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn ca_revocation_revokes_grants() {
    let s = server().await;
    let (user, fp) = bind_unchecked(&s, "ca_revoked", "grants-by-ca").await;
    let grants = s.service.private.grants();
    let now = s.service.clock.now();
    let grant = |login_key: Fingerprint, client: &str| NewGrant {
        user_id: user.clone(),
        client_id: client.to_owned(),
        scopes: vec!["openid".to_owned()],
        login_key,
        expires_at: now + Duration::days(30),
        resource: None,
    };
    let a = grants
        .create(grant(fp, "client-a"), now)
        .await
        .expect("grant a");
    let b = grants
        .create(grant(fp, "client-b"), now)
        .await
        .expect("grant b");
    let other = grants
        .create(grant(TestCa::fingerprint("s1"), "client-c"), now)
        .await
        .expect("grant c");

    TestCa::serve_all(&s.fetch);
    s.run_sweep().await.expect("sweep runs");

    for g in [a.id, b.id] {
        let got = grants.get(g).await.expect("read").expect("kept");
        let (_, why) = got.revoked.expect("revoked");
        assert_eq!(why, RevokeReason::CaRevoked);
    }
    let got = grants.get(other.id).await.expect("read").expect("kept");
    assert_eq!(got.revoked, None, "the other key's grant is untouched");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn stapled_ocsp_accepted() {
    let s = server().await;
    TestCa::serve_all(&s.fetch);
    let good = s.client(Some("ca_good"));
    sign_up(&good, "stapler").await;
    past_cache(&s);
    s.fetch.set_down(TestCa::OCSP_HOST, true);
    s.fetch.set_down(TestCa::CRL_HOST, true);
    let staple = |file: &str| data_encoding::BASE64URL_NOPAD.encode(&TestCa::bytes(file));

    // A staple for another serial is ignored: the responders are down, so the status is unknown.
    let res = good
        .get_json_with(
            "/me",
            "Sigillr-OCSP-Staple",
            &staple("ocsp_revoked_ca_revoked.der"),
        )
        .await;
    assert_eq!(res.status, 503, "{}", res.body);
    assert_eq!(res.error(), "certificate_status_unknown");

    // A valid staple is the fresh answer, and nothing is fetched.
    s.fetch.clear_calls();
    let res = good
        .get_json_with(
            "/me",
            "Sigillr-OCSP-Staple",
            &staple("ocsp_good_ca_good.der"),
        )
        .await;
    assert_eq!(res.status, 200, "{}", res.body);
    assert_eq!(s.fetch.calls(), Vec::new());
}

/// The lookup API over the test server's service, with the CA status from the private store.
fn lookup_api(s: &TestServer) -> axum::Router {
    sigillr_api::router(sigillr_api::ApiState {
        index: s.service.index.clone(),
        reader: s.service.registry.reader().clone(),
        cache_max_age: std::time::Duration::from_secs(60),
        catchup_timeout: std::time::Duration::from_secs(2),
        metrics: sigillr_telemetry::Metrics::noop(),
        readiness: std::sync::Arc::new(s.service.clone()),
        ca_status: Some(sigillr::serve::ca_status_source(&s.service)),
        limiter: sigillr_api::ratelimit::RateLimiter::unlimited(),
        instance: std::sync::Arc::new(sigillr_api::instance::NoInstance),
    })
}

async fn lookup(api: &axum::Router, path: &str) -> serde_json::Value {
    use tower::ServiceExt;
    let req = axum::http::Request::get(path)
        .body(axum::body::Body::empty())
        .expect("request");
    let res = api.clone().oneshot(req).await.expect("answer");
    assert_eq!(res.status(), 200, "GET {path}");
    let body = axum::body::to_bytes(res.into_body(), usize::MAX)
        .await
        .expect("body");
    serde_json::from_slice(&body).expect("JSON")
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn lookup_reports_ca_status_unknown_when_unchecked() {
    let s = server().await;
    let (user, fp) = bind_unchecked(&s, "ca_good", "lookup-ca").await;
    sign_up(&s.client(Some("s1")), "lookup-self").await;
    let api = lookup_api(&s);
    let key_path = format!("/v1/keys/{fp}");

    // Never checked: unknown, never good.
    let key = lookup(&api, &key_path).await;
    assert_eq!(key["ca_status"], "unknown", "{key}");
    assert!(key.get("ca_checked_at").is_none(), "{key}");

    // A fresh good answer (a login checks it): good, with when it was checked.
    TestCa::serve_all(&s.fetch);
    let me = s.client(Some("ca_good")).get("/me").await;
    assert_eq!(me.status, 200, "{}", me.body);
    let key = lookup(&api, &key_path).await;
    assert_eq!(key["ca_status"], "good", "{key}");
    assert!(key["ca_checked_at"].is_string(), "{key}");
    let listed = lookup(&api, &format!("/v1/identities/{user}")).await;
    assert_eq!(listed["keys"][0]["ca_status"], "good", "{listed}");

    // Stale: unknown again.
    past_cache(&s);
    let key = lookup(&api, &key_path).await;
    assert_eq!(key["ca_status"], "unknown", "{key}");

    // A self-signed key carries no CA status.
    let own = lookup(&api, &format!("/v1/keys/{}", TestCa::fingerprint("s1"))).await;
    assert!(own.get("ca_status").is_none(), "{own}");
    assert!(own.get("ca_checked_at").is_none(), "{own}");
}

/// The value of `sigillr.revocations{by=<by>}` exported so far.
fn revocations(provider: &SdkMeterProvider, exporter: &InMemoryMetricExporter, by: &str) -> u64 {
    provider.force_flush().expect("flush");
    let Some(last) = exporter.get_finished_metrics().expect("metrics").pop() else {
        return 0;
    };
    let mut total = 0;
    for m in last
        .scope_metrics()
        .flat_map(|s| s.metrics())
        .filter(|m| m.name() == REVOCATIONS)
    {
        if let AggregatedMetrics::U64(MetricData::Sum(sum)) = m.data() {
            for p in sum.data_points() {
                if p.attributes()
                    .any(|kv| kv.key.as_str() == "by" && kv.value.as_str() == by)
                {
                    total += p.value();
                }
            }
        }
    }
    total
}

/// T9: one CA revocation moves `sigillr.revocations{by=ca}` by one and `{by=user}` not at all;
/// a second sweep that commits nothing moves neither.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn ca_revocation_moves_revocations_counter() {
    let exporter = InMemoryMetricExporter::default();
    let reader = PeriodicReader::builder(exporter.clone())
        .with_interval(std::time::Duration::from_secs(3600))
        .build();
    let provider = SdkMeterProvider::builder().with_reader(reader).build();
    let s = TestServer::start_with(Options {
        accepted_issuers: Some(TestCa::root_path()),
        start: Some(TestCa::epoch() + Duration::minutes(1)),
        metrics: Some(Metrics::new(&provider.meter("sigillr"))),
        ..Options::default()
    })
    .await;
    let _ = bind_unchecked(&s, "ca_revoked", "revoked-by-ca").await;
    assert_eq!(revocations(&provider, &exporter, "ca"), 0);

    TestCa::serve_all(&s.fetch);
    s.run_sweep().await.expect("sweep runs");
    assert_eq!(revocations(&provider, &exporter, "ca"), 1);
    assert_eq!(revocations(&provider, &exporter, "user"), 0);

    past_cache(&s);
    s.run_sweep().await.expect("second sweep runs");
    assert_eq!(revocations(&provider, &exporter, "ca"), 1);
    provider.shutdown().expect("shutdown");
}

/// A CA-issued key bound with no `revocation_inputs` row (the write after the commit failed) is
/// never `Good`: the bound-key check (used for a refresh, where no certificate is presented)
/// answers `Unknown` and a sweep changes nothing; a login asks the CA about the presented
/// certificate and is refused with `certificate_status_unknown` when it cannot answer.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn ca_key_without_revocation_inputs_is_unknown() {
    use sigillr_account::CaChecks;
    use sigillr_account::login::RevocationCheck as _;
    use sigillr_pki::revocation::CaStatus;

    let s = server().await;
    TestCa::serve_all(&s.fetch);
    let mut checked = TestCa::checked("ca_good", s.service.clock.now());
    let fp = checked.cert.fingerprint;
    checked.issuer = None; // as if the inputs write failed: the key is bound, no row is stored
    let form = SignUp {
        user_id: "no-inputs".to_owned(),
        pseudonym: None,
        notice: Some(sigillr_account::NoticeAck::of(
            &sigillr_account::notice::CURRENT,
        )),
    };
    register(&s.service.account, checked, form)
        .await
        .expect("registered");
    let row = s.service.private.revocation_inputs().get(&fp).await;
    assert!(matches!(row, Ok(None)), "no inputs row: {row:?}");

    let status = CaChecks::new(s.service.account.clone())
        .check_bound(&fp)
        .await;
    assert!(matches!(status, CaStatus::Unknown { .. }), "{status:?}");

    past_cache(&s);
    let head = s.head();
    s.run_sweep().await.expect("sweep runs");
    assert_eq!(s.head(), head, "the sweep commits nothing");
    // A login presents the certificate, so the CA is asked directly: good while it answers,
    // refused when it cannot (the missing row changes neither).
    let res = s.client(Some("ca_good")).get_json("/me").await;
    assert_eq!(res.status, 200, "{}", res.body);
    past_cache(&s);
    s.fetch.set_down(TestCa::OCSP_HOST, true);
    s.fetch.set_down(TestCa::CRL_HOST, true);
    let res = s.client(Some("ca_good")).get_json("/me").await;
    assert_eq!(res.status, 503, "{}", res.body);
    assert_eq!(res.error(), "certificate_status_unknown");
}

/// A server accepting the test root and, as its public set, the fixture public root, at the
/// public fixtures' epoch plus one minute, with every responder served (FTR-012).
async fn public_server() -> TestServer {
    let s = TestServer::start_with(Options {
        accepted_issuers: Some(TestCa::root_path()),
        public_roots_file: Some(TestCa::pub_root_path()),
        start: Some(TestCa::pub_epoch() + Duration::minutes(1)),
        ..Options::default()
    })
    .await;
    TestCa::serve_all(&s.fetch);
    TestCa::serve_public(&s.fetch);
    s
}

/// Binds fixture `name`, issued under the fixture public root, to `user_id` without a revocation
/// check, and stores its revocation inputs.
async fn bind_public_unchecked(s: &TestServer, name: &str, user_id: &str) -> UserId {
    let deps = &s.service.account;
    let chain = TestCa::presented(name);
    let cert = sigillr_pki::cert::parse_client_cert(&chain).expect("parses");
    let trust = sigillr_pki::TrustAnchors::empty()
        .with_public_roots_from(&TestCa::pub_root_path())
        .expect("public root");
    let issuer = trust
        .verify(&chain, s.service.clock.now())
        .expect("chains to the public root");
    assert_eq!(issuer.origin, sigillr_pki::AnchorOrigin::Public);
    let checked = sigillr_account::CheckedCert {
        cert: cert.clone(),
        issuer: Some(issuer.clone()),
    };
    let form = SignUp {
        user_id: user_id.to_owned(),
        pseudonym: None,
        notice: Some(sigillr_account::NoticeAck::of(
            &sigillr_account::notice::CURRENT,
        )),
    };
    let done = register(deps, checked, form).await.expect("registered");
    record_revocation_inputs(deps, &done.user_id, &cert, &issuer)
        .await
        .expect("inputs stored");
    done.user_id
}

/// The revoke op the registry holds for `user` at the head, if any.
fn revoke_op_of(s: &TestServer, user: &UserId) -> Option<String> {
    let dir = format!("{}/", sigillr_store::layout::ops_dir(user));
    s.files_containing("op: revoke")
        .into_iter()
        .filter_map(|p| p.split_once(':').map(|(_, path)| path.to_owned()))
        .filter(|p| p.starts_with(&dir))
        .filter_map(|p| s.read(&p))
        .map(|b| String::from_utf8(b).expect("utf-8"))
        .next()
}

/// FTR-012 supporting: a certificate under a public CA takes FEAT-017's path unchanged. OCSP
/// answers revoked: login is refused `key_revoked`, and the revocation is committed naming the
/// public CA. With the OCSP responder down, the CRL that lists it gives the same answer.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn public_ca_revocation_checked() {
    // (a) OCSP answers revoked.
    let s = public_server().await;
    let user = bind_public_unchecked(&s, "pub_revoked", "rita-ocsp").await;
    s.fetch.clear_calls();
    let me = s.client(Some("pub_revoked")).get_json("/me").await;
    assert_eq!(me.status, 403, "{}", me.body);
    assert_eq!(me.json()["error"], "key_revoked");
    assert_eq!(s.fetch.kinds(), vec![FetchKind::Ocsp]);
    past_cache(&s);
    s.run_sweep().await.expect("sweep runs");
    let op = revoke_op_of(&s, &user).expect("a revoke op for rita-ocsp");
    for line in ["op: revoke", "by: ca", "Example Public Personal CA"] {
        assert!(op.contains(line), "{line:?} not in\n{op}");
    }

    // (b) The OCSP responder is down: the CRL lists the certificate.
    let s = public_server().await;
    s.fetch.set_down("ocsp.public-test.invalid", true);
    let user = bind_public_unchecked(&s, "pub_revoked", "rita-crl").await;
    s.fetch.clear_calls();
    let me = s.client(Some("pub_revoked")).get_json("/me").await;
    assert_eq!(me.status, 403, "{}", me.body);
    assert_eq!(me.json()["error"], "key_revoked");
    assert_eq!(s.fetch.kinds(), vec![FetchKind::Ocsp, FetchKind::Crl]);
    past_cache(&s);
    s.run_sweep().await.expect("sweep runs");
    let op = revoke_op_of(&s, &user).expect("a revoke op for rita-crl");
    assert!(op.contains("Example Public Personal CA"), "{op}");
    assert!(op.contains("source: crl"), "{op}");
}

/// MNT-006 R-2: a CA-issued key added through a key ticket has its revocation inputs stored as at
/// sign-up, so when its CA revokes it the periodic sweep publishes the revocation.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn ticket_confirmed_ca_key_is_swept() {
    let s = server().await;
    sign_up(&s.client(Some("s1")), "ticket-owner").await;
    let deps = &s.service.account;
    let now = s.service.clock.now();
    let user = UserId::from_registry("ticket-owner").expect("user id");
    let who = sigillr_account::LoggedIn {
        user_id: user.clone(),
        key_fingerprint: TestCa::fingerprint("s1"),
        cert_der_sha256: [0; 32],
        cert_not_after: now + Duration::days(1),
        proofing: sigillr_model::Proofing::SelfAsserted,
        auth_time: now,
        notices: Vec::new(),
    };
    // The CA has not revoked it yet, as far as sigillr knows: claimed and confirmed unchecked.
    let (ticket, code) = sigillr_account::open_ticket(deps, &who)
        .await
        .expect("ticket opened");
    let checked = TestCa::checked("ca_revoked", now);
    sigillr_account::claim(deps, checked, ticket, code.as_str())
        .await
        .expect("claimed");
    sigillr_account::confirm(deps, &who, ticket, None)
        .await
        .expect("confirmed");
    let fp = TestCa::fingerprint("ca_revoked");
    assert_eq!(s.owner_of(&fp), Some(user));

    // The CA now answers revoked for it; the sweep covers the ticket's key.
    TestCa::serve_all(&s.fetch);
    let before = s.head();
    s.run_sweep().await.expect("sweep runs");
    assert_ne!(s.head(), before, "the sweep committed");
    let op = head_op(&s);
    assert!(op.contains("op: revoke"), "{op}");
    assert!(op.contains("by: ca"), "{op}");
    let (answer, _) = s.service.index.key(&fp).await.expect("index");
    assert_eq!(answer.expect("indexed").key.status, KeyStatus::Revoked);
}
