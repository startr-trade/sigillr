//! FEAT-043 R-1: a Sigstore signing certificate issued for a sigillr login resolves to the identity
//! it names and its status. The tests that read the index need PostgreSQL: `make test-pg`.

mod fulcio_fixture;

use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use fulcio_fixture::{cfg, pem, roots};
use http::{HeaderMap, Request, StatusCode, header};
use http_body_util::BodyExt;
use secrecy::SecretString;
use serde_json::{Value, json};
use sigillr_api::answer::Problem;
use sigillr_api::grpc::pb;
use sigillr_api::grpc::pb::lookup_client::LookupClient;
use sigillr_api::sigstore::{
    ResolveError, SigstoreCfg, check_certificate, parse_leaf, verify_chain,
};
use sigillr_api::{ApiState, LookupSource, router};
use sigillr_index::{IdentityAnswer, Index, IndexConfig, KeyAnswer, KeyMatch};
use sigillr_model::{CommitId, Fingerprint, IdentityStatus, Kind, Pseudonym, UserId};
use sigillr_store::{Register, Registry};
use sigillr_telemetry::{Metrics, SIGSTORE_RESOLVE};
use sigillr_testkit::keys::{Alg, new_key};
use sigillr_testkit::pg::TestDb;
use sigillr_testkit::{TEST_ORIGIN, TempRegistry};
use time::OffsetDateTime;
use tower::ServiceExt;

/// The origin of every temporary registry, as the fixture leaves name it.
const ISSUER: &str = TEST_ORIGIN;

fn now() -> OffsetDateTime {
    OffsetDateTime::now_utc()
        .replace_nanosecond(0)
        .expect("whole seconds")
}

fn uid(s: &str) -> UserId {
    UserId::from_registry(s).expect("a user_id")
}

fn body(certificate: &str) -> String {
    json!({ "certificate": certificate }).to_string()
}

async fn post(app: &Router, body: impl Into<Body>) -> (StatusCode, HeaderMap, Value) {
    let r = app
        .clone()
        .oneshot(
            Request::post("/v1/sigstore/resolve")
                .header(header::CONTENT_TYPE, "application/json")
                .body(body.into())
                .expect("request"),
        )
        .await
        .expect("response");
    let status = r.status();
    let headers = r.headers().clone();
    let bytes = r.into_body().collect().await.expect("body").to_bytes();
    (
        status,
        headers,
        serde_json::from_slice(&bytes).expect("a JSON body"),
    )
}

/// A lookup source that must not be read: the refusals before the index never reach it.
struct Untouched;

#[tonic::async_trait]
impl LookupSource for Untouched {
    async fn fresh(&self) -> Result<(), Problem> {
        Ok(())
    }
    async fn key_by_any(
        &self,
        _: &[Fingerprint],
    ) -> Result<(Option<(KeyAnswer, KeyMatch)>, CommitId), Problem> {
        panic!("the resolver read a key")
    }
    async fn identity(&self, _: &UserId) -> Result<(Option<IdentityAnswer>, CommitId), Problem> {
        panic!("the resolver read the index before refusing the certificate")
    }
    fn mirror(&self) -> Option<sigillr_api::answer::MirrorFreshness> {
        None
    }
    async fn memberships_of(
        &self,
        _: &UserId,
    ) -> Result<(Vec<sigillr_index::MemberRef>, CommitId), Problem> {
        panic!("the resolver read memberships")
    }
    async fn parked_key(
        &self,
        _: &Fingerprint,
    ) -> Result<(Option<sigillr_index::ParkedKeyAnswer>, CommitId), Problem> {
        panic!("the resolver read a parked key")
    }
    async fn parked_identity(
        &self,
        _: &UserId,
    ) -> Result<(Option<sigillr_index::ParkedIdentityAnswer>, CommitId), Problem> {
        panic!("the resolver read a parked identity")
    }
    async fn membership_spans(
        &self,
        _: &UserId,
        _: &UserId,
    ) -> Result<Option<sigillr_index::MembershipSpans>, Problem> {
        panic!("the resolver read membership spans")
    }
}

/// The router over a temporary registry and a source that is never read, with `sigstore`.
fn without_index(tr: &TempRegistry, sigstore: Option<Arc<SigstoreCfg>>) -> Router {
    let reg = tr.registry();
    let state = ApiState::new(
        Arc::new(Untouched),
        reg.reader().clone(),
        Arc::new(sigillr_api::health::AlwaysReady),
    );
    router(match sigstore {
        Some(c) => state.with_sigstore(c),
        None => state,
    })
}

struct Env {
    _tr: TempRegistry,
    _db: TestDb,
    ix: Index,
    app: Router,
}

impl Env {
    fn reg(&self) -> &Registry {
        self._tr.registry()
    }

    async fn register(&self, name: &str) {
        let c = self
            .reg()
            .register(
                Register {
                    user_id: uid(name),
                    kind: Kind::Person,
                    pseudonym: Some(Pseudonym::from_registry(name).expect("pseudonym")),
                    tags: Vec::new(),
                    key: new_key(Alg::P256, now()),
                    notice_version: None,
                    binding_until: None,
                },
                now(),
            )
            .expect("register");
        self.ix
            .apply(self.reg().reader(), c.commit)
            .await
            .expect("apply");
    }

    async fn disable(&self, name: &str) {
        let c = self
            .reg()
            .commit(&uid(name), now(), |e| {
                let mut r = e.identity().expect("the identity").clone();
                r.status = IdentityStatus::Disabled;
                e.put_identity(r)
            })
            .expect("disable");
        self.ix
            .apply(self.reg().reader(), c.commit)
            .await
            .expect("apply");
    }
}

/// The router over the index, resolving against the fixture roots, recording through `metrics`.
async fn env_with(metrics: Metrics) -> Env {
    let tr = TempRegistry::new();
    let db = TestDb::new();
    let ix = Index::connect(IndexConfig::new(SecretString::from(db.url()), db.tls()))
        .await
        .expect("connect");
    let reg = tr.registry();
    ix.ensure(reg.reader(), reg.head()).await.expect("ensure");
    let app = router(
        ApiState::new(
            Arc::new(sigillr_api::IndexSource::new(
                ix.clone(),
                reg.reader().clone(),
                Duration::from_secs(2),
            )),
            reg.reader().clone(),
            Arc::new(sigillr_api::health::AlwaysReady),
        )
        .with_metrics(metrics)
        .with_sigstore(cfg("roots")),
    );
    Env {
        _tr: tr,
        _db: db,
        ix,
        app,
    }
}

async fn env() -> Env {
    env_with(Metrics::noop()).await
}

/// R-1: the fixture leaf issued for `alice` (issuer `https://sigillr.test`, SAN
/// `alice!sigillr.test`, chained to the fixture root through its intermediate) resolves to alice,
/// active, with her proofing level, the issuer, the certificate's window and the commit, and
/// `Cache-Control: no-store`.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn sigstore_cert_resolves_to_identity() {
    let e = env().await;
    e.register("alice").await;
    let (st, h, b) = post(&e.app, body(&pem("alice"))).await;
    assert_eq!(st, StatusCode::OK, "{b}");
    assert_eq!(b["user_id"], "alice");
    assert_eq!(b["status"], "active");
    assert_eq!(b["proofing"], "self-asserted");
    assert_eq!(b["issuer"], ISSUER);
    assert_eq!(b["not_before"], "2026-06-01T10:00:00Z");
    assert_eq!(b["not_after"], "2026-06-01T10:10:00Z");
    let commit = e.reg().head().to_string();
    assert_eq!(b["registry_commit"], commit.as_str());
    assert_eq!(h[header::CACHE_CONTROL], "no-store");
    assert_eq!(h["sigillr-registry-commit"], commit.as_str());

    // The same over gRPC.
    let mut client = LookupClient::new(e.app.clone());
    let r = client
        .resolve_sigstore(pb::ResolveSigstoreRequest {
            certificate: pem("alice"),
        })
        .await
        .expect("grpc resolve")
        .into_inner();
    assert_eq!(r.user_id, "alice");
    assert_eq!(r.status, "active");
    assert_eq!(r.issuer, ISSUER);
    assert_eq!(r.registry_commit, commit);
}

/// R-1: a leaf from a CA outside the configured roots is refused, before the index is read.
#[tokio::test]
async fn sigstore_cert_from_untrusted_ca_refused() {
    assert_eq!(
        check_certificate(ISSUER, &pem("untrusted"), &cfg("roots")),
        Err(ResolveError::UntrustedChain)
    );
    let tr = TempRegistry::new();
    let (st, h, b) = post(
        &without_index(&tr, Some(cfg("roots"))),
        body(&pem("untrusted")),
    )
    .await;
    assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY, "{b}");
    assert_eq!(b["code"], "certificate_not_accepted");
    assert_eq!(b["reason"], "untrusted_chain");
    assert_eq!(h[header::CACHE_CONTROL], "no-store");
}

/// R-1: a certificate issued for another issuer is refused with `wrong_issuer`.
#[tokio::test]
async fn sigstore_cert_wrong_issuer_refused() {
    assert_eq!(
        check_certificate(ISSUER, &pem("wrong_issuer"), &cfg("roots")),
        Err(ResolveError::WrongIssuer)
    );
    let tr = TempRegistry::new();
    let (st, _, b) = post(
        &without_index(&tr, Some(cfg("roots"))),
        body(&pem("wrong_issuer")),
    )
    .await;
    assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY, "{b}");
    assert_eq!(b["code"], "certificate_not_accepted");
    assert_eq!(b["reason"], "wrong_issuer");
}

/// R-1: a SAN for another host (`alice!other.example`) names no identity of this instance.
#[tokio::test]
async fn sigstore_cert_wrong_subject_domain_refused() {
    assert_eq!(
        check_certificate(ISSUER, &pem("wrong_subject_domain"), &cfg("roots")),
        Err(ResolveError::NoIdentityInSan)
    );
    let tr = TempRegistry::new();
    let (st, _, b) = post(
        &without_index(&tr, Some(cfg("roots"))),
        body(&pem("wrong_subject_domain")),
    )
    .await;
    assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY, "{b}");
    assert_eq!(b["reason"], "no_identity_in_san");
}

/// R-1: a leaf without the code-signing EKU is not a Sigstore signing certificate.
#[tokio::test]
async fn sigstore_cert_without_code_signing_eku_refused() {
    assert_eq!(
        parse_leaf(&pem("no_code_signing")).unwrap_err(),
        ResolveError::NotCodeSigning
    );
    // A CA certificate is not a signing leaf either.
    assert_eq!(
        parse_leaf(&pem("intermediate")).unwrap_err(),
        ResolveError::NotCodeSigning
    );
    let tr = TempRegistry::new();
    let (st, _, b) = post(
        &without_index(&tr, Some(cfg("roots"))),
        body(&pem("no_code_signing")),
    )
    .await;
    assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY, "{b}");
    assert_eq!(b["reason"], "not_code_signing");
}

/// R-1: a path through an intermediate that is not a CA is refused.
#[tokio::test]
async fn sigstore_cert_with_non_ca_intermediate_refused() {
    let leaf = parse_leaf(&pem("non_ca")).expect("a signing leaf");
    assert_eq!(
        verify_chain(&leaf, &roots("roots_non_ca"), leaf.not_before, 4),
        Err(ResolveError::UntrustedChain)
    );
    assert_eq!(
        check_certificate(ISSUER, &pem("non_ca"), &cfg("roots_non_ca")),
        Err(ResolveError::UntrustedChain)
    );
}

/// R-1: a Fulcio leaf lives minutes; it is judged at its issue time, so one long expired still
/// resolves.
#[tokio::test]
async fn sigstore_cert_expired_now_but_valid_at_issue_is_accepted() {
    let claim = check_certificate(ISSUER, &pem("alice"), &cfg("roots")).expect("accepted");
    assert_eq!(claim.user_id, uid("alice"));
    assert!(claim.not_after < now(), "the fixture leaf is expired now");
}

/// R-1: an unknown user_id answers 404 `identity_not_found`, with the commit and `no-store`.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn sigstore_cert_unknown_user_is_404() {
    let e = env().await;
    e.register("alice").await;
    let (st, h, b) = post(&e.app, body(&pem("nobody"))).await;
    assert_eq!(st, StatusCode::NOT_FOUND, "{b}");
    assert_eq!(b["code"], "identity_not_found");
    assert_eq!(b["registry_commit"], e.reg().head().to_string().as_str());
    assert_eq!(h[header::CACHE_CONTROL], "no-store");
}

/// R-1: a disabled identity answers 200 with `status: disabled`: a verifier sees its end.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn sigstore_cert_of_disabled_identity_reports_disabled() {
    let e = env().await;
    e.register("carol").await;
    e.disable("carol").await;
    let (st, _, b) = post(&e.app, body(&pem("carol"))).await;
    assert_eq!(st, StatusCode::OK, "{b}");
    assert_eq!(b["user_id"], "carol");
    assert_eq!(b["status"], "disabled");
}

/// Without `SIGILLR_SIGSTORE_ROOTS` the route answers 501 `sigstore_not_configured`, REST and
/// gRPC (`Unimplemented`).
#[tokio::test]
async fn sigstore_resolver_not_configured_is_501() {
    let tr = TempRegistry::new();
    let app = without_index(&tr, None);
    let (st, h, b) = post(&app, body(&pem("alice"))).await;
    assert_eq!(st, StatusCode::NOT_IMPLEMENTED, "{b}");
    assert_eq!(b["code"], "sigstore_not_configured");
    assert_eq!(h[header::CACHE_CONTROL], "no-store");
    let err = LookupClient::new(app)
        .resolve_sigstore(pb::ResolveSigstoreRequest {
            certificate: pem("alice"),
        })
        .await
        .expect_err("not configured");
    assert_eq!(err.code(), tonic::Code::Unimplemented);
    assert_eq!(
        err.metadata()
            .get(sigillr_api::grpc::CODE_METADATA)
            .and_then(|v| v.to_str().ok()),
        Some("sigstore_not_configured")
    );
}

/// Not JSON, no `certificate`, or two PEM blocks: 400 `invalid_request`; a body or a certificate
/// over the cap: 413 `request_too_large`.
#[tokio::test]
async fn sigstore_resolve_malformed_and_oversized_bodies() {
    let tr = TempRegistry::new();
    let app = without_index(&tr, Some(cfg("roots")));
    let two = format!("{}{}", pem("alice"), pem("intermediate"));
    for (what, b) in [
        ("not JSON", "certificate".to_owned()),
        (
            "no certificate",
            json!({ "cert": pem("alice") }).to_string(),
        ),
        ("two PEM blocks", body(&two)),
        ("not PEM", body("MIIB")),
    ] {
        let (st, h, v) = post(&app, b).await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{what}: {v}");
        assert_eq!(v["code"], "invalid_request", "{what}");
        assert_eq!(
            h[header::CONTENT_TYPE],
            "application/problem+json",
            "{what}"
        );
    }
    // The body is read with its own limit, the certificate's cap plus 1024.
    let (st, _, v) = post(&app, body(&"A".repeat(16384 + 2048))).await;
    assert_eq!(st, StatusCode::PAYLOAD_TOO_LARGE, "{v}");
    assert_eq!(v["code"], "request_too_large");
    // A certificate over the cap inside a body under the limit.
    let small = Arc::new(SigstoreCfg {
        roots: roots("roots"),
        max_cert_bytes: 256,
        max_chain_depth: 4,
    });
    let (st, _, v) = post(&without_index(&tr, Some(small)), body(&pem("alice"))).await;
    assert_eq!(st, StatusCode::PAYLOAD_TOO_LARGE, "{v}");
    assert_eq!(v["code"], "request_too_large");
}

/// Each answer moves `sigillr.sigstore.resolve` once with its outcome: here one `ok` (REST) and
/// one `untrusted_chain` (gRPC, `InvalidArgument`).
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn sigstore_resolve_counts_outcomes() {
    use opentelemetry::metrics::MeterProvider as _;
    use opentelemetry_sdk::metrics::data::{AggregatedMetrics, MetricData};
    let exporter = opentelemetry_sdk::metrics::InMemoryMetricExporter::default();
    let provider = opentelemetry_sdk::metrics::SdkMeterProvider::builder()
        .with_reader(
            opentelemetry_sdk::metrics::PeriodicReader::builder(exporter.clone())
                .with_interval(Duration::from_secs(3600))
                .build(),
        )
        .build();
    let e = env_with(Metrics::new(&provider.meter("sigillr"))).await;
    e.register("alice").await;
    let (st, _, b) = post(&e.app, body(&pem("alice"))).await;
    assert_eq!(st, StatusCode::OK, "{b}");
    let err = LookupClient::new(e.app.clone())
        .resolve_sigstore(pb::ResolveSigstoreRequest {
            certificate: pem("untrusted"),
        })
        .await
        .expect_err("untrusted");
    assert_eq!(err.code(), tonic::Code::InvalidArgument);

    provider.force_flush().expect("flush");
    let rm = exporter
        .get_finished_metrics()
        .expect("metrics")
        .pop()
        .expect("one export");
    let mut counts = std::collections::BTreeMap::new();
    for m in rm.scope_metrics().flat_map(|s| s.metrics()) {
        if m.name() != SIGSTORE_RESOLVE {
            continue;
        }
        let AggregatedMetrics::U64(MetricData::Sum(sum)) = m.data() else {
            panic!("{SIGSTORE_RESOLVE} is not a u64 sum");
        };
        for p in sum.data_points() {
            let outcome = p
                .attributes()
                .find(|kv| kv.key.as_str() == "outcome")
                .map(|kv| kv.value.as_str().into_owned())
                .expect("outcome");
            counts.insert(outcome, p.value());
        }
    }
    assert_eq!(counts.get("ok"), Some(&1), "{counts:?}");
    assert_eq!(counts.get("untrusted_chain"), Some(&1), "{counts:?}");
    let others: u64 = counts
        .iter()
        .filter(|(k, _)| !matches!(k.as_str(), "ok" | "untrusted_chain"))
        .map(|(_, v)| v)
        .sum();
    assert_eq!(others, 0, "every other outcome stays at zero: {counts:?}");
}

/// The fixture chain verifies through `verify_chain` at the leaf's issue time, and not with a
/// depth limit below its length.
#[tokio::test]
async fn fulcio_chain_fixture_verifies() {
    let leaf = parse_leaf(&pem("alice")).expect("a signing leaf");
    assert_eq!(leaf.oidc_issuer, ISSUER);
    assert_eq!(leaf.usernames, vec!["alice!sigillr.test".to_owned()]);
    let r = roots("roots");
    assert_eq!(verify_chain(&leaf, &r, leaf.not_before, 2), Ok(()));
    assert_eq!(
        verify_chain(&leaf, &r, leaf.not_before, 1),
        Err(ResolveError::UntrustedChain)
    );
}

/// The certificate and chain captured from the local Sigstore stack (`make sigstore-test` with
/// `SIGILLR_SIGSTORE_CAPTURE` set, then copied to `fixtures/sigstore/real/`): `parse_leaf` reads
/// its SAN, issuer and EKU, and its chain verifies against the captured roots at its `notBefore`.
/// Skips, saying so, until the captured files are committed.
#[tokio::test]
async fn fixture_matches_real_fulcio_certificate() {
    let real = fulcio_fixture::dir().join("real");
    if !real.join("leaf.pem").exists() {
        eprintln!(
            "skipped: no certificate captured from the local Sigstore stack in \
             fixtures/sigstore/real/ (run make sigstore-test with SIGILLR_SIGSTORE_CAPTURE set)"
        );
        return;
    }
    let leaf_pem = std::fs::read_to_string(real.join("leaf.pem")).expect("real/leaf.pem");
    let leaf = parse_leaf(&leaf_pem).expect("a real Fulcio leaf parses as a signing leaf");
    assert!(
        leaf.oidc_issuer.starts_with("https://"),
        "issuer: {}",
        leaf.oidc_issuer
    );
    assert_eq!(leaf.usernames.len(), 1, "{:?}", leaf.usernames);
    assert!(
        leaf.usernames[0].ends_with("!sigillr.localhost"),
        "{:?}",
        leaf.usernames
    );
    let r =
        sigillr_api::sigstore::TrustRoots::load(&real.join("chain.pem")).expect("real/chain.pem");
    assert_eq!(verify_chain(&leaf, &r, leaf.not_before, 4), Ok(()));
}

// ---- DEF-049: provisional and parked identities resolve ----

/// A lookup source with no identity in the index: the parked tombstone it answers, if any, and
/// the head commit of the temporary registry.
struct NotIndexed {
    parked: Option<sigillr_index::ParkedIdentityAnswer>,
    head: CommitId,
}

#[tonic::async_trait]
impl LookupSource for NotIndexed {
    async fn fresh(&self) -> Result<(), Problem> {
        Ok(())
    }
    async fn key_by_any(
        &self,
        _: &[Fingerprint],
    ) -> Result<(Option<(KeyAnswer, KeyMatch)>, CommitId), Problem> {
        Ok((None, self.head))
    }
    async fn identity(&self, _: &UserId) -> Result<(Option<IdentityAnswer>, CommitId), Problem> {
        Ok((None, self.head))
    }
    fn mirror(&self) -> Option<sigillr_api::answer::MirrorFreshness> {
        None
    }
    async fn memberships_of(
        &self,
        _: &UserId,
    ) -> Result<(Vec<sigillr_index::MemberRef>, CommitId), Problem> {
        Ok((Vec::new(), self.head))
    }
    async fn parked_key(
        &self,
        _: &Fingerprint,
    ) -> Result<(Option<sigillr_index::ParkedKeyAnswer>, CommitId), Problem> {
        Ok((None, self.head))
    }
    async fn parked_identity(
        &self,
        _: &UserId,
    ) -> Result<(Option<sigillr_index::ParkedIdentityAnswer>, CommitId), Problem> {
        Ok((self.parked.clone(), self.head))
    }
    async fn membership_spans(
        &self,
        _: &UserId,
        _: &UserId,
    ) -> Result<Option<sigillr_index::MembershipSpans>, Problem> {
        Ok(None)
    }
}

/// A provisional store holding one registration, for `user_id`.
struct Holding(UserId);

#[tonic::async_trait]
impl sigillr_api::ProvisionalSource for Holding {
    async fn by_fingerprint(
        &self,
        _: &Fingerprint,
    ) -> Result<Option<sigillr_api::ProvisionalHit>, ()> {
        Ok(None)
    }
    async fn by_user_id(&self, id: &UserId) -> Result<Option<sigillr_api::ProvisionalHit>, ()> {
        if *id != self.0 {
            return Ok(None);
        }
        let key = new_key(Alg::P256, now());
        Ok(Some(sigillr_api::ProvisionalHit {
            user_id: id.clone(),
            kind: Kind::Person,
            key: sigillr_model::KeyRecord {
                fingerprint: key.fingerprint,
                key_type: key.key_type,
                usage: key.usage,
                algorithm: key.algorithm,
                public_key: key.public_key,
                not_before: key.not_before,
                not_after: key.not_after,
                issuer: key.issuer,
                status: sigillr_model::KeyStatus::Active,
                bound: sigillr_model::Bound {
                    at: now(),
                    op: sigillr_model::OpSeq::FIRST,
                },
                binding_until: None,
                revoked: None,
                subkeys: Vec::new(),
            },
            expires_at: now() + time::Duration::days(7),
        }))
    }
}

/// The router over `source` and the temporary registry, resolving against the fixture roots.
fn not_indexed(
    tr: &TempRegistry,
    source: NotIndexed,
    provisional: Option<Arc<dyn sigillr_api::ProvisionalSource>>,
) -> Router {
    let reg = tr.registry();
    let mut state = ApiState::new(
        Arc::new(source),
        reg.reader().clone(),
        Arc::new(sigillr_api::health::AlwaysReady),
    )
    .with_sigstore(cfg("roots"));
    if let Some(p) = provisional {
        state = state.with_provisional(p);
    }
    router(state)
}

/// DEF-049 R-1: a certificate naming a provisional registration (held, not yet published)
/// resolves to it with `status: provisional`; with nothing held it is still 404.
#[tokio::test]
async fn sigstore_cert_of_provisional_identity_resolves() {
    let tr = TempRegistry::new();
    let head = tr.registry().head();
    let app = not_indexed(
        &tr,
        NotIndexed { parked: None, head },
        Some(Arc::new(Holding(uid("nobody")))),
    );
    let (st, _, b) = post(&app, body(&pem("nobody"))).await;
    assert_eq!(st, StatusCode::OK, "{b}");
    assert_eq!(b["user_id"], "nobody");
    assert_eq!(b["status"], "provisional");
    assert_eq!(b["issuer"], ISSUER);

    // The fault, once: nothing held answers 404 as before.
    let app = not_indexed(&tr, NotIndexed { parked: None, head }, None);
    let (st, _, b) = post(&app, body(&pem("nobody"))).await;
    assert_eq!(st, StatusCode::NOT_FOUND, "{b}");
    assert_eq!(b["code"], "identity_not_found");
}

/// DEF-049 R-2: a certificate naming a parked identity resolves to it with `status: parked`.
#[tokio::test]
async fn sigstore_cert_of_parked_identity_resolves() {
    let tr = TempRegistry::new();
    let head = tr.registry().head();
    let parked = sigillr_index::ParkedIdentityAnswer {
        record: sigillr_model::ParkedRecord {
            user_id: uid("nobody"),
            kind: Kind::Person,
            proofing: sigillr_model::Proofing::SelfAsserted,
            parked_at: now(),
            no_valid_key_since: now(),
            parked_from: head,
            last_op: sigillr_model::OpSeq::FIRST,
            keys: Vec::new(),
        },
        pending_recovery: None,
        commit: head,
    };
    let app = not_indexed(
        &tr,
        NotIndexed {
            parked: Some(parked),
            head,
        },
        None,
    );
    let (st, _, b) = post(&app, body(&pem("nobody"))).await;
    assert_eq!(st, StatusCode::OK, "{b}");
    assert_eq!(b["user_id"], "nobody");
    assert_eq!(b["status"], "parked");
}
