//! FTR-030: an organisation's domain proof on the certificate host: the admin page section and
//! the JSON routes (R-6), and the warning tile while the re-checks fail (R-8). A fake checker
//! answers instead of the network. Needs PostgreSQL, as `make test-pg` does.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::body::{Body, to_bytes};
use http::{Request, Response, StatusCode, header};
use rustls::pki_types::CertificateDer;
use rustls::pki_types::pem::PemObject;
use secrecy::SecretString;
use sigillr_account::domain_proof::{CheckFault, DomainChecker, async_trait};
use sigillr_account::notice::CURRENT;
use sigillr_account::{AccountConfig, AccountDeps, LoginCheck, NoCaChecks};
use sigillr_index::{Index, IndexConfig};
use sigillr_model::{FixedClock, Kind, MemoryAuditSink, Pseudonym, UserId};
use sigillr_pki::{PresentedChain, TrustAnchors};
use sigillr_private::{PrivateConfig, PrivateStore};
use sigillr_store::{Register, Registry};
use sigillr_testkit::TempRegistry;
use sigillr_testkit::pg::TestDb;
use sigillr_web::{AppState, ConnInfo, CsrfKey, HostRole, Origins, cert_host_routes};
use time::macros::datetime;
use time::{Duration, OffsetDateTime};
use tower::ServiceExt;

const NOW: OffsetDateTime = datetime!(2026-06-01 00:00 UTC);

/// TXT strings by name; everything else is `NotFound`.
#[derive(Default)]
struct FakeChecker {
    txt: Mutex<HashMap<String, Vec<String>>>,
}

#[async_trait]
impl DomainChecker for FakeChecker {
    async fn txt(&self, name: &str) -> Result<Vec<String>, CheckFault> {
        self.txt
            .lock()
            .unwrap()
            .get(name)
            .cloned()
            .ok_or(CheckFault::NotFound)
    }
    async fn well_known(&self, _domain: &str) -> Result<Vec<u8>, CheckFault> {
        Err(CheckFault::NotFound)
    }
}

struct Site {
    app: Router,
    account: Arc<AccountDeps>,
    clock: Arc<FixedClock>,
    fake: Arc<FakeChecker>,
    _tr: TempRegistry,
    _db: TestDb,
}

fn chain(name: &str) -> PresentedChain {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join(format!("../sigillr/tests/all/fixtures/pki/{name}.cert.pem"));
    PresentedChain {
        leaf: CertificateDer::from_pem_file(path).expect("fixture"),
        intermediates: Vec::new(),
    }
}

fn uid(s: &str) -> UserId {
    UserId::from_registry(s).expect("user_id")
}

impl Site {
    /// `acme` (an organisation, logging in with `s1`), `alice` (its admin, `s2`), `bob` (a
    /// plain member, `s3`) and `carol` (a person outside it, `s4`).
    async fn new() -> Site {
        let mut tr = TempRegistry::new();
        tr.close();
        let registry = Arc::new(Registry::open(tr.config()).expect("open"));
        let db = TestDb::new();
        let index = Index::connect(IndexConfig::new(SecretString::from(db.url()), db.tls()))
            .await
            .expect("index");
        index
            .ensure(registry.reader(), registry.head())
            .await
            .expect("ensure");
        let private =
            PrivateStore::connect(PrivateConfig::new(SecretString::from(db.url()), db.tls()))
                .await
                .expect("private");
        private.migrate().await.expect("migrate");
        let clock = FixedClock::new(NOW);
        let login = LoginCheck::new(
            index.clone(),
            Arc::new(TrustAnchors::empty()),
            Arc::new(NoCaChecks),
            clock.clone(),
        );
        for (cert, id, kind) in [
            ("s1", "acme", Kind::Organisation),
            ("s2", "alice", Kind::Person),
            ("s3", "bob", Kind::Person),
            ("s4", "carol", Kind::Person),
        ] {
            let checked = login
                .certificate(Some(&chain(cert)), None)
                .await
                .expect("certificate");
            registry
                .register(
                    Register {
                        user_id: uid(id),
                        kind,
                        pseudonym: Some(Pseudonym::from_registry(id).expect("pseudonym")),
                        tags: Vec::new(),
                        key: sigillr_account::new_key(&checked.cert),
                        notice_version: Some(CURRENT.version),
                        binding_until: None,
                    },
                    NOW,
                )
                .expect("register");
        }
        registry
            .commit(&uid("acme"), NOW, |e| {
                let mut r = e.identity().expect("acme").clone();
                r.members = vec![uid("alice"), uid("bob")];
                r.admins = vec![uid("alice")];
                e.put_identity(r)
            })
            .expect("members");
        index
            .catch_up(registry.reader(), registry.head())
            .await
            .expect("index");
        let fake = Arc::new(FakeChecker::default());
        let account = Arc::new(AccountDeps {
            reader: registry.reader().clone(),
            registry: registry.clone(),
            index: index.clone(),
            private,
            clock: clock.clone(),
            audit: Arc::new(MemoryAuditSink::new()),
            metrics: sigillr_telemetry::Metrics::noop(),
            cfg: Arc::new(AccountConfig::default()),
            sealer: Arc::new(
                sigillr_pki::LocalSealer::from_base64(
                    "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=",
                )
                .unwrap(),
            ),
            slow_hash: Arc::new(tokio::sync::Semaphore::new(1)),
            ca_checks: None,
            domain_checker: Some(fake.clone()),
            reserved_user_ids: Vec::new(),
        });
        let state = AppState {
            operator: Default::default(),
            keeps: Default::default(),
            login: Arc::new(login),
            account: account.clone(),
            csrf: Arc::new(CsrfKey::new([7; 32])),
            clock: clock.clone(),
            metrics: sigillr_telemetry::Metrics::noop(),
            limiter: sigillr_api::ratelimit::RateLimiter::unlimited(),
            directory_probation: std::time::Duration::ZERO,
            origins: Origins {
                public: "https://sigillr.test".to_owned(),
                cert: "https://cert.sigillr.test".to_owned(),
            },
        };
        Site {
            app: cert_host_routes(state),
            account,
            clock,
            fake,
            _tr: tr,
            _db: db,
        }
    }

    async fn send(&self, cert: &str, req: http::request::Builder, body: Body) -> Response<Body> {
        let mut req = req.body(body).expect("request");
        req.extensions_mut().insert(ConnInfo {
            role: HostRole::Certificate,
            sni: None,
            chain: Some(Arc::new(chain(cert))),
        });
        self.app.clone().oneshot(req).await.expect("response")
    }

    async fn get(&self, cert: &str, path: &str) -> Response<Body> {
        self.send(cert, Request::get(path), Body::empty()).await
    }

    async fn form(&self, cert: &str, path: &str, form: &str) -> Response<Body> {
        let req = Request::post(path)
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header("sec-fetch-site", "same-origin");
        self.send(cert, req, Body::from(form.to_owned())).await
    }

    async fn json(
        &self,
        cert: &str,
        method: &str,
        path: &str,
        body: serde_json::Value,
    ) -> (StatusCode, serde_json::Value) {
        let req = Request::builder()
            .method(method)
            .uri(path)
            .header(header::CONTENT_TYPE, "application/json")
            .header("sec-fetch-site", "same-origin");
        let res = self.send(cert, req, Body::from(body.to_string())).await;
        let status = res.status();
        let bytes = to_bytes(res.into_body(), 1 << 20).await.expect("body");
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null),
        )
    }
}

async fn text(res: Response<Body>) -> String {
    String::from_utf8(
        to_bytes(res.into_body(), 1 << 20)
            .await
            .expect("body")
            .to_vec(),
    )
    .expect("utf-8")
}

/// The CSRF token of the form posting to `action`.
fn csrf_for(html: &str, action: &str) -> String {
    let form = html
        .find(&format!("action=\"{action}\""))
        .unwrap_or_else(|| panic!("a form posting to {action}: {html}"));
    let at = html[form..]
        .find("name=\"csrf\" value=\"")
        .expect("csrf field")
        + form
        + 19;
    html[at..].split('"').next().expect("token").to_owned()
}

/// R-6: the admin page starts a proof and then shows the challenge as two copyable lines.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn org_admin_page_starts_a_domain_proof() {
    let site = Site::new().await;
    let res = site.get("s2", "/o/acme/admin").await;
    assert_eq!(res.status(), StatusCode::OK);
    let html = text(res).await;
    assert!(html.contains("Verified domain"), "{html}");
    let token = csrf_for(&html, "/o/acme/admin/domain");
    let res = site
        .form(
            "s2",
            "/o/acme/admin/domain",
            &format!("csrf={token}&domain=Example.ORG"),
        )
        .await;
    assert_eq!(res.status(), StatusCode::SEE_OTHER, "{}", text(res).await);
    let html = text(site.get("s2", "/o/acme/admin").await).await;
    assert!(html.contains("_sigillr.example.org"), "{html}");
    assert!(html.contains("https://example.org/.well-known/sigillr-verify.txt"));
    assert!(html.contains("sigillr-verify="));
    assert!(html.contains("action=\"/o/acme/admin/domain/check\""));

    // Checking before anything is placed says so on the page.
    let token = csrf_for(&html, "/o/acme/admin/domain/check");
    let html = text(
        site.form("s2", "/o/acme/admin/domain/check", &format!("csrf={token}"))
            .await,
    )
    .await;
    assert!(html.contains("was not found"), "{html}");

    // A person's own account page has no such section.
    let html = text(site.get("s4", "/me").await).await;
    assert!(!html.contains("data-domain-proof"));
}

/// R-6: the JSON routes: a challenge, `409 not_proven` with the probe word, then verified once
/// the record is in place.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn domain_check_route_reports_not_proven() {
    let site = Site::new().await;
    let (status, c) = site
        .json(
            "s1",
            "PUT",
            "/v1/me/orgs/acme/domain",
            serde_json::json!({"domain": "example.org"}),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{c}");
    assert_eq!(c["dns_name"], "_sigillr.example.org");
    let (status, body) = site
        .json(
            "s1",
            "POST",
            "/v1/me/orgs/acme/domain/check",
            serde_json::json!({}),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["error"], "not_proven");
    assert_eq!(body["probe"], "absent");
    let (status, body) = site
        .json(
            "s1",
            "POST",
            "/v1/me/orgs/acme/domain/check",
            serde_json::json!({}),
        )
        .await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "{body}");

    site.fake.txt.lock().unwrap().insert(
        "_sigillr.example.org".into(),
        vec![c["dns_value"].as_str().expect("value").to_owned()],
    );
    site.clock.advance(Duration::seconds(61));
    let (status, body) = site
        .json(
            "s1",
            "POST",
            "/v1/me/orgs/acme/domain/check",
            serde_json::json!({}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["state"], "verified");
    let (status, body) = site
        .json(
            "s2",
            "GET",
            "/v1/me/orgs/acme/domain",
            serde_json::json!({}),
        )
        .await;
    assert_eq!(
        (status, &body["domain"]),
        (StatusCode::OK, &serde_json::json!("example.org"))
    );

    let (status, body) = site
        .json(
            "s1",
            "PUT",
            "/v1/me/orgs/acme/domain",
            serde_json::json!({"domain": "10.0.0.1"}),
        )
        .await;
    assert_eq!(
        (status, &body["error"]),
        (StatusCode::BAD_REQUEST, &serde_json::json!("bad_domain"))
    );
}

/// R-6: a member who is not an admin gets `403`; a person's own user_id is `404`.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn domain_routes_refuse_a_non_admin() {
    let site = Site::new().await;
    for cert in ["s3", "s4"] {
        let (status, body) = site
            .json(
                cert,
                "PUT",
                "/v1/me/orgs/acme/domain",
                serde_json::json!({"domain": "example.org"}),
            )
            .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{cert}: {body}");
        assert_eq!(body["error"], "not_admin");
        let (status, _) = site
            .json(
                cert,
                "GET",
                "/v1/me/orgs/acme/domain",
                serde_json::json!({}),
            )
            .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
    }
    let (status, body) = site
        .json(
            "s4",
            "PUT",
            "/v1/me/orgs/carol/domain",
            serde_json::json!({"domain": "example.org"}),
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    assert_eq!(body["error"], "not_an_organisation");
    assert!(
        site.account
            .private
            .domain_proofs()
            .get(&uid("acme"))
            .await
            .expect("read")
            .is_none()
    );
}

/// R-8: while the re-checks fail inside the grace window, the admins' account pages show a
/// warning tile naming the domain and the date the proof lapses.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn failing_domain_proof_shows_admin_tile() {
    let site = Site::new().await;
    let (_, c) = site
        .json(
            "s1",
            "PUT",
            "/v1/me/orgs/acme/domain",
            serde_json::json!({"domain": "example.org"}),
        )
        .await;
    site.fake.txt.lock().unwrap().insert(
        "_sigillr.example.org".into(),
        vec![c["dns_value"].as_str().expect("value").to_owned()],
    );
    let (status, body) = site
        .json(
            "s1",
            "POST",
            "/v1/me/orgs/acme/domain/check",
            serde_json::json!({}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let html = text(site.get("s2", "/me").await).await;
    assert!(
        !html.contains("data-tile=\"domain-proof\""),
        "no tile while checks pass"
    );

    // A re-check fails on 2026-06-02: the proof lapses 7 days later unless a check passes.
    site.fake.txt.lock().unwrap().clear();
    site.clock.set(NOW + Duration::days(1));
    sigillr_account::domain_proof::tick(&site.account)
        .await
        .expect("tick");
    for cert in ["s2", "s1"] {
        let html = text(site.get(cert, "/me").await).await;
        assert!(
            html.contains("data-tile=\"domain-proof\""),
            "{cert}: {html}"
        );
        assert!(html.contains("example.org"));
        assert!(
            html.contains("2026-06-09"),
            "{cert}: the lapse date: {html}"
        );
    }
    // A plain member and an outsider see no tile.
    for cert in ["s3", "s4"] {
        let html = text(site.get(cert, "/me").await).await;
        assert!(!html.contains("data-tile=\"domain-proof\""), "{cert}");
    }
    // The admin page names the failure too.
    let html = text(site.get("s2", "/o/acme/admin").await).await;
    assert!(html.contains("have failed since 2026-06-02"), "{html}");
}
