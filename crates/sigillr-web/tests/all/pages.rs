//! The certificate host's pages over real account dependencies (FEAT-016 T7: sign-up, `/me`,
//! `/`). Requests go to `cert_host_routes` with the connection's `ConnInfo` attached, as the
//! listener does. Needs PostgreSQL, as `make test-pg` does.

use std::path::PathBuf;
use std::sync::Arc;

use axum::Router;
use axum::body::{Body, to_bytes};
use http::{Request, Response, StatusCode, header};
use rustls::pki_types::CertificateDer;
use rustls::pki_types::pem::PemObject;
use secrecy::SecretString;
use sigillr_account::{AccountConfig, AccountDeps, LoginCheck, NoCaChecks};
use sigillr_index::{Index, IndexConfig};
use sigillr_model::{FixedClock, MemoryAuditSink};
use sigillr_pki::{PresentedChain, TrustAnchors};
use sigillr_private::{PrivateConfig, PrivateStore};
use sigillr_store::Registry;
use sigillr_testkit::TempRegistry;
use sigillr_testkit::pg::TestDb;
use sigillr_web::{AppState, ConnInfo, CsrfKey, HostRole, Origins, cert_host_routes};
use time::macros::datetime;
use tower::ServiceExt;

/// The public origin the account page links to (FTR-019).
const PUBLIC_ORIGIN: &str = "https://sigillr.test";

struct Site {
    app: Router,
    registry: Arc<Registry>,
    /// The account dependencies (FTR-022: tests publish a provisional sign-up through them).
    account: Arc<AccountDeps>,
    /// The private store (FTR-027: grants for the dashboard).
    private: PrivateStore,
    clock: Arc<FixedClock>,
    _tr: TempRegistry,
    _db: TestDb,
}

fn chain(name: &str) -> Arc<PresentedChain> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join(format!("../sigillr/tests/all/fixtures/pki/{name}.cert.pem"));
    Arc::new(PresentedChain {
        leaf: CertificateDer::from_pem_file(path).expect("fixture"),
        intermediates: Vec::new(),
    })
}

impl Site {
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
        let clock = FixedClock::new(datetime!(2026-06-01 00:00 UTC));
        let account = AccountDeps {
            reader: registry.reader().clone(),
            registry: registry.clone(),
            index: index.clone(),
            private: private.clone(),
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
            domain_checker: None,
            reserved_user_ids: Vec::new(),
        };
        let account = Arc::new(account);
        let login = LoginCheck::new(
            index,
            Arc::new(TrustAnchors::empty()),
            Arc::new(NoCaChecks),
            clock.clone(),
        );
        let state = AppState {
            operator: Default::default(),
            keeps: Default::default(),
            login: Arc::new(login),
            account: account.clone(),
            csrf: Arc::new(CsrfKey::new([7; 32])),
            clock: clock.clone(),
            metrics: sigillr_telemetry::Metrics::noop(),
            limiter: sigillr_api::ratelimit::RateLimiter::unlimited(),
            origins: Origins {
                public: PUBLIC_ORIGIN.to_owned(),
                cert: "https://cert.sigillr.test".to_owned(),
            },
            directory_probation: std::time::Duration::ZERO,
        };
        Site {
            app: cert_host_routes(state),
            registry,
            account,
            private,
            clock: clock.clone(),
            _tr: tr,
            _db: db,
        }
    }

    async fn send(
        &self,
        cert: Option<&str>,
        req: http::request::Builder,
        body: Body,
    ) -> Response<Body> {
        let mut req = req.body(body).expect("request");
        req.extensions_mut().insert(ConnInfo {
            role: HostRole::Certificate,
            sni: None,
            chain: cert.map(chain),
        });
        self.app.clone().oneshot(req).await.expect("response")
    }

    /// FTR-022: a sign-up is held provisional in the private store; this publishes it at once
    /// (what a login a day later or a second key does), so the identity is bound and can log in.
    async fn publish(&self, user_id: &str) -> sigillr_account::provisional::Published {
        let user = sigillr_model::UserId::from_registry(user_id).expect("user id");
        let held = self
            .private
            .provisional()
            .by_user_id(&user)
            .await
            .expect("read")
            .expect("held provisional");
        sigillr_account::provisional::publish_with(
            &self.account,
            &held.row.fingerprint,
            false,
            || Ok(()),
        )
        .await
        .expect("published")
    }

    async fn get(&self, cert: Option<&str>, path: &str) -> Response<Body> {
        self.send(cert, Request::get(path), Body::empty()).await
    }

    async fn post_form(&self, cert: Option<&str>, path: &str, form: &str) -> Response<Body> {
        let req = Request::post(path)
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header("sec-fetch-site", "same-origin");
        self.send(cert, req, Body::from(form.to_owned())).await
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

fn location(res: &Response<Body>) -> &str {
    res.headers()[header::LOCATION].to_str().expect("location")
}

/// The CSRF token of the sign-up form page.
fn csrf_of(html: &str) -> String {
    let at = html.find("name=\"csrf\" value=\"").expect("csrf field") + 19;
    html[at..].split('"').next().expect("token").to_owned()
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn signup_form_registers_and_me_lists_the_key() {
    let site = Site::new().await;
    // an unbound certificate is sent to sign-up
    let res = site.get(Some("s1"), "/").await;
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
    assert_eq!(location(&res), "/signup");

    let res = site.get(Some("s1"), "/signup").await;
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(
        res.headers()[header::CONTENT_SECURITY_POLICY],
        "default-src 'self'; frame-ancestors 'none'"
    );
    let html = text(res).await;
    assert!(html.contains("sigillr-lockup-compact.svg"));
    let token = csrf_of(&html);

    let res = site
        .post_form(
            Some("s1"),
            "/signup",
            &format!(
                "user_id=alice-1&pseudonym=Alice&csrf={token}&{}",
                ack_form()
            ),
        )
        .await;
    assert_eq!(res.status(), StatusCode::SEE_OTHER, "{}", text(res).await);
    // sign-up lands on the second-factor page (FEAT-032)
    assert_eq!(location(&res), "/me/2fa");
    // FTR-022: the sign-up is held provisional until a later login or a second key publishes it
    site.publish("alice-1").await;
    let res = site.get(Some("s1"), "/me/2fa").await;
    assert_eq!(res.status(), StatusCode::OK);

    let res = site.get(Some("s1"), "/me").await;
    assert_eq!(res.status(), StatusCode::OK);
    let html = text(res).await;
    assert!(html.contains("alice-1"), "{html}");
    assert!(html.contains("Alice"));
    assert!(html.contains("self-signed"));
    assert!(html.contains(">active<"), "{html}");

    // now bound: home and sign-up both go to /me
    assert_eq!(location(&site.get(Some("s1"), "/").await), "/me");
    assert_eq!(location(&site.get(Some("s1"), "/signup").await), "/me");
}

/// The form fields acknowledging the current permanence notice (FEAT-037).
fn ack_form() -> String {
    use sigillr_account::notice::{CURRENT, sha256_hex};
    format!(
        "notice_ack=yes&notice_version={}&notice_sha256={}",
        CURRENT.version,
        sha256_hex(&CURRENT)
    )
}

/// A JSON sign-up body for `user_id` acknowledging the current permanence notice.
fn ack_json(user_id: &str) -> String {
    use sigillr_account::notice::{CURRENT, sha256_hex};
    serde_json::json!({
        "user_id": user_id,
        "notice_version": CURRENT.version,
        "notice_sha256": sha256_hex(&CURRENT),
    })
    .to_string()
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn signup_json_registers() {
    let site = Site::new().await;
    let req = Request::post("/signup").header(header::CONTENT_TYPE, "application/json");
    let res = site
        .send(Some("s2"), req, Body::from(ack_json("bob-2")))
        .await;
    assert_eq!(res.status(), StatusCode::CREATED);
    let v: serde_json::Value = serde_json::from_str(&text(res).await).expect("json");
    assert_eq!(v["user_id"], "bob-2");
    // FTR-022: held provisional; nothing is committed until it is published
    assert_eq!(v["status"], "provisional");
    let head = site.registry.head();
    let published = site.publish("bob-2").await;
    assert_ne!(site.registry.head(), head);
    assert_eq!(published.commit, site.registry.head());

    // the same user_id again, with another key
    let req = Request::post("/signup").header(header::CONTENT_TYPE, "application/json");
    let res = site
        .send(Some("s3"), req, Body::from(ack_json("bob-2")))
        .await;
    assert_eq!(res.status(), StatusCode::CONFLICT);
    assert!(text(res).await.contains("user_id_taken"));
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn signup_without_certificate_or_token_refused() {
    let site = Site::new().await;
    let head = site.registry.head();
    for path in ["/", "/signup", "/me"] {
        let res = site.get(None, path).await;
        assert_eq!(res.status(), StatusCode::FORBIDDEN, "{path}");
    }
    let res = site
        .post_form(None, "/signup", "user_id=carol-3&csrf=x")
        .await;
    assert_eq!(res.status(), StatusCode::FORBIDDEN);
    // a certificate, but no valid form token
    let res = site
        .post_form(Some("s4"), "/signup", "user_id=carol-3&csrf=x")
        .await;
    assert_eq!(res.status(), StatusCode::FORBIDDEN);
    assert!(text(res).await.contains("This form has expired"));
    // a cross-site post
    let req = Request::post("/signup")
        .header(header::CONTENT_TYPE, "application/json")
        .header("sec-fetch-site", "cross-site");
    let res = site
        .send(Some("s4"), req, Body::from(r#"{"user_id":"carol-3"}"#))
        .await;
    assert_eq!(res.status(), StatusCode::FORBIDDEN);
    assert_eq!(site.registry.head(), head);
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn signup_form_shows_name_refusal() {
    let site = Site::new().await;
    let token = csrf_of(&text(site.get(Some("s1"), "/signup").await).await);
    let res = site
        .post_form(
            Some("s1"),
            "/signup",
            &format!("user_id=ab&csrf={token}&{}", ack_form()),
        )
        .await;
    assert_eq!(res.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert!(text(res).await.contains("at least 3 characters"));
}

/// FTR-027 R-4: a refused sign-up marks the User ID field invalid and ties the error to it.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn signup_error_is_tied_to_the_field() {
    let site = Site::new().await;
    let token = csrf_of(&text(site.get(Some("s1"), "/signup").await).await);
    let res = site
        .post_form(
            Some("s1"),
            "/signup",
            &format!("user_id=someone%40example.org&csrf={token}&{}", ack_form()),
        )
        .await;
    assert_eq!(res.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let html = text(res).await;
    let at = html
        .find("<input id=\"user_id\"")
        .expect("the User ID field");
    let field = &html[at..at + html[at..].find('>').unwrap()];
    assert!(field.contains("aria-invalid=\"true\""), "{field}");
    let described = field
        .split("aria-describedby=\"")
        .nth(1)
        .and_then(|d| d.split('"').next())
        .expect("aria-describedby");
    assert!(
        described.split_whitespace().any(|d| d == "form-error"),
        "{described}"
    );
    let error = html.find("id=\"form-error\"").expect("the error");
    let tag = &html[html[..error].rfind('<').unwrap()..error + html[error..].find('>').unwrap()];
    assert!(tag.contains("role=\"alert\""), "{tag}");
}

/// FTR-027 R-8: the account page opens with the "At a glance" tiles, attention first, each with
/// the action that resolves it.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn account_dashboard_shows_tiles_with_actions() {
    let site = Site::new().await;
    let req = Request::post("/signup").header(header::CONTENT_TYPE, "application/json");
    let res = site
        .send(Some("s1"), req, Body::from(ack_json("erin-5")))
        .await;
    assert_eq!(res.status(), StatusCode::CREATED);
    // a month before the certificate ends (2036-01-01): due soon
    let now = datetime!(2035-12-01 00:00 UTC);
    site.clock.set(now);
    // FTR-022: published now, so its binding (capped at the certificate's end) is still running
    site.publish("erin-5").await;
    let user = sigillr_model::UserId::from_registry("erin-5").expect("user id");
    let login_key = text(site.get(Some("s1"), "/me").await).await;
    let full = login_key
        .split("data-copy=\"")
        .nth(1)
        .and_then(|r| r.split('"').next())
        .expect("the key's full fingerprint")
        .parse()
        .expect("fingerprint");
    site.private
        .grants()
        .create(
            sigillr_private::NewGrant {
                user_id: user,
                client_id: "rp-1".to_owned(),
                scopes: vec!["openid".to_owned()],
                login_key: full,
                expires_at: now + time::Duration::days(30),
                resource: None,
            },
            now,
        )
        .await
        .expect("grant");

    let res = site.get(Some("s1"), "/me").await;
    assert_eq!(res.status(), StatusCode::OK);
    let html = text(res).await;
    let glance = &html[html.find("id=\"glance\"").expect("At a glance")..];
    let glance = &glance[..glance.find("</section>").unwrap()];
    assert!(glance.contains(">At a glance</h2>"), "{glance}");
    let ids: Vec<&str> = glance
        .split("data-tile=\"")
        .skip(1)
        .filter_map(|t| t.split('"').next())
        .collect();
    assert_eq!(
        ids,
        ["two-factor", "certificate", "keys", "services"],
        "{glance}"
    );
    let tile = |id: &str| {
        let at = glance.find(&format!("data-tile=\"{id}\"")).unwrap();
        let t = &glance[at..];
        &t[..t.find("</li>").unwrap()]
    };
    assert!(tile("two-factor").contains("Needs action"), "{glance}");
    assert!(tile("two-factor").contains(r#"href="/me/2fa">Set up two-factor</a>"#));
    assert!(tile("certificate").contains("Due soon"), "{glance}");
    assert!(tile("certificate").contains("31 days left"), "{glance}");
    assert!(tile("certificate").contains(r#"action="/me/keys/tickets""#));
    assert!(tile("services").contains("1 service"), "{glance}");
    assert!(tile("services").contains(r#"href="/me/authorisations">Review them</a>"#));
}

/// FTR-019 R-8: the account page links to the identity's own public page.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn account_page_links_to_the_public_page() {
    let site = Site::new().await;
    let req = Request::post("/signup").header(header::CONTENT_TYPE, "application/json");
    let res = site
        .send(Some("s2"), req, Body::from(ack_json("carol-3")))
        .await;
    assert_eq!(res.status(), StatusCode::CREATED);
    site.publish("carol-3").await;

    let res = site.get(Some("s2"), "/me").await;
    assert_eq!(res.status(), StatusCode::OK);
    let html = text(res).await;
    assert!(
        html.contains(&format!(
            r#"href="{PUBLIC_ORIGIN}/id/carol-3">How others see you</a>"#
        )),
        "{html}"
    );
}

/// FTR-020 R-2: the account page says what the identity is for, a sentence for each next
/// step, every key's full fingerprint inside a `details`, the user_id once, and the account
/// navigation.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn account_page_explains_and_shows_full_fingerprint() {
    let site = Site::new().await;
    let req = Request::post("/signup").header(header::CONTENT_TYPE, "application/json");
    let res = site
        .send(Some("s2"), req, Body::from(ack_json("dave-4")))
        .await;
    assert_eq!(res.status(), StatusCode::CREATED);
    site.publish("dave-4").await;

    let res = site.get(Some("s2"), "/me").await;
    assert_eq!(res.status(), StatusCode::OK);
    let html = text(res).await;
    let main = &html[html.find("<main").unwrap()..html.find("</main>").unwrap()];
    // the user_id as text once: the h1 (the public page's address is a link target)
    assert_eq!(main.matches(">dave-4<").count(), 1, "{main}");
    assert!(!main.contains(">user_id<"), "{main}");
    assert!(main.contains(
        "This is your identity. Others use it to check that a key is yours. It holds no name or email address."
    ));
    // every key's full fingerprint, inside a details, with its copy button
    let mut keys = 0;
    for (i, _) in main.match_indices("<details") {
        let d = &main[i..i + main[i..].find("</details>").unwrap()];
        assert!(d.contains("Show the full fingerprint"), "{d}");
        let code = &d[d.find("select-all font-mono text-sm\">").unwrap() + 30..];
        let full = &code[..code.find('<').unwrap()];
        let hex = full
            .strip_prefix("sha256:")
            .unwrap_or_else(|| panic!("{full}"));
        assert_eq!(hex.len(), 64, "{full}");
        assert!(hex.bytes().all(|b| b.is_ascii_hexdigit()), "{full}");
        assert!(d.contains(&format!("data-copy=\"{full}\"")), "{d}");
        assert!(main.contains(&format!("sha256:{}…{}", &hex[..8], &hex[60..])));
        keys += 1;
    }
    assert_eq!(keys, 1, "{main}");
    // a sentence for each next step
    for (href, sentence) in [
        ("/me/2fa", "A one-time code from an authenticator app"),
        (
            "/me/passkeys",
            "A passkey can recover your identity instead of a code.",
        ),
        (
            "/me/signing-keys",
            "SSH keys that sign your commits and files",
        ),
    ] {
        assert!(main.contains(&format!("href=\"{href}\">")), "{href}");
        assert!(main.contains(sentence), "{sentence}");
    }
    // the account navigation in the header, and the copy script
    let header = &html[html.find("<header").unwrap()..html.find("</header>").unwrap()];
    assert!(header.contains("aria-label=\"Your account\""), "{header}");
    for href in ["/me", "/me/2fa", "/me/passkeys", "/me/signing-keys"] {
        assert!(header.contains(&format!("href=\"{href}\"")), "{href}");
    }
    assert!(html.contains("<script src=\"/assets/copy.js\" defer></script>"));
}
