//! The public host's pages for people (FTR-019) over a real registry and index: the home, the
//! identity and key pages, the not-found, refused and unavailable pages, their cache headers and
//! their logs. Needs PostgreSQL, as `make test-pg` does.

use std::io::Write;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Router;
use axum::body::{Body, to_bytes};
use http::{HeaderMap, Request, StatusCode};
use secrecy::SecretString;
use serde_json::Value;
use sigillr_api::ApiState;
use sigillr_index::{Index, IndexConfig};
use sigillr_model::{
    Bound, By, Fingerprint, Issuer, KeyRecord, KeyStatus, KeyType, KeyUsage, Kind, Mapping, OpKind,
    Pseudonym, UserId,
};
use sigillr_store::{NewKey, Register, Registry};
use sigillr_testkit::TempRegistry;
use sigillr_testkit::keys::{Alg, new_key};
use sigillr_testkit::pg::TestDb;
use sigillr_web::{Origins, PublicState, public_page_routes};
use time::OffsetDateTime;
use tower::ServiceExt;

const CERT_ORIGIN: &str = "https://cert.sigillr.test";
const MAX_AGE: u64 = 60;

/// A registry, a database and an index at the registry's head; the public pages and the lookup
/// API on the same state.
struct Env {
    tr: TempRegistry,
    db: TestDb,
    ix: Index,
    pages: Router,
    api: Router,
}

impl Env {
    async fn new() -> Env {
        let tr = TempRegistry::new();
        let db = TestDb::new();
        let ix = Index::connect(IndexConfig::new(SecretString::from(db.url()), db.tls()))
            .await
            .expect("connect");
        let reader = tr.registry().reader().clone();
        ix.ensure(&reader, tr.registry().head())
            .await
            .expect("ensure");
        let state = ApiState::new(
            Arc::new(sigillr_api::IndexSource::new(
                ix.clone(),
                reader.clone(),
                Duration::from_secs(2),
            )),
            reader,
            Arc::new(sigillr_api::health::AlwaysReady),
        )
        .with_cache_max_age(Duration::from_secs(MAX_AGE));
        let pages = public_page_routes(PublicState {
            operator: Default::default(),
            keeps: Default::default(),
            clock: std::sync::Arc::new(sigillr_model::SystemClock),
            api: state.clone(),
            origins: Origins {
                public: sigillr_testkit::TEST_ORIGIN.to_owned(),
                cert: CERT_ORIGIN.to_owned(),
            },
        });
        Env {
            pages,
            api: sigillr_api::router(state),
            tr,
            db,
            ix,
        }
    }

    fn reg(&self) -> &Registry {
        self.tr.registry()
    }

    /// Registers `id` with `key` and applies the commit.
    async fn register(&self, id: &str, key: NewKey) -> Fingerprint {
        let fp = key.fingerprint;
        let c = self
            .reg()
            .register(
                Register {
                    user_id: uid(id),
                    kind: Kind::Person,
                    pseudonym: Some(Pseudonym::from_registry("Alice").expect("pseudonym")),
                    tags: Vec::new(),
                    key,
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
        fp
    }

    /// Binds `rec` (made from the bind's op sequence and time) to `id` and applies the commit.
    async fn bind(&self, id: &str, fp: Fingerprint, rec: impl FnOnce(Bound) -> KeyRecord) {
        let t = now();
        let c = self
            .reg()
            .commit(&uid(id), t, move |ed| {
                let seq = ed.push_op(OpKind::BIND, By::User, Some(fp), Mapping::new())?;
                ed.put_key(rec(Bound { at: t, op: seq }))
            })
            .expect("bind");
        self.ix
            .apply(self.reg().reader(), c.commit)
            .await
            .expect("apply");
    }

    /// Binds a second X.509 key to `id`.
    async fn bind_x509(&self, id: &str) -> Fingerprint {
        let key = new_key(Alg::P256, now());
        let fp = key.fingerprint;
        self.bind(id, fp, move |bound| KeyRecord {
            fingerprint: key.fingerprint,
            key_type: key.key_type,
            usage: key.usage,
            algorithm: key.algorithm,
            public_key: key.public_key,
            not_before: key.not_before,
            not_after: key.not_after,
            issuer: key.issuer,
            status: KeyStatus::Active,
            bound,
            binding_until: None,
            revoked: None,
            subkeys: key.subkeys,
        })
        .await;
        fp
    }

    /// Binds an SSH signing key to `id` (the index does not parse key bytes: any blob will do).
    async fn bind_ssh(&self, id: &str) -> Fingerprint {
        let blob = b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20public-pages-ssh-key-blob-32byte";
        let fp = Fingerprint::of_ssh_blob(blob);
        self.bind(id, fp, move |bound| KeyRecord {
            fingerprint: fp,
            key_type: KeyType::Ssh,
            usage: KeyUsage::Signing,
            algorithm: "ssh-ed25519".into(),
            public_key: format!("ssh-ed25519 {}", base64(blob, true)),
            not_before: bound.at,
            not_after: None,
            issuer: Issuer::SelfSigned,
            status: KeyStatus::Active,
            bound,
            binding_until: None,
            revoked: None,
            subkeys: Vec::new(),
        })
        .await;
        fp
    }

    /// Revokes `fp` of `id` by its owner and applies the commit.
    async fn revoke(&self, id: &str, fp: &Fingerprint) {
        let c = self
            .reg()
            .revoke_key(&uid(id), fp, By::User, "user", None, now())
            .expect("revoke");
        self.ix
            .apply(self.reg().reader(), c.commit)
            .await
            .expect("apply");
    }

    fn head(&self) -> String {
        self.reg().reader().head().expect("head").to_string()
    }
}

/// Now, in whole seconds (as records store it).
fn now() -> OffsetDateTime {
    OffsetDateTime::now_utc()
        .replace_nanosecond(0)
        .expect("whole seconds")
}

fn uid(s: &str) -> UserId {
    UserId::from_registry(s).expect("a user_id")
}

/// Standard base64, with or without `=` padding.
fn base64(bytes: &[u8], pad: bool) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for i in 0..=chunk.len() {
            out.push(char::from(A[((n >> (18 - 6 * i)) & 63) as usize]));
        }
        if pad {
            for _ in chunk.len()..3 {
                out.push('=');
            }
        }
    }
    out
}

/// The status, headers and body of `GET uri`.
async fn get(app: &Router, uri: &str) -> (StatusCode, HeaderMap, String) {
    let r = app
        .clone()
        .oneshot(Request::get(uri).body(Body::empty()).expect("request"))
        .await
        .expect("response");
    let status = r.status();
    let headers = r.headers().clone();
    let body = to_bytes(r.into_body(), 1 << 20).await.expect("body");
    (
        status,
        headers,
        String::from_utf8(body.to_vec()).expect("utf-8"),
    )
}

fn hdr<'a>(h: &'a HeaderMap, name: &str) -> &'a str {
    h.get(name)
        .unwrap_or_else(|| panic!("header {name}"))
        .to_str()
        .expect("ascii header")
}

fn is_html(h: &HeaderMap) -> bool {
    hdr(h, "content-type").starts_with("text/html")
}

/// The date part of an RFC 3339 time.
fn day_of(v: &Value) -> &str {
    &v.as_str().expect("a time")[..10]
}

/// R-1: the home names Sigillr, has the lookup box and the three links, and no script.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn home_page_has_lookup_box_and_three_links() {
    let e = Env::new().await;
    let (st, h, html) = get(&e.pages, "/").await;
    assert_eq!(st, StatusCode::OK);
    assert!(is_html(&h));
    assert_eq!(hdr(&h, "cache-control"), "public, max-age=3600");
    assert!(html.contains("<h1"), "{html}");
    assert!(
        html.contains(r#"<form method="get" action="/lookup""#),
        "{html}"
    );
    assert!(html.contains(r#"name="q""#), "{html}");
    assert!(
        html.contains(&format!(r#"href="{CERT_ORIGIN}/">Register"#)),
        "{html}"
    );
    assert!(
        html.contains(r#"href="https://sigillr.startr.trade">Guide"#),
        "{html}"
    );
    assert!(html.contains(r#"href="/docs">API reference"#), "{html}");
    assert!(
        html.contains("/assets/sigillr-lockup-compact.svg"),
        "{html}"
    );
    // the theme script of the layout is the one script (FTR-027)
    assert_eq!(html.matches("<script").count(), 1, "{html}");
    assert!(html.contains(r#"<script src="/assets/theme.js"></script>"#));

    // the stylesheet is served on the public host, cached for an hour
    let (st, h, _) = get(&e.pages, "/assets/app.css").await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(hdr(&h, "content-type"), "text/css; charset=utf-8");
    assert_eq!(hdr(&h, "cache-control"), "public, max-age=3600");
}

/// R-2 (and R-4's integration case): the identity page shows the JSON answer's facts, the
/// revoked key included.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn identity_page_shows_the_json_facts() {
    let e = Env::new().await;
    e.register("alice", new_key(Alg::P256, now())).await;
    let second = e.bind_x509("alice").await;
    e.revoke("alice", &second).await;

    let (st, h, html) = get(&e.pages, "/id/alice").await;
    assert_eq!(st, StatusCode::OK, "{html}");
    assert!(is_html(&h));
    let (st, _, json) = get(&e.api, "/v1/identities/alice").await;
    assert_eq!(st, StatusCode::OK);
    let json: Value = serde_json::from_str(&json).expect("json");

    assert!(html.contains(json["identity"]["pseudonym"].as_str().expect("pseudonym")));
    assert_eq!(json["identity"]["proofing"], "self-asserted");
    assert!(html.contains("Self-asserted"), "{html}");
    let keys = json["keys"].as_array().expect("keys");
    assert_eq!(keys.len(), 2);
    for k in keys {
        let fp = k["fingerprint"].as_str().expect("fingerprint");
        assert!(html.contains(fp), "{fp}: {html}");
        let word = match k["status"].as_str().expect("status") {
            "active" => "Active",
            "revoked" => "Revoked",
            other => panic!("status {other}"),
        };
        assert!(html.contains(&format!(">{word}</span>")), "{word}: {html}");
        assert!(html.contains(day_of(&k["not_before"])), "{html}");
        if !k["not_after"].is_null() {
            assert!(html.contains(day_of(&k["not_after"])), "{html}");
        }
        match &k["issuer"] {
            Value::String(s) if s == "self-signed" => assert!(html.contains("Self-signed")),
            other => assert!(html.contains(other["dn"].as_str().expect("dn"))),
        }
    }
    assert!(html.contains("Revoked "), "the revocation is shown: {html}");
    let commit = json["registry_commit"].as_str().expect("commit");
    assert!(html.contains(&commit[..12]), "{html}");
    assert!(html.contains(r#"href="/v1/identities/alice""#), "{html}");
}

/// FEAT-036 R-1: an identity in its disable window shows the deadline on its public page, as
/// the lookup answer carries it in `pending_disable`.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn public_page_shows_disable_deadline() {
    use sigillr_index::disable::{DISABLE_REQUESTED, DisableRequested};
    let e = Env::new().await;
    let fp = e.register("alice", new_key(Alg::P256, now())).await;
    let (_, _, html) = get(&e.pages, "/id/alice").await;
    assert!(!html.contains("It takes effect after"), "{html}");
    let t = now();
    let effective_at = t + time::Duration::hours(48);
    let c = e
        .reg()
        .commit(&uid("alice"), t, move |ed| {
            let mut r = ed.identity().cloned().expect("identity");
            r.status = sigillr_model::IdentityStatus::Disabling;
            let detail = DisableRequested {
                effective_at,
                notice: 2,
            };
            ed.push_op(DISABLE_REQUESTED, By::User, Some(fp), detail.to_detail())?;
            ed.put_identity(r)
        })
        .expect("request");
    e.ix.apply(e.reg().reader(), c.commit).await.expect("apply");

    let (st, _, json) = get(&e.api, "/v1/identities/alice").await;
    assert_eq!(st, StatusCode::OK);
    let json: Value = serde_json::from_str(&json).expect("json");
    let pending = &json["identity"]["pending_disable"];
    assert_eq!(json["identity"]["status"], "disabling");
    let at = |v: &Value| {
        OffsetDateTime::parse(
            v.as_str().expect("a time"),
            &time::format_description::well_known::Rfc3339,
        )
        .expect("rfc3339")
    };
    assert_eq!(at(&pending["effective_at"]), effective_at);
    assert_eq!(at(&pending["requested_at"]), t);

    let (st, _, html) = get(&e.pages, "/id/alice").await;
    assert_eq!(st, StatusCode::OK, "{html}");
    assert!(
        html.contains("This identity is being disabled. It takes effect after"),
        "{html}"
    );
    assert!(html.contains(&effective_at.year().to_string()), "{html}");
    assert!(html.contains("Being disabled"), "{html}");
}

/// R-3: the key page shows the key and links to the identity it is bound to, for an X.509
/// fingerprint and for OpenSSH's `SHA256:<base64>` form, percent-encoded as one segment.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn key_page_shows_the_bound_identity() {
    let e = Env::new().await;
    let fp = e.register("alice", new_key(Alg::P256, now())).await;
    let ssh = e.bind_ssh("alice").await;

    let (st, _, html) = get(&e.pages, &format!("/key/{fp}")).await;
    assert_eq!(st, StatusCode::OK, "{html}");
    assert!(html.contains(&fp.to_string()), "{html}");
    assert!(html.contains(r#"href="/id/alice""#), "{html}");
    assert!(html.contains("Self-asserted"), "{html}");
    assert!(html.contains(&format!(r#"href="/v1/keys/{fp}""#)), "{html}");

    let openssh = format!("SHA256:{}", base64(ssh.as_bytes(), true))
        .replace('/', "%2F")
        .replace('+', "%2B")
        .replace('=', "%3D");
    let (st, _, html) = get(&e.pages, &format!("/key/{openssh}")).await;
    assert_eq!(st, StatusCode::OK, "{openssh}: {html}");
    assert!(html.contains(&ssh.to_string()), "{html}");
    assert!(html.contains("ssh-ed25519"), "{html}");
    assert!(html.contains(r#"href="/id/alice""#), "{html}");

    // the box sends the OpenSSH form to that same page
    let raw = format!("SHA256:{}", base64(ssh.as_bytes(), true));
    let q: String = raw.bytes().map(|b| format!("%{b:02X}")).collect();
    let (st, h, _) = get(&e.pages, &format!("/lookup?q={q}")).await;
    assert_eq!(st, StatusCode::SEE_OTHER);
    assert_eq!(hdr(&h, "location"), format!("/key/{openssh}"));
}

/// R-5: not found, refused and unavailable lookups each get an HTML page that says so.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn not_found_and_refused_lookups_get_pages() {
    let e = Env::new().await;
    e.register("alice", new_key(Alg::P256, now())).await;
    let head = e.head();

    let (st, h, html) = get(&e.pages, "/id/nobody-here").await;
    assert_eq!(st, StatusCode::NOT_FOUND);
    assert!(is_html(&h));
    assert!(html.contains("Not found"), "{html}");
    assert!(html.contains("No identity is registered as"), "{html}");
    assert!(html.contains("nobody-here"), "{html}");
    assert!(html.contains(&head[..12]), "{html}");
    assert!(html.contains(r#"action="/lookup""#), "{html}");

    let (st, h, html) = get(&e.pages, &format!("/key/sha256:{}", "0".repeat(64))).await;
    assert_eq!(st, StatusCode::NOT_FOUND);
    assert!(is_html(&h));
    assert!(
        html.contains("No key with this fingerprint is registered"),
        "{html}"
    );
    assert!(html.contains(&head[..12]), "{html}");

    let (st, h, html) = get(&e.pages, "/id/a%20b").await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert!(is_html(&h));
    assert!(
        html.contains("That is not something the registry can hold"),
        "{html}"
    );
    assert!(html.contains("3 to 32"), "{html}");

    let (st, h, html) = get(&e.pages, "/key/zz").await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert!(is_html(&h));
    assert!(html.contains("sha256:&lt;64 hex&gt;"), "{html}");
    assert!(html.contains("SHA256:&lt;base64&gt;"), "{html}");

    // the index's tables gone: the registry cannot answer
    drop_live_schema(&e.db).await;
    let (st, h, html) = get(&e.pages, "/id/alice").await;
    assert_eq!(st, StatusCode::SERVICE_UNAVAILABLE);
    assert!(is_html(&h));
    assert_eq!(hdr(&h, "retry-after"), "5");
    assert!(html.contains("cannot answer right now"), "{html}");
    assert!(html.contains("index_unavailable"), "{html}");
}

async fn drop_live_schema(db: &TestDb) {
    db.client()
        .await
        .batch_execute("DROP SCHEMA IF EXISTS sigillr_index CASCADE")
        .await
        .expect("drop schema");
}

/// R-6: a page carries its JSON answer's cache lifetime and registry commit.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn pages_carry_the_lookup_cache_lifetime() {
    let e = Env::new().await;
    let fp = e.register("alice", new_key(Alg::P256, now())).await;

    for (page, json) in [
        ("/id/alice".to_owned(), "/v1/identities/alice".to_owned()),
        (format!("/key/{fp}"), format!("/v1/keys/{fp}")),
        (
            "/id/nobody-here".to_owned(),
            "/v1/identities/nobody-here".to_owned(),
        ),
    ] {
        let (pst, ph, _) = get(&e.pages, &page).await;
        let (jst, jh, _) = get(&e.api, &json).await;
        assert_eq!(pst, jst, "{page}");
        assert!(
            hdr(&ph, "cache-control").starts_with("public, max-age="),
            "{page}"
        );
        assert_eq!(
            hdr(&ph, "cache-control"),
            hdr(&jh, "cache-control"),
            "{page}"
        );
        assert_eq!(
            hdr(&ph, "sigillr-registry-commit"),
            hdr(&jh, "sigillr-registry-commit"),
            "{page}"
        );
    }

    let (st, h, _) = get(&e.pages, "/id/a%20b").await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert_eq!(hdr(&h, "cache-control"), "no-store");
    let (_, h, _) = get(&e.pages, "/lookup?q=alice").await;
    assert_eq!(hdr(&h, "cache-control"), "no-store");

    drop_live_schema(&e.db).await;
    let (st, h, _) = get(&e.pages, "/id/alice").await;
    assert_eq!(st, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(hdr(&h, "cache-control"), "no-store");
}

#[derive(Clone, Default)]
struct Captured(Arc<Mutex<Vec<u8>>>);

impl Write for Captured {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().expect("lock").extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// R-7: the pages' logs and spans carry route templates, never a user_id or fingerprint.
#[tokio::test(flavor = "current_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn lookup_pages_log_no_identifiers() {
    let e = Env::new().await;
    let fp = e.register("quokka-7", new_key(Alg::P256, now())).await;

    let out = Captured::default();
    let sink = out.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .with_writer(move || sink.clone())
        .finish();
    let guard = tracing::subscriber::set_default(subscriber);
    for path in [
        "/id/quokka-7".to_owned(),
        "/id/zyxwvut".to_owned(),
        format!("/key/{fp}"),
        format!("/key/{}", fp.hex()),
        "/key/sha256:deadbeef".to_owned(),
        "/lookup?q=quokka-7".to_owned(),
        format!("/lookup?q={}", fp.hex()),
    ] {
        get(&e.pages, &path).await;
    }
    drop(guard);

    let logs = String::from_utf8(out.0.lock().expect("lock").clone()).expect("utf-8");
    assert!(
        logs.contains("/id/{user_id}"),
        "the capture saw the requests:\n{logs}"
    );
    assert!(logs.contains("/key/{fingerprint}"), "{logs}");
    assert!(logs.contains("/lookup"), "{logs}");
    let lower = logs.to_lowercase();
    for secret in [
        fp.hex(),
        "quokka".to_owned(),
        "zyxwvut".to_owned(),
        "deadbeef".to_owned(),
    ] {
        assert!(!lower.contains(&secret), "the logs carry {secret}:\n{logs}");
    }
}

/// FEAT-039 R-3: a retired profile reads as retired on the identity page, with the day, in place
/// of the pseudonym; the identity's status is unchanged.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn public_page_shows_retired_profile() {
    let e = Env::new().await;
    let fp = e.register("alice", new_key(Alg::P256, now())).await;
    let t = now();
    let c = e
        .reg()
        .commit(&uid("alice"), t, move |ed| {
            let mut r = ed.identity().cloned().expect("identity");
            r.pseudonym = None;
            r.tags.clear();
            ed.put_identity(r)?;
            ed.push_op(
                sigillr_index::profile::RETIRE,
                By::User,
                Some(fp),
                Mapping::new(),
            )?;
            Ok(())
        })
        .expect("retire");
    e.ix.apply(e.reg().reader(), c.commit).await.expect("apply");

    let (st, _, html) = get(&e.pages, "/id/alice").await;
    assert_eq!(st, StatusCode::OK, "{html}");
    let day = t
        .format(time::macros::format_description!("[year]-[month]-[day]"))
        .expect("day");
    assert!(
        html.contains(&format!("This profile was retired on {day}.")),
        "{html}"
    );
    assert!(!html.contains(">Alice<"), "{html}");
    assert!(html.contains("<dd>Active</dd>"), "{html}");
}

#[tokio::test]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn getting_help_page_has_its_sections() {
    let e = Env::new().await;
    let (st, h, html) = get(&e.pages, "/help").await;
    assert_eq!(st, StatusCode::OK);
    assert!(is_html(&h));
    for heading in [
        "Common problems",
        "Ask a question",
        "Report a bug",
        "Report a security problem privately",
        "Report abuse",
    ] {
        assert!(
            html.contains(&format!(">{heading}</h2>")),
            "{heading}: {html}"
        );
    }
    for problem in [
        "no certificate prompt",
        "key or certificate is lost",
        "identity is parked",
        "sign-up is refused",
        "disable is pending",
    ] {
        assert!(html.contains(problem), "{problem}: {html}");
    }
    assert!(html.contains("https://github.com/startr-trade/sigillr/discussions"));
    assert!(html.contains("https://github.com/startr-trade/sigillr/security/advisories/new"));
    assert!(
        html.contains(&format!(r#"href="{CERT_ORIGIN}/report""#)),
        "{html}"
    );
    for secret in ["private key", "recovery code", "two-factor secret"] {
        assert!(html.contains(secret), "{secret}: {html}");
    }
    assert!(html.contains(r#"href="/help">Help"#), "the footer link");
    // no email address: no `mailto:` and no `@` followed by a dotted domain
    assert!(!html.contains("mailto:"), "{html}");
    for (i, _) in html.match_indices('@') {
        let after: String = html[i + 1..]
            .chars()
            .take_while(|c| !c.is_whitespace())
            .collect();
        assert!(!after.contains('.'), "an email-like text: @{after}");
    }
}
