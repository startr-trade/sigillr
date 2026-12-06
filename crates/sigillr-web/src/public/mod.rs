//! The public host's pages for people (FTR-019): the home (`/`), the lookup box's target
//! (`/lookup`), an identity (`/id/{user_id}`) and a key (`/key/{fingerprint}`), and the same
//! embedded assets the certificate host serves (`/assets/{name}`).
//!
//! The lookup pages call the lookup API's own [`lookup_identity`] and [`lookup_key`], so a page
//! shows what its JSON answer says and carries that answer's cache lifetime and registry commit.
//! Nothing here logs what was looked up: the handlers log nothing, and the request span holds
//! the route template only.

pub(crate) mod charts;
pub(crate) mod directory;
pub(crate) mod map;
pub(crate) mod orgs;
pub(crate) mod view;

use askama::Template;
use axum::Router;
use axum::extract::rejection::{PathRejection, QueryRejection};
use axum::extract::{MatchedPath, Path, Query, Request, State};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::get;
use http::{HeaderMap, HeaderValue, StatusCode, header};
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};
use serde::Deserialize;
use sigillr_api::answer::Problem;
use sigillr_api::key_query::parse_key_query;
use sigillr_api::{ApiState, COMMIT_HEADER, lookup_identity, lookup_key};
use tower_http::trace::TraceLayer;

use crate::Origins;
use crate::pages::page;
use view::{IdentityFacts, KeyCard, MembershipBadge, ReadAt, commit_prefix, short_fingerprint};

/// The project's guide: the same for every instance.
pub const GUIDE_URL: &str = "https://sigillr.startr.trade";

/// The longest lookup text taken from the box, in bytes; the rest is cut.
const QUERY_LIMIT: usize = 200;

/// What the public pages share. Cheap to clone.
#[derive(Clone)]
pub struct PublicState {
    /// The lookup API's state: the pages answer through its lookups.
    pub api: ApiState,
    /// The two hosts' origins (the register link points at the certificate host).
    pub origins: Origins,
    /// What the operator says about themselves (FTR-037).
    pub operator: std::sync::Arc<crate::operator::OperatorInfo>,
    /// The retention figures the keeps page states (FTR-037).
    pub keeps: std::sync::Arc<crate::pages::keeps::KeepsInfo>,
    /// The clock, for the security.txt `Expires`.
    pub clock: std::sync::Arc<dyn sigillr_model::Clock>,
}

/// The public pages' routes, with the trace layer (route template only) and [`public_headers`].
pub fn public_page_routes(state: PublicState) -> Router {
    // FEAT-047: the directory's pages, behind the directory's rate limit (the icons are not).
    let directory_pages = Router::new()
        .route("/directory", get(directory::directory))
        .route("/directory/map", get(directory::map))
        .route("/go", get(directory::go))
        .route("/tags/{tag}", get(directory::tag))
        .route("/search", get(directory::search_page))
        // FTR-034: an organisation's page, its member search and its former members
        .route("/o/{org}", get(orgs::org))
        .route("/o/{org}/find", get(orgs::find))
        .route("/o/{org}/former", get(orgs::former_years))
        .route("/o/{org}/former/{year}", get(orgs::former_year))
        .route("/o/{org}/former/{year}/{month}", get(orgs::former_month))
        .layer(sigillr_api::ratelimit::layer(
            state.api.limiter.clone(),
            sigillr_api::ratelimit::Class::Directory,
        ));
    Router::new()
        .route("/", get(home))
        .route("/lookup", get(lookup))
        .route("/help", get(help))
        .route("/keeps", get(crate::pages::keeps::show_public))
        .route(
            "/.well-known/security.txt",
            get(crate::pages::security_txt::show_public),
        )
        .route("/id/{user_id}", get(identity))
        .route("/key/{fingerprint}", get(key))
        .route("/assets/{name}", get(asset))
        .merge(directory_pages)
        .layer(middleware::from_fn(public_headers))
        .layer(middleware::from_fn_with_state(
            std::sync::Arc::clone(&state.operator),
            crate::pages::with_operator,
        ))
        .layer(
            TraceLayer::new_for_http().make_span_with(|req: &Request<_>| {
                // the route template only: never the user_id or fingerprint asked about
                let route = req
                    .extensions()
                    .get::<MatchedPath>()
                    .map_or("unmatched", |m| m.as_str());
                tracing::info_span!("request", method = %req.method(), route)
            }),
        )
        .with_state(state)
}

/// The public pages' headers: the CSP, no referrer (a page's own address holds the identifier
/// looked up), no sniffing, and `no-store` unless the handler set a cache lifetime.
pub(crate) async fn public_headers(req: Request, next: Next) -> Response {
    let mut r = next.run(req).await;
    let h = r.headers_mut();
    h.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static("default-src 'self'; frame-ancestors 'none'"),
    );
    h.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    if !h.contains_key(header::CACHE_CONTROL) {
        h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    }
    r
}

/// The navigation every public page carries in the layout's header.
pub(crate) struct Nav {
    /// The certificate host's origin: where to register.
    pub(crate) cert: String,
    pub(crate) guide: &'static str,
}

impl Nav {
    fn of(s: &PublicState) -> Nav {
        Nav {
            cert: s.origins.cert.clone(),
            guide: GUIDE_URL,
        }
    }
}

#[derive(Template)]
#[template(path = "public/home.html")]
pub(crate) struct HomePage {
    pub(crate) nav: Nav,
}

#[derive(Template)]
#[template(path = "public/identity.html")]
pub(crate) struct IdentityPage {
    pub(crate) nav: Nav,
    pub(crate) identity: IdentityFacts,
    pub(crate) keys: Vec<KeyCard>,
    pub(crate) read: ReadAt,
    /// The organisations the identity is a member of (FEAT-046).
    pub(crate) memberships: Vec<MembershipBadge>,
    /// The memberships over time, as a chart and its table; none without a membership
    /// (FTR-034).
    pub(crate) timeline: Option<(String, charts::Table)>,
}

impl IdentityPage {
    /// The page with the person's membership timeline from `spans` at `now`.
    pub(crate) fn with_timeline(
        mut self,
        spans: &[sigillr_account::index::PersonSpan],
        now: time::OffsetDateTime,
    ) -> IdentityPage {
        if spans.is_empty() {
            return self;
        }
        let rows: Vec<charts::SpanRow> = spans
            .iter()
            .map(|p| charts::SpanRow {
                org: p.org_name.clone(),
                from: p.from,
                to: p.to,
                how: p
                    .how
                    .map(|h| orgs::how_text(h.as_str()).to_owned())
                    .unwrap_or_default(),
            })
            .collect();
        self.timeline = Some((
            charts::span_chart(&rows, now, 600),
            charts::spans_table(&rows),
        ));
        self
    }
}

#[derive(Template)]
#[template(path = "public/key.html")]
pub(crate) struct KeyPage {
    pub(crate) nav: Nav,
    pub(crate) short: String,
    pub(crate) key: KeyCard,
    pub(crate) identity: IdentityFacts,
    pub(crate) read: ReadAt,
    /// The organisations the key's identity is a member of (FEAT-046).
    pub(crate) memberships: Vec<MembershipBadge>,
}

#[derive(Template)]
#[template(path = "public/not_found.html")]
pub(crate) struct NotFoundPage {
    pub(crate) nav: Nav,
    /// The lookup was for a key (else an identity).
    pub(crate) for_key: bool,
    /// The user_id asked about (identity lookups only).
    pub(crate) q: String,
    /// The first 12 hex digits of the commit the index answered at.
    pub(crate) commit: Option<String>,
}

#[derive(Template)]
#[template(path = "public/refused.html")]
pub(crate) struct RefusedPage {
    pub(crate) nav: Nav,
    pub(crate) for_key: bool,
    pub(crate) detail: String,
}

#[derive(Template)]
#[template(path = "public/unavailable.html")]
pub(crate) struct UnavailablePage {
    pub(crate) nav: Nav,
    pub(crate) code: String,
}

/// `public, max-age=<n>`.
fn public_max_age(n: u32) -> HeaderValue {
    HeaderValue::from_str(&format!("public, max-age={n}"))
        .unwrap_or(HeaderValue::from_static("no-store"))
}

/// The JSON answer's headers on a page: its cache lifetime and the registry commit.
fn answer_headers(h: &mut HeaderMap, max_age: u32, commit: Option<&str>) {
    h.insert(header::CACHE_CONTROL, public_max_age(max_age));
    if let Some(v) = commit.and_then(|c| HeaderValue::from_str(c).ok()) {
        h.insert(COMMIT_HEADER, v);
    }
}

/// `GET /`.
async fn home(State(s): State<PublicState>) -> Response {
    let mut r = page(StatusCode::OK, &HomePage { nav: Nav::of(&s) });
    if r.status() == StatusCode::OK {
        r.headers_mut()
            .insert(header::CACHE_CONTROL, public_max_age(3600));
    }
    r
}

#[derive(Template)]
#[template(path = "public/help.html")]
struct HelpPage {
    nav: Nav,
}

/// `GET /help`: the Getting help page (DOC-009).
async fn help(State(s): State<PublicState>) -> Response {
    let mut r = page(StatusCode::OK, &HelpPage { nav: Nav::of(&s) });
    if r.status() == StatusCode::OK {
        r.headers_mut()
            .insert(header::CACHE_CONTROL, public_max_age(3600));
    }
    r
}

/// The box's one field.
#[derive(Deserialize)]
struct LookupQuery {
    #[serde(default)]
    q: String,
}

/// One path segment: everything but letters, digits, `-`, `.`, `_`, `~` and `:` is
/// percent-encoded, so the `/`, `+` and `=` of an OpenSSH `SHA256:` fingerprint survive.
const SEGMENT: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'.')
    .remove(b'_')
    .remove(b'~')
    .remove(b':');

/// Where the box sends `q`: trimmed and cut at [`QUERY_LIMIT`] bytes; a fingerprint the API
/// accepts goes to `/key/…`, anything else to `/id/…` lower-cased, nothing to `/`.
pub(crate) fn lookup_target(q: &str) -> String {
    let mut q = q.trim();
    if q.len() > QUERY_LIMIT {
        let mut end = QUERY_LIMIT;
        while !q.is_char_boundary(end) {
            end -= 1;
        }
        q = q[..end].trim_end();
    }
    if q.is_empty() {
        "/".to_owned()
    } else if parse_key_query(q).is_ok() {
        format!("/key/{}", utf8_percent_encode(q, SEGMENT))
    } else {
        format!("/id/{}", utf8_percent_encode(&q.to_lowercase(), SEGMENT))
    }
}

/// `GET /lookup?q=…`: `303` to the page for `q`, never stored.
async fn lookup(q: Result<Query<LookupQuery>, QueryRejection>) -> Response {
    let q = q.map(|Query(l)| l.q).unwrap_or_default();
    let mut r = Redirect::to(&lookup_target(&q)).into_response();
    r.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    r
}

/// `GET /id/{user_id}`.
async fn identity(
    State(s): State<PublicState>,
    id: Result<Path<String>, PathRejection>,
) -> Response {
    let Ok(Path(id)) = id else {
        return refused(&s, false, Problem::invalid_user_id().detail);
    };
    match lookup_identity(&s.api, &id).await {
        Ok((a, n)) => {
            let p = IdentityPage {
                nav: Nav::of(&s),
                identity: IdentityFacts::from_identity(&a.identity),
                keys: a.keys.iter().map(KeyCard::from_key).collect(),
                read: ReadAt::of_identity(&a),
                memberships: a
                    .memberships
                    .iter()
                    .map(MembershipBadge::from_membership)
                    .collect(),
                timeline: None,
            };
            // FTR-034: the membership timeline, from the index (a mirror has none)
            let spans = match (
                s.api.source.index(),
                sigillr_model::UserId::from_registry(&a.identity.user_id),
            ) {
                (Some(ix), Ok(uid)) => match ix.person_timeline(&uid).await {
                    Ok((spans, _)) => spans,
                    Err(e) => {
                        return problem(
                            &s,
                            false,
                            &id.to_lowercase(),
                            sigillr_api::fresh::index_problem(&e),
                        );
                    }
                },
                _ => Vec::new(),
            };
            let p = p.with_timeline(&spans, time::OffsetDateTime::now_utc());
            found(&p, n, &a.registry_commit)
        }
        Err(p) => problem(&s, false, &id.to_lowercase(), p),
    }
}

/// `GET /key/{fingerprint}`.
async fn key(State(s): State<PublicState>, fp: Result<Path<String>, PathRejection>) -> Response {
    let Ok(Path(fp)) = fp else {
        return refused(&s, true, Problem::invalid_fingerprint().detail);
    };
    match lookup_key(&s.api, &fp).await {
        Ok((a, n)) => {
            let p = KeyPage {
                nav: Nav::of(&s),
                short: short_fingerprint(&a.fingerprint),
                key: KeyCard::from_lookup(&a),
                identity: IdentityFacts::from_identity(&a.identity),
                read: ReadAt::of_key(&a),
                memberships: a
                    .memberships
                    .iter()
                    .map(MembershipBadge::from_membership)
                    .collect(),
            };
            found(&p, n, &a.registry_commit)
        }
        Err(p) => problem(&s, true, "", p),
    }
}

/// A found answer's page, with the JSON answer's headers.
pub(crate) fn found(t: &impl Template, max_age: u32, commit: &str) -> Response {
    let mut r = page(StatusCode::OK, t);
    if r.status() == StatusCode::OK {
        answer_headers(r.headers_mut(), max_age, Some(commit));
    }
    r
}

/// The page for a lookup's problem: 404 not found (with the problem's lifetime and commit), 400
/// refused, and 503 unavailable for anything else.
pub(crate) fn problem(s: &PublicState, for_key: bool, q: &str, p: Problem) -> Response {
    match p.status {
        404 => {
            let mut r = page(
                StatusCode::NOT_FOUND,
                &NotFoundPage {
                    nav: Nav::of(s),
                    for_key,
                    q: q.to_owned(),
                    commit: p.registry_commit.as_deref().map(commit_prefix),
                },
            );
            if r.status() == StatusCode::NOT_FOUND
                && let Some(n) = p.cache_max_age
            {
                answer_headers(r.headers_mut(), n, p.registry_commit.as_deref());
            }
            r
        }
        400 => refused(s, for_key, p.detail),
        _ => {
            let retry = p.retry_after();
            let mut r = page(
                StatusCode::SERVICE_UNAVAILABLE,
                &UnavailablePage {
                    nav: Nav::of(s),
                    code: p.code,
                },
            );
            let h = r.headers_mut();
            h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
            h.insert(header::RETRY_AFTER, HeaderValue::from(retry.unwrap_or(5)));
            r
        }
    }
}

/// The 400 page: not something the registry can hold, never stored.
pub(crate) fn refused(s: &PublicState, for_key: bool, detail: String) -> Response {
    let mut r = page(
        StatusCode::BAD_REQUEST,
        &RefusedPage {
            nav: Nav::of(s),
            for_key,
            detail,
        },
    );
    r.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    r
}

/// `GET /assets/{name}`: the certificate host's embedded assets, cached for an hour.
async fn asset(name: Path<String>) -> Response {
    let mut r = crate::asset(name).await;
    if r.status() == StatusCode::OK {
        r.headers_mut()
            .insert(header::CACHE_CONTROL, public_max_age(3600));
    }
    r
}

#[cfg(test)]
mod tests {
    use axum::body::Body;
    use tower::ServiceExt as _;

    use super::*;

    #[tokio::test]
    async fn lookup_form_redirects_to_the_right_page() {
        let hex = "ab".repeat(32);
        assert_eq!(
            lookup_target(&format!("sha256:{hex}")),
            format!("/key/sha256:{hex}")
        );
        assert_eq!(
            lookup_target(&format!("  ssh:{hex} ")),
            format!("/key/ssh:{hex}")
        );
        assert_eq!(lookup_target(&hex), format!("/key/{hex}"));
        // OpenSSH's form: base64 of 32 bytes (padded), with `/`, `+` and `=` kept in one segment
        let openssh = "SHA256:ab/cd+ef0123456789ABCDEFGHIJKLMNOPQRSTUVWXY=";
        assert!(
            parse_key_query(openssh).is_ok(),
            "the fixture is a fingerprint"
        );
        assert_eq!(
            lookup_target(openssh),
            "/key/SHA256:ab%2Fcd%2Bef0123456789ABCDEFGHIJKLMNOPQRSTUVWXY%3D"
        );
        assert_eq!(lookup_target("Alice"), "/id/alice");
        assert_eq!(lookup_target("a b/c"), "/id/a%20b%2Fc");
        assert_eq!(lookup_target(""), "/");
        assert_eq!(lookup_target("   "), "/");
        assert_eq!(lookup_target(&"x".repeat(500)).len(), "/id/".len() + 200);
        assert_eq!(
            lookup_target(&"é".repeat(150)).len(),
            "/id/".len() + 100 * 6
        );

        // one router case: the redirect, and the headers around a handler's own Cache-Control
        let app = Router::new()
            .route("/lookup", get(lookup))
            .route(
                "/",
                get(|| async { ([(header::CACHE_CONTROL, "public, max-age=3600")], "home") }),
            )
            .layer(middleware::from_fn(public_headers));
        let r = app
            .clone()
            .oneshot(
                http::Request::get(
                    "/lookup?q=SHA256%3Aab%2Fcd%2Bef0123456789ABCDEFGHIJKLMNOPQRSTUVWXY%3D",
                )
                .body(Body::empty())
                .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::SEE_OTHER);
        assert_eq!(
            r.headers()[header::LOCATION],
            "/key/SHA256:ab%2Fcd%2Bef0123456789ABCDEFGHIJKLMNOPQRSTUVWXY%3D"
        );
        assert_eq!(r.headers()[header::CACHE_CONTROL], "no-store");
        assert_eq!(
            r.headers()[header::CONTENT_SECURITY_POLICY],
            "default-src 'self'; frame-ancestors 'none'"
        );
        assert_eq!(r.headers()[header::REFERRER_POLICY], "no-referrer");
        assert_eq!(r.headers()[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
        let r = app
            .clone()
            .oneshot(http::Request::get("/lookup").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(r.headers()[header::LOCATION], "/");
        let r = app
            .oneshot(http::Request::get("/").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(r.headers()[header::CACHE_CONTROL], "public, max-age=3600");
        assert_eq!(r.headers()[header::REFERRER_POLICY], "no-referrer");
    }

    fn nav() -> Nav {
        Nav {
            cert: "https://cert.sigillr.test".to_owned(),
            guide: GUIDE_URL,
        }
    }

    fn sample_key() -> sigillr_api::answer::Key {
        use sigillr_api::answer::{Issuer, Key, KeyStatus, KeyType, KeyUsage, SelfSigned};
        Key {
            fingerprint: format!("sha256:{}", "ab".repeat(32)),
            key_type: KeyType::X509,
            usage: KeyUsage::Login,
            status: KeyStatus::Active,
            not_before: time::macros::datetime!(2026-01-01 00:00 UTC),
            not_after: Some(time::macros::datetime!(2027-01-01 00:00 UTC)),
            revoked: None,
            binding_until: None,
            issuer: Issuer::SelfSigned(SelfSigned::SelfSigned),
            ca_status: None,
            ca_checked_at: None,
            public_key: String::new(),
        }
    }

    fn sample_identity() -> IdentityFacts {
        use sigillr_api::answer::{Identity, IdentityKind, IdentityStatus, Proofing};
        IdentityFacts::from_identity(&Identity {
            user_id: "alice".to_owned(),
            kind: IdentityKind::Person,
            pseudonym: Some("Alice <b>".to_owned()),
            proofing: Proofing::SelfAsserted,
            status: IdentityStatus::Active,
            pending_recovery: None,
            pending_disable: None,
            profile_state: sigillr_api::answer::IdentityProfileState::from_retired_at(None),
            parked_since: None,
            proof: None,
        })
    }

    fn sample_read() -> ReadAt {
        ReadAt {
            commit: "0123456789ab".to_owned(),
            checked_at: "2026-06-01 00:00 UTC".to_owned(),
            max_age: 60,
            json: "/v1/identities/alice".to_owned(),
        }
    }

    /// FEAT-048: the lookup pages link the certificate host's report form for the identity
    /// shown (`ReportLink`); the other public pages do not.
    #[test]
    fn report_link_on_lookup_pages() {
        let link =
            r#"href="https://cert.sigillr.test/report?target=alice">Report impersonation</a>"#;
        let identity = IdentityPage {
            timeline: None,
            nav: nav(),
            identity: sample_identity(),
            keys: vec![KeyCard::from_key(&sample_key())],
            read: sample_read(),
            memberships: vec![],
        }
        .render()
        .unwrap();
        let key = KeyPage {
            nav: nav(),
            short: short_fingerprint(&sample_key().fingerprint),
            key: KeyCard::from_key(&sample_key()),
            identity: sample_identity(),
            read: sample_read(),
            memberships: vec![],
        }
        .render()
        .unwrap();
        for html in [&identity, &key] {
            assert_eq!(html.matches(link).count(), 1, "{html}");
        }
        let home = HomePage { nav: nav() }.render().unwrap();
        assert!(!home.contains("Report impersonation"), "{home}");
    }

    #[test]
    fn public_pages_use_the_layout_and_the_stylesheet() {
        let pages = [
            HomePage { nav: nav() }.render().unwrap(),
            IdentityPage {
                timeline: None,
                nav: nav(),
                identity: sample_identity(),
                keys: vec![KeyCard::from_key(&sample_key())],
                read: sample_read(),
                memberships: vec![],
            }
            .render()
            .unwrap(),
            KeyPage {
                nav: nav(),
                short: short_fingerprint(&sample_key().fingerprint),
                key: KeyCard::from_key(&sample_key()),
                identity: sample_identity(),
                read: sample_read(),
                memberships: vec![],
            }
            .render()
            .unwrap(),
            NotFoundPage {
                nav: nav(),
                for_key: false,
                q: "<zed>".to_owned(),
                commit: Some("0123456789ab".to_owned()),
            }
            .render()
            .unwrap(),
            RefusedPage {
                nav: nav(),
                for_key: true,
                detail: "not a fingerprint".to_owned(),
            }
            .render()
            .unwrap(),
            UnavailablePage {
                nav: nav(),
                code: "index_unavailable".to_owned(),
            }
            .render()
            .unwrap(),
        ];
        for html in &pages {
            assert!(html.contains(r#"href="/assets/app.css""#), "{html}");
            assert!(
                html.contains("/assets/sigillr-lockup-compact.svg"),
                "{html}"
            );
            assert!(html.contains(r#"<nav aria-label="Main""#), "{html}");
            assert!(
                html.contains(r#"href="https://cert.sigillr.test/">Register"#),
                "{html}"
            );
            assert!(
                html.contains(
                    "Sigillr holds no personal data. What is registered is public and permanent."
                ),
                "{html}"
            );
            assert!(crate::tests::no_inline_script(html), "{html}");
            // the theme script of the layout is the one script (FTR-027)
            assert_eq!(html.matches("<script").count(), 1, "{html}");
            assert!(html.contains(r#"<script src="/assets/theme.js"></script>"#));
        }
        // every value is escaped
        assert!(
            pages[1].contains("Alice &#60;b&#62;") || pages[1].contains("Alice &lt;b&gt;"),
            "{}",
            pages[1]
        );
        assert!(!pages[3].contains("<zed>"));
    }
}
