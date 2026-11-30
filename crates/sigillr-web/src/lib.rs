//! sigillr-web: registration site behind mTLS.
//!
//! Role as described in the architecture component doc `architecture/components/web.md` on the sigillr board.
//! The listener ([`tls`]) ends TLS on one port and splits the public host from the certificate
//! host by SNI; [`conn::ConnInfo`] carries each connection's role and client certificate to its
//! requests, and [`host_guard`] answers 421 to a request for the other host. [`auth`] has the
//! certificate extractors and refusal pages, [`csrf`] the form tokens and request guards, and
//! [`pages`] the screens of the certificate host ([`cert_host_routes`]). [`public`] has the
//! public host's pages for people: the home and the lookup pages ([`public_page_routes`]).

use std::sync::Arc;

use axum::Router;
use axum::extract::{DefaultBodyLimit, Path};
use axum::handler::Handler;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use http::{StatusCode, header};
use sigillr_account::{AccountDeps, LoginCheck};
use sigillr_model::Clock;
use sigillr_telemetry::Metrics;

pub mod api;
pub mod audit_gate;
pub mod auth;
pub mod conn;
pub mod csrf;
pub mod host_guard;
pub mod pages;
pub mod public;
pub mod tls;

pub use audit_gate::audit_gate;
pub use auth::{CertSession, refusal_response};
pub use conn::{ConnInfo, HostRole};
pub use csrf::CsrfKey;
pub use public::{PublicState, public_page_routes};
pub use tls::{CertFiles, TlsError, TlsListener, TlsSettings, serve};

/// What every handler of the web app shares. The remaining fields of the Design's `AppState`
/// (configuration, OIDC provider, audit, metrics) join it as the items providing them land.
#[derive(Clone)]
pub struct AppState {
    /// The certificate login check.
    pub login: Arc<LoginCheck>,
    /// The account dependencies.
    pub account: Arc<AccountDeps>,
    /// The form-token key.
    pub csrf: Arc<CsrfKey>,
    /// The clock.
    pub clock: Arc<dyn Clock>,
    /// The recorders (FEAT-024).
    pub metrics: Metrics,
    /// The process's one rate limiter (FEAT-048).
    pub limiter: Arc<sigillr_api::ratelimit::RateLimiter>,
    /// The two hosts' origins, so a page can link to the other host (FTR-019).
    pub origins: Origins,
}

/// The origins of the two hosts, each without a trailing `/`. In single-host mode both are the
/// public origin.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Origins {
    /// `SIGILLR_PUBLIC_ORIGIN`: the public host (lookups, the public pages).
    pub public: String,
    /// `SIGILLR_CERT_ORIGIN`, or the public origin when unset: the certificate host.
    pub cert: String,
}

/// The certificate host's routes: `/`, `/signup`, `/me`, two-factor (`/me/2fa`, its renewal and
/// `/v1/me/2fa/renew`), the key ticket pages, the key renewal (`/keys/renew`), recovery (`/recover`, `/me/recoveries/{id}/cancel`) and the static
/// assets, with the same-origin guard on every POST and the security headers on every response.
/// The [`audit_gate`] wraps them all: while the audit sink cannot take events, every request but
/// GET and HEAD is refused 503 `audit_unavailable`.
pub fn cert_host_routes(state: AppState) -> Router {
    let audit = Arc::clone(&state.account.audit);
    let limiter = Arc::clone(&state.limiter);
    let limit = move |class| sigillr_api::ratelimit::layer(Arc::clone(&limiter), class);
    Router::new()
        .route("/", get(pages::home::index))
        .route(
            "/signup",
            get(pages::signup::show)
                .post(pages::signup::submit.layer(limit(sigillr_api::ratelimit::Class::Signup))),
        )
        .route("/me", get(pages::me::show))
        .route("/me/2fa", get(pages::two_factor::show))
        .route("/me/2fa/enrol", post(pages::two_factor::enrol))
        .route("/me/2fa/confirm", post(pages::two_factor::confirm))
        .route("/me/2fa/renew", post(pages::two_factor::renew))
        .route(
            "/me/2fa/renew/confirm",
            post(pages::two_factor::renew_confirm),
        )
        .route("/v1/me/2fa/renew", post(api::second_factor::renew))
        .route(
            "/v1/me/2fa/renew/confirm",
            post(api::second_factor::confirm),
        )
        .route("/me/keys/tickets", post(pages::keys::open))
        .route(
            "/me/keys/tickets/{id}/confirm",
            post(pages::keys::confirm_ticket),
        )
        .route(
            "/me/keys/tickets/{id}/reject",
            post(pages::keys::reject_ticket),
        )
        .route(
            "/keys/claim",
            get(pages::keys::claim_form).post(pages::keys::claim_submit),
        )
        .route(
            "/keys/renew",
            get(pages::keys::renew_form).post(pages::keys::renew_submit),
        )
        .route(
            "/recover",
            get(pages::recover::show)
                .post(pages::recover::submit)
                .layer(DefaultBodyLimit::max(PASSKEY_FORM_LIMIT)),
        )
        .route(
            "/me/passkeys",
            get(pages::passkeys::show)
                .post(pages::passkeys::add)
                .layer(DefaultBodyLimit::max(PASSKEY_FORM_LIMIT)),
        )
        .route("/me/passkeys/{id}/remove", post(pages::passkeys::remove))
        .route(
            "/me/signing-keys",
            get(pages::signing_keys::show).post(pages::signing_keys::submit),
        )
        .route(
            "/me/signing-keys/challenge",
            post(pages::signing_keys::issue),
        )
        .route("/me/recoveries/{id}/cancel", post(pages::recover::cancel))
        .route(
            "/report",
            get(pages::moderation::report_form).post(
                pages::moderation::report_submit
                    .layer(limit(sigillr_api::ratelimit::Class::Report)),
            ),
        )
        .route(
            "/appeal",
            get(pages::moderation::appeal_form).post(
                pages::moderation::appeal_submit
                    .layer(limit(sigillr_api::ratelimit::Class::Appeal)),
            ),
        )
        .route(
            "/appeal/status",
            get(pages::moderation::status_form).post(
                pages::moderation::status_submit
                    .layer(limit(sigillr_api::ratelimit::Class::Appeal)),
            ),
        )
        .route(
            "/v1/reports",
            post(api::moderation::file_report.layer(limit(sigillr_api::ratelimit::Class::Report))),
        )
        .route(
            "/v1/appeals",
            post(api::moderation::file_appeal.layer(limit(sigillr_api::ratelimit::Class::Appeal))),
        )
        .route(
            "/v1/appeals/{appeal_id}",
            get(api::moderation::appeal_status.layer(limit(sigillr_api::ratelimit::Class::Appeal))),
        )
        .route("/notice/permanence", get(pages::notice::show))
        .route("/assets/{name}", get(asset))
        .layer(axum::middleware::from_fn(csrf::same_origin_guard))
        .layer(axum::middleware::from_fn_with_state(audit, audit_gate))
        .layer(axum::middleware::from_fn(csrf::security_headers))
        .with_state(state)
}

/// The form-body limit of the pages that take a passkey answer (FTR-010): the answer itself is
/// refused over 16 KiB, and the form extractor never buffers more than this.
const PASSKEY_FORM_LIMIT: usize = 65_536;

/// The stylesheet and brand assets the layout uses, embedded so the binary needs no files.
/// `assets/app.css` is generated by `make css` and committed.
const ASSETS: &[(&str, &str, &[u8])] = &[
    (
        "app.css",
        "text/css; charset=utf-8",
        include_bytes!("../assets/app.css"),
    ),
    (
        "sigillr-lockup-light.svg",
        "image/svg+xml",
        include_bytes!("../assets/brand/sigillr-lockup-light.svg"),
    ),
    (
        "sigillr-favicon.svg",
        "image/svg+xml",
        include_bytes!("../assets/brand/sigillr-favicon.svg"),
    ),
    // FTR-010: the passkey ceremonies, the site's one script (same origin; the CSP is unchanged).
    (
        "passkey.js",
        "text/javascript; charset=utf-8",
        include_bytes!("../assets/passkey.js"),
    ),
    // FEAT-048: the copy button of the appeal receipt (same origin).
    (
        "copy.js",
        "text/javascript; charset=utf-8",
        include_bytes!("../assets/copy.js"),
    ),
];

/// `GET /assets/{name}`.
pub(crate) async fn asset(Path(name): Path<String>) -> Response {
    match ASSETS.iter().find(|(n, _, _)| *n == name) {
        Some((_, mime, bytes)) => ([(header::CONTENT_TYPE, *mime)], *bytes).into_response(),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use axum::body::{Body, to_bytes};
    use tower::ServiceExt as _;

    /// No `<script>` without `src`, and no `on…=` handler attribute (FTR-010; the CSP forbids
    /// both anyway).
    pub(crate) fn no_inline_script(html: &str) -> bool {
        let lower = html.to_ascii_lowercase();
        let scripts_ok = lower.match_indices("<script").all(|(i, _)| {
            let end = lower[i..].find('>').map_or(lower.len(), |e| i + e);
            lower[i..end].contains(" src=")
        });
        let handlers = lower.split(|c: char| c.is_whitespace()).any(|w| {
            w.strip_prefix("on").is_some_and(|rest| {
                let name: String = rest.chars().take_while(char::is_ascii_lowercase).collect();
                !name.is_empty() && rest[name.len()..].starts_with('=')
            })
        });
        scripts_ok && !handlers
    }

    fn assets() -> axum::Router {
        axum::Router::new()
            .route("/assets/{name}", axum::routing::get(super::asset))
            .layer(axum::middleware::from_fn(super::csrf::security_headers))
    }

    #[tokio::test]
    async fn passkey_js_served_as_javascript() {
        let r = assets()
            .oneshot(
                http::Request::get("/assets/passkey.js")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), http::StatusCode::OK);
        assert_eq!(
            r.headers()[http::header::CONTENT_TYPE],
            "text/javascript; charset=utf-8"
        );
        let body = to_bytes(r.into_body(), 1 << 20).await.unwrap();
        let js = std::str::from_utf8(&body).unwrap();
        assert!(js.contains("navigator.credentials"));
        for banned in ["eval(", "innerHTML", "new Function", "document.write"] {
            assert!(!js.contains(banned), "{banned}");
        }
    }

    #[tokio::test]
    async fn csp_header_unchanged() {
        let r = assets()
            .oneshot(
                http::Request::get("/assets/passkey.js")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            r.headers()["content-security-policy"],
            "default-src 'self'; frame-ancestors 'none'"
        );
    }

    /// Every `.html` file under `templates/`, with its path.
    fn templates() -> Vec<(std::path::PathBuf, String)> {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("templates");
        let mut out = Vec::new();
        let mut stack = vec![dir];
        while let Some(d) = stack.pop() {
            for e in std::fs::read_dir(&d).unwrap() {
                let p = e.unwrap().path();
                if p.is_dir() {
                    stack.push(p);
                } else if p.extension().is_some_and(|x| x == "html") {
                    let html = std::fs::read_to_string(&p).unwrap();
                    out.push((p, html));
                }
            }
        }
        out
    }

    /// `value` with each askama expression or tag (`{{ … }}`, `{% … %}`) replaced by a space.
    fn without_template_code(value: &str) -> String {
        let mut out = String::new();
        let mut rest = value;
        while let Some(i) = rest.find('{') {
            out.push_str(&rest[..i]);
            out.push(' ');
            let close = match rest.as_bytes().get(i + 1) {
                Some(b'{') => "}}",
                Some(b'%') => "%}",
                _ => "}",
            };
            match rest[i..].find(close) {
                Some(j) => rest = &rest[i + j + close.len()..],
                None => return out,
            }
        }
        out.push_str(rest);
        out
    }

    /// The class tokens of every `class="…"` attribute in `html`, template code left out.
    fn class_tokens(html: &str) -> Vec<String> {
        let mut out = Vec::new();
        let mut rest = html;
        while let Some(i) = rest.find("class=\"") {
            rest = &rest[i + 7..];
            let end = rest.find('"').unwrap_or(rest.len());
            out.extend(
                without_template_code(&rest[..end])
                    .split_whitespace()
                    .filter(|t| !t.contains(['{', '}']))
                    .map(str::to_owned),
            );
            rest = &rest[end..];
        }
        out
    }

    /// True when `css` has a rule for the class `token` (`:` `/` `[` `]` `.` `%` escaped).
    fn css_has_class(css: &str, token: &str) -> bool {
        let mut sel = String::from(".");
        for c in token.chars() {
            if matches!(c, ':' | '/' | '[' | ']' | '.' | '%') {
                sel.push('\\');
            }
            sel.push(c);
        }
        css.match_indices(&sel).any(|(i, _)| {
            css[i + sel.len()..]
                .chars()
                .next()
                .is_none_or(|c| !(c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '\\')))
        })
    }

    /// FTR-019: `make css` was run after the templates changed: every class a template uses,
    /// and every badge class the public pages set from code, has a rule in `assets/app.css`.
    #[test]
    fn every_template_class_is_in_app_css() {
        let css = include_str!("../assets/app.css");
        let mut missing = Vec::new();
        let mut seen = 0;
        for (path, html) in templates() {
            for token in class_tokens(&html) {
                seen += 1;
                if !css_has_class(css, &token) {
                    missing.push(format!("{}: {token}", path.display()));
                }
            }
        }
        for tone in [
            crate::public::view::Tone::Plain,
            crate::public::view::Tone::Warn,
            crate::public::view::Tone::Danger,
        ] {
            for token in tone.badge().split_whitespace() {
                if !css_has_class(css, token) {
                    missing.push(format!("Tone::badge: {token}"));
                }
            }
        }
        assert!(seen > 100, "{seen}");
        assert!(missing.is_empty(), "run `make css`; missing: {missing:#?}");
        // the checker itself
        assert!(css_has_class(".py-1\\.5{x}", "py-1.5"));
        assert!(!css_has_class(".border-b{x}", "border"));
        assert_eq!(
            class_tokens(r#"<a class="a {{ x.badge }} b{% if y %}c{% else %}d{% endif %}">"#),
            ["a", "b", "c", "d"]
        );
    }

    #[test]
    fn pages_have_no_inline_script() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("templates");
        let mut seen = 0;
        let mut stack = vec![dir];
        while let Some(d) = stack.pop() {
            for e in std::fs::read_dir(&d).unwrap() {
                let p = e.unwrap().path();
                if p.is_dir() {
                    stack.push(p);
                } else if p.extension().is_some_and(|x| x == "html") {
                    let html = std::fs::read_to_string(&p).unwrap();
                    assert!(no_inline_script(&html), "{}", p.display());
                    seen += 1;
                }
            }
        }
        assert!(seen > 10);
        assert!(!no_inline_script("<script>alert(1)</script>"));
        assert!(!no_inline_script("<button onclick=\"x()\">"));
        assert!(no_inline_script(
            "<script src=\"/assets/passkey.js\" defer></script><p>only once</p>"
        ));
    }
}
