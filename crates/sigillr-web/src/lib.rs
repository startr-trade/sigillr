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
use axum::extract::{DefaultBodyLimit, Path, State};
use axum::handler::Handler;
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use http::{StatusCode, header};
use sigillr_account::{AccountDeps, LoginCheck};
use sigillr_model::Clock;
use sigillr_telemetry::Metrics;

pub mod api;
pub mod audit_gate;
pub mod auth;
pub mod conn;
pub mod content;
pub mod csrf;
pub mod host_guard;
pub mod icons;
pub mod identicon;
pub mod operator;
pub mod pages;
pub mod public;
pub mod tls;
pub mod ui;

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
    /// How long a new identity stays out of the directory (`SIGILLR_DIRECTORY_PROBATION`,
    /// FTR-031), for the profile page's listing date.
    pub directory_probation: std::time::Duration,
    /// What the operator says about themselves (FTR-037).
    pub operator: Arc<operator::OperatorInfo>,
    /// The retention figures the keeps page states (FTR-037).
    pub keeps: Arc<pages::keeps::KeepsInfo>,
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

/// `GET /help` on the certificate host: the footer's Help link leads to the Getting help page on
/// the public host (DOC-009).
async fn help_redirect(State(st): State<AppState>) -> Response {
    Redirect::to(&format!("{}/help", st.origins.public.trim_end_matches('/'))).into_response()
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
        .route("/certificates", get(pages::certificates::show))
        .route("/.well-known/security.txt", get(pages::security_txt::show))
        .route("/keeps", get(pages::keeps::show))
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
        .route(
            "/me/nostr",
            get(pages::nostr::show).post(pages::nostr::submit),
        )
        .route(
            "/me/profile",
            get(pages::profile::show).post(pages::profile::submit),
        )
        .route(
            "/me/profile/retire",
            get(pages::profile::retire_form).post(pages::profile::retire_submit),
        )
        .route("/me/recoveries/{id}/cancel", post(pages::recover::cancel))
        .route(
            "/me/disable",
            get(pages::disable::show).post(pages::disable::submit),
        )
        .route("/me/disable/cancel", post(pages::disable::cancel))
        .route(
            "/disable/cancel",
            get(pages::disable::code_form).post(pages::disable::code_submit),
        )
        .route("/help", get(help_redirect))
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
        .route(
            "/v1/me/orgs/{org}/invites",
            get(api::orgs::sent).post(api::orgs::invite),
        )
        .route("/v1/me/invites", get(api::orgs::mine))
        .route("/v1/me/invites/{invite_id}/accept", post(api::orgs::accept))
        .route(
            "/v1/me/invites/{invite_id}/decline",
            post(api::orgs::decline),
        )
        .route(
            "/v1/me/orgs/{org}/members/{member}",
            axum::routing::delete(api::orgs::remove),
        )
        .route(
            "/v1/me/orgs/{org}/membership",
            axum::routing::delete(api::orgs::leave),
        )
        .route(
            "/v1/me/orgs/{org}/admins/{member}",
            axum::routing::put(api::orgs::role),
        )
        .route(
            "/v1/me/orgs/{org}/forge-keys/{fingerprint}",
            axum::routing::put(api::orgs::set_forge_key),
        )
        .route("/o/{org}/admin/forge-keys", get(pages::orgs::forge_keys))
        .route(
            "/o/{org}/admin/forge-keys/{fingerprint}",
            post(pages::orgs::forge_key_set),
        )
        .route(
            "/v1/me/org-codes",
            get(api::orgs::codes).post(api::orgs::issue_code),
        )
        .route(
            "/v1/me/orgs/{org}/domain",
            get(api::orgs::domain_status)
                .put(api::orgs::domain_start)
                .delete(api::orgs::domain_remove),
        )
        .route(
            "/v1/me/orgs/{org}/domain/check",
            post(api::orgs::domain_check),
        )
        .route("/o/{org}/admin", get(pages::orgs::admin))
        .route("/o/{org}/admin/members/batch", get(pages::orgs::batch_form))
        .route(
            "/o/{org}/admin/members/batch/preview",
            post(pages::orgs::batch_preview).layer(axum::extract::DefaultBodyLimit::max(
                pages::orgs::BATCH_UPLOAD_BYTES_MAX,
            )),
        )
        .route(
            "/o/{org}/admin/members/batch/confirm",
            post(pages::orgs::batch_confirm).layer(axum::extract::DefaultBodyLimit::max(
                pages::orgs::BATCH_CONFIRM_BYTES_MAX,
            )),
        )
        .route("/o/{org}/admin/invites", post(pages::orgs::admin_invite))
        .route("/o/{org}/admin/domain", post(pages::orgs::domain_start))
        .route(
            "/o/{org}/admin/domain/check",
            post(pages::orgs::domain_check),
        )
        .route(
            "/o/{org}/admin/domain/remove",
            post(pages::orgs::domain_remove),
        )
        .route(
            "/o/{org}/admin/members/{member}/remove",
            get(pages::orgs::remove_confirm).post(pages::orgs::remove),
        )
        .route(
            "/o/{org}/admin/members/{member}/role",
            post(pages::orgs::role),
        )
        .route("/me/orgs", get(pages::orgs::mine))
        .route(
            "/me/orgs/{org}/leave",
            get(pages::orgs::leave_confirm).post(pages::orgs::leave),
        )
        .route("/me/invites", get(pages::orgs::invites))
        .route("/me/invites/{invite_id}/accept", post(pages::orgs::accept))
        .route(
            "/me/invites/{invite_id}/decline",
            post(pages::orgs::decline),
        )
        .route(
            "/me/org-codes",
            get(pages::orgs::codes).post(pages::orgs::issue_code),
        )
        .route("/v1/me/keys", get(api::key_revocation::list))
        .route("/v1/me/confirm", post(api::binding::confirm))
        .route(
            "/me/unpark",
            get(pages::lifecycle::unpark_show).post(pages::lifecycle::unpark_submit),
        )
        .route(
            "/me/provisional/cancel",
            post(pages::lifecycle::provisional_cancel),
        )
        .route(
            "/v1/me/keys/{fingerprint}/revoke",
            post(api::key_revocation::revoke),
        )
        .route(
            "/v1/me/keys/{fingerprint}/compromised",
            post(api::key_revocation::mark),
        )
        .route(
            "/me/keys/{fingerprint}/revoke",
            get(pages::keys::revoke_confirm).post(pages::keys::revoke_submit),
        )
        .route(
            "/me/keys/{fingerprint}/compromised",
            get(pages::keys::mark_confirm).post(pages::keys::mark_submit),
        )
        .route("/notice/permanence", get(pages::notice::show))
        .route("/assets/{name}", get(asset))
        .layer(axum::middleware::from_fn(csrf::same_origin_guard))
        .layer(axum::middleware::from_fn_with_state(audit, audit_gate))
        .layer(axum::middleware::from_fn(csrf::security_headers))
        .layer(axum::middleware::from_fn_with_state(
            Arc::clone(&state.operator),
            pages::with_operator,
        ))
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
    // FTR-020: the header's lockup, without the origin word that cannot be read at its size.
    (
        "sigillr-lockup-compact.svg",
        "image/svg+xml",
        include_bytes!("../assets/brand/sigillr-lockup-compact.svg"),
    ),
    // FTR-027: the dark forms of both lockups, shown by the theme's CSS hook.
    (
        "sigillr-lockup-dark.svg",
        "image/svg+xml",
        include_bytes!("../assets/brand/sigillr-lockup-dark.svg"),
    ),
    (
        "sigillr-lockup-compact-dark.svg",
        "image/svg+xml",
        include_bytes!("../assets/brand/sigillr-lockup-compact-dark.svg"),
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
    // FTR-020 and FEAT-048: the copy buttons (same origin; the CSP is unchanged).
    (
        "copy.js",
        "text/javascript; charset=utf-8",
        include_bytes!("../assets/copy.js"),
    ),
    // FTR-027: the colour theme, set before the first paint (same origin; the CSP is unchanged).
    (
        "theme.js",
        "text/javascript; charset=utf-8",
        include_bytes!("../assets/theme.js"),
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

    use super::ASSETS;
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

    /// FTR-020: `copy.js` is served as JavaScript, uses the clipboard API and none of the
    /// calls that run or write markup.
    #[tokio::test]
    async fn copy_js_is_served_and_safe() {
        let r = assets()
            .oneshot(
                http::Request::get("/assets/copy.js")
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
        assert!(js.contains("navigator.clipboard"));
        assert!(js.contains("textContent"));
        for banned in ["eval(", "innerHTML", "new Function", "document.write"] {
            assert!(!js.contains(banned), "{banned}");
        }
    }

    /// FTR-027: `theme.js` is served as JavaScript, keeps its one word in local storage, and
    /// uses none of the calls that run or write markup or send anything.
    #[tokio::test]
    async fn theme_js_is_served_and_safe() {
        let r = assets()
            .oneshot(
                http::Request::get("/assets/theme.js")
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
        assert!(body.len() < 2048, "{}", body.len());
        let js = std::str::from_utf8(&body).unwrap();
        assert!(js.contains("localStorage"));
        assert!(js.contains("\"sigillr-theme\""));
        assert!(js.contains("\"data-theme\""));
        for banned in [
            "eval(",
            "innerHTML",
            "new Function",
            "document.write",
            "fetch",
            "XMLHttpRequest",
            "sendBeacon",
            "document.cookie",
        ] {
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
        for state in crate::ui::State::ALL {
            for token in state
                .tile()
                .split_whitespace()
                .chain(state.badge().split_whitespace())
            {
                if !css_has_class(css, token) {
                    missing.push(format!("ui::State: {token}"));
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

    /// FEAT-038 R-2: every class of the rendered content's class table has a rule in
    /// `assets/app.css`; red when `make css` was not run after the table changed.
    #[test]
    fn content_classes_are_in_app_css() {
        let css = include_str!("../assets/app.css");
        let mut missing = Vec::new();
        for (element, classes) in crate::content::CLASSES {
            for token in classes.split_whitespace() {
                if !css_has_class(css, token) {
                    missing.push(format!("{element}: {token}"));
                }
            }
        }
        assert!(missing.is_empty(), "run `make css`; missing: {missing:#?}");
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

    /// The places of `user_id` in `html` that a person would read: outside template code and
    /// `<code>`, in text or in an attribute other than `name`, `id`, `for` and `action`.
    fn visible_user_id(html: &str) -> Vec<String> {
        let mut text = without_template_code(html);
        while let Some(i) = text.find("<code") {
            let end = text[i..].find("</code>").map_or(text.len(), |j| i + j + 7);
            text.replace_range(i..end, " ");
        }
        let mut found = Vec::new();
        let mut rest = text.as_str();
        while !rest.is_empty() {
            let (chunk, tag, next) = match rest.find('<') {
                Some(0) => {
                    let end = rest.find('>').map_or(rest.len(), |e| e + 1);
                    (&rest[..end], true, &rest[end..])
                }
                Some(i) => (&rest[..i], false, &rest[i..]),
                None => (rest, false, ""),
            };
            for (i, _) in chunk.match_indices("user_id") {
                if !tag {
                    found.push(chunk.trim().to_owned());
                    continue;
                }
                let before = &chunk[..i];
                let attr = before
                    .rfind(char::is_whitespace)
                    .map_or(before, |s| &before[s + 1..]);
                let attr = attr.split('=').next().unwrap_or_default();
                // an <option>'s value is what the form submits, never shown (FEAT-048's appeal)
                let option_value = attr == "value" && chunk.starts_with("<option");
                if !["name", "id", "for", "action"].contains(&attr) && !option_value {
                    found.push(chunk.to_owned());
                }
            }
            rest = next;
        }
        found
    }

    /// FTR-020 R-4: the identity field is "User ID" in words; `user_id` appears only as a
    /// field's name, in template code or inside `<code>`.
    #[test]
    fn pages_say_user_id_in_words() {
        let mut bad = Vec::new();
        for (path, html) in templates() {
            for v in visible_user_id(&html) {
                bad.push(format!("{}: {v}", path.display()));
            }
        }
        assert!(bad.is_empty(), "{bad:#?}");
        // the checker itself
        assert!(visible_user_id(r#"<label for="user_id">User ID</label><input id="user_id" name="user_id" value="{{ user_id }}"><code>user_id</code>"#).is_empty());
        assert_eq!(visible_user_id("<label>user_id</label>").len(), 1);
        assert_eq!(visible_user_id(r#"<input placeholder="user_id">"#).len(), 1);
        assert!(visible_user_id(r#"<option value="user_id">User ID</option>"#).is_empty());
        assert_eq!(visible_user_id(r#"<input value="user_id">"#).len(), 1);
        let signup = include_str!("../templates/signup.html");
        assert!(signup.contains(">User ID</label>"));
    }

    /// FTR-020 R-6: every logged-in page (one that shows the login notices) carries the
    /// navigation between a person's pages.
    #[test]
    fn header_is_readable_and_logged_in_pages_navigate() {
        // FTR-027: the nav block sets the current page before it includes the navigation
        let nav = r#"" %}{% include "partials/account_nav.html" %}{% endblock %}"#;
        let mut logged_in = 0;
        for (path, html) in templates() {
            if html.contains(r#"{% include "partials/notices.html" %}"#)
                || path.ends_with("key_renew.html")
            {
                logged_in += 1;
                assert!(
                    html.contains(r#"{% block nav %}{% let current = ""#) && html.contains(nav),
                    "{}",
                    path.display()
                );
            }
        }
        assert!(logged_in >= 10, "{logged_in}");
        // the header's lockup has no text too small to read: the compact one, served, without
        // the origin word
        let layout = include_str!("../templates/layout.html");
        assert!(layout.contains(r#"src="/assets/sigillr-lockup-compact.svg""#));
        let compact = ASSETS
            .iter()
            .find(|(n, _, _)| *n == "sigillr-lockup-compact.svg")
            .map(|(_, _, b)| std::str::from_utf8(b).unwrap())
            .expect("served");
        let light = include_str!("../assets/brand/sigillr-lockup-light.svg");
        assert!(compact.len() < light.len());
        assert!(compact.contains(r#"aria-label="sigillr logo""#));
        assert!(compact.contains(r#"viewBox="0 0 720 172""#));
        assert!(light.contains("#8A8FA8") && !compact.contains("#8A8FA8"));
        let partial = include_str!("../templates/partials/account_nav.html");
        for href in [
            "/me",
            "/me/2fa",
            "/me/passkeys",
            "/me/signing-keys",
            "/me/authorisations",
        ] {
            assert!(partial.contains(&format!("href=\"{href}\"")), "{href}");
        }
    }

    /// FTR-037 R-2, B-031: the footer always links the keeps page, and shows the operator's name,
    /// privacy, terms and abuse links only for the settings that are set, never a default.
    #[test]
    fn footer_shows_only_configured_values() {
        use crate::operator::{Contact, OperatorInfo};
        let footer = |op: &OperatorInfo| {
            let html = crate::pages::signup::tests::rendered_with(op);
            html[html.find("<footer").unwrap()..].to_owned()
        };
        let none = footer(&OperatorInfo::default());
        assert!(none.contains(r#"href="/keeps">What this instance keeps</a>"#));
        for absent in [">Privacy</a>", ">Terms</a>", ">Report abuse</a>", "mailto:"] {
            assert!(!none.contains(absent), "{absent}");
        }
        assert!(crate::pages::signup::tests::rendered().contains(r#"href="/keeps""#));
        let some = footer(&OperatorInfo {
            privacy_url: url::Url::parse("https://operator.example.org/privacy").ok(),
            abuse: Contact::parse("https://operator.example.org/abuse").ok(),
            ..OperatorInfo::default()
        });
        assert!(some.contains(r#"href="https://operator.example.org/privacy">Privacy</a>"#));
        assert!(some.contains(r#"href="https://operator.example.org/abuse">Report abuse</a>"#));
        assert!(!some.contains(">Terms</a>"));
        let named = footer(&OperatorInfo {
            name: Some("<i>x</i>".into()),
            ..OperatorInfo::default()
        });
        assert!(!named.contains("<i>x</i>"), "the name is escaped");
        assert!(named.contains("&#60;i&#62;x"));
    }

    /// FTR-037 R-2: every page template extends the layout, whose footer includes the links
    /// partial, and none replaces the footer, so every page carries the links.
    #[test]
    fn every_template_extends_the_linked_footer() {
        let layout = include_str!("../templates/layout.html");
        let footer = &layout[layout.find("{% block footer %}").unwrap()..];
        let footer = &footer[..footer.find("{% endblock %}").unwrap()];
        assert!(footer.contains(r#"{% include "partials/site_links.html" %}"#));
        for (path, html) in templates() {
            let name = path.display().to_string().replace('\\', "/");
            if name.contains("/partials/") || name.ends_with("layout.html") {
                continue;
            }
            assert!(
                html.starts_with(r#"{% extends "layout.html" %}"#),
                "{name} does not extend the layout"
            );
            assert!(
                !html.contains("{% block footer %}"),
                "{name} replaces the footer"
            );
        }
    }

    /// FTR-037 R-8, B-056: nothing in the web crate sets a cookie, in code or in a script.
    #[test]
    fn no_page_sets_a_cookie() {
        let needles = [
            ["set", "-", "cookie"].concat(),
            ["document", ".", "cookie"].concat(),
            ["SET", "_", "COOKIE"].concat(),
            [".", "cookie", "("].concat(),
        ];
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let mut stack = vec![
            root.join("src"),
            root.join("assets"),
            root.join("templates"),
        ];
        while let Some(d) = stack.pop() {
            for e in std::fs::read_dir(&d).unwrap() {
                let p = e.unwrap().path();
                if p.is_dir() {
                    stack.push(p);
                } else if p
                    .extension()
                    .is_some_and(|x| ["rs", "js", "html"].iter().any(|y| x == *y))
                {
                    let text = std::fs::read_to_string(&p).unwrap().to_lowercase();
                    // test modules name what they forbid
                    let text = text.split("#[cfg(test)]").next().unwrap().to_owned();
                    for n in &needles {
                        let n = n.to_lowercase();
                        assert!(!text.contains(&n), "{} mentions {n}", p.display());
                    }
                }
            }
        }
    }

    /// FTR-020 R-7: the layout's footer has default content: the permanence reminder and the
    /// guide and source links, on every page that does not replace it.
    #[test]
    fn footer_has_default_content() {
        let layout = include_str!("../templates/layout.html");
        let footer = &layout[layout.find("{% block footer %}").unwrap()..];
        let footer = &footer[..footer.find("{% endblock %}").unwrap()];
        for want in [
            "Sigillr holds no personal data. What is registered is public and permanent.",
            r#"href="https://sigillr.startr.trade">Guide</a>"#,
            r#"href="https://github.com/startr-trade/sigillr">Source</a>"#,
        ] {
            assert!(footer.contains(want), "{want}");
            assert!(
                crate::pages::signup::tests::rendered().contains(want),
                "{want}"
            );
        }
        for (path, html) in templates() {
            assert!(
                !html.contains("{% block footer %}") || path.ends_with("layout.html"),
                "{} replaces the footer",
                path.display()
            );
        }
    }
}
