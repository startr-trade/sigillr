//! sigillr-web: registration site behind mTLS.
//!
//! Role as described in the architecture component doc `architecture/components/web.md` on the sigillr board.
//! The listener ([`tls`]) ends TLS on one port and splits the public host from the certificate
//! host by SNI; [`conn::ConnInfo`] carries each connection's role and client certificate to its
//! requests, and [`host_guard`] answers 421 to a request for the other host. [`auth`] has the
//! certificate extractors and refusal pages, [`csrf`] the form tokens and request guards, and
//! [`pages`] the screens of the certificate host ([`cert_host_routes`]).

use std::sync::Arc;

use axum::Router;
use axum::extract::Path;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use http::{StatusCode, header};
use sigillr_account::{AccountDeps, LoginCheck};
use sigillr_model::Clock;

pub mod auth;
pub mod conn;
pub mod csrf;
pub mod host_guard;
pub mod pages;
pub mod tls;

pub use auth::{CertSession, refusal_response};
pub use conn::{ConnInfo, HostRole};
pub use csrf::CsrfKey;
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
}

/// The certificate host's routes: `/`, `/signup`, `/me` and the static assets, with the
/// same-origin guard on every POST and the security headers on every response.
pub fn cert_host_routes(state: AppState) -> Router {
    Router::new()
        .route("/", get(pages::home::index))
        .route(
            "/signup",
            get(pages::signup::show).post(pages::signup::submit),
        )
        .route("/me", get(pages::me::show))
        .route("/assets/{name}", get(asset))
        .layer(axum::middleware::from_fn(csrf::same_origin_guard))
        .layer(axum::middleware::from_fn(csrf::security_headers))
        .with_state(state)
}

/// The brand assets the layout uses, embedded so the binary needs no files.
/// `assets/app.css` joins them once `make css` has generated it (T6).
const ASSETS: &[(&str, &str, &[u8])] = &[
    (
        "sigillr-lockup-light.svg",
        "image/svg+xml",
        include_bytes!("../../../assets/brand/sigillr-lockup-light.svg"),
    ),
    (
        "sigillr-favicon.svg",
        "image/svg+xml",
        include_bytes!("../../../assets/brand/sigillr-favicon.svg"),
    ),
];

/// `GET /assets/{name}`.
async fn asset(Path(name): Path<String>) -> Response {
    match ASSETS.iter().find(|(n, _, _)| *n == name) {
        Some((_, mime, bytes)) => ([(header::CONTENT_TYPE, *mime)], *bytes).into_response(),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}
