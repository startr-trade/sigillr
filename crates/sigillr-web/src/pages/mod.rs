//! The certificate host's pages: home (`/`), sign-up (`/signup`), the account page (`/me`) and
//! adding a key (`/me/keys/tickets`, `/keys/claim`), two-factor (`/me/2fa`) and recovery
//! (`/recover`, `/me/recoveries/{id}/cancel`), passkeys (`/me/passkeys`, FTR-010) and signing
//! keys (`/me/signing-keys`, FEAT-041).
//! The NIP-05 name (`/me/nostr`, FEAT-044).

use std::sync::Arc;

use askama::Template;
use axum::response::{Html, IntoResponse, Redirect, Response};
use http::request::Parts;
use http::{StatusCode, header};
use sigillr_pki::PresentedChain;

use crate::conn::ConnInfo;
use crate::operator::OperatorInfo;

pub mod authorisations;
pub mod authorize;
pub mod certificates;
mod dashboard;
pub mod disable;
pub mod end_session;
pub mod home;
pub mod keeps;
pub mod keys;
pub mod lifecycle;
pub mod me;
pub mod moderation;
pub mod nostr;
pub mod notice;
pub mod orgs;
pub mod passkeys;
pub mod profile;
pub mod recover;
pub mod security_txt;
pub mod signing_keys;
pub mod signup;
pub mod two_factor;

/// The chain the connection presented, if any.
pub(crate) fn presented(parts: &Parts) -> Option<Arc<PresentedChain>> {
    parts
        .extensions
        .get::<ConnInfo>()
        .and_then(|c| c.chain.clone())
}

/// True when the request body is JSON (`Content-Type: application/json`).
pub(crate) fn sends_json(parts: &Parts) -> bool {
    parts
        .headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.starts_with("application/json"))
}

tokio::task_local! {
    /// The operator's values for the request being served (FTR-037): set by [`with_operator`] around
    /// every request of both hosts, read when a page renders, so the shared footer can show them
    /// without a field on each page.
    static OPERATOR: Arc<OperatorInfo>;
}

/// The middleware that makes the operator's values available to the page the request renders.
pub(crate) async fn with_operator(
    axum::extract::State(operator): axum::extract::State<Arc<OperatorInfo>>,
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> Response {
    OPERATOR.scope(operator, next.run(req)).await
}

/// Renders `t` with `operator` as the runtime value `"operator"`, which the layout's footer reads.
pub(crate) fn render_with(t: &impl Template, operator: &OperatorInfo) -> askama::Result<String> {
    let values: [(&str, &dyn std::any::Any); 1] = [("operator", operator)];
    t.render_with_values(&values)
}

/// Renders `t` with the operator's values of the request being served, or without any when it is
/// rendered outside a request.
pub(crate) fn render_html(t: &impl Template) -> askama::Result<String> {
    match OPERATOR.try_with(Arc::clone) {
        Ok(operator) => render_with(t, &operator),
        Err(_) => t.render(),
    }
}

/// A rendered page with `status`.
pub(crate) fn page(status: StatusCode, t: &impl Template) -> Response {
    match render_html(t) {
        Ok(html) => (status, Html(html)).into_response(),
        Err(e) => {
            tracing::error!(error = %e, "template failed");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

/// `303 See Other` to `to`.
pub(crate) fn see_other(to: &'static str) -> Response {
    Redirect::to(to).into_response()
}
