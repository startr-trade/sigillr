//! The end-session pages (FTR-009, RP-Initiated Logout 1.0): the confirmation, the result, and
//! the refusals. The provider (`sigillr-oidc::end_session`) decides what to show and handles the
//! decision; this module only renders.
//!
//! Sigillr keeps no sign-in session, so the confirmation asks only whether to end the relying
//! party's authorisation (its grant), and every page tells the person that on a shared computer
//! they should close the browser so it stops presenting their certificate.

use askama::Template;
use axum::response::Response;
use http::{HeaderValue, StatusCode, header};

use crate::pages::page;

/// The form name the confirmation's CSRF token is issued for.
pub const FORM_END_SESSION: &str = "end_session";

/// What the confirmation shows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EndSessionView {
    /// The client's name.
    pub client_name: String,
    /// The person's user_id.
    pub user_id: String,
    /// The host of the post-logout redirect URI, when one was given.
    pub return_host: Option<String>,
    /// The request's parameters, carried to the decision as hidden fields.
    pub hidden: Vec<(String, String)>,
    /// The form token.
    pub csrf: String,
}

/// Why an end-session request was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EndSessionError {
    /// No `id_token_hint`.
    NoHint,
    /// The hint, or the form, could not be read or verified.
    Unreadable,
    /// The certificate belongs to another identity than the hint names.
    OtherIdentity,
    /// The `post_logout_redirect_uri` is not registered, or the client is unknown.
    BadReturnAddress,
    /// The service cannot complete the request now.
    Unavailable,
}

#[derive(Template)]
#[template(path = "end_session_confirm.html")]
struct ConfirmPage<'a> {
    client_name: &'a str,
    user_id: &'a str,
    return_host: Option<&'a str>,
    hidden: &'a [(String, String)],
    csrf: &'a str,
}

#[derive(Template)]
#[template(path = "end_session_done.html")]
struct DonePage<'a> {
    client_name: &'a str,
    ended: bool,
}

#[derive(Template)]
#[template(path = "end_session_error.html")]
struct ErrorPage<'a> {
    title: &'a str,
    reason: &'a str,
}

fn no_store(mut res: Response) -> Response {
    res.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    res
}

/// The confirmation (`200`, `no-store`): the client, the user_id, the return host, End it and
/// Keep it.
pub fn confirm_page(v: &EndSessionView) -> Response {
    no_store(page(
        StatusCode::OK,
        &ConfirmPage {
            client_name: &v.client_name,
            user_id: &v.user_id,
            return_host: v.return_host.as_deref(),
            hidden: &v.hidden,
            csrf: &v.csrf,
        },
    ))
}

/// The result when there is no return address (`200`, `no-store`).
pub fn done_page(client_name: &str, ended: bool) -> Response {
    no_store(page(StatusCode::OK, &DonePage { client_name, ended }))
}

/// A refusal (`400`; `503` with `Retry-After` for [`EndSessionError::Unavailable`]). Never a
/// redirect.
pub fn error_page(why: EndSessionError) -> Response {
    let (status, title, reason) = match why {
        EndSessionError::NoHint => (
            StatusCode::BAD_REQUEST,
            "Sign-out request incomplete",
            "The service that sent you here did not say which authorisation to end.",
        ),
        EndSessionError::Unreadable => (
            StatusCode::BAD_REQUEST,
            "Sign-out request not accepted",
            "This sign-out request could not be read, or its form has expired.",
        ),
        EndSessionError::OtherIdentity => (
            StatusCode::BAD_REQUEST,
            "Another identity",
            "This certificate belongs to another identity than the one the service named.",
        ),
        EndSessionError::BadReturnAddress => (
            StatusCode::BAD_REQUEST,
            "Invalid return address",
            "The service that sent you here is unknown, or gave a return address it has not registered.",
        ),
        EndSessionError::Unavailable => (
            StatusCode::SERVICE_UNAVAILABLE,
            "Service unavailable",
            "This site cannot complete the request right now. Try again in a minute.",
        ),
    };
    let mut res = no_store(page(status, &ErrorPage { title, reason }));
    if status == StatusCode::SERVICE_UNAVAILABLE {
        res.headers_mut()
            .insert(header::RETRY_AFTER, HeaderValue::from_static("60"));
    }
    res
}

/// [`error_page`] with another status (the decision's expired form token is `403`).
pub fn error_page_with(status: StatusCode, why: EndSessionError) -> Response {
    let mut res = error_page(why);
    *res.status_mut() = status;
    res
}
