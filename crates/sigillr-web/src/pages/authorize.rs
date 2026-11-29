//! The OIDC authorisation screens (FEAT-019): the consent screen and the authorisation error
//! page. The provider (`sigillr-oidc::authorize`) decides what to show and handles the
//! decision; this module only renders, so the web crate does not depend on the provider.
//!
//! The screen follows the layout: the client's name and redirect host, the scopes in words,
//! the user_id, the notices, a 6-digit field when a second factor is needed, Approve and Deny.

use askama::Template;
use axum::response::{IntoResponse, Response};
use http::{HeaderValue, StatusCode, header};
use sigillr_account::Refusal;

use crate::auth::wording;
use crate::pages::page;
use crate::pages::recover::RecoveryNotice;

/// The form name the screen's CSRF token is issued for.
pub const FORM_AUTHORIZE: &str = "authorize";

/// What the consent screen shows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConsentView {
    /// The client's name.
    pub client_name: String,
    /// The host of the redirect URI.
    pub redirect_host: String,
    /// The scopes, in words.
    pub scopes: Vec<&'static str>,
    /// The person's user_id.
    pub user_id: String,
    /// Notices (a pending disable).
    pub notices: Vec<String>,
    /// The pending-recovery banner, as every logged-in page shows it (FEAT-033).
    pub recovery: Option<RecoveryNotice>,
    /// Whether the 6-digit field is shown.
    pub needs_otp: bool,
    /// The authorisation transaction's id.
    pub txn: String,
    /// The form token.
    pub csrf: String,
}

#[derive(Template)]
#[template(path = "consent.html")]
struct ConsentPage<'a> {
    client_name: &'a str,
    redirect_host: &'a str,
    scopes: &'a [&'static str],
    user_id: &'a str,
    notices: &'a [String],
    recovery: Option<&'a RecoveryNotice>,
    needs_otp: bool,
    txn: &'a str,
    csrf: &'a str,
}

#[derive(Template)]
#[template(path = "consent_needs_second_factor.html")]
struct SecondFactorSetupPage<'a> {
    client_name: &'a str,
    redirect_host: &'a str,
}

#[derive(Template)]
#[template(path = "authorize_error.html")]
struct ErrorPage<'a> {
    title: &'a str,
    reason: &'a str,
    next: &'a str,
    back: Option<&'a str>,
}

/// The words for a scope on the screen.
pub fn scope_words(scope: &str) -> &'static str {
    match scope {
        "openid" => "know your Sigillr user_id",
        "offline_access" => "stay signed in when you are away",
        _ => "an access this site does not grant",
    }
}

/// The consent screen (`200`).
pub fn consent_page(v: &ConsentView) -> Response {
    page(
        StatusCode::OK,
        &ConsentPage {
            client_name: &v.client_name,
            redirect_host: &v.redirect_host,
            scopes: &v.scopes,
            user_id: &v.user_id,
            notices: &v.notices,
            recovery: v.recovery.as_ref(),
            needs_otp: v.needs_otp,
            txn: &v.txn,
            csrf: &v.csrf,
        },
    )
}

/// The consent screen when the application requires a second factor and the person has none
/// set up (`200`): it says so and links to `/me/2fa`; it has no Approve control and no form.
pub fn second_factor_setup_page(client_name: &str, redirect_host: &str) -> Response {
    page(
        StatusCode::OK,
        &SecondFactorSetupPage {
            client_name,
            redirect_host,
        },
    )
}

/// An authorisation error page with `status`, and a link back to the client when there is a
/// redirect URI to send the person to. Never a redirect: an unknown client or a redirect URI
/// that does not match is shown here (Core §3.1.2.6).
pub fn error_page(
    status: StatusCode,
    title: &str,
    reason: &str,
    next: &str,
    back: Option<&str>,
) -> Response {
    let mut res = page(
        status,
        &ErrorPage {
            title,
            reason,
            next,
            back,
        },
    );
    if status == StatusCode::SERVICE_UNAVAILABLE {
        res.headers_mut()
            .insert(header::RETRY_AFTER, HeaderValue::from_static("60"));
    }
    res
}

/// A refused certificate login at authorisation: the refusal's page (`403`, or `503` for an
/// unknown CA status) with a link back to the client carrying `error=access_denied` (or
/// `temporarily_unavailable`); with `json`, the body `{"error": code}`.
pub fn login_refused_page(r: &Refusal, back: Option<&str>, json: bool) -> Response {
    if json {
        let mut res = (
            r.http_status(),
            axum::Json(serde_json::json!({ "error": r.code() })),
        )
            .into_response();
        if r.http_status() == StatusCode::SERVICE_UNAVAILABLE {
            res.headers_mut()
                .insert(header::RETRY_AFTER, HeaderValue::from_static("60"));
        }
        return res;
    }
    let (title, reason, next, _) = wording(r);
    error_page(r.http_status(), title, reason, next, back)
}
