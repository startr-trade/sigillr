//! The authorisations pages (FEAT-027): the list of the services the person signed into with
//! Sigillr, and the confirmation of a revoke. The provider (`sigillr-oidc::authorisations`)
//! reads the grants and the client names and handles the revoke; this module only renders.

use askama::Template;
use axum::response::Response;
use http::{HeaderValue, StatusCode, header};

use crate::pages::page;

/// The form token's form name of the revoke (`csrf::issue` and `csrf::verify`).
pub const FORM_AUTHORISATION_REVOKE: &str = "authorisation_revoke";

/// One authorisation as shown, every value already in words.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorisationRow {
    /// The client's id (the revoke path segment).
    pub client_id: String,
    /// The client's name.
    pub client_name: String,
    /// The host of the client's redirect URI; empty when unknown.
    pub redirect_host: String,
    /// The approved scopes, in words.
    pub scopes: Vec<String>,
    /// When the person consented.
    pub consented: String,
    /// When the authorisation was last used.
    pub last_used: String,
}

#[derive(Template)]
#[template(path = "authorisations.html")]
struct ListPage<'a> {
    /// Each row with its revoke page's path.
    rows: Vec<(&'a AuthorisationRow, String)>,
    banner: Option<&'a str>,
}

#[derive(Template)]
#[template(path = "authorisation_revoke.html")]
struct ConfirmPage<'a> {
    row: &'a AuthorisationRow,
    action: String,
    csrf: &'a str,
}

/// A refusal on these pages (the shared refusal layout).
#[derive(Template)]
#[template(path = "refusal.html")]
struct RefusedPage<'a> {
    title: &'a str,
    reason: &'a str,
    next: &'a str,
    link: Option<(&'a str, &'a str)>,
}

/// Why a page of these refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RefusedWhy {
    /// No live authorisation of that client (`404`).
    NotFound,
    /// The form token is missing, wrong or expired (`403`).
    FormExpired,
    /// The private store cannot be reached (`503`, `Retry-After: 60`).
    Unavailable,
}

fn no_store(mut res: Response) -> Response {
    res.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    res
}

/// `GET /me/authorisations`: `200`, `no-store`; `banner` after a revoke.
pub fn list_page(rows: &[AuthorisationRow], banner: Option<&str>) -> Response {
    let rows = rows
        .iter()
        .map(|r| (r, revoke_path(&r.client_id)))
        .collect();
    no_store(page(StatusCode::OK, &ListPage { rows, banner }))
}

/// `GET /me/authorisations/{client_id}/revoke`: `200`, `no-store`.
pub fn confirm_page(row: &AuthorisationRow, csrf: &str) -> Response {
    let action = revoke_path(&row.client_id);
    no_store(page(StatusCode::OK, &ConfirmPage { row, action, csrf }))
}

/// The refusal page for `why`, `no-store`.
pub fn refused_page(why: RefusedWhy) -> Response {
    let (status, title, reason, next) = match why {
        RefusedWhy::NotFound => (
            StatusCode::NOT_FOUND,
            "No such authorisation",
            "This service is not signed in with your Sigillr identity, or its access was already revoked.",
            "Nothing was changed.",
        ),
        RefusedWhy::FormExpired => (
            StatusCode::FORBIDDEN,
            "Form expired",
            "This form could not be checked, or it has expired.",
            "Nothing was changed. Open the authorised services again and retry.",
        ),
        RefusedWhy::Unavailable => (
            StatusCode::SERVICE_UNAVAILABLE,
            "Service unavailable",
            "This site cannot complete the request right now.",
            "Nothing was changed. Try again in a minute.",
        ),
    };
    let mut res = no_store(page(
        status,
        &RefusedPage {
            title,
            reason,
            next,
            link: Some(("/me/authorisations", "Back to authorised services")),
        },
    ));
    if status == StatusCode::SERVICE_UNAVAILABLE {
        res.headers_mut()
            .insert(header::RETRY_AFTER, HeaderValue::from_static("60"));
    }
    res
}

/// `/me/authorisations/{client_id}/revoke`, the id percent-encoded as one path segment (every
/// byte but RFC 3986's unreserved characters).
pub fn revoke_path(client_id: &str) -> String {
    let mut out = String::from("/me/authorisations/");
    for b in client_id.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out.push_str("/revoke");
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn revoke_path_encodes_one_segment() {
        assert_eq!(
            revoke_path("rp-1.a_b~"),
            "/me/authorisations/rp-1.a_b~/revoke"
        );
        assert_eq!(revoke_path("a/b c"), "/me/authorisations/a%2Fb%20c/revoke");
    }
}
