//! `GET /certificates`: how to make, import and keep a certificate (FEAT-038). It needs no
//! certificate and sets no cookie, so a person who has none can read it.

use askama::Template;
use axum::extract::State;
use axum::response::Response;
use http::StatusCode;

use crate::AppState;
use crate::content;
use crate::pages::page;

#[derive(Template)]
#[template(path = "certificates.html")]
struct CertificatesPage {
    /// The rendered content with the instance's host in its commands.
    content: String,
}

/// `GET /certificates`: the rendered instructions, `{{host}}` being the certificate host.
pub async fn show(State(st): State<AppState>) -> Response {
    page(
        StatusCode::OK,
        &CertificatesPage {
            content: content::signup_content().html_for(content::host_of(&st.origins.cert)),
        },
    )
}
