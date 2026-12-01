//! Binding life on the certificate host (FTR-022).
//!
//! - `GET/POST /me/unpark`: restoring a parked identity with an unrevoked key of it; the
//!   certificate is checked on its own, since a parked key has no login.
//! - `POST /me/provisional/cancel` (logged in, provisional): deletes the registration and its
//!   private data now, and frees the name if it was never used.
//! - [`identity_provisional`]: the answer of every publishing route to a provisional identity.

use askama::Template;
use axum::extract::{FromRequest, Request, State};
use axum::response::{IntoResponse, Response};
use axum::{Form, Json};
use http::StatusCode;
use serde::Deserialize;
use sigillr_account::park::{self, UnparkError};
use sigillr_account::provisional::{self, CancelError};
use sigillr_account::{LoggedIn, LoginNotice, Refusal};

use crate::AppState;
use crate::auth::{CertSession, RefusalPage, ocsp_staple, refusal_response, wants_json};
use crate::csrf;
use crate::pages::notice::{self as permanence, NoticeView};
use crate::pages::recover::when;
use crate::pages::{page, presented, see_other, sends_json};

/// The unpark form.
pub(crate) const FORM_UNPARK: &str = "unpark";

/// `403 identity_provisional`: the identity is not published yet, so nothing can be published
/// for it (a page, or with `json` the body `{"error", "message"}`).
pub(crate) fn identity_provisional(json: bool) -> Response {
    const MESSAGE: &str = "This identity is not published yet, so nothing can be published for it. Log in again from the date on your account page, or add a second key, to publish it.";
    if json {
        (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({ "error": "identity_provisional", "message": MESSAGE })),
        )
            .into_response()
    } else {
        page(
            StatusCode::FORBIDDEN,
            &RefusalPage {
                title: "Not published yet",
                reason: MESSAGE,
                next: "Nothing was published.",
                link: Some(("/me", "Back to your account")),
            },
        )
    }
}

/// Whether `who` logged in with a provisional registration's key.
pub(crate) fn is_provisional(who: &LoggedIn) -> bool {
    who.notices
        .iter()
        .any(|n| matches!(n, LoginNotice::Provisional { .. }))
}

#[derive(Template)]
#[template(path = "unpark.html")]
struct UnparkPage {
    user_id: String,
    parked_on: String,
    csrf: String,
    error: Option<String>,
    notice: Option<NoticeView>,
    permanence_line: &'static str,
}

/// The unpark form: the presented certificate, checked on its own, must be a parked identity's
/// key (else the login's refusal for it).
pub async fn unpark_show(State(st): State<AppState>, req: Request) -> Response {
    let (parts, _) = req.into_parts();
    let json = wants_json(&parts);
    let chain = presented(&parts);
    let staple = ocsp_staple(&parts);
    let checked = match st
        .login
        .certificate(chain.as_deref(), staple.as_deref())
        .await
    {
        Ok(c) => c,
        Err(r) => return refusal_response(&r, json),
    };
    let fp = checked.cert.fingerprint;
    match st.account.index.parked_key(&fp).await {
        Ok((Some(p), _)) => unpark_page(
            &st,
            &checked,
            &p.user_id,
            p.parked_at,
            None,
            None,
            StatusCode::OK,
        ),
        Ok((None, _)) => not_parked(json),
        Err(e) => {
            tracing::warn!(error = %e, "index unavailable: unpark form refused");
            refusal_response(&Refusal::Unavailable, json)
        }
    }
}

fn cert_session(c: &sigillr_account::CheckedCert) -> CertSession {
    CertSession {
        key_fingerprint: c.cert.fingerprint,
        cert_der_sha256: c.cert.cert_sha256,
    }
}

fn unpark_page(
    st: &AppState,
    checked: &sigillr_account::CheckedCert,
    user_id: &sigillr_model::UserId,
    parked_at: time::OffsetDateTime,
    error: Option<String>,
    notice: Option<NoticeView>,
    status: StatusCode,
) -> Response {
    page(
        status,
        &UnparkPage {
            user_id: user_id.as_str().to_owned(),
            parked_on: when(parked_at),
            csrf: csrf::issue(
                &st.csrf,
                &cert_session(checked),
                FORM_UNPARK,
                st.clock.now(),
            ),
            error,
            notice,
            permanence_line: permanence::line(),
        },
    )
}

fn not_parked(json: bool) -> Response {
    if json {
        (
            StatusCode::CONFLICT,
            Json(serde_json::json!({
                "error": "not_parked",
                "message": "This certificate's identity is not parked.",
            })),
        )
            .into_response()
    } else {
        see_other("/me")
    }
}

/// The unpark form's fields (or its JSON body).
#[derive(Debug, Default, Deserialize)]
pub struct UnparkForm {
    #[serde(default)]
    csrf: String,
    #[serde(default)]
    notice_ack: Option<String>,
    #[serde(default)]
    notice_version: Option<u32>,
    #[serde(default)]
    notice_sha256: Option<String>,
}

/// Restore a parked identity.
///
/// Restores the parked identity of the presented certificate's key: its records as they were,
/// and the key confirmed. Form or JSON.
#[utoipa::path(
    post,
    path = "/me/unpark",
    tag = "keys",
    operation_id = "unpark_my_identity",
    responses(
        (status = 200, description = "Restored", body = crate::api::binding::UnparkAnswer),
        (status = 403, description = "`key_revoked`, `not_registered` or the certificate's refusal (`certificate_expired`, ...)", body = crate::pages::signup::ErrorBody),
        (status = 409, description = "`not_parked`", body = crate::pages::signup::ErrorBody),
        (status = 422, description = "`notice_required`", body = crate::pages::signup::ErrorBody),
        (status = 503, description = "`registry_unavailable`", body = crate::pages::signup::ErrorBody)
    )
)]
pub async fn unpark_submit(State(st): State<AppState>, req: Request) -> Response {
    let (parts, body) = req.into_parts();
    let json = sends_json(&parts) || wants_json(&parts);
    let chain = presented(&parts);
    let staple = ocsp_staple(&parts);
    let checked = match st
        .login
        .certificate(chain.as_deref(), staple.as_deref())
        .await
    {
        Ok(c) => c,
        Err(r) => return refusal_response(&r, json),
    };
    let sent_json = sends_json(&parts);
    let req = Request::from_parts(parts, body);
    let form: UnparkForm = if sent_json {
        match Json::<UnparkForm>::from_request(req, &st).await {
            Ok(Json(f)) => f,
            Err(e) => return e.into_response(),
        }
    } else {
        match Form::<UnparkForm>::from_request(req, &st).await {
            Ok(Form(f)) => f,
            Err(e) => return e.into_response(),
        }
    };
    if !sent_json
        && csrf::verify(
            &st.csrf,
            &cert_session(&checked),
            FORM_UNPARK,
            &form.csrf,
            st.clock.now(),
        )
        .is_err()
    {
        return page(
            StatusCode::FORBIDDEN,
            &RefusalPage {
                title: "Form expired",
                reason: "This form has expired.",
                next: "Go back, reload the page and submit it again.",
                link: Some(("/me/unpark", "Reload")),
            },
        );
    }
    let ack = permanence::form_ack(
        form.notice_ack.as_deref(),
        form.notice_version,
        form.notice_sha256.as_deref(),
    );
    match park::unpark(&st.account, &checked, ack.as_ref()).await {
        Ok(u) if json => (
            StatusCode::OK,
            Json(serde_json::json!({
                "user_id": u.user_id.as_str(),
                "commit": u.commit.to_string(),
                "binding_until": sigillr_model::format::rfc3339(u.binding_until).unwrap_or_default(),
            })),
        )
            .into_response(),
        Ok(_) => see_other("/me"),
        Err(UnparkError::NotParked) => not_parked(json),
        Err(UnparkError::KeyRevoked) => refusal_response(&Refusal::KeyRevoked, json),
        Err(UnparkError::NotThisIdentity) => refusal_response(&Refusal::NotBound, json),
        Err(UnparkError::NoticeRequired(_)) if json => permanence::required_json(),
        Err(UnparkError::NoticeRequired(_)) => {
            match st.account.index.parked_key(&checked.cert.fingerprint).await {
                Ok((Some(p), _)) => unpark_page(
                    &st,
                    &checked,
                    &p.user_id,
                    p.parked_at,
                    Some(
                        "Nothing was published. Read the notice, tick the box to acknowledge it, and submit the form again."
                            .to_owned(),
                    ),
                    Some(NoticeView::current(true)),
                    StatusCode::UNPROCESSABLE_ENTITY,
                ),
                _ => refusal_response(&Refusal::Unavailable, json),
            }
        }
        Err(UnparkError::Store(e)) => {
            tracing::warn!(error = %e, "registry write failed: identity not restored");
            if json {
                (
                    StatusCode::SERVICE_UNAVAILABLE,
                    Json(serde_json::json!({ "error": "registry_unavailable" })),
                )
                    .into_response()
            } else {
                refusal_response(&Refusal::Unavailable, false)
            }
        }
    }
}

/// Cancel a provisional registration.
///
/// Deletes the logged-in provisional registration and its private data now; its name is freed
/// unless it was used.
#[utoipa::path(
    post,
    path = "/me/provisional/cancel",
    tag = "registration",
    operation_id = "cancel_my_registration",
    responses(
        (status = 200, description = "Cancelled", body = crate::api::binding::CancelAnswer),
        (status = 409, description = "`not_provisional`: the identity is published", body = crate::pages::signup::ErrorBody),
        (status = 503, description = "The private store is unavailable", body = crate::pages::signup::ErrorBody)
    )
)]
pub async fn provisional_cancel(
    State(st): State<AppState>,
    who: LoggedIn,
    req: Request,
) -> Response {
    let (parts, _) = req.into_parts();
    let json = sends_json(&parts) || wants_json(&parts);
    if !is_provisional(&who) {
        return not_provisional(json);
    }
    match provisional::cancel(&st.account, &who.user_id).await {
        Ok(()) if json => (
            StatusCode::OK,
            Json(serde_json::json!({ "user_id": who.user_id.as_str(), "cancelled": true })),
        )
            .into_response(),
        Ok(()) => see_other("/"),
        Err(CancelError::NotProvisional) => not_provisional(json),
        Err(CancelError::Private(e)) => {
            tracing::warn!(error = %e, "private store unavailable: registration not cancelled");
            refusal_response(&Refusal::Unavailable, json)
        }
    }
}

fn not_provisional(json: bool) -> Response {
    if json {
        (
            StatusCode::CONFLICT,
            Json(serde_json::json!({
                "error": "not_provisional",
                "message": "This identity is published; there is no registration to cancel.",
            })),
        )
            .into_response()
    } else {
        see_other("/me")
    }
}
