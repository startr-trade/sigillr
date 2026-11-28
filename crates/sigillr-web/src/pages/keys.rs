//! Adding a key (R-3): the ticket, claim and confirm pages.
//!
//! - `POST /me/keys/tickets` (bound key A): opens a ticket and shows its id, its code and the
//!   claim link.
//! - `GET/POST /keys/claim` (new certificate B): the ticket id (from the link, or typed) and the
//!   code. An unknown, expired or void ticket and a wrong code get the same refusal, so the page
//!   does not reveal which ids exist.
//! - `POST /me/keys/tickets/{id}/confirm` and `/reject` (A again): one commit binds B, or the
//!   ticket is rejected. Another identity gets `403 wrong_identity` and nothing is committed.

use askama::Template;
use axum::extract::{FromRequest, FromRequestParts, Path, Query, Request, State};
use axum::response::{IntoResponse, Response};
use axum::{Form, Json};
use http::{HeaderMap, StatusCode, header};
use serde::{Deserialize, Serialize};
use sigillr_account::{
    CheckedCert, LoggedIn, Refusal, TicketError, TicketId, claim, confirm, open_ticket, reject,
};
use sigillr_pki::fingerprint::short;
use time::macros::format_description;
use utoipa::ToSchema;

use crate::AppState;
use crate::auth::{CertSession, RefusalPage, ocsp_staple, refusal_response};
use crate::csrf;
use crate::pages::notice;
use crate::pages::signup::ErrorBody;
use crate::pages::{page, presented, see_other, sends_json};

/// The form opening a ticket (on `/me`).
pub(crate) const FORM_OPEN: &str = "key_ticket";
/// The confirm and reject forms (on `/me`).
pub(crate) const FORM_CONFIRM: &str = "key_confirm";
/// The confirm form: its CSRF token and, while the identity has not acknowledged the current
/// permanence notice, the acknowledgement (FEAT-037).
#[derive(Debug, Deserialize)]
pub struct ConfirmForm {
    #[serde(default)]
    csrf: String,
    #[serde(default)]
    notice_ack: Option<String>,
    #[serde(default)]
    notice_version: Option<u32>,
    #[serde(default)]
    notice_sha256: Option<String>,
}

/// The claim form.
const FORM_CLAIM: &str = "key_claim";

/// The one refusal for a claim that matches no open ticket.
const NO_MATCH: &str = "No open ticket matches this ticket id and code. Check both, or open a new ticket with your registered certificate.";

/// The CSRF session of a logged-in request.
pub(crate) fn session_of(who: &LoggedIn) -> CertSession {
    CertSession {
        key_fingerprint: who.key_fingerprint,
        cert_der_sha256: who.cert_der_sha256,
    }
}

#[derive(Template)]
#[template(path = "key_ticket.html")]
struct TicketPage {
    ticket: String,
    code: String,
    expires: String,
    /// The pending-recovery banner (FEAT-033).
    recovery: Option<crate::pages::recover::RecoveryNotice>,
}

#[derive(Template)]
#[template(path = "key_claim.html")]
struct ClaimPage {
    fingerprint: String,
    csrf: String,
    ticket: String,
    claimed: bool,
    error: Option<&'static str>,
}

/// A form carrying only its CSRF token.
#[derive(Debug, Deserialize)]
pub struct TokenForm {
    #[serde(default)]
    csrf: String,
}

/// The claim form.
#[derive(Debug, Deserialize)]
struct ClaimForm {
    #[serde(default)]
    ticket: String,
    #[serde(default)]
    code: String,
    #[serde(default)]
    csrf: String,
}

/// The JSON body of a claim.
#[derive(Debug, Deserialize, ToSchema)]
pub struct ClaimJson {
    /// The ticket id, as the opening identity shows it.
    ticket: String,
    /// The ticket's one-time code.
    code: String,
}

/// The `200` body of a JSON claim.
#[derive(Debug, Serialize, ToSchema)]
pub struct ClaimDone {
    /// Always `true`: the ticket now waits for the opening identity's confirmation.
    claimed: bool,
}

/// `?ticket=<id>` on the claim link.
#[derive(Debug, Deserialize)]
pub struct ClaimQuery {
    #[serde(default)]
    ticket: String,
}

fn message(status: StatusCode, title: &str, reason: &str, next: &str) -> Response {
    page(
        status,
        &RefusalPage {
            title,
            reason,
            next,
            link: Some(("/me", "Back to your account")),
        },
    )
}

fn form_expired() -> Response {
    message(
        StatusCode::FORBIDDEN,
        "Form expired",
        "This form has expired.",
        "Go back, reload the page and submit it again.",
    )
}

/// `POST /me/keys/tickets`: opens a ticket for the logged-in identity.
pub async fn open(State(st): State<AppState>, who: LoggedIn, Form(f): Form<TokenForm>) -> Response {
    let now = st.clock.now();
    if csrf::verify(&st.csrf, &session_of(&who), FORM_OPEN, &f.csrf, now).is_err() {
        return form_expired();
    }
    match open_ticket(&st.account, &who).await {
        Ok((id, code)) => {
            let expires = (now + st.account.cfg.key_ticket_ttl)
                .format(format_description!(
                    "[year]-[month]-[day] [hour]:[minute] UTC"
                ))
                .unwrap_or_default();
            page(
                StatusCode::OK,
                &TicketPage {
                    ticket: id.to_string(),
                    code: code.as_str().to_owned(),
                    expires,
                    recovery: crate::pages::recover::notice(&st, &who),
                },
            )
        }
        Err(e) => ticket_error(e, false),
    }
}

/// What the claim pages share: the presented certificate, checked.
async fn claimer(
    st: &AppState,
    parts: &mut http::request::Parts,
    json: bool,
) -> Result<(CertSession, CheckedCert), Box<Response>> {
    let session = CertSession::from_request_parts(parts, st)
        .await
        .map_err(|mut r| {
            r.json |= json;
            Box::new(r.into_response())
        })?;
    let checked = st
        .login
        .certificate(presented(parts).as_deref(), ocsp_staple(parts).as_deref())
        .await
        .map_err(|r| Box::new(refusal_response(&r, json)))?;
    Ok((session, checked))
}

fn claim_page(
    st: &AppState,
    session: &CertSession,
    status: StatusCode,
    ticket: String,
    claimed: bool,
    error: Option<&'static str>,
) -> Response {
    page(
        status,
        &ClaimPage {
            fingerprint: short(&session.key_fingerprint),
            csrf: csrf::issue(&st.csrf, session, FORM_CLAIM, st.clock.now()),
            ticket,
            claimed,
            error,
        },
    )
}

/// `GET /keys/claim`: the claim form, the ticket id filled from `?ticket=`.
pub async fn claim_form(
    State(st): State<AppState>,
    Query(q): Query<ClaimQuery>,
    req: Request,
) -> Response {
    let (mut parts, _) = req.into_parts();
    let (session, _) = match claimer(&st, &mut parts, false).await {
        Ok(c) => c,
        Err(r) => return *r,
    };
    claim_page(&st, &session, StatusCode::OK, q.ticket, false, None)
}

/// `POST /keys/claim`: claims the ticket with the code for the presented certificate's key.
/// The form (with its CSRF token) answers with a page; a JSON body
/// (`{"ticket": …, "code": …}`) answers `200 {"claimed": true}`. An unknown, voided or expired
/// ticket, a malformed id and a wrong code all answer `403 {"error": "no_matching_ticket"}`.
#[utoipa::path(
    post,
    path = "/keys/claim",
    tag = "registration",
    operation_id = "claim_key_ticket",
    request_body(content = ClaimJson, content_type = "application/json"),
    responses(
        (status = 200, description = "Claimed: the key of the presented certificate waits for the opening identity's confirmation", body = ClaimDone),
        (status = 403, description = "The certificate is not acceptable, or no open ticket matches the id and code (`no_matching_ticket`, the same answer for every cause)", body = ErrorBody),
        (status = 409, description = "`already_registered`: the presented key is already bound", body = ErrorBody),
        (status = 503, description = "The registry or index is unavailable", body = ErrorBody)
    )
)]
pub async fn claim_submit(State(st): State<AppState>, req: Request) -> Response {
    let (mut parts, body) = req.into_parts();
    let json = sends_json(&parts);
    let (session, checked) = match claimer(&st, &mut parts, json).await {
        Ok(c) => c,
        Err(r) => return *r,
    };
    let req = Request::from_parts(parts, body);
    if json {
        let b = match Json::<ClaimJson>::from_request(req, &st).await {
            Ok(Json(b)) => b,
            Err(e) => return e.into_response(),
        };
        let Ok(id) = b.ticket.parse::<TicketId>() else {
            return no_match_json();
        };
        return match claim(&st.account, checked, id, &b.code).await {
            Ok(_) => Json(serde_json::json!({ "claimed": true })).into_response(),
            Err(TicketError::NotFound | TicketError::Expired | TicketError::TooManyAttempts) => {
                no_match_json()
            }
            Err(e) => ticket_error(e, true),
        };
    }
    let f = match Form::<ClaimForm>::from_request(req, &st).await {
        Ok(Form(f)) => f,
        Err(e) => return e.into_response(),
    };
    if csrf::verify(&st.csrf, &session, FORM_CLAIM, &f.csrf, st.clock.now()).is_err() {
        return claim_page(
            &st,
            &session,
            StatusCode::FORBIDDEN,
            f.ticket,
            false,
            Some("This form has expired. Please submit it again."),
        );
    }
    // An id that is not a UUID names no ticket: the same refusal as a wrong code.
    let Ok(id) = f.ticket.parse::<TicketId>() else {
        return claim_page(
            &st,
            &session,
            StatusCode::FORBIDDEN,
            f.ticket,
            false,
            Some(NO_MATCH),
        );
    };
    match claim(&st.account, checked, id, &f.code).await {
        Ok(_) => claim_page(&st, &session, StatusCode::OK, f.ticket, true, None),
        Err(TicketError::NotFound | TicketError::Expired | TicketError::TooManyAttempts) => {
            claim_page(
                &st,
                &session,
                StatusCode::FORBIDDEN,
                f.ticket,
                false,
                Some(NO_MATCH),
            )
        }
        Err(TicketError::AlreadyBound) => claim_page(
            &st,
            &session,
            StatusCode::CONFLICT,
            f.ticket,
            false,
            Some("This certificate's key is already registered, so it cannot be added."),
        ),
        Err(e) => ticket_error(e, false),
    }
}

/// The one JSON refusal for a claim that matches no open ticket.
fn no_match_json() -> Response {
    (
        StatusCode::FORBIDDEN,
        Json(serde_json::json!({ "error": "no_matching_ticket", "message": NO_MATCH })),
    )
        .into_response()
}

/// `POST /me/keys/tickets/{id}/confirm`: binds the claimed key to the logged-in identity.
pub async fn confirm_ticket(
    State(st): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    who: LoggedIn,
    Form(f): Form<ConfirmForm>,
) -> Response {
    if csrf::verify(
        &st.csrf,
        &session_of(&who),
        FORM_CONFIRM,
        &f.csrf,
        st.clock.now(),
    )
    .is_err()
    {
        return form_expired();
    }
    let json = accepts_json(&headers);
    let Ok(id) = id.parse::<TicketId>() else {
        return ticket_error(TicketError::NotFound, json);
    };
    let ack = notice::form_ack(
        f.notice_ack.as_deref(),
        f.notice_version,
        f.notice_sha256.as_deref(),
    );
    match confirm(&st.account, &who, id, ack.as_ref()).await {
        Ok(_) => see_other("/me"),
        // FEAT-037: nothing was published; /me again, the notice highlighted.
        Err(TicketError::NoticeRequired(_)) if json => notice::required_json(),
        Err(TicketError::NoticeRequired(_)) => {
            crate::pages::me::render(&st, &who, StatusCode::UNPROCESSABLE_ENTITY, true).await
        }
        Err(e) => ticket_error(e, json),
    }
}

/// `POST /me/keys/tickets/{id}/reject`: rejects the ticket.
pub async fn reject_ticket(
    State(st): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    who: LoggedIn,
    Form(f): Form<TokenForm>,
) -> Response {
    if csrf::verify(
        &st.csrf,
        &session_of(&who),
        FORM_CONFIRM,
        &f.csrf,
        st.clock.now(),
    )
    .is_err()
    {
        return form_expired();
    }
    let json = accepts_json(&headers);
    let Ok(id) = id.parse::<TicketId>() else {
        return ticket_error(TicketError::NotFound, json);
    };
    match reject(&st.account, &who, id).await {
        Ok(()) => see_other("/me"),
        Err(e) => ticket_error(e, json),
    }
}

/// True when `Accept` asks for JSON.
fn accepts_json(headers: &HeaderMap) -> bool {
    headers
        .get(header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.contains("application/json"))
}

/// The answer for a ticket step that failed on the bound key's side: a page, or with `json`
/// the body `{"error": code}`.
fn ticket_error(e: TicketError, json: bool) -> Response {
    let (status, code, title, reason, next) = match e {
        TicketError::Refused(r) => return refusal_response(&r, json),
        TicketError::NoticeRequired(_) if json => return notice::required_json(),
        TicketError::NoticeRequired(_) => (
            StatusCode::UNPROCESSABLE_ENTITY,
            "notice_required",
            "Acknowledge the permanence notice",
            "Nothing was published.",
            "Confirm the key on your account page and tick the box to acknowledge the notice.",
        ),
        TicketError::Store(err) => {
            tracing::warn!(error = %err, "registry write failed: key not added");
            return refusal_response(&Refusal::Unavailable, json);
        }
        TicketError::WrongIdentity => (
            StatusCode::FORBIDDEN,
            "wrong_identity",
            "Wrong identity",
            "This ticket belongs to another identity. Nothing was changed.",
            "Confirm a ticket with a certificate of the identity that opened it.",
        ),
        TicketError::AlreadyBound => (
            StatusCode::CONFLICT,
            "already_registered",
            "Key already registered",
            "The claimed key is already registered. Nothing was changed.",
            "Open a new ticket for another certificate.",
        ),
        TicketError::NotFound | TicketError::Expired | TicketError::TooManyAttempts => (
            StatusCode::NOT_FOUND,
            "ticket_not_found",
            "No such ticket",
            "This ticket is not waiting for confirmation: it was used, rejected or has expired.",
            "Open a new ticket.",
        ),
    };
    if json {
        (status, Json(serde_json::json!({ "error": code }))).into_response()
    } else {
        message(status, title, reason, next)
    }
}
