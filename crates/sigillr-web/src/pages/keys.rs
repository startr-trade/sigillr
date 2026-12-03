//! Adding a key (R-3): the ticket, claim and confirm pages.
//!
//! - `POST /me/keys/tickets` (bound key A): opens a ticket and shows its id, its code and the
//!   claim link.
//! - `GET/POST /keys/claim` (new certificate B): the ticket id (from the link, or typed) and the
//!   code. An unknown, expired or void ticket and a wrong code get the same refusal, so the page
//!   does not reveal which ids exist.
//! - `POST /me/keys/tickets/{id}/confirm` and `/reject` (A again): one commit binds B, or the
//!   ticket is rejected. Another identity gets `403 wrong_identity` and nothing is committed.
//! - `GET/POST /keys/renew` (FTR-011): a renewed certificate over a bound key records its new
//!   validity in one `renew` op, when the person confirms it. Nothing is written on a GET.

use askama::Template;
use axum::extract::{FromRequest, FromRequestParts, Path, Query, Request, State};
use axum::response::{IntoResponse, Response};
use axum::{Form, Json};
use http::{HeaderMap, StatusCode, header};
use serde::{Deserialize, Serialize};
use sigillr_account::key_revocation::{
    HolderReason, KeyRevokeError, mark_compromised, plan_mark, plan_user_revoke, revoke_key,
};
use sigillr_account::{
    CheckedCert, LoggedIn, Refusal, RenewError, RenewRequest, RenewalCandidate, TicketError,
    TicketId, claim, confirm, open_ticket, reject, renew,
};
use sigillr_model::{Fingerprint, Issuer};
use sigillr_pki::fingerprint::short;
use time::macros::format_description;
use utoipa::ToSchema;

use crate::AppState;
use crate::api::key_revocation::path_fingerprint;
use crate::auth::{CertSession, RefusalPage, ocsp_staple, refusal_response};
use crate::csrf;
use crate::pages::notice::{self, NoticeView};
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
    /// The claim page's full address on the certificate host, to open on another device (FTR-020).
    claim_url: String,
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

/// The claim page's full address for `ticket` (URL-safe) on the certificate host, where the
/// claim page lives (FTR-020).
fn claim_url(origins: &crate::Origins, ticket: &str) -> String {
    format!("{}/keys/claim?ticket={ticket}", origins.cert)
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

/// `422` for a key the registry refused because the identity is at a record cap (FTR-032):
/// the cap's text, in a page or, with `json`, `{"error": "record_cap", "detail": text}`.
fn cap_refusal(text: &str, json: bool) -> Response {
    if json {
        (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(serde_json::json!({ "error": "record_cap", "detail": text })),
        )
            .into_response()
    } else {
        message(
            StatusCode::UNPROCESSABLE_ENTITY,
            "At the most a record may hold",
            text,
            "Nothing was changed. Revoked keys count too: their records stay in the registry.",
        )
    }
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
                    claim_url: claim_url(&st.origins, &id.to_string()),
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
        TicketError::NotPublished => {
            return crate::pages::lifecycle::identity_provisional(json);
        }
        TicketError::NoticeRequired(_) if json => return notice::required_json(),
        TicketError::NoticeRequired(_) => (
            StatusCode::UNPROCESSABLE_ENTITY,
            "notice_required",
            "Acknowledge the permanence notice",
            "Nothing was published.",
            "Confirm the key on your account page and tick the box to acknowledge the notice.",
        ),
        TicketError::Store(err) => {
            if let Some(text) = sigillr_account::cap_text(&err) {
                return cap_refusal(&text, json);
            }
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

// ---- FTR-011: renewing a key's validity ----

/// The renew form.
const FORM_RENEW: &str = "key_renew";

#[derive(Template)]
#[template(path = "key_renew.html")]
struct RenewPage {
    fingerprint: String,
    fingerprint_full: String,
    recorded_not_after: String,
    presented_not_after: String,
    /// `(from, to)` when the issuer changes.
    issuer_change: Option<(String, String)>,
    csrf: String,
    /// The full permanence notice and its checkbox, while the identity has not acknowledged
    /// the current version (FEAT-037).
    notice: Option<notice::NoticeView>,
    permanence_line: &'static str,
}

/// The renew form's fields.
#[derive(Debug, Deserialize)]
struct RenewForm {
    #[serde(default)]
    csrf: String,
    #[serde(default)]
    fingerprint: String,
    #[serde(default)]
    notice_ack: Option<String>,
    #[serde(default)]
    notice_version: Option<u32>,
    #[serde(default)]
    notice_sha256: Option<String>,
}

/// The JSON body of a renewal.
#[derive(Debug, Deserialize, ToSchema)]
pub struct RenewJson {
    /// The key to renew: the presented certificate's fingerprint (`sha256:…`).
    fingerprint: String,
    /// The version of the permanence notice acknowledged (`GET /notice/permanence`), when the
    /// identity has not acknowledged the current one; with `notice_sha256`.
    #[serde(default)]
    notice_version: Option<u32>,
    /// The `sha256` of the acknowledged notice's text.
    #[serde(default)]
    notice_sha256: Option<String>,
}

/// The `200` body of a JSON renewal.
#[derive(Debug, Serialize, ToSchema)]
pub struct KeyRenewDone {
    /// The key renewed.
    fingerprint: String,
    /// The key record's end of validity now (RFC 3339).
    not_after: String,
    /// The renew commit; `null` when the record was already current.
    commit: Option<String>,
}

fn issuer_text(i: &Issuer) -> String {
    match i {
        Issuer::SelfSigned => "self-signed".to_owned(),
        Issuer::Ca { dn } => dn.clone(),
    }
}

fn day(t: time::OffsetDateTime) -> String {
    t.format(format_description!("[year]-[month]-[day]"))
        .unwrap_or_default()
}

/// What the renew pages share: the CSRF session and the renewal the certificate offers.
async fn renewer(
    st: &AppState,
    parts: &mut http::request::Parts,
    json: bool,
) -> Result<(CertSession, RenewalCandidate), Box<Response>> {
    let session = CertSession::from_request_parts(parts, st)
        .await
        .map_err(|mut r| {
            r.json |= json;
            Box::new(r.into_response())
        })?;
    let cand = st
        .login
        .renewal(presented(parts).as_deref(), ocsp_staple(parts).as_deref())
        .await
        .map_err(|r| Box::new(refusal_response(&r, json)))?;
    Ok((session, cand))
}

async fn renew_page(
    st: &AppState,
    session: &CertSession,
    cand: &RenewalCandidate,
    status: StatusCode,
    highlight: bool,
) -> Response {
    let o = &cand.offer;
    let shown = if highlight || notice::needed(st, &cand.user_id).await {
        Some(notice::NoticeView::current(highlight))
    } else {
        None
    };
    page(
        status,
        &RenewPage {
            fingerprint: short(&o.fingerprint),
            fingerprint_full: o.fingerprint.to_string(),
            recorded_not_after: day(o.recorded_not_after),
            presented_not_after: day(o.presented_not_after),
            issuer_change: (o.recorded_issuer != o.presented_issuer).then(|| {
                (
                    issuer_text(&o.recorded_issuer),
                    issuer_text(&o.presented_issuer),
                )
            }),
            csrf: csrf::issue(&st.csrf, session, FORM_RENEW, st.clock.now()),
            notice: shown,
            permanence_line: notice::line(),
        },
    )
}

/// `GET /keys/renew`: what a renewal of the presented certificate's key would publish, and the
/// button that does it. Writes nothing.
pub async fn renew_form(State(st): State<AppState>, req: Request) -> Response {
    let (mut parts, _) = req.into_parts();
    let (session, cand) = match renewer(&st, &mut parts, false).await {
        Ok(c) => c,
        Err(r) => return *r,
    };
    renew_page(&st, &session, &cand, StatusCode::OK, false).await
}

/// `POST /keys/renew`: records the presented certificate's later validity (and its issuer) on
/// its bound key, in one signed `renew` op. The certificate must be over the key the body
/// names, pass the sign-up checks, and end later than the record. The form answers `303` to
/// `/me`; a JSON body (`{"fingerprint": …}`, with the notice acknowledgement while the identity
/// has not acknowledged the current version) answers `200`, with `commit: null` when the record
/// was already current.
#[utoipa::path(
    post,
    path = "/keys/renew",
    tag = "registration",
    operation_id = "renew_key",
    request_body(content = RenewJson, content_type = "application/json"),
    responses(
        (status = 200, description = "Renewed (or already current): the key record's new end of validity", body = KeyRenewDone),
        (status = 403, description = "The certificate is not acceptable, its key is not bound or is revoked, or it does not extend the record (`not_renewable`)", body = ErrorBody),
        (status = 409, description = "`renewal_mismatch`: the body names another key than the presented certificate's", body = ErrorBody),
        (status = 422, description = "`notice_required`: the current permanence notice must be acknowledged first", body = ErrorBody),
        (status = 503, description = "The registry, index, private store or audit sink is unavailable", body = ErrorBody)
    )
)]
pub async fn renew_submit(State(st): State<AppState>, req: Request) -> Response {
    let (mut parts, body) = req.into_parts();
    let json = sends_json(&parts);
    let (session, cand) = match renewer(&st, &mut parts, json).await {
        Ok(c) => c,
        Err(r) => return *r,
    };
    let req = Request::from_parts(parts, body);
    let (fingerprint, ack) = if json {
        let b = match Json::<RenewJson>::from_request(req, &st).await {
            Ok(Json(b)) => b,
            Err(e) => return e.into_response(),
        };
        let ack = match (b.notice_version, b.notice_sha256) {
            (Some(version), Some(sha256)) => Some(sigillr_account::NoticeAck { version, sha256 }),
            _ => None,
        };
        (b.fingerprint, ack)
    } else {
        let f = match Form::<RenewForm>::from_request(req, &st).await {
            Ok(Form(f)) => f,
            Err(e) => return e.into_response(),
        };
        if csrf::verify(&st.csrf, &session, FORM_RENEW, &f.csrf, st.clock.now()).is_err() {
            return form_expired();
        }
        let ack = notice::form_ack(
            f.notice_ack.as_deref(),
            f.notice_version,
            f.notice_sha256.as_deref(),
        );
        (f.fingerprint, ack)
    };
    // A fingerprint that does not parse names no key of this certificate.
    let Ok(fingerprint) = fingerprint.trim().parse::<Fingerprint>() else {
        return renew_error(RenewError::Mismatch, json);
    };
    let page_cand = cand.clone();
    match renew(
        &st.account,
        cand,
        RenewRequest {
            fingerprint,
            notice: ack,
        },
    )
    .await
    {
        Ok(done) if json => Json(KeyRenewDone {
            fingerprint: fingerprint.to_string(),
            not_after: sigillr_model::format::rfc3339(done.not_after).unwrap_or_default(),
            commit: done.commit.map(|c| c.to_string()),
        })
        .into_response(),
        Ok(_) => see_other("/me"),
        Err(RenewError::NoticeRequired(_)) if json => notice::required_json(),
        Err(RenewError::NoticeRequired(_)) => {
            renew_page(
                &st,
                &session,
                &page_cand,
                StatusCode::UNPROCESSABLE_ENTITY,
                true,
            )
            .await
        }
        Err(e) => renew_error(e, json),
    }
}

/// The answer for a renewal refused for any reason but the notice.
fn renew_error(e: RenewError, json: bool) -> Response {
    match e {
        RenewError::Refused(r) => refusal_response(&r, json),
        RenewError::NotPublished => crate::pages::lifecycle::identity_provisional(json),
        RenewError::NoticeRequired(_) => notice::required_json(),
        RenewError::Store(err) => {
            if let Some(text) = sigillr_account::cap_text(&err) {
                return cap_refusal(&text, json);
            }
            tracing::warn!(error = %err, "registry write failed: key not renewed");
            refusal_response(&Refusal::Unavailable, json)
        }
        RenewError::Mismatch if json => (
            StatusCode::CONFLICT,
            Json(serde_json::json!({ "error": "renewal_mismatch" })),
        )
            .into_response(),
        RenewError::Mismatch => message(
            StatusCode::CONFLICT,
            "Another key",
            "The form names another key than the certificate your browser presented. Nothing was changed.",
            "Reload the renewal page with the certificate you want to renew.",
        ),
    }
}

// ---------------------------------------------------------------------------------------------
// FEAT-030: revoking a key, and marking a revoked key as compromised
// ---------------------------------------------------------------------------------------------

/// The revoke form (on its confirmation page).
pub(crate) const FORM_REVOKE: &str = "key_revoke";
/// The mark-as-compromised form (on its confirmation page).
pub(crate) const FORM_MARK: &str = "key_compromised";

/// The revoke form: its token, the reason chosen, the last-key confirmation and the notice
/// fields of [`ConfirmForm`].
#[derive(Debug, Deserialize)]
pub struct RevokeForm {
    #[serde(default)]
    csrf: String,
    #[serde(default)]
    reason: Option<String>,
    #[serde(default)]
    confirm_last_key: Option<String>,
    #[serde(default)]
    notice_ack: Option<String>,
    #[serde(default)]
    notice_version: Option<u32>,
    #[serde(default)]
    notice_sha256: Option<String>,
}

/// The confirmation page of both actions (`key_revoke.html`).
#[derive(Template)]
#[template(path = "key_revoke.html")]
struct KeyRevokePage {
    /// `true`: the mark as compromised; `false`: the revoke.
    mark: bool,
    action: String,
    fingerprint: String,
    full: String,
    this_one: bool,
    csrf: String,
    /// The reason chosen, kept when the page is shown again.
    chosen: &'static str,
    /// No reason was chosen.
    reason_missing: bool,
    /// The key is the identity's last active login key.
    last_key: bool,
    /// The last-key box is shown again because it was needed and not ticked.
    last_key_refused: bool,
    notice: Option<NoticeView>,
    permanence_line: &'static str,
    /// The pending-recovery banner (FEAT-033).
    recovery: Option<crate::pages::recover::RecoveryNotice>,
}

/// The answer after revoking the key the request logged in with (`key_revoked.html`).
#[derive(Template)]
#[template(path = "key_revoked.html")]
struct KeyRevokedPage {
    fingerprint: String,
    /// The pending-recovery banner (FEAT-033).
    recovery: Option<crate::pages::recover::RecoveryNotice>,
}

/// How the confirmation page is shown.
#[derive(Default)]
struct Shown {
    chosen: &'static str,
    reason_missing: bool,
    last_key: bool,
    last_key_refused: bool,
    highlight: bool,
}

async fn confirm_page(
    st: &AppState,
    who: &LoggedIn,
    fp: &Fingerprint,
    mark: bool,
    status: StatusCode,
    shown: Shown,
) -> Response {
    let (action, form) = if mark {
        (format!("/me/keys/{fp}/compromised"), FORM_MARK)
    } else {
        (format!("/me/keys/{fp}/revoke"), FORM_REVOKE)
    };
    let notice = if shown.highlight || notice::needed(st, &who.user_id).await {
        Some(NoticeView::current(shown.highlight))
    } else {
        None
    };
    page(
        status,
        &KeyRevokePage {
            mark,
            action,
            fingerprint: short(fp),
            full: fp.to_string(),
            this_one: *fp == who.key_fingerprint,
            csrf: csrf::issue(&st.csrf, &session_of(who), form, st.clock.now()),
            chosen: shown.chosen,
            reason_missing: shown.reason_missing,
            last_key: shown.last_key || shown.last_key_refused,
            last_key_refused: shown.last_key_refused,
            notice,
            permanence_line: notice::line(),
            recovery: crate::pages::recover::notice(st, who),
        },
    )
}

/// The page answering a refused revoke or mark (other than those the form shows again).
fn revoke_refusal(e: &KeyRevokeError) -> Response {
    let (status, title, reason) = match e {
        KeyRevokeError::NotYours => (
            StatusCode::NOT_FOUND,
            "No such key",
            "This key is not one of your identity's keys.",
        ),
        KeyRevokeError::AlreadyRevoked => (
            StatusCode::CONFLICT,
            "Already revoked",
            "This key is already revoked.",
        ),
        KeyRevokeError::NotRevoked => (
            StatusCode::CONFLICT,
            "Not revoked",
            "This key is not revoked. To revoke it as compromised, revoke it and choose that it may be compromised.",
        ),
        KeyRevokeError::AlreadyCompromised => (
            StatusCode::CONFLICT,
            "Already marked compromised",
            "This key is already revoked as compromised.",
        ),
        KeyRevokeError::NotMarkable => (
            StatusCode::CONFLICT,
            "Cannot be marked",
            "Only a key you revoked as no longer used can be marked as compromised.",
        ),
        KeyRevokeError::Conflict => (
            StatusCode::CONFLICT,
            "Changed meanwhile",
            "Your identity changed while this was saved; nothing was published.",
        ),
        KeyRevokeError::LastKeyNeedsConfirmation | KeyRevokeError::NoticeRequired(_) => (
            StatusCode::UNPROCESSABLE_ENTITY,
            "Not confirmed",
            "Nothing was published.",
        ),
        KeyRevokeError::RegistryUnavailable | KeyRevokeError::StoreUnavailable => {
            return refusal_response(&Refusal::Unavailable, false);
        }
    };
    let next = if matches!(e, KeyRevokeError::Conflict) {
        "Try again."
    } else {
        "Your keys are listed on your account page."
    };
    message(status, title, reason, next)
}

/// The identity's keys as the index has them; `None` when the index cannot be read.
async fn own_keys(st: &AppState, who: &LoggedIn) -> Option<Vec<sigillr_model::KeyRecord>> {
    match st.account.index.identity(&who.user_id).await {
        Ok((a, _)) => Some(a.map(|a| a.keys).unwrap_or_default()),
        Err(e) => {
            tracing::warn!(error = %e, "index unavailable: key page refused");
            None
        }
    }
}

/// `GET /me/keys/{fingerprint}/revoke`: the revoke confirmation.
pub async fn revoke_confirm(
    State(st): State<AppState>,
    Path(fingerprint): Path<String>,
    who: LoggedIn,
) -> Response {
    let Ok(fp) = path_fingerprint(&fingerprint) else {
        return revoke_refusal(&KeyRevokeError::NotYours);
    };
    let Some(keys) = own_keys(&st, &who).await else {
        return refusal_response(&Refusal::Unavailable, false);
    };
    let last_key = match plan_user_revoke(&keys, &fp, false, st.clock.now()) {
        Ok(()) => false,
        Err(KeyRevokeError::LastKeyNeedsConfirmation) => true,
        Err(e) => return revoke_refusal(&e),
    };
    let shown = Shown {
        last_key,
        ..Shown::default()
    };
    confirm_page(&st, &who, &fp, false, StatusCode::OK, shown).await
}

/// `POST /me/keys/{fingerprint}/revoke`: revokes the key with the reason chosen; `/me` after,
/// or the signed-out page when the key revoked is the one this request logged in with.
pub async fn revoke_submit(
    State(st): State<AppState>,
    Path(fingerprint): Path<String>,
    who: LoggedIn,
    Form(f): Form<RevokeForm>,
) -> Response {
    if csrf::verify(
        &st.csrf,
        &session_of(&who),
        FORM_REVOKE,
        &f.csrf,
        st.clock.now(),
    )
    .is_err()
    {
        return form_expired();
    }
    let Ok(fp) = path_fingerprint(&fingerprint) else {
        return revoke_refusal(&KeyRevokeError::NotYours);
    };
    let confirm_last_key = f.confirm_last_key.is_some();
    let Some(reason) = f.reason.as_deref().and_then(HolderReason::parse) else {
        let shown = Shown {
            reason_missing: true,
            last_key: confirm_last_key,
            ..Shown::default()
        };
        return confirm_page(
            &st,
            &who,
            &fp,
            false,
            StatusCode::UNPROCESSABLE_ENTITY,
            shown,
        )
        .await;
    };
    let ack = notice::form_ack(
        f.notice_ack.as_deref(),
        f.notice_version,
        f.notice_sha256.as_deref(),
    );
    match revoke_key(
        &st.account,
        &who,
        &fp,
        reason,
        confirm_last_key,
        ack.as_ref(),
    )
    .await
    {
        Ok(o) if o.was_login_key => page(
            StatusCode::OK,
            &KeyRevokedPage {
                fingerprint: short(&fp),
                recovery: crate::pages::recover::notice(&st, &who),
            },
        ),
        Ok(_) => see_other("/me"),
        Err(KeyRevokeError::LastKeyNeedsConfirmation) => {
            let shown = Shown {
                chosen: reason.as_str(),
                last_key_refused: true,
                ..Shown::default()
            };
            confirm_page(
                &st,
                &who,
                &fp,
                false,
                StatusCode::UNPROCESSABLE_ENTITY,
                shown,
            )
            .await
        }
        Err(KeyRevokeError::NoticeRequired(_)) => {
            let shown = Shown {
                chosen: reason.as_str(),
                last_key: confirm_last_key,
                highlight: true,
                ..Shown::default()
            };
            confirm_page(
                &st,
                &who,
                &fp,
                false,
                StatusCode::UNPROCESSABLE_ENTITY,
                shown,
            )
            .await
        }
        Err(e) => revoke_refusal(&e),
    }
}

/// `GET /me/keys/{fingerprint}/compromised`: the mark confirmation.
pub async fn mark_confirm(
    State(st): State<AppState>,
    Path(fingerprint): Path<String>,
    who: LoggedIn,
) -> Response {
    let Ok(fp) = path_fingerprint(&fingerprint) else {
        return revoke_refusal(&KeyRevokeError::NotYours);
    };
    let Some(keys) = own_keys(&st, &who).await else {
        return refusal_response(&Refusal::Unavailable, false);
    };
    if let Err(e) = plan_mark(&keys, &fp) {
        return revoke_refusal(&e);
    }
    confirm_page(&st, &who, &fp, true, StatusCode::OK, Shown::default()).await
}

/// `POST /me/keys/{fingerprint}/compromised`: marks the key as compromised; `/me` after.
pub async fn mark_submit(
    State(st): State<AppState>,
    Path(fingerprint): Path<String>,
    who: LoggedIn,
    Form(f): Form<ConfirmForm>,
) -> Response {
    if csrf::verify(
        &st.csrf,
        &session_of(&who),
        FORM_MARK,
        &f.csrf,
        st.clock.now(),
    )
    .is_err()
    {
        return form_expired();
    }
    let Ok(fp) = path_fingerprint(&fingerprint) else {
        return revoke_refusal(&KeyRevokeError::NotYours);
    };
    let ack = notice::form_ack(
        f.notice_ack.as_deref(),
        f.notice_version,
        f.notice_sha256.as_deref(),
    );
    match mark_compromised(&st.account, &who, &fp, ack.as_ref()).await {
        Ok(_) => see_other("/me"),
        Err(KeyRevokeError::NoticeRequired(_)) => {
            let shown = Shown {
                highlight: true,
                ..Shown::default()
            };
            confirm_page(
                &st,
                &who,
                &fp,
                true,
                StatusCode::UNPROCESSABLE_ENTITY,
                shown,
            )
            .await
        }
        Err(e) => revoke_refusal(&e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// FTR-032 R-4: a renewal the registry refused for a record cap answers `422` with the cap's
    /// text, in the page and in JSON, not the generic failure.
    #[tokio::test]
    async fn key_renewal_over_the_key_cap_answers_422() {
        let cap = || {
            sigillr_store::StoreError::CapExceeded(sigillr_model::caps::CapError {
                field: "identity.keys",
                cap: 100,
                found: 101,
            })
        };
        let page = renew_error(RenewError::Store(cap()), false);
        assert_eq!(page.status(), StatusCode::UNPROCESSABLE_ENTITY);
        let body = axum::body::to_bytes(page.into_body(), usize::MAX)
            .await
            .unwrap();
        let html = String::from_utf8_lossy(&body);
        assert!(
            html.contains("identity.keys") && html.contains("101 of 100"),
            "{html}"
        );
        let json = renew_error(RenewError::Store(cap()), true);
        assert_eq!(json.status(), StatusCode::UNPROCESSABLE_ENTITY);
        // Another store error stays the generic failure.
        let other = renew_error(RenewError::Store(sigillr_store::StoreError::Locked), false);
        assert_ne!(other.status(), StatusCode::UNPROCESSABLE_ENTITY);
    }

    /// FTR-020 R-3: the ticket page shows the claim page's whole address, as text and link,
    /// with a copy button, and says to open it on the other device.
    #[test]
    fn key_ticket_page_shows_full_claim_address() {
        let origins = crate::Origins {
            public: "https://id.example".to_owned(),
            cert: "https://login.example".to_owned(),
        };
        let url = "https://login.example/keys/claim?ticket=tk_abc-123";
        assert_eq!(claim_url(&origins, "tk_abc-123"), url);
        let html = TicketPage {
            ticket: "tk_abc-123".to_owned(),
            claim_url: claim_url(&origins, "tk_abc-123"),
            code: "ABCD1234".to_owned(),
            expires: "2026-12-01 10:00 UTC".to_owned(),
            recovery: None,
        }
        .render()
        .unwrap();
        assert!(html.contains(&format!("href=\"{url}\"")), "{html}");
        assert!(html.contains(&format!(">{url}</a>")), "{html}");
        assert!(html.contains(&format!("data-copy=\"{url}\"")), "{html}");
        assert!(html.contains("data-copy=\"tk_abc-123\""), "{html}");
        assert!(html.contains(
            "Open this address in a browser profile or on a device that holds the new certificate"
        ));
        assert!(html.contains("<script src=\"/assets/copy.js\" defer></script>"));
        assert!(crate::tests::no_inline_script(&html));
    }
}
