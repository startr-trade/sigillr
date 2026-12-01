//! Renewing the second factor over JSON (FEAT-034), on the certificate host. Both routes need a
//! login with a bound, valid certificate (`authorise_renew_2fa`); a request without one is
//! refused `403` before anything is read. Every answer is `Cache-Control: no-store` (the
//! security headers); the new secret is only ever in a response body, never in a URL, a cookie
//! or a log, so no referrer can carry it whatever the referrer policy.

use axum::Json;
use axum::extract::State;
use axum::response::{IntoResponse, Response};
use http::{HeaderValue, StatusCode, header};
use serde::{Deserialize, Serialize};
use sigillr_account::renewal::{begin_renewal, complete_renewal, ops_committed};
use sigillr_account::{LoggedIn, NoticeAck, Proof, RenewalError, authorise_renew_2fa};
use time::OffsetDateTime;
use utoipa::ToSchema;

use crate::AppState;
use crate::pages::notice;
use crate::pages::signup::ErrorBody;

/// The `200` body of `POST /v1/me/2fa/renew`, shown once.
#[derive(Serialize, ToSchema)]
pub struct RenewBegun {
    /// The `otpauth://` URI of the new secret, for the authenticator app.
    totp_uri: String,
    /// The 10 new recovery codes.
    recovery_codes: Vec<String>,
}

/// The body of `POST /v1/me/2fa/renew/confirm`.
#[derive(Deserialize, ToSchema)]
pub struct RenewConfirm {
    /// The 6-digit code the new authenticator entry shows.
    code: String,
    /// The version of the permanence notice acknowledged (`GET /notice/permanence`), when the
    /// identity has not acknowledged the current one; with `notice_sha256`.
    #[serde(default)]
    notice_version: Option<u32>,
    /// The `sha256` of the acknowledged notice's text.
    #[serde(default)]
    notice_sha256: Option<String>,
}

/// The `200` body of `POST /v1/me/2fa/renew/confirm`.
#[derive(Serialize, ToSchema)]
pub struct RenewDone {
    /// The second factor's generation now (1 at enrolment, +1 per renewal).
    generation: u32,
    /// Whether the public `renew-2fa` operation is committed already; `false`: it is queued
    /// and committed shortly.
    op_committed: bool,
}

fn error(status: StatusCode, code: &str, message: &str) -> Response {
    (
        status,
        Json(serde_json::json!({ "error": code, "message": message })),
    )
        .into_response()
}

/// The JSON answer to a refused renewal step.
pub(crate) fn renewal_error(e: &RenewalError, now: OffsetDateTime) -> Response {
    match e {
        RenewalError::NotEnrolled => error(
            StatusCode::CONFLICT,
            "not_enrolled",
            "no second factor is set up; set one up instead",
        ),
        RenewalError::NoPending => error(
            StatusCode::CONFLICT,
            "no_pending_renewal",
            "no renewal is waiting for confirmation",
        ),
        RenewalError::Expired => error(
            StatusCode::CONFLICT,
            "renewal_expired",
            "the renewal expired; start again",
        ),
        RenewalError::WrongCode => error(
            StatusCode::UNPROCESSABLE_ENTITY,
            "wrong_code",
            "the code is not valid",
        ),
        RenewalError::Locked { until } => {
            let mut res = error(
                StatusCode::TOO_MANY_REQUESTS,
                "locked",
                "too many wrong codes; try again later",
            );
            let secs = (*until - now).whole_seconds().max(1);
            if let Ok(v) = HeaderValue::from_str(&secs.to_string()) {
                res.headers_mut().insert(header::RETRY_AFTER, v);
            }
            res
        }
        RenewalError::RateLimited => {
            let mut res = error(
                StatusCode::TOO_MANY_REQUESTS,
                "rate_limited",
                "too many renewals in the last hour; try again later",
            );
            res.headers_mut()
                .insert(header::RETRY_AFTER, HeaderValue::from_static("3600"));
            res
        }
        RenewalError::NoticeRequired => notice::required_json(),
        RenewalError::KmsRequired => error(
            StatusCode::SERVICE_UNAVAILABLE,
            "two_factor_unavailable",
            "two-factor is not available on this instance",
        ),
        RenewalError::StoreUnavailable => {
            let mut res = error(
                StatusCode::SERVICE_UNAVAILABLE,
                "unavailable",
                "try again later; nothing was changed",
            );
            res.headers_mut()
                .insert(header::RETRY_AFTER, HeaderValue::from_static("60"));
            res
        }
    }
}

/// `POST /v1/me/2fa/renew`: new factors, shown once. The old factors keep working until the
/// confirm step.
#[utoipa::path(
    post,
    path = "/v1/me/2fa/renew",
    tag = "second-factor",
    operation_id = "renew_second_factor",
    responses(
        (status = 200, description = "New factors, shown once: confirm them with `POST /v1/me/2fa/renew/confirm` within the pending lifetime; the old ones keep working until then", body = RenewBegun),
        (status = 403, description = "No login with a bound, valid certificate (`no_client_certificate`, ...): only the certificate renews the second factor", body = ErrorBody),
        (status = 409, description = "`not_enrolled`: no second factor is set up", body = ErrorBody),
        (status = 429, description = "`rate_limited`: too many renewals begun in the last hour", body = ErrorBody),
        (status = 503, description = "`two_factor_unavailable` or `unavailable`; nothing was changed", body = ErrorBody)
    )
)]
pub async fn renew(State(st): State<AppState>, who: LoggedIn) -> Response {
    let proof = Proof::Certificate(who);
    let who = match authorise_renew_2fa(&proof) {
        Ok(w) => w,
        Err(_) => {
            return error(
                StatusCode::FORBIDDEN,
                "certificate_required",
                "log in with your registered certificate",
            );
        }
    };
    match begin_renewal(&st.account, who).await {
        Ok(f) => Json(RenewBegun {
            totp_uri: f.totp_uri.to_string(),
            recovery_codes: f.recovery_codes.to_vec(),
        })
        .into_response(),
        Err(e) => renewal_error(&e, st.clock.now()),
    }
}

/// `POST /v1/me/2fa/renew/confirm`: with a code from the new entry, the new factors replace the
/// old ones and the public `renew-2fa` operation is committed (or queued, `op_committed: false`).
#[utoipa::path(
    post,
    path = "/v1/me/2fa/renew/confirm",
    tag = "second-factor",
    operation_id = "confirm_second_factor_renewal",
    request_body(content = RenewConfirm, content_type = "application/json"),
    responses(
        (status = 200, description = "Renewed: the old TOTP entry and every old recovery code stop working", body = RenewDone),
        (status = 403, description = "No login with a bound, valid certificate", body = ErrorBody),
        (status = 409, description = "`no_pending_renewal` or `renewal_expired`", body = ErrorBody),
        (status = 422, description = "`wrong_code` (counted against the shared second-factor lockout), or `notice_required`", body = ErrorBody),
        (status = 429, description = "`locked`: too many wrong second-factor codes", body = ErrorBody),
        (status = 503, description = "`unavailable`; nothing was changed", body = ErrorBody)
    )
)]
pub async fn confirm(
    State(st): State<AppState>,
    who: LoggedIn,
    Json(b): Json<RenewConfirm>,
) -> Response {
    let proof = Proof::Certificate(who);
    let who = match authorise_renew_2fa(&proof) {
        Ok(w) => w,
        Err(_) => {
            return error(
                StatusCode::FORBIDDEN,
                "certificate_required",
                "log in with your registered certificate",
            );
        }
    };
    let ack = match (b.notice_version, b.notice_sha256) {
        (Some(version), Some(sha256)) => Some(NoticeAck { version, sha256 }),
        _ => None,
    };
    match complete_renewal(&st.account, who, &b.code, ack.as_ref()).await {
        Ok(generation) => {
            let op_committed = ops_committed(&st.account, &who.user_id)
                .await
                .unwrap_or(false);
            Json(RenewDone {
                generation,
                op_committed,
            })
            .into_response()
        }
        Err(e) => renewal_error(&e, st.clock.now()),
    }
}
