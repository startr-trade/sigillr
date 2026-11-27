//! Two-factor (FEAT-032 R-1): the state page and enrolment, on the certificate host. Every POST
//! carries a CSRF token, and every answer is `Cache-Control: no-store` (the security headers).
//!
//! - `GET /me/2fa`: "not set up" with a Set up button, or "set up on <date>, <n> recovery codes
//!   left". It never shows a secret or a code.
//! - `POST /me/2fa/enrol`: a new secret, shown once as an inline QR code and in base32, with a
//!   field for the first code. Reloading resubmits and so makes a new secret.
//! - `POST /me/2fa/confirm`: the 10 recovery codes, once. A wrong code shows the same pending
//!   secret again, while its row lives.

use askama::Template;
use axum::Form;
use axum::extract::State;
use axum::response::Response;
use http::{HeaderValue, StatusCode, header};
use serde::Deserialize;
use sigillr_account::second_factor::{
    Enrolment, FactorError, begin_enrolment, confirm_enrolment, pending_enrolment, status,
};
use sigillr_account::{LoggedIn, Refusal};
use time::OffsetDateTime;
use time::macros::format_description;

use crate::AppState;
use crate::auth::{RefusalPage, refusal_response};
use crate::csrf;
use crate::pages::keys::session_of;
use crate::pages::page;

/// The Set up form (on `/me/2fa`).
const FORM_ENROL: &str = "2fa_enrol";
/// The first-code form (on the enrolment page).
const FORM_CONFIRM: &str = "2fa_confirm";

#[derive(Template)]
#[template(path = "two_factor.html")]
struct StatePage {
    enrolled_on: Option<String>,
    codes_left: u32,
    csrf: String,
    /// The pending-recovery banner (FEAT-033).
    recovery: Option<crate::pages::recover::RecoveryNotice>,
}

#[derive(Template)]
#[template(path = "two_factor_enrol.html")]
struct EnrolPage<'a> {
    qr_svg: &'a str,
    secret_b32: &'a str,
    csrf: String,
    error: Option<&'static str>,
    /// The pending-recovery banner (FEAT-033).
    recovery: Option<crate::pages::recover::RecoveryNotice>,
}

#[derive(Template)]
#[template(path = "two_factor_codes.html")]
struct CodesPage<'a> {
    codes: &'a [String],
    /// The pending-recovery banner (FEAT-033).
    recovery: Option<crate::pages::recover::RecoveryNotice>,
}

/// A form carrying only its CSRF token.
#[derive(Debug, Deserialize)]
pub struct TokenForm {
    #[serde(default)]
    csrf: String,
}

/// The first-code form.
#[derive(Debug, Deserialize)]
pub struct ConfirmForm {
    #[serde(default)]
    code: String,
    #[serde(default)]
    csrf: String,
}

fn message(status: StatusCode, title: &str, reason: &str, next: &str) -> Response {
    page(
        status,
        &RefusalPage {
            title,
            reason,
            next,
            link: Some(("/me/2fa", "Back to two-factor")),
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

fn day(t: OffsetDateTime) -> String {
    t.format(format_description!("[year]-[month]-[day]"))
        .unwrap_or_default()
}

/// The answer to a refused enrolment step. `Locked` is `429` with `Retry-After` in seconds.
fn factor_error(e: &FactorError, now: OffsetDateTime) -> Response {
    match e {
        FactorError::AlreadyEnrolled => message(
            StatusCode::CONFLICT,
            "Two-factor is already set up",
            "This identity already has two-factor set up.",
            "Its recovery codes were shown once, when it was set up.",
        ),
        FactorError::NoPendingEnrolment => message(
            StatusCode::CONFLICT,
            "No set-up is waiting",
            "No two-factor set-up is waiting for its first code, or it has expired.",
            "Start the set-up again.",
        ),
        FactorError::Locked { until } => {
            let until_text = until
                .format(format_description!(
                    "[year]-[month]-[day] [hour]:[minute]:[second] UTC"
                ))
                .unwrap_or_default();
            let reason =
                format!("Too many wrong codes. Two-factor checks are locked until {until_text}.");
            let mut res = message(
                StatusCode::TOO_MANY_REQUESTS,
                "Too many attempts",
                &reason,
                "Try again after that time.",
            );
            let secs = (*until - now).whole_seconds().max(1);
            if let Ok(v) = HeaderValue::from_str(&secs.to_string()) {
                res.headers_mut().insert(header::RETRY_AFTER, v);
            }
            res
        }
        FactorError::KmsRequired => message(
            StatusCode::SERVICE_UNAVAILABLE,
            "Two-factor is not available",
            "two-factor is not available on this instance",
            "Certificate login works without it.",
        ),
        FactorError::Kms(_) | FactorError::Store(_) => {
            tracing::warn!(error = %e, "two-factor step failed");
            message(
                StatusCode::SERVICE_UNAVAILABLE,
                "Two-factor is not available",
                "Two-factor cannot be reached right now.",
                "Try again later. Certificate login works without it.",
            )
        }
        FactorError::NotEnrolled | FactorError::WrongCode => message(
            StatusCode::UNPROCESSABLE_ENTITY,
            "Code not accepted",
            "That code is not valid.",
            "Start the set-up again.",
        ),
    }
}

fn enrol_page(
    st: &AppState,
    who: &LoggedIn,
    status: StatusCode,
    e: &Enrolment,
    error: Option<&'static str>,
) -> Response {
    let csrf = csrf::issue(&st.csrf, &session_of(who), FORM_CONFIRM, st.clock.now());
    page(
        status,
        &EnrolPage {
            qr_svg: &e.qr_svg,
            secret_b32: &e.secret_b32,
            csrf,
            error,
            recovery: crate::pages::recover::notice(st, who),
        },
    )
}

/// `GET /me/2fa`.
pub async fn show(State(st): State<AppState>, who: LoggedIn) -> Response {
    let s = match status(&st.account, &who.user_id).await {
        Ok(s) => s,
        Err(e) => {
            tracing::warn!(error = %e, "private store unavailable: /me/2fa refused");
            return refusal_response(&Refusal::Unavailable, false);
        }
    };
    let now = st.clock.now();
    page(
        StatusCode::OK,
        &StatePage {
            enrolled_on: s.enrolled_at.map(day),
            codes_left: s.codes_left,
            csrf: csrf::issue(&st.csrf, &session_of(&who), FORM_ENROL, now),
            recovery: crate::pages::recover::notice(&st, &who),
        },
    )
}

/// `POST /me/2fa/enrol`: a new secret, shown once.
pub async fn enrol(
    State(st): State<AppState>,
    who: LoggedIn,
    Form(f): Form<TokenForm>,
) -> Response {
    let now = st.clock.now();
    if csrf::verify(&st.csrf, &session_of(&who), FORM_ENROL, &f.csrf, now).is_err() {
        return form_expired();
    }
    match begin_enrolment(&st.account, &who.user_id).await {
        Ok(e) => enrol_page(&st, &who, StatusCode::OK, &e, None),
        Err(e) => factor_error(&e, now),
    }
}

/// `POST /me/2fa/confirm`: the recovery codes, once; a wrong code shows the pending secret again.
pub async fn confirm(
    State(st): State<AppState>,
    who: LoggedIn,
    Form(f): Form<ConfirmForm>,
) -> Response {
    let now = st.clock.now();
    if csrf::verify(&st.csrf, &session_of(&who), FORM_CONFIRM, &f.csrf, now).is_err() {
        return form_expired();
    }
    match confirm_enrolment(&st.account, &who.user_id, f.code.trim()).await {
        Ok(codes) => page(
            StatusCode::OK,
            &CodesPage {
                codes: codes.as_slice(),
                recovery: crate::pages::recover::notice(&st, &who),
            },
        ),
        Err(FactorError::WrongCode) => match pending_enrolment(&st.account, &who.user_id).await {
            Ok(Some(e)) => enrol_page(
                &st,
                &who,
                StatusCode::UNPROCESSABLE_ENTITY,
                &e,
                Some("That code is not right. Enter the code your app shows now."),
            ),
            Ok(None) => factor_error(&FactorError::NoPendingEnrolment, now),
            Err(e) => factor_error(&e, now),
        },
        Err(e) => factor_error(&e, now),
    }
}
