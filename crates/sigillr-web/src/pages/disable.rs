//! Disabling an identity (FEAT-036).
//!
//! - `GET/POST /me/disable` (logged in): the confirmation page, which asks for the typed user_id
//!   and the permanence notice, and the request.
//! - `POST /me/disable/cancel` (logged in with any bound, valid key): cancels a pending disable.
//! - `GET/POST /disable/cancel` (no certificate): cancels with the user_id and a TOTP or
//!   recovery code, on its own failure counter.
//! - [`DisableNotice`]: the account page's banner while a disable is pending.
//!
//! These are pages only: no JSON form and nothing in the REST contract.

use askama::Template;
use axum::Form;
use axum::extract::State;
use axum::response::Response;
use http::StatusCode;
use serde::Deserialize;
use sigillr_account::disable::{self, CancelBy, DisableError};
use sigillr_account::second_factor::FactorError;
use sigillr_account::{LoggedIn, LoginNotice, Refusal};
use sigillr_model::UserId;
use time::OffsetDateTime;

use crate::AppState;
use crate::auth::{RefusalPage, refusal_response};
use crate::csrf;
use crate::pages::keys::session_of;
use crate::pages::notice::{self as permanence, NoticeView};
use crate::pages::recover::when;
use crate::pages::{page, see_other};

/// The confirmation form.
pub(crate) const FORM: &str = "disable";
/// The Cancel button of the banner.
pub(crate) const FORM_CANCEL: &str = "disable_cancel";

/// The one answer of the code form for every failure but the lock: it tells nothing the
/// public registry does not show.
const NOT_ACCEPTED: &str = "Not accepted: check the user_id and the code.";

/// The account page's banner while a disable is pending.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DisableNotice {
    /// The deadline, in UTC.
    pub(crate) deadline: String,
    /// The time left, `<h> h <m> min`.
    pub(crate) remaining: String,
    /// The Cancel form's CSRF token.
    pub(crate) csrf: String,
}

/// `<h> h <m> min` from `now` to `at` (zero when past).
fn remaining(now: OffsetDateTime, at: OffsetDateTime) -> String {
    let minutes = (at - now).whole_minutes().max(0);
    format!("{} h {} min", minutes / 60, minutes % 60)
}

/// The banner for `who`'s login, if a disable is pending.
pub fn notice(st: &AppState, who: &LoggedIn) -> Option<DisableNotice> {
    let now = st.clock.now();
    who.notices.iter().find_map(|n| match n {
        LoginNotice::PendingDisable { effective_at } => Some(DisableNotice {
            deadline: when(*effective_at),
            remaining: remaining(now, *effective_at),
            csrf: csrf::issue(&st.csrf, &session_of(who), FORM_CANCEL, now),
        }),
        _ => None,
    })
}

#[derive(Template)]
#[template(path = "disable.html")]
struct ConfirmPage {
    user_id: String,
    /// When a disable asked for now would take effect.
    deadline: String,
    csrf: String,
    error: Option<&'static str>,
    /// The full permanence notice, while this identity has not acknowledged the current
    /// version, or highlighted after a refusal.
    notice: Option<NoticeView>,
    permanence_line: &'static str,
}

#[derive(Template)]
#[template(path = "disable_cancel.html")]
struct CancelPage {
    user_id: String,
    error: Option<String>,
    done: bool,
}

/// The confirmation form.
#[derive(Debug, Deserialize)]
pub struct DisableForm {
    #[serde(default)]
    user_id: String,
    #[serde(default)]
    notice_ack: Option<String>,
    #[serde(default)]
    notice_version: Option<u32>,
    #[serde(default)]
    notice_sha256: Option<String>,
    #[serde(default)]
    csrf: String,
}

/// A form carrying only its CSRF token.
#[derive(Debug, Deserialize)]
pub struct TokenForm {
    #[serde(default)]
    csrf: String,
}

/// The code form.
#[derive(Debug, Deserialize)]
pub struct CodeForm {
    #[serde(default)]
    user_id: String,
    #[serde(default)]
    code: String,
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

fn expired() -> Response {
    message(
        StatusCode::FORBIDDEN,
        "Form expired",
        "This form has expired.",
        "Go back, reload the page and submit it again.",
    )
}

fn changed() -> Response {
    message(
        StatusCode::CONFLICT,
        "Try again",
        "Your identity changed meanwhile. Try again.",
        "Nothing was changed.",
    )
}

async fn confirm_page(
    st: &AppState,
    who: &LoggedIn,
    status: StatusCode,
    error: Option<&'static str>,
    highlight: bool,
) -> Response {
    let now = st.clock.now();
    let notice = if highlight || permanence::needed(st, &who.user_id).await {
        Some(NoticeView::current(highlight))
    } else {
        None
    };
    page(
        status,
        &ConfirmPage {
            user_id: who.user_id.as_str().to_owned(),
            deadline: when(now + st.account.cfg.recovery.waiting_window),
            csrf: csrf::issue(&st.csrf, &session_of(who), FORM, now),
            error,
            notice,
            permanence_line: permanence::line(),
        },
    )
}

fn pending(who: &LoggedIn) -> bool {
    who.notices
        .iter()
        .any(|n| matches!(n, LoginNotice::PendingDisable { .. }))
}

/// `GET /me/disable`: the confirmation page; with a disable pending, `/me` (its banner shows the
/// deadline).
pub async fn show(State(st): State<AppState>, who: LoggedIn) -> Response {
    if pending(&who) {
        return see_other("/me");
    }
    confirm_page(&st, &who, StatusCode::OK, None, false).await
}

/// `POST /me/disable`: asks for the disable.
pub async fn submit(
    State(st): State<AppState>,
    who: LoggedIn,
    Form(f): Form<DisableForm>,
) -> Response {
    if csrf::verify(&st.csrf, &session_of(&who), FORM, &f.csrf, st.clock.now()).is_err() {
        return expired();
    }
    let ack = permanence::form_ack(
        f.notice_ack.as_deref(),
        f.notice_version,
        f.notice_sha256.as_deref(),
    );
    match disable::request(&st.account, &who, &f.user_id, ack.as_ref()).await {
        Ok(_) => see_other("/me"),
        Err(DisableError::TypedUserIdMismatch) => {
            confirm_page(
                &st,
                &who,
                StatusCode::UNPROCESSABLE_ENTITY,
                Some("Type your User ID exactly as shown."),
                f.notice_version.is_some(),
            )
            .await
        }
        Err(DisableError::Notice(_)) => {
            confirm_page(
                &st,
                &who,
                StatusCode::UNPROCESSABLE_ENTITY,
                Some("Nothing was published. Read the notice, tick the box to acknowledge it, and submit the form again."),
                true,
            )
            .await
        }
        Err(DisableError::CoolingDown { until }) => message(
            StatusCode::CONFLICT,
            "Not now",
            &format!(
                "A disable of this identity was cancelled recently. You can start another after {}.",
                when(until)
            ),
            "Nothing was changed.",
        ),
        Err(DisableError::Conflict) => changed(),
        Err(DisableError::NotPublished) => crate::pages::lifecycle::identity_provisional(false),
        Err(DisableError::AlreadyDisabled | DisableError::NotUsable) => message(
            StatusCode::CONFLICT,
            "Not possible",
            "This identity cannot be disabled.",
            "Nothing was changed.",
        ),
        Err(e) => {
            tracing::warn!(error = %e, "disable request failed");
            refusal_response(&Refusal::Unavailable, false)
        }
    }
}

/// `POST /me/disable/cancel`: cancels the pending disable with the logged-in bound key.
pub async fn cancel(
    State(st): State<AppState>,
    who: LoggedIn,
    Form(f): Form<TokenForm>,
) -> Response {
    if csrf::verify(
        &st.csrf,
        &session_of(&who),
        FORM_CANCEL,
        &f.csrf,
        st.clock.now(),
    )
    .is_err()
    {
        return expired();
    }
    match disable::cancel(
        &st.account,
        &who.user_id,
        CancelBy::BoundKey(who.key_fingerprint),
    )
    .await
    {
        Ok(()) | Err(DisableError::NotPending) => see_other("/me"),
        Err(DisableError::AlreadyDisabled) => message(
            StatusCode::CONFLICT,
            "Too late",
            "The disable has already taken effect.",
            "A disabled identity cannot be used again.",
        ),
        Err(DisableError::Conflict) => changed(),
        Err(e) => {
            tracing::warn!(error = %e, "disable cancel failed");
            refusal_response(&Refusal::Unavailable, false)
        }
    }
}

fn code_page(status: StatusCode, user_id: String, error: Option<String>, done: bool) -> Response {
    page(
        status,
        &CancelPage {
            user_id,
            error,
            done,
        },
    )
}

/// `GET /disable/cancel`: the code form.
pub async fn code_form() -> Response {
    code_page(StatusCode::OK, String::new(), None, false)
}

/// `POST /disable/cancel`: cancels with the user_id and a TOTP or recovery code.
pub async fn code_submit(State(st): State<AppState>, Form(f): Form<CodeForm>) -> Response {
    let typed = f.user_id.trim().to_owned();
    let refused = |typed: String| {
        code_page(
            StatusCode::FORBIDDEN,
            typed,
            Some(NOT_ACCEPTED.to_owned()),
            false,
        )
    };
    let Ok(user) = UserId::from_registry(&sigillr_model::names::fold(&typed)) else {
        return refused(typed);
    };
    match disable::cancel(&st.account, &user, CancelBy::Code(&f.code)).await {
        Ok(()) => code_page(StatusCode::OK, typed, None, true),
        Err(
            DisableError::NotPending
            | DisableError::AlreadyDisabled
            | DisableError::Factor(FactorError::WrongCode | FactorError::NotEnrolled),
        ) => refused(typed),
        Err(DisableError::Factor(FactorError::Locked { until })) => code_page(
            StatusCode::TOO_MANY_REQUESTS,
            typed,
            Some(format!(
                "Too many wrong codes. Cancelling by code is locked until {}. A bound key still cancels from your account page.",
                when(until)
            )),
            false,
        ),
        Err(e) => {
            tracing::warn!(error = %e, "disable cancel by code failed");
            refusal_response(&Refusal::Unavailable, false)
        }
    }
}

#[cfg(test)]
mod tests {
    use time::macros::datetime;

    #[test]
    fn remaining_is_hours_and_minutes() {
        let now = datetime!(2026-11-22 10:00 UTC);
        assert_eq!(
            super::remaining(now, now + time::Duration::minutes(47 * 60 + 59)),
            "47 h 59 min"
        );
        assert_eq!(
            super::remaining(now, now - time::Duration::hours(1)),
            "0 h 0 min"
        );
    }
}
