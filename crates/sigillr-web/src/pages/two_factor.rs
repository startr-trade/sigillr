//! Two-factor (FEAT-032 R-1): the state page and enrolment, on the certificate host. Every POST
//! carries a CSRF token, and every answer is `Cache-Control: no-store` (the security headers).
//!
//! - `GET /me/2fa`: "not set up" with a Set up button, or "set up on <date>, <n> recovery codes
//!   left". It never shows a secret or a code.
//! - `POST /me/2fa/enrol`: a new secret, shown once as an inline QR code and in base32, with a
//!   field for the first code. Reloading resubmits and so makes a new secret.
//! - `POST /me/2fa/confirm`: the 10 recovery codes, once. A wrong code shows the same pending
//!   secret again, while its row lives.
//! - `POST /me/2fa/renew` (FEAT-034): with the certificate only, new factors shown once (QR code,
//!   the `otpauth://` text and 10 recovery codes) and a field for a code from the new entry; the
//!   old factors keep working.
//! - `POST /me/2fa/renew/confirm`: the swap, and the public `renew-2fa` operation; the page
//!   shows nothing secret. A wrong code asks again without showing the factors again.

use askama::Template;
use axum::Form;
use axum::extract::State;
use axum::response::Response;
use http::{HeaderValue, StatusCode, header};
use serde::Deserialize;
use sigillr_account::renewal::{RENEW_2FA, begin_renewal, complete_renewal, ops_committed};
use sigillr_account::second_factor::{
    Enrolment, FactorError, begin_enrolment, confirm_enrolment, pending_enrolment, status,
};
use sigillr_account::{LoggedIn, Proof, Refusal, RenewalError, authorise_renew_2fa};
use time::OffsetDateTime;
use time::macros::format_description;

use crate::AppState;
use crate::auth::{RefusalPage, refusal_response};
use crate::csrf;
use crate::pages::keys::session_of;
use crate::pages::notice::{self, NoticeView};
use crate::pages::page;

/// The Set up form (on `/me/2fa`).
const FORM_ENROL: &str = "2fa_enrol";
/// The first-code form (on the enrolment page).
const FORM_CONFIRM: &str = "2fa_confirm";
/// The "Replace my second factor" form (on `/me/2fa`, FEAT-034).
const FORM_RENEW: &str = "renew_2fa";
/// The code-from-the-new-entry form (on the renewal page).
const FORM_RENEW_CONFIRM: &str = "renew_2fa_confirm";

#[derive(Template)]
#[template(path = "two_factor.html")]
struct StatePage {
    enrolled_on: Option<String>,
    codes_left: u32,
    csrf: String,
    /// How many times the factor has been set (1 = enrolment).
    generation: i32,
    /// When it was last renewed, from the ledger.
    renewed_on: Option<String>,
    /// The token of the "Replace my second factor" form.
    renew_csrf: String,
    /// The pending-recovery banner (FEAT-033).
    recovery: Option<crate::pages::recover::RecoveryNotice>,
    /// Passkeys kept beside the factor (FTR-010).
    passkeys: u32,
}

#[derive(Template)]
#[template(path = "two_factor_enrol.html")]
struct EnrolPage<'a> {
    qr_svg: &'a str,
    secret_b32: &'a str,
    csrf: String,
    error: Option<&'static str>,
    /// The short safekeeping text (FEAT-038).
    safekeeping: &'static str,
    /// The pending-recovery banner (FEAT-033).
    recovery: Option<crate::pages::recover::RecoveryNotice>,
}

#[derive(Template)]
#[template(path = "two_factor_codes.html")]
struct CodesPage<'a> {
    codes: &'a [String],
    /// The short safekeeping text (FEAT-038).
    safekeeping: &'static str,
    /// The pending-recovery banner (FEAT-033).
    recovery: Option<crate::pages::recover::RecoveryNotice>,
}

/// The renewal page: the new factors once (`shown`), or, after a refused code, only the field.
#[derive(Template)]
#[template(path = "renew_2fa.html")]
struct RenewPage<'a> {
    shown: Option<Shown<'a>>,
    csrf: String,
    error: Option<&'static str>,
    notice: Option<NoticeView>,
    permanence_line: &'static str,
    /// The short safekeeping text (FEAT-038).
    safekeeping: &'static str,
    /// The pending-recovery banner (FEAT-033).
    recovery: Option<crate::pages::recover::RecoveryNotice>,
}

/// The new factors on the renewal page.
struct Shown<'a> {
    qr_svg: &'a str,
    totp_uri: &'a str,
    codes: &'a [String],
}

#[derive(Template)]
#[template(path = "renew_2fa_done.html")]
struct RenewDonePage {
    generation: u32,
    op_committed: bool,
    /// The pending-recovery banner (FEAT-033).
    recovery: Option<crate::pages::recover::RecoveryNotice>,
}

/// The renewal's confirm form.
#[derive(Debug, Deserialize)]
pub struct RenewConfirmForm {
    #[serde(default)]
    code: String,
    #[serde(default)]
    csrf: String,
    /// The permanence notice checkbox and the notice shown (FEAT-037).
    #[serde(default)]
    notice_ack: Option<String>,
    #[serde(default)]
    notice_version: Option<u32>,
    #[serde(default)]
    notice_sha256: Option<String>,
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
            safekeeping: crate::content::safekeeping_short(),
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
    let renewed_on = if s.generation > 1 {
        last_renewal(&st, &who).await.map(day)
    } else {
        None
    };
    page(
        StatusCode::OK,
        &StatePage {
            enrolled_on: s.enrolled_at.map(day),
            codes_left: s.codes_left,
            csrf: csrf::issue(&st.csrf, &session_of(&who), FORM_ENROL, now),
            generation: s.generation,
            renewed_on,
            renew_csrf: csrf::issue(&st.csrf, &session_of(&who), FORM_RENEW, now),
            recovery: crate::pages::recover::notice(&st, &who),
            passkeys: s.passkeys,
        },
    )
}

/// When the identity's last `renew-2fa` operation was committed, read from the ledger at the
/// registry's head; `None` if there is none or the registry cannot be read.
async fn last_renewal(st: &AppState, who: &LoggedIn) -> Option<OffsetDateTime> {
    let reader = st.account.reader.clone();
    let user = who.user_id.clone();
    tokio::task::spawn_blocking(move || {
        let snap = reader.snapshot(reader.head().ok()?).ok()?;
        let dir = snap.identity(&user).ok()??;
        dir.ops
            .iter()
            .rev()
            .find(|o| o.op == RENEW_2FA)
            .map(|o| o.at)
    })
    .await
    .ok()
    .flatten()
}

/// The answer to a refused renewal step, as a page.
fn renewal_error(e: &RenewalError, now: OffsetDateTime) -> Response {
    match e {
        RenewalError::NotEnrolled => message(
            StatusCode::CONFLICT,
            "Two-factor is not set up",
            "There is no second factor to replace.",
            "Set one up instead.",
        ),
        RenewalError::NoPending | RenewalError::Expired => message(
            StatusCode::CONFLICT,
            "No replacement is waiting",
            "No replacement of your second factor is waiting for its code, or it has expired. Your old second factor still works.",
            "Start the replacement again.",
        ),
        RenewalError::RateLimited => message(
            StatusCode::TOO_MANY_REQUESTS,
            "Too many replacements",
            "Your second factor was replaced too often in the last hour.",
            "Try again later. Your current second factor still works.",
        ),
        RenewalError::Locked { until } => factor_error(&FactorError::Locked { until: *until }, now),
        RenewalError::KmsRequired => factor_error(&FactorError::KmsRequired, now),
        RenewalError::WrongCode => message(
            StatusCode::UNPROCESSABLE_ENTITY,
            "Code not accepted",
            "That code is not valid. Your old second factor still works.",
            "Start the replacement again.",
        ),
        RenewalError::NoticeRequired => message(
            StatusCode::UNPROCESSABLE_ENTITY,
            "Notice not acknowledged",
            "The permanence notice must be acknowledged first. Nothing was changed.",
            "Start the replacement again.",
        ),
        RenewalError::StoreUnavailable => message(
            StatusCode::SERVICE_UNAVAILABLE,
            "Two-factor is not available",
            "Two-factor cannot be reached right now. Nothing was changed.",
            "Try again later.",
        ),
    }
}

/// The renewal page with `shown` (or only the code field), the confirm token, and the notice
/// when the identity still has to acknowledge it (highlighted after a refusal).
async fn renew_page(
    st: &AppState,
    who: &LoggedIn,
    status: StatusCode,
    shown: Option<Shown<'_>>,
    error: Option<&'static str>,
    highlight: bool,
) -> Response {
    let csrf = csrf::issue(
        &st.csrf,
        &session_of(who),
        FORM_RENEW_CONFIRM,
        st.clock.now(),
    );
    let notice = if highlight || notice::needed(st, &who.user_id).await {
        Some(NoticeView::current(highlight))
    } else {
        None
    };
    page(
        status,
        &RenewPage {
            shown,
            csrf,
            error,
            notice,
            permanence_line: notice::line(),
            safekeeping: crate::content::safekeeping_short(),
            recovery: crate::pages::recover::notice(st, who),
        },
    )
}

/// `POST /me/2fa/renew` (FEAT-034): only a certificate login renews the second factor; new
/// factors, shown once.
pub async fn renew(
    State(st): State<AppState>,
    who: LoggedIn,
    Form(f): Form<TokenForm>,
) -> Response {
    let now = st.clock.now();
    if csrf::verify(&st.csrf, &session_of(&who), FORM_RENEW, &f.csrf, now).is_err() {
        return form_expired();
    }
    let proof = Proof::Certificate(who);
    let Ok(who) = authorise_renew_2fa(&proof) else {
        return refusal_response(&Refusal::NoCertificate, false);
    };
    match begin_renewal(&st.account, who).await {
        Ok(f) => {
            let shown = Shown {
                qr_svg: &f.qr_svg,
                totp_uri: &f.totp_uri,
                codes: f.recovery_codes.as_slice(),
            };
            renew_page(&st, who, StatusCode::OK, Some(shown), None, false).await
        }
        Err(e) => renewal_error(&e, now),
    }
}

/// `POST /me/2fa/renew/confirm` (FEAT-034): the swap, with a code from the new entry.
pub async fn renew_confirm(
    State(st): State<AppState>,
    who: LoggedIn,
    Form(f): Form<RenewConfirmForm>,
) -> Response {
    let now = st.clock.now();
    if csrf::verify(
        &st.csrf,
        &session_of(&who),
        FORM_RENEW_CONFIRM,
        &f.csrf,
        now,
    )
    .is_err()
    {
        return form_expired();
    }
    let proof = Proof::Certificate(who);
    let Ok(who) = authorise_renew_2fa(&proof) else {
        return refusal_response(&Refusal::NoCertificate, false);
    };
    let ack = notice::form_ack(
        f.notice_ack.as_deref(),
        f.notice_version,
        f.notice_sha256.as_deref(),
    );
    match complete_renewal(&st.account, who, &f.code, ack.as_ref()).await {
        Ok(generation) => {
            let op_committed = ops_committed(&st.account, &who.user_id)
                .await
                .unwrap_or(false);
            page(
                StatusCode::OK,
                &RenewDonePage {
                    generation,
                    op_committed,
                    recovery: crate::pages::recover::notice(&st, who),
                },
            )
        }
        Err(RenewalError::WrongCode) => {
            renew_page(
                &st,
                who,
                StatusCode::UNPROCESSABLE_ENTITY,
                None,
                Some("That code is not right. Enter the code the new entry in your app shows now."),
                false,
            )
            .await
        }
        Err(RenewalError::NoticeRequired) => {
            renew_page(
                &st,
                who,
                StatusCode::UNPROCESSABLE_ENTITY,
                None,
                Some("Please acknowledge the notice to continue."),
                true,
            )
            .await
        }
        Err(e) => renewal_error(&e, now),
    }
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
                safekeeping: crate::content::safekeeping_short(),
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

#[cfg(test)]
mod tests {
    use super::*;

    const LINK: &str = "href=\"/certificates#safekeeping\"";

    /// FEAT-038 R-2: the three screens that show a secret once hold the short safekeeping text
    /// and the link to the full advice, after the secret and the codes; the short text holds no
    /// `<code` element, so a test that splits a screen on the code element counts only codes.
    #[test]
    fn enrolment_screen_links_safekeeping() {
        let short = crate::content::safekeeping_short();
        assert!(!short.contains("<code"), "{short}");

        let qr = EnrolPage {
            qr_svg: "<svg></svg>",
            secret_b32: "JBSWY3DPEHPK3PXP",
            csrf: "t".to_owned(),
            error: None,
            safekeeping: short,
            recovery: None,
        }
        .render()
        .unwrap();
        let codes_list = vec!["aaaa-bbbb".to_owned(), "cccc-dddd".to_owned()];
        let codes = CodesPage {
            codes: &codes_list,
            safekeeping: short,
            recovery: None,
        }
        .render()
        .unwrap();
        let renew = RenewPage {
            shown: Some(Shown {
                qr_svg: "<svg></svg>",
                totp_uri: "otpauth://totp/x",
                codes: &codes_list,
            }),
            csrf: "t".to_owned(),
            error: None,
            notice: None,
            permanence_line: "line",
            safekeeping: short,
            recovery: None,
        }
        .render()
        .unwrap();
        for (name, html) in [("qr", &qr), ("codes", &codes), ("renew", &renew)] {
            assert!(html.contains(LINK), "{name}: {html}");
            assert!(html.contains(short), "{name}");
        }
        // the secret and the codes still come before the added text
        assert!(qr.find("Or enter this secret by hand") < qr.find(LINK));
        assert!(codes.find("aaaa-bbbb") < codes.find(LINK));
        assert_eq!(codes.matches("<code class=\"font-mono\">").count(), 2);
    }
}
