//! Recovery (FEAT-033).
//!
//! - `GET/POST /recover` (a new certificate, not bound yet): the user_id, the kind of second
//!   factor and the code. Success publishes the pending recovery and shows its deadline.
//! - `POST /me/recoveries/{id}/cancel` (a still-valid bound key of the identity): cancels it.
//! - [`RecoveryNotice`]: the banner `partials/notices.html` shows on every logged-in page while a
//!   recovery is pending.

use askama::Template;
use axum::Form;
use axum::extract::{FromRequest, FromRequestParts, Path, Request, State};
use axum::response::{IntoResponse, Response};
use http::StatusCode;
use serde::Deserialize;
use sigillr_account::recovery::{self, FactorKind};
use sigillr_account::second_factor::FactorError;
use sigillr_account::{
    CheckedCert, Factor, LoggedIn, LoginNotice, RecoveryError, RecoveryId, RecoveryRequest, Refusal,
};
use sigillr_pki::fingerprint::short;
use time::OffsetDateTime;
use time::macros::format_description;

use crate::AppState;
use crate::auth::{CertSession, RefusalPage, ocsp_staple, refusal_response};
use crate::csrf;
use crate::pages::keys::session_of;
use crate::pages::notice::{self as permanence, NoticeView};
use crate::pages::passkeys::session_word;
use crate::pages::{page, presented, see_other};

/// The recovery form.
const FORM: &str = "recover";
/// The Cancel button of the notice.
pub(crate) const FORM_CANCEL: &str = "recovery_cancel";

/// When, in the pages' words.
pub(crate) fn when(t: OffsetDateTime) -> String {
    t.format(format_description!(
        "[year]-[month]-[day] [hour]:[minute] UTC"
    ))
    .unwrap_or_default()
}

fn factor_words(k: FactorKind) -> &'static str {
    match k {
        FactorKind::Totp => "a code from an authenticator app",
        FactorKind::RecoveryCode => "a recovery code",
        FactorKind::Passkey => "a passkey",
    }
}

/// The pending-recovery banner of `partials/notices.html`, which the OIDC consent screen also
/// shows (FEAT-033 R-4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveryNotice {
    pub(crate) id: String,
    pub(crate) requested: String,
    pub(crate) factor: &'static str,
    pub(crate) deadline: String,
    pub(crate) key: String,
    pub(crate) csrf: String,
}

/// The banner for `who`'s login, if a recovery is pending.
pub fn notice(st: &AppState, who: &LoggedIn) -> Option<RecoveryNotice> {
    who.notices.iter().find_map(|n| match n {
        LoginNotice::PendingRecovery(p) => Some(RecoveryNotice {
            id: p.recovery_id.to_string(),
            requested: when(p.requested_at),
            factor: factor_words(p.authorised_by),
            deadline: when(p.effective_after),
            key: short(&p.new_key),
            csrf: csrf::issue(&st.csrf, &session_of(who), FORM_CANCEL, st.clock.now()),
        }),
        _ => None,
    })
}

#[derive(Template)]
#[template(path = "recover.html")]
struct RecoverPage {
    fingerprint: String,
    csrf: String,
    user_id: String,
    recovery_code: bool,
    /// The passkey radio was the one chosen (FTR-010).
    passkey: bool,
    /// The request options for the passkey ceremony; `None` renders no passkey option.
    passkey_options: Option<String>,
    error: Option<String>,
    /// The full permanence notice, once a request came back needing it (FEAT-037).
    notice: Option<NoticeView>,
    permanence_line: &'static str,
}

#[derive(Template)]
#[template(path = "recover_requested.html")]
struct RequestedPage {
    user_id: String,
    key: String,
    deadline: String,
}

/// The form.
#[derive(Debug, Deserialize)]
struct RecoverForm {
    #[serde(default)]
    user_id: String,
    /// `totp`, `recovery_code` or `passkey`.
    #[serde(default)]
    factor: String,
    /// The passkey answer the script fills in (FTR-010).
    #[serde(default)]
    passkey: String,
    /// The permanence notice checkbox and the notice shown (FEAT-037).
    #[serde(default)]
    notice_ack: Option<String>,
    #[serde(default)]
    notice_version: Option<u32>,
    #[serde(default)]
    notice_sha256: Option<String>,
    #[serde(default)]
    code: String,
    #[serde(default)]
    csrf: String,
}

/// A form carrying only its CSRF token.
#[derive(Debug, Deserialize)]
pub struct TokenForm {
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
            link: Some(("/me", "Back to your account")),
        },
    )
}

enum Ready {
    Go(CertSession, Box<CheckedCert>),
    Done(Response),
}

/// The presented certificate, checked and not bound. A bound key goes to `/me`. Recoveries
/// past their deadline are finalised first, so a person coming back with the new certificate
/// after the deadline does not wait for the finaliser's tick.
async fn ready(st: &AppState, parts: &mut http::request::Parts) -> Ready {
    let session = match CertSession::from_request_parts(parts, st).await {
        Ok(s) => s,
        Err(r) => return Ready::Done(r.into_response()),
    };
    let chain = presented(parts);
    let checked = match st
        .login
        .certificate(chain.as_deref(), ocsp_staple(parts).as_deref())
        .await
    {
        Ok(c) => c,
        Err(r) => return Ready::Done(refusal_response(&r, false)),
    };
    finalise_due(st).await;
    match st.account.index.key(&checked.cert.fingerprint).await {
        Ok((Some(_), _)) => Ready::Done(see_other("/me")),
        Ok((None, _)) => Ready::Go(session, Box::new(checked)),
        Err(e) => {
            tracing::warn!(error = %e, "index unavailable: recovery refused");
            Ready::Done(refusal_response(&Refusal::Unavailable, false))
        }
    }
}

/// Finalises every recovery past its deadline; a failure is logged and left to the job.
pub(crate) async fn finalise_due(st: &AppState) {
    if let Err(e) = recovery::finalise_due(&st.account).await {
        tracing::warn!(error = %e, "recoveries not finalised; left to the finaliser");
    }
}

/// Which factor the form had chosen.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Chosen {
    Totp,
    RecoveryCode,
    Passkey,
}

impl Chosen {
    fn of(word: &str) -> Chosen {
        match word {
            "recovery_code" => Chosen::RecoveryCode,
            "passkey" => Chosen::Passkey,
            _ => Chosen::Totp,
        }
    }
}

async fn form_page(
    st: &AppState,
    session: &CertSession,
    status: StatusCode,
    user_id: String,
    chosen: Chosen,
    error: Option<String>,
    notice: Option<NoticeView>,
) -> Response {
    // A fresh challenge for this certificate's session; without one the page offers no passkey.
    let passkey_options =
        match sigillr_account::passkey::begin_recovery(&st.account, &session_word(session)).await {
            Ok(o) => Some(o.json),
            Err(e) => {
                tracing::warn!(error = %e, "recovery: passkey option unavailable");
                None
            }
        };
    page(
        status,
        &RecoverPage {
            fingerprint: short(&session.key_fingerprint),
            csrf: csrf::issue(&st.csrf, session, FORM, st.clock.now()),
            user_id,
            recovery_code: chosen == Chosen::RecoveryCode,
            passkey: chosen == Chosen::Passkey && passkey_options.is_some(),
            passkey_options,
            error,
            notice,
            permanence_line: permanence::line(),
        },
    )
}

/// `GET /recover`: the form.
pub async fn show(State(st): State<AppState>, req: Request) -> Response {
    let (mut parts, _) = req.into_parts();
    match ready(&st, &mut parts).await {
        Ready::Done(r) => r,
        Ready::Go(session, _) => {
            form_page(
                &st,
                &session,
                StatusCode::OK,
                String::new(),
                Chosen::Totp,
                None,
                None,
            )
            .await
        }
    }
}

/// `POST /recover`: checks the factor and publishes the pending recovery.
pub async fn submit(State(st): State<AppState>, req: Request) -> Response {
    let (mut parts, body) = req.into_parts();
    let (session, checked) = match ready(&st, &mut parts).await {
        Ready::Done(r) => return r,
        Ready::Go(s, c) => (s, *c),
    };
    let req = Request::from_parts(parts, body);
    let f = match Form::<RecoverForm>::from_request(req, &st).await {
        Ok(Form(f)) => f,
        Err(e) => return e.into_response(),
    };
    let chosen = Chosen::of(&f.factor);
    // The notice stays on the form once it was shown (FEAT-037).
    let notice_shown = f.notice_version.is_some();
    if csrf::verify(&st.csrf, &session, FORM, &f.csrf, st.clock.now()).is_err() {
        return form_page(
            &st,
            &session,
            StatusCode::FORBIDDEN,
            f.user_id,
            chosen,
            Some("This form has expired. Please submit it again.".to_owned()),
            notice_shown.then(|| NoticeView::current(false)),
        )
        .await;
    }
    let ack = permanence::form_ack(
        f.notice_ack.as_deref(),
        f.notice_version,
        f.notice_sha256.as_deref(),
    );
    // An absent or empty code or passkey answer is no second factor at all (FEAT-034 R-3).
    let factor = match chosen {
        Chosen::Passkey if f.passkey.trim().is_empty() => None,
        Chosen::Passkey => Some(Factor::Passkey(f.passkey)),
        _ if f.code.trim().is_empty() => None,
        Chosen::RecoveryCode => Some(Factor::RecoveryCode(f.code)),
        Chosen::Totp => Some(Factor::Totp(f.code)),
    };
    let typed = f.user_id.clone();
    let req = RecoveryRequest {
        user_id: f.user_id,
        factor,
        notice: ack,
        session: session_word(&session),
    };
    match recovery::request(&st.account, checked, req).await {
        Ok(p) => page(
            StatusCode::OK,
            &RequestedPage {
                user_id: typed.trim().to_owned(),
                key: short(&p.new_key),
                deadline: when(p.effective_after),
            },
        ),
        Err(e) => refused(&st, &session, e, typed, chosen, notice_shown).await,
    }
}

async fn refused(
    st: &AppState,
    session: &CertSession,
    e: RecoveryError,
    typed: String,
    chosen: Chosen,
    notice_shown: bool,
) -> Response {
    let (status, text) = match e {
        RecoveryError::NoticeRequired(_) => {
            return form_page(
                st,
                session,
                StatusCode::UNPROCESSABLE_ENTITY,
                typed,
                chosen,
                Some(
                    "Nothing was published. Read the notice, tick the box to acknowledge it, and submit the form again."
                        .to_owned(),
                ),
                Some(NoticeView::current(true)),
            )
            .await;
        }
        RecoveryError::Refused(r) => return refusal_response(&r, false),
        RecoveryError::NotPublished => {
            return crate::pages::lifecycle::identity_provisional(false);
        }
        RecoveryError::AlreadyBound => return see_other("/me"),
        RecoveryError::NoSuchIdentity => (
            StatusCode::NOT_FOUND,
            "No identity has this user_id.".to_owned(),
        ),
        RecoveryError::IdentityDisabled => (
            StatusCode::FORBIDDEN,
            "This identity is disabled, so it cannot be recovered.".to_owned(),
        ),
        RecoveryError::NotAllowed | RecoveryError::NotPending => (
            StatusCode::FORBIDDEN,
            "This identity cannot be recovered.".to_owned(),
        ),
        RecoveryError::SecondFactorRequired => (
            StatusCode::FORBIDDEN,
            "Replacing your certificate needs your second factor: enter a code from your authenticator app or one of your recovery codes.".to_owned(),
        ),
        RecoveryError::NoSecondFactor => (
            StatusCode::FORBIDDEN,
            "This identity has no second factor, so it cannot be recovered.".to_owned(),
        ),
        RecoveryError::AlreadyPending { effective_after } => (
            StatusCode::CONFLICT,
            format!(
                "A recovery of this identity is already pending. It takes effect at {}.",
                when(effective_after)
            ),
        ),
        RecoveryError::Factor(FactorError::Locked { until }) => (
            StatusCode::TOO_MANY_REQUESTS,
            format!(
                "Too many wrong codes. Recovery of this identity is locked until {}.",
                when(until)
            ),
        ),
        // Shape and checked refusals of a passkey read the same, so the page does not tell
        // which kind counted (FTR-010).
        RecoveryError::Factor(FactorError::WrongCode | FactorError::NotEnrolled)
            if chosen == Chosen::Passkey =>
        {
            (StatusCode::FORBIDDEN, "The passkey was not accepted.".to_owned())
        }
        RecoveryError::Factor(FactorError::WrongCode | FactorError::NotEnrolled) => {
            (StatusCode::FORBIDDEN, "That code is not valid.".to_owned())
        }
        RecoveryError::Factor(other) => {
            tracing::warn!(error = %other, "recovery: second factor unavailable");
            return refusal_response(&Refusal::Unavailable, false);
        }
        RecoveryError::Store(err) => {
            tracing::warn!(error = %err, "recovery: registry write failed");
            return refusal_response(&Refusal::Unavailable, false);
        }
    };
    form_page(
        st,
        session,
        status,
        typed,
        chosen,
        Some(text),
        notice_shown.then(|| NoticeView::current(false)),
    )
    .await
}

/// `POST /me/recoveries/{id}/cancel`: cancels the pending recovery with a bound key of its
/// identity. `409` when it is no longer pending, `403` when it is not this identity's.
pub async fn cancel(
    State(st): State<AppState>,
    Path(id): Path<String>,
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
        return message(
            StatusCode::FORBIDDEN,
            "Form expired",
            "This form has expired.",
            "Go back, reload the page and submit it again.",
        );
    }
    let not_ours = || {
        message(
            StatusCode::FORBIDDEN,
            "Not allowed",
            "This recovery is not one of your identity's.",
            "Only a key bound to the identity being recovered can cancel it.",
        )
    };
    let Some(id) = RecoveryId::parse(&id) else {
        return not_ours();
    };
    match recovery::cancel(&st.account, &who, &id).await {
        Ok(_) => see_other("/me"),
        Err(RecoveryError::NotAllowed) => not_ours(),
        Err(RecoveryError::NotPending) => message(
            StatusCode::CONFLICT,
            "Not pending",
            "This recovery is no longer pending.",
            "It has already taken effect or been cancelled.",
        ),
        Err(e) => {
            tracing::warn!(error = %e, "recovery cancel failed");
            refusal_response(&Refusal::Unavailable, false)
        }
    }
}

#[cfg(test)]
mod tests {
    use askama::Template as _;

    use super::RecoverPage;

    fn render(options: Option<&str>) -> String {
        RecoverPage {
            fingerprint: "ab12".into(),
            csrf: "t".into(),
            user_id: String::new(),
            recovery_code: false,
            passkey: false,
            passkey_options: options.map(str::to_owned),
            error: None,
            notice: None,
            permanence_line: crate::pages::notice::line(),
        }
        .render()
        .unwrap()
    }

    #[test]
    fn recover_form_offers_passkey_only_with_script() {
        let html = render(Some(r#"{"challenge":"AA","rpId":"x"}"#));
        // The radio sits inside an element the script reveals; without the script it is hidden.
        let radio = html.find("value=\"passkey\"").expect("a passkey radio");
        let wrapper = html[..radio].rfind("<label").expect("its label");
        assert!(html[wrapper..radio].contains("data-passkey-only hidden"));
        assert!(html.contains("data-passkey=\"get\""));
        assert!(html.contains("name=\"passkey\""));
        assert!(html.contains("<script src=\"/assets/passkey.js\" defer></script>"));
        assert!(crate::tests::no_inline_script(&html));
        // No options (the challenge could not be made): no passkey option and no script.
        let none = render(None);
        assert!(!none.contains("value=\"passkey\""));
        // the theme script of the layout is the one script left (FTR-027)
        assert!(!none.contains("<script src=\"/assets/passkey.js\""));
        assert_eq!(none.matches("<script").count(), 1);
    }
}
