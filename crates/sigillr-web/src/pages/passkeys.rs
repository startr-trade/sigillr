//! Passkeys (FTR-010) on the certificate host, for a logged-in person:
//! - `GET /me/passkeys`: the list (added date, short id, Remove) and the Add form, which the
//!   same-origin script turns into a `navigator.credentials.create()` ceremony. Without an
//!   authenticator app the page says to set one up first, and has no form;
//! - `POST /me/passkeys`: verifies and stores the registration;
//! - `POST /me/passkeys/{id}/remove`: removes one.
//!
//! No permanence notice: nothing is published. The ceremonies' challenges are bound to the
//! presented certificate's session ([`session_word`]).

use askama::Template;
use axum::Form;
use axum::extract::{Path, State};
use axum::response::Response;
use http::StatusCode;
use serde::Deserialize;
use sigillr_account::passkey::{self, PasskeyError, PasskeyId};
use sigillr_account::{LoggedIn, Refusal, second_factor};
use time::OffsetDateTime;
use time::macros::format_description;

use crate::AppState;
use crate::auth::{CertSession, RefusalPage, refusal_response};
use crate::csrf;
use crate::pages::keys::session_of;
use crate::pages::{page, see_other};

const FORM_ADD: &str = "passkey_add";
const FORM_REMOVE: &str = "passkey_remove";

/// The session a passkey challenge is bound to: the hex SHA-256 of the presented certificate.
pub(crate) fn session_word(s: &CertSession) -> String {
    sigillr_model::id::to_hex(&s.cert_der_sha256)
}

pub(crate) struct PasskeyRow {
    pub(crate) id: String,
    pub(crate) short_id: String,
    pub(crate) added: String,
}

#[derive(Template)]
#[template(path = "passkeys.html")]
struct PasskeysPage {
    /// The creation options; `None` when no authenticator app is set up (no form).
    options: Option<String>,
    passkeys: Vec<PasskeyRow>,
    add_csrf: String,
    remove_csrf: String,
    error: Option<String>,
    recovery: Option<crate::pages::recover::RecoveryNotice>,
}

/// The Add form.
#[derive(Debug, Deserialize)]
pub struct AddForm {
    #[serde(default)]
    csrf: String,
    #[serde(default)]
    passkey: String,
}

/// A form carrying only its CSRF token.
#[derive(Debug, Deserialize)]
pub struct TokenForm {
    #[serde(default)]
    csrf: String,
}

fn day(t: OffsetDateTime) -> String {
    t.format(format_description!("[year]-[month]-[day]"))
        .unwrap_or_default()
}

fn unavailable(what: &str, e: &dyn std::fmt::Display) -> Response {
    tracing::warn!(error = %e, "{what}");
    refusal_response(&Refusal::Unavailable, false)
}

/// The page for `who`, with `status` and an optional error line.
async fn render(
    st: &AppState,
    who: &LoggedIn,
    status: StatusCode,
    error: Option<String>,
) -> Response {
    let session = session_of(who);
    let now = st.clock.now();
    let enrolled = match second_factor::status(&st.account, &who.user_id).await {
        Ok(s) => s.enrolled(),
        Err(e) => return unavailable("private store unavailable: /me/passkeys refused", &e),
    };
    let (options, passkeys) = if enrolled {
        let options =
            match passkey::begin_registration(&st.account, who, &session_word(&session)).await {
                Ok(o) => o.json,
                Err(e) => return unavailable("passkey options unavailable", &e),
            };
        let list = match passkey::list(&st.account, who).await {
            Ok(l) => l,
            Err(e) => return unavailable("passkey list unavailable", &e),
        };
        let rows = list
            .into_iter()
            .map(|p| PasskeyRow {
                id: p.id.to_string(),
                short_id: p.short_id,
                added: day(p.created_at),
            })
            .collect();
        (Some(options), rows)
    } else {
        (None, Vec::new())
    };
    page(
        status,
        &PasskeysPage {
            options,
            passkeys,
            add_csrf: csrf::issue(&st.csrf, &session, FORM_ADD, now),
            remove_csrf: csrf::issue(&st.csrf, &session, FORM_REMOVE, now),
            error,
            recovery: crate::pages::recover::notice(st, who),
        },
    )
}

fn expired() -> Response {
    page(
        StatusCode::FORBIDDEN,
        &RefusalPage {
            title: "Form expired",
            reason: "This form has expired.",
            next: "Go back, reload the page and submit it again.",
            link: Some(("/me/passkeys", "Back to your passkeys")),
        },
    )
}

/// `GET /me/passkeys`.
pub async fn show(State(st): State<AppState>, who: LoggedIn) -> Response {
    render(&st, &who, StatusCode::OK, None).await
}

/// `POST /me/passkeys`: adds the passkey the page's ceremony produced.
pub async fn add(State(st): State<AppState>, who: LoggedIn, Form(f): Form<AddForm>) -> Response {
    let session = session_of(&who);
    if csrf::verify(&st.csrf, &session, FORM_ADD, &f.csrf, st.clock.now()).is_err() {
        return expired();
    }
    let result =
        passkey::finish_registration(&st.account, &who, &session_word(&session), &f.passkey).await;
    let (status, text) = match result {
        Ok(_) => return see_other("/me/passkeys"),
        Err(PasskeyError::TotpRequired) => (
            StatusCode::FORBIDDEN,
            "Set up an authenticator app first; a passkey is added beside it.",
        ),
        Err(PasskeyError::TooMany) => (
            StatusCode::CONFLICT,
            "You already have 10 passkeys. Remove one before adding another.",
        ),
        Err(PasskeyError::Duplicate) => {
            (StatusCode::CONFLICT, "This passkey is already registered.")
        }
        Err(PasskeyError::KmsRequired) => (
            StatusCode::FORBIDDEN,
            "Passkeys are not available on this instance.",
        ),
        Err(PasskeyError::Shape(_) | PasskeyError::Check(_) | PasskeyError::ChallengeUnknown) => (
            StatusCode::UNPROCESSABLE_ENTITY,
            "The passkey was not added. Please try again.",
        ),
        Err(e @ (PasskeyError::Kms(_) | PasskeyError::Store(_) | PasskeyError::NotFound)) => {
            return unavailable("passkey registration failed", &e);
        }
    };
    render(&st, &who, status, Some(text.to_owned())).await
}

/// `POST /me/passkeys/{id}/remove`: removes one of the person's passkeys; `404` for an id that
/// is not one of theirs.
pub async fn remove(
    State(st): State<AppState>,
    Path(id): Path<String>,
    who: LoggedIn,
    Form(f): Form<TokenForm>,
) -> Response {
    if csrf::verify(
        &st.csrf,
        &session_of(&who),
        FORM_REMOVE,
        &f.csrf,
        st.clock.now(),
    )
    .is_err()
    {
        return expired();
    }
    let not_found = || {
        page(
            StatusCode::NOT_FOUND,
            &RefusalPage {
                title: "Not found",
                reason: "You have no passkey with this id.",
                next: "Go back to your passkeys.",
                link: Some(("/me/passkeys", "Back to your passkeys")),
            },
        )
    };
    let Ok(id) = PasskeyId::parse_str(&id) else {
        return not_found();
    };
    match passkey::remove(&st.account, &who, id).await {
        Ok(()) => see_other("/me/passkeys"),
        Err(PasskeyError::NotFound) => not_found(),
        Err(e) => unavailable("passkey removal failed", &e),
    }
}

#[cfg(test)]
mod tests {
    use askama::Template as _;

    use super::{PasskeyRow, PasskeysPage};

    fn render(options: Option<&str>) -> String {
        PasskeysPage {
            options: options.map(str::to_owned),
            passkeys: vec![PasskeyRow {
                id: "00000000-0000-0000-0000-000000000001".into(),
                short_id: "0a1b2c3d".into(),
                added: "2026-11-29".into(),
            }],
            add_csrf: "t".into(),
            remove_csrf: "t".into(),
            error: None,
            recovery: None,
        }
        .render()
        .unwrap()
    }

    #[test]
    fn passkeys_page_needs_totp_and_escapes_options() {
        let without = render(None);
        assert!(
            without.contains("Set up an authenticator app first; a passkey is added beside it.")
        );
        assert!(!without.contains("data-passkey=\"create\""));
        let with = render(Some(r#"{"rp":{"id":"x"},"a":"<b>"}"#));
        assert!(with.contains("data-passkey=\"create\""));
        assert!(
            with.contains("&#34;rp&#34;") || with.contains("&quot;rp&quot;"),
            "options escaped"
        );
        assert!(!with.contains("<b>"));
        assert!(with.contains("<script src=\"/assets/passkey.js\" defer></script>"));
        assert!(
            with.contains(
                "Adding a passkey needs JavaScript. An authenticator app works without it."
            )
        );
        assert!(crate::tests::no_inline_script(&with));
    }
}
