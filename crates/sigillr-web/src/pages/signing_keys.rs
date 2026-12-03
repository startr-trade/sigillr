//! Signing keys bound by a signed challenge (FEAT-041), for a logged-in person:
//! - `GET /me/signing-keys`: the identity's signing keys and the card "Add an SSH key";
//! - `POST /me/signing-keys/challenge` (`kind=ssh`): issues a challenge and shows its message,
//!   a download of it, the exact commands, and the form for the public key and the signature;
//! - `POST /me/signing-keys`: `challenge_id`, `public_key`, `signature`; binds the key in one
//!   commit, behind the permanence notice.
//!
//! The challenge is spent by the first submission, valid or not: a refused one needs a new
//! challenge. Nothing of the key or the signature is logged.

use askama::Template;
use axum::Form;
use axum::extract::State;
use axum::response::Response;
use http::StatusCode;
use serde::Deserialize;
use sigillr_account::signing_keys::SigningKind;
use sigillr_account::signing_keys::bind::{BindError, bind};
use sigillr_account::signing_keys::challenge::{self, ChallengeError, Uuid};
use sigillr_account::{LoggedIn, Refusal};
use sigillr_model::{EffectiveKeyStatus, KeyUsage};
use time::OffsetDateTime;
use time::macros::format_description;

use crate::AppState;
use crate::auth::{RefusalPage, refusal_response};
use crate::csrf;
use crate::pages::keys::session_of;
use crate::pages::notice::{self, NoticeView};
use crate::pages::{page, see_other};

/// The form asking for a challenge (on `/me/signing-keys`).
const FORM_CHALLENGE: &str = "signing_key_challenge";
/// The form binding the key (on the challenge page).
const FORM_BIND: &str = "signing_key_bind";

/// The file the challenge is saved as; the commands name it.
pub const CHALLENGE_FILE: &str = "sigillr-challenge.txt";

/// One signing key as the page lists it.
pub(crate) struct SigningKeyRow {
    pub(crate) fingerprint: String,
    pub(crate) algorithm: String,
    pub(crate) bound: String,
    pub(crate) status: &'static str,
}

#[derive(Template)]
#[template(path = "signing_keys.html")]
struct SigningKeysPage {
    keys: Vec<SigningKeyRow>,
    challenge_csrf: String,
    recovery: Option<crate::pages::recover::RecoveryNotice>,
}

#[derive(Template)]
#[template(path = "signing_key_challenge.html")]
struct ChallengePage {
    challenge_id: String,
    message: String,
    /// The message as a `data:` URL, for the download link.
    download: String,
    file: &'static str,
    expires: String,
    bind_csrf: String,
    /// The full permanence notice while this identity has not acknowledged the current version.
    notice: Option<NoticeView>,
    permanence_line: &'static str,
    recovery: Option<crate::pages::recover::RecoveryNotice>,
}

/// The challenge form.
#[derive(Debug, Deserialize)]
pub struct ChallengeForm {
    #[serde(default)]
    csrf: String,
    #[serde(default)]
    kind: String,
}

/// The bind form.
#[derive(Debug, Deserialize)]
pub struct BindForm {
    #[serde(default)]
    csrf: String,
    #[serde(default)]
    challenge_id: String,
    #[serde(default)]
    public_key: String,
    #[serde(default)]
    signature: String,
    #[serde(default)]
    notice_ack: Option<String>,
    #[serde(default)]
    notice_version: Option<u32>,
    #[serde(default)]
    notice_sha256: Option<String>,
}

fn day(t: OffsetDateTime) -> String {
    t.format(format_description!("[year]-[month]-[day]"))
        .unwrap_or_default()
}

fn message(status: StatusCode, title: &str, reason: &str, next: &str) -> Response {
    page(
        status,
        &RefusalPage {
            title,
            reason,
            next,
            link: Some(("/me/signing-keys", "Back to your signing keys")),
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

/// `data:text/plain` with the message percent-encoded.
fn data_url(text: &str) -> String {
    let mut out = String::from("data:text/plain;charset=utf-8,");
    for b in text.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// `GET /me/signing-keys`.
pub async fn show(State(st): State<AppState>, who: LoggedIn) -> Response {
    let answer = match st.account.index.identity(&who.user_id).await {
        Ok((Some(a), _)) => a,
        Ok((None, _)) => return refusal_response(&Refusal::NotBound, false),
        Err(e) => {
            tracing::warn!(error = %e, "index unavailable: signing keys page refused");
            return refusal_response(&Refusal::Unavailable, false);
        }
    };
    let now = st.clock.now();
    let keys = answer
        .keys
        .iter()
        .filter(|k| k.usage == KeyUsage::Signing)
        .map(|k| SigningKeyRow {
            fingerprint: k.fingerprint.to_string(),
            algorithm: k.algorithm.clone(),
            bound: day(k.bound.at),
            status: match k.effective_status(now, None) {
                EffectiveKeyStatus::Active => "active",
                EffectiveKeyStatus::Revoked => "revoked",
                EffectiveKeyStatus::Expired => "expired",
                EffectiveKeyStatus::NotYetValid => "not yet valid",
                EffectiveKeyStatus::Lapsed => "lapsed",
            },
        })
        .collect();
    page(
        StatusCode::OK,
        &SigningKeysPage {
            keys,
            challenge_csrf: csrf::issue(&st.csrf, &session_of(&who), FORM_CHALLENGE, now),
            recovery: crate::pages::recover::notice(&st, &who),
        },
    )
}

fn challenge_error(e: &ChallengeError) -> Response {
    match e {
        ChallengeError::RateLimited => message(
            StatusCode::TOO_MANY_REQUESTS,
            "Too many challenges",
            "This identity asked for the most challenges allowed in one hour.",
            "Wait an hour, then ask for a new challenge.",
        ),
        ChallengeError::Unknown
        | ChallengeError::Expired
        | ChallengeError::Reused
        | ChallengeError::WrongKind => message(
            StatusCode::BAD_REQUEST,
            "Challenge not accepted",
            match e {
                ChallengeError::Expired => "This challenge has expired.",
                ChallengeError::Reused => "This challenge was already used.",
                _ => "This challenge is not one issued to you for this kind of key.",
            },
            "Ask for a new challenge and sign it.",
        ),
        ChallengeError::Unavailable | ChallengeError::Private(_) => {
            tracing::warn!(error = %e, "signing-key challenge refused");
            refusal_response(&Refusal::Unavailable, false)
        }
    }
}

/// `POST /me/signing-keys/challenge`: issues a challenge for `kind`.
pub async fn issue(
    State(st): State<AppState>,
    who: LoggedIn,
    Form(f): Form<ChallengeForm>,
) -> Response {
    let now = st.clock.now();
    if csrf::verify(&st.csrf, &session_of(&who), FORM_CHALLENGE, &f.csrf, now).is_err() {
        return form_expired();
    }
    let Some(kind) = SigningKind::parse(&f.kind) else {
        return message(
            StatusCode::BAD_REQUEST,
            "Key type not accepted",
            "Only SSH keys can be added here.",
            "Go back and choose Add an SSH key.",
        );
    };
    let c = match challenge::issue(&st.account, &who.user_id, kind).await {
        Ok(c) => c,
        Err(e) => return challenge_error(&e),
    };
    let notice = notice::needed(&st, &who.user_id)
        .await
        .then(|| NoticeView::current(false));
    page(
        StatusCode::OK,
        &ChallengePage {
            challenge_id: c.id.hyphenated().to_string(),
            download: data_url(&c.message),
            message: c.message,
            file: CHALLENGE_FILE,
            expires: c
                .expires_at
                .format(format_description!(
                    "[year]-[month]-[day] [hour]:[minute] UTC"
                ))
                .unwrap_or_default(),
            bind_csrf: csrf::issue(&st.csrf, &session_of(&who), FORM_BIND, now),
            notice,
            permanence_line: notice::line(),
            recovery: crate::pages::recover::notice(&st, &who),
        },
    )
}

fn bind_error(e: &BindError) -> Response {
    match e {
        BindError::Challenge(c) => challenge_error(c),
        BindError::Key(k) => message(
            StatusCode::UNPROCESSABLE_ENTITY,
            "Key not accepted",
            &format!("The key or the signature was refused: {k}."),
            "Check the public key and the signature file, then ask for a new challenge.",
        ),
        BindError::TooManyKeys => message(
            StatusCode::CONFLICT,
            "Too many keys",
            "This identity holds the most keys allowed.",
            "Nothing was published.",
        ),
        BindError::AlreadyBound => message(
            StatusCode::CONFLICT,
            "Key already bound",
            "This key is already bound (to this or another identity) or was revoked.",
            "Nothing was published. A key is bound at most once, ever.",
        ),
        BindError::Notice(_) => message(
            StatusCode::UNPROCESSABLE_ENTITY,
            "Acknowledge the notice",
            "What you publish here is public and permanent, and you must acknowledge that first.",
            "Nothing was published. Ask for a new challenge and tick the acknowledgement.",
        ),
        BindError::NotUsable => refusal_response(&Refusal::IdentityNotActive, false),
        BindError::NotPublished => crate::pages::lifecycle::identity_provisional(false),
        BindError::Store(err) => {
            tracing::warn!(error = %err, "registry failed: signing key not bound");
            refusal_response(&Refusal::Unavailable, false)
        }
    }
}

/// `POST /me/signing-keys`: binds the key whose signature over the challenge is sent.
pub async fn submit(
    State(st): State<AppState>,
    who: LoggedIn,
    Form(f): Form<BindForm>,
) -> Response {
    if csrf::verify(
        &st.csrf,
        &session_of(&who),
        FORM_BIND,
        &f.csrf,
        st.clock.now(),
    )
    .is_err()
    {
        return form_expired();
    }
    let Ok(id) = Uuid::parse_str(f.challenge_id.trim()) else {
        return challenge_error(&ChallengeError::Unknown);
    };
    let ack = notice::form_ack(
        f.notice_ack.as_deref(),
        f.notice_version,
        f.notice_sha256.as_deref(),
    );
    match bind(
        &st.account,
        &who,
        id,
        &f.public_key,
        &f.signature,
        ack.as_ref(),
    )
    .await
    {
        Ok(_) => see_other("/me/signing-keys"),
        Err(e) => bind_error(&e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn data_url_escapes_everything_but_unreserved() {
        assert_eq!(
            data_url("a b\n:é"),
            "data:text/plain;charset=utf-8,a%20b%0A%3A%C3%A9"
        );
    }
}
