//! The NIP-05 name (FEAT-044), for a logged-in person:
//! - `GET /me/nostr`: whether the name `user_id@<host>` is on, its key, and the form;
//! - `POST /me/nostr`: `ops_head`, `action` (`enable` or `disable`) and `key` (64 hex or an
//!   npub); one commit through `nip05::set`, behind the permanence notice.
//!
//! The name shows only that this user pointed it at that key: identification, not
//! verification. Nothing of the key is logged.

use askama::Template;
use axum::Form;
use axum::extract::State;
use axum::response::Response;
use http::StatusCode;
use serde::Deserialize;
use sigillr_account::nip05::{self, Nip05Error, parse_nostr_key};
use sigillr_account::{LoggedIn, Refusal};
use sigillr_model::OpSeq;

use crate::AppState;
use crate::auth::{RefusalPage, refusal_response};
use crate::csrf;
use crate::pages::keys::session_of;
use crate::pages::notice::{self, NoticeView};
use crate::pages::{page, see_other};

/// The form's id for its CSRF token.
const FORM: &str = "nostr";

#[derive(Template)]
#[template(path = "nostr.html")]
struct NostrPage {
    /// The name, `user_id@host`.
    name: String,
    /// Whether the name is on.
    enabled: bool,
    /// The key it points at, while on.
    key: Option<String>,
    /// The route a Nostr client reads.
    route: String,
    ops_head: String,
    csrf: String,
    /// The full permanence notice while this identity has not acknowledged the current version.
    notice: Option<NoticeView>,
    permanence_line: &'static str,
    recovery: Option<crate::pages::recover::RecoveryNotice>,
}

/// The form.
#[derive(Debug, Deserialize)]
pub struct NostrForm {
    #[serde(default)]
    csrf: String,
    #[serde(default)]
    ops_head: String,
    #[serde(default)]
    action: String,
    #[serde(default)]
    key: String,
    #[serde(default)]
    notice_ack: Option<String>,
    #[serde(default)]
    notice_version: Option<u32>,
    #[serde(default)]
    notice_sha256: Option<String>,
}

fn message(status: StatusCode, title: &str, reason: &str, next: &str) -> Response {
    page(
        status,
        &RefusalPage {
            title,
            reason,
            next,
            link: Some(("/me/nostr", "Back to your Nostr name")),
        },
    )
}

/// The authority of an origin (`https://host:port` gives `host:port`).
fn host_of(origin: &str) -> &str {
    let rest = origin.split_once("://").map_or(origin, |(_, r)| r);
    rest.split('/').next().unwrap_or(rest)
}

/// The identity's last op at the registry's head, as the form carries it (empty for none).
async fn ops_head_of(st: &AppState, who: &LoggedIn) -> Option<String> {
    let reader = st.account.reader.clone();
    let user = who.user_id.clone();
    tokio::task::spawn_blocking(move || {
        let snap = reader.snapshot(reader.head().ok()?).ok()?;
        let dir = snap.identity(&user).ok()??;
        Some(
            dir.ops
                .last()
                .map(|o| o.seq.get().to_string())
                .unwrap_or_default(),
        )
    })
    .await
    .ok()
    .flatten()
}

/// `GET /me/nostr`.
pub async fn show(State(st): State<AppState>, who: LoggedIn) -> Response {
    let answer = match st.account.index.identity(&who.user_id).await {
        Ok((Some(a), _)) => a,
        Ok((None, _)) => return refusal_response(&Refusal::NotBound, false),
        Err(e) => {
            tracing::warn!(error = %e, "index unavailable: Nostr name page refused");
            return refusal_response(&Refusal::Unavailable, false);
        }
    };
    let Some(ops_head) = ops_head_of(&st, &who).await else {
        return refusal_response(&Refusal::Unavailable, false);
    };
    let record = &answer.identity.record;
    let enabled = record.nip05 && record.nip05_pubkey.is_some();
    let public = st.origins.public.trim_end_matches('/');
    let notice = notice::needed(&st, &who.user_id)
        .await
        .then(|| NoticeView::current(false));
    page(
        StatusCode::OK,
        &NostrPage {
            name: format!("{}@{}", who.user_id.as_str(), host_of(public)),
            enabled,
            key: record.nip05_pubkey.clone().filter(|_| enabled),
            route: format!(
                "{public}/.well-known/nostr.json?name={}",
                who.user_id.as_str()
            ),
            ops_head,
            csrf: csrf::issue(&st.csrf, &session_of(&who), FORM, st.clock.now()),
            notice,
            permanence_line: notice::line(),
            recovery: crate::pages::recover::notice(&st, &who),
        },
    )
}

fn set_error(e: &Nip05Error) -> Response {
    match e {
        Nip05Error::NotAKey | Nip05Error::NotOnCurve => message(
            StatusCode::UNPROCESSABLE_ENTITY,
            "Key not accepted",
            "This is not a Nostr public key: 64 hexadecimal characters or an npub.",
            "Nothing was published. Check the key and try again.",
        ),
        Nip05Error::KeyRequired => message(
            StatusCode::BAD_REQUEST,
            "Key required",
            "Turning the name on needs your Nostr public key.",
            "Nothing was published. Enter the key and try again.",
        ),
        Nip05Error::Notice(_) => message(
            StatusCode::UNPROCESSABLE_ENTITY,
            "Acknowledge the notice",
            "What you publish here is public and permanent, and you must acknowledge that first.",
            "Nothing was published. Tick the acknowledgement and try again.",
        ),
        Nip05Error::Conflict => message(
            StatusCode::CONFLICT,
            "Changed meanwhile: reload and review",
            "Your identity changed since this page was shown.",
            "Nothing was published. Reload the page, review it and save again.",
        ),
        Nip05Error::NotUsable => refusal_response(&Refusal::IdentityNotActive, false),
        Nip05Error::Store(err) => {
            tracing::warn!(error = %err, "registry failed: Nostr name not changed");
            refusal_response(&Refusal::Unavailable, false)
        }
    }
}

/// `POST /me/nostr`: turns the name on with the key sent, or off.
pub async fn submit(
    State(st): State<AppState>,
    who: LoggedIn,
    Form(f): Form<NostrForm>,
) -> Response {
    if csrf::verify(&st.csrf, &session_of(&who), FORM, &f.csrf, st.clock.now()).is_err() {
        return message(
            StatusCode::FORBIDDEN,
            "Form expired",
            "This form has expired.",
            "Go back, reload the page and submit it again.",
        );
    }
    let bad_request = || {
        message(
            StatusCode::BAD_REQUEST,
            "Form not accepted",
            "This form was not sent as the page made it.",
            "Nothing was published. Reload the page and submit it again.",
        )
    };
    let seen = match f.ops_head.trim() {
        "" => None,
        n => match n.parse::<u32>() {
            Ok(seq) if seq > 0 => Some(OpSeq::new(seq)),
            _ => return bad_request(),
        },
    };
    let (enabled, key) = match f.action.as_str() {
        "enable" if f.key.trim().is_empty() => return set_error(&Nip05Error::KeyRequired),
        "enable" => match parse_nostr_key(&f.key) {
            Ok(k) => (true, Some(k)),
            Err(e) => return set_error(&e),
        },
        "disable" => (false, None),
        _ => return bad_request(),
    };
    let ack = notice::form_ack(
        f.notice_ack.as_deref(),
        f.notice_version,
        f.notice_sha256.as_deref(),
    );
    match nip05::set(&st.account, &who, seen, enabled, key, ack.as_ref()).await {
        Ok(_) => see_other("/me/nostr"),
        Err(e) => set_error(&e),
    }
}

#[cfg(test)]
mod tests {
    use super::host_of;

    #[test]
    fn host_of_keeps_the_port_and_drops_the_scheme() {
        assert_eq!(
            host_of("https://sigillr.example.org"),
            "sigillr.example.org"
        );
        assert_eq!(host_of("https://h:8443"), "h:8443");
        assert_eq!(host_of("http://localhost:8080/"), "localhost:8080");
    }
}
