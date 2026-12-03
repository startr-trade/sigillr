//! The permanence notice on the screens (FEAT-037): `GET /notice/permanence` for command-line
//! clients, the `notice_required` refusal, and what the notice partials render.

use axum::Json;
use axum::response::{IntoResponse, Response};
use http::StatusCode;
use serde::Serialize;
use sigillr_account::NoticeAck;
use sigillr_account::notice::{self, CURRENT};
use sigillr_model::UserId;
use utoipa::ToSchema;

use crate::AppState;

/// The notice as `GET /notice/permanence` returns it.
#[derive(Debug, Serialize, ToSchema)]
pub struct NoticeBody {
    /// The notice's name (`permanence`).
    name: &'static str,
    /// The current version; send it back as `notice_version`.
    version: u32,
    /// Lower-case hex SHA-256 of `text`; send it back as `notice_sha256`.
    sha256: String,
    /// The full text (Markdown).
    text: &'static str,
    /// The one-line form.
    line: &'static str,
    /// The binding-life line shown beside the notice (FTR-022).
    binding_line: &'static str,
}

/// The notice named in a `notice_required` refusal.
#[derive(Debug, Serialize, ToSchema)]
pub struct NoticeRef {
    /// The notice's name (`permanence`).
    name: &'static str,
    /// The version to acknowledge.
    version: u32,
    /// The hash of its text.
    sha256: String,
    /// Where to read it: `/notice/permanence`.
    url: &'static str,
}

/// The `422` body when the current notice is not acknowledged.
#[derive(Debug, Serialize, ToSchema)]
pub struct NoticeRequiredBody {
    /// `notice_required`.
    error: &'static str,
    /// The notice to acknowledge.
    notice: NoticeRef,
}

const URL: &str = "/notice/permanence";

/// `GET /notice/permanence`: the current permanence notice. A client shows `text` to the
/// person and, once they acknowledge it, sends `version` and `sha256` back with what it
/// publishes (`notice_version`, `notice_sha256`).
#[utoipa::path(
    get,
    path = "/notice/permanence",
    tag = "registration",
    operation_id = "permanence_notice",
    responses(
        (status = 200, description = "The current permanence notice", body = NoticeBody)
    )
)]
pub async fn show() -> Json<NoticeBody> {
    Json(NoticeBody {
        name: CURRENT.name,
        version: CURRENT.version,
        sha256: notice::sha256_hex(&CURRENT),
        text: CURRENT.text,
        line: CURRENT.line,
        binding_line: sigillr_account::notice::BINDING_LINE,
    })
}

/// The `422 notice_required` JSON refusal.
pub(crate) fn required_json() -> Response {
    (
        StatusCode::UNPROCESSABLE_ENTITY,
        Json(NoticeRequiredBody {
            error: "notice_required",
            notice: NoticeRef {
                name: CURRENT.name,
                version: CURRENT.version,
                sha256: notice::sha256_hex(&CURRENT),
                url: URL,
            },
        }),
    )
        .into_response()
}

/// The acknowledgement a form sent: only when its checkbox is ticked and both hidden fields
/// are present. The gate still checks version and hash.
pub(crate) fn form_ack(
    ticked: Option<&str>,
    version: Option<u32>,
    sha256: Option<&str>,
) -> Option<NoticeAck> {
    match (ticked, version, sha256) {
        (Some(_), Some(version), Some(sha256)) => Some(NoticeAck {
            version,
            sha256: sha256.to_owned(),
        }),
        _ => None,
    }
}

/// What `partials/permanence_notice.html` renders: the full notice, its checkbox and hidden
/// fields; `highlight` after a refusal.
pub(crate) struct NoticeView {
    pub(crate) version: u32,
    pub(crate) sha256: String,
    pub(crate) html: String,
    pub(crate) highlight: bool,
}

impl NoticeView {
    /// The current notice.
    pub(crate) fn current(highlight: bool) -> NoticeView {
        NoticeView {
            version: CURRENT.version,
            sha256: notice::sha256_hex(&CURRENT),
            html: to_html(CURRENT.text),
            highlight,
        }
    }
}

/// The one-line form, for `partials/permanence_line.html`.
pub(crate) fn line() -> &'static str {
    CURRENT.line
}

/// The notice text as HTML: each paragraph (separated by a blank line) in its own `<p>`,
/// escaped, with `**…**` as `<strong>` (FTR-020).
fn to_html(text: &str) -> String {
    let mut out = String::new();
    for (n, para) in text
        .trim()
        .split("\n\n")
        .map(str::trim)
        .filter(|p| !p.is_empty())
        .enumerate()
    {
        out.push_str(if n == 0 { "<p>" } else { "<p class=\"mt-2\">" });
        for (i, part) in para.split("**").enumerate() {
            let escaped = part
                .replace('&', "&amp;")
                .replace('<', "&lt;")
                .replace('>', "&gt;")
                .replace('"', "&quot;")
                .replace('\'', "&#39;");
            if i % 2 == 1 {
                out.push_str("<strong>");
                out.push_str(&escaped);
                out.push_str("</strong>");
            } else {
                out.push_str(&escaped);
            }
        }
        out.push_str("</p>");
    }
    out
}

/// Whether `user` still has to acknowledge the current notice (its last acknowledged version
/// at the registry's head is not current). An unreadable registry counts as needed, so the
/// form offers the checkbox; the gate decides.
pub(crate) async fn needed(st: &AppState, user: &UserId) -> bool {
    let reader = st.account.reader.clone();
    let user = user.clone();
    let v = tokio::task::spawn_blocking(move || {
        let snap = reader.snapshot(reader.head().ok()?).ok()?;
        let dir = snap.identity(&user).ok()??;
        notice::acknowledged_version(&dir.ops)
    })
    .await
    .ok()
    .flatten();
    v != Some(CURRENT.version)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn notice_html_escapes_and_bolds() {
        assert_eq!(
            to_html("**a<b** c & d"),
            "<p><strong>a&lt;b</strong> c &amp; d</p>"
        );
        assert!(NoticeView::current(false).html.starts_with("<p><strong>"));
    }

    /// FTR-020 R-1: a blank line starts a new paragraph; the notice has three (FTR-030 R-9).
    #[test]
    fn notice_html_splits_paragraphs() {
        assert_eq!(
            to_html("**a** b\n\nc **d**\n"),
            "<p><strong>a</strong> b</p><p class=\"mt-2\">c <strong>d</strong></p>"
        );
        let html = NoticeView::current(false).html;
        assert_eq!(html.matches("<p").count(), 3, "{html}");
        assert_eq!(html.matches("</p>").count(), 3, "{html}");
    }

    /// FTR-020: the rendering changed, the text did not; an acknowledgement stays valid. The
    /// version and hash are those of the current notice (version 3 since FTR-030 R-9).
    #[test]
    fn notice_hash_and_version_unchanged() {
        assert_eq!(CURRENT.version, 3);
        assert_eq!(
            notice::sha256_hex(&CURRENT),
            "19c7f01e44bf5a5ed27bbd60f6589c7b0b4e63b2387925c73ce0c2b31777af5f"
        );
        assert_eq!(
            NoticeView::current(false).sha256,
            notice::sha256_hex(&CURRENT)
        );
    }
}
