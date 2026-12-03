//! The report and appeal pages (FEAT-048) on the certificate host, open to anyone with no
//! login: `/report` (`ReportForm`), `/appeal` (`AppealForm`, then `AppealReceipt`) and
//! `/appeal/status` (`AppealStatus`). Each form posts to its own path and the answer is the
//! response page, never a redirect, so a refused value or a token is never in a URL. Every
//! answer is `Cache-Control: no-store`: the receipt shows the token once.

use askama::Template;
use axum::Form;
use axum::extract::{Query, State};
use axum::response::Response;
use http::{HeaderValue, StatusCode, header};
use serde::Deserialize;
use sigillr_account::moderation::{
    self, ModerationDeps, ModerationError, NotAppealable, ReportReason,
};

use crate::AppState;
use crate::api::moderation::field;
use crate::pages::page;

/// The line every form shows.
pub const NO_PERSONAL_DATA: &str = "Nothing about you is kept: not your address, not your certificate and not the time, only the day.";

/// `ReportForm`: report an identity for impersonation.
#[derive(Template)]
#[template(path = "report.html")]
pub struct ReportForm {
    /// The reported user_id, as typed or from `?target=`.
    pub target: String,
    /// The note, as typed.
    pub note: String,
    /// Why the last post was refused.
    pub error: Option<String>,
    /// The report was recorded.
    pub done: bool,
    /// [`NO_PERSONAL_DATA`].
    pub private_line: &'static str,
}

/// `AppealForm`: appeal the refusal of a user_id or pseudonym.
#[derive(Template)]
#[template(path = "appeal.html")]
pub struct AppealForm {
    /// `user_id` or `pseudonym`.
    pub kind: String,
    /// The refused value, as typed (only in a response body).
    pub value: String,
    /// The note, as typed.
    pub note: String,
    /// Why the last post was refused.
    pub error: Option<String>,
    /// [`NO_PERSONAL_DATA`].
    pub private_line: &'static str,
}

/// `AppealReceipt`: the appeal's id and its token, shown once.
#[derive(Template)]
#[template(path = "appeal_receipt.html")]
pub struct AppealReceipt {
    /// The appeal's id.
    pub appeal_id: String,
    /// The token that reads the decision.
    pub token: String,
    /// [`NO_PERSONAL_DATA`].
    pub private_line: &'static str,
}

/// `AppealStatus`: read an appeal's decision with its id and token.
#[derive(Template)]
#[template(path = "appeal_status.html")]
pub struct AppealStatus {
    /// The appeal's id, as typed.
    pub appeal_id: String,
    /// `open`, `upheld` or `rejected`, once read.
    pub status: Option<String>,
    /// The maintainers' note, once decided.
    pub decision_note: Option<String>,
    /// Why the last post was refused.
    pub error: Option<String>,
    /// [`NO_PERSONAL_DATA`].
    pub private_line: &'static str,
}

fn no_store(mut r: Response) -> Response {
    r.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    r
}

fn show(status: StatusCode, t: &impl Template) -> Response {
    no_store(page(status, t))
}

/// The page's status and sentence for a refused request.
fn refused(e: &ModerationError) -> (StatusCode, String) {
    match e {
        ModerationError::NotFound => (
            StatusCode::NOT_FOUND,
            "No identity has this user_id, or no appeal has this id and token.".into(),
        ),
        ModerationError::NoteRejected => (
            StatusCode::BAD_REQUEST,
            "The note is longer than 500 characters or holds contact details. Remove them: nothing personal is kept.".into(),
        ),
        ModerationError::TooLong => (
            StatusCode::BAD_REQUEST,
            "The value is longer than 128 bytes.".into(),
        ),
        ModerationError::NotRefused => (
            StatusCode::CONFLICT,
            "This value is not refused, so there is nothing to appeal: you can use it.".into(),
        ),
        ModerationError::NotAppealable(why) => (
            StatusCode::UNPROCESSABLE_ENTITY,
            match why {
                NotAppealable::RuleNeverOverridden => "This refusal cannot be appealed: hidden characters, the user_id grammar and email-like values are never overridden.",
                NotAppealable::RefusedBySeveralRules => "This refusal cannot be appealed: more than one rule refuses this value, and an appeal can allow only one. Choose another value.",
                NotAppealable::UserIdNeverReused => "This refusal cannot be appealed: the user_id belongs to an identity, and a user_id is never reused.",
            }
            .into(),
        ),
        ModerationError::Decided => (StatusCode::CONFLICT, "This was already decided.".into()),
        ModerationError::Random | ModerationError::Private(_) | ModerationError::Index(_) => {
            tracing::warn!(error = %e, "moderation page refused: store unavailable");
            (
                StatusCode::SERVICE_UNAVAILABLE,
                "Try again later; nothing was recorded.".into(),
            )
        }
    }
}

/// `?target=` of `/report`.
#[derive(Debug, Default, Deserialize)]
pub struct ReportQuery {
    #[serde(default)]
    target: Option<String>,
}

/// The `/report` form.
#[derive(Debug, Deserialize)]
pub struct ReportPost {
    #[serde(default)]
    target: String,
    #[serde(default)]
    note: String,
}

/// `GET /report`: the form, the target filled from `?target=`.
pub async fn report_form(Query(q): Query<ReportQuery>) -> Response {
    show(
        StatusCode::OK,
        &ReportForm {
            target: q.target.unwrap_or_default(),
            note: String::new(),
            error: None,
            done: false,
            private_line: NO_PERSONAL_DATA,
        },
    )
}

/// `POST /report`: records the report, or shows the form again with why not.
pub async fn report_submit(State(st): State<AppState>, Form(f): Form<ReportPost>) -> Response {
    let d = ModerationDeps::from(st.account.as_ref());
    let note = Some(f.note.as_str()).filter(|n| !n.trim().is_empty());
    match moderation::file_report(&d, &f.target, ReportReason::Impersonation, note).await {
        Ok(_) => show(
            StatusCode::OK,
            &ReportForm {
                target: f.target,
                note: String::new(),
                error: None,
                done: true,
                private_line: NO_PERSONAL_DATA,
            },
        ),
        Err(e) => {
            let (status, why) = refused(&e);
            show(
                status,
                &ReportForm {
                    target: f.target,
                    note: f.note,
                    error: Some(why),
                    done: false,
                    private_line: NO_PERSONAL_DATA,
                },
            )
        }
    }
}

/// `?kind=` of `/appeal`.
#[derive(Debug, Default, Deserialize)]
pub struct AppealQuery {
    #[serde(default)]
    kind: Option<String>,
}

/// The `/appeal` form.
#[derive(Debug, Deserialize)]
pub struct AppealPost {
    #[serde(default)]
    kind: String,
    #[serde(default)]
    value: String,
    #[serde(default)]
    note: String,
}

fn kind_or_default(k: Option<&str>) -> String {
    match k.map(str::trim) {
        Some("pseudonym") => "pseudonym".into(),
        _ => "user_id".into(),
    }
}

/// `GET /appeal`: the form; `?kind=user_id|pseudonym` selects the field. The refused value is
/// typed again, never carried in the link.
pub async fn appeal_form(Query(q): Query<AppealQuery>) -> Response {
    show(
        StatusCode::OK,
        &AppealForm {
            kind: kind_or_default(q.kind.as_deref()),
            value: String::new(),
            note: String::new(),
            error: None,
            private_line: NO_PERSONAL_DATA,
        },
    )
}

/// `POST /appeal`: records the appeal and shows the receipt with its token, once.
pub async fn appeal_submit(State(st): State<AppState>, Form(f): Form<AppealPost>) -> Response {
    let form = |error: Option<String>, f: AppealPost| AppealForm {
        kind: kind_or_default(Some(&f.kind)),
        value: f.value,
        note: f.note,
        error,
        private_line: NO_PERSONAL_DATA,
    };
    let Some(kind) = field(&f.kind) else {
        return show(
            StatusCode::BAD_REQUEST,
            &form(Some("Choose user_id or pseudonym.".into()), f),
        );
    };
    let d = ModerationDeps::from(st.account.as_ref());
    let note = Some(f.note.as_str()).filter(|n| !n.trim().is_empty());
    match moderation::file_appeal(&d, kind, &f.value, note).await {
        Ok((id, token)) => show(
            StatusCode::OK,
            &AppealReceipt {
                appeal_id: id.to_string(),
                token,
                private_line: NO_PERSONAL_DATA,
            },
        ),
        Err(e) => {
            let (status, why) = refused(&e);
            show(status, &form(Some(why), f))
        }
    }
}

/// The `/appeal/status` form.
#[derive(Debug, Deserialize)]
pub struct StatusPost {
    #[serde(default)]
    appeal_id: String,
    #[serde(default)]
    token: String,
}

/// `GET /appeal/status`: the form (id and token).
pub async fn status_form() -> Response {
    show(
        StatusCode::OK,
        &AppealStatus {
            appeal_id: String::new(),
            status: None,
            decision_note: None,
            error: None,
            private_line: NO_PERSONAL_DATA,
        },
    )
}

/// `POST /appeal/status`: the decision, for the holder of the token.
pub async fn status_submit(State(st): State<AppState>, Form(f): Form<StatusPost>) -> Response {
    let d = ModerationDeps::from(st.account.as_ref());
    let read = match moderation::parse_id(&f.appeal_id) {
        Some(id) => moderation::appeal_status(&d, id, &f.token).await,
        None => Err(ModerationError::NotFound),
    };
    match read {
        Ok(v) => show(
            StatusCode::OK,
            &AppealStatus {
                appeal_id: f.appeal_id,
                status: Some(v.status.as_str().to_owned()),
                decision_note: v.decision_note,
                error: None,
                private_line: NO_PERSONAL_DATA,
            },
        ),
        Err(e) => {
            let (status, why) = refused(&e);
            show(
                status,
                &AppealStatus {
                    appeal_id: f.appeal_id,
                    status: None,
                    decision_note: None,
                    error: Some(why),
                    private_line: NO_PERSONAL_DATA,
                },
            )
        }
    }
}
