//! Impersonation reports and name-refusal appeals over JSON (FEAT-048), on the certificate host.
//!
//! All three routes are open to anyone and ask for no login: a refused person has no account,
//! and a reporter stays anonymous. Each is limited per client (`Report` or `Appeal` class).
//! Nothing about the client is kept. An appeal's token travels in a header, never a URL, and
//! every error is a `Problem` body.

use axum::Json;
use axum::extract::{Path, State};
use axum::response::{IntoResponse, Response};
use http::{HeaderMap, HeaderValue, StatusCode, header};
use serde::{Deserialize, Serialize};
use sigillr_account::moderation::{
    self, ModerationDeps, ModerationError, NotAppealable, ReportReason,
};
use sigillr_api::answer::Problem;
use sigillr_model::names::Field;
use utoipa::ToSchema;

use crate::AppState;

/// The body of `POST /v1/reports`.
#[derive(Debug, Deserialize, ToSchema)]
pub struct AbuseReportRequest {
    /// The reported identity's user_id.
    pub target: String,
    /// Why: `impersonation`.
    pub reason: String,
    /// What the maintainers should know, at most 500 characters, with no contact details.
    #[serde(default)]
    pub note: Option<String>,
}

/// The `201` body of `POST /v1/reports`.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct AbuseReportFiled {
    /// The report's id.
    #[schema(value_type = String, format = Uuid)]
    pub report_id: String,
}

/// The body of `POST /v1/appeals`.
#[derive(Debug, Deserialize, ToSchema)]
pub struct NameAppealRequest {
    /// Which value was refused: `user_id` or `pseudonym`.
    pub kind: String,
    /// The refused value, typed again.
    pub value: String,
    /// Why it should be allowed, at most 500 characters, with no contact details.
    #[serde(default)]
    pub note: Option<String>,
}

/// The `201` body of `POST /v1/appeals`: the token is shown once.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct NameAppealFiled {
    /// The appeal's id.
    #[schema(value_type = String, format = Uuid)]
    pub appeal_id: String,
    /// The secret that reads the appeal's status; shown only now, so keep it.
    pub token: String,
    /// What to do with the token.
    pub notice: String,
}

/// The `200` body of `GET /v1/appeals/{appeal_id}`.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct NameAppealState {
    /// `open`, `upheld` or `rejected`.
    pub status: String,
    /// The maintainers' note, once decided.
    pub decision_note: Option<String>,
}

fn problem(status: StatusCode, code: &str, detail: &str) -> Response {
    problem_with(status, code, detail, None)
}

fn problem_with(status: StatusCode, code: &str, detail: &str, reason: Option<&str>) -> Response {
    let mut r = Problem {
        problem_type: "about:blank".to_owned(),
        title: status.canonical_reason().unwrap_or("Error").to_owned(),
        status: status.as_u16(),
        detail: detail.to_owned(),
        code: code.to_owned(),
        registry_commit: None,
        cache_max_age: None,
        reason: reason.map(str::to_owned),
    }
    .into_response();
    r.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    r
}

/// The answer to a refused report or appeal.
pub(crate) fn moderation_error(e: &ModerationError) -> Response {
    match e {
        ModerationError::NotFound => problem(
            StatusCode::NOT_FOUND,
            "not_found",
            "No such registered identity, or no appeal with this id and token.",
        ),
        ModerationError::NoteRejected => problem(
            StatusCode::BAD_REQUEST,
            "note_rejected",
            "The note is longer than 500 characters or holds contact details; remove them, as nothing personal is kept.",
        ),
        ModerationError::TooLong => problem(
            StatusCode::BAD_REQUEST,
            "too_long",
            "The value is longer than 128 bytes.",
        ),
        ModerationError::NotRefused => problem(
            StatusCode::CONFLICT,
            "not_refused",
            "This value is not refused; there is nothing to appeal.",
        ),
        ModerationError::NotAppealable(why) => {
            let detail = match why {
                NotAppealable::RuleNeverOverridden => {
                    "This refusal cannot be appealed: hidden characters, the user_id grammar and email-like values are never overridden."
                }
                NotAppealable::RefusedBySeveralRules => {
                    "This refusal cannot be appealed: more than one rule refuses this value, and an appeal can allow only one."
                }
                NotAppealable::UserIdNeverReused => {
                    "This refusal cannot be appealed: the user_id belongs to an identity, and a user_id is never reused."
                }
            };
            problem_with(
                StatusCode::UNPROCESSABLE_ENTITY,
                "not_appealable",
                detail,
                Some(why.code()),
            )
        }
        ModerationError::Decided => problem(
            StatusCode::CONFLICT,
            "already_decided",
            "This was already decided.",
        ),
        ModerationError::Random | ModerationError::Private(_) | ModerationError::Index(_) => {
            tracing::warn!(error = %e, "moderation request refused: store unavailable");
            let mut r = problem(
                StatusCode::SERVICE_UNAVAILABLE,
                "unavailable",
                "Try again later; nothing was recorded.",
            );
            r.headers_mut()
                .insert(header::RETRY_AFTER, HeaderValue::from_static("60"));
            r
        }
    }
}

fn created<T: Serialize>(body: T) -> Response {
    let mut r = (StatusCode::CREATED, Json(body)).into_response();
    r.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    r
}

/// `POST /v1/reports`: reports a registered identity for impersonation. Nothing about the
/// reporter is kept; the report is dated by day only.
#[utoipa::path(
    post,
    path = "/v1/reports",
    tag = "moderation",
    operation_id = "file_report",
    request_body(content = AbuseReportRequest, content_type = "application/json"),
    responses(
        (status = 201, description = "Recorded for the maintainers", body = AbuseReportFiled),
        (status = 400, description = "`invalid_reason`, or `note_rejected`: the note is too long or holds contact details", body = Problem, content_type = "application/problem+json"),
        (status = 404, description = "`not_found`: no identity has this user_id", body = Problem, content_type = "application/problem+json"),
        (status = 429, description = "`rate_limited`: too many reports from this network; see `Retry-After`", body = Problem, content_type = "application/problem+json"),
        (status = 503, description = "`unavailable`; nothing was recorded", body = Problem, content_type = "application/problem+json")
    )
)]
pub async fn file_report(
    State(st): State<AppState>,
    Json(b): Json<AbuseReportRequest>,
) -> Response {
    let Some(reason) = ReportReason::parse(b.reason.trim()) else {
        return problem(
            StatusCode::BAD_REQUEST,
            "invalid_reason",
            "The reason must be `impersonation`.",
        );
    };
    let d = ModerationDeps::from(st.account.as_ref());
    match moderation::file_report(&d, &b.target, reason, b.note.as_deref()).await {
        Ok(id) => created(AbuseReportFiled {
            report_id: id.to_string(),
        }),
        Err(e) => moderation_error(&e),
    }
}

/// The field named `kind`.
pub(crate) fn field(kind: &str) -> Option<Field> {
    match kind.trim() {
        "user_id" => Some(Field::UserId),
        "pseudonym" => Some(Field::Pseudonym),
        _ => None,
    }
}

/// What the receipt says about the token.
pub const TOKEN_NOTICE: &str =
    "Keep this token: it is shown only now, and it is the only way to read your appeal's status.";

/// `POST /v1/appeals`: appeals the refusal of a user_id or pseudonym. The value is typed
/// again; the answer holds a token, shown once, that reads the decision.
#[utoipa::path(
    post,
    path = "/v1/appeals",
    tag = "moderation",
    operation_id = "file_appeal",
    request_body(content = NameAppealRequest, content_type = "application/json"),
    responses(
        (status = 201, description = "Recorded; the token is shown only now", body = NameAppealFiled),
        (status = 400, description = "`invalid_kind`, `too_long` or `note_rejected`", body = Problem, content_type = "application/problem+json"),
        (status = 409, description = "`not_refused`: the value is accepted; nothing to appeal", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "`not_appealable`, with `reason`: `rule_never_overridden` (hidden characters or the user_id grammar), `refused_by_several_rules` (an appeal allows one rule only) or `user_id_never_reused` (the user_id belongs to an identity)", body = Problem, content_type = "application/problem+json"),
        (status = 429, description = "`rate_limited`: too many appeals from this network; see `Retry-After`", body = Problem, content_type = "application/problem+json"),
        (status = 503, description = "`unavailable`; nothing was recorded", body = Problem, content_type = "application/problem+json")
    )
)]
pub async fn file_appeal(State(st): State<AppState>, Json(b): Json<NameAppealRequest>) -> Response {
    let Some(kind) = field(&b.kind) else {
        return problem(
            StatusCode::BAD_REQUEST,
            "invalid_kind",
            "The kind must be `user_id` or `pseudonym`.",
        );
    };
    let d = ModerationDeps::from(st.account.as_ref());
    match moderation::file_appeal(&d, kind, &b.value, b.note.as_deref()).await {
        Ok((id, token)) => created(NameAppealFiled {
            appeal_id: id.to_string(),
            token,
            notice: TOKEN_NOTICE.to_owned(),
        }),
        Err(e) => moderation_error(&e),
    }
}

/// The bearer token of `Authorization`, if any.
fn bearer(headers: &HeaderMap) -> Option<&str> {
    let v = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let (scheme, token) = v.split_once(' ')?;
    scheme
        .eq_ignore_ascii_case("bearer")
        .then_some(token.trim())
}

/// `GET /v1/appeals/{appeal_id}`: the appeal's status, for the holder of its token
/// (`Authorization: Bearer <token>`).
#[utoipa::path(
    get,
    path = "/v1/appeals/{appeal_id}",
    tag = "moderation",
    operation_id = "appeal_status",
    params(
        ("appeal_id" = String, Path, description = "The appeal's id"),
        ("Authorization" = String, Header, description = "`Bearer <token>`: the token the appeal's receipt showed")
    ),
    responses(
        (status = 200, description = "The appeal's status", body = NameAppealState),
        (status = 404, description = "`not_found`: no appeal with this id and token (or it was purged)", body = Problem, content_type = "application/problem+json"),
        (status = 429, description = "`rate_limited`; see `Retry-After`", body = Problem, content_type = "application/problem+json"),
        (status = 503, description = "`unavailable`", body = Problem, content_type = "application/problem+json")
    )
)]
pub async fn appeal_status(
    State(st): State<AppState>,
    Path(appeal_id): Path<String>,
    headers: HeaderMap,
) -> Response {
    let (Some(id), Some(token)) = (moderation::parse_id(&appeal_id), bearer(&headers)) else {
        return moderation_error(&ModerationError::NotFound);
    };
    let d = ModerationDeps::from(st.account.as_ref());
    match moderation::appeal_status(&d, id, token).await {
        Ok(v) => {
            let mut r = Json(NameAppealState {
                status: v.status.as_str().to_owned(),
                decision_note: v.decision_note,
            })
            .into_response();
            r.headers_mut()
                .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
            r
        }
        Err(e) => moderation_error(&e),
    }
}
