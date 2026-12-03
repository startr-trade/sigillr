//! Organisations over JSON on the certificate host (FEAT-046): invitations, acceptance, removal,
//! the admin role and the invite codes an organisation registers with. Every route needs a login
//! with a bound key; admin rights are read from the organisation's record at the registry head.
//! A code is in a response body only, once, and never in a URL or a log.

use axum::Json;
use axum::extract::{Path, State};
use axum::response::{IntoResponse, Response};
use http::{HeaderValue, StatusCode, header};
use serde::{Deserialize, Serialize};
use sigillr_account::domain_proof::{self, DomainProofError};
use sigillr_account::orgs::{self, OrgError, Uuid};
use sigillr_account::{LoggedIn, NoticeAck, PublishError};
use sigillr_api::ratelimit::{self, Class, Key, Verdict};
use sigillr_model::UserId;
use time::OffsetDateTime;
use utoipa::ToSchema;

use crate::AppState;
use crate::pages::notice;
use crate::pages::signup::ErrorBody;

/// The acknowledgement of the permanence notice (`GET /notice/permanence`) a publishing change
/// carries.
#[derive(Debug, Clone, Deserialize, ToSchema)]
pub struct NoticeAckBody {
    /// The version of the notice acknowledged.
    version: u32,
    /// The `sha256` of the acknowledged notice's text.
    sha256: String,
}

impl From<NoticeAckBody> for NoticeAck {
    fn from(b: NoticeAckBody) -> NoticeAck {
        NoticeAck {
            version: b.version,
            sha256: b.sha256,
        }
    }
}

/// The body of `POST /v1/me/orgs/{org}/invites`.
#[derive(Debug, Deserialize, ToSchema)]
pub struct InviteBody {
    /// The user_id of the person invited.
    member: String,
}

/// The `201` body of `POST /v1/me/orgs/{org}/invites`.
#[derive(Debug, Serialize, ToSchema)]
pub struct InviteCreated {
    /// The invitation's id.
    invite_id: String,
    /// When it can no longer be accepted.
    #[serde(with = "time::serde::rfc3339")]
    expires_at: OffsetDateTime,
}

/// An invitation an organisation has sent.
#[derive(Debug, Serialize, ToSchema)]
pub struct SentInvite {
    /// The invitation's id.
    invite_id: String,
    /// The person invited.
    member: String,
    /// When it can no longer be accepted.
    #[serde(with = "time::serde::rfc3339")]
    expires_at: OffsetDateTime,
}

/// The `200` body of `GET /v1/me/orgs/{org}/invites`.
#[derive(Debug, Serialize, ToSchema)]
pub struct SentInvites {
    /// The pending invitations, by user_id.
    invites: Vec<SentInvite>,
}

/// An invitation the logged-in person has received.
#[derive(Debug, Serialize, ToSchema)]
pub struct ReceivedInvite {
    /// The invitation's id.
    invite_id: String,
    /// The organisation that invites.
    org: String,
    /// Its pseudonym, or its user_id when it has none.
    org_pseudonym: String,
    /// When it can no longer be accepted.
    #[serde(with = "time::serde::rfc3339")]
    expires_at: OffsetDateTime,
}

/// The `200` body of `GET /v1/me/invites`.
#[derive(Debug, Serialize, ToSchema)]
pub struct ReceivedInvites {
    /// The pending invitations, soonest to expire first.
    invites: Vec<ReceivedInvite>,
}

/// The body of an accept or a removal: the notice acknowledgement.
#[derive(Debug, Default, Deserialize, ToSchema)]
pub struct PublishBody {
    /// The acknowledgement of the current permanence notice.
    #[serde(default)]
    notice: Option<NoticeAckBody>,
}

/// The `200` body of an accept.
#[derive(Debug, Serialize, ToSchema)]
pub struct Accepted {
    /// The organisation.
    org: String,
    /// The new member.
    member: String,
    /// The registry commit that lists the member.
    commit: String,
}

/// The `200` body of a removal or a role change.
#[derive(Debug, Serialize, ToSchema)]
pub struct Changed {
    /// The registry commit; null when nothing had to change.
    #[schema(required = true)]
    commit: Option<String>,
}

/// The body of `PUT /v1/me/orgs/{org}/admins/{member}`.
#[derive(Debug, Deserialize, ToSchema)]
pub struct RoleBody {
    /// Whether the member holds the admin role after the change.
    admin: bool,
    /// The acknowledgement of the current permanence notice.
    #[serde(default)]
    notice: Option<NoticeAckBody>,
}

/// The body of `PUT /v1/me/orgs/{org}/forge-keys/{fingerprint}` (FTR-036).
#[derive(Debug, Deserialize, ToSchema)]
pub struct ForgeKeyBody {
    /// Whether the key is designated for the organisation's forge after the change.
    forge: bool,
    /// The acknowledgement of the current permanence notice.
    #[serde(default)]
    notice: Option<NoticeAckBody>,
}

/// The optional query of `DELETE /v1/me/orgs/{org}/members/{member}` (FTR-036).
#[derive(Debug, Default, Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
pub struct RemovalQuery {
    /// Why the member is removed: `removed` (the default), `left`, `ended` or `for_cause`.
    /// Public.
    #[serde(default)]
    reason: Option<String>,
    /// For `for_cause` only: the UTC time from which the organisation stops vouching, a date
    /// (`YYYY-MM-DD`) or a date and time ending in `Z`; not before the member joined, not after
    /// the removal. Public.
    #[serde(default)]
    effective_from: Option<String>,
}

/// Why a removal's reason or effective time could not be read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RemovalInputError {
    /// Not one of the four reasons.
    Reason,
    /// The effective time is not a UTC date or date-time.
    Time(sigillr_model::EffectiveTimeError),
}

/// A removal's input from its form or query fields: no reason is `removed`; an empty time is
/// none. The account layer checks the time against the member's join and the removal.
pub(crate) fn removal_input(
    reason: Option<&str>,
    effective_from: Option<&str>,
) -> Result<orgs::RemovalInput, RemovalInputError> {
    let reason = match reason.map(str::trim).filter(|r| !r.is_empty()) {
        None => sigillr_model::RemovalReason::Removed,
        Some(r) => sigillr_model::RemovalReason::parse(r).ok_or(RemovalInputError::Reason)?,
    };
    let effective_from = match effective_from.map(str::trim).filter(|t| !t.is_empty()) {
        None => None,
        Some(t) => {
            Some(sigillr_model::membership::parse_utc_input(t).map_err(RemovalInputError::Time)?)
        }
    };
    Ok(orgs::RemovalInput {
        reason,
        effective_from,
    })
}

/// The JSON answer to an unreadable removal input.
fn removal_input_error(e: RemovalInputError) -> Response {
    match e {
        RemovalInputError::Reason => error(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_reason",
            "the reason is one of removed, left, ended or for_cause",
        ),
        RemovalInputError::Time(t) => org_error(&OrgError::EffectiveTime(t)),
    }
}

/// The `201` body of `POST /v1/me/org-codes`: the code, shown once.
#[derive(Debug, Serialize, ToSchema)]
pub struct CodeIssued {
    /// The code, grouped `XXXX-XXXX-XXXX-XXXX`; it is not shown again.
    code: String,
    /// When it stops being valid.
    #[serde(with = "time::serde::rfc3339")]
    expires_at: OffsetDateTime,
}

/// A code issued, never the code itself.
#[derive(Debug, Serialize, ToSchema)]
pub struct CodeRow {
    /// The row's id.
    id: String,
    /// When it was issued.
    #[serde(with = "time::serde::rfc3339")]
    created_at: OffsetDateTime,
    /// When it stops being valid.
    #[serde(with = "time::serde::rfc3339")]
    expires_at: OffsetDateTime,
    /// When an organisation registered with it; null while unused.
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(required = true)]
    used_at: Option<OffsetDateTime>,
    /// The organisation registered with it; null while unused.
    #[schema(required = true)]
    used_by: Option<String>,
}

/// The `200` body of `GET /v1/me/org-codes`.
#[derive(Debug, Serialize, ToSchema)]
pub struct CodeRows {
    /// The codes of the last 30 days, newest first.
    codes: Vec<CodeRow>,
}

/// The refusal text of the last-admin rule (FTR-034), on the JSON routes and the pages.
pub const LAST_ADMIN_TEXT: &str = "This organisation would have no admin and no valid login key \
     of its own. Give another member the admin role first, or renew the organisation's key.";

fn error(status: StatusCode, code: &str, message: &str) -> Response {
    (
        status,
        Json(serde_json::json!({ "error": code, "message": message })),
    )
        .into_response()
}

/// The JSON answer to a refused or failed organisation action.
pub fn org_error(e: &OrgError) -> Response {
    match e {
        OrgError::EffectiveTime(rule) => error(
            StatusCode::UNPROCESSABLE_ENTITY,
            "effective_time_invalid",
            &rule.to_string(),
        ),
        OrgError::EffectiveBeforeJoin(ids) => error(
            StatusCode::UNPROCESSABLE_ENTITY,
            "effective_time_invalid",
            &format!(
                "the time is before these members joined: {}",
                ids.iter()
                    .map(|i| i.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        ),
        OrgError::NotAForgeKey => error(
            StatusCode::UNPROCESSABLE_ENTITY,
            "not_a_forge_key",
            "only an active SSH signing key of the organisation can be designated for its forge",
        ),
        OrgError::TooManyForgeKeys => error(
            StatusCode::CONFLICT,
            "too_many_forge_keys",
            "the organisation designates the most forge keys it may (4)",
        ),
        OrgError::NotAnOrganisation => error(
            StatusCode::NOT_FOUND,
            "not_an_organisation",
            "no active organisation with this user_id",
        ),
        OrgError::NotAPerson => error(
            StatusCode::UNPROCESSABLE_ENTITY,
            "not_a_person",
            "only an active person can be a member",
        ),
        OrgError::NotAdmin => error(
            StatusCode::FORBIDDEN,
            "not_admin",
            "this login does not administer the organisation",
        ),
        OrgError::AlreadyMember => error(
            StatusCode::CONFLICT,
            "already_member",
            "the person is already a member",
        ),
        OrgError::NotAMember => error(
            StatusCode::NOT_FOUND,
            "not_a_member",
            "the person is not a member",
        ),
        OrgError::TooManyMembers => error(
            StatusCode::CONFLICT,
            "too_many_members",
            "the organisation lists the most members it may",
        ),
        OrgError::InviteNotFound | OrgError::InviteExpired | OrgError::WrongMember => error(
            StatusCode::NOT_FOUND,
            "invite_not_found",
            "no such invitation is open for you",
        ),
        OrgError::NotActive => error(
            StatusCode::FORBIDDEN,
            "identity_not_active",
            "this identity is not active",
        ),
        OrgError::Conflict => error(
            StatusCode::CONFLICT,
            "conflict",
            "the organisation changed at the same time; try again",
        ),
        OrgError::TooManyCodes { retry_after } => {
            let mut r = error(
                StatusCode::TOO_MANY_REQUESTS,
                "too_many_codes",
                "this identity issued the most codes it may in 30 days",
            );
            let secs = retry_after.whole_seconds().max(1);
            if let Ok(v) = HeaderValue::from_str(&secs.to_string()) {
                r.headers_mut().insert(header::RETRY_AFTER, v);
            }
            r
        }
        OrgError::LastAdmin => error(StatusCode::CONFLICT, "last_admin", LAST_ADMIN_TEXT),
        OrgError::BatchEmpty => error(
            StatusCode::UNPROCESSABLE_ENTITY,
            "batch_empty",
            "the batch names no member",
        ),
        OrgError::BatchTooLarge { .. } => error(
            StatusCode::UNPROCESSABLE_ENTITY,
            "batch_too_large",
            "a batch removes at most 500 members",
        ),
        OrgError::BatchBadLines(_) => error(
            StatusCode::UNPROCESSABLE_ENTITY,
            "batch_bad_lines",
            "some lines of the batch are not one user_id each, or repeat one",
        ),
        OrgError::BatchNotMembers(_) => error(
            StatusCode::CONFLICT,
            "batch_not_members",
            "the batch names identities that are not members",
        ),
        OrgError::Notice(PublishError::NoticeRequired(_)) => notice::required_json(),
        OrgError::Notice(_) | OrgError::Store(_) | OrgError::Private(_) | OrgError::Index(_) => {
            tracing::warn!(error = %e, "organisation action failed");
            let mut r = error(
                StatusCode::SERVICE_UNAVAILABLE,
                "unavailable",
                "try again later; nothing was changed",
            );
            r.headers_mut()
                .insert(header::RETRY_AFTER, HeaderValue::from_static("5"));
            r
        }
    }
}

/// A user_id in a path or body; `None` when it breaks the grammar no stored user_id breaks.
fn path_user(s: &str) -> Option<UserId> {
    UserId::from_registry(&s.to_lowercase()).ok()
}

fn ack_of(b: Option<NoticeAckBody>) -> NoticeAck {
    // No acknowledgement sent: an empty one, which `publish` refuses as not the current notice
    // unless the identity acknowledged it already.
    b.map_or_else(
        || NoticeAck {
            version: 0,
            sha256: String::new(),
        },
        NoticeAck::from,
    )
}

/// Checks the per-organisation invitation limit (FEAT-048's `Invite` class): `Some` refusal
/// when it is spent.
pub(crate) fn invite_limited(st: &AppState, org: &UserId) -> Option<Response> {
    match st
        .limiter
        .check(Class::Invite, &Key::Name(org.as_str().to_owned()))
    {
        Verdict::Allow => None,
        Verdict::Refuse { retry_after } => Some(ratelimit::refusal(retry_after)),
    }
}

/// `POST /v1/me/orgs/{org}/invites`: invite a person (kept private until they accept).
#[utoipa::path(
    post,
    path = "/v1/me/orgs/{org}/invites",
    tag = "organisations",
    operation_id = "invite_member",
    params(("org" = String, Path, description = "The organisation's user_id")),
    request_body(content = InviteBody, content_type = "application/json"),
    responses(
        (status = 201, description = "The invitation (also when one was already pending: that one)", body = InviteCreated),
        (status = 403, description = "`not_admin`", body = ErrorBody),
        (status = 404, description = "`not_an_organisation`", body = ErrorBody),
        (status = 409, description = "`already_member` or `too_many_members`", body = ErrorBody),
        (status = 422, description = "`not_a_person`", body = ErrorBody),
        (status = 429, description = "`rate_limited`: the organisation's invitations for the day are spent", body = ErrorBody),
        (status = 503, description = "`unavailable`", body = ErrorBody)
    )
)]
pub async fn invite(
    State(st): State<AppState>,
    who: LoggedIn,
    Path(org): Path<String>,
    Json(b): Json<InviteBody>,
) -> Response {
    let Some(org) = path_user(&org) else {
        return org_error(&OrgError::NotAnOrganisation);
    };
    let Some(member) = path_user(&b.member) else {
        return org_error(&OrgError::NotAPerson);
    };
    if let Some(r) = invite_limited(&st, &org) {
        return r;
    }
    match orgs::invite(&st.account, &who, &org, &member).await {
        Ok(inv) => (
            StatusCode::CREATED,
            Json(InviteCreated {
                invite_id: inv.id.to_string(),
                expires_at: inv.expires_at,
            }),
        )
            .into_response(),
        Err(e) => org_error(&e),
    }
}

/// `GET /v1/me/orgs/{org}/invites`: the organisation's pending invitations.
#[utoipa::path(
    get,
    path = "/v1/me/orgs/{org}/invites",
    tag = "organisations",
    operation_id = "list_sent_invites",
    params(("org" = String, Path, description = "The organisation's user_id")),
    responses(
        (status = 200, description = "The pending invitations", body = SentInvites),
        (status = 403, description = "`not_admin`", body = ErrorBody),
        (status = 404, description = "`not_an_organisation`", body = ErrorBody),
        (status = 503, description = "`unavailable`", body = ErrorBody)
    )
)]
pub async fn sent(State(st): State<AppState>, who: LoggedIn, Path(org): Path<String>) -> Response {
    let Some(org) = path_user(&org) else {
        return org_error(&OrgError::NotAnOrganisation);
    };
    match orgs::invites_sent(&st.account, &who, &org).await {
        Ok(list) => Json(SentInvites {
            invites: list
                .into_iter()
                .map(|i| SentInvite {
                    invite_id: i.id.to_string(),
                    member: i.user_id.as_str().to_owned(),
                    expires_at: i.expires_at,
                })
                .collect(),
        })
        .into_response(),
        Err(e) => org_error(&e),
    }
}

/// The pending invitations of `who`, with each organisation's display name from the index.
pub(crate) async fn received(
    st: &AppState,
    who: &LoggedIn,
) -> Result<Vec<ReceivedInvite>, OrgError> {
    let list = st
        .account
        .private
        .org_invites()
        .pending_for(&who.user_id, st.clock.now())
        .await
        .map_err(OrgError::Private)?;
    let mut out = Vec::with_capacity(list.len());
    for i in list {
        let (found, _) = st
            .account
            .index
            .identity(&i.org)
            .await
            .map_err(OrgError::Index)?;
        let name = found
            .and_then(|a| a.identity.record.pseudonym)
            .map_or_else(|| i.org.as_str().to_owned(), |p| p.as_str().to_owned());
        out.push(ReceivedInvite {
            invite_id: i.id.to_string(),
            org: i.org.as_str().to_owned(),
            org_pseudonym: name,
            expires_at: i.expires_at,
        });
    }
    Ok(out)
}

impl ReceivedInvite {
    /// The invitation's id.
    pub(crate) fn id(&self) -> &str {
        &self.invite_id
    }
    /// The organisation's user_id.
    pub(crate) fn org(&self) -> &str {
        &self.org
    }
    /// The organisation's display name.
    pub(crate) fn org_name(&self) -> &str {
        &self.org_pseudonym
    }
    /// When it expires.
    pub(crate) fn expires_at(&self) -> OffsetDateTime {
        self.expires_at
    }
}

/// `GET /v1/me/invites`: the invitations the logged-in person has received.
#[utoipa::path(
    get,
    path = "/v1/me/invites",
    tag = "organisations",
    operation_id = "list_received_invites",
    responses(
        (status = 200, description = "The pending invitations", body = ReceivedInvites),
        (status = 503, description = "`unavailable`", body = ErrorBody)
    )
)]
pub async fn mine(State(st): State<AppState>, who: LoggedIn) -> Response {
    match received(&st, &who).await {
        Ok(invites) => Json(ReceivedInvites { invites }).into_response(),
        Err(e) => org_error(&e),
    }
}

/// `POST /v1/me/invites/{invite_id}/accept`: join the organisation; the membership is published.
#[utoipa::path(
    post,
    path = "/v1/me/invites/{invite_id}/accept",
    tag = "organisations",
    operation_id = "accept_invite",
    params(("invite_id" = String, Path, description = "The invitation's id")),
    request_body(content = PublishBody, content_type = "application/json"),
    responses(
        (status = 200, description = "Accepted: the commit lists the member", body = Accepted),
        (status = 403, description = "`identity_not_active`", body = ErrorBody),
        (status = 404, description = "`invite_not_found` (also another person's or an expired invitation) or `not_an_organisation`", body = ErrorBody),
        (status = 409, description = "`conflict`", body = ErrorBody),
        (status = 422, description = "`notice_required`: nothing was published", body = ErrorBody),
        (status = 503, description = "`unavailable`", body = ErrorBody)
    )
)]
pub async fn accept(
    State(st): State<AppState>,
    who: LoggedIn,
    Path(invite_id): Path<String>,
    body: Option<Json<PublishBody>>,
) -> Response {
    let Ok(id) = Uuid::parse_str(invite_id.trim()) else {
        return org_error(&OrgError::InviteNotFound);
    };
    let ack = ack_of(body.and_then(|Json(b)| b.notice));
    // The organisation, for the answer: the invitation names it (read before it is taken).
    let org = st
        .account
        .private
        .org_invites()
        .pending_for(&who.user_id, st.clock.now())
        .await
        .ok()
        .and_then(|l| l.into_iter().find(|i| i.id == id))
        .map(|i| i.org.as_str().to_owned())
        .unwrap_or_default();
    match orgs::accept(&st.account, &who, id, &ack).await {
        Ok(c) => Json(Accepted {
            org,
            member: who.user_id.as_str().to_owned(),
            commit: c.commit.to_string(),
        })
        .into_response(),
        Err(e) => org_error(&e),
    }
}

/// `POST /v1/me/invites/{invite_id}/decline`: the invitation is deleted.
#[utoipa::path(
    post,
    path = "/v1/me/invites/{invite_id}/decline",
    tag = "organisations",
    operation_id = "decline_invite",
    params(("invite_id" = String, Path, description = "The invitation's id")),
    responses(
        (status = 204, description = "Declined; nothing was published"),
        (status = 404, description = "`invite_not_found`", body = ErrorBody),
        (status = 503, description = "`unavailable`", body = ErrorBody)
    )
)]
pub async fn decline(
    State(st): State<AppState>,
    who: LoggedIn,
    Path(invite_id): Path<String>,
) -> Response {
    let Ok(id) = Uuid::parse_str(invite_id.trim()) else {
        return org_error(&OrgError::InviteNotFound);
    };
    match orgs::decline(&st.account, &who, id).await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(e) => org_error(&e),
    }
}

/// `DELETE /v1/me/orgs/{org}/members/{member}`: remove a member (and their admin role).
#[utoipa::path(
    delete,
    path = "/v1/me/orgs/{org}/members/{member}",
    tag = "organisations",
    operation_id = "remove_member",
    params(
        ("org" = String, Path, description = "The organisation's user_id"),
        ("member" = String, Path, description = "The member's user_id"),
        RemovalQuery
    ),
    request_body(content = PublishBody, content_type = "application/json"),
    responses(
        (status = 200, description = "Removed", body = Changed),
        (status = 403, description = "`not_admin`", body = ErrorBody),
        (status = 404, description = "`not_a_member` or `not_an_organisation`", body = ErrorBody),
        (status = 409, description = "`conflict` or `last_admin`", body = ErrorBody),
        (status = 422, description = "`notice_required`, `invalid_reason` or `effective_time_invalid` (the message names the rule): nothing was published", body = ErrorBody),
        (status = 503, description = "`unavailable`", body = ErrorBody)
    )
)]
pub async fn remove(
    State(st): State<AppState>,
    who: LoggedIn,
    Path((org, member)): Path<(String, String)>,
    axum::extract::Query(q): axum::extract::Query<RemovalQuery>,
    body: Option<Json<PublishBody>>,
) -> Response {
    let Some(org) = path_user(&org) else {
        return org_error(&OrgError::NotAnOrganisation);
    };
    let Some(member) = path_user(&member) else {
        return org_error(&OrgError::NotAMember);
    };
    let input = match removal_input(q.reason.as_deref(), q.effective_from.as_deref()) {
        Ok(i) => i,
        Err(e) => return removal_input_error(e),
    };
    let ack = ack_of(body.and_then(|Json(b)| b.notice));
    match orgs::remove_member(&st.account, &who, &org, &member, input, &ack).await {
        Ok(c) => Json(Changed {
            commit: Some(c.commit.to_string()),
        })
        .into_response(),
        Err(e) => org_error(&e),
    }
}

/// `DELETE /v1/me/orgs/{org}/membership`: the logged-in member leaves the organisation with
/// their own key (FTR-034).
#[utoipa::path(
    delete,
    path = "/v1/me/orgs/{org}/membership",
    tag = "organisations",
    operation_id = "leave_organisation",
    params(("org" = String, Path, description = "The organisation's user_id")),
    request_body(content = PublishBody, content_type = "application/json"),
    responses(
        (status = 200, description = "Left: the commit of the member-leave op", body = Changed),
        (status = 404, description = "`not_a_member` or `not_an_organisation`", body = ErrorBody),
        (status = 409, description = "`conflict` or `last_admin`", body = ErrorBody),
        (status = 422, description = "`notice_required`: nothing was published", body = ErrorBody),
        (status = 503, description = "`unavailable`", body = ErrorBody)
    )
)]
pub async fn leave(
    State(st): State<AppState>,
    who: LoggedIn,
    Path(org): Path<String>,
    body: Option<Json<PublishBody>>,
) -> Response {
    let Some(org) = path_user(&org) else {
        return org_error(&OrgError::NotAnOrganisation);
    };
    let ack = ack_of(body.and_then(|Json(b)| b.notice));
    match orgs::leave(&st.account, &who, &org, &ack).await {
        Ok(c) => Json(Changed {
            commit: Some(c.commit.to_string()),
        })
        .into_response(),
        Err(e) => org_error(&e),
    }
}

/// `PUT /v1/me/orgs/{org}/admins/{member}`: give or take a member's admin role.
#[utoipa::path(
    put,
    path = "/v1/me/orgs/{org}/admins/{member}",
    tag = "organisations",
    operation_id = "set_member_admin",
    params(
        ("org" = String, Path, description = "The organisation's user_id"),
        ("member" = String, Path, description = "The member's user_id")
    ),
    request_body(content = RoleBody, content_type = "application/json"),
    responses(
        (status = 200, description = "Changed, or `commit: null` when the role already was as asked", body = Changed),
        (status = 403, description = "`not_admin`", body = ErrorBody),
        (status = 404, description = "`not_a_member` or `not_an_organisation`", body = ErrorBody),
        (status = 409, description = "`conflict` or `last_admin`", body = ErrorBody),
        (status = 422, description = "`notice_required`: nothing was published", body = ErrorBody),
        (status = 503, description = "`unavailable`", body = ErrorBody)
    )
)]
pub async fn role(
    State(st): State<AppState>,
    who: LoggedIn,
    Path((org, member)): Path<(String, String)>,
    Json(b): Json<RoleBody>,
) -> Response {
    let Some(org) = path_user(&org) else {
        return org_error(&OrgError::NotAnOrganisation);
    };
    let Some(member) = path_user(&member) else {
        return org_error(&OrgError::NotAMember);
    };
    let ack = ack_of(b.notice);
    match orgs::set_admin(&st.account, &who, &org, &member, b.admin, &ack).await {
        Ok(c) => Json(Changed {
            commit: c.map(|c| c.commit.to_string()),
        })
        .into_response(),
        Err(e) => org_error(&e),
    }
}

/// `PUT /v1/me/orgs/{org}/forge-keys/{fingerprint}`: designate one of the organisation's
/// active SSH signing keys for its forge, or withdraw the designation (FTR-036). Its SSH
/// signatures in the namespace `sigillr-forge-time` then attest when the forge recorded a push
/// or merge. Published, permanently.
#[utoipa::path(
    put,
    path = "/v1/me/orgs/{org}/forge-keys/{fingerprint}",
    tag = "organisations",
    operation_id = "set_forge_key",
    params(
        ("org" = String, Path, description = "The organisation's user_id"),
        ("fingerprint" = String, Path, description = "The key's fingerprint, `ssh:<hex>`")
    ),
    request_body(content = ForgeKeyBody, content_type = "application/json"),
    responses(
        (status = 200, description = "Changed, or `commit: null` when the designation already was as asked", body = Changed),
        (status = 403, description = "`not_admin`", body = ErrorBody),
        (status = 404, description = "`not_an_organisation`", body = ErrorBody),
        (status = 409, description = "`conflict` or `too_many_forge_keys`", body = ErrorBody),
        (status = 422, description = "`notice_required` or `not_a_forge_key`: nothing was published", body = ErrorBody),
        (status = 503, description = "`unavailable`", body = ErrorBody)
    )
)]
pub async fn set_forge_key(
    State(st): State<AppState>,
    who: LoggedIn,
    Path((org, fingerprint)): Path<(String, String)>,
    Json(b): Json<ForgeKeyBody>,
) -> Response {
    let Some(org) = path_user(&org) else {
        return org_error(&OrgError::NotAnOrganisation);
    };
    let Ok(fp) = fingerprint.trim().parse::<sigillr_model::Fingerprint>() else {
        return org_error(&OrgError::NotAForgeKey);
    };
    let ack = ack_of(b.notice);
    match orgs::set_forge_key(&st.account, &who, &org, &fp, b.forge, &ack).await {
        Ok(c) => Json(Changed {
            commit: c.map(|c| c.commit.to_string()),
        })
        .into_response(),
        Err(e) => org_error(&e),
    }
}

/// `POST /v1/me/org-codes`: issue a code for registering an organisation, shown once.
#[utoipa::path(
    post,
    path = "/v1/me/org-codes",
    tag = "organisations",
    operation_id = "issue_org_code",
    responses(
        (status = 201, description = "The code, shown once; only its hash is kept", body = CodeIssued),
        (status = 403, description = "`identity_not_active`", body = ErrorBody),
        (status = 429, description = "`too_many_codes`, with `Retry-After`", body = ErrorBody),
        (status = 503, description = "`unavailable`", body = ErrorBody)
    )
)]
pub async fn issue_code(State(st): State<AppState>, who: LoggedIn) -> Response {
    match orgs::issue_code(&st.account, &who).await {
        Ok(issued) => (
            StatusCode::CREATED,
            Json(CodeIssued {
                code: issued.code.display(),
                expires_at: issued.expires_at,
            }),
        )
            .into_response(),
        Err(e) => org_error(&e),
    }
}

/// `GET /v1/me/org-codes`: the codes issued in the last 30 days, never a code.
#[utoipa::path(
    get,
    path = "/v1/me/org-codes",
    tag = "organisations",
    operation_id = "list_org_codes",
    responses(
        (status = 200, description = "The codes of the last 30 days", body = CodeRows),
        (status = 503, description = "`unavailable`", body = ErrorBody)
    )
)]
pub async fn codes(State(st): State<AppState>, who: LoggedIn) -> Response {
    match orgs::codes_of(&st.account, &who).await {
        Ok(rows) => Json(CodeRows {
            codes: rows
                .into_iter()
                .map(|r| CodeRow {
                    id: r.id.to_string(),
                    created_at: r.created_at,
                    expires_at: r.expires_at,
                    used_at: r.used_at,
                    used_by: r.used_by.map(|u| u.as_str().to_owned()),
                })
                .collect(),
        })
        .into_response(),
        Err(e) => org_error(&e),
    }
}

// ---- FTR-030: an organisation's domain proof ----

/// The body of `PUT /v1/me/orgs/{org}/domain`.
#[derive(Debug, Deserialize, ToSchema)]
pub struct DomainBody {
    /// The domain to prove, such as `example.org`.
    domain: String,
}

/// What to place, and where, to prove the domain (`201` of `PUT /v1/me/orgs/{org}/domain`).
#[derive(Debug, Serialize, ToSchema)]
pub struct DomainChallenge {
    /// The normalised domain.
    domain: String,
    /// The challenge value.
    token: String,
    /// The name of the TXT record: `_sigillr.<domain>`.
    dns_name: String,
    /// The value of the TXT record: `sigillr-verify=<token>`.
    dns_value: String,
    /// The address of the well-known file.
    url: String,
    /// The content of the well-known file.
    file_body: String,
    /// When the challenge can no longer be checked.
    #[serde(with = "time::serde::rfc3339")]
    expires_at: OffsetDateTime,
}

impl From<&domain_proof::Challenge> for DomainChallenge {
    fn from(c: &domain_proof::Challenge) -> Self {
        DomainChallenge {
            domain: c.domain.clone(),
            token: c.token.clone(),
            dns_name: c.dns_name.clone(),
            dns_value: c.dns_value.clone(),
            url: c.url.clone(),
            file_body: c.file_body.clone(),
            expires_at: c.expires_at,
        }
    }
}

/// An organisation's domain proof as its admins see it.
#[derive(Debug, Serialize, ToSchema)]
pub struct DomainProofBody {
    /// The domain.
    domain: String,
    /// `pending` or `verified`.
    state: String,
    /// When it was verified or last renewed; null while pending.
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(required = true)]
    verified_at: Option<OffsetDateTime>,
    /// When it ends unless renewed; null while pending.
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(required = true)]
    expires_at: Option<OffsetDateTime>,
    /// Since when the re-checks have failed; null while they pass.
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(required = true)]
    failing_since: Option<OffsetDateTime>,
    /// The open challenge of a pending proof; null once verified.
    #[schema(required = true)]
    challenge: Option<DomainChallenge>,
}

impl From<&domain_proof::ProofView> for DomainProofBody {
    fn from(v: &domain_proof::ProofView) -> Self {
        DomainProofBody {
            domain: v.domain.clone(),
            state: match v.state {
                domain_proof::ProofState::Pending => "pending",
                domain_proof::ProofState::Verified => "verified",
            }
            .to_owned(),
            verified_at: v.verified_at,
            expires_at: v.expires_at,
            failing_since: v.failing_since,
            challenge: v.challenge.as_ref().map(DomainChallenge::from),
        }
    }
}

/// The `409 not_proven` body: what the check found.
#[derive(Debug, Serialize, ToSchema)]
pub struct NotProvenBody {
    /// `not_proven`.
    error: String,
    /// What was wrong, in words.
    message: String,
    /// `absent`, `mismatch` or `unreachable`.
    probe: String,
}

/// The JSON answer to a refused or failed domain-proof action.
pub fn domain_error(e: &DomainProofError) -> Response {
    match e {
        DomainProofError::Unavailable => error(
            StatusCode::SERVICE_UNAVAILABLE,
            "domain_proof_unavailable",
            "domain proofs are not available on this instance",
        ),
        DomainProofError::NotAnOrganisation => org_error(&OrgError::NotAnOrganisation),
        DomainProofError::NotAdmin => org_error(&OrgError::NotAdmin),
        DomainProofError::BadDomain(why) => {
            error(StatusCode::BAD_REQUEST, "bad_domain", why.reason())
        }
        DomainProofError::DomainTaken => error(
            StatusCode::CONFLICT,
            "domain_taken",
            "the domain is verified for another organisation",
        ),
        DomainProofError::AlreadyVerified => error(
            StatusCode::CONFLICT,
            "already_verified",
            "another domain is verified for this organisation; remove it first",
        ),
        DomainProofError::NoChallenge => error(
            StatusCode::NOT_FOUND,
            "no_domain_proof",
            "no domain proof is open for this organisation",
        ),
        DomainProofError::NotProven(p) => (
            StatusCode::CONFLICT,
            Json(NotProvenBody {
                error: "not_proven".to_owned(),
                message: "the challenge was not found at the domain".to_owned(),
                probe: p.word().to_owned(),
            }),
        )
            .into_response(),
        DomainProofError::TooSoon { retry_after } => {
            let mut r = error(
                StatusCode::TOO_MANY_REQUESTS,
                "too_soon",
                "the domain was checked less than a minute ago",
            );
            let secs = retry_after.whole_seconds().max(1);
            if let Ok(v) = HeaderValue::from_str(&secs.to_string()) {
                r.headers_mut().insert(header::RETRY_AFTER, v);
            }
            r
        }
        DomainProofError::Notice(_) => notice::required_json(),
        DomainProofError::Conflict => org_error(&OrgError::Conflict),
        DomainProofError::Store(_) | DomainProofError::Private(_) => {
            tracing::warn!(error = %e, "domain proof action failed");
            let mut r = error(
                StatusCode::SERVICE_UNAVAILABLE,
                "unavailable",
                "try again later; nothing was changed",
            );
            r.headers_mut()
                .insert(header::RETRY_AFTER, HeaderValue::from_static("5"));
            r
        }
    }
}

/// `PUT /v1/me/orgs/{org}/domain`: start (or restart) a proof of a domain.
#[utoipa::path(
    put,
    path = "/v1/me/orgs/{org}/domain",
    tag = "organisations",
    operation_id = "start_domain_proof",
    params(("org" = String, Path, description = "The organisation's user_id")),
    request_body(content = DomainBody, content_type = "application/json"),
    responses(
        (status = 201, description = "The challenge to place, by DNS or as a file", body = DomainChallenge),
        (status = 400, description = "`bad_domain`", body = ErrorBody),
        (status = 403, description = "`not_admin`", body = ErrorBody),
        (status = 404, description = "`not_an_organisation`", body = ErrorBody),
        (status = 409, description = "`already_verified`", body = ErrorBody),
        (status = 503, description = "`domain_proof_unavailable` or `unavailable`", body = ErrorBody)
    )
)]
pub async fn domain_start(
    State(st): State<AppState>,
    who: LoggedIn,
    Path(org): Path<String>,
    Json(b): Json<DomainBody>,
) -> Response {
    let Some(org) = path_user(&org) else {
        return org_error(&OrgError::NotAnOrganisation);
    };
    match domain_proof::begin(&st.account, &who, &org, &b.domain).await {
        Ok(c) => (StatusCode::CREATED, Json(DomainChallenge::from(&c))).into_response(),
        Err(e) => domain_error(&e),
    }
}

/// `GET /v1/me/orgs/{org}/domain`: the organisation's domain proof.
#[utoipa::path(
    get,
    path = "/v1/me/orgs/{org}/domain",
    tag = "organisations",
    operation_id = "get_domain_proof",
    params(("org" = String, Path, description = "The organisation's user_id")),
    responses(
        (status = 200, description = "The proof, pending or verified", body = DomainProofBody),
        (status = 403, description = "`not_admin`", body = ErrorBody),
        (status = 404, description = "`not_an_organisation` or `no_domain_proof`", body = ErrorBody),
        (status = 503, description = "`unavailable`", body = ErrorBody)
    )
)]
pub async fn domain_status(
    State(st): State<AppState>,
    who: LoggedIn,
    Path(org): Path<String>,
) -> Response {
    let Some(org) = path_user(&org) else {
        return org_error(&OrgError::NotAnOrganisation);
    };
    match domain_proof::status(&st.account, &who, &org).await {
        Ok(Some(v)) => Json(DomainProofBody::from(&v)).into_response(),
        Ok(None) => domain_error(&DomainProofError::NoChallenge),
        Err(e) => domain_error(&e),
    }
}

/// `POST /v1/me/orgs/{org}/domain/check`: check the challenge and, when it is found, publish
/// the verification (behind the permanence notice).
#[utoipa::path(
    post,
    path = "/v1/me/orgs/{org}/domain/check",
    tag = "organisations",
    operation_id = "check_domain_proof",
    params(("org" = String, Path, description = "The organisation's user_id")),
    request_body(content = PublishBody, content_type = "application/json"),
    responses(
        (status = 200, description = "Verified (or already verified)", body = DomainProofBody),
        (status = 403, description = "`not_admin`", body = ErrorBody),
        (status = 404, description = "`not_an_organisation` or `no_domain_proof`", body = ErrorBody),
        (status = 409, description = "`not_proven` (with `probe`), `domain_taken` or `conflict`", body = NotProvenBody),
        (status = 422, description = "`notice_required`: nothing was published", body = ErrorBody),
        (status = 429, description = "`too_soon`: checked less than a minute ago", body = ErrorBody),
        (status = 503, description = "`domain_proof_unavailable` or `unavailable`", body = ErrorBody)
    )
)]
pub async fn domain_check(
    State(st): State<AppState>,
    who: LoggedIn,
    Path(org): Path<String>,
    body: Option<Json<PublishBody>>,
) -> Response {
    let Some(org) = path_user(&org) else {
        return org_error(&OrgError::NotAnOrganisation);
    };
    let ack = body.and_then(|Json(b)| b.notice).map(NoticeAck::from);
    match domain_proof::verify(&st.account, &who, &org, ack.as_ref()).await {
        Ok(v) => Json(DomainProofBody::from(&v)).into_response(),
        Err(e) => domain_error(&e),
    }
}

/// `DELETE /v1/me/orgs/{org}/domain`: remove the proof (a verified one lapses in the registry,
/// behind the permanence notice).
#[utoipa::path(
    delete,
    path = "/v1/me/orgs/{org}/domain",
    tag = "organisations",
    operation_id = "remove_domain_proof",
    params(("org" = String, Path, description = "The organisation's user_id")),
    request_body(content = PublishBody, content_type = "application/json"),
    responses(
        (status = 204, description = "Removed"),
        (status = 403, description = "`not_admin`", body = ErrorBody),
        (status = 404, description = "`not_an_organisation` or `no_domain_proof`", body = ErrorBody),
        (status = 409, description = "`conflict`", body = ErrorBody),
        (status = 422, description = "`notice_required`: nothing was published", body = ErrorBody),
        (status = 503, description = "`unavailable`", body = ErrorBody)
    )
)]
pub async fn domain_remove(
    State(st): State<AppState>,
    who: LoggedIn,
    Path(org): Path<String>,
    body: Option<Json<PublishBody>>,
) -> Response {
    let Some(org) = path_user(&org) else {
        return org_error(&OrgError::NotAnOrganisation);
    };
    let ack = body.and_then(|Json(b)| b.notice).map(NoticeAck::from);
    match domain_proof::remove(&st.account, &who, &org, ack.as_ref()).await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(e) => domain_error(&e),
    }
}
