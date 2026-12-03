//! The certificate host's organisation screens (FEAT-046), for a logged-in identity:
//! - `GET /o/{org}/admin`: for an admin, the invite form, the pending invitations and the
//!   member table with a removal (a confirm step first) and a role button per member;
//! - `GET /me/invites`: the invitations received, each with Accept (behind the permanence
//!   notice, with the line on what accepting publishes) and Decline, and the organisations the
//!   person administers;
//! - `GET /me/org-codes`: the codes issued in the last 30 days (never a code) and the form that
//!   issues one, shown once.
//!
//! Admin rights are read from the organisation's record at the registry head. The admin page
//! also holds the organisation's verified domain (FTR-030): its state and dates, the challenge
//! to place while it is pending, and the forms that start, check and remove it.

use askama::Template;
use axum::Form;
use axum::extract::{Path, State};
use axum::response::{IntoResponse, Redirect, Response};
use http::StatusCode;
use serde::Deserialize;
use sigillr_account::domain_proof::{self, DomainProofError, ProofState, ProofView};
use sigillr_account::orgs::{self, OrgError, Uuid};
use sigillr_account::{LoggedIn, PublishError, Refusal};
use sigillr_model::UserId;
use time::OffsetDateTime;
use time::macros::format_description;

use crate::AppState;
use crate::api::orgs::{invite_limited, received};
use crate::auth::{RefusalPage, refusal_response};
use crate::csrf;
use crate::pages::keys::session_of;
use crate::pages::notice::{self, NoticeView};
use crate::pages::page;

/// The invite form on `/o/{org}/admin`.
const FORM_INVITE: &str = "org_invite";
/// The removal and role forms on `/o/{org}/admin`.
const FORM_MEMBER: &str = "org_member";
/// The accept and decline forms on `/me/invites`.
const FORM_ANSWER: &str = "org_answer";
/// The issue form on `/me/org-codes`.
const FORM_CODE: &str = "org_code";
const FORM_BATCH: &str = "org_batch";

/// The longest batch upload body (`multipart/form-data`), in bytes (FTR-034).
pub const BATCH_UPLOAD_BYTES_MAX: usize = orgs::BATCH_FILE_BYTES_MAX;
/// The longest batch confirm body (urlencoded), in bytes (FTR-034).
pub const BATCH_CONFIRM_BYTES_MAX: usize = 24 * 1024;
/// The domain-proof forms on `/o/{org}/admin` (FTR-030).
const FORM_DOMAIN: &str = "org_domain";

/// The challenge of a pending domain proof, as two copyable lines.
pub(crate) struct DomainChallengeRow {
    pub(crate) dns_name: String,
    pub(crate) dns_value: String,
    pub(crate) url: String,
    pub(crate) file_body: String,
    pub(crate) expires: String,
}

/// Failing re-checks of a verified domain: since when, and the date the proof lapses.
pub(crate) struct DomainFailing {
    pub(crate) since: String,
    pub(crate) lapses: String,
}

/// The organisation's domain proof as the admin page shows it (FTR-030).
pub(crate) struct DomainSection {
    pub(crate) domain: String,
    pub(crate) verified: bool,
    pub(crate) verified_on: String,
    pub(crate) expires_on: String,
    /// While the re-checks fail: since when, and the date the proof lapses.
    pub(crate) failing: Option<DomainFailing>,
    pub(crate) challenge: Option<DomainChallengeRow>,
}

impl DomainSection {
    fn of(v: &ProofView, cfg: &domain_proof::DomainProofConfig) -> DomainSection {
        DomainSection {
            domain: v.domain.clone(),
            verified: v.state == ProofState::Verified,
            verified_on: v.verified_at.map(day).unwrap_or_default(),
            expires_on: v.expires_at.map(day).unwrap_or_default(),
            failing: v
                .failing_since
                .zip(v.lapses_at(cfg))
                .map(|(since, at)| DomainFailing {
                    since: day(since),
                    lapses: day(at),
                }),
            challenge: v.challenge.as_ref().map(|c| DomainChallengeRow {
                dns_name: c.dns_name.clone(),
                dns_value: c.dns_value.clone(),
                url: c.url.clone(),
                file_body: c.file_body.clone(),
                expires: day(c.expires_at),
            }),
        }
    }
}

/// What accepting publishes, shown above the notice on the accept form.
pub const ACCEPT_LINE: &str = "Accepting publishes your user_id in the member list of this \
     organisation. It stays in the public history after you are removed. The organisation's \
     admins may also publish that you are an admin.";

/// One member as the admin page lists it.
pub(crate) struct MemberRow {
    pub(crate) user_id: String,
    pub(crate) admin: bool,
}

/// One pending invitation an organisation sent.
pub(crate) struct SentRow {
    pub(crate) member: String,
    pub(crate) expires: String,
}

#[derive(Template)]
#[template(path = "org_admin.html")]
struct AdminPage {
    org: String,
    members: Vec<MemberRow>,
    pending: Vec<SentRow>,
    invite_csrf: String,
    member_csrf: String,
    /// The member a removal is being confirmed for.
    confirm_remove: Option<String>,
    /// When that member's current membership began, UTC (FTR-036's hint).
    confirm_since: Option<String>,
    /// The reasons the removal form offers: (word, label).
    reasons: &'static [(&'static str, &'static str)],
    notice: Option<NoticeView>,
    permanence_line: &'static str,
    error: Option<String>,
    /// "Removed N members" after a batch (FTR-034).
    done: Option<String>,
    recovery: Option<crate::pages::recover::RecoveryNotice>,
    /// The verified domain (FTR-030); `None` when no proof is open.
    domain: Option<DomainSection>,
    domain_csrf: String,
}

/// One invitation the person received.
pub(crate) struct MineRow {
    pub(crate) user_id: String,
    pub(crate) name: String,
    pub(crate) since: String,
    pub(crate) admin: bool,
}

#[derive(Template)]
#[template(path = "orgs_mine.html")]
struct MinePage {
    orgs: Vec<MineRow>,
    recovery: Option<crate::pages::recover::RecoveryNotice>,
}

#[derive(Template)]
#[template(path = "org_leave.html")]
struct LeavePage {
    org: String,
    csrf: String,
    notice: NoticeView,
    permanence_line: &'static str,
    recovery: Option<crate::pages::recover::RecoveryNotice>,
}

pub(crate) struct InviteRow {
    pub(crate) id: String,
    pub(crate) org: String,
    pub(crate) org_name: String,
    pub(crate) expires: String,
}

#[derive(Template)]
#[template(path = "invites.html")]
struct InvitesPage {
    invites: Vec<InviteRow>,
    administered: Vec<String>,
    csrf: String,
    accept_line: &'static str,
    notice: Option<NoticeView>,
    permanence_line: &'static str,
    recovery: Option<crate::pages::recover::RecoveryNotice>,
}

/// One code issued, never the code.
pub(crate) struct CodeRow {
    pub(crate) created: String,
    pub(crate) expires: String,
    pub(crate) used_by: Option<String>,
}

#[derive(Template)]
#[template(path = "org_codes.html")]
struct CodesPage {
    codes: Vec<CodeRow>,
    csrf: String,
    /// The code just issued, grouped, shown this once.
    issued: Option<String>,
    issued_expires: String,
    error: Option<String>,
    recovery: Option<crate::pages::recover::RecoveryNotice>,
}

/// The invite form.
#[derive(Debug, Deserialize)]
pub struct InviteForm {
    #[serde(default)]
    csrf: String,
    #[serde(default)]
    member: String,
}

/// The reasons a removal form offers (FTR-036): the word published, and its label.
pub(crate) const REASONS: &[(&str, &str)] = &[
    ("removed", "Removed"),
    ("left", "Left the organisation"),
    ("ended", "Identity ended"),
    ("for_cause", "Removed for cause"),
];

/// The line under the reason and time fields.
pub(crate) const REASON_PUBLIC_LINE: &str =
    "The reason and this time are public and stay in the registry's history.";

/// A form that may publish: the token and the notice acknowledgement.
#[derive(Debug, Deserialize)]
pub struct PublishForm {
    #[serde(default)]
    csrf: String,
    #[serde(default)]
    admin: Option<String>,
    /// A removal's reason (FTR-036).
    #[serde(default)]
    reason: Option<String>,
    /// A removal for cause's effective time, UTC (FTR-036).
    #[serde(default)]
    effective_from: Option<String>,
    #[serde(default)]
    notice_ack: Option<String>,
    #[serde(default)]
    notice_version: Option<u32>,
    #[serde(default)]
    notice_sha256: Option<String>,
}

/// A form with only its token.
#[derive(Debug, Deserialize)]
pub struct TokenForm {
    #[serde(default)]
    csrf: String,
}

fn day(t: OffsetDateTime) -> String {
    t.format(format_description!("[year]-[month]-[day]"))
        .unwrap_or_default()
}

fn message(status: StatusCode, title: &str, reason: &str, back: (&str, &str)) -> Response {
    page(
        status,
        &RefusalPage {
            title,
            reason,
            next: "Nothing was published.",
            link: Some(back),
        },
    )
}

fn form_expired(back: (&str, &str)) -> Response {
    message(
        StatusCode::FORBIDDEN,
        "Form expired",
        "This form has expired. Go back, reload the page and submit it again.",
        back,
    )
}

/// `s` with its first letter upper-case.
fn capitalise(s: &str) -> String {
    let mut c = s.chars();
    match c.next() {
        Some(f) => f.to_uppercase().chain(c).collect(),
        None => String::new(),
    }
}

/// The page answering a refused or failed organisation action.
fn org_page_error(e: &OrgError, back: (&str, &str)) -> Response {
    let effective;
    let (status, title, reason) = match e {
        OrgError::EffectiveTime(rule) => {
            effective = format!("{}.", capitalise(&rule.to_string()));
            (
                StatusCode::UNPROCESSABLE_ENTITY,
                "The time is not valid",
                effective.as_str(),
            )
        }
        OrgError::EffectiveBeforeJoin(ids) => {
            effective = format!(
                "The time is before these members joined: {}. Choose a later time (UTC) or leave them out.",
                ids.iter()
                    .map(|i| i.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            );
            (
                StatusCode::UNPROCESSABLE_ENTITY,
                "The time is not valid",
                effective.as_str(),
            )
        }
        OrgError::NotAForgeKey => (
            StatusCode::UNPROCESSABLE_ENTITY,
            "Not a forge key",
            "Only an active SSH signing key of the organisation can be designated for its forge.",
        ),
        OrgError::TooManyForgeKeys => (
            StatusCode::CONFLICT,
            "Too many forge keys",
            "The organisation designates the most forge keys it may (4). Withdraw one first.",
        ),
        OrgError::NotAnOrganisation => (
            StatusCode::NOT_FOUND,
            "Not an organisation",
            "No active organisation has this user_id.",
        ),
        OrgError::NotAdmin => (
            StatusCode::FORBIDDEN,
            "Not an admin",
            "This login does not administer the organisation.",
        ),
        OrgError::NotAPerson => (
            StatusCode::UNPROCESSABLE_ENTITY,
            "Not a person",
            "Only an active person can be a member of an organisation.",
        ),
        OrgError::AlreadyMember => (
            StatusCode::CONFLICT,
            "Already a member",
            "This person is already a member.",
        ),
        OrgError::NotAMember => (
            StatusCode::NOT_FOUND,
            "Not a member",
            "This person is not a member.",
        ),
        OrgError::TooManyMembers => (
            StatusCode::CONFLICT,
            "Too many members",
            "The organisation lists the most members it may.",
        ),
        OrgError::InviteNotFound | OrgError::InviteExpired | OrgError::WrongMember => (
            StatusCode::NOT_FOUND,
            "Invitation not found",
            "No such invitation is open for you. It may have expired.",
        ),
        OrgError::NotActive => (
            StatusCode::FORBIDDEN,
            "Identity not active",
            "This identity is not active.",
        ),
        OrgError::Conflict => (
            StatusCode::CONFLICT,
            "Changed at the same time",
            "The organisation changed at the same time. Try again.",
        ),
        OrgError::TooManyCodes { .. } => (
            StatusCode::TOO_MANY_REQUESTS,
            "Too many codes",
            "This identity issued the most codes it may in 30 days.",
        ),
        OrgError::LastAdmin => (
            StatusCode::CONFLICT,
            "The organisation would have no admin",
            crate::api::orgs::LAST_ADMIN_TEXT,
        ),
        OrgError::BatchEmpty => (
            StatusCode::UNPROCESSABLE_ENTITY,
            "No member named",
            "The file names no member.",
        ),
        OrgError::BatchTooLarge { .. } => (
            StatusCode::UNPROCESSABLE_ENTITY,
            "Too many members",
            "One batch removes at most 500 members.",
        ),
        OrgError::BatchBadLines(_) => (
            StatusCode::UNPROCESSABLE_ENTITY,
            "The file has bad lines",
            "Some lines are not one user_id each, or repeat one.",
        ),
        OrgError::BatchNotMembers(_) => (
            StatusCode::CONFLICT,
            "Not members",
            "These members were already removed, or were never members.",
        ),
        OrgError::Notice(PublishError::NoticeRequired(_)) => (
            StatusCode::UNPROCESSABLE_ENTITY,
            "Acknowledge the notice",
            "What you publish here is public and permanent, and you must acknowledge that first.",
        ),
        OrgError::Notice(_) | OrgError::Store(_) | OrgError::Private(_) | OrgError::Index(_) => {
            tracing::warn!(error = %e, "organisation page action failed");
            return refusal_response(&Refusal::Unavailable, false);
        }
    };
    message(status, title, reason, back)
}

/// `2026-11-20 08:30:00`, a UTC time as the removal forms show it.
fn utc_time(t: time::OffsetDateTime) -> String {
    t.to_offset(time::UtcOffset::UTC)
        .format(time::macros::format_description!(
            "[year]-[month]-[day] [hour]:[minute]:[second]"
        ))
        .unwrap_or_default()
}

/// The removal input of a form, or the page answering why it cannot be read.
fn form_removal(
    reason: Option<&str>,
    effective_from: Option<&str>,
    back: (&str, &str),
) -> Result<orgs::RemovalInput, Box<Response>> {
    use crate::api::orgs::RemovalInputError;
    crate::api::orgs::removal_input(reason, effective_from).map_err(|e| {
        Box::new(match e {
            RemovalInputError::Reason => message(
                StatusCode::UNPROCESSABLE_ENTITY,
                "Not a reason",
                "Choose one of the reasons the form lists.",
                back,
            ),
            RemovalInputError::Time(t) => org_page_error(&OrgError::EffectiveTime(t), back),
        })
    })
}

fn user(s: &str) -> Option<UserId> {
    UserId::from_registry(&s.trim().to_lowercase()).ok()
}

fn to(path: String) -> Response {
    Redirect::to(&path).into_response()
}

async fn admin_page(
    st: &AppState,
    who: &LoggedIn,
    org: &UserId,
    confirm_remove: Option<String>,
    error: Option<String>,
    done: Option<String>,
) -> Response {
    let confirm_since = match confirm_remove.as_deref().and_then(user) {
        Some(m) => st
            .account
            .index
            .membership_spans(org, &m)
            .await
            .ok()
            .flatten()
            .and_then(|sp| sp.current)
            .map(|c| utc_time(c.since)),
        None => None,
    };
    let back = ("/me", "Back to your account");
    let (record, _) = match orgs::administered(&st.account, who, org).await {
        Ok(r) => r,
        Err(e) => return org_page_error(&e, back),
    };
    let pending = match orgs::invites_sent(&st.account, who, org).await {
        Ok(p) => p,
        Err(e) => return org_page_error(&e, back),
    };
    let now = st.clock.now();
    let session = session_of(who);
    let shown = notice::needed(st, &who.user_id)
        .await
        .then(|| NoticeView::current(false));
    let domain = match domain_proof::status(&st.account, who, org).await {
        Ok(v) => v.map(|v| DomainSection::of(&v, &st.account.cfg.domain_proof)),
        Err(e) => {
            tracing::warn!(error = %e, "domain proof unreadable on the admin page");
            None
        }
    };
    page(
        StatusCode::OK,
        &AdminPage {
            org: org.as_str().to_owned(),
            members: record
                .members
                .iter()
                .map(|m| MemberRow {
                    user_id: m.as_str().to_owned(),
                    admin: record.admins.contains(m),
                })
                .collect(),
            pending: pending
                .iter()
                .map(|i| SentRow {
                    member: i.user_id.as_str().to_owned(),
                    expires: day(i.expires_at),
                })
                .collect(),
            invite_csrf: csrf::issue(&st.csrf, &session, FORM_INVITE, now),
            member_csrf: csrf::issue(&st.csrf, &session, FORM_MEMBER, now),
            confirm_remove,
            confirm_since,
            reasons: REASONS,
            notice: shown,
            permanence_line: notice::line(),
            error,
            done,
            recovery: crate::pages::recover::notice(st, who),
            domain,
            domain_csrf: csrf::issue(&st.csrf, &session, FORM_DOMAIN, now),
        },
    )
}

/// The query of `GET /o/{org}/admin`.
#[derive(Debug, Default, Deserialize)]
pub struct AdminQuery {
    #[serde(default)]
    removed: Option<usize>,
}

/// `GET /o/{org}/admin` (`?removed=N` after a batch).
pub async fn admin(
    State(st): State<AppState>,
    who: LoggedIn,
    Path(org): Path<String>,
    axum::extract::Query(q): axum::extract::Query<AdminQuery>,
) -> Response {
    let Some(org) = user(&org) else {
        return org_page_error(
            &OrgError::NotAnOrganisation,
            ("/me", "Back to your account"),
        );
    };
    let done = q.removed.map(|n| format!("Removed {n} members"));
    admin_page(&st, &who, &org, None, None, done).await
}

/// `POST /o/{org}/admin/invites`.
pub async fn admin_invite(
    State(st): State<AppState>,
    who: LoggedIn,
    Path(org): Path<String>,
    Form(f): Form<InviteForm>,
) -> Response {
    let Some(org) = user(&org) else {
        return org_page_error(
            &OrgError::NotAnOrganisation,
            ("/me", "Back to your account"),
        );
    };
    let back_path = format!("/o/{}/admin", org.as_str());
    let back = (back_path.as_str(), "Back to the members");
    if csrf::verify(
        &st.csrf,
        &session_of(&who),
        FORM_INVITE,
        &f.csrf,
        st.clock.now(),
    )
    .is_err()
    {
        return form_expired(back);
    }
    let Some(member) = user(&f.member) else {
        return org_page_error(&OrgError::NotAPerson, back);
    };
    if let Some(r) = invite_limited(&st, &org) {
        return r;
    }
    match orgs::invite(&st.account, &who, &org, &member).await {
        Ok(_) => to(back_path.clone()),
        Err(e) => org_page_error(&e, back),
    }
}

/// `GET /o/{org}/admin/members/{member}/remove`: the confirm step.
pub async fn remove_confirm(
    State(st): State<AppState>,
    who: LoggedIn,
    Path((org, member)): Path<(String, String)>,
) -> Response {
    let (Some(org), Some(member)) = (user(&org), user(&member)) else {
        return org_page_error(&OrgError::NotAMember, ("/me", "Back to your account"));
    };
    admin_page(
        &st,
        &who,
        &org,
        Some(member.as_str().to_owned()),
        None,
        None,
    )
    .await
}

/// `POST /o/{org}/admin/members/{member}/remove`.
pub async fn remove(
    State(st): State<AppState>,
    who: LoggedIn,
    Path((org, member)): Path<(String, String)>,
    Form(f): Form<PublishForm>,
) -> Response {
    let (Some(org), Some(member)) = (user(&org), user(&member)) else {
        return org_page_error(&OrgError::NotAMember, ("/me", "Back to your account"));
    };
    let back_path = format!("/o/{}/admin", org.as_str());
    let back = (back_path.as_str(), "Back to the members");
    if csrf::verify(
        &st.csrf,
        &session_of(&who),
        FORM_MEMBER,
        &f.csrf,
        st.clock.now(),
    )
    .is_err()
    {
        return form_expired(back);
    }
    let input = match form_removal(f.reason.as_deref(), f.effective_from.as_deref(), back) {
        Ok(i) => i,
        Err(r) => return *r,
    };
    let ack = notice::form_ack(
        f.notice_ack.as_deref(),
        f.notice_version,
        f.notice_sha256.as_deref(),
    )
    .unwrap_or_else(|| sigillr_account::NoticeAck {
        version: 0,
        sha256: String::new(),
    });
    match orgs::remove_member(&st.account, &who, &org, &member, input, &ack).await {
        Ok(_) => to(back_path.clone()),
        Err(e) => org_page_error(&e, back),
    }
}

/// `POST /o/{org}/admin/members/{member}/role` (`admin=true|false`).
pub async fn role(
    State(st): State<AppState>,
    who: LoggedIn,
    Path((org, member)): Path<(String, String)>,
    Form(f): Form<PublishForm>,
) -> Response {
    let (Some(org), Some(member)) = (user(&org), user(&member)) else {
        return org_page_error(&OrgError::NotAMember, ("/me", "Back to your account"));
    };
    let back_path = format!("/o/{}/admin", org.as_str());
    let back = (back_path.as_str(), "Back to the members");
    if csrf::verify(
        &st.csrf,
        &session_of(&who),
        FORM_MEMBER,
        &f.csrf,
        st.clock.now(),
    )
    .is_err()
    {
        return form_expired(back);
    }
    let admin = f.admin.as_deref() == Some("true");
    let ack = notice::form_ack(
        f.notice_ack.as_deref(),
        f.notice_version,
        f.notice_sha256.as_deref(),
    )
    .unwrap_or_else(|| sigillr_account::NoticeAck {
        version: 0,
        sha256: String::new(),
    });
    match orgs::set_admin(&st.account, &who, &org, &member, admin, &ack).await {
        Ok(_) => to(back_path.clone()),
        Err(e) => org_page_error(&e, back),
    }
}

/// `GET /me/orgs`: the organisations the person belongs to, each with Leave (FTR-034).
pub async fn mine(State(st): State<AppState>, who: LoggedIn) -> Response {
    let refs = match st.account.index.memberships_of(&who.user_id).await {
        Ok((refs, _)) => refs,
        Err(e) => return org_page_error(&OrgError::Index(e), ("/me", "Back to your account")),
    };
    page(
        StatusCode::OK,
        &MinePage {
            orgs: refs
                .into_iter()
                .map(|m| MineRow {
                    user_id: m.org_user_id.as_str().to_owned(),
                    name: m.org_pseudonym,
                    since: day(m.since),
                    admin: m.admin,
                })
                .collect(),
            recovery: crate::pages::recover::notice(&st, &who),
        },
    )
}

/// `GET /me/orgs/{org}/leave`: the confirm step, with the permanence notice (FTR-034).
pub async fn leave_confirm(
    State(st): State<AppState>,
    who: LoggedIn,
    Path(org): Path<String>,
) -> Response {
    let Some(org) = user(&org) else {
        return org_page_error(
            &OrgError::NotAMember,
            ("/me/orgs", "Back to your organisations"),
        );
    };
    let session = session_of(&who);
    page(
        StatusCode::OK,
        &LeavePage {
            org: org.as_str().to_owned(),
            csrf: csrf::issue(&st.csrf, &session, FORM_MEMBER, st.clock.now()),
            notice: NoticeView::current(false),
            permanence_line: notice::line(),
            recovery: crate::pages::recover::notice(&st, &who),
        },
    )
}

/// `POST /me/orgs/{org}/leave`: the member leaves with their own key, then back to
/// `/me/orgs` (FTR-034).
pub async fn leave(
    State(st): State<AppState>,
    who: LoggedIn,
    Path(org): Path<String>,
    Form(f): Form<PublishForm>,
) -> Response {
    let back = ("/me/orgs", "Back to your organisations");
    let Some(org) = user(&org) else {
        return org_page_error(&OrgError::NotAMember, back);
    };
    if csrf::verify(
        &st.csrf,
        &session_of(&who),
        FORM_MEMBER,
        &f.csrf,
        st.clock.now(),
    )
    .is_err()
    {
        return form_expired(back);
    }
    let ack = notice::form_ack(
        f.notice_ack.as_deref(),
        f.notice_version,
        f.notice_sha256.as_deref(),
    )
    .unwrap_or_else(|| sigillr_account::NoticeAck {
        version: 0,
        sha256: String::new(),
    });
    match orgs::leave(&st.account, &who, &org, &ack).await {
        Ok(_) => to("/me/orgs".to_owned()),
        Err(e) => org_page_error(&e, back),
    }
}

/// `GET /me/invites`.
pub async fn invites(State(st): State<AppState>, who: LoggedIn) -> Response {
    let list = match received(&st, &who).await {
        Ok(l) => l,
        Err(e) => return org_page_error(&e, ("/me", "Back to your account")),
    };
    let administered = match st.account.index.memberships_of(&who.user_id).await {
        Ok((refs, _)) => refs
            .into_iter()
            .filter(|m| m.admin)
            .map(|m| m.org_user_id.as_str().to_owned())
            .collect(),
        Err(e) => return org_page_error(&OrgError::Index(e), ("/me", "Back to your account")),
    };
    let shown = notice::needed(&st, &who.user_id)
        .await
        .then(|| NoticeView::current(false));
    page(
        StatusCode::OK,
        &InvitesPage {
            invites: list
                .iter()
                .map(|i| InviteRow {
                    id: i.id().to_owned(),
                    org: i.org().to_owned(),
                    org_name: i.org_name().to_owned(),
                    expires: day(i.expires_at()),
                })
                .collect(),
            administered,
            csrf: csrf::issue(&st.csrf, &session_of(&who), FORM_ANSWER, st.clock.now()),
            accept_line: ACCEPT_LINE,
            notice: shown,
            permanence_line: notice::line(),
            recovery: crate::pages::recover::notice(&st, &who),
        },
    )
}

/// `POST /me/invites/{invite_id}/accept`.
pub async fn accept(
    State(st): State<AppState>,
    who: LoggedIn,
    Path(id): Path<String>,
    Form(f): Form<PublishForm>,
) -> Response {
    let back = ("/me/invites", "Back to your invitations");
    if csrf::verify(
        &st.csrf,
        &session_of(&who),
        FORM_ANSWER,
        &f.csrf,
        st.clock.now(),
    )
    .is_err()
    {
        return form_expired(back);
    }
    let Ok(id) = Uuid::parse_str(id.trim()) else {
        return org_page_error(&OrgError::InviteNotFound, back);
    };
    let ack = notice::form_ack(
        f.notice_ack.as_deref(),
        f.notice_version,
        f.notice_sha256.as_deref(),
    )
    .unwrap_or_else(|| sigillr_account::NoticeAck {
        version: 0,
        sha256: String::new(),
    });
    match orgs::accept(&st.account, &who, id, &ack).await {
        Ok(_) => to("/me/invites".to_owned()),
        Err(e) => org_page_error(&e, back),
    }
}

/// `POST /me/invites/{invite_id}/decline`.
pub async fn decline(
    State(st): State<AppState>,
    who: LoggedIn,
    Path(id): Path<String>,
    Form(f): Form<TokenForm>,
) -> Response {
    let back = ("/me/invites", "Back to your invitations");
    if csrf::verify(
        &st.csrf,
        &session_of(&who),
        FORM_ANSWER,
        &f.csrf,
        st.clock.now(),
    )
    .is_err()
    {
        return form_expired(back);
    }
    let Ok(id) = Uuid::parse_str(id.trim()) else {
        return org_page_error(&OrgError::InviteNotFound, back);
    };
    match orgs::decline(&st.account, &who, id).await {
        Ok(()) => to("/me/invites".to_owned()),
        Err(e) => org_page_error(&e, back),
    }
}

async fn codes_page(
    st: &AppState,
    who: &LoggedIn,
    status: StatusCode,
    issued: Option<(String, OffsetDateTime)>,
    error: Option<String>,
) -> Response {
    let rows = match orgs::codes_of(&st.account, who).await {
        Ok(r) => r,
        Err(e) => return org_page_error(&e, ("/me", "Back to your account")),
    };
    let (issued, issued_expires) = match issued {
        Some((c, t)) => (Some(c), day(t)),
        None => (None, String::new()),
    };
    page(
        status,
        &CodesPage {
            codes: rows
                .iter()
                .map(|r| CodeRow {
                    created: day(r.created_at),
                    expires: day(r.expires_at),
                    used_by: r.used_by.as_ref().map(|u| u.as_str().to_owned()),
                })
                .collect(),
            csrf: csrf::issue(&st.csrf, &session_of(who), FORM_CODE, st.clock.now()),
            issued,
            issued_expires,
            error,
            recovery: crate::pages::recover::notice(st, who),
        },
    )
}

/// `GET /me/org-codes`.
pub async fn codes(State(st): State<AppState>, who: LoggedIn) -> Response {
    codes_page(&st, &who, StatusCode::OK, None, None).await
}

/// `POST /me/org-codes`: issues a code and shows it this once.
pub async fn issue_code(
    State(st): State<AppState>,
    who: LoggedIn,
    Form(f): Form<TokenForm>,
) -> Response {
    if csrf::verify(
        &st.csrf,
        &session_of(&who),
        FORM_CODE,
        &f.csrf,
        st.clock.now(),
    )
    .is_err()
    {
        return form_expired(("/me/org-codes", "Back to your codes"));
    }
    match orgs::issue_code(&st.account, &who).await {
        Ok(c) => {
            codes_page(
                &st,
                &who,
                StatusCode::OK,
                Some((c.code.display(), c.expires_at)),
                None,
            )
            .await
        }
        Err(e @ (OrgError::TooManyCodes { .. } | OrgError::NotActive)) => {
            let status = if matches!(e, OrgError::NotActive) {
                StatusCode::FORBIDDEN
            } else {
                StatusCode::TOO_MANY_REQUESTS
            };
            let why = if matches!(e, OrgError::NotActive) {
                "Only an active identity can issue codes."
            } else {
                "This identity issued the most codes it may in 30 days. Try again later."
            };
            codes_page(&st, &who, status, None, Some(why.to_owned())).await
        }
        Err(e) => org_page_error(&e, ("/me/org-codes", "Back to your codes")),
    }
}

/// The domain form on `/o/{org}/admin` (FTR-030).
#[derive(Debug, Deserialize)]
pub struct DomainForm {
    #[serde(default)]
    csrf: String,
    #[serde(default)]
    domain: String,
}

/// What the admin page says about a refused domain-proof action; `None` for a refusal that is a
/// page of its own (not an admin, not an organisation, a failure).
fn domain_refusal(e: &DomainProofError) -> Option<String> {
    Some(match e {
        DomainProofError::BadDomain(why) => format!("That domain is refused: {why}."),
        DomainProofError::DomainTaken => {
            "That domain is verified for another organisation.".to_owned()
        }
        DomainProofError::AlreadyVerified => {
            "Another domain is verified for this organisation. Remove it first.".to_owned()
        }
        DomainProofError::NoChallenge => {
            "No proof is open. Start one by entering the domain.".to_owned()
        }
        DomainProofError::NotProven(p) => match p.word() {
            "absent" => "The record or the file was not found. Place one of them and check again."
                .to_owned(),
            "mismatch" => {
                "A record or a file was found, but it holds another value. Copy the line \
                           shown below exactly and check again."
                    .to_owned()
            }
            _ => "The domain could not be reached. Check again later.".to_owned(),
        },
        DomainProofError::TooSoon { retry_after } => format!(
            "The domain was checked less than a minute ago. Check again in {} seconds.",
            retry_after.whole_seconds().max(1)
        ),
        DomainProofError::Notice(_) => {
            "Acknowledge the notice below: the domain is published permanently.".to_owned()
        }
        DomainProofError::Conflict => {
            "The organisation changed at the same time. Check again.".to_owned()
        }
        DomainProofError::Unavailable => {
            "Domain proofs are not available on this instance.".to_owned()
        }
        DomainProofError::NotAnOrganisation
        | DomainProofError::NotAdmin
        | DomainProofError::Store(_)
        | DomainProofError::Private(_) => return None,
    })
}

/// The answer to a domain-proof form: back to the admin page, with the refusal if any.
async fn domain_answer(
    st: &AppState,
    who: &LoggedIn,
    org: &UserId,
    result: Result<(), DomainProofError>,
) -> Response {
    let back_path = format!("/o/{}/admin", org.as_str());
    match result {
        Ok(()) => to(back_path),
        Err(e) => match domain_refusal(&e) {
            Some(why) => admin_page(st, who, org, None, Some(why), None).await,
            None => {
                let oe = match e {
                    DomainProofError::NotAdmin => OrgError::NotAdmin,
                    DomainProofError::NotAnOrganisation => OrgError::NotAnOrganisation,
                    DomainProofError::Store(e) => OrgError::Store(e),
                    DomainProofError::Private(e) => OrgError::Private(e),
                    _ => OrgError::Conflict,
                };
                org_page_error(&oe, (back_path.as_str(), "Back to the members"))
            }
        },
    }
}

fn domain_form_ok(st: &AppState, who: &LoggedIn, token: &str) -> bool {
    csrf::verify(
        &st.csrf,
        &session_of(who),
        FORM_DOMAIN,
        token,
        st.clock.now(),
    )
    .is_ok()
}

/// `POST /o/{org}/admin/domain`: start a domain proof (FTR-030).
pub async fn domain_start(
    State(st): State<AppState>,
    who: LoggedIn,
    Path(org): Path<String>,
    Form(f): Form<DomainForm>,
) -> Response {
    let Some(org) = user(&org) else {
        return org_page_error(
            &OrgError::NotAnOrganisation,
            ("/me", "Back to your account"),
        );
    };
    if !domain_form_ok(&st, &who, &f.csrf) {
        let back = format!("/o/{}/admin", org.as_str());
        return form_expired((back.as_str(), "Back to the members"));
    }
    let r = domain_proof::begin(&st.account, &who, &org, f.domain.trim())
        .await
        .map(|_| ());
    domain_answer(&st, &who, &org, r).await
}

/// `POST /o/{org}/admin/domain/check`: check the challenge; when found, publish the
/// verification behind the permanence notice (FTR-030).
pub async fn domain_check(
    State(st): State<AppState>,
    who: LoggedIn,
    Path(org): Path<String>,
    Form(f): Form<PublishForm>,
) -> Response {
    let Some(org) = user(&org) else {
        return org_page_error(
            &OrgError::NotAnOrganisation,
            ("/me", "Back to your account"),
        );
    };
    if !domain_form_ok(&st, &who, &f.csrf) {
        let back = format!("/o/{}/admin", org.as_str());
        return form_expired((back.as_str(), "Back to the members"));
    }
    let ack = notice::form_ack(
        f.notice_ack.as_deref(),
        f.notice_version,
        f.notice_sha256.as_deref(),
    );
    let r = domain_proof::verify(&st.account, &who, &org, ack.as_ref())
        .await
        .map(|_| ());
    domain_answer(&st, &who, &org, r).await
}

/// `POST /o/{org}/admin/domain/remove`: remove the domain proof (FTR-030).
pub async fn domain_remove(
    State(st): State<AppState>,
    who: LoggedIn,
    Path(org): Path<String>,
    Form(f): Form<PublishForm>,
) -> Response {
    let Some(org) = user(&org) else {
        return org_page_error(
            &OrgError::NotAnOrganisation,
            ("/me", "Back to your account"),
        );
    };
    if !domain_form_ok(&st, &who, &f.csrf) {
        let back = format!("/o/{}/admin", org.as_str());
        return form_expired((back.as_str(), "Back to the members"));
    }
    let ack = notice::form_ack(
        f.notice_ack.as_deref(),
        f.notice_version,
        f.notice_sha256.as_deref(),
    );
    let r = domain_proof::remove(&st.account, &who, &org, ack.as_ref()).await;
    domain_answer(&st, &who, &org, r).await
}

// ---- FTR-034: batch removal from a CSV file ----

#[derive(Template)]
#[template(path = "org_batch.html")]
struct BatchFormPage {
    org: String,
    csrf: String,
    permanence_line: &'static str,
    recovery: Option<crate::pages::recover::RecoveryNotice>,
}

/// One member a batch would remove.
pub(crate) struct BatchRow {
    pub(crate) user_id: String,
    pub(crate) admin: bool,
    pub(crate) since: String,
}

/// One problem line of a refused file.
pub(crate) struct ProblemRow {
    pub(crate) line: usize,
    pub(crate) text: String,
    pub(crate) problem: &'static str,
}

#[derive(Template)]
#[template(path = "org_batch_preview.html")]
struct BatchPreviewPage {
    org: String,
    rows: Vec<BatchRow>,
    admins_among: usize,
    /// The ids, newline-separated, for the Confirm form; `None` when the file is refused.
    ids: Option<String>,
    problems: Vec<ProblemRow>,
    /// Why the batch cannot be confirmed, when it cannot.
    refusal: Option<String>,
    csrf: String,
    notice: NoticeView,
    permanence_line: &'static str,
    recovery: Option<crate::pages::recover::RecoveryNotice>,
}

/// Checks the per-organisation batch limit (`Class::OrgBatch`): `Some` refusal when spent.
fn batch_limited(st: &AppState, org: &UserId) -> Option<Response> {
    use sigillr_api::ratelimit::{Class, Key, Verdict};
    match st
        .limiter
        .check(Class::OrgBatch, &Key::Name(org.as_str().to_owned()))
    {
        Verdict::Allow => None,
        Verdict::Refuse { retry_after } => Some(sigillr_api::ratelimit::refusal(retry_after)),
    }
}

/// `GET /o/{org}/admin/members/batch`: the upload form (admins only).
pub async fn batch_form(
    State(st): State<AppState>,
    who: LoggedIn,
    Path(org): Path<String>,
) -> Response {
    let back = ("/me", "Back to your account");
    let Some(org) = user(&org) else {
        return org_page_error(&OrgError::NotAnOrganisation, back);
    };
    if let Err(e) = orgs::administered(&st.account, &who, &org).await {
        return org_page_error(&e, back);
    }
    let session = session_of(&who);
    page(
        StatusCode::OK,
        &BatchFormPage {
            org: org.as_str().to_owned(),
            csrf: csrf::issue(&st.csrf, &session, FORM_BATCH, st.clock.now()),
            permanence_line: notice::line(),
            recovery: crate::pages::recover::notice(&st, &who),
        },
    )
}

/// The current members of `org` with their dates, from the index, at most the members cap.
async fn member_dates(st: &AppState, org: &UserId) -> std::collections::HashMap<UserId, String> {
    let mut out = std::collections::HashMap::new();
    let mut after: Option<UserId> = None;
    for _ in 0..(sigillr_model::caps::MEMBERS_MAX / 100 + 1) {
        let Ok(p) = st.account.index.members_of(org, after.as_ref(), 100).await else {
            break;
        };
        for m in &p.members {
            out.insert(m.user_id.clone(), day(m.since));
        }
        match p.next {
            Some(n) => after = Some(n),
            None => break,
        }
    }
    out
}

/// `POST /o/{org}/admin/members/batch/preview` (`multipart/form-data`: `csrf`, `file`, or the
/// pasted `ids`): the members the file would remove, or its problems; nothing is written.
pub async fn batch_preview(
    State(st): State<AppState>,
    who: LoggedIn,
    Path(org): Path<String>,
    mut form: axum::extract::Multipart,
) -> Response {
    let Some(org) = user(&org) else {
        return org_page_error(
            &OrgError::NotAnOrganisation,
            ("/me", "Back to your account"),
        );
    };
    let back_path = format!("/o/{}/admin/members/batch", org.as_str());
    let back = (back_path.as_str(), "Back to the batch form");
    let (mut token, mut file, mut pasted) = (String::new(), Vec::new(), String::new());
    loop {
        match form.next_field().await {
            Ok(Some(field)) => {
                let name = field.name().unwrap_or_default().to_owned();
                // the file's name is never used: the CSV is read from memory
                let Ok(bytes) = field.bytes().await else {
                    return StatusCode::PAYLOAD_TOO_LARGE.into_response();
                };
                match name.as_str() {
                    "csrf" => token = String::from_utf8_lossy(&bytes).into_owned(),
                    "file" => file = bytes.to_vec(),
                    "ids" => pasted = String::from_utf8_lossy(&bytes).into_owned(),
                    _ => {}
                }
            }
            Ok(None) => break,
            Err(e) => return e.into_response(),
        }
    }
    if csrf::verify(
        &st.csrf,
        &session_of(&who),
        FORM_BATCH,
        &token,
        st.clock.now(),
    )
    .is_err()
    {
        return form_expired(back);
    }
    if let Some(r) = batch_limited(&st, &org) {
        return r;
    }
    let bytes = if file.iter().any(|b| !b.is_ascii_whitespace()) {
        file
    } else {
        pasted.into_bytes()
    };
    let mut view = BatchPreviewPage {
        org: org.as_str().to_owned(),
        rows: Vec::new(),
        admins_among: 0,
        ids: None,
        problems: Vec::new(),
        refusal: None,
        csrf: csrf::issue(&st.csrf, &session_of(&who), FORM_BATCH, st.clock.now()),
        notice: NoticeView::current(false),
        permanence_line: notice::line(),
        recovery: crate::pages::recover::notice(&st, &who),
    };
    match orgs::preview_batch(&st.account, &who, &org, &bytes).await {
        Ok(p) => {
            let dates = member_dates(&st, &org).await;
            let (record, _) = match orgs::administered(&st.account, &who, &org).await {
                Ok(r) => r,
                Err(e) => return org_page_error(&e, back),
            };
            view.rows = p
                .members
                .iter()
                .map(|m| BatchRow {
                    user_id: m.as_str().to_owned(),
                    admin: record.admins.contains(m),
                    since: dates.get(m).cloned().unwrap_or_default(),
                })
                .collect();
            view.admins_among = p.admins_among;
            view.ids = Some(
                p.members
                    .iter()
                    .map(UserId::as_str)
                    .collect::<Vec<_>>()
                    .join("\n"),
            );
        }
        Err(OrgError::BatchBadLines(lines)) => {
            view.problems = lines
                .into_iter()
                .map(|l| ProblemRow {
                    line: l.line,
                    text: l.text,
                    problem: match l.problem {
                        orgs::BatchProblem::BadId => "not one user_id",
                        orgs::BatchProblem::Duplicate => "repeats an earlier line",
                    },
                })
                .collect();
            view.refusal = Some(
                "The file has problems; nothing can be removed until they are fixed.".to_owned(),
            );
        }
        Err(OrgError::BatchNotMembers(ids)) => {
            view.refusal = Some(format!(
                "These are not members of the organisation: {}.",
                ids.iter()
                    .map(UserId::as_str)
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
        Err(OrgError::LastAdmin) => {
            view.refusal = Some(crate::api::orgs::LAST_ADMIN_TEXT.to_owned());
        }
        Err(OrgError::BatchEmpty) => view.refusal = Some("The file names no member.".to_owned()),
        Err(OrgError::BatchTooLarge { max }) => {
            view.refusal = Some(format!("One batch removes at most {max} members."));
        }
        Err(e) => return org_page_error(&e, back),
    }
    let status = if view.ids.is_some() {
        StatusCode::OK
    } else {
        StatusCode::UNPROCESSABLE_ENTITY
    };
    page(status, &view)
}

/// The form of `POST /o/{org}/admin/members/batch/confirm`.
#[derive(Debug, Deserialize)]
pub struct BatchConfirmForm {
    #[serde(default)]
    csrf: String,
    #[serde(default)]
    ids: String,
    /// The batch's one reason (FTR-036).
    #[serde(default)]
    reason: Option<String>,
    /// For cause: the batch's one effective time, UTC (FTR-036).
    #[serde(default)]
    effective_from: Option<String>,
    #[serde(default)]
    notice_ack: Option<String>,
    #[serde(default)]
    notice_version: Option<u32>,
    #[serde(default)]
    notice_sha256: Option<String>,
}

/// `POST /o/{org}/admin/members/batch/confirm`: re-parses and re-checks the ids, removes them
/// in one op, and goes back to the admin page with "Removed N members".
pub async fn batch_confirm(
    State(st): State<AppState>,
    who: LoggedIn,
    Path(org): Path<String>,
    Form(f): Form<BatchConfirmForm>,
) -> Response {
    let Some(org) = user(&org) else {
        return org_page_error(
            &OrgError::NotAnOrganisation,
            ("/me", "Back to your account"),
        );
    };
    let back_path = format!("/o/{}/admin/members/batch", org.as_str());
    let back = (back_path.as_str(), "Back to the batch form");
    if csrf::verify(
        &st.csrf,
        &session_of(&who),
        FORM_BATCH,
        &f.csrf,
        st.clock.now(),
    )
    .is_err()
    {
        return form_expired(back);
    }
    if let Some(r) = batch_limited(&st, &org) {
        return r;
    }
    let ids = match orgs::parse_batch_csv(f.ids.as_bytes()) {
        Ok(ids) => ids,
        Err(e) => return org_page_error(&e, back),
    };
    let input = match form_removal(f.reason.as_deref(), f.effective_from.as_deref(), back) {
        Ok(i) => i,
        Err(r) => return *r,
    };
    let ack = notice::form_ack(
        f.notice_ack.as_deref(),
        f.notice_version,
        f.notice_sha256.as_deref(),
    )
    .unwrap_or_else(|| sigillr_account::NoticeAck {
        version: 0,
        sha256: String::new(),
    });
    match orgs::remove_members(&st.account, &who, &org, &ids, input, &ack).await {
        Ok(_) => to(format!("/o/{}/admin?removed={}", org.as_str(), ids.len())),
        Err(e) => org_page_error(&e, back),
    }
}

/// One key of the forge-key page.
pub(crate) struct ForgeKeyLine {
    pub(crate) fingerprint: String,
    pub(crate) algorithm: String,
    pub(crate) active: bool,
    pub(crate) designated: bool,
}

#[derive(Template)]
#[template(path = "org_forge_keys.html")]
struct ForgeKeysPage {
    org: String,
    keys: Vec<ForgeKeyLine>,
    csrf: String,
    notice: Option<NoticeView>,
    permanence_line: &'static str,
    recovery: Option<crate::pages::recover::RecoveryNotice>,
}

/// `GET /o/{org}/admin/forge-keys` (FTR-036): the organisation's SSH signing keys, each with a
/// Designate or Withdraw button behind the permanence notice.
pub async fn forge_keys(
    State(st): State<AppState>,
    who: LoggedIn,
    Path(org): Path<String>,
) -> Response {
    let back = ("/me", "Back to your account");
    let Some(org) = user(&org) else {
        return org_page_error(&OrgError::NotAnOrganisation, back);
    };
    let rows = match orgs::forge_keys(&st.account, &who, &org).await {
        Ok(r) => r,
        Err(e) => return org_page_error(&e, back),
    };
    let shown = notice::needed(&st, &who.user_id)
        .await
        .then(|| NoticeView::current(false));
    page(
        StatusCode::OK,
        &ForgeKeysPage {
            org: org.as_str().to_owned(),
            keys: rows
                .into_iter()
                .map(|r| ForgeKeyLine {
                    fingerprint: r.fingerprint.to_string(),
                    algorithm: r.algorithm,
                    active: r.active,
                    designated: r.designated,
                })
                .collect(),
            csrf: csrf::issue(&st.csrf, &session_of(&who), FORM_MEMBER, st.clock.now()),
            notice: shown,
            permanence_line: notice::line(),
            recovery: crate::pages::recover::notice(&st, &who),
        },
    )
}

/// `POST /o/{org}/admin/forge-keys/{fingerprint}` (`forge=true|false`, FTR-036).
pub async fn forge_key_set(
    State(st): State<AppState>,
    who: LoggedIn,
    Path((org, fingerprint)): Path<(String, String)>,
    Form(f): Form<ForgeKeyForm>,
) -> Response {
    let Some(org) = user(&org) else {
        return org_page_error(
            &OrgError::NotAnOrganisation,
            ("/me", "Back to your account"),
        );
    };
    let back_path = format!("/o/{}/admin/forge-keys", org.as_str());
    let back = (back_path.as_str(), "Back to the forge keys");
    if csrf::verify(
        &st.csrf,
        &session_of(&who),
        FORM_MEMBER,
        &f.csrf,
        st.clock.now(),
    )
    .is_err()
    {
        return form_expired(back);
    }
    let Ok(fp) = fingerprint.trim().parse::<sigillr_model::Fingerprint>() else {
        return org_page_error(&OrgError::NotAForgeKey, back);
    };
    let ack = notice::form_ack(
        f.notice_ack.as_deref(),
        f.notice_version,
        f.notice_sha256.as_deref(),
    )
    .unwrap_or_else(|| sigillr_account::NoticeAck {
        version: 0,
        sha256: String::new(),
    });
    let forge = f.forge.as_deref() == Some("true");
    match orgs::set_forge_key(&st.account, &who, &org, &fp, forge, &ack).await {
        Ok(_) => to(back_path.clone()),
        Err(e) => org_page_error(&e, back),
    }
}

/// The form of `POST /o/{org}/admin/forge-keys/{fingerprint}`.
#[derive(Debug, Deserialize)]
pub struct ForgeKeyForm {
    #[serde(default)]
    csrf: String,
    #[serde(default)]
    forge: Option<String>,
    #[serde(default)]
    notice_ack: Option<String>,
    #[serde(default)]
    notice_version: Option<u32>,
    #[serde(default)]
    notice_sha256: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    /// FTR-034 R-1: the list of one's organisations links each to its leave page; the leave
    /// page carries the permanence notice and posts to the leave route.
    #[test]
    fn leave_page_shows_notice_and_posts() {
        let html = MinePage {
            orgs: vec![MineRow {
                user_id: "acme".to_owned(),
                name: "Acme".to_owned(),
                since: "2026-12-01".to_owned(),
                admin: true,
            }],
            recovery: None,
        }
        .render()
        .unwrap();
        assert!(html.contains("href=\"/me/orgs/acme/leave\""), "{html}");
        assert!(html.contains(">admin</span>"), "{html}");
        assert!(html.contains("2026-12-01 UTC"), "{html}");
        let html = LeavePage {
            org: "acme".to_owned(),
            csrf: "tm".to_owned(),
            notice: NoticeView::current(false),
            permanence_line: notice::line(),
            recovery: None,
        }
        .render()
        .unwrap();
        let form = html
            .find("action=\"/me/orgs/acme/leave\"")
            .expect("the leave form");
        assert!(
            html[form..].contains("method=\"post\"") || html[..form].contains("method=\"post\"")
        );
        assert!(html[form..].contains("name=\"notice_ack\""), "{html}");
        assert!(
            html[form..].contains("name=\"csrf\" value=\"tm\""),
            "{html}"
        );
        assert!(html.contains("data-confirm-leave"), "{html}");
        assert!(html.contains("member-leave"), "{html}");
    }

    fn admin_page(confirm: Option<&str>, notice: bool) -> String {
        AdminPage {
            org: "acme".to_owned(),
            members: vec![
                MemberRow {
                    user_id: "alice".to_owned(),
                    admin: true,
                },
                MemberRow {
                    user_id: "bob".to_owned(),
                    admin: false,
                },
            ],
            pending: vec![SentRow {
                member: "carol".to_owned(),
                expires: "2026-12-15".to_owned(),
            }],
            invite_csrf: "ti".to_owned(),
            member_csrf: "tm".to_owned(),
            confirm_remove: confirm.map(str::to_owned),
            confirm_since: confirm.map(|_| "2026-01-02 03:04:05".to_owned()),
            reasons: REASONS,
            notice: notice.then(|| NoticeView::current(false)),
            permanence_line: notice::line(),
            error: None,
            done: None,
            recovery: None,
            domain: None,
            domain_csrf: "td".to_owned(),
        }
        .render()
        .unwrap()
    }

    /// FEAT-046 R-1: each organisation page renders from fixtures: the accept form carries the
    /// accept line and the permanence partial, a removal has a confirm step, and a code is
    /// shown once and never in the list.
    #[test]
    fn web_org_pages_render() {
        // The admin page: the invite form, the pending invitation, the members and the role.
        let html = admin_page(None, true);
        assert!(html.contains("action=\"/o/acme/admin/invites\""), "{html}");
        assert!(html.contains("carol"));
        assert!(
            html.contains("href=\"/o/acme/admin/members/bob/remove\""),
            "{html}"
        );
        assert!(html.contains("action=\"/o/acme/admin/members/alice/role\""));
        assert!(
            html.contains("name=\"notice_ack\""),
            "the role forms publish"
        );
        // Without the confirm step no form removes anybody.
        assert!(!html.contains("action=\"/o/acme/admin/members/bob/remove\""));
        // The confirm step: a form posting the removal, behind the notice.
        let html = admin_page(Some("bob"), true);
        let form = html
            .find("action=\"/o/acme/admin/members/bob/remove\"")
            .expect("the removal form");
        assert!(html[form..].contains("name=\"notice_ack\""), "{html}");
        assert!(html.contains("data-confirm-remove"), "{html}");

        // The invitations page: the accept line above the notice, and decline.
        let html = InvitesPage {
            invites: vec![InviteRow {
                id: "0b7f".to_owned(),
                org: "acme".to_owned(),
                org_name: "Acme".to_owned(),
                expires: "2026-12-15".to_owned(),
            }],
            administered: vec!["acme".to_owned()],
            csrf: "t".to_owned(),
            accept_line: ACCEPT_LINE,
            notice: Some(NoticeView::current(false)),
            permanence_line: notice::line(),
            recovery: None,
        }
        .render()
        .unwrap();
        let accept = html
            .find("action=\"/me/invites/0b7f/accept\"")
            .expect("accept form");
        let line = html
            .find("Accepting publishes your user_id")
            .expect("accept line");
        let ack = html.find("name=\"notice_ack\"").expect("notice");
        assert!(accept < line && line < ack, "{html}");
        assert!(html.contains("action=\"/me/invites/0b7f/decline\""));
        assert!(
            html.contains("href=\"/o/acme/admin\""),
            "administered: {html}"
        );

        // The codes page: a new code once, the list never shows one.
        let code = "AB1C-0DEF-GH23-4567";
        let list = vec![CodeRow {
            created: "2026-12-01".to_owned(),
            expires: "2026-12-15".to_owned(),
            used_by: Some("acme".to_owned()),
        }];
        let html = CodesPage {
            codes: list,
            csrf: "t".to_owned(),
            issued: Some(code.to_owned()),
            issued_expires: "2026-12-15".to_owned(),
            error: None,
            recovery: None,
        }
        .render()
        .unwrap();
        assert_eq!(
            html.matches(code).count(),
            2,
            "shown once, and in its copy button: {html}"
        );
        assert!(html.contains("data-copy"));
        assert!(html.contains("acme"));
        let html = CodesPage {
            codes: vec![CodeRow {
                created: "2026-12-01".to_owned(),
                expires: "2026-12-15".to_owned(),
                used_by: None,
            }],
            csrf: "t".to_owned(),
            issued: None,
            issued_expires: String::new(),
            error: None,
            recovery: None,
        }
        .render()
        .unwrap();
        assert!(!html.contains(code));
        assert!(html.contains("action=\"/me/org-codes\""));
    }
}
