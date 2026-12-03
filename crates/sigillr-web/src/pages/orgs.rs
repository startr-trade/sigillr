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
    notice: Option<NoticeView>,
    permanence_line: &'static str,
    error: Option<String>,
    recovery: Option<crate::pages::recover::RecoveryNotice>,
    /// The verified domain (FTR-030); `None` when no proof is open.
    domain: Option<DomainSection>,
    domain_csrf: String,
}

/// One invitation the person received.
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

/// A form that may publish: the token and the notice acknowledgement.
#[derive(Debug, Deserialize)]
pub struct PublishForm {
    #[serde(default)]
    csrf: String,
    #[serde(default)]
    admin: Option<String>,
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

/// The page answering a refused or failed organisation action.
fn org_page_error(e: &OrgError, back: (&str, &str)) -> Response {
    let (status, title, reason) = match e {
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
) -> Response {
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
            notice: shown,
            permanence_line: notice::line(),
            error,
            recovery: crate::pages::recover::notice(st, who),
            domain,
            domain_csrf: csrf::issue(&st.csrf, &session, FORM_DOMAIN, now),
        },
    )
}

/// `GET /o/{org}/admin`.
pub async fn admin(State(st): State<AppState>, who: LoggedIn, Path(org): Path<String>) -> Response {
    let Some(org) = user(&org) else {
        return org_page_error(
            &OrgError::NotAnOrganisation,
            ("/me", "Back to your account"),
        );
    };
    admin_page(&st, &who, &org, None, None).await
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
    admin_page(&st, &who, &org, Some(member.as_str().to_owned()), None).await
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
    let ack = notice::form_ack(
        f.notice_ack.as_deref(),
        f.notice_version,
        f.notice_sha256.as_deref(),
    )
    .unwrap_or_else(|| sigillr_account::NoticeAck {
        version: 0,
        sha256: String::new(),
    });
    match orgs::remove_member(&st.account, &who, &org, &member, &ack).await {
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
            Some(why) => admin_page(st, who, org, None, Some(why)).await,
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

#[cfg(test)]
mod tests {
    use super::*;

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
            notice: notice.then(|| NoticeView::current(false)),
            permanence_line: notice::line(),
            error: None,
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
