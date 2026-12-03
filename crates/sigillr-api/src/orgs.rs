//! The public organisation reads (FEAT-046): an organisation's members, page by page, and the
//! organisations an identity is a member of. They are not lookups: a mirror answers
//! `409 not_served_by_a_mirror` to them. The membership spans of one identity in one
//! organisation (FTR-036) are a lookup: a mirror answers them too.

#![allow(
    clippy::result_large_err,
    reason = "Problem is the error the Design names; an error answer is rare and leaves at once"
)]

use axum::extract::{Path, Query, State};
use serde::Deserialize;
use sigillr_model::{IdentityStatus, Kind, UserId};
use time::OffsetDateTime;
use utoipa::IntoParams;

use crate::ApiState;
use crate::answer::{
    FormerMember, FormerMembersPage, Member, MembersPage, Membership, MembershipSpansAnswer,
    Memberships, Problem,
};
use crate::cache::max_age;
use crate::fresh::{fresh, index_problem};
use crate::lookup::Answer;

/// Members a page holds when `limit` is not given.
pub const DEFAULT_LIMIT: u32 = 50;
/// The most members a page holds; a larger `limit` is clamped to it.
pub const MAX_LIMIT: u32 = 100;

/// The query of `GET /v1/orgs/{org}/members`.
#[derive(Debug, Default, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct MembersQuery {
    /// The `next` of the previous page.
    pub after: Option<String>,
    /// Members per page: 1 or more, default 50, above 100 read as 100.
    pub limit: Option<String>,
}

/// `limit` as a page size: absent is [`DEFAULT_LIMIT`]; not a whole number or 0 is
/// `bad_limit`; above [`MAX_LIMIT`] it is clamped.
pub fn page_limit(limit: Option<&str>) -> Result<u32, Problem> {
    match limit.map(str::trim) {
        None | Some("") => Ok(DEFAULT_LIMIT),
        Some(t) => match t.parse::<u64>() {
            Ok(0) | Err(_) => Err(Problem::bad_limit()),
            Ok(n) => Ok(u32::try_from(n.min(u64::from(MAX_LIMIT))).unwrap_or(MAX_LIMIT)),
        },
    }
}

fn user_id(id: &str) -> Result<UserId, Problem> {
    UserId::from_registry(&id.to_lowercase()).map_err(|_| Problem::invalid_user_id())
}

/// One page of the members of `org`: the answer and its cache lifetime. REST and gRPC share it.
pub async fn members(
    s: &ApiState,
    org: &str,
    after: Option<&str>,
    limit: Option<&str>,
) -> Result<(MembersPage, u32), Problem> {
    let Some(index) = s.source.index() else {
        return Err(Problem::not_served_by_a_mirror());
    };
    let org = user_id(org)?;
    let limit = page_limit(limit)?;
    let after = match after.map(str::trim).filter(|a| !a.is_empty()) {
        None => None,
        Some(a) => Some(UserId::from_registry(a).map_err(|_| Problem::bad_cursor())?),
    };
    fresh(s).await?;
    let (found, _) = index.identity(&org).await.map_err(|e| index_problem(&e))?;
    let is_org = found.is_some_and(|a| {
        a.identity.record.kind == Kind::Organisation
            && a.identity.record.status == IdentityStatus::Active
    });
    if !is_org {
        return Err(Problem::not_an_organisation());
    }
    let page = index
        .members_of(&org, after.as_ref(), limit)
        .await
        .map_err(|e| index_problem(&e))?;
    let n = max_age(s.cache_max_age, OffsetDateTime::now_utc(), &[]);
    Ok((
        MembersPage {
            members: page.members.iter().map(Member::from).collect(),
            next: page.next.map(|u| u.as_str().to_owned()),
            registry_commit: page.commit.to_string(),
        },
        n,
    ))
}

/// One page of the former members of `org` (FTR-034): the answer and its cache lifetime. REST
/// and gRPC share it, and the public page reads the index the same way.
pub async fn former_members(
    s: &ApiState,
    org: &str,
    after: Option<&str>,
    limit: Option<&str>,
) -> Result<(FormerMembersPage, u32), Problem> {
    let Some(index) = s.source.index() else {
        return Err(Problem::not_served_by_a_mirror());
    };
    let org = user_id(org)?;
    let limit = page_limit(limit)?;
    let after = match after.map(str::trim).filter(|a| !a.is_empty()) {
        None => None,
        Some(a) => Some(sigillr_index::FormerCursor::parse(a).ok_or_else(Problem::bad_cursor)?),
    };
    fresh(s).await?;
    let (found, _) = index.identity(&org).await.map_err(|e| index_problem(&e))?;
    let is_org = found.is_some_and(|a| {
        a.identity.record.kind == Kind::Organisation
            && a.identity.record.status == IdentityStatus::Active
    });
    if !is_org {
        return Err(Problem::not_an_organisation());
    }
    let page = index
        .former_members(&org, after.as_ref(), limit)
        .await
        .map_err(|e| index_problem(&e))?;
    let n = max_age(s.cache_max_age, OffsetDateTime::now_utc(), &[]);
    Ok((
        FormerMembersPage {
            former_members: page.former.iter().map(FormerMember::from).collect(),
            next: page.next,
            registry_commit: page.commit.to_string(),
        },
        n,
    ))
}

/// The membership spans of `member` in `org` (FTR-036): the answer and its cache lifetime. REST
/// and gRPC share it; the index and a mirror answer it alike. An organisation with a record (any
/// status) answers, with its status; a parked or unknown one is `not_an_organisation`.
pub async fn membership_spans(
    s: &ApiState,
    org: &str,
    member: &str,
) -> Result<(MembershipSpansAnswer, u32), Problem> {
    let org = user_id(org)?;
    let member = user_id(member)?;
    fresh(s).await?;
    let Some(spans) = s.source.membership_spans(&org, &member).await? else {
        return Err(Problem::not_an_organisation());
    };
    let now = OffsetDateTime::now_utc();
    let (mirror, n) = crate::lookup::mirror_block(s, max_age(s.cache_max_age, now, &[]));
    let inst = crate::lookup::instance(s, spans.commit)?;
    let mut answer = MembershipSpansAnswer::from_spans(&spans, now, n, &inst);
    answer.mirror = mirror;
    Ok((answer, n))
}

/// The organisations `id` is a member of: the answer and its cache lifetime. REST and gRPC
/// share it.
pub async fn memberships(s: &ApiState, id: &str) -> Result<(Memberships, u32), Problem> {
    if s.source.index().is_none() {
        return Err(Problem::not_served_by_a_mirror());
    }
    let id = user_id(id)?;
    fresh(s).await?;
    let (refs, commit) = s.source.memberships_of(&id).await?;
    let n = max_age(s.cache_max_age, OffsetDateTime::now_utc(), &[]);
    Ok((
        Memberships {
            memberships: refs.iter().map(Membership::from).collect(),
            registry_commit: commit.to_string(),
        },
        n,
    ))
}

/// List an organisation's members.
///
/// The members of an active organisation, by user_id, a page at a time, each with when it was
/// listed and whether it holds the admin role.
#[utoipa::path(
    get,
    path = "/v1/orgs/{org}/members",
    tag = "lookup",
    operation_id = "list_members",
    params(
        ("org" = String, Path, description = "The organisation's user_id, folded to lower case"),
        MembersQuery
    ),
    responses(
        (status = 200, description = "One page of members", body = MembersPage,
         headers(
             ("Cache-Control" = String, description = "`public, max-age=<cache_max_age>`"),
             ("Sigillr-Registry-Commit" = String, description = "The registry commit read at")
         )),
        (status = 400, description = "`invalid_user_id`, `bad_limit` or `bad_cursor`", body = Problem,
         content_type = "application/problem+json"),
        (status = 404, description = "`not_an_organisation`", body = Problem,
         content_type = "application/problem+json"),
        (status = 409, description = "`not_served_by_a_mirror`", body = Problem,
         content_type = "application/problem+json"),
        (status = 503, description = "`index_behind`, `index_unavailable` or `registry_not_verified`", body = Problem,
         content_type = "application/problem+json",
         headers(
             ("Cache-Control" = String, description = "`no-store`"),
             ("Retry-After" = u32, description = "1 for `index_behind`, 5 for `index_unavailable`, 60 for `registry_not_verified`")
         ))
    )
)]
pub(crate) async fn list_members(
    State(s): State<ApiState>,
    Path(org): Path<String>,
    Query(q): Query<MembersQuery>,
) -> Result<Answer<MembersPage>, Problem> {
    let (body, n) = members(&s, &org, q.after.as_deref(), q.limit.as_deref()).await?;
    Ok(Answer::new(body.registry_commit.clone(), n, body))
}

/// List the organisations an identity is a member of.
///
/// The active organisations whose member list names the identity, by organisation user_id.
#[utoipa::path(
    get,
    path = "/v1/identities/{user_id}/memberships",
    tag = "lookup",
    operation_id = "get_memberships",
    params(
        ("user_id" = String, Path, description = "The user_id, folded to lower case")
    ),
    responses(
        (status = 200, description = "The identity's memberships", body = Memberships,
         headers(
             ("Cache-Control" = String, description = "`public, max-age=<cache_max_age>`"),
             ("Sigillr-Registry-Commit" = String, description = "The registry commit read at")
         )),
        (status = 400, description = "`invalid_user_id`", body = Problem,
         content_type = "application/problem+json"),
        (status = 409, description = "`not_served_by_a_mirror`", body = Problem,
         content_type = "application/problem+json"),
        (status = 503, description = "`index_behind`, `index_unavailable` or `registry_not_verified`", body = Problem,
         content_type = "application/problem+json",
         headers(
             ("Cache-Control" = String, description = "`no-store`"),
             ("Retry-After" = u32, description = "1 for `index_behind`, 5 for `index_unavailable`, 60 for `registry_not_verified`")
         ))
    )
)]
pub(crate) async fn get_memberships(
    State(s): State<ApiState>,
    Path(id): Path<String>,
) -> Result<Answer<Memberships>, Problem> {
    let (body, n) = memberships(&s, &id).await?;
    Ok(Answer::new(body.registry_commit.clone(), n, body))
}

/// List an organisation's former members.
///
/// The memberships of an active organisation that ended, newest end first, a page at a time:
/// each with the member's user_id, when it began, when it ended and how (`left`, `removed` by
/// an admin, or `ended` when the member's own identity ended). No other field is held.
#[utoipa::path(
    get,
    path = "/v1/orgs/{org}/former-members",
    tag = "lookup",
    operation_id = "list_former_members",
    params(
        ("org" = String, Path, description = "The organisation's user_id, folded to lower case"),
        MembersQuery
    ),
    responses(
        (status = 200, description = "One page of former members", body = FormerMembersPage,
         headers(
             ("Cache-Control" = String, description = "`public, max-age=<cache_max_age>`"),
             ("Sigillr-Registry-Commit" = String, description = "The registry commit read at")
         )),
        (status = 400, description = "`invalid_user_id`, `bad_limit` or `bad_cursor`", body = Problem,
         content_type = "application/problem+json"),
        (status = 404, description = "`not_an_organisation`", body = Problem,
         content_type = "application/problem+json"),
        (status = 409, description = "`not_served_by_a_mirror`", body = Problem,
         content_type = "application/problem+json"),
        (status = 503, description = "`index_behind`, `index_unavailable` or `registry_not_verified`", body = Problem,
         content_type = "application/problem+json",
         headers(
             ("Cache-Control" = String, description = "`no-store`"),
             ("Retry-After" = u32, description = "1 for `index_behind`, 5 for `index_unavailable`, 60 for `registry_not_verified`")
         ))
    )
)]
pub(crate) async fn list_former_members(
    State(s): State<ApiState>,
    Path(org): Path<String>,
    Query(q): Query<MembersQuery>,
) -> Result<Answer<FormerMembersPage>, Problem> {
    let (body, n) = former_members(&s, &org, q.after.as_deref(), q.limit.as_deref()).await?;
    Ok(Answer::new(body.registry_commit.clone(), n, body))
}

/// One identity's membership of one organisation over time.
///
/// The current membership, if any, and every ended membership (newest end first, at most
/// 1,000) with when it began, when it ended, how and why it ended, and until when the
/// organisation vouched for the member (earlier than the end only for a removal for cause). A
/// verifier judges from it whether the identity was a member at a trusted time. Times are UTC.
/// Served by a mirror too.
#[utoipa::path(
    get,
    path = "/v1/orgs/{org}/members/{user_id}/spans",
    tag = "orgs",
    operation_id = "membership_spans",
    params(
        ("org" = String, Path, description = "The organisation's user_id, folded to lower case"),
        ("user_id" = String, Path, description = "The identity's user_id, folded to lower case")
    ),
    responses(
        (status = 200, description = "The membership spans", body = MembershipSpansAnswer,
         headers(
             ("Cache-Control" = String, description = "`public, max-age=<cache_max_age>`"),
             ("Sigillr-Registry-Commit" = String, description = "The registry commit read at")
         )),
        (status = 400, description = "`invalid_user_id`", body = Problem,
         content_type = "application/problem+json"),
        (status = 404, description = "`not_an_organisation`", body = Problem,
         content_type = "application/problem+json"),
        (status = 503, description = "`index_behind`, `index_unavailable` or `registry_not_verified`", body = Problem,
         content_type = "application/problem+json",
         headers(
             ("Cache-Control" = String, description = "`no-store`"),
             ("Retry-After" = u32, description = "1 for `index_behind`, 5 for `index_unavailable`, 60 for `registry_not_verified`")
         ))
    )
)]
pub(crate) async fn get_membership_spans(
    State(s): State<ApiState>,
    Path((org, member)): Path<(String, String)>,
) -> Result<Answer<MembershipSpansAnswer>, Problem> {
    let (body, n) = membership_spans(&s, &org, &member).await?;
    Ok(Answer::new(body.registry_commit.clone(), n, body))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn limit_defaults_clamps_and_refuses() {
        assert_eq!(page_limit(None).ok(), Some(DEFAULT_LIMIT));
        assert_eq!(page_limit(Some("7")).ok(), Some(7));
        assert_eq!(page_limit(Some("100")).ok(), Some(100));
        assert_eq!(page_limit(Some("5000")).ok(), Some(MAX_LIMIT));
        for bad in ["0", "-1", "a", "1.5"] {
            assert_eq!(
                page_limit(Some(bad)).map_err(|p| p.code),
                Err("bad_limit".to_owned()),
                "{bad}"
            );
        }
    }
}
