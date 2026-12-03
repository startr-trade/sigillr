//! `GET /o/{org}?after=`: an organisation's public page (FEAT-046): its name, its user_id, a
//! link to its lookup page and its members, 50 a page, each linking to their own lookup page.
//! It answers through the lookup API's own reads, so it shows what `GET /v1/orgs/{org}/members`
//! says and carries that answer's cache lifetime and registry commit.

use askama::Template;
use axum::extract::rejection::{PathRejection, QueryRejection};
use axum::extract::{Path, Query, State};
use axum::response::Response;
use serde::Deserialize;
use sigillr_api::answer::{MembersPage, Problem};
use sigillr_api::lookup_identity;
use sigillr_api::orgs::members;

use super::view::{commit_prefix, day};
use super::{Nav, PublicState, found, lookup_target, problem, refused};

/// One member row.
pub(crate) struct MemberLine {
    pub(crate) user_id: String,
    /// The member's lookup page.
    pub(crate) href: String,
    pub(crate) admin: bool,
    pub(crate) since: String,
}

#[derive(Template)]
#[template(path = "public/org.html")]
pub(crate) struct OrgPage {
    pub(crate) nav: Nav,
    pub(crate) org: String,
    pub(crate) name: String,
    /// The organisation's own lookup page.
    pub(crate) org_page: String,
    pub(crate) members: Vec<MemberLine>,
    /// The next page, when this one is full.
    pub(crate) next: Option<String>,
    pub(crate) first_page: bool,
    pub(crate) commit: String,
    pub(crate) json: String,
}

/// The page's query.
#[derive(Debug, Default, Deserialize)]
pub(crate) struct OrgQuery {
    #[serde(default)]
    after: Option<String>,
}

impl OrgPage {
    /// The page for `org` named `name` from one page of `MembersPage`.
    pub(crate) fn of(
        nav: Nav,
        org: &str,
        name: String,
        page: &MembersPage,
        first: bool,
    ) -> OrgPage {
        OrgPage {
            nav,
            org: org.to_owned(),
            name,
            org_page: lookup_target(org),
            members: page
                .members
                .iter()
                .map(|m| MemberLine {
                    href: lookup_target(&m.user_id),
                    user_id: m.user_id.clone(),
                    admin: m.admin,
                    since: day(m.since),
                })
                .collect(),
            next: page.next.as_ref().map(|n| format!("/o/{org}?after={n}")),
            first_page: first,
            commit: commit_prefix(&page.registry_commit),
            json: format!("/v1/orgs/{org}/members"),
        }
    }
}

/// `GET /o/{org}`.
pub(crate) async fn org(
    State(s): State<PublicState>,
    org: Result<Path<String>, PathRejection>,
    q: Result<Query<OrgQuery>, QueryRejection>,
) -> Response {
    let Ok(Path(org)) = org else {
        return refused(&s, false, Problem::invalid_user_id().detail);
    };
    let after = q.ok().and_then(|Query(q)| q.after);
    let org = org.to_lowercase();
    let (page, n) = match members(&s.api, &org, after.as_deref(), None).await {
        Ok(p) => p,
        Err(p) => return problem(&s, false, &org, p),
    };
    let name = match lookup_identity(&s.api, &org).await {
        Ok((a, _)) => a.identity.pseudonym.unwrap_or_else(|| org.clone()),
        Err(p) => return problem(&s, false, &org, p),
    };
    let commit = page.registry_commit.clone();
    let p = OrgPage::of(Nav::of(&s), &org, name, &page, after.is_none());
    found(&p, n, &commit)
}

#[cfg(test)]
mod tests {
    use sigillr_api::answer::{
        Identity, IdentityKind, IdentityStatus, Member, Membership, Proofing,
    };
    use time::macros::datetime;

    use super::super::view::{IdentityFacts, KeyCard, MembershipBadge, ReadAt};
    use super::super::{GUIDE_URL, IdentityPage};
    use super::*;

    fn nav() -> Nav {
        Nav {
            cert: "https://cert.sigillr.test".to_owned(),
            guide: GUIDE_URL,
        }
    }

    /// FEAT-046 R-2: the organisation page lists its members with the admin mark, links each to
    /// its lookup page, pages on with Next, and carries the report link; an identity page shows
    /// the organisations it is a member of.
    #[test]
    fn web_org_public_page_renders() {
        let page = MembersPage {
            members: vec![
                Member {
                    user_id: "alice".to_owned(),
                    since: datetime!(2026-12-01 10:00 UTC),
                    admin: true,
                },
                Member {
                    user_id: "bob".to_owned(),
                    since: datetime!(2026-12-02 10:00 UTC),
                    admin: false,
                },
            ],
            next: Some("bob".to_owned()),
            registry_commit: "0123456789abcdef".to_owned(),
        };
        let html = OrgPage::of(nav(), "acme", "Acme".to_owned(), &page, true)
            .render()
            .unwrap();
        assert_eq!(html.matches("data-member>").count(), 2, "{html}");
        assert!(html.contains(r#"href="/id/alice">alice</a>"#), "{html}");
        assert!(html.contains(r#"href="/id/bob">bob</a>"#), "{html}");
        assert_eq!(html.matches(">admin</span>").count(), 1, "{html}");
        assert!(html.contains("2026-12-01"));
        assert!(
            html.contains(r#"href="/o/acme?after=bob" rel="next""#),
            "{html}"
        );
        assert!(
            html.contains(r#"href="/id/acme">Its identity and keys"#),
            "{html}"
        );
        assert!(
            html.contains(
                r#"href="https://cert.sigillr.test/report?target=acme">Report impersonation"#
            ),
            "{html}"
        );
        assert!(html.contains("0123456789ab"));
        // The last page: no Next.
        let last = MembersPage { next: None, ..page };
        let html = OrgPage::of(nav(), "acme", "Acme".to_owned(), &last, false)
            .render()
            .unwrap();
        assert!(!html.contains("rel=\"next\""));

        // The badges on a member's identity page, and the Members link on an organisation's.
        let facts = |kind| {
            IdentityFacts::from_identity(&Identity {
                user_id: "alice".to_owned(),
                kind,
                pseudonym: None,
                proofing: Proofing::SelfAsserted,
                status: IdentityStatus::Active,
                pending_recovery: None,
                pending_disable: None,
                profile_state: sigillr_api::answer::IdentityProfileState::from_retired_at(None),
                parked_since: None,
                proof: None,
            })
        };
        let read = || ReadAt {
            commit: "0123456789ab".to_owned(),
            checked_at: "2026-12-01 00:00 UTC".to_owned(),
            max_age: 60,
            json: "/v1/identities/alice".to_owned(),
        };
        let badge = MembershipBadge::from_membership(&Membership {
            org_user_id: "acme".to_owned(),
            org_pseudonym: "Acme".to_owned(),
            since: datetime!(2026-12-01 10:00 UTC),
            admin: true,
        });
        let html = IdentityPage {
            nav: nav(),
            identity: facts(IdentityKind::Person),
            keys: Vec::<KeyCard>::new(),
            read: read(),
            memberships: vec![badge],
        }
        .render()
        .unwrap();
        assert!(html.contains("Member of"), "{html}");
        assert!(html.contains(r#"href="/o/acme">Acme</a>"#), "{html}");
        assert!(html.contains(">admin</span>"));
        assert!(!html.contains("data-members-link"));
        let html = IdentityPage {
            nav: nav(),
            identity: facts(IdentityKind::Organisation),
            keys: Vec::new(),
            read: read(),
            memberships: vec![],
        }
        .render()
        .unwrap();
        assert!(
            html.contains(r#"href="/o/alice" data-members-link>Members"#),
            "{html}"
        );
        assert!(!html.contains("Member of"));
    }
}
