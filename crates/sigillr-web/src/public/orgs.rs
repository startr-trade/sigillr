//! `GET /o/{org}?after=`: an organisation's public page (FEAT-046): its name, its user_id, a
//! link to its lookup page and its members, 50 a page, each linking to their own lookup page.
//! It answers through the lookup API's own reads, so it shows what `GET /v1/orgs/{org}/members`
//! says and carries that answer's cache lifetime and registry commit.

use askama::Template;
use axum::extract::rejection::{PathRejection, QueryRejection};
use axum::extract::{Path, Query, State};
use axum::response::Response;
use serde::Deserialize;
use sigillr_api::answer::{FormerMembersPage, MembersPage, Problem};
use sigillr_api::lookup_identity;
use sigillr_api::orgs::{former_members, members};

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

/// One former member row (FTR-034).
pub(crate) struct FormerLine {
    pub(crate) user_id: String,
    pub(crate) href: String,
    pub(crate) from: String,
    pub(crate) to: String,
    /// "left", "removed by an admin" or "identity ended".
    pub(crate) how: &'static str,
}

/// The words a page shows for how a membership ended.
pub(crate) fn how_text(how: &str) -> &'static str {
    match how {
        "left" => "left",
        "removed" => "removed by an admin",
        _ => "identity ended",
    }
}

/// The page size of the Former members section of `/o/{org}`.
pub(crate) const FORMER_SECTION_PAGE: u32 = 20;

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
    /// One page of former members (FTR-034).
    pub(crate) former: Vec<FormerLine>,
    /// The next page of former members, keeping the member list's page.
    pub(crate) former_next: Option<String>,
    pub(crate) former_json: String,
}

/// The page's query.
#[derive(Debug, Default, Deserialize)]
pub(crate) struct OrgQuery {
    #[serde(default)]
    after: Option<String>,
    #[serde(default)]
    former_after: Option<String>,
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
            former: Vec::new(),
            former_next: None,
            former_json: format!("/v1/orgs/{org}/former-members"),
        }
    }

    /// The page with its Former members section from `fp`; `after` is the member list's cursor,
    /// kept on the section's Next link.
    pub(crate) fn with_former(mut self, fp: &FormerMembersPage, after: Option<&str>) -> OrgPage {
        let org = self.org.clone();
        self.former = fp
            .former_members
            .iter()
            .map(|f| FormerLine {
                href: lookup_target(&f.user_id),
                user_id: f.user_id.clone(),
                from: day(f.from),
                to: day(f.to),
                how: how_text(&f.how),
            })
            .collect();
        self.former_next = fp.next.as_ref().map(|n| match after {
            Some(a) => format!("/o/{org}?after={a}&former_after={n}"),
            None => format!("/o/{org}?former_after={n}"),
        });
        self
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
    let q = q.map(|Query(q)| q).unwrap_or_default();
    let (after, former_after) = (q.after, q.former_after);
    let org = org.to_lowercase();
    let (page, n) = match members(&s.api, &org, after.as_deref(), None).await {
        Ok(p) => p,
        Err(p) => return problem(&s, false, &org, p),
    };
    let section = FORMER_SECTION_PAGE.to_string();
    let (former, _) =
        match former_members(&s.api, &org, former_after.as_deref(), Some(&section)).await {
            Ok(p) => p,
            Err(p) => return problem(&s, false, &org, p),
        };
    let name = match lookup_identity(&s.api, &org).await {
        Ok((a, _)) => a.identity.pseudonym.unwrap_or_else(|| org.clone()),
        Err(p) => return problem(&s, false, &org, p),
    };
    let commit = page.registry_commit.clone();
    let p = OrgPage::of(Nav::of(&s), &org, name, &page, after.is_none())
        .with_former(&former, after.as_deref());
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

    /// FTR-034 R-5: the Former members section shows the table, its own Next (keeping the
    /// member list's page) and the JSON link; with none, one line.
    #[test]
    fn former_members_page_renders_and_links() {
        let members = MembersPage {
            members: vec![],
            next: None,
            registry_commit: "0123456789abcdef".to_owned(),
        };
        let former = FormerMembersPage {
            former_members: vec![
                sigillr_api::answer::FormerMember {
                    user_id: "bob".to_owned(),
                    from: datetime!(2026-01-02 10:00 UTC),
                    to: datetime!(2026-03-04 10:00 UTC),
                    how: "removed".to_owned(),
                },
                sigillr_api::answer::FormerMember {
                    user_id: "carol".to_owned(),
                    from: datetime!(2026-01-03 10:00 UTC),
                    to: datetime!(2026-03-01 10:00 UTC),
                    how: "ended".to_owned(),
                },
                sigillr_api::answer::FormerMember {
                    user_id: "alice".to_owned(),
                    from: datetime!(2026-01-01 10:00 UTC),
                    to: datetime!(2026-02-01 10:00 UTC),
                    how: "left".to_owned(),
                },
            ],
            next: Some("123:alice:4".to_owned()),
            registry_commit: "0123456789abcdef".to_owned(),
        };
        let html = OrgPage::of(nav(), "acme", "Acme".to_owned(), &members, true)
            .with_former(&former, Some("zed"))
            .render()
            .unwrap();
        assert_eq!(html.matches("data-former>").count(), 3, "{html}");
        assert!(html.contains(r#"href="/id/bob">bob</a>"#), "{html}");
        assert!(html.contains("removed by an admin"), "{html}");
        assert!(html.contains("identity ended"), "{html}");
        assert!(html.contains(">left<"), "{html}");
        assert!(html.contains("2026-03-04"), "{html}");
        assert!(
            html.contains(r#"href="/o/acme?after=zed&amp;former_after=123:alice:4""#)
                || html.contains(r#"href="/o/acme?after=zed&former_after=123:alice:4""#),
            "{html}"
        );
        assert!(
            html.contains(r#"href="/v1/orgs/acme/former-members""#),
            "{html}"
        );
        let none = FormerMembersPage {
            former_members: vec![],
            next: None,
            registry_commit: "0123456789abcdef".to_owned(),
        };
        let html = OrgPage::of(nav(), "acme", "Acme".to_owned(), &members, true)
            .with_former(&none, None)
            .render()
            .unwrap();
        assert!(html.contains("No former members."), "{html}");
        assert!(!html.contains("data-former-next"), "{html}");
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
