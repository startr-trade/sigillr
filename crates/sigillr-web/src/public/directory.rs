//! The directory's pages (FEAT-047): `/directory` (a search box and the most used tags),
//! `/tags/{tag}` (the active identities carrying a tag) and `/search?q=` (the active identities
//! whose pseudonym matches). They answer through the directory API's own reads, so a page shows
//! what its JSON answer says and carries that answer's cache lifetime and registry commit. They
//! sit behind the directory's rate limit; the icons they show do not.

use askama::Template;
use axum::extract::rejection::{PathRejection, QueryRejection};
use axum::extract::{Path, Query, State};
use axum::response::Response;
use http::{HeaderValue, StatusCode, header};
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};
use serde::Deserialize;
use sigillr_api::answer::{IdentityKind, Problem, Proofing};
use sigillr_api::directory::{EntryPage, TagCounts, by_tag, search, tags};

use super::view::commit_prefix;
use super::{Nav, PublicState, found, lookup_target, problem};
use crate::pages::page;

/// How many tags `/directory` shows.
const TAGS_SHOWN: &str = "50";

/// One path segment or query value: everything but letters, digits, `-`, `.`, `_` and `~` is
/// percent-encoded, so a tag such as `c#` or `geo:in` is never read as a fragment or a scheme.
const COMPONENT: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'.')
    .remove(b'_')
    .remove(b'~');

fn enc(s: &str) -> String {
    utf8_percent_encode(s, COMPONENT).to_string()
}

/// The page of a tag.
pub(crate) fn tag_href(tag: &str) -> String {
    format!("/tags/{}", enc(tag))
}

/// A tag and its count, linking to its page.
pub(crate) struct TagLink {
    pub(crate) tag: String,
    pub(crate) count: u64,
    pub(crate) href: String,
}

/// A tag of a row, linking to its page.
pub(crate) struct RowTag {
    pub(crate) tag: String,
    pub(crate) href: String,
}

/// One identity of a list.
pub(crate) struct IdentityRow {
    pub(crate) user_id: String,
    /// The pseudonym, or the user_id when there is none.
    pub(crate) name: String,
    /// Whether `name` is a pseudonym (the user_id is then shown beside it).
    pub(crate) named: bool,
    /// The identity's lookup page.
    pub(crate) href: String,
    pub(crate) icon: String,
    pub(crate) kind: &'static str,
    pub(crate) tags: Vec<RowTag>,
    pub(crate) proofing: &'static str,
}

#[derive(Template)]
#[template(path = "public/directory.html")]
pub(crate) struct DirectoryPage {
    pub(crate) nav: Nav,
    pub(crate) tags: Vec<TagLink>,
    pub(crate) commit: String,
}

#[derive(Template)]
#[template(path = "public/identity_list.html")]
pub(crate) struct IdentityListPage {
    pub(crate) nav: Nav,
    pub(crate) title: String,
    /// The search text, on the search page.
    pub(crate) search: Option<String>,
    /// A refusal's message (the page then answers 400).
    pub(crate) error: Option<String>,
    pub(crate) rows: Vec<IdentityRow>,
    /// The next page, when this one is full.
    pub(crate) next: Option<String>,
    pub(crate) commit: String,
    pub(crate) json: String,
}

impl DirectoryPage {
    pub(crate) fn of(nav: Nav, t: &TagCounts) -> DirectoryPage {
        DirectoryPage {
            nav,
            tags: t
                .tags
                .iter()
                .map(|c| TagLink {
                    tag: c.tag.clone(),
                    count: c.count,
                    href: tag_href(&c.tag),
                })
                .collect(),
            commit: commit_prefix(&t.registry_commit),
        }
    }
}

fn kind_word(k: IdentityKind) -> &'static str {
    match k {
        IdentityKind::Person => "Person",
        IdentityKind::Organisation => "Organisation",
    }
}

fn proofing_word(p: Proofing) -> &'static str {
    match p {
        Proofing::SelfAsserted => "Self-asserted",
        Proofing::Verified => "Verified",
    }
}

impl IdentityListPage {
    /// The list page titled `title` from `page`; `next_base` is the page's own path and query
    /// before `after=`.
    pub(crate) fn of(
        nav: Nav,
        title: String,
        search: Option<String>,
        page: &EntryPage,
        next_base: &str,
        json: String,
    ) -> IdentityListPage {
        IdentityListPage {
            nav,
            title,
            search,
            error: None,
            rows: page
                .items
                .iter()
                .map(|e| IdentityRow {
                    href: lookup_target(&e.user_id),
                    name: e.pseudonym.clone().unwrap_or_else(|| e.user_id.clone()),
                    named: e.pseudonym.is_some(),
                    user_id: e.user_id.clone(),
                    icon: e.icon.clone(),
                    kind: kind_word(e.kind),
                    tags: e
                        .tags
                        .iter()
                        .map(|t| RowTag {
                            tag: t.clone(),
                            href: tag_href(&sigillr_index::directory::fold::fold_tag(t)),
                        })
                        .collect(),
                    proofing: proofing_word(e.proofing),
                })
                .collect(),
            next: page
                .next
                .as_ref()
                .map(|n| format!("{next_base}after={}", enc(n))),
            commit: commit_prefix(&page.registry_commit),
            json,
        }
    }

    /// The list page showing a refusal.
    pub(crate) fn refused(
        nav: Nav,
        title: String,
        search: Option<String>,
        detail: String,
    ) -> IdentityListPage {
        IdentityListPage {
            nav,
            title,
            search,
            error: Some(detail),
            rows: Vec::new(),
            next: None,
            commit: String::new(),
            json: String::new(),
        }
    }
}

/// The page for a refused query: the list page with the refusal's message, `400`, not stored.
/// Anything else is the lookup pages' answer to a problem (`503` unavailable).
fn answer_problem(s: &PublicState, title: String, search: Option<String>, p: Problem) -> Response {
    if p.status == 400 {
        let mut r = page(
            StatusCode::BAD_REQUEST,
            &IdentityListPage::refused(Nav::of(s), title, search, p.detail),
        );
        r.headers_mut()
            .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        return r;
    }
    problem(s, false, "", p)
}

/// The pages' query.
#[derive(Debug, Default, Deserialize)]
pub(crate) struct ListQuery {
    #[serde(default)]
    q: Option<String>,
    #[serde(default)]
    after: Option<String>,
}

/// `GET /directory`.
pub(crate) async fn directory(State(s): State<PublicState>) -> Response {
    match tags(&s.api, Some(TAGS_SHOWN)).await {
        Ok((t, n)) => found(&DirectoryPage::of(Nav::of(&s), &t), n, &t.registry_commit),
        Err(p) => problem(&s, false, "", p),
    }
}

/// `GET /tags/{tag}?after=`.
pub(crate) async fn tag(
    State(s): State<PublicState>,
    tag: Result<Path<String>, PathRejection>,
    q: Result<Query<ListQuery>, QueryRejection>,
) -> Response {
    let Ok(Path(tag)) = tag else {
        return answer_problem(&s, "Tag".to_owned(), None, Problem::invalid_tag());
    };
    let after = q.ok().and_then(|Query(q)| q.after);
    let title = format!("Tag {tag}");
    match by_tag(&s.api, &tag, None, after.as_deref(), None).await {
        Ok((p, n)) => {
            let folded = sigillr_index::directory::fold::fold_tag(&tag);
            let base = format!("{}?", tag_href(&folded));
            let json = format!("/v1/directory/tags/{}", enc(&folded));
            let commit = p.registry_commit.clone();
            let page = IdentityListPage::of(Nav::of(&s), title, None, &p, &base, json);
            found(&page, n, &commit)
        }
        Err(p) => answer_problem(&s, title, None, p),
    }
}

/// `GET /search?q=&after=`.
pub(crate) async fn search_page(
    State(s): State<PublicState>,
    q: Result<Query<ListQuery>, QueryRejection>,
) -> Response {
    let (text, after) = q.map(|Query(q)| (q.q, q.after)).unwrap_or((None, None));
    let shown = text.clone().unwrap_or_default();
    let title = "Search".to_owned();
    match search(&s.api, text.as_deref(), None, after.as_deref(), None).await {
        Ok((p, n)) => {
            let base = format!("/search?q={}&", enc(&shown));
            let json = format!("/v1/directory/search?q={}", enc(&shown));
            let commit = p.registry_commit.clone();
            let page = IdentityListPage::of(Nav::of(&s), title, Some(shown), &p, &base, json);
            found(&page, n, &commit)
        }
        Err(p) => answer_problem(&s, title, Some(shown), p),
    }
}

#[cfg(test)]
mod tests {
    use sigillr_api::directory::{Entry, TagCount};

    use super::super::GUIDE_URL;
    use super::*;

    fn nav() -> Nav {
        Nav {
            cert: "https://cert.sigillr.test".to_owned(),
            guide: GUIDE_URL,
        }
    }

    fn entry(id: &str, pseudonym: Option<&str>, tags: &[&str]) -> Entry {
        Entry {
            user_id: id.to_owned(),
            pseudonym: pseudonym.map(str::to_owned),
            kind: IdentityKind::Person,
            tags: tags.iter().map(|t| (*t).to_owned()).collect(),
            proofing: Proofing::SelfAsserted,
            icon: format!("/icons/v1/{id}.svg"),
        }
    }

    /// FEAT-047 R-1: the directory, tag and search pages render from their answers: the tag
    /// links percent-encoded, the rows with their icon and lookup link, the pager, the empty
    /// state, and no report link.
    #[test]
    fn web_directory_pages_render() {
        let t = TagCounts {
            tags: vec![
                TagCount {
                    tag: "c#".to_owned(),
                    count: 3,
                },
                TagCount {
                    tag: "geo:in".to_owned(),
                    count: 1,
                },
            ],
            registry_commit: "0123456789abcdef".to_owned(),
        };
        let html = DirectoryPage::of(nav(), &t).render().unwrap();
        assert!(html.contains(r#"href="/tags/c%23">c# (3)</a>"#), "{html}");
        assert!(
            html.contains(r#"href="/tags/geo%3Ain">geo:in (1)</a>"#),
            "{html}"
        );
        assert!(html.contains(r#"action="/search""#));
        assert!(html.contains("from their start"));
        assert!(html.contains("0123456789ab"));
        assert!(!html.contains("data-report-link"));
        let empty = TagCounts {
            tags: vec![],
            registry_commit: "0123456789abcdef".to_owned(),
        };
        let html = DirectoryPage::of(nav(), &empty).render().unwrap();
        assert!(html.contains("No identity carries a tag yet."));

        let page = EntryPage {
            items: vec![
                entry("ada", Some("Ada Lovelace"), &["C#", "geo:IN"]),
                entry("bob", None, &[]),
            ],
            next: Some("Ym9i".to_owned()),
            registry_commit: "0123456789abcdef".to_owned(),
        };
        let html = IdentityListPage::of(
            nav(),
            "Tag c#".to_owned(),
            None,
            &page,
            "/tags/c%23?",
            "/v1/directory/tags/c%23".to_owned(),
        )
        .render()
        .unwrap();
        assert_eq!(html.matches("data-row>").count(), 2, "{html}");
        assert!(
            html.contains(r#"<img src="/icons/v1/ada.svg" width="24" height="24" alt="">"#),
            "{html}"
        );
        assert!(
            html.contains(r#"href="/id/ada">Ada Lovelace</a>"#),
            "{html}"
        );
        assert!(html.contains(r#"href="/id/bob">bob</a>"#), "{html}");
        assert!(html.contains(r#"href="/tags/c%23">C#</a>"#), "{html}");
        assert!(
            html.contains(r#"href="/tags/geo%3Ain">geo:IN</a>"#),
            "{html}"
        );
        assert!(
            html.contains(r#"href="/tags/c%23?after=Ym9i" rel="next""#),
            "{html}"
        );
        assert!(html.contains("Self-asserted"));
        assert!(!html.contains("data-report-link"));
        assert!(!html.contains("Report impersonation"));

        // The search page: the box with the query, no Next on the last page, the empty state.
        let last = EntryPage {
            items: vec![],
            next: None,
            registry_commit: "0123456789abcdef".to_owned(),
        };
        let html = IdentityListPage::of(
            nav(),
            "Search".to_owned(),
            Some("jo sé".to_owned()),
            &last,
            "/search?q=jo%20s%C3%A9&",
            "/v1/directory/search?q=jo%20s%C3%A9".to_owned(),
        )
        .render()
        .unwrap();
        assert!(html.contains(r#"value="jo sé""#), "{html}");
        assert!(html.contains("No active identity matches."));
        assert!(html.contains("Words match from their start"));
        assert!(!html.contains("rel=\"next\""));

        // A refusal shows its message.
        let html = IdentityListPage::refused(
            nav(),
            "Search".to_owned(),
            Some("a".to_owned()),
            Problem::query_too_short().detail,
        )
        .render()
        .unwrap();
        assert!(html.contains("each word at least 2 characters"), "{html}");
        assert!(html.contains(r#"class="ui-alert-danger mt-4" role="alert""#));
    }
}
