//! The directory's pages (FEAT-047): `/directory` (a jump box, a search box and the tag cloud),
//! `/tags/{tag}` (the active identities carrying a tag, narrowed by up to two more), `/search?q=`
//! (the active identities whose pseudonym matches), `/go?user_id=` (a jump to an identity) and
//! `/directory/map` (the country map; FTR-035). They answer through the directory API's own reads, so a page shows
//! what its JSON answer says and carries that answer's cache lifetime and registry commit. They
//! sit behind the directory's rate limit; the icons they show do not.

use askama::Template;
use axum::extract::rejection::{PathRejection, QueryRejection};
use axum::extract::{Path, Query, RawQuery, State};
use axum::response::{IntoResponse, Redirect, Response};
use http::{HeaderValue, StatusCode, header};
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};
use serde::Deserialize;
use sigillr_api::answer::{IdentityKind, Problem, Proofing};
use sigillr_api::directory::{
    EntryPage, FacetAnswer, TagCount, TagCounts, TagKind, aggregate_min, also_of, by_tag_also,
    countries, facets, fold_tag, search, tag_kind, tags,
};
use sigillr_model::UserId;

use super::map::{MapCountry, map_step, swatch_class, world_svg};
use super::view::commit_prefix;
use super::{Nav, PublicState, found, lookup_target, problem};
use crate::pages::page;

/// How many tags `/directory` asks for before choosing what the cloud shows.
const TAGS_ASKED: &str = "200";
/// The tags the cloud shows of each kind: 20 interests, 15 languages, 15 countries.
const CLOUD_SHOWN: [(TagKind, usize); 3] = [
    (TagKind::Interest, 20),
    (TagKind::Language, 15),
    (TagKind::Country, 15),
];
/// The refusal of a jump to something that cannot be a user_id.
const NOT_A_USER_ID: &str = "That is not a user_id: use lower-case letters, digits, dots, dashes and underscores, up to 32 characters.";
/// The line under a selection too small to list.
const TOO_FEW: &str = "Too few identities carry this combination to list.";
/// The line for a selection too broad to count combinations.
const TOO_BROAD: &str = "Too many identities carry this tag to count combinations here; add a tag in the box below to narrow it.";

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

/// One tag of the cloud.
pub(crate) struct CloudItem {
    /// The shown name: "Germany" for `geo:de`.
    pub(crate) label: String,
    pub(crate) href: String,
    pub(crate) count: u64,
    /// The size, 1 (smallest) to 5, within its group.
    pub(crate) step: u8,
}

impl CloudItem {
    /// The font-size class of the step; the count is in the link's title and in the list too.
    pub(crate) fn size_class(&self) -> &'static str {
        match self.step {
            1 => "text-sm",
            2 => "text-base",
            3 => "text-xl",
            4 => "text-2xl",
            _ => "text-3xl font-bold",
        }
    }
}

/// One group of the cloud: interests, languages or countries.
pub(crate) struct CloudGroup {
    pub(crate) kind: TagKind,
    pub(crate) title: &'static str,
    pub(crate) items: Vec<CloudItem>,
}

#[derive(Template)]
#[template(path = "public/directory.html")]
pub(crate) struct DirectoryPage {
    pub(crate) nav: Nav,
    pub(crate) groups: Vec<CloudGroup>,
    pub(crate) commit: String,
}

/// One country row of the map's table.
pub(crate) struct CountryRow {
    pub(crate) name: String,
    pub(crate) href: String,
    pub(crate) count: u64,
}

/// One step of the map's legend: what it shades.
pub(crate) struct LegendRow {
    pub(crate) swatch: &'static str,
    pub(crate) step: u8,
    pub(crate) range: String,
}

#[derive(Template)]
#[template(path = "public/directory_map.html")]
pub(crate) struct MapPage {
    pub(crate) nav: Nav,
    pub(crate) svg: String,
    pub(crate) legend: Vec<LegendRow>,
    pub(crate) rows: Vec<CountryRow>,
    pub(crate) commit: String,
}

/// A selected tag, shown as a chip that removes it.
pub(crate) struct Chip {
    pub(crate) label: String,
    pub(crate) remove_href: String,
}

/// A tag that narrows the selection.
pub(crate) struct FacetLink {
    pub(crate) label: String,
    pub(crate) count: u64,
    pub(crate) href: String,
}

/// What a tag page adds when more than one tag may be selected.
pub(crate) struct Selection {
    pub(crate) chips: Vec<Chip>,
    pub(crate) facets: Vec<FacetLink>,
    /// The tag page the "add a tag" form sends to, and the tags already selected after it.
    pub(crate) action: String,
    pub(crate) also: Vec<String>,
    /// The combination holds too few identities to list.
    pub(crate) suppressed: bool,
    /// The smallest tag holds too many identities to count combinations.
    pub(crate) too_broad: bool,
    pub(crate) too_few: &'static str,
    pub(crate) too_broad_text: &'static str,
    pub(crate) facets_json: String,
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
    /// The chips, facets and the add-a-tag box of a tag page.
    pub(crate) selection: Option<Selection>,
}

/// The shown name of a folded tag: "Germany" for `geo:de`, "German" for `lang:de`, the tag
/// itself for an interest or a code the lists do not know.
pub(crate) fn tag_label(folded: &str) -> String {
    let (list, code) = match (tag_kind(folded), folded.split_once(':')) {
        (TagKind::Country, Some((_, code))) => (sigillr_account::profile::geography_list(), code),
        (TagKind::Language, Some((_, code))) => (sigillr_account::profile::language_list(), code),
        _ => return folded.to_owned(),
    };
    list.iter()
        .find(|(c, _)| c.eq_ignore_ascii_case(code))
        .map_or_else(|| folded.to_owned(), |(_, name)| (*name).to_owned())
}

/// 1 + floor(4 ln(n/min) / ln(max/min)), clamped to 1..=5; 3 when `max <= min`. `min` is at
/// least 1.
pub(crate) fn size_step(n: u64, min: u64, max: u64) -> u8 {
    let min = min.max(1);
    if max <= min {
        return 3;
    }
    let ratio = (n.max(min) as f64 / min as f64).ln() / (max as f64 / min as f64).ln();
    let step = 1.0 + (4.0 * ratio).floor();
    step.clamp(1.0, 5.0) as u8
}

/// The cloud: the tags that reach their threshold, the most used 20 interests, 15 languages and
/// 15 countries, grouped in that order (an empty group is dropped), each group alphabetical by
/// shown name and sized on a log scale within the group.
pub(crate) fn cloud_groups(tags: &[TagCount]) -> Vec<CloudGroup> {
    let mut groups = Vec::new();
    for (kind, shown) in CLOUD_SHOWN {
        let mut of_kind: Vec<&TagCount> = tags
            .iter()
            .filter(|t| tag_kind(&t.tag) == kind && t.count >= aggregate_min(&t.tag))
            .collect();
        of_kind.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.tag.cmp(&b.tag)));
        of_kind.truncate(shown);
        if of_kind.is_empty() {
            continue;
        }
        let min = of_kind.iter().map(|t| t.count).min().unwrap_or(1);
        let max = of_kind.iter().map(|t| t.count).max().unwrap_or(1);
        let mut items: Vec<CloudItem> = of_kind
            .iter()
            .map(|t| CloudItem {
                label: tag_label(&t.tag),
                href: tag_href(&t.tag),
                count: t.count,
                step: size_step(t.count, min, max),
            })
            .collect();
        items.sort_by(|a, b| a.label.to_lowercase().cmp(&b.label.to_lowercase()));
        groups.push(CloudGroup {
            kind,
            title: match kind {
                TagKind::Interest => "Interests",
                TagKind::Language => "Languages",
                TagKind::Country => "Countries",
            },
            items,
        });
    }
    groups
}

/// Normalises the jump box input: trimmed and lower-cased, 1 to 32 characters of the registry's
/// path-safe user_id alphabet; `None` when it cannot be a user_id.
pub(crate) fn jump_target(raw: &str) -> Option<UserId> {
    let t = raw.trim().to_lowercase();
    if t.is_empty() || t.chars().count() > 32 {
        return None;
    }
    UserId::from_registry(&t).ok()
}

impl DirectoryPage {
    pub(crate) fn of(nav: Nav, t: &TagCounts) -> DirectoryPage {
        DirectoryPage {
            nav,
            groups: cloud_groups(&t.tags),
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
                            href: tag_href(&fold_tag(t)),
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
            selection: None,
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
            selection: None,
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
    match tags(&s.api, Some(TAGS_ASKED)).await {
        Ok((t, n)) => found(&DirectoryPage::of(Nav::of(&s), &t), n, &t.registry_commit),
        Err(p) => problem(&s, false, "", p),
    }
}

/// The query of `/go`.
#[derive(Debug, Default, Deserialize)]
pub(crate) struct GoQuery {
    #[serde(default)]
    user_id: Option<String>,
}

/// `GET /go?user_id=`: `303` to the identity's page when the input can be a user_id (no lookup
/// is made here; the identity page shows the identity or its own not-found page), else `400`.
pub(crate) async fn go(
    State(s): State<PublicState>,
    q: Result<Query<GoQuery>, QueryRejection>,
) -> Response {
    let raw = q.ok().and_then(|Query(q)| q.user_id).unwrap_or_default();
    match jump_target(&raw) {
        Some(id) => {
            let mut r = Redirect::to(&format!("/id/{}", enc(id.as_str()))).into_response();
            r.headers_mut()
                .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
            r
        }
        None => {
            let mut r = page(
                StatusCode::BAD_REQUEST,
                &IdentityListPage::refused(
                    Nav::of(&s),
                    "Go to a user_id".to_owned(),
                    None,
                    NOT_A_USER_ID.to_owned(),
                ),
            );
            r.headers_mut()
                .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
            r
        }
    }
}

/// The query string of `also` tags: `also=a&also=b&`, or nothing.
fn also_query(also: &[String]) -> String {
    also.iter().map(|t| format!("also={}&", enc(t))).collect()
}

/// The page of a selection: its first tag and the others as `also`.
fn selection_href(selection: &[String]) -> String {
    match selection.split_first() {
        None => "/directory".to_owned(),
        Some((first, rest)) => {
            let q = also_query(rest);
            if q.is_empty() {
                tag_href(first)
            } else {
                format!("{}?{}", tag_href(first), q.trim_end_matches('&'))
            }
        }
    }
}

/// The chips, facet links and form of a tag page for `selection` (the path tag first).
fn selection_view(selection: &[String], f: &FacetAnswer, suppressed: bool) -> Selection {
    let chips = selection
        .iter()
        .map(|t| Chip {
            label: tag_label(t),
            remove_href: selection_href(
                &selection
                    .iter()
                    .filter(|x| *x != t)
                    .cloned()
                    .collect::<Vec<_>>(),
            ),
        })
        .collect();
    let facets = f
        .facets
        .iter()
        .map(|x| {
            let mut next = selection.to_vec();
            next.push(x.tag.clone());
            FacetLink {
                label: tag_label(&x.tag),
                count: x.count,
                href: selection_href(&next),
            }
        })
        .collect();
    let (first, rest) = selection
        .split_first()
        .map_or(("", &[][..]), |(a, b)| (a.as_str(), b));
    Selection {
        chips,
        facets,
        action: tag_href(first),
        also: rest.to_vec(),
        suppressed,
        too_broad: f.too_broad,
        too_few: TOO_FEW,
        too_broad_text: TOO_BROAD,
        facets_json: format!(
            "/v1/directory/tags/{}/facets?{}",
            enc(first),
            also_query(rest)
        )
        .trim_end_matches(['?', '&'])
        .to_owned(),
    }
}

/// `GET /tags/{tag}?also=&also=&after=`.
pub(crate) async fn tag(
    State(s): State<PublicState>,
    tag: Result<Path<String>, PathRejection>,
    RawQuery(raw): RawQuery,
    q: Result<Query<ListQuery>, QueryRejection>,
) -> Response {
    let Ok(Path(tag)) = tag else {
        return answer_problem(&s, "Tag".to_owned(), None, Problem::invalid_tag());
    };
    let after = q.ok().and_then(|Query(q)| q.after);
    let title = format!("Tag {}", tag_label(&fold_tag(&tag)));
    let also = match also_of(raw.as_deref(), &tag) {
        Ok(a) => a,
        Err(p) => return answer_problem(&s, title, None, p),
    };
    let (p, n) = match by_tag_also(&s.api, &tag, &also, None, after.as_deref(), None).await {
        Ok(a) => a,
        Err(p) => return answer_problem(&s, title, None, p),
    };
    let folded = fold_tag(&tag);
    let mut selected = vec![folded.clone()];
    selected.extend(also.iter().cloned());
    let base = format!("{}?{}", tag_href(&folded), also_query(&also));
    let json = format!("/v1/directory/tags/{}?{}", enc(&folded), also_query(&also))
        .trim_end_matches(['?', '&'])
        .to_owned();
    let commit = p.registry_commit.clone();
    let mut list = IdentityListPage::of(Nav::of(&s), title.clone(), None, &p, &base, json);
    match facets(&s.api, &tag, &also).await {
        Ok((f, _)) => list.selection = Some(selection_view(&selected, &f, p.suppressed)),
        Err(e) => return answer_problem(&s, title, None, e),
    }
    found(&list, n, &commit)
}

/// `GET /directory/map`.
pub(crate) async fn map(State(s): State<PublicState>) -> Response {
    let (c, n) = match countries(&s.api).await {
        Ok(a) => a,
        Err(p) => return problem(&s, false, "", p),
    };
    let names = sigillr_account::profile::geography_list();
    let min = c.countries.iter().map(|x| x.count).min().unwrap_or(1);
    let max = c.countries.iter().map(|x| x.count).max().unwrap_or(1);
    let shaded: Vec<MapCountry> = c
        .countries
        .iter()
        .map(|x| MapCountry {
            code: x.code.clone(),
            name: names
                .iter()
                .find(|(code, _)| code.eq_ignore_ascii_case(&x.code))
                .map_or_else(|| x.code.clone(), |(_, name)| (*name).to_owned()),
            count: x.count,
            step: map_step(x.count, min, max),
            href: tag_href(&format!("geo:{}", x.code.to_lowercase())),
        })
        .collect();
    let legend = (1..=5u8)
        .filter_map(|step| {
            let of: Vec<u64> = shaded
                .iter()
                .filter(|c| c.step == step)
                .map(|c| c.count)
                .collect();
            let (lo, hi) = (of.iter().min()?, of.iter().max()?);
            Some(LegendRow {
                swatch: swatch_class(step),
                step,
                range: if lo == hi {
                    format!("{lo}")
                } else {
                    format!("{lo} to {hi}")
                },
            })
        })
        .collect();
    let mut rows: Vec<CountryRow> = shaded
        .iter()
        .map(|c| CountryRow {
            name: c.name.clone(),
            href: c.href.clone(),
            count: c.count,
        })
        .collect();
    rows.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.name.cmp(&b.name)));
    let page = MapPage {
        nav: Nav::of(&s),
        svg: world_svg(&shaded),
        legend,
        rows,
        commit: commit_prefix(&c.registry_commit),
    };
    found(&page, n, &c.registry_commit)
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
        // The flat list of badges is gone: an interest is a link sized by its step, its count in
        // the title and in the table; a country under 10 is left out.
        assert!(
            html.contains(r#"href="/tags/c%23" title="3 identities">c#</a>"#),
            "{html}"
        );
        assert!(!html.contains("geo%3Ain"), "{html}");
        assert!(html.contains("<h3 class=\"ui-h3\" id=\"cloud-1\">Interests</h3>"));
        assert!(html.contains("All tags with counts"));
        assert!(html.contains(r#"action="/search""#));
        assert!(html.contains(r#"action="/go""#));
        assert!(html.contains(r#"href="/directory/map""#));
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
            suppressed: false,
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
            suppressed: false,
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

    fn count(tag: &str, count: u64) -> TagCount {
        TagCount {
            tag: tag.to_owned(),
            count,
        }
    }

    /// FTR-035 R-1: the smallest count is step 1 and the largest step 5, on a log scale; equal
    /// counts are step 3.
    #[test]
    fn size_step_spans_five_steps_on_a_log_scale() {
        assert_eq!(size_step(3, 3, 300), 1);
        assert_eq!(size_step(300, 3, 300), 5);
        // Each quarter of the log range is one step: from 3 * 100^(1/4), about 9.5, the second.
        assert_eq!(size_step(9, 3, 300), 1);
        assert_eq!(size_step(10, 3, 300), 2);
        assert_eq!(size_step(32, 3, 300), 3);
        assert_eq!(size_step(100, 3, 300), 4);
        assert_eq!(size_step(299, 3, 300), 4);
        assert_eq!(size_step(5, 5, 5), 3);
        // Out-of-range input is clamped.
        assert_eq!(size_step(1, 3, 300), 1);
        assert_eq!(size_step(9000, 3, 300), 5);
    }

    /// FTR-035 R-1: interests, languages and countries are separate groups in that order, an
    /// empty group is dropped, a group is alphabetical by shown name, and 20, 15 and 15 are shown
    /// at most.
    #[test]
    fn tag_cloud_groups_interests_languages_countries() {
        let tags = vec![
            count("geo:de", 40),
            count("rust", 30),
            count("lang:de", 12),
            count("chess", 5),
            count("geo:fr", 11),
            count("go", 3),
        ];
        let g = cloud_groups(&tags);
        let titles: Vec<&str> = g.iter().map(|g| g.title).collect();
        assert_eq!(titles, ["Interests", "Languages", "Countries"]);
        let names =
            |i: usize| -> Vec<&str> { g[i].items.iter().map(|x| x.label.as_str()).collect() };
        assert_eq!(names(0), ["chess", "go", "rust"]);
        assert_eq!(names(1), ["German"]);
        assert_eq!(names(2), ["France", "Germany"]);
        assert_eq!(
            g[0].items.iter().map(|x| x.step).collect::<Vec<_>>(),
            [1, 1, 5]
        );
        assert_eq!(
            g[1].items[0].step, 3,
            "one tag in a group is the middle step"
        );
        assert_eq!(g[0].items[2].href, "/tags/rust");
        assert_eq!(g[2].items[0].href, "/tags/geo%3Afr");
        // A kind with nothing above its threshold shows no group.
        let only = cloud_groups(&[count("rust", 4)]);
        assert_eq!(only.len(), 1);
        // The most used 20 interests, 15 languages and 15 countries are kept.
        let many: Vec<TagCount> = (0..30)
            .flat_map(|i| {
                [
                    count(&format!("t{i:02}"), 100 + i),
                    count(&format!("lang:l{i:02}"), 100 + i),
                    count(&format!("geo:g{i:02}"), 100 + i),
                ]
            })
            .collect();
        let g = cloud_groups(&many);
        assert_eq!(
            g.iter().map(|g| g.items.len()).collect::<Vec<_>>(),
            [20, 15, 15]
        );
        // The least used were cut: t00 to t09 are gone.
        assert!(g[0].items.iter().all(|x| x.label.as_str() >= "t10"));
    }

    /// FTR-035 R-5: a tag under its threshold (3 for an interest, 10 for a language or country)
    /// is not in the cloud.
    #[test]
    fn tag_cloud_leaves_out_tags_below_the_threshold() {
        let g = cloud_groups(&[
            count("rare", 2),
            count("rust", 3),
            count("geo:de", 9),
            count("lang:de", 9),
            count("geo:fr", 10),
        ]);
        let all: Vec<&str> = g
            .iter()
            .flat_map(|g| g.items.iter().map(|x| x.label.as_str()))
            .collect();
        assert_eq!(all, ["rust", "France"]);
    }

    /// FTR-035 R-1: `geo:de` reads "Germany", `lang:de` "German", an unknown code stays raw.
    #[test]
    fn tag_labels_name_languages_and_countries() {
        assert_eq!(tag_label("geo:de"), "Germany");
        assert_eq!(tag_label("lang:de"), "German");
        assert_eq!(tag_label("geo:zz"), "geo:zz");
        assert_eq!(tag_label("lang:xx"), "lang:xx");
        assert_eq!(tag_label("rust"), "rust");
    }

    /// FTR-035 R-2: the jump box input is trimmed and lower-cased; what cannot be a user_id is
    /// refused.
    #[test]
    fn jump_trims_and_lower_cases_the_input() {
        let id = |s: &str| jump_target(s).map(|u| u.as_str().to_owned());
        assert_eq!(id(" Alice.B ").as_deref(), Some("alice.b"));
        assert_eq!(id("a_b-c9").as_deref(), Some("a_b-c9"));
        assert_eq!(id(&"a".repeat(32)).as_deref(), Some(&*"a".repeat(32)));
        for bad in ["", "   ", &"a".repeat(33), "a/b", ".hidden", "a b", "é"] {
            assert_eq!(id(bad), None, "{bad:?}");
        }
    }
}
