//! `GET /o/{org}?after=`: an organisation's public page (FEAT-046): its name, its user_id, a
//! link to its lookup page and its members, 50 a page, each linking to their own lookup page.
//! It answers through the lookup API's own reads, so it shows what `GET /v1/orgs/{org}/members`
//! says and carries that answer's cache lifetime and registry commit.

use askama::Template;
use axum::extract::rejection::{PathRejection, QueryRejection};
use axum::extract::{Path, Query, State};
use axum::response::Response;
use serde::Deserialize;
use sigillr_account::index::{
    EndedHow, Filters, FormerCursor, HitState, MemberCursor, MonthCount, MonthSeries, RoleCursor,
    Scope, YearCount,
};
use sigillr_api::answer::{FormerMembersPage, Member, MembersPage, Problem};
use sigillr_api::fresh::index_problem;
use sigillr_api::lookup_identity;
use sigillr_api::orgs::{former_members, members};
use sigillr_model::UserId;
use time::OffsetDateTime;

use super::charts::{self, Bar, MonthPoint, Table};
use super::directory::enc;
use super::view::{commit_prefix, day};
use super::{Nav, PublicState, found, lookup_target, problem, refused};

/// Members a page of `/o/{org}` holds.
const PAGE: u8 = 50;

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
    /// "left", "removed by an admin", "removed: identity ended", "removed for cause" or
    /// "identity ended" ([`how_reason_text`]).
    pub(crate) how: &'static str,
    /// For cause only: the UTC date and time from which the organisation no longer vouched
    /// (FTR-036).
    pub(crate) vouched_until: Option<String>,
}

/// The words a page shows for how and why a membership ended (FTR-036): an admin's removal
/// shows its reason.
pub(crate) fn how_reason_text(how: &str, reason: &str) -> &'static str {
    match (how, reason) {
        ("removed", "left") | ("left", _) => "left",
        ("removed", "ended") => "removed: identity ended",
        ("removed", "for_cause") => "removed for cause",
        ("removed", _) => "removed by an admin",
        _ => "identity ended",
    }
}

/// The `Vouched until (UTC)` cell of a former member: the time, for cause only.
fn vouched_cell(reason: &str, t: OffsetDateTime) -> Option<String> {
    (reason == "for_cause").then(|| {
        t.to_offset(time::UtcOffset::UTC)
            .format(time::macros::format_description!(
                "[year]-[month]-[day] [hour]:[minute]:[second]"
            ))
            .unwrap_or_default()
    })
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
    /// Whether a former member of this page was removed for cause (the `Vouched until (UTC)`
    /// column shows then, FTR-036).
    pub(crate) former_cause: bool,
    pub(crate) former_json: String,
    /// The joined filter in force: `30d`, `1y` or none (FTR-034).
    pub(crate) joined: Option<String>,
    /// The 24-month timeline and its table.
    pub(crate) timeline: Option<(String, Table)>,
    /// The years of the former members and their table.
    pub(crate) years: Option<(String, Table)>,
}

/// The page's query.
#[derive(Debug, Default, Deserialize)]
pub(crate) struct OrgQuery {
    #[serde(default)]
    after: Option<String>,
    #[serde(default)]
    former_after: Option<String>,
    #[serde(default)]
    joined: Option<String>,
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
            former_cause: false,
            former_json: format!("/v1/orgs/{org}/former-members"),
            joined: None,
            timeline: None,
            years: None,
        }
    }

    /// The page with the joined filter `joined` in force; Next keeps it.
    pub(crate) fn with_joined(mut self, joined: Option<&str>) -> OrgPage {
        self.joined = joined.map(str::to_owned);
        if let (Some(j), Some(n)) = (joined, self.next.as_mut()) {
            n.push_str(&format!("&joined={}", enc(j)));
        }
        self
    }

    /// The page with the 24-month timeline (FTR-034 R-10).
    pub(crate) fn with_timeline(mut self, series: &[MonthSeries]) -> OrgPage {
        let points: Vec<MonthPoint> = series
            .iter()
            .map(|m| MonthPoint {
                month: m.month,
                joins: m.joins,
                endings: m.endings,
            })
            .collect();
        self.timeline = Some((
            charts::two_series_months(&points, 720),
            charts::months_table(&points),
        ));
        self
    }

    /// The page with the years of its former members (FTR-034 R-8, Decision 15).
    pub(crate) fn with_years(mut self, years: &[YearCount]) -> OrgPage {
        if !years.is_empty() {
            let rows = year_bars(&self.org, years, &Filters::default());
            self.years = Some((
                charts::bar_chart(
                    &rows,
                    600,
                    "Former members by the year their membership ended",
                ),
                charts::bar_table(&rows, "Former members by year (UTC)", "Year"),
            ));
        }
        self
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
                how: how_reason_text(&f.how, &f.reason),
                vouched_until: vouched_cell(&f.reason, f.vouched_until),
            })
            .collect();
        self.former_cause = self.former.iter().any(|f| f.vouched_until.is_some());
        self.former_next = fp.next.as_ref().map(|n| match after {
            Some(a) => format!("/o/{org}?after={a}&former_after={n}"),
            None => format!("/o/{org}?former_after={n}"),
        });
        self
    }
}

/// `?joined=` of `/o/{org}`: the members who joined in the last 30 days or year (FTR-034).
fn joined_since(joined: Option<&str>, now: OffsetDateTime) -> Result<Option<OffsetDateTime>, ()> {
    match joined.map(str::trim).filter(|j| !j.is_empty()) {
        None => Ok(None),
        Some("30d") => Ok(Some(now - time::Duration::days(30))),
        Some("1y") => Ok(Some(now - time::Duration::days(365))),
        Some(_) => Err(()),
    }
}

#[allow(
    clippy::result_large_err,
    reason = "the refusal is a page, built once and returned"
)]
/// The active organisation `org` checked through the members route (fresh index, mirror
/// refusal, `not_an_organisation`), with its name and the index; or the page that refuses.
pub(crate) async fn checked_org(
    s: &PublicState,
    org: &str,
) -> Result<(sigillr_account::index::Index, UserId, String), Response> {
    if let Err(p) = members(&s.api, org, None, Some("1")).await {
        return Err(problem(s, false, org, p));
    }
    let Some(index) = s.api.source.index().cloned() else {
        return Err(problem(s, false, org, Problem::not_served_by_a_mirror()));
    };
    let Ok(id) = UserId::from_registry(org) else {
        return Err(refused(s, false, Problem::invalid_user_id().detail));
    };
    let name = match lookup_identity(&s.api, org).await {
        Ok((a, _)) => a.identity.pseudonym.unwrap_or_else(|| org.to_owned()),
        Err(p) => return Err(problem(s, false, org, p)),
    };
    Ok((index, id, name))
}

/// `GET /o/{org}?joined=&after=&former_after=`: admins first with "member since", the joined
/// filter, the 24-month timeline, and the Former members section with its years (FTR-034).
pub(crate) async fn org(
    State(s): State<PublicState>,
    org: Result<Path<String>, PathRejection>,
    q: Result<Query<OrgQuery>, QueryRejection>,
) -> Response {
    let Ok(Path(org)) = org else {
        return refused(&s, false, Problem::invalid_user_id().detail);
    };
    let q = q.map(|Query(q)| q).unwrap_or_default();
    let org = org.to_lowercase();
    let (index, id, name) = match checked_org(&s, &org).await {
        Ok(x) => x,
        Err(r) => return r,
    };
    let now = OffsetDateTime::now_utc();
    let Ok(since) = joined_since(q.joined.as_deref(), now) else {
        return refused(&s, false, "The joined filter is 30d or 1y.".to_owned());
    };
    let after = match q.after.as_deref().map(str::trim).filter(|a| !a.is_empty()) {
        None => None,
        Some(a) => match RoleCursor::parse(a) {
            Some(c) => Some(c),
            None => return refused(&s, false, Problem::bad_cursor().detail),
        },
    };
    let rows = match index
        .members_by_role(&id, since, after.as_ref(), u32::from(PAGE))
        .await
    {
        Ok(p) => p,
        Err(e) => return problem(&s, false, &org, index_problem(&e)),
    };
    let next = if rows.next.is_some() {
        rows.members
            .last()
            .map(|m| RoleCursor::after(m).to_string())
    } else {
        None
    };
    let page = MembersPage {
        members: rows.members.iter().map(Member::from).collect(),
        next,
        registry_commit: rows.commit.to_string(),
    };
    let section = FORMER_SECTION_PAGE.to_string();
    let (former, n) =
        match former_members(&s.api, &org, q.former_after.as_deref(), Some(&section)).await {
            Ok(p) => p,
            Err(p) => return problem(&s, false, &org, p),
        };
    let (timeline, _) = match index.org_timeline(&id, now).await {
        Ok(t) => t,
        Err(e) => return problem(&s, false, &org, index_problem(&e)),
    };
    let (years, _) = match index.former_years(&id, &Filters::default()).await {
        Ok(y) => y,
        Err(e) => return problem(&s, false, &org, index_problem(&e)),
    };
    let commit = page.registry_commit.clone();
    let p = OrgPage::of(Nav::of(&s), &org, name, &page, after.is_none())
        .with_joined(q.joined.as_deref())
        .with_former(&former, q.after.as_deref())
        .with_timeline(&timeline)
        .with_years(&years);
    found(&p, n, &commit)
}

// ---- FTR-034: member search and the former-members drill-down ----

/// The drill-down's filters as a query string (`how=left&admin=1`), empty when none.
fn filter_qs(f: &Filters) -> String {
    let mut parts = Vec::new();
    if let Some(h) = f.how {
        parts.push(format!("how={}", h.as_str()));
    }
    if f.was_admin {
        parts.push("admin=1".to_owned());
    }
    parts.join("&")
}

/// `base` with `qs` appended (`?` or `&`).
fn with_qs(base: &str, qs: &str) -> String {
    if qs.is_empty() {
        base.to_owned()
    } else if base.contains('?') {
        format!("{base}&{qs}")
    } else {
        format!("{base}?{qs}")
    }
}

/// Year rows linking to their months; year totals are exact (never softened).
fn year_bars(org: &str, years: &[YearCount], f: &Filters) -> Vec<Bar> {
    let qs = filter_qs(f);
    years
        .iter()
        .map(|y| Bar {
            label: y.year.to_string(),
            count: y.count,
            href: Some(with_qs(&format!("/o/{org}/former/{}", y.year), &qs)),
            suppressed: false,
        })
        .collect()
}

/// Month rows linking to their spans; a count below 3 reads "fewer than 3".
fn month_bars(org: &str, year: i32, months: &[MonthCount], f: &Filters) -> Vec<Bar> {
    let qs = filter_qs(f);
    months
        .iter()
        .map(|m| Bar {
            label: format!("{year}-{:02}", m.month),
            count: m.count,
            href: (m.count > 0)
                .then(|| with_qs(&format!("/o/{org}/former/{year}/{:02}", m.month), &qs)),
            suppressed: m.count < charts::AGGREGATE_MIN,
        })
        .collect()
}

/// The drill-down's query.
#[derive(Debug, Default, Deserialize)]
pub(crate) struct FormerQuery {
    #[serde(default)]
    how: Option<String>,
    #[serde(default)]
    admin: Option<String>,
    #[serde(default)]
    after: Option<String>,
}

impl FormerQuery {
    /// The filters, or the 400 text for an unknown `how`.
    fn filters(&self) -> Result<Filters, String> {
        let how = match self.how.as_deref().map(str::trim).filter(|h| !h.is_empty()) {
            None => None,
            Some(h) => Some(
                EndedHow::parse(h)
                    .ok_or_else(|| "How it ended is left, removed or ended.".to_owned())?,
            ),
        };
        Ok(Filters {
            how,
            was_admin: self.admin.as_deref() == Some("1"),
        })
    }
}

/// The filter links of a drill-down level at `base`.
pub(crate) struct FilterLink {
    pub(crate) text: &'static str,
    pub(crate) href: String,
    pub(crate) current: bool,
}

fn filter_links(base: &str, f: &Filters) -> Vec<FilterLink> {
    let mk = |text, how: Option<EndedHow>, admin: bool| {
        let g = Filters {
            how,
            was_admin: admin,
        };
        FilterLink {
            text,
            href: with_qs(base, &filter_qs(&g)),
            current: g == *f,
        }
    };
    vec![
        mk("All", None, false),
        mk("Left", Some(EndedHow::Left), false),
        mk("Removed by an admin", Some(EndedHow::Removed), false),
        mk("Identity ended", Some(EndedHow::Ended), false),
        mk("Admins only", f.how, true),
    ]
}

#[derive(Template)]
#[template(path = "public/org_former.html")]
pub(crate) struct FormerYearsPage {
    pub(crate) nav: Nav,
    pub(crate) org: String,
    pub(crate) name: String,
    pub(crate) filters: Vec<FilterLink>,
    pub(crate) chart: Option<(String, Table)>,
    pub(crate) commit: String,
}

#[derive(Template)]
#[template(path = "public/org_former_year.html")]
pub(crate) struct FormerYearPage {
    pub(crate) nav: Nav,
    pub(crate) org: String,
    pub(crate) name: String,
    pub(crate) year: i32,
    pub(crate) up: String,
    pub(crate) filters: Vec<FilterLink>,
    pub(crate) chart: (String, Table),
    pub(crate) commit: String,
}

#[derive(Template)]
#[template(path = "public/org_former_month.html")]
pub(crate) struct FormerMonthPage {
    pub(crate) nav: Nav,
    pub(crate) org: String,
    pub(crate) name: String,
    pub(crate) label: String,
    pub(crate) up: String,
    pub(crate) filters: Vec<FilterLink>,
    pub(crate) rows: Vec<FormerLine>,
    /// Whether a row was removed for cause (FTR-036).
    pub(crate) cause: bool,
    pub(crate) next: Option<String>,
    pub(crate) commit: String,
}

fn former_lines(p: &sigillr_account::index::FormerMembersPage) -> Vec<FormerLine> {
    p.former
        .iter()
        .map(|f| FormerLine {
            href: lookup_target(f.user_id.as_str()),
            user_id: f.user_id.as_str().to_owned(),
            from: day(f.from),
            to: day(f.to),
            how: how_reason_text(f.how.as_str(), f.reason.as_str()),
            vouched_until: vouched_cell(f.reason.as_str(), f.vouched_until),
        })
        .collect()
}

/// `GET /o/{org}/former?how=&admin=1`: the years in which memberships ended.
pub(crate) async fn former_years(
    State(s): State<PublicState>,
    org: Result<Path<String>, PathRejection>,
    q: Result<Query<FormerQuery>, QueryRejection>,
) -> Response {
    let Ok(Path(org)) = org else {
        return refused(&s, false, Problem::invalid_user_id().detail);
    };
    let org = org.to_lowercase();
    let q = q.map(|Query(q)| q).unwrap_or_default();
    let f = match q.filters() {
        Ok(f) => f,
        Err(t) => return refused(&s, false, t),
    };
    let (index, id, name) = match checked_org(&s, &org).await {
        Ok(x) => x,
        Err(r) => return r,
    };
    let (years, commit) = match index.former_years(&id, &f).await {
        Ok(y) => y,
        Err(e) => return problem(&s, false, &org, index_problem(&e)),
    };
    let rows = year_bars(&org, &years, &f);
    let base = format!("/o/{org}/former");
    let p = FormerYearsPage {
        nav: Nav::of(&s),
        filters: filter_links(&base, &f),
        chart: (!rows.is_empty()).then(|| {
            (
                charts::bar_chart(
                    &rows,
                    600,
                    "Former members by the year their membership ended",
                ),
                charts::bar_table(&rows, "Former members by year (UTC)", "Year"),
            )
        }),
        org,
        name,
        commit: commit_prefix(&commit.to_string()),
    };
    found(
        &p,
        sigillr_api::cache::max_age(s.api.cache_max_age, OffsetDateTime::now_utc(), &[]),
        &commit.to_string(),
    )
}

/// A year of the drill-down's path: 2000 to 2100.
fn year_of(y: &str) -> Option<i32> {
    y.parse().ok().filter(|y| (2000..=2100).contains(y))
}

/// A month of the drill-down's path: 1 to 12.
fn month_of(m: &str) -> Option<u8> {
    m.parse().ok().filter(|m| (1..=12).contains(m))
}

/// The 404 page of a year or month that is not one.
fn no_such(s: &PublicState, org: &str) -> Response {
    problem(s, false, org, Problem::not_an_organisation())
}

/// `GET /o/{org}/former/{year}`: the twelve months of the year.
pub(crate) async fn former_year(
    State(s): State<PublicState>,
    path: Result<Path<(String, String)>, PathRejection>,
    q: Result<Query<FormerQuery>, QueryRejection>,
) -> Response {
    let Ok(Path((org, year))) = path else {
        return refused(&s, false, Problem::invalid_user_id().detail);
    };
    let org = org.to_lowercase();
    let Some(year) = year_of(&year) else {
        return no_such(&s, &org);
    };
    let q = q.map(|Query(q)| q).unwrap_or_default();
    let f = match q.filters() {
        Ok(f) => f,
        Err(t) => return refused(&s, false, t),
    };
    let (index, id, name) = match checked_org(&s, &org).await {
        Ok(x) => x,
        Err(r) => return r,
    };
    let (months, commit) = match index.former_months(&id, year, &f).await {
        Ok(m) => m,
        Err(e) => return problem(&s, false, &org, index_problem(&e)),
    };
    let rows = month_bars(&org, year, &months, &f);
    let base = format!("/o/{org}/former/{year}");
    let p = FormerYearPage {
        nav: Nav::of(&s),
        filters: filter_links(&base, &f),
        up: with_qs(&format!("/o/{org}/former"), &filter_qs(&f)),
        chart: (
            charts::bar_chart(
                &rows,
                600,
                &format!("Memberships that ended in {year}, by month"),
            ),
            charts::bar_table(
                &rows,
                &format!("Former members by month of {year} (UTC)"),
                "Month",
            ),
        ),
        year,
        org,
        name,
        commit: commit_prefix(&commit.to_string()),
    };
    found(
        &p,
        sigillr_api::cache::max_age(s.api.cache_max_age, OffsetDateTime::now_utc(), &[]),
        &commit.to_string(),
    )
}

/// `GET /o/{org}/former/{year}/{month}?after=`: the month's spans, 50 a page.
pub(crate) async fn former_month(
    State(s): State<PublicState>,
    path: Result<Path<(String, String, String)>, PathRejection>,
    q: Result<Query<FormerQuery>, QueryRejection>,
) -> Response {
    let Ok(Path((org, year, month))) = path else {
        return refused(&s, false, Problem::invalid_user_id().detail);
    };
    let org = org.to_lowercase();
    let (Some(year), Some(month)) = (year_of(&year), month_of(&month)) else {
        return no_such(&s, &org);
    };
    let q = q.map(|Query(q)| q).unwrap_or_default();
    let f = match q.filters() {
        Ok(f) => f,
        Err(t) => return refused(&s, false, t),
    };
    let after = match q.after.as_deref().map(str::trim).filter(|a| !a.is_empty()) {
        None => None,
        Some(a) => match FormerCursor::parse(a) {
            Some(c) => Some(c),
            None => return refused(&s, false, Problem::bad_cursor().detail),
        },
    };
    let (index, id, name) = match checked_org(&s, &org).await {
        Ok(x) => x,
        Err(r) => return r,
    };
    let page = match index
        .former_month_page(
            &id,
            year,
            month,
            &f,
            after.as_ref(),
            sigillr_account::index::DRILLDOWN_PAGE,
        )
        .await
    {
        Ok(p) => p,
        Err(e) => return problem(&s, false, &org, index_problem(&e)),
    };
    let base = format!("/o/{org}/former/{year}/{month:02}");
    let qs = filter_qs(&f);
    let commit = page.commit.to_string();
    let rows = former_lines(&page);
    let p = FormerMonthPage {
        nav: Nav::of(&s),
        filters: filter_links(&base, &f),
        up: with_qs(&format!("/o/{org}/former/{year}"), &qs),
        cause: rows.iter().any(|r| r.vouched_until.is_some()),
        rows,
        next: page
            .next
            .as_ref()
            .map(|n| with_qs(&with_qs(&base, &qs), &format!("after={}", enc(n)))),
        label: format!("{year}-{month:02}"),
        org,
        name,
        commit: commit_prefix(&commit),
    };
    found(
        &p,
        sigillr_api::cache::max_age(s.api.cache_max_age, OffsetDateTime::now_utc(), &[]),
        &commit,
    )
}

/// One member search hit, as shown (never a pseudonym).
pub(crate) struct HitLine {
    pub(crate) user_id: String,
    pub(crate) href: String,
    pub(crate) state: String,
}

#[derive(Template)]
#[template(path = "public/org_find.html")]
pub(crate) struct FindPage {
    pub(crate) nav: Nav,
    pub(crate) org: String,
    pub(crate) name: String,
    pub(crate) q: String,
    pub(crate) scopes: Vec<FilterLink>,
    pub(crate) hits: Vec<HitLine>,
    pub(crate) next: Option<String>,
    pub(crate) commit: String,
}

/// The search's query.
#[derive(Debug, Default, Deserialize)]
pub(crate) struct FindQuery {
    #[serde(default)]
    q: Option<String>,
    #[serde(default)]
    scope: Option<String>,
    #[serde(default)]
    after: Option<String>,
}

fn hit_line(h: &sigillr_account::index::MemberHit) -> HitLine {
    let state = match &h.state {
        HitState::Current { admin, since } => format!(
            "current member, {}, since {}",
            if *admin { "admin" } else { "member" },
            day(*since)
        ),
        HitState::Former {
            from,
            to,
            how,
            was_admin,
        } => format!(
            "former {}, {} to {}, {}",
            if *was_admin { "admin" } else { "member" },
            day(*from),
            day(*to),
            how_text(how.as_str())
        ),
    };
    HitLine {
        href: lookup_target(h.user_id.as_str()),
        user_id: h.user_id.as_str().to_owned(),
        state,
    }
}

/// `GET /o/{org}/find?q=&scope=current|former|both&after=`: the member search (R-7).
pub(crate) async fn find(
    State(s): State<PublicState>,
    org: Result<Path<String>, PathRejection>,
    q: Result<Query<FindQuery>, QueryRejection>,
) -> Response {
    let Ok(Path(org)) = org else {
        return refused(&s, false, Problem::invalid_user_id().detail);
    };
    let org = org.to_lowercase();
    let q = q.map(|Query(q)| q).unwrap_or_default();
    let (scope, scope_word) = match q.scope.as_deref().unwrap_or("both") {
        "current" => (Scope::Current, "current"),
        "former" => (Scope::Former, "former"),
        "both" | "" => (Scope::Both, "both"),
        _ => {
            return refused(
                &s,
                false,
                "The scope is current, former or both.".to_owned(),
            );
        }
    };
    let text = q.q.clone().unwrap_or_default();
    if text.trim().chars().count() < sigillr_account::index::MEMBER_QUERY_MIN {
        return refused(&s, false, "Type at least 2 characters.".to_owned());
    }
    let after = match q.after.as_deref().map(str::trim).filter(|a| !a.is_empty()) {
        None => None,
        Some(a) => match MemberCursor::parse(a) {
            Some(c) => Some(c),
            None => return refused(&s, false, Problem::bad_cursor().detail),
        },
    };
    let (index, id, name) = match checked_org(&s, &org).await {
        Ok(x) => x,
        Err(r) => return r,
    };
    let cutoff =
        sigillr_api::directory::cutoff_at(OffsetDateTime::now_utc(), s.api.directory.probation);
    let page = match index
        .search_members(
            &id,
            &text,
            scope,
            after.as_ref(),
            sigillr_account::index::DRILLDOWN_PAGE,
            cutoff,
        )
        .await
    {
        Ok(p) => p,
        Err(sigillr_account::index::IndexError::QueryTooShort) => {
            return refused(&s, false, "Type at least 2 characters.".to_owned());
        }
        Err(sigillr_account::index::IndexError::QueryTooLong) => {
            return refused(&s, false, "Type at most 32 characters.".to_owned());
        }
        Err(e) => return problem(&s, false, &org, index_problem(&e)),
    };
    let base = format!("/o/{org}/find?q={}", enc(text.trim()));
    let scopes = [
        ("Current and former", "both"),
        ("Current", "current"),
        ("Former", "former"),
    ]
    .into_iter()
    .map(|(t, w)| FilterLink {
        text: t,
        href: format!("{base}&scope={w}"),
        current: w == scope_word,
    })
    .collect();
    let commit = page.commit.to_string();
    let p = FindPage {
        nav: Nav::of(&s),
        next: page
            .next
            .as_ref()
            .map(|n| format!("{base}&scope={scope_word}&after={}", enc(n))),
        hits: page.hits.iter().map(hit_line).collect(),
        q: text.trim().to_owned(),
        scopes,
        org,
        name,
        commit: commit_prefix(&commit),
    };
    found(
        &p,
        sigillr_api::cache::max_age(s.api.cache_max_age, OffsetDateTime::now_utc(), &[]),
        &commit,
    )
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

    /// FTR-034 R-9: admins first with the since column, the joined filter links, and Next
    /// keeping the filter. (The API's `members` route is unchanged: it pages by user_id.)
    #[test]
    fn org_page_shows_since_and_the_joined_filter() {
        let page = MembersPage {
            members: vec![
                Member {
                    user_id: "zed".to_owned(),
                    since: datetime!(2026-11-20 10:00 UTC),
                    admin: true,
                },
                Member {
                    user_id: "amy".to_owned(),
                    since: datetime!(2026-11-25 10:00 UTC),
                    admin: false,
                },
            ],
            next: Some("1:amy".to_owned()),
            registry_commit: "0123456789abcdef".to_owned(),
        };
        let html = OrgPage::of(nav(), "acme", "Acme".to_owned(), &page, true)
            .with_joined(Some("30d"))
            .render()
            .unwrap();
        let zed = html.find(r#"href="/id/zed">zed</a>"#).expect("zed");
        let amy = html.find(r#"href="/id/amy">amy</a>"#).expect("amy");
        assert!(zed < amy, "admins first");
        assert!(html.contains("Member since (UTC)"), "{html}");
        assert!(html.contains("2026-11-20"), "{html}");
        assert!(
            html.contains(r#"href="/o/acme?joined=30d" aria-current="page""#),
            "{html}"
        );
        assert!(html.contains(r#"href="/o/acme?joined=1y""#), "{html}");
        assert!(
            html.contains(r#"href="/o/acme?after=1:amy&#38;joined=30d" rel="next""#),
            "{html}"
        );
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
                    reason: "removed".to_owned(),
                    vouched_until: datetime!(2026-03-04 10:00 UTC),
                },
                sigillr_api::answer::FormerMember {
                    user_id: "carol".to_owned(),
                    from: datetime!(2026-01-03 10:00 UTC),
                    to: datetime!(2026-03-01 10:00 UTC),
                    how: "ended".to_owned(),
                    reason: "ended".to_owned(),
                    vouched_until: datetime!(2026-03-01 10:00 UTC),
                },
                sigillr_api::answer::FormerMember {
                    user_id: "alice".to_owned(),
                    from: datetime!(2026-01-01 10:00 UTC),
                    to: datetime!(2026-02-01 10:00 UTC),
                    how: "left".to_owned(),
                    reason: "left".to_owned(),
                    vouched_until: datetime!(2026-02-01 10:00 UTC),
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
            html.contains(r#"href="/o/acme?after=zed&#38;former_after=123:alice:4""#),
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

    /// FTR-036 R-1: the public former members show the reason of each removal, and a `Vouched
    /// until (UTC)` column only when one was for cause.
    #[test]
    fn public_former_members_show_reason() {
        let members = MembersPage {
            members: vec![],
            next: None,
            registry_commit: "0123456789abcdef".to_owned(),
        };
        let row = |u: &str, how: &str, reason: &str, until| sigillr_api::answer::FormerMember {
            user_id: u.to_owned(),
            from: datetime!(2026-01-01 10:00 UTC),
            to: datetime!(2026-03-04 10:00 UTC),
            how: how.to_owned(),
            reason: reason.to_owned(),
            vouched_until: until,
        };
        let to = datetime!(2026-03-04 10:00 UTC);
        let page = |rows| FormerMembersPage {
            former_members: rows,
            next: None,
            registry_commit: "0123456789abcdef".to_owned(),
        };
        let without = page(vec![
            row("anna", "removed", "removed", to),
            row("bea", "removed", "left", to),
            row("cy", "removed", "ended", to),
            row("dan", "ended", "ended", to),
            row("eve", "left", "left", to),
        ]);
        let html = OrgPage::of(nav(), "acme", "Acme".to_owned(), &members, true)
            .with_former(&without, None)
            .render()
            .unwrap();
        assert!(html.contains("removed by an admin"), "{html}");
        assert!(html.contains("removed: identity ended"), "{html}");
        assert!(html.contains(">identity ended<"), "{html}");
        assert_eq!(html.matches(">left<").count(), 2, "{html}");
        assert!(!html.contains("Vouched until"), "{html}");
        let with = page(vec![
            row("anna", "removed", "removed", to),
            row(
                "fay",
                "removed",
                "for_cause",
                datetime!(2026-02-20 00:00 UTC),
            ),
        ]);
        let html = OrgPage::of(nav(), "acme", "Acme".to_owned(), &members, true)
            .with_former(&with, None)
            .render()
            .unwrap();
        assert!(html.contains("removed for cause"), "{html}");
        assert!(html.contains("Vouched until (UTC)"), "{html}");
        assert!(html.contains("2026-02-20 00:00:00"), "{html}");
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
            timeline: None,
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
            timeline: None,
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
