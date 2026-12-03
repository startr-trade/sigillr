//! The public directory (FEAT-047): the most used tags, the active identities carrying a tag,
//! and a search of pseudonyms by the start of their words, a page at a time. They read the
//! index and are not lookups: a mirror answers `409 not_served_by_a_mirror` to them. The three
//! routes are behind the `Class::Directory` rate limit; the rpcs check it themselves.

#![allow(
    clippy::result_large_err,
    reason = "Problem is the error the Design names; an error answer is rare and leaves at once"
)]

use axum::extract::{Path, Query, RawQuery, State};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};
/// How a tag is folded into its browse key (for the pages' links).
pub use sigillr_index::directory::fold::fold_tag;
use sigillr_index::{Entry as IndexEntry, IndexError, Page};
use sigillr_model::{Kind as ModelKind, Proofing as ModelProofing, UserId};
use time::OffsetDateTime;
use utoipa::{IntoParams, ToSchema};
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

use crate::ApiState;
use crate::answer::{IdentityKind, Problem, Proofing};
use crate::cache::max_age;
use crate::fresh::{fresh, index_problem};
use crate::lookup::Answer;

/// The longest folded tag a route takes, in characters.
pub const TAG_MAX_CHARS: usize = 64;
/// The longest search query a route takes, in bytes.
pub const QUERY_MAX_BYTES: usize = 128;
/// Tags `GET /v1/directory/tags` lists when `limit` is not given.
pub const TAGS_DEFAULT_LIMIT: u32 = 50;
/// The most tags `GET /v1/directory/tags` lists; a larger `limit` is clamped to it.
pub const TAGS_MAX_LIMIT: u32 = 200;

/// The default of `DirectoryConfig::facet_scan_max` (FTR-035).
pub const DEFAULT_FACET_SCAN_MAX: u32 = 50_000;
/// The most `also` tags a selection takes (FTR-035).
pub const ALSO_MAX: usize = 2;

pub use sigillr_index::directory::tag_kind::{TagKind, aggregate_min, combo_min, tag_kind};

/// The page sizes of the list routes (`SIGILLR_DIRECTORY_PAGE_SIZE`,
/// `SIGILLR_DIRECTORY_MAX_PAGE_SIZE`) and the probation period (`SIGILLR_DIRECTORY_PROBATION`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DirectoryConfig {
    /// Entries a page holds when `limit` is not given.
    pub page_size: u32,
    /// The most entries a page holds; a larger `limit` is clamped to it.
    pub max_page_size: u32,
    /// How long a new identity stays out of listings and tag counts, counted from its
    /// publication; zero: no probation (FTR-031).
    pub probation: std::time::Duration,
    /// The most identities the smallest tag of a selection may hold for its facets to be
    /// counted (`SIGILLR_DIRECTORY_FACET_SCAN_MAX`, FTR-035).
    pub facet_scan_max: u32,
}

impl Default for DirectoryConfig {
    fn default() -> DirectoryConfig {
        DirectoryConfig {
            page_size: 50,
            max_page_size: 100,
            // Zero: tests and benches that build the struct by hand see every identity.
            probation: std::time::Duration::ZERO,
            facet_scan_max: DEFAULT_FACET_SCAN_MAX,
        }
    }
}

/// The creation time at or before which an identity is listed: `now - probation`, or `None`
/// (no cutoff) when `probation` is zero. Never earlier than the Unix epoch.
pub(crate) fn cutoff_at(
    now: OffsetDateTime,
    probation: std::time::Duration,
) -> Option<OffsetDateTime> {
    if probation.is_zero() {
        return None;
    }
    let secs = i64::try_from(probation.as_secs()).unwrap_or(i64::MAX);
    let cutoff = now.unix_timestamp().saturating_sub(secs).max(0);
    Some(OffsetDateTime::from_unix_timestamp(cutoff).unwrap_or(OffsetDateTime::UNIX_EPOCH))
}

/// When an identity created at `created` is listed in the directory: `created + probation`.
pub fn listed_from(created: OffsetDateTime, probation: std::time::Duration) -> OffsetDateTime {
    created.saturating_add(time::Duration::try_from(probation).unwrap_or(time::Duration::MAX))
}

fn cutoff(s: &ApiState) -> Option<OffsetDateTime> {
    cutoff_at(OffsetDateTime::now_utc(), s.directory.probation)
}

/// A cursor this API did not give.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CursorError;

/// The opaque cursor of a page that follows `id`: base64url, no padding, of its UTF-8.
pub fn encode_cursor(id: &UserId) -> String {
    URL_SAFE_NO_PAD.encode(id.as_str())
}

/// The user_id a cursor names, or [`CursorError`].
pub fn decode_cursor(s: &str) -> Result<UserId, CursorError> {
    let bytes = URL_SAFE_NO_PAD.decode(s).map_err(|_| CursorError)?;
    let text = String::from_utf8(bytes).map_err(|_| CursorError)?;
    UserId::from_registry(&text).map_err(|_| CursorError)
}

/// One identity of a directory list.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct Entry {
    /// The user_id.
    pub user_id: String,
    /// The pseudonym; absent for an identity with none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pseudonym: Option<String>,
    /// Person or organisation.
    pub kind: IdentityKind,
    /// The tags, as the identity's record holds them.
    pub tags: Vec<String>,
    /// The proofing level, as the record says.
    pub proofing: Proofing,
    /// The path of the identity's generated icon.
    pub icon: String,
}

impl From<&IndexEntry> for Entry {
    fn from(e: &IndexEntry) -> Entry {
        Entry {
            user_id: e.user_id.as_str().to_owned(),
            pseudonym: e.pseudonym.clone(),
            kind: match e.kind {
                ModelKind::Person => IdentityKind::Person,
                ModelKind::Organisation => IdentityKind::Organisation,
            },
            tags: e.tags.clone(),
            // verified only while its proof stands, whatever the stored level (DEF-042)
            proofing: match (e.proofing, e.proof_expires_at) {
                (ModelProofing::Verified, Some(end)) if end > OffsetDateTime::now_utc() => {
                    Proofing::Verified
                }
                _ => Proofing::SelfAsserted,
            },
            icon: format!("/icons/v1/{}.svg", e.user_id.as_str()),
        }
    }
}

/// One page of a directory list.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct EntryPage {
    /// The identities, by user_id.
    pub items: Vec<Entry>,
    /// The cursor of the next page (pass it as `after`); null on the last page.
    #[schema(required = true)]
    pub next: Option<String>,
    /// The registry commit the answer was read at (40 hex).
    pub registry_commit: String,
    /// True when a combination of tags holds fewer identities than its threshold, so none is
    /// listed (FTR-035); left out when false.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub suppressed: bool,
}

/// A tag and how many active identities carry it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct TagCount {
    /// The folded tag.
    pub tag: String,
    /// Active identities carrying it.
    pub count: u64,
}

/// The answer to `GET /v1/directory/tags`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct TagCounts {
    /// The tags, most used first, then by tag.
    pub tags: Vec<TagCount>,
    /// The registry commit the answer was read at (40 hex).
    pub registry_commit: String,
}

/// The query of `GET /v1/directory/tags`.
#[derive(Debug, Default, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct TagsQuery {
    /// Tags to list: 1 or more, default 50, above 200 read as 200.
    pub limit: Option<String>,
}

/// The query of `GET /v1/directory/tags/{tag}`.
#[derive(Debug, Default, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct ByTagQuery {
    /// `person` or `organisation`; absent: both.
    pub kind: Option<String>,
    /// The `next` of the previous page.
    pub after: Option<String>,
    /// Entries per page: 1 or more, default 50, above the maximum (100) read as the maximum.
    pub limit: Option<String>,
}

/// The query of `GET /v1/directory/search`.
#[derive(Debug, Default, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct SearchQuery {
    /// The words to find, each matched against the start of a pseudonym's words; at most 128
    /// bytes, every word used at least 2 characters.
    pub q: Option<String>,
    /// `person` or `organisation`; absent: both.
    pub kind: Option<String>,
    /// The `next` of the previous page.
    pub after: Option<String>,
    /// Entries per page: 1 or more, default 50, above the maximum (100) read as the maximum.
    pub limit: Option<String>,
}

/// `limit` as a count: absent is `default`; not a whole number or 0 is `bad_limit`; above
/// `max` it is clamped.
pub fn limit_of(limit: Option<&str>, default: u32, max: u32) -> Result<u32, Problem> {
    match limit.map(str::trim) {
        None | Some("") => Ok(default.min(max)),
        Some(t) => match t.parse::<u64>() {
            Ok(0) | Err(_) => Err(Problem::bad_limit()),
            Ok(n) => Ok(u32::try_from(n.min(u64::from(max))).unwrap_or(max)),
        },
    }
}

/// `kind` as a filter: absent or empty is both; `person` or `organisation`, else `bad_kind`.
pub fn kind_of(kind: Option<&str>) -> Result<Option<ModelKind>, Problem> {
    match kind.map(str::trim) {
        None | Some("") => Ok(None),
        Some("person") => Ok(Some(ModelKind::Person)),
        Some("organisation") => Ok(Some(ModelKind::Organisation)),
        Some(_) => Err(Problem::bad_kind()),
    }
}

/// `after` as the user_id it names: absent or empty is the first page; else a cursor this API
/// gave, or `bad_cursor`.
pub fn after_of(after: Option<&str>) -> Result<Option<UserId>, Problem> {
    match after.map(str::trim).filter(|a| !a.is_empty()) {
        None => Ok(None),
        Some(a) => decode_cursor(a)
            .map(Some)
            .map_err(|_| Problem::bad_cursor()),
    }
}

/// `tag` folded as the browse key, or `invalid_tag` when it folds to nothing or to more than
/// 64 characters.
pub fn tag_of(tag: &str) -> Result<String, Problem> {
    let folded = fold_tag(tag);
    if folded.is_empty() || folded.chars().count() > TAG_MAX_CHARS {
        return Err(Problem::invalid_tag());
    }
    Ok(folded)
}

fn page(p: &Page<IndexEntry>) -> EntryPage {
    EntryPage {
        items: p.items.iter().map(Entry::from).collect(),
        next: p.next.as_ref().map(encode_cursor),
        registry_commit: p.commit.to_string(),
        suppressed: false,
    }
}

fn problem(e: &IndexError) -> Problem {
    match e {
        IndexError::QueryTooShort => Problem::query_too_short(),
        e => index_problem(e),
    }
}

fn cache(s: &ApiState) -> u32 {
    max_age(s.cache_max_age, OffsetDateTime::now_utc(), &[])
}

/// The most used tags: the answer and its cache lifetime. REST and gRPC share it.
pub async fn tags(s: &ApiState, limit: Option<&str>) -> Result<(TagCounts, u32), Problem> {
    let Some(index) = s.source.index() else {
        return Err(Problem::not_served_by_a_mirror());
    };
    let limit = limit_of(limit, TAGS_DEFAULT_LIMIT, TAGS_MAX_LIMIT)?;
    fresh(s).await?;
    // The thresholds (FTR-035) drop tags from the top of the list, so ask for the longest list and
    // cut it after.
    let (tags, commit) = index
        .directory_top_tags(TAGS_MAX_LIMIT, cutoff(s))
        .await
        .map_err(|e| problem(&e))?;
    Ok((
        TagCounts {
            tags: tags
                .into_iter()
                .map(|(tag, n)| TagCount {
                    count: u64::try_from(n).unwrap_or(0),
                    tag,
                })
                .filter(|t| t.count >= aggregate_min(&t.tag))
                .take(limit as usize)
                .collect(),
            registry_commit: commit.to_string(),
        },
        cache(s),
    ))
}

/// One page of the active identities carrying `tag`: the answer and its cache lifetime. REST,
/// gRPC and the pages share it.
pub async fn by_tag(
    s: &ApiState,
    tag: &str,
    kind: Option<&str>,
    after: Option<&str>,
    limit: Option<&str>,
) -> Result<(EntryPage, u32), Problem> {
    by_tag_also(s, tag, &[], kind, after, limit).await
}

/// The `also` tags of a selection: every value of `values`, folded, without a repeat or the
/// path tag `path_tag`. A value that folds to nothing or is over 64 characters is `invalid_tag`;
/// more than two is `too_many_tags`.
pub fn also_list<'a>(
    values: impl IntoIterator<Item = &'a str>,
    path_tag: &str,
) -> Result<Vec<String>, Problem> {
    let path_tag = fold_tag(path_tag);
    let mut out: Vec<String> = Vec::new();
    for v in values {
        let t = tag_of(v)?;
        if t != path_tag && !out.contains(&t) {
            out.push(t);
        }
    }
    if out.len() > ALSO_MAX {
        return Err(Problem::too_many_tags());
    }
    Ok(out)
}

/// The `also` values of a raw query string (`also=a&also=b&after=…`), as `also_list` reads
/// them; an undecodable query is `invalid_tag`.
pub fn also_of(raw_query: Option<&str>, path_tag: &str) -> Result<Vec<String>, Problem> {
    let Some(raw) = raw_query else {
        return Ok(Vec::new());
    };
    let pairs: Vec<(String, String)> =
        serde_urlencoded::from_str(raw).map_err(|_| Problem::invalid_tag())?;
    also_list(
        pairs
            .iter()
            .filter(|(k, _)| k == "also")
            .map(|(_, v)| v.as_str()),
        path_tag,
    )
}

/// One page of the active identities carrying `tag` and every tag of `also` (already folded by
/// `also_of`): the answer and its cache lifetime. A combination below its threshold lists no one
/// and says `suppressed`. REST, gRPC and the pages share it.
pub async fn by_tag_also(
    s: &ApiState,
    tag: &str,
    also: &[String],
    kind: Option<&str>,
    after: Option<&str>,
    limit: Option<&str>,
) -> Result<(EntryPage, u32), Problem> {
    let Some(index) = s.source.index() else {
        return Err(Problem::not_served_by_a_mirror());
    };
    let tag = tag_of(tag)?;
    let also = also_list(also.iter().map(String::as_str), &tag)?;
    let kind = kind_of(kind)?;
    let after = after_of(after)?;
    let limit = limit_of(limit, s.directory.page_size, s.directory.max_page_size)?;
    fresh(s).await?;
    let mut selection = vec![tag];
    selection.extend(also);
    let p = index
        .directory_by_tags(&selection, kind, after.as_ref(), limit, cutoff(s))
        .await
        .map_err(|e| problem(&e))?;
    let mut body = page(&p.page);
    body.suppressed = p.suppressed;
    Ok((body, cache(s)))
}

/// A tag that narrows a selection, with the identities that would remain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct FacetCount {
    /// The folded tag.
    pub tag: String,
    /// Listed identities carrying the selection and this tag.
    pub count: u64,
}

/// The answer to `GET /v1/directory/tags/{tag}/facets`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct FacetAnswer {
    /// The selection: the tag and its `also` tags, folded.
    pub tags: Vec<String>,
    /// The size of the selection; null under its threshold or when it is too broad.
    #[schema(required = true)]
    pub total: Option<u64>,
    /// The narrowing tags: the best 30 by count then tag, each at or above its threshold; none
    /// when three tags are selected or the selection is too broad.
    pub facets: Vec<FacetCount>,
    /// The smallest tag of the selection holds more identities than the scan limit
    /// (`SIGILLR_DIRECTORY_FACET_SCAN_MAX`): nothing was counted.
    pub too_broad: bool,
    /// The registry commit the answer was read at (40 hex).
    pub registry_commit: String,
}

/// A country and how many listed identities carry its tag.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct CountryCount {
    /// The ISO 3166-1 alpha-2 code, upper case.
    pub code: String,
    /// Listed identities carrying the country's `geo:` tag.
    pub count: u64,
}

/// The answer to `GET /v1/directory/countries`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct CountryCounts {
    /// The countries with at least 10 listed identities, most first, then by code.
    pub countries: Vec<CountryCount>,
    /// The registry commit the answer was read at (40 hex).
    pub registry_commit: String,
}

/// The tags that narrow the selection `tag` + `also`: the answer and its cache lifetime. REST,
/// gRPC and the pages share it.
pub async fn facets(
    s: &ApiState,
    tag: &str,
    also: &[String],
) -> Result<(FacetAnswer, u32), Problem> {
    let Some(index) = s.source.index() else {
        return Err(Problem::not_served_by_a_mirror());
    };
    let tag = tag_of(tag)?;
    let also = also_list(also.iter().map(String::as_str), &tag)?;
    fresh(s).await?;
    let mut selection = vec![tag];
    selection.extend(also);
    let f = index
        .directory_facets(&selection, cutoff(s), s.directory.facet_scan_max)
        .await
        .map_err(|e| problem(&e))?;
    Ok((
        FacetAnswer {
            tags: selection,
            total: f.total,
            facets: f
                .facets
                .into_iter()
                .map(|x| FacetCount {
                    tag: x.tag,
                    count: x.count,
                })
                .collect(),
            too_broad: f.too_broad,
            registry_commit: f.commit.to_string(),
        },
        cache(s),
    ))
}

/// The countries with at least 10 listed identities: the answer and its cache lifetime. REST,
/// gRPC and the pages share it.
pub async fn countries(s: &ApiState) -> Result<(CountryCounts, u32), Problem> {
    let Some(index) = s.source.index() else {
        return Err(Problem::not_served_by_a_mirror());
    };
    fresh(s).await?;
    let (rows, commit) = index
        .directory_country_counts(cutoff(s))
        .await
        .map_err(|e| problem(&e))?;
    Ok((
        CountryCounts {
            countries: rows
                .into_iter()
                .map(|c| CountryCount {
                    code: c.code,
                    count: c.count,
                })
                .collect(),
            registry_commit: commit.to_string(),
        },
        cache(s),
    ))
}

/// One page of the active identities whose pseudonym matches `q`: the answer and its cache
/// lifetime. REST, gRPC and the pages share it.
pub async fn search(
    s: &ApiState,
    q: Option<&str>,
    kind: Option<&str>,
    after: Option<&str>,
    limit: Option<&str>,
) -> Result<(EntryPage, u32), Problem> {
    let Some(index) = s.source.index() else {
        return Err(Problem::not_served_by_a_mirror());
    };
    let Some(q) = q else {
        return Err(Problem::query_too_short());
    };
    if q.len() > QUERY_MAX_BYTES {
        return Err(Problem::query_too_long());
    }
    let kind = kind_of(kind)?;
    let after = after_of(after)?;
    let limit = limit_of(limit, s.directory.page_size, s.directory.max_page_size)?;
    fresh(s).await?;
    let p = index
        .directory_search(q, kind, after.as_ref(), limit, cutoff(s))
        .await
        .map_err(|e| problem(&e))?;
    Ok((page(&p), cache(s)))
}

/// The directory's REST routes, for [`crate::api`] to merge (and [`crate::router`] to put
/// behind the `Class::Directory` limit).
pub fn routes() -> OpenApiRouter<ApiState> {
    OpenApiRouter::new()
        .routes(routes!(list_tags))
        .routes(routes!(list_by_tag))
        .routes(routes!(list_facets))
        .routes(routes!(list_countries))
        .routes(routes!(search_directory))
}

/// List the most used directory tags.
///
/// The tags active identities carry, most used first, then by tag, with their counts.
/// Identities published less than the probation period ago are neither listed nor counted;
/// lookups still answer.
#[utoipa::path(
    get,
    path = "/v1/directory/tags",
    tag = "directory",
    operation_id = "list_tags",
    params(TagsQuery),
    responses(
        (status = 200, description = "The most used tags", body = TagCounts,
         headers(
             ("Cache-Control" = String, description = "`public, max-age=<cache_max_age>`"),
             ("Sigillr-Registry-Commit" = String, description = "The registry commit read at")
         )),
        (status = 400, description = "`bad_limit`", body = Problem,
         content_type = "application/problem+json"),
        (status = 409, description = "`not_served_by_a_mirror`", body = Problem,
         content_type = "application/problem+json"),
        (status = 429, description = "`rate_limited`", body = Problem,
         content_type = "application/problem+json",
         headers(("Retry-After" = u32, description = "Seconds until the client's window ends"))),
        (status = 503, description = "`index_behind`, `index_unavailable` or `registry_not_verified`", body = Problem,
         content_type = "application/problem+json",
         headers(
             ("Cache-Control" = String, description = "`no-store`"),
             ("Retry-After" = u32, description = "1 for `index_behind`, 5 for `index_unavailable`, 60 for `registry_not_verified`")
         ))
    )
)]
pub(crate) async fn list_tags(
    State(s): State<ApiState>,
    Query(q): Query<TagsQuery>,
) -> Result<Answer<TagCounts>, Problem> {
    let (body, n) = tags(&s, q.limit.as_deref()).await?;
    Ok(Answer::new(body.registry_commit.clone(), n, body))
}

/// List the active identities carrying a tag.
///
/// The active identities whose tags fold to `tag`, by user_id, a page at a time.
/// Identities published less than the probation period ago are neither listed nor counted;
/// lookups still answer.
#[utoipa::path(
    get,
    path = "/v1/directory/tags/{tag}",
    tag = "directory",
    operation_id = "list_by_tag",
    params(
        ("tag" = String, Path, description = "The tag, folded (NFKC, lower case, each run of spaces as `-`); percent-encoded as one path segment"),
        ("also" = Option<Vec<String>>, Query, style = Form, explode, description = "Up to two more tags the identities must carry as well (repeat the parameter); a third is `too_many_tags`. A combination holding fewer identities than its threshold (3; 10 with a `lang:` or `geo:` tag) lists none and answers `suppressed`"),
        ByTagQuery
    ),
    responses(
        (status = 200, description = "One page of identities", body = EntryPage,
         headers(
             ("Cache-Control" = String, description = "`public, max-age=<cache_max_age>`"),
             ("Sigillr-Registry-Commit" = String, description = "The registry commit read at")
         )),
        (status = 400, description = "`invalid_tag`, `too_many_tags`, `bad_cursor`, `bad_kind` or `bad_limit`", body = Problem,
         content_type = "application/problem+json"),
        (status = 409, description = "`not_served_by_a_mirror`", body = Problem,
         content_type = "application/problem+json"),
        (status = 429, description = "`rate_limited`", body = Problem,
         content_type = "application/problem+json",
         headers(("Retry-After" = u32, description = "Seconds until the client's window ends"))),
        (status = 503, description = "`index_behind`, `index_unavailable` or `registry_not_verified`", body = Problem,
         content_type = "application/problem+json",
         headers(
             ("Cache-Control" = String, description = "`no-store`"),
             ("Retry-After" = u32, description = "1 for `index_behind`, 5 for `index_unavailable`, 60 for `registry_not_verified`")
         ))
    )
)]
pub(crate) async fn list_by_tag(
    State(s): State<ApiState>,
    Path(tag): Path<String>,
    RawQuery(raw): RawQuery,
    Query(q): Query<ByTagQuery>,
) -> Result<Answer<EntryPage>, Problem> {
    let also = also_of(raw.as_deref(), &tag)?;
    let (body, n) = by_tag_also(
        &s,
        &tag,
        &also,
        q.kind.as_deref(),
        q.after.as_deref(),
        q.limit.as_deref(),
    )
    .await?;
    Ok(Answer::new(body.registry_commit.clone(), n, body))
}

/// Search the directory by pseudonym.
///
/// The active identities whose pseudonym has, for each of the first four words of `q`, a word
/// that starts with it (accents and case ignored), by user_id, a page at a time.
/// Identities published less than the probation period ago are neither listed nor counted;
/// lookups still answer.
#[utoipa::path(
    get,
    path = "/v1/directory/search",
    tag = "directory",
    operation_id = "search_directory",
    params(SearchQuery),
    responses(
        (status = 200, description = "One page of identities", body = EntryPage,
         headers(
             ("Cache-Control" = String, description = "`public, max-age=<cache_max_age>`"),
             ("Sigillr-Registry-Commit" = String, description = "The registry commit read at")
         )),
        (status = 400, description = "`query_too_short`, `query_too_long`, `bad_cursor`, `bad_kind` or `bad_limit`", body = Problem,
         content_type = "application/problem+json"),
        (status = 409, description = "`not_served_by_a_mirror`", body = Problem,
         content_type = "application/problem+json"),
        (status = 429, description = "`rate_limited`", body = Problem,
         content_type = "application/problem+json",
         headers(("Retry-After" = u32, description = "Seconds until the client's window ends"))),
        (status = 503, description = "`index_behind`, `index_unavailable` or `registry_not_verified`", body = Problem,
         content_type = "application/problem+json",
         headers(
             ("Cache-Control" = String, description = "`no-store`"),
             ("Retry-After" = u32, description = "1 for `index_behind`, 5 for `index_unavailable`, 60 for `registry_not_verified`")
         ))
    )
)]
pub(crate) async fn search_directory(
    State(s): State<ApiState>,
    Query(q): Query<SearchQuery>,
) -> Result<Answer<EntryPage>, Problem> {
    let (body, n) = search(
        &s,
        q.q.as_deref(),
        q.kind.as_deref(),
        q.after.as_deref(),
        q.limit.as_deref(),
    )
    .await?;
    Ok(Answer::new(body.registry_commit.clone(), n, body))
}

/// List the tags that narrow a selection.
///
/// For the tag and up to two `also` tags: the listed identities that carry them all, and the other
/// tags those identities carry, each with the identities that would remain. A count under its
/// threshold (3; 10 for a `lang:` or `geo:` tag) is left out. When the smallest tag holds more
/// identities than the scan limit, nothing is counted and `too_broad` is true.
#[utoipa::path(
    get,
    path = "/v1/directory/tags/{tag}/facets",
    tag = "directory",
    operation_id = "list_facets",
    params(
        ("tag" = String, Path, description = "The tag, folded; percent-encoded as one path segment"),
        ("also" = Option<Vec<String>>, Query, style = Form, explode, description = "Up to two more tags of the selection (repeat the parameter)")
    ),
    responses(
        (status = 200, description = "The narrowing tags", body = FacetAnswer,
         headers(
             ("Cache-Control" = String, description = "`public, max-age=<cache_max_age>`"),
             ("Sigillr-Registry-Commit" = String, description = "The registry commit read at")
         )),
        (status = 400, description = "`invalid_tag` or `too_many_tags`", body = Problem,
         content_type = "application/problem+json"),
        (status = 409, description = "`not_served_by_a_mirror`", body = Problem,
         content_type = "application/problem+json"),
        (status = 429, description = "`rate_limited`", body = Problem,
         content_type = "application/problem+json",
         headers(("Retry-After" = u32, description = "Seconds until the client's window ends"))),
        (status = 503, description = "`index_behind`, `index_unavailable` or `registry_not_verified`", body = Problem,
         content_type = "application/problem+json",
         headers(
             ("Cache-Control" = String, description = "`no-store`"),
             ("Retry-After" = u32, description = "1 for `index_behind`, 5 for `index_unavailable`, 60 for `registry_not_verified`")
         ))
    )
)]
pub(crate) async fn list_facets(
    State(s): State<ApiState>,
    Path(tag): Path<String>,
    RawQuery(raw): RawQuery,
) -> Result<Answer<FacetAnswer>, Problem> {
    let also = also_of(raw.as_deref(), &tag)?;
    let (body, n) = facets(&s, &tag, &also).await?;
    Ok(Answer::new(body.registry_commit.clone(), n, body))
}

/// List the countries of the directory.
///
/// The countries (`geo:` tags) with at least 10 listed identities, most first, then by code.
/// Identities published less than the probation period ago are not counted.
#[utoipa::path(
    get,
    path = "/v1/directory/countries",
    tag = "directory",
    operation_id = "list_countries",
    responses(
        (status = 200, description = "The countries", body = CountryCounts,
         headers(
             ("Cache-Control" = String, description = "`public, max-age=<cache_max_age>`"),
             ("Sigillr-Registry-Commit" = String, description = "The registry commit read at")
         )),
        (status = 409, description = "`not_served_by_a_mirror`", body = Problem,
         content_type = "application/problem+json"),
        (status = 429, description = "`rate_limited`", body = Problem,
         content_type = "application/problem+json",
         headers(("Retry-After" = u32, description = "Seconds until the client's window ends"))),
        (status = 503, description = "`index_behind`, `index_unavailable` or `registry_not_verified`", body = Problem,
         content_type = "application/problem+json",
         headers(
             ("Cache-Control" = String, description = "`no-store`"),
             ("Retry-After" = u32, description = "1 for `index_behind`, 5 for `index_unavailable`, 60 for `registry_not_verified`")
         ))
    )
)]
pub(crate) async fn list_countries(
    State(s): State<ApiState>,
) -> Result<Answer<CountryCounts>, Problem> {
    let (body, n) = countries(&s).await?;
    Ok(Answer::new(body.registry_commit.clone(), n, body))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn probation_cutoff_is_now_minus_the_period() {
        let now = OffsetDateTime::from_unix_timestamp(1_795_000_000).unwrap();
        let seven_days = std::time::Duration::from_secs(7 * 86_400);
        assert_eq!(
            cutoff_at(now, seven_days),
            Some(OffsetDateTime::from_unix_timestamp(1_795_000_000 - 604_800).unwrap())
        );
        // A period longer than the clock's age stops at the epoch, never before it.
        assert_eq!(
            cutoff_at(now, std::time::Duration::from_secs(u64::MAX / 2)),
            Some(OffsetDateTime::UNIX_EPOCH)
        );
        assert_eq!(listed_from(now, seven_days), now + time::Duration::days(7));
    }

    #[test]
    fn zero_probation_has_no_cutoff() {
        let now = OffsetDateTime::from_unix_timestamp(1_795_000_000).unwrap();
        assert_eq!(cutoff_at(now, std::time::Duration::ZERO), None);
        assert_eq!(listed_from(now, std::time::Duration::ZERO), now);
    }

    #[test]
    fn cursor_round_trips_and_refuses_garbage() {
        let id = UserId::from_registry("ada-lovelace").unwrap();
        let c = encode_cursor(&id);
        assert_eq!(c, "YWRhLWxvdmVsYWNl");
        assert_eq!(decode_cursor(&c), Ok(id));
        for bad in ["!!", "YWRh=", "QWRh", "_w"] {
            assert_eq!(decode_cursor(bad), Err(CursorError), "{bad}");
        }
    }

    #[test]
    fn also_of_folds_dedupes_and_counts() {
        let code = |r: Result<Vec<String>, Problem>| r.map_err(|p| p.code);
        assert_eq!(also_of(None, "rust").ok(), Some(vec![]));
        assert_eq!(
            also_of(Some("also=Go&also=geo%3ADE&after=x"), "rust").ok(),
            Some(vec!["go".to_owned(), "geo:de".to_owned()])
        );
        // The path tag and a repeat are dropped, so a third `also` can still fit.
        assert_eq!(
            also_of(Some("also=rust&also=go&also=GO&also=chess"), "Rust").ok(),
            Some(vec!["go".to_owned(), "chess".to_owned()])
        );
        assert_eq!(
            code(also_of(Some("also=a&also=b&also=c"), "rust")),
            Err("too_many_tags".to_owned())
        );
        assert_eq!(
            code(also_of(Some("also="), "rust")),
            Err("invalid_tag".to_owned())
        );
    }

    #[test]
    fn limits_kinds_and_tags() {
        assert_eq!(limit_of(None, 50, 100).ok(), Some(50));
        assert_eq!(limit_of(Some("1000"), 50, 100).ok(), Some(100));
        assert_eq!(limit_of(Some("7"), 50, 100).ok(), Some(7));
        for bad in ["0", "x", "-1", "1.5"] {
            assert_eq!(
                limit_of(Some(bad), 50, 100).map_err(|p| p.code),
                Err("bad_limit".to_owned())
            );
        }
        assert_eq!(kind_of(Some("person")).ok(), Some(Some(ModelKind::Person)));
        assert_eq!(kind_of(None).ok(), Some(None));
        assert_eq!(
            kind_of(Some("robot")).map_err(|p| p.code),
            Err("bad_kind".to_owned())
        );
        assert_eq!(tag_of("C#").ok(), Some("c#".to_owned()));
        assert_eq!(
            tag_of("  ").map_err(|p| p.code),
            Err("invalid_tag".to_owned())
        );
        assert_eq!(
            tag_of(&"x".repeat(65)).map_err(|p| p.code),
            Err("invalid_tag".to_owned())
        );
    }
}
