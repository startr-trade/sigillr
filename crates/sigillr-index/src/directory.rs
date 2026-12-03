//! FEAT-047: the directory (browse by tag, search by pseudonym).
//!
//! The projection writes three tables for each `active` identity: `identity_tags` (one row per
//! folded tag), `tag_counts` (identities per folded tag) and `search_terms` (one row per folded
//! word of the pseudonym). An identity that is not active, or has no `identity.yaml` at head,
//! has no rows, so it leaves the directory in the commit that changes it. The queries read one
//! snapshot each and return the commit they read at, also for an empty page.

pub mod fold;
pub mod tag_kind;

use std::collections::{BTreeMap, BTreeSet};

use sigillr_model::{CommitId, IdentityStatus, Kind, Proofing, UserId};
use sigillr_pg::{GenericClient, Pool, Row};
use sigillr_store::IdentityDir;
use time::OffsetDateTime;

use crate::IndexError;
use crate::core::{corrupt, user_id, word, word_of};
use crate::schema::commit_id;
use fold::{fold_search_terms, fold_tag};

/// The page length used when none is given.
pub const DEFAULT_LIMIT: u32 = 50;
/// The longest page of `by_tag` and `search`.
pub const MAX_LIMIT: u32 = 100;
/// The longest list of `top_tags`.
pub const MAX_TAGS_LIMIT: u32 = 200;
/// The shortest search term used.
pub const MIN_TERM_CHARS: usize = 2;
/// The most query terms used.
pub const MAX_QUERY_TERMS: usize = 4;

/// One identity of a directory list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// The identity.
    pub user_id: UserId,
    /// Its pseudonym, if it has one.
    pub pseudonym: Option<String>,
    /// Person or organisation.
    pub kind: Kind,
    /// Its tags as stored in `identity.yaml` (not folded).
    pub tags: Vec<String>,
    /// Its proofing level, as stored.
    pub proofing: Proofing,
    /// When its proof ends, if it has one: a reader treats a proof past this as lapsed
    /// (DEF-042).
    pub proof_expires_at: Option<OffsetDateTime>,
}

/// One page of a list, ordered by user_id.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Page<T> {
    /// The items.
    pub items: Vec<T>,
    /// The last user_id returned when the page was full, else `None`.
    pub next: Option<UserId>,
    /// The commit read at.
    pub commit: CommitId,
}

/// Deletes the directory rows of `ids` and takes their tags off the counts (a count that
/// reaches 0 is deleted).
pub(crate) async fn delete(tx: &impl GenericClient, ids: &[UserId]) -> Result<(), IndexError> {
    if ids.is_empty() {
        return Ok(());
    }
    let ids: Vec<&str> = ids.iter().map(UserId::as_str).collect();
    let st = tx
        .prepare_cached(
            "WITH gone AS (DELETE FROM identity_tags WHERE user_id = ANY($1::text[]) RETURNING tag), \
             c AS (SELECT tag, count(*)::int AS n FROM gone GROUP BY tag) \
             UPDATE tag_counts t SET n = t.n - c.n FROM c WHERE t.tag = c.tag",
        )
        .await?;
    tx.execute(&st, &[&ids]).await?;
    let st = tx
        .prepare_cached("DELETE FROM tag_counts WHERE n <= 0")
        .await?;
    tx.execute(&st, &[]).await?;
    let st = tx
        .prepare_cached("DELETE FROM search_terms WHERE user_id = ANY($1::text[])")
        .await?;
    tx.execute(&st, &[&ids]).await?;
    Ok(())
}

/// Inserts the directory rows of each active identity of `dirs`: its folded tags, de-duplicated,
/// added to the counts, and the folded words of its pseudonym. One statement per table.
pub(crate) async fn insert(
    tx: &impl GenericClient,
    dirs: &[IdentityDir],
) -> Result<(), IndexError> {
    let mut tag_tags = Vec::new();
    let mut tag_ids = Vec::new();
    let mut counts: BTreeMap<String, i32> = BTreeMap::new();
    let mut term_terms = Vec::new();
    let mut term_ids = Vec::new();
    for d in dirs
        .iter()
        .filter(|d| d.identity.status == IdentityStatus::Active)
    {
        let id = d.identity.user_id.as_str();
        let tags: BTreeSet<String> = d
            .identity
            .tags
            .iter()
            .map(|t| fold_tag(t))
            .filter(|t| !t.is_empty())
            .collect();
        for t in tags {
            *counts.entry(t.clone()).or_default() += 1;
            tag_tags.push(t);
            tag_ids.push(id.to_owned());
        }
        if let Some(p) = &d.identity.pseudonym {
            let terms: BTreeSet<String> = fold_search_terms(p.as_str()).into_iter().collect();
            for t in terms {
                term_terms.push(t);
                term_ids.push(id.to_owned());
            }
        }
    }
    if !tag_tags.is_empty() {
        let st = tx
            .prepare_cached(
                "INSERT INTO identity_tags (tag, user_id) \
                 SELECT * FROM UNNEST($1::text[], $2::text[]) ON CONFLICT DO NOTHING",
            )
            .await?;
        tx.execute(&st, &[&tag_tags, &tag_ids]).await?;
        let (names, ns): (Vec<String>, Vec<i32>) = counts.into_iter().unzip();
        let st = tx
            .prepare_cached(
                "INSERT INTO tag_counts (tag, n) SELECT * FROM UNNEST($1::text[], $2::int4[]) \
                 ON CONFLICT (tag) DO UPDATE SET n = tag_counts.n + excluded.n",
            )
            .await?;
        tx.execute(&st, &[&names, &ns]).await?;
    }
    if !term_terms.is_empty() {
        let st = tx
            .prepare_cached(
                "INSERT INTO search_terms (term, user_id) \
                 SELECT * FROM UNNEST($1::text[], $2::text[]) ON CONFLICT DO NOTHING",
            )
            .await?;
        tx.execute(&st, &[&term_terms, &term_ids]).await?;
    }
    Ok(())
}

/// The columns of an entry, aliased `e_*`, of `identities i`.
const ENTRY_COLS: &str = "i.user_id AS e_user_id, i.pseudonym AS e_pseudonym, i.kind AS e_kind, \
     i.tags AS e_tags, i.proofing AS e_proofing, \
     i.proof->>'expires_at' AS e_proof_exp";
/// The same columns, read back from the subquery `x`.
const X_COLS: &str = "x.e_user_id, x.e_pseudonym, x.e_kind, x.e_tags, x.e_proofing, x.e_proof_exp";

/// The SQL predicate over `identities i` that keeps the identities listed by the cutoff
/// (FTR-031): parameter `$n` is unix seconds, or NULL for no cutoff.
pub(crate) fn listed_clause(n: usize) -> String {
    format!(" AND (${n}::bigint IS NULL OR i.created <= to_timestamp(${n}::bigint))")
}

fn clamp(limit: u32, max: u32) -> i64 {
    i64::from(limit.clamp(1, max))
}

fn kind_word(kind: Option<Kind>) -> Result<Option<String>, IndexError> {
    kind.map(|k| word_of(&k)).transpose()
}

/// A page from rows of `index_meta` left-joined to the entries: the commit is in every row,
/// and one row with no entry stands for an empty page.
fn page_from_rows(rows: &[Row], limit: i64) -> Result<Page<Entry>, IndexError> {
    let first = rows.first().ok_or(IndexError::Empty)?;
    let commit = commit_id(first.try_get("commit")?)?;
    let mut items = Vec::new();
    for row in rows {
        let Some(id) = row.try_get::<_, Option<String>>("e_user_id")? else {
            continue;
        };
        items.push(Entry {
            user_id: user_id(id)?,
            pseudonym: row.try_get("e_pseudonym")?,
            kind: word(row.try_get("e_kind")?)?,
            tags: row.try_get("e_tags")?,
            proofing: word(row.try_get("e_proofing")?)?,
            proof_expires_at: row
                .try_get::<_, Option<String>>("e_proof_exp")?
                .map(|s| sigillr_model::format::parse_rfc3339(&s).map_err(corrupt))
                .transpose()?,
        });
    }
    let full = i64::try_from(items.len()).ok() == Some(limit);
    let next = if full {
        items.last().map(|e| e.user_id.clone())
    } else {
        None
    };
    Ok(Page {
        items,
        next,
        commit,
    })
}

/// The active identities carrying `tag` (folded here), of `kind` if given, after `after`, at
/// most `limit` (clamped to 1..=100), by user_id; one statement.
pub(crate) async fn by_tag(
    pool: &Pool,
    tag: &str,
    kind: Option<Kind>,
    after: Option<&UserId>,
    limit: u32,
    listed_by: Option<i64>,
) -> Result<Page<Entry>, IndexError> {
    let tag = fold_tag(tag);
    let kind = kind_word(kind)?;
    let after = after.map(UserId::as_str);
    let limit = clamp(limit, MAX_LIMIT);
    let sql = format!(
        "SELECT mt.commit AS commit, {X_COLS} FROM index_meta mt LEFT JOIN ( \
           SELECT {ENTRY_COLS} FROM identity_tags t JOIN identities i ON i.user_id = t.user_id \
           WHERE t.tag = $1 AND i.status = 'active' \
             AND ($2::text IS NULL OR i.kind = $2::text) \
             AND ($3::text IS NULL OR t.user_id > $3::text){listed} \
           ORDER BY t.user_id LIMIT $4 \
         ) x ON true ORDER BY x.e_user_id",
        listed = listed_clause(5)
    );
    let c = pool.get().await?;
    let rows = c
        .query(sql.as_str(), &[&tag, &kind, &after, &limit, &listed_by])
        .await?;
    page_from_rows(&rows, limit)
}

/// `raw` with `\`, `%` and `_` escaped for `LIKE … ESCAPE '\'`.
pub(crate) fn escape_like(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for c in raw.chars() {
        if matches!(c, '\\' | '%' | '_') {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

/// The terms of `query` that `search` uses: its first 4 folded terms, each at least 2
/// characters, else `QueryTooShort`.
pub(crate) fn query_terms(query: &str) -> Result<Vec<String>, IndexError> {
    let terms: Vec<String> = fold_search_terms(query)
        .into_iter()
        .take(MAX_QUERY_TERMS)
        .collect();
    if terms.is_empty() || terms.iter().any(|t| t.chars().count() < MIN_TERM_CHARS) {
        return Err(IndexError::QueryTooShort);
    }
    Ok(terms)
}

/// The active identities having, for every term of `query`, a pseudonym word that starts with
/// it; of `kind` if given, after `after`, at most `limit` (clamped to 1..=100), by user_id.
/// The statement is built per call from a fixed number of `EXISTS` clauses (never from the
/// input's text) and sent unprepared, so it is planned with the actual prefixes and can use
/// `search_terms_prefix`.
pub(crate) async fn search(
    pool: &Pool,
    query: &str,
    kind: Option<Kind>,
    after: Option<&UserId>,
    limit: u32,
    listed_by: Option<i64>,
) -> Result<Page<Entry>, IndexError> {
    let terms = query_terms(query)?;
    let kind = kind_word(kind)?;
    let after = after.map(UserId::as_str);
    let limit = clamp(limit, MAX_LIMIT);
    let patterns: Vec<String> = terms.iter().map(|t| escape_like(t)).collect();
    let exists: String = (0..patterns.len())
        .map(|n| {
            format!(
                " AND EXISTS (SELECT 1 FROM search_terms s WHERE s.user_id = i.user_id \
                 AND s.term LIKE ${} || '%' ESCAPE '\\')",
                n + 5
            )
        })
        .collect();
    let sql = format!(
        "SELECT mt.commit AS commit, {X_COLS} FROM index_meta mt LEFT JOIN ( \
           SELECT {ENTRY_COLS} FROM identities i \
           WHERE i.status = 'active' \
             AND ($1::text IS NULL OR i.kind = $1::text) \
             AND ($2::text IS NULL OR i.user_id > $2::text){listed}{exists} \
           ORDER BY i.user_id LIMIT $3 \
         ) x ON true ORDER BY x.e_user_id",
        listed = listed_clause(4)
    );
    let mut params: Vec<&(dyn tokio_postgres::types::ToSql + Sync)> =
        vec![&kind, &after, &limit, &listed_by];
    for p in &patterns {
        params.push(p);
    }
    let c = pool.get().await?;
    let rows = c.query(sql.as_str(), &params).await?;
    page_from_rows(&rows, limit)
}

/// The tags with the most active identities, most first then by tag, at most `limit` (clamped
/// to 1..=200), and the commit; one statement.
pub(crate) async fn top_tags(
    pool: &Pool,
    limit: u32,
    listed_by: Option<i64>,
) -> Result<(Vec<(String, i64)>, CommitId), IndexError> {
    let limit = clamp(limit, MAX_TAGS_LIMIT);
    let c = pool.get().await?;
    let rows = match listed_by {
        // No cutoff: the precomputed counts are the same answer and cheaper.
        None => {
            c.query(
                "SELECT mt.commit AS commit, x.tag, x.n FROM index_meta mt LEFT JOIN ( \
                   SELECT tag, n FROM tag_counts ORDER BY n DESC, tag LIMIT $1 \
                 ) x ON true ORDER BY x.n DESC, x.tag",
                &[&limit],
            )
            .await?
        }
        Some(_) => {
            let sql = format!(
                "SELECT mt.commit AS commit, x.tag, x.n FROM index_meta mt LEFT JOIN ( \
                   SELECT t.tag AS tag, count(*)::int AS n FROM identity_tags t \
                   JOIN identities i ON i.user_id = t.user_id \
                   WHERE i.status = 'active'{listed} \
                   GROUP BY t.tag ORDER BY n DESC, t.tag LIMIT $1 \
                 ) x ON true ORDER BY x.n DESC, x.tag",
                listed = listed_clause(2)
            );
            c.query(sql.as_str(), &[&limit, &listed_by]).await?
        }
    };
    let first = rows.first().ok_or(IndexError::Empty)?;
    let commit = commit_id(first.try_get("commit")?)?;
    let mut out = Vec::new();
    for row in &rows {
        let Some(tag) = row.try_get::<_, Option<String>>("tag")? else {
            continue;
        };
        let n: i32 = row.try_get("n")?;
        out.push((tag, i64::from(n)));
    }
    Ok((out, commit))
}

/// The most tags one selection holds (the path tag plus two `also`).
pub const MAX_SELECTED: usize = 3;
/// The most facets one answer holds.
pub const MAX_FACETS: u32 = 30;
/// The facet statement's time limit, in milliseconds.
pub const FACET_TIMEOUT_MS: u32 = 2_000;

/// The folded, distinct tags of a selection, in the order given, at most `MAX_SELECTED`.
fn selection(tags: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for t in tags {
        let t = fold_tag(t);
        if !t.is_empty() && !out.contains(&t) && out.len() < MAX_SELECTED {
            out.push(t);
        }
    }
    out
}

/// The `n` of each tag of `tags` in `tag_counts` (0 for a tag with no row), and the commit.
async fn selection_counts(
    pool: &Pool,
    tags: &[String],
) -> Result<(Vec<(String, u64)>, CommitId), IndexError> {
    let c = pool.get().await?;
    let rows = c
        .query(
            "SELECT mt.commit AS commit, tc.tag AS tag, tc.n AS n FROM index_meta mt \
             LEFT JOIN tag_counts tc ON tc.tag = ANY($1::text[])",
            &[&tags],
        )
        .await?;
    let first = rows.first().ok_or(IndexError::Empty)?;
    let commit = commit_id(first.try_get("commit")?)?;
    let mut found: BTreeMap<String, u64> = BTreeMap::new();
    for row in &rows {
        if let Some(tag) = row.try_get::<_, Option<String>>("tag")? {
            let n: i32 = row.try_get("n")?;
            found.insert(tag, u64::try_from(n.max(0)).unwrap_or(0));
        }
    }
    let counts = tags
        .iter()
        .map(|t| (t.clone(), found.get(t).copied().unwrap_or(0)))
        .collect();
    Ok((counts, commit))
}

/// The tag of `counts` with the fewest identities (the first on a tie): it drives a scan.
fn driver(counts: &[(String, u64)]) -> (&str, u64) {
    counts
        .iter()
        .min_by_key(|(_, n)| *n)
        .map(|(t, n)| (t.as_str(), *n))
        .unwrap_or(("", 0))
}

/// `AND EXISTS (…)` clauses for every tag of `others`, whose parameters start at `first`.
fn exists_clauses(count: usize, first: usize, user: &str) -> String {
    (0..count)
        .map(|n| {
            format!(
                " AND EXISTS (SELECT 1 FROM identity_tags o WHERE o.user_id = {user} \
                 AND o.tag = ${})",
                first + n
            )
        })
        .collect()
}

/// One page of a combination of tags (FTR-035).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TagsPage {
    /// The page.
    pub page: Page<Entry>,
    /// True when the combination holds fewer identities than its threshold: the page is empty.
    pub suppressed: bool,
}

/// The listed identities carrying every tag of `tags` (1 to 3, folded here, distinct), by
/// user_id, after `after`, at most `limit` (clamped to 1..=100), past the cutoff `listed_by`.
/// One tag is `by_tag`. Two or more: the tag with the fewest identities drives the scan and
/// the others are `EXISTS` probes; one statement counts the combination up to its threshold
/// (`combo_min`) and lists it only when it reaches it, else `suppressed` is true.
pub(crate) async fn by_tags(
    pool: &Pool,
    tags: &[String],
    kind: Option<Kind>,
    after: Option<&UserId>,
    limit: u32,
    listed_by: Option<i64>,
) -> Result<TagsPage, IndexError> {
    let tags = selection(tags);
    if tags.len() <= 1 {
        let tag = tags.first().map_or("", String::as_str);
        let page = by_tag(pool, tag, kind, after, limit, listed_by).await?;
        return Ok(TagsPage {
            page,
            suppressed: false,
        });
    }
    let (counts, _) = selection_counts(pool, &tags).await?;
    let (drive, _) = driver(&counts);
    let drive = drive.to_owned();
    let others: Vec<String> = tags.iter().filter(|t| **t != drive).cloned().collect();
    let min = i64::try_from(tag_kind::combo_min(&tags)).unwrap_or(i64::MAX);
    let kind = kind_word(kind)?;
    let after = after.map(UserId::as_str);
    let limit = clamp(limit, MAX_LIMIT);
    let listed = listed_clause(5);
    let probes = exists_clauses(others.len(), 7, "t.user_id");
    let sql = format!(
        "WITH enough AS (SELECT count(*) AS c FROM ( \
           SELECT t.user_id FROM identity_tags t JOIN identities i ON i.user_id = t.user_id \
           WHERE t.tag = $1 AND i.status = 'active'{listed}{probes} LIMIT $6 \
         ) y) \
         SELECT mt.commit AS commit, (SELECT c FROM enough) AS enough, {X_COLS} \
         FROM index_meta mt LEFT JOIN ( \
           SELECT {ENTRY_COLS} FROM identity_tags t JOIN identities i ON i.user_id = t.user_id \
           WHERE t.tag = $1 AND i.status = 'active' \
             AND ($2::text IS NULL OR i.kind = $2::text) \
             AND ($3::text IS NULL OR t.user_id > $3::text){listed}{probes} \
             AND (SELECT c FROM enough) >= $6 \
           ORDER BY t.user_id LIMIT $4 \
         ) x ON true ORDER BY x.e_user_id"
    );
    let mut params: Vec<&(dyn tokio_postgres::types::ToSql + Sync)> =
        vec![&drive, &kind, &after, &limit, &listed_by, &min];
    for o in &others {
        params.push(o);
    }
    let c = pool.get().await?;
    let rows = c.query(sql.as_str(), &params).await?;
    let first = rows.first().ok_or(IndexError::Empty)?;
    let enough: i64 = first.try_get("enough")?;
    let page = page_from_rows(&rows, limit)?;
    Ok(TagsPage {
        page,
        suppressed: enough < min,
    })
}

/// One tag that narrows a selection, with the identities that would remain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Facet {
    /// The folded tag.
    pub tag: String,
    /// The listed identities carrying the selection and this tag.
    pub count: u64,
}

/// The narrowing tags of a selection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Facets {
    /// The best `MAX_FACETS` by count then tag, each at or above its threshold; none when three
    /// tags are selected or the selection is too broad.
    pub facets: Vec<Facet>,
    /// The size of the selection, `None` when it is under its threshold or too broad.
    pub total: Option<u64>,
    /// The tag with the fewest identities holds more than `scan_max`: nothing was counted.
    pub too_broad: bool,
    /// The commit read at.
    pub commit: CommitId,
}

/// The other tags of the listed identities carrying every tag of `tags` (1 to 3, folded here),
/// with the size of the selection. `too_broad` when the smallest selected tag holds more than
/// `scan_max` identities. The counting statement runs under `SET LOCAL statement_timeout`
/// (`timeout_ms`); a cancelled statement is `Unavailable`, never a partial answer.
pub(crate) async fn facets(
    pool: &Pool,
    tags: &[String],
    listed_by: Option<i64>,
    scan_max: u32,
    timeout_ms: u32,
) -> Result<Facets, IndexError> {
    let tags = selection(tags);
    let (counts, commit) = selection_counts(pool, &tags).await?;
    let (drive, drive_n) = driver(&counts);
    if tags.is_empty() || drive_n > u64::from(scan_max) {
        return Ok(Facets {
            facets: Vec::new(),
            total: None,
            too_broad: !tags.is_empty(),
            commit,
        });
    }
    let drive = drive.to_owned();
    let others: Vec<String> = tags.iter().filter(|t| **t != drive).cloned().collect();
    let min = i64::try_from(tag_kind::combo_min(&tags)).unwrap_or(i64::MAX);
    let interest_min = i64::try_from(tag_kind::INTEREST_MIN).unwrap_or(3);
    let place_min = i64::try_from(tag_kind::PLACE_MIN).unwrap_or(10);
    let listed = listed_clause(2);
    let probes = exists_clauses(others.len(), 6, "t.user_id");
    let want_facets = tags.len() < MAX_SELECTED;
    let facet_limit = if want_facets { MAX_FACETS } else { 0 };
    let grouped = format!(
        "SELECT o.tag AS tag, count(*)::bigint AS n FROM sel JOIN identity_tags o \
               ON o.user_id = sel.user_id AND o.tag <> ALL($3::text[]) \
             GROUP BY o.tag \
             HAVING count(*) >= GREATEST($4::bigint, CASE WHEN o.tag LIKE 'lang:%' \
               OR o.tag LIKE 'geo:%' THEN $5::bigint ELSE ${ib}::bigint END) \
             ORDER BY n DESC, o.tag LIMIT {facet_limit}",
        ib = 6 + others.len()
    );
    let sql = format!(
        "WITH sel AS (SELECT t.user_id AS user_id FROM identity_tags t \
           JOIN identities i ON i.user_id = t.user_id \
           WHERE t.tag = $1 AND i.status = 'active'{listed}{probes}), \
         tot AS (SELECT count(*)::bigint AS c FROM sel), \
         g AS ({grouped}) \
         SELECT (SELECT c FROM tot) AS total, g.tag AS tag, g.n AS n FROM tot LEFT JOIN g ON true \
         ORDER BY g.n DESC, g.tag"
    );
    // $1 driver, $2 cutoff, $3 the selection, $4 combination minimum, $5 place minimum,
    // $6.. the probes, then the interest minimum.
    let mut params: Vec<&(dyn tokio_postgres::types::ToSql + Sync)> =
        vec![&drive, &listed_by, &tags, &min, &place_min];
    for o in &others {
        params.push(o);
    }
    params.push(&interest_min);
    let mut c = pool.get().await?;
    let tx = c.transaction().await?;
    tx.batch_execute(&format!("SET LOCAL statement_timeout = {timeout_ms}"))
        .await?;
    let rows = tx.query(sql.as_str(), &params).await?;
    tx.commit().await?;
    let total_row = rows.first().ok_or(IndexError::Empty)?;
    let total = u64::try_from(total_row.try_get::<_, i64>("total")?).unwrap_or(0);
    let mut out = Vec::new();
    for row in &rows {
        if let Some(tag) = row.try_get::<_, Option<String>>("tag")? {
            let n: i64 = row.try_get("n")?;
            out.push(Facet {
                tag,
                count: u64::try_from(n).unwrap_or(0),
            });
        }
    }
    let min = u64::try_from(min).unwrap_or(u64::MAX);
    Ok(Facets {
        facets: out,
        total: (total >= min).then_some(total),
        too_broad: false,
        commit,
    })
}

/// One country with enough listed identities to be shown.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CountryCount {
    /// The ISO 3166-1 alpha-2 code, upper case.
    pub code: String,
    /// The listed identities carrying its `geo:` tag.
    pub count: u64,
}

/// The `geo:` tags with at least `PLACE_MIN` listed identities, by count then code, and the
/// commit; one statement (`tag_counts` with no cutoff, the grouped join with one).
pub(crate) async fn country_counts(
    pool: &Pool,
    listed_by: Option<i64>,
) -> Result<(Vec<CountryCount>, CommitId), IndexError> {
    let min = i32::try_from(tag_kind::PLACE_MIN).unwrap_or(10);
    let c = pool.get().await?;
    let rows = match listed_by {
        None => {
            c.query(
                "SELECT mt.commit AS commit, x.tag, x.n FROM index_meta mt LEFT JOIN ( \
                   SELECT tag, n FROM tag_counts WHERE tag LIKE 'geo:%' AND n >= $1::int \
                 ) x ON true ORDER BY x.n DESC, x.tag",
                &[&min],
            )
            .await?
        }
        Some(_) => {
            let sql = format!(
                "SELECT mt.commit AS commit, x.tag, x.n FROM index_meta mt LEFT JOIN ( \
                   SELECT t.tag AS tag, count(*)::int AS n FROM identity_tags t \
                   JOIN identities i ON i.user_id = t.user_id \
                   WHERE t.tag LIKE 'geo:%' AND i.status = 'active'{listed} \
                   GROUP BY t.tag HAVING count(*) >= $1::int \
                 ) x ON true ORDER BY x.n DESC, x.tag",
                listed = listed_clause(2)
            );
            c.query(sql.as_str(), &[&min, &listed_by]).await?
        }
    };
    let first = rows.first().ok_or(IndexError::Empty)?;
    let commit = commit_id(first.try_get("commit")?)?;
    let mut out = Vec::new();
    for row in &rows {
        let Some(tag) = row.try_get::<_, Option<String>>("tag")? else {
            continue;
        };
        let n: i32 = row.try_get("n")?;
        out.push(CountryCount {
            code: tag.trim_start_matches("geo:").to_ascii_uppercase(),
            count: u64::try_from(n).unwrap_or(0),
        });
    }
    Ok((out, commit))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn listed_clause_names_its_parameter() {
        assert_eq!(
            listed_clause(5),
            " AND ($5::bigint IS NULL OR i.created <= to_timestamp($5::bigint))"
        );
    }

    #[test]
    fn escape_like_escapes_the_three_metacharacters() {
        assert_eq!(escape_like("100%"), "100\\%");
        assert_eq!(escape_like("a_b"), "a\\_b");
        assert_eq!(escape_like("back\\slash"), "back\\\\slash");
        assert_eq!(escape_like("plain"), "plain");
    }

    #[test]
    fn query_terms_need_two_characters_each() {
        assert!(matches!(query_terms(""), Err(IndexError::QueryTooShort)));
        assert!(matches!(query_terms("a"), Err(IndexError::QueryTooShort)));
        assert!(matches!(query_terms("a b"), Err(IndexError::QueryTooShort)));
        assert!(matches!(
            query_terms("jo a"),
            Err(IndexError::QueryTooShort)
        ));
        assert_eq!(query_terms("José Nú").unwrap(), vec!["jose", "nu"]);
        assert_eq!(query_terms("aa bb cc dd ee").unwrap().len(), 4);
    }
}
