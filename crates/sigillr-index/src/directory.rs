//! FEAT-047: the directory (browse by tag, search by pseudonym).
//!
//! The projection writes three tables for each `active` identity: `identity_tags` (one row per
//! folded tag), `tag_counts` (identities per folded tag) and `search_terms` (one row per folded
//! word of the pseudonym). An identity that is not active, or has no `identity.yaml` at head,
//! has no rows, so it leaves the directory in the commit that changes it. The queries read one
//! snapshot each and return the commit they read at, also for an empty page.

pub mod fold;

use std::collections::{BTreeMap, BTreeSet};

use sigillr_model::{CommitId, IdentityStatus, Kind, Proofing, UserId};
use sigillr_pg::{GenericClient, Pool, Row};
use sigillr_store::IdentityDir;

use crate::IndexError;
use crate::core::{user_id, word, word_of};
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
    /// Its proofing level.
    pub proofing: Proofing,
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
     i.tags AS e_tags, i.proofing AS e_proofing";
/// The same columns, read back from the subquery `x`.
const X_COLS: &str = "x.e_user_id, x.e_pseudonym, x.e_kind, x.e_tags, x.e_proofing";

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
