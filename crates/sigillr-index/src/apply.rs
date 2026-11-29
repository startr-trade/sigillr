//! The incremental follow (R-2): apply one registry range to a schema, in one transaction.

use sigillr_model::CommitId;
use sigillr_store::{Reader, StoreError};
use sqlx::postgres::PgPool;
use sqlx::{AssertSqlSafe, Connection};

use crate::schema::{commit_id, state_from_row};
use crate::{IndexError, IndexState, projections};

/// Brings `schema` (`sigillr_index` or `sigillr_index_next`) from its commit to `to`: lock
/// `index_meta`, re-project the identities that changed, record `to`. Readers see all of a
/// commit's effect or none of it. The caller holds the in-process apply mutex.
pub(crate) async fn apply_in(
    pool: &PgPool,
    schema: &str,
    reader: &Reader,
    to: CommitId,
) -> Result<IndexState, IndexError> {
    let mut conn = pool.acquire().await?;
    let mut tx = conn.begin().await?;
    sqlx::raw_sql(AssertSqlSafe(format!(
        "SET LOCAL search_path = {schema}, pg_catalog"
    )))
    .execute(&mut *tx)
    .await?;
    let from: String = sqlx::query_scalar("SELECT commit FROM index_meta FOR UPDATE")
        .fetch_optional(&mut *tx)
        .await?
        .ok_or(IndexError::Empty)?;
    let from = commit_id(from)?;
    if from != to {
        // Also proves `from` is an ancestor of `to` (history is fast-forward only).
        match reader.verify_chain(Some(from), to) {
            Ok(_) => {}
            Err(StoreError::NotFastForward { .. }) => {
                return Err(IndexError::NotAncestor {
                    index: from,
                    head: to,
                });
            }
            Err(e) => return Err(e.into()),
        }
        let ids = reader.changed_identities(from, to)?;
        let dirs = {
            let snapshot = reader.snapshot(to)?;
            let mut dirs = Vec::with_capacity(ids.len());
            for id in &ids {
                if let Some(d) = snapshot.identity(id)? {
                    dirs.push(d);
                }
            }
            dirs
        };
        projections::delete(&mut tx, &ids).await?;
        projections::insert(&mut tx, &dirs).await?;
        sqlx::query("UPDATE index_meta SET commit = $1, applied_at = now()")
            .bind(to.to_string())
            .execute(&mut *tx)
            .await?;
    }
    let row = sqlx::query(
        "SELECT commit, built_from, built_at, build_seconds, applied_at FROM index_meta",
    )
    .fetch_one(&mut *tx)
    .await?;
    let state = state_from_row(&row)?;
    tx.commit().await?;
    Ok(state)
}
