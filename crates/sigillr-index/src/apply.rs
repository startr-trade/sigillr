//! The incremental follow (R-2): apply one registry range to a schema, in one transaction.

use sigillr_model::CommitId;
use sigillr_pg::Pool;
use sigillr_store::{Reader, StoreError, layout};

use crate::schema::{commit_id, state_from_row};
use crate::{IndexError, IndexState, projections};

/// Brings `schema` (`sigillr_index` or `sigillr_index_next`) from its commit to `to`: lock
/// `index_meta`, re-project the identities that changed, record `to`. Readers see all of a
/// commit's effect or none of it. The caller holds the in-process apply mutex.
pub(crate) async fn apply_in(
    pool: &Pool,
    schema: &str,
    reader: &Reader,
    to: CommitId,
) -> Result<IndexState, IndexError> {
    let mut conn = pool.get().await?;
    let tx = conn.transaction().await?;
    tx.batch_execute(&format!("SET LOCAL search_path = {schema}, pg_catalog"))
        .await?;
    let st = tx
        .prepare_cached("SELECT commit FROM index_meta FOR UPDATE")
        .await?;
    let from: String = tx
        .query_opt(&st, &[])
        .await?
        .ok_or(IndexError::Empty)?
        .try_get(0)?;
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
        let (dirs, parked, parked_members, policy) = {
            let snapshot = reader.snapshot(to)?;
            // FTR-022: the stored binding ends were computed with the policy at `from`; a
            // changed policy file would leave them stale, so the caller rebuilds instead.
            let before = reader.snapshot(from)?.read(layout::LIFECYCLE)?;
            if snapshot.read(layout::LIFECYCLE)? != before {
                return Err(IndexError::PolicyChanged);
            }
            let policy = snapshot.lifecycle()?;
            let mut dirs = Vec::with_capacity(ids.len());
            let mut parked = Vec::new();
            let mut parked_members = Vec::new();
            for id in &ids {
                if let Some(d) = snapshot.identity(id)? {
                    dirs.push(d);
                } else if let Some(p) = snapshot.parked(id)? {
                    let pending = crate::recovery::pending_of(&snapshot.ops_of(id)?);
                    parked_members.push((
                        p.user_id.clone(),
                        crate::memberships::parked_members(reader, &p),
                    ));
                    parked.push((p, pending));
                }
            }
            (dirs, parked, parked_members, policy)
        };
        projections::delete(&tx, &ids).await?;
        projections::insert(&tx, &dirs, &parked, &parked_members, policy.as_ref()).await?;
        let st = tx
            .prepare_cached("UPDATE index_meta SET commit = $1, applied_at = now()")
            .await?;
        tx.execute(&st, &[&to.to_string()]).await?;
    }
    let st = tx
        .prepare_cached(
            "SELECT commit, built_from, built_at, build_seconds, applied_at FROM index_meta",
        )
        .await?;
    let row = tx.query_one(&st, &[]).await?;
    let state = state_from_row(&row)?;
    tx.commit().await?;
    Ok(state)
}
