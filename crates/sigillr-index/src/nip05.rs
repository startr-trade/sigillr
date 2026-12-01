//! The NIP-05 key of an identity (FEAT-044): one statement over `identities`' existing
//! `nip05` and `nip05_pubkey` columns, so no projection exists.

use sigillr_model::{CommitId, UserId};
use sigillr_pg::Pool;

use crate::IndexError;
use crate::schema::commit_id;

/// The key `id` serves as a NIP-05 name, and the commit read at (also when there is none). A
/// key is returned only while `nip05` is on, the key is set and the identity is `active` or
/// `disabling`.
pub(crate) async fn pubkey(
    pool: &Pool,
    id: &UserId,
) -> Result<(Option<String>, CommitId), IndexError> {
    let c = pool.get().await?;
    let st = c
        .prepare_cached(
            "SELECT m.commit AS commit, i.nip05_pubkey AS pubkey FROM index_meta m \
             LEFT JOIN identities i ON i.user_id = $1 AND i.nip05 \
             AND i.nip05_pubkey IS NOT NULL AND i.status IN ('active', 'disabling')",
        )
        .await?;
    let row = c
        .query_opt(&st, &[&id.as_str()])
        .await?
        .ok_or(IndexError::Empty)?;
    let commit = commit_id(row.try_get("commit")?)?;
    let key: Option<String> = row.try_get("pubkey")?;
    Ok((key, commit))
}
