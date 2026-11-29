//! A dump of every answer, for tests that compare two indexes.

use sigillr_model::{CommitId, KeyRecord, UserId};
use sigillr_pg::{IsolationLevel, Pool};

use crate::core::{IDENTITY_COLS, KEY_COLS, identity_from_row, key_from_row};
use crate::schema::commit_id;
use crate::{IdentityView, IndexError};

/// Every identity (by user_id) and key (by fingerprint), and the commit, from one snapshot.
#[derive(Debug, Clone, PartialEq)]
pub struct IndexDump {
    /// The commit the index is at.
    pub commit: CommitId,
    /// Every identity, sorted by user_id.
    pub identities: Vec<IdentityView>,
    /// Every key with its owner, sorted by fingerprint.
    pub keys: Vec<(UserId, KeyRecord)>,
}

pub(crate) async fn dump(pool: &Pool) -> Result<IndexDump, IndexError> {
    let mut conn = pool.get().await?;
    let tx = conn
        .build_transaction()
        .isolation_level(IsolationLevel::RepeatableRead)
        .read_only(true)
        .start()
        .await?;
    let st = tx.prepare_cached("SELECT commit FROM index_meta").await?;
    let commit: String = tx
        .query_opt(&st, &[])
        .await?
        .ok_or(IndexError::Empty)?
        .try_get(0)?;
    let sql = format!("SELECT {IDENTITY_COLS} FROM identities i ORDER BY i.user_id");
    let rows = tx.query(sql.as_str(), &[]).await?;
    let identities = rows
        .iter()
        .map(identity_from_row)
        .collect::<Result<_, _>>()?;
    let sql = format!("SELECT {KEY_COLS} FROM keys k ORDER BY k.fingerprint");
    let rows = tx.query(sql.as_str(), &[]).await?;
    let keys = rows.iter().map(key_from_row).collect::<Result<_, _>>()?;
    tx.commit().await?;
    Ok(IndexDump {
        commit: commit_id(commit)?,
        identities,
        keys,
    })
}
