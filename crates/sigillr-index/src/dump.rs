//! A dump of every answer, for tests that compare two indexes.

use sigillr_model::{CommitId, KeyRecord, UserId};
use sqlx::postgres::PgPool;
use sqlx::{AssertSqlSafe, Connection};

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

pub(crate) async fn dump(pool: &PgPool) -> Result<IndexDump, IndexError> {
    let mut conn = pool.acquire().await?;
    let mut tx = conn.begin().await?;
    sqlx::raw_sql("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
        .execute(&mut *tx)
        .await?;
    let commit: String = sqlx::query_scalar("SELECT commit FROM index_meta")
        .fetch_optional(&mut *tx)
        .await?
        .ok_or(IndexError::Empty)?;
    let rows = sqlx::query(AssertSqlSafe(format!(
        "SELECT {IDENTITY_COLS} FROM identities i ORDER BY i.user_id"
    )))
    .fetch_all(&mut *tx)
    .await?;
    let identities = rows
        .iter()
        .map(identity_from_row)
        .collect::<Result<_, _>>()?;
    let rows = sqlx::query(AssertSqlSafe(format!(
        "SELECT {KEY_COLS} FROM keys k ORDER BY k.fingerprint"
    )))
    .fetch_all(&mut *tx)
    .await?;
    let keys = rows.iter().map(key_from_row).collect::<Result<_, _>>()?;
    tx.commit().await?;
    Ok(IndexDump {
        commit: commit_id(commit)?,
        identities,
        keys,
    })
}
