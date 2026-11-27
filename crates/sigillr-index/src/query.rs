//! Lookups: single statements, so each answer comes from one snapshot, with its commit.

use sigillr_model::{CommitId, Fingerprint, UserId};
use sqlx::postgres::PgPool;
use sqlx::{AssertSqlSafe, Row};

use crate::core::{IDENTITY_COLS, KEY_COLS, identity_from_row, key_from_row};
use crate::schema::commit_id;
use crate::{IdentityAnswer, IndexError, KeyAnswer};

/// The key `fp` with its identity, and the commit (returned also when not found).
pub(crate) async fn key(
    pool: &PgPool,
    fp: &Fingerprint,
) -> Result<(Option<KeyAnswer>, CommitId), IndexError> {
    let sql = format!(
        "SELECT m.commit AS commit, {KEY_COLS}, {IDENTITY_COLS} FROM index_meta m \
         LEFT JOIN keys k ON k.fingerprint = $1 \
         LEFT JOIN identities i ON i.user_id = k.user_id"
    );
    let row = sqlx::query(AssertSqlSafe(sql))
        .bind(fp.to_string())
        .fetch_optional(pool)
        .await?
        .ok_or(IndexError::Empty)?;
    let commit = commit_id(row.try_get("commit")?)?;
    let found: Option<String> = row.try_get("k_fingerprint")?;
    if found.is_none() {
        return Ok((None, commit));
    }
    let (_, key) = key_from_row(&row)?;
    let identity = identity_from_row(&row)?;
    Ok((
        Some(KeyAnswer {
            key,
            identity,
            commit,
        }),
        commit,
    ))
}

/// The identity `id` with its keys sorted by fingerprint, and the commit (returned also when
/// not found).
pub(crate) async fn identity(
    pool: &PgPool,
    id: &UserId,
) -> Result<(Option<IdentityAnswer>, CommitId), IndexError> {
    let sql = format!(
        "SELECT m.commit AS commit, {IDENTITY_COLS}, {KEY_COLS} FROM index_meta m \
         LEFT JOIN identities i ON i.user_id = $1 \
         LEFT JOIN keys k ON k.user_id = i.user_id \
         ORDER BY k.fingerprint"
    );
    let rows = sqlx::query(AssertSqlSafe(sql))
        .bind(id.as_str())
        .fetch_all(pool)
        .await?;
    let first = rows.first().ok_or(IndexError::Empty)?;
    let commit = commit_id(first.try_get("commit")?)?;
    let found: Option<String> = first.try_get("i_user_id")?;
    if found.is_none() {
        return Ok((None, commit));
    }
    let identity = identity_from_row(first)?;
    let mut keys = Vec::new();
    for row in &rows {
        let fp: Option<String> = row.try_get("k_fingerprint")?;
        if fp.is_some() {
            keys.push(key_from_row(row)?.1);
        }
    }
    Ok((
        Some(IdentityAnswer {
            identity,
            keys,
            commit,
        }),
        commit,
    ))
}

/// The `(user_id, fingerprint)` of every active key with a CA issuer, ordered by fingerprint.
pub(crate) async fn active_ca_keys(
    pool: &PgPool,
) -> Result<Vec<(UserId, Fingerprint)>, IndexError> {
    let rows = sqlx::query(
        "SELECT user_id, fingerprint FROM keys WHERE status = 'active' \
         AND issuer <> '\"self-signed\"' ORDER BY fingerprint",
    )
    .fetch_all(pool)
    .await?;
    rows.iter()
        .map(|r| {
            let id: String = r.try_get("user_id")?;
            let fp: String = r.try_get("fingerprint")?;
            Ok((
                UserId::from_registry(&id)
                    .map_err(|_| IndexError::Corrupt(format!("bad user_id `{id}`")))?,
                fp.parse()
                    .map_err(|_| IndexError::Corrupt(format!("bad fingerprint `{fp}`")))?,
            ))
        })
        .collect()
}
