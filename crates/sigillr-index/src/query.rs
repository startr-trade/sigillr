//! Lookups: single statements, so each answer comes from one snapshot, with its commit.

use sigillr_model::{CommitId, Fingerprint, UserId};
use sigillr_pg::Pool;

use crate::core::{IDENTITY_COLS, KEY_COLS, identity_from_row, key_from_row};
use crate::schema::commit_id;
use crate::{IdentityAnswer, IndexError, KeyAnswer};

/// The key `fp` with its identity, and the commit (returned also when not found).
pub(crate) async fn key(
    pool: &Pool,
    fp: &Fingerprint,
) -> Result<(Option<KeyAnswer>, CommitId), IndexError> {
    let sql = format!(
        "SELECT m.commit AS commit, {KEY_COLS}, {IDENTITY_COLS} FROM index_meta m \
         LEFT JOIN keys k ON k.fingerprint = $1 \
         LEFT JOIN identities i ON i.user_id = k.user_id"
    );
    // DEF-044: a lookup statement is prepared once per connection, so the server plans it once
    // rather than on every request
    let c = pool.get().await?;
    let st = c.prepare_cached(&sql).await?;
    let row = c
        .query_opt(&st, &[&fp.to_string()])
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
            forge_attestation: row.try_get("k_forge_attestation")?,
        }),
        commit,
    ))
}

/// The identity `id` with its keys sorted by fingerprint, and the commit (returned also when
/// not found).
pub(crate) async fn identity(
    pool: &Pool,
    id: &UserId,
) -> Result<(Option<IdentityAnswer>, CommitId), IndexError> {
    let sql = format!(
        "SELECT m.commit AS commit, {IDENTITY_COLS}, {KEY_COLS} FROM index_meta m \
         LEFT JOIN identities i ON i.user_id = $1 \
         LEFT JOIN keys k ON k.user_id = i.user_id \
         ORDER BY k.fingerprint"
    );
    // DEF-044: a lookup statement is prepared once per connection, so the server plans it once
    // rather than on every request
    let c = pool.get().await?;
    let st = c.prepare_cached(&sql).await?;
    let rows = c.query(&st, &[&id.as_str()]).await?;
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
pub(crate) async fn active_ca_keys(pool: &Pool) -> Result<Vec<(UserId, Fingerprint)>, IndexError> {
    let c = pool.get().await?;
    let st = c
        .prepare_cached(
            "SELECT user_id, fingerprint FROM keys WHERE status = 'active' \
             AND issuer <> '\"self-signed\"' ORDER BY fingerprint",
        )
        .await?;
    let rows = c.query(&st, &[]).await?;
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
