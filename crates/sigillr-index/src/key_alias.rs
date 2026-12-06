//! The subkey alias projection (FEAT-041): one `key_alias` row per subkey fingerprint a key
//! record lists, naming the key's own fingerprint, so a lookup by a subkey finds its key. SSH
//! keys list no subkeys, so they add no rows.

use sigillr_model::{CommitId, Fingerprint, UserId};
use sigillr_pg::{GenericClient, Pool};
use sigillr_store::IdentityDir;

use crate::core::{IDENTITY_COLS, KEY_COLS, identity_from_row, key_from_row};
use crate::schema::commit_id;
use crate::{IndexError, KeyAnswer, KeyMatch};

/// Deletes the aliases of the keys of `ids`. Runs before the keys' own rows go.
pub(crate) async fn delete(tx: &impl GenericClient, ids: &[UserId]) -> Result<(), IndexError> {
    if ids.is_empty() {
        return Ok(());
    }
    let ids: Vec<&str> = ids.iter().map(UserId::as_str).collect();
    let st = tx
        .prepare_cached(
            "DELETE FROM key_alias WHERE primary_fingerprint IN \
             (SELECT fingerprint FROM keys WHERE user_id = ANY($1::text[]))",
        )
        .await?;
    tx.execute(&st, &[&ids]).await?;
    Ok(())
}

/// Inserts one alias per subkey of every key of `dirs`, in one statement.
pub(crate) async fn insert(
    tx: &impl GenericClient,
    dirs: &[IdentityDir],
) -> Result<(), IndexError> {
    let mut aliases = Vec::new();
    let mut primaries = Vec::new();
    for k in dirs.iter().flat_map(|d| &d.keys) {
        for sub in &k.subkeys {
            aliases.push(sub.to_string());
            primaries.push(k.fingerprint.to_string());
        }
    }
    if aliases.is_empty() {
        return Ok(());
    }
    let st = tx
        .prepare_cached(
            "INSERT INTO key_alias (fingerprint, primary_fingerprint) \
             SELECT * FROM UNNEST($1::text[], $2::text[])",
        )
        .await?;
    tx.execute(&st, &[&aliases, &primaries]).await?;
    Ok(())
}

/// The key whose subkey is `fp`, with its identity, and the commit (returned also when not
/// found). One statement, so the answer comes from one snapshot.
pub(crate) async fn key_by_subkey(
    pool: &Pool,
    fp: &Fingerprint,
) -> Result<(Option<KeyAnswer>, CommitId), IndexError> {
    let sql = format!(
        "SELECT m.commit AS commit, {KEY_COLS}, {IDENTITY_COLS} FROM index_meta m \
         LEFT JOIN key_alias a ON a.fingerprint = $1 \
         LEFT JOIN keys k ON k.fingerprint = a.primary_fingerprint \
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

/// The first key any of `candidates` names, as a key's own fingerprint before any subkey and in
/// the candidates' order within each, with its identity, and the commit (returned also when not
/// found). One statement, so every candidate is read at the same snapshot (DEF-027).
pub(crate) async fn key_by_any(
    pool: &Pool,
    candidates: &[Fingerprint],
) -> Result<(Option<(KeyAnswer, KeyMatch)>, CommitId), IndexError> {
    debug_assert!(!candidates.is_empty(), "key_by_any needs a candidate");
    let sql = format!(
        "SELECT m.commit AS commit, c.via AS via, {KEY_COLS}, {IDENTITY_COLS} \
         FROM index_meta m \
         LEFT JOIN LATERAL ( \
           SELECT h.via, h.fp FROM ( \
             SELECT 0 AS via, q.ord, k0.fingerprint AS fp \
               FROM unnest($1::text[]) WITH ORDINALITY AS q(fp, ord) \
               JOIN keys k0 ON k0.fingerprint = q.fp \
             UNION ALL \
             SELECT 1 AS via, q.ord, a.primary_fingerprint AS fp \
               FROM unnest($1::text[]) WITH ORDINALITY AS q(fp, ord) \
               JOIN key_alias a ON a.fingerprint = q.fp \
           ) h ORDER BY h.via, h.ord LIMIT 1 \
         ) c ON true \
         LEFT JOIN keys k ON k.fingerprint = c.fp \
         LEFT JOIN identities i ON i.user_id = k.user_id"
    );
    let fps: Vec<String> = candidates.iter().map(Fingerprint::to_string).collect();
    // DEF-044: a lookup statement is prepared once per connection, so the server plans it once
    // rather than on every request
    let c = pool.get().await?;
    let st = c.prepare_cached(&sql).await?;
    let row = c.query_opt(&st, &[&fps]).await?.ok_or(IndexError::Empty)?;
    let commit = commit_id(row.try_get("commit")?)?;
    let found: Option<String> = row.try_get("k_fingerprint")?;
    if found.is_none() {
        return Ok((None, commit));
    }
    let via: Option<i32> = row.try_get("via")?;
    let how = if via == Some(0) {
        KeyMatch::Primary
    } else {
        KeyMatch::Subkey
    };
    let (_, key) = key_from_row(&row)?;
    let identity = identity_from_row(&row)?;
    Ok((
        Some((
            KeyAnswer {
                key,
                identity,
                commit,
                forge_attestation: row.try_get("k_forge_attestation")?,
            },
            how,
        )),
        commit,
    ))
}
