//! The parked projection (FTR-022): one `parked` row per parked identity and one `parked_keys`
//! row per key of its tombstone, so a lookup of a parked key or user_id stays one indexed query.
//! Also the park job's candidate query over `identities.valid_until`.

use sigillr_model::{CommitId, Fingerprint, OpSeq, ParkedKey, ParkedRecord, UserId};
use sigillr_pg::{GenericClient, Pool, Row};
use time::OffsetDateTime;

use crate::core::{fingerprint, from_json, op_from_db, op_to_db, to_json, user_id, word, word_of};
use crate::schema::commit_id;
use crate::{IndexError, ParkedIdentityAnswer, ParkedKeyAnswer};

/// Deletes the parked rows of `ids` (their keys cascade).
pub(crate) async fn delete(tx: &impl GenericClient, ids: &[UserId]) -> Result<(), IndexError> {
    if ids.is_empty() {
        return Ok(());
    }
    let ids: Vec<&str> = ids.iter().map(UserId::as_str).collect();
    let st = tx
        .prepare_cached("DELETE FROM parked WHERE user_id = ANY($1::text[])")
        .await?;
    tx.execute(&st, &[&ids]).await?;
    Ok(())
}

/// Inserts the tombstones `recs` and their keys, one statement each.
/// Inserts the tombstones `recs`, each with the pending recovery its ops hold (the decision of
/// 2026-12-01: a parked identity stays parked while its recovery waits), and their keys.
pub(crate) async fn insert(
    tx: &impl GenericClient,
    entries: &[(ParkedRecord, Option<serde_json::Value>)],
) -> Result<(), IndexError> {
    if entries.is_empty() {
        return Ok(());
    }
    let recs: Vec<&ParkedRecord> = entries.iter().map(|(r, _)| r).collect();
    let pending: Vec<Option<serde_json::Value>> = entries.iter().map(|(_, p)| p.clone()).collect();
    let mut uid = Vec::new();
    let mut kind = Vec::new();
    let mut proofing = Vec::new();
    let mut parked_at = Vec::new();
    let mut since = Vec::new();
    let mut from = Vec::new();
    let mut last_op = Vec::new();
    for r in &recs {
        uid.push(r.user_id.as_str().to_owned());
        kind.push(word_of(&r.kind)?);
        proofing.push(word_of(&r.proofing)?);
        parked_at.push(r.parked_at);
        since.push(r.no_valid_key_since);
        from.push(r.parked_from.to_string());
        last_op.push(op_to_db(r.last_op)?);
    }
    let st = tx
        .prepare_cached(
            "INSERT INTO parked (user_id, kind, proofing, parked_at, no_valid_key_since, \
             parked_from, last_op, pending_recovery) \
             SELECT * FROM UNNEST($1::text[], $2::text[], $3::text[], $4::timestamptz[], \
             $5::timestamptz[], $6::text[], $7::int4[], $8::jsonb[])",
        )
        .await?;
    tx.execute(
        &st,
        &[
            &uid, &kind, &proofing, &parked_at, &since, &from, &last_op, &pending,
        ],
    )
    .await?;

    let mut fp = Vec::new();
    let mut owner = Vec::new();
    let mut key_type = Vec::new();
    let mut usage = Vec::new();
    let mut algorithm = Vec::new();
    let mut public_key = Vec::new();
    let mut not_before = Vec::new();
    let mut not_after: Vec<Option<OffsetDateTime>> = Vec::new();
    let mut binding_until: Vec<Option<OffsetDateTime>> = Vec::new();
    let mut issuer = Vec::new();
    let mut status = Vec::new();
    let mut revoked: Vec<Option<serde_json::Value>> = Vec::new();
    for r in &recs {
        for k in &r.keys {
            fp.push(k.fingerprint.to_string());
            owner.push(r.user_id.as_str().to_owned());
            key_type.push(word_of(&k.key_type)?);
            usage.push(word_of(&k.usage)?);
            algorithm.push(k.algorithm.clone());
            public_key.push(k.public_key.clone());
            not_before.push(k.not_before);
            not_after.push(k.not_after);
            binding_until.push(k.binding_until);
            issuer.push(to_json(&k.issuer)?);
            status.push(word_of(&k.status)?);
            revoked.push(k.revoked.as_ref().map(to_json).transpose()?);
        }
    }
    if fp.is_empty() {
        return Ok(());
    }
    let st = tx
        .prepare_cached(
            "INSERT INTO parked_keys (fingerprint, user_id, key_type, usage, algorithm, \
             not_before, not_after, binding_until, issuer, status, revoked, public_key) \
             SELECT * FROM UNNEST($1::text[], $2::text[], $3::text[], $4::text[], $5::text[], \
             $6::timestamptz[], $7::timestamptz[], $8::timestamptz[], $9::jsonb[], $10::text[], \
             $11::jsonb[], $12::text[])",
        )
        .await?;
    tx.execute(
        &st,
        &[
            &fp,
            &owner,
            &key_type,
            &usage,
            &algorithm,
            &not_before,
            &not_after,
            &binding_until,
            &issuer,
            &status,
            &revoked,
            &public_key,
        ],
    )
    .await?;
    Ok(())
}

const PARKED_COLS: &str = "p.user_id AS p_user_id, p.kind AS p_kind, p.proofing AS p_proofing, \
     p.parked_at AS p_parked_at, p.no_valid_key_since AS p_since, p.parked_from AS p_from, \
     p.last_op AS p_last_op, p.pending_recovery AS p_pending_recovery";

const PARKED_KEY_COLS: &str = "pk.fingerprint AS pk_fingerprint, pk.key_type AS pk_key_type, \
     pk.usage AS pk_usage, pk.algorithm AS pk_algorithm, pk.not_before AS pk_not_before, \
     pk.not_after AS pk_not_after, pk.binding_until AS pk_binding_until, pk.issuer AS pk_issuer, \
     pk.status AS pk_status, pk.revoked AS pk_revoked, pk.public_key AS pk_public_key";

fn parked_key_from_row(row: &Row) -> Result<ParkedKey, IndexError> {
    let revoked: Option<serde_json::Value> = row.try_get("pk_revoked")?;
    Ok(ParkedKey {
        fingerprint: fingerprint(row.try_get("pk_fingerprint")?)?,
        key_type: word(row.try_get("pk_key_type")?)?,
        usage: word(row.try_get("pk_usage")?)?,
        algorithm: row.try_get("pk_algorithm")?,
        public_key: row.try_get("pk_public_key")?,
        not_before: row.try_get("pk_not_before")?,
        not_after: row.try_get("pk_not_after")?,
        binding_until: row.try_get("pk_binding_until")?,
        issuer: from_json(row.try_get("pk_issuer")?)?,
        status: word(row.try_get("pk_status")?)?,
        revoked: revoked.map(from_json).transpose()?,
    })
}

fn parked_from_row(row: &Row, keys: Vec<ParkedKey>) -> Result<ParkedRecord, IndexError> {
    let from: String = row.try_get("p_from")?;
    let last_op: i32 = row.try_get("p_last_op")?;
    Ok(ParkedRecord {
        user_id: user_id(row.try_get("p_user_id")?)?,
        kind: word(row.try_get("p_kind")?)?,
        proofing: word(row.try_get("p_proofing")?)?,
        parked_at: row.try_get("p_parked_at")?,
        no_valid_key_since: row.try_get("p_since")?,
        parked_from: commit_id(from)?,
        last_op: op_from_db(last_op).unwrap_or(OpSeq::FIRST),
        keys,
    })
}

/// The parked key `fp` with its identity's tombstone fields, and the commit (returned also when
/// not found). One statement.
pub(crate) async fn parked_key(
    pool: &Pool,
    fp: &Fingerprint,
) -> Result<(Option<ParkedKeyAnswer>, CommitId), IndexError> {
    let sql = format!(
        "SELECT m.commit AS commit, {PARKED_KEY_COLS}, {PARKED_COLS} FROM index_meta m \
         LEFT JOIN parked_keys pk ON pk.fingerprint = $1 \
         LEFT JOIN parked p ON p.user_id = pk.user_id"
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
    let found: Option<String> = row.try_get("pk_fingerprint")?;
    if found.is_none() {
        return Ok((None, commit));
    }
    let key = parked_key_from_row(&row)?;
    let rec = parked_from_row(&row, Vec::new())?;
    Ok((
        Some(ParkedKeyAnswer {
            status: key.status,
            key,
            user_id: rec.user_id,
            kind: rec.kind,
            proofing: rec.proofing,
            parked_at: rec.parked_at,
            commit,
        }),
        commit,
    ))
}

/// The parked identity `id` with its tombstone's keys sorted by fingerprint, and the commit
/// (returned also when not found). One statement.
pub(crate) async fn parked_identity(
    pool: &Pool,
    id: &UserId,
) -> Result<(Option<ParkedIdentityAnswer>, CommitId), IndexError> {
    let sql = format!(
        "SELECT m.commit AS commit, {PARKED_COLS}, {PARKED_KEY_COLS} FROM index_meta m \
         LEFT JOIN parked p ON p.user_id = $1 \
         LEFT JOIN parked_keys pk ON pk.user_id = p.user_id \
         ORDER BY pk.fingerprint"
    );
    // DEF-044: a lookup statement is prepared once per connection, so the server plans it once
    // rather than on every request
    let c = pool.get().await?;
    let st = c.prepare_cached(&sql).await?;
    let rows = c.query(&st, &[&id.as_str()]).await?;
    let first = rows.first().ok_or(IndexError::Empty)?;
    let commit = commit_id(first.try_get("commit")?)?;
    let found: Option<String> = first.try_get("p_user_id")?;
    if found.is_none() {
        return Ok((None, commit));
    }
    let mut keys = Vec::new();
    for row in &rows {
        let k: Option<String> = row.try_get("pk_fingerprint")?;
        if k.is_some() {
            keys.push(parked_key_from_row(row)?);
        }
    }
    let record = parked_from_row(first, keys)?;
    let pending_recovery: Option<serde_json::Value> = first.try_get("p_pending_recovery")?;
    Ok((
        Some(ParkedIdentityAnswer {
            record,
            pending_recovery,
            commit,
        }),
        commit,
    ))
}

/// The active identities whose latest key validity ended at or before `cutoff`, oldest first,
/// at most `limit` (served by `identities_park`).
pub(crate) async fn park_candidates(
    pool: &Pool,
    cutoff: OffsetDateTime,
    limit: u32,
) -> Result<Vec<UserId>, IndexError> {
    let c = pool.get().await?;
    let rows = c
        .query(
            "SELECT user_id FROM identities WHERE status = 'active' AND valid_until <= $1 \
             ORDER BY valid_until, user_id LIMIT $2",
            &[&cutoff, &i64::from(limit)],
        )
        .await?;
    rows.iter().map(|r| user_id(r.try_get(0)?)).collect()
}
