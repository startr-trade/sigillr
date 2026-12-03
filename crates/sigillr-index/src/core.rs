//! The identities and keys projection: batch delete and insert, and decoding rows back into
//! records.

use serde::Serialize;
use serde::de::DeserializeOwned;
use sigillr_model::{
    Bound, Fingerprint, IdentityRecord, KeyRecord, LifecyclePolicy, OpSeq, Pseudonym, UserId,
};
use sigillr_pg::{GenericClient, Row};
use sigillr_store::IdentityDir;
use time::OffsetDateTime;

use crate::{IdentityView, IndexError};

/// The identity columns, aliased `i_*`, of `identities i`.
pub(crate) const IDENTITY_COLS: &str = "i.user_id AS i_user_id, i.kind AS i_kind, \
     i.pseudonym AS i_pseudonym, i.nip05_pubkey AS i_nip05_pubkey, i.tags AS i_tags, \
     i.proofing AS i_proofing, i.proof AS i_proof, i.status AS i_status, i.nip05 AS i_nip05, \
     i.members AS i_members, i.admins AS i_admins, i.created AS i_created, i.pending_recovery AS i_pending_recovery, \
     i.pending_disable AS i_pending_disable, \
     i.profile_retired_at AS i_profile_retired_at";

/// The key columns, aliased `k_*`, of `keys k`.
pub(crate) const KEY_COLS: &str = "k.fingerprint AS k_fingerprint, k.user_id AS k_user_id, \
     k.key_type AS k_key_type, k.usage AS k_usage, k.algorithm AS k_algorithm, \
     k.public_key AS k_public_key, k.not_before AS k_not_before, k.not_after AS k_not_after, \
     k.subkeys AS k_subkeys, k.issuer AS k_issuer, k.status AS k_status, \
     k.bound_at AS k_bound_at, k.bound_op AS k_bound_op, k.revoked AS k_revoked, \
     k.binding_until AS k_binding_until, k.forge_attestation AS k_forge_attestation";

/// Deletes the identities `ids` (their keys cascade).
pub(crate) async fn delete(tx: &impl GenericClient, ids: &[UserId]) -> Result<(), IndexError> {
    if ids.is_empty() {
        return Ok(());
    }
    let ids: Vec<&str> = ids.iter().map(UserId::as_str).collect();
    let st = tx
        .prepare_cached("DELETE FROM identities WHERE user_id = ANY($1::text[])")
        .await?;
    tx.execute(&st, &[&ids]).await?;
    Ok(())
}

/// The latest `valid_until` of `keys` (FTR-022); `None` when there is no key or one has no end.
pub(crate) fn identity_valid_until(
    keys: &[KeyRecord],
    policy: Option<&LifecyclePolicy>,
) -> Option<OffsetDateTime> {
    let mut latest: Option<OffsetDateTime> = None;
    for k in keys {
        let end = k.valid_until(policy)?;
        latest = Some(latest.map_or(end, |l| l.max(end)));
    }
    latest
}

/// Inserts the identities and keys of `dirs`, one statement each, via UNNEST arrays. Array
/// columns travel as JSON text, since PostgreSQL arrays cannot be ragged. The keys' binding and
/// validity ends are written with `policy` (FTR-022), so a key read back carries its effective
/// binding end.
pub(crate) async fn insert(
    tx: &impl GenericClient,
    dirs: &[IdentityDir],
    policy: Option<&LifecyclePolicy>,
) -> Result<(), IndexError> {
    if dirs.is_empty() {
        return Ok(());
    }
    let mut user_id = Vec::new();
    let mut kind = Vec::new();
    let mut pseudonym = Vec::new();
    let mut nip05_pubkey = Vec::new();
    let mut tags = Vec::new();
    let mut proofing = Vec::new();
    let mut proof: Vec<Option<String>> = Vec::new();
    let mut status = Vec::new();
    let mut nip05 = Vec::new();
    let mut members = Vec::new();
    let mut admins = Vec::new();
    let mut created = Vec::new();
    let mut ivalid: Vec<Option<OffsetDateTime>> = Vec::new();
    let mut ended: Vec<Option<OffsetDateTime>> = Vec::new();
    for d in dirs {
        let r = &d.identity;
        ended.push(crate::memberships::ended_at(d));
        ivalid.push(identity_valid_until(&d.keys, policy));
        user_id.push(r.user_id.as_str().to_owned());
        kind.push(word_of(&r.kind)?);
        pseudonym.push(r.pseudonym.as_ref().map(|p| p.as_str().to_owned()));
        nip05_pubkey.push(r.nip05_pubkey.clone());
        tags.push(json_text(&r.tags)?);
        proofing.push(word_of(&r.proofing)?);
        proof.push(r.proof.as_ref().map(json_text).transpose()?);
        status.push(word_of(&r.status)?);
        nip05.push(r.nip05);
        let m: Vec<&str> = r.members.iter().map(UserId::as_str).collect();
        members.push(json_text(&m)?);
        let a: Vec<&str> = r.admins.iter().map(UserId::as_str).collect();
        admins.push(json_text(&a)?);
        created.push(r.created);
    }
    let st = tx
        .prepare_cached(
        "INSERT INTO identities (user_id, kind, pseudonym, nip05_pubkey, tags, proofing, status, \
         nip05, members, created, pending_recovery, admins, valid_until, proof, ended_at) \
         SELECT u, k, p, n, ARRAY(SELECT jsonb_array_elements_text(t::jsonb)), pr, st, n5, \
         ARRAY(SELECT jsonb_array_elements_text(mb::jsonb)), c, NULL, \
         ARRAY(SELECT jsonb_array_elements_text(ad::jsonb)), vu, pf::jsonb, ea \
         FROM UNNEST($1::text[], $2::text[], $3::text[], $4::text[], $5::text[], $6::text[], \
         $7::text[], $8::bool[], $9::text[], $10::timestamptz[], $11::text[], \
         $12::timestamptz[], $13::text[], $14::timestamptz[]) \
         AS x(u, k, p, n, t, pr, st, n5, mb, c, ad, vu, pf, ea)",
    )
    .await?;
    tx.execute(
        &st,
        &[
            &user_id,
            &kind,
            &pseudonym,
            &nip05_pubkey,
            &tags,
            &proofing,
            &status,
            &nip05,
            &members,
            &created,
            &admins,
            &ivalid,
            &proof,
            &ended,
        ],
    )
    .await?;

    let mut fingerprint = Vec::new();
    let mut owner = Vec::new();
    let mut key_type = Vec::new();
    let mut usage = Vec::new();
    let mut algorithm = Vec::new();
    let mut public_key = Vec::new();
    let mut not_before = Vec::new();
    let mut not_after: Vec<Option<OffsetDateTime>> = Vec::new();
    let mut subkeys = Vec::new();
    let mut issuer = Vec::new();
    let mut kstatus = Vec::new();
    let mut bound_at = Vec::new();
    let mut bound_op = Vec::new();
    let mut revoked: Vec<Option<serde_json::Value>> = Vec::new();
    let mut binding_until: Vec<Option<OffsetDateTime>> = Vec::new();
    let mut valid_until: Vec<Option<OffsetDateTime>> = Vec::new();
    for d in dirs {
        for k in &d.keys {
            binding_until.push(k.binding_end(policy));
            valid_until.push(k.valid_until(policy));
            fingerprint.push(k.fingerprint.to_string());
            owner.push(d.identity.user_id.as_str().to_owned());
            key_type.push(word_of(&k.key_type)?);
            usage.push(word_of(&k.usage)?);
            algorithm.push(k.algorithm.clone());
            public_key.push(k.public_key.clone());
            not_before.push(k.not_before);
            not_after.push(k.not_after);
            let s: Vec<String> = k.subkeys.iter().map(ToString::to_string).collect();
            subkeys.push(json_text(&s)?);
            issuer.push(to_json(&k.issuer)?);
            kstatus.push(word_of(&k.status)?);
            bound_at.push(k.bound.at);
            bound_op.push(op_to_db(k.bound.op)?);
            revoked.push(k.revoked.as_ref().map(to_json).transpose()?);
        }
    }
    if fingerprint.is_empty() {
        return Ok(());
    }
    let st = tx
        .prepare_cached(
            "INSERT INTO keys (fingerprint, user_id, key_type, usage, algorithm, public_key, \
         not_before, not_after, subkeys, issuer, status, bound_at, bound_op, revoked, \
         binding_until, valid_until) \
         SELECT f, u, kt, us, al, pk, nb, na, ARRAY(SELECT jsonb_array_elements_text(sk::jsonb)), \
         iss, st, ba, bo, rv, bu, vu \
         FROM UNNEST($1::text[], $2::text[], $3::text[], $4::text[], $5::text[], $6::text[], \
         $7::timestamptz[], $8::timestamptz[], $9::text[], $10::jsonb[], $11::text[], \
         $12::timestamptz[], $13::int4[], $14::jsonb[], $15::timestamptz[], $16::timestamptz[]) \
         AS x(f, u, kt, us, al, pk, nb, na, sk, iss, st, ba, bo, rv, bu, vu)",
        )
        .await?;
    tx.execute(
        &st,
        &[
            &fingerprint,
            &owner,
            &key_type,
            &usage,
            &algorithm,
            &public_key,
            &not_before,
            &not_after,
            &subkeys,
            &issuer,
            &kstatus,
            &bound_at,
            &bound_op,
            &revoked,
            &binding_until,
            &valid_until,
        ],
    )
    .await?;
    Ok(())
}

/// The identity in the `i_*` columns of `row`.
pub(crate) fn identity_from_row(row: &Row) -> Result<IdentityView, IndexError> {
    let tags: Vec<String> = row.try_get("i_tags")?;
    let members: Vec<String> = row.try_get("i_members")?;
    let admins: Vec<String> = row.try_get("i_admins")?;
    let pseudonym: Option<String> = row.try_get("i_pseudonym")?;
    let proof: Option<serde_json::Value> = row.try_get("i_proof")?;
    let record = IdentityRecord {
        user_id: user_id(row.try_get("i_user_id")?)?,
        kind: word(row.try_get("i_kind")?)?,
        pseudonym: pseudonym
            .map(|p| Pseudonym::from_registry(&p).map_err(corrupt))
            .transpose()?,
        tags,
        proofing: word(row.try_get("i_proofing")?)?,
        proof: proof
            .map(serde_json::from_value)
            .transpose()
            .map_err(corrupt)?,
        status: word(row.try_get("i_status")?)?,
        nip05: row.try_get("i_nip05")?,
        nip05_pubkey: row.try_get("i_nip05_pubkey")?,
        members: members.into_iter().map(user_id).collect::<Result<_, _>>()?,
        admins: admins.into_iter().map(user_id).collect::<Result<_, _>>()?,
        created: row.try_get("i_created")?,
    };
    Ok(IdentityView {
        record,
        pending_recovery: row.try_get("i_pending_recovery")?,
        pending_disable: row.try_get("i_pending_disable")?,
        profile_retired_at: row.try_get("i_profile_retired_at")?,
    })
}

/// The key in the `k_*` columns of `row`, with the user_id it is bound to.
pub(crate) fn key_from_row(row: &Row) -> Result<(UserId, KeyRecord), IndexError> {
    let subkeys: Vec<String> = row.try_get("k_subkeys")?;
    let revoked: Option<serde_json::Value> = row.try_get("k_revoked")?;
    let key = KeyRecord {
        fingerprint: fingerprint(row.try_get("k_fingerprint")?)?,
        key_type: word(row.try_get("k_key_type")?)?,
        usage: word(row.try_get("k_usage")?)?,
        algorithm: row.try_get("k_algorithm")?,
        public_key: row.try_get("k_public_key")?,
        not_before: row.try_get("k_not_before")?,
        not_after: row.try_get("k_not_after")?,
        issuer: from_json(row.try_get("k_issuer")?)?,
        status: word(row.try_get("k_status")?)?,
        bound: Bound {
            at: row.try_get("k_bound_at")?,
            op: op_from_db(row.try_get("k_bound_op")?)?,
        },
        binding_until: row.try_get("k_binding_until")?,
        revoked: revoked.map(from_json).transpose()?,
        subkeys: subkeys
            .into_iter()
            .map(fingerprint)
            .collect::<Result<_, _>>()?,
    };
    Ok((user_id(row.try_get("k_user_id")?)?, key))
}

pub(crate) fn corrupt(e: impl std::fmt::Display) -> IndexError {
    IndexError::Corrupt(e.to_string())
}

pub(crate) fn user_id(s: String) -> Result<UserId, IndexError> {
    UserId::from_registry(&s).map_err(|e| IndexError::Corrupt(format!("user_id `{s}`: {e}")))
}

pub(crate) fn fingerprint(s: String) -> Result<Fingerprint, IndexError> {
    s.parse()
        .map_err(|e| IndexError::Corrupt(format!("fingerprint `{s}`: {e:?}")))
}

pub(crate) fn op_to_db(op: OpSeq) -> Result<i32, IndexError> {
    i32::try_from(op.get()).map_err(corrupt)
}

pub(crate) fn op_from_db(n: i32) -> Result<OpSeq, IndexError> {
    u32::try_from(n).map(OpSeq::new).map_err(corrupt)
}

/// The record word a unit enum serialises to (`person`, `self-asserted`, …).
pub(crate) fn word_of<T: Serialize>(v: &T) -> Result<String, IndexError> {
    match to_json(v)? {
        serde_json::Value::String(s) => Ok(s),
        other => Err(IndexError::Corrupt(format!("expected a word, got {other}"))),
    }
}

/// The unit enum a stored word names.
pub(crate) fn word<T: DeserializeOwned>(s: String) -> Result<T, IndexError> {
    from_json(serde_json::Value::String(s))
}

pub(crate) fn to_json<T: Serialize>(v: &T) -> Result<serde_json::Value, IndexError> {
    serde_json::to_value(v).map_err(corrupt)
}

pub(crate) fn from_json<T: DeserializeOwned>(v: serde_json::Value) -> Result<T, IndexError> {
    serde_json::from_value(v).map_err(corrupt)
}

fn json_text<T: Serialize + ?Sized>(v: &T) -> Result<String, IndexError> {
    serde_json::to_string(v).map_err(corrupt)
}
