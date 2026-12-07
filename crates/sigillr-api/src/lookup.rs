//! The REST lookup handlers, and the lookups they share with gRPC.

#![allow(
    clippy::result_large_err,
    reason = "Problem is the error the Design names; an error answer is rare and leaves at once"
)]

use axum::Json;
use axum::extract::{Path, State};
use axum::response::{IntoResponse, Response};
use http::{HeaderValue, StatusCode, header};
use serde::Serialize;
use sigillr_model::{CommitId, Fingerprint, UserId};
use sigillr_telemetry::{LookupKey, LookupResult};
use time::OffsetDateTime;

use crate::ApiState;
use crate::answer::{
    CaStatus, IdentityLookup, KeyLookup, MatchedVia, Membership, MirrorFreshness, Problem,
};
use crate::ca::CaState;
use crate::cache::max_age;
use crate::fresh::fresh;
use crate::key_query::parse_key_query;

/// The header that names the registry commit an answer was read at.
pub const COMMIT_HEADER: &str = "sigillr-registry-commit";

/// The longest a stale mirror answer may be cached, in seconds (FTR-002).
pub const STALE_CACHE_CAP: u32 = 60;

/// A 200 answer: the JSON body with its cache lifetime and registry commit headers, and, when a
/// mirror answers from a sync older than its limit, `Warning: 110`.
pub struct Answer<T> {
    body: T,
    commit: String,
    cache_max_age: u32,
    stale: bool,
}

impl<T> Answer<T> {
    /// An online answer (no mirror block): `body`, read at `commit`, cacheable `n` seconds.
    pub(crate) fn new(commit: String, n: u32, body: T) -> Answer<T> {
        Answer {
            body,
            commit,
            cache_max_age: n,
            stale: false,
        }
    }
}

impl<T: Serialize> IntoResponse for Answer<T> {
    fn into_response(self) -> Response {
        let mut r = Json(self.body).into_response();
        let h = r.headers_mut();
        h.insert(header::CACHE_CONTROL, public_max_age(self.cache_max_age));
        if let Ok(v) = HeaderValue::from_str(&self.commit) {
            h.insert(COMMIT_HEADER, v);
        }
        if self.stale {
            h.insert(
                header::WARNING,
                HeaderValue::from_static("110 - \"Response is stale\""),
            );
        }
        r
    }
}

/// The mirror block of an answer and its cache lifetime: a stale mirror answer is cached at
/// most [`STALE_CACHE_CAP`] seconds.
pub(crate) fn mirror_block(s: &ApiState, n: u32) -> (Option<MirrorFreshness>, u32) {
    let m = s.source.mirror();
    let n = match &m {
        Some(m) if m.stale => n.min(STALE_CACHE_CAP),
        _ => n,
    };
    (m, n)
}

fn public_max_age(n: u32) -> HeaderValue {
    HeaderValue::from_str(&format!("public, max-age={n}"))
        .unwrap_or(HeaderValue::from_static("no-store"))
}

impl IntoResponse for Problem {
    fn into_response(self) -> Response {
        let status = StatusCode::from_u16(self.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
        let commit = self.registry_commit.clone();
        let cache = self.cache_max_age;
        let retry = self.retry_after();
        let mut r = (status, Json(self)).into_response();
        let h = r.headers_mut();
        h.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/problem+json"),
        );
        if status == StatusCode::SERVICE_UNAVAILABLE {
            h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        } else if let Some(n) = cache {
            h.insert(header::CACHE_CONTROL, public_max_age(n));
        }
        if let Some(n) = retry {
            h.insert(header::RETRY_AFTER, HeaderValue::from(n));
        }
        if let Some(v) = commit.and_then(|c| HeaderValue::from_str(&c).ok()) {
            h.insert(COMMIT_HEADER, v);
        }
        r
    }
}

/// The instance origin recorded in the registry at `commit`.
pub(crate) fn instance(s: &ApiState, commit: CommitId) -> Result<String, Problem> {
    s.reader
        .snapshot(commit)
        .and_then(|snap| snap.origin())
        .map_err(|e| {
            tracing::error!(error = %e, "registry origin unreadable");
            Problem::index_unavailable()
        })
}

/// The CA status of a CA-issued key (`None` for any other): from the configured source, else
/// unknown.
pub(crate) async fn ca_state(s: &ApiState, k: &sigillr_model::KeyRecord) -> Option<CaState> {
    if !matches!(k.issuer, sigillr_model::Issuer::Ca { .. }) {
        return None;
    }
    Some(match &s.ca_status {
        Some(source) => source.state(&k.fingerprint).await,
        None => CaState::UNKNOWN,
    })
}

/// The first key a candidate names: each candidate as a key's own fingerprint, then each as a
/// subkey (`key_alias`). No OpenPGP key can be bound yet (FTR-018), so a GPG fingerprint answers
/// not found, and the query syntax does not change when one can. One statement reads every
/// candidate, so the commit is the one they were all read at.
async fn find_key(
    s: &ApiState,
    candidates: &[Fingerprint],
) -> Result<(Option<sigillr_index::KeyAnswer>, CommitId, MatchedVia), Problem> {
    // parse_key_query returns at least one candidate.
    if candidates.is_empty() {
        return Err(Problem::invalid_fingerprint());
    }
    // DEF-027: every form, as key and as subkey, in one statement.
    let (found, commit) = s.source.key_by_any(candidates).await?;
    Ok(match found {
        Some((answer, how)) => {
            let via = match how {
                sigillr_index::KeyMatch::Primary => MatchedVia::Primary,
                sigillr_index::KeyMatch::Subkey => MatchedVia::Subkey,
            };
            (Some(answer), commit, via)
        }
        None => (None, commit, MatchedVia::Primary),
    })
}

/// The memberships of `user` read at `commit`, the commit a lookup read its answer at; `None`
/// when the source has moved on since (the caller asks both once more, FEAT-046).
async fn memberships_at(
    s: &ApiState,
    user: &UserId,
    commit: CommitId,
) -> Result<Option<Vec<Membership>>, Problem> {
    let (refs, at) = s.source.memberships_of(user).await?;
    Ok((at == commit).then(|| refs.iter().map(Membership::from).collect()))
}

/// Looks up the key `fp` (any accepted form): the answer and its cache lifetime. Records one
/// `lookup` when answered (found or not found), none for a 400 or 503. REST, gRPC and the
/// public pages (FTR-019) share it, so a page cannot differ from its JSON answer.
pub async fn lookup_key(s: &ApiState, fp: &str) -> Result<(KeyLookup, u32), Problem> {
    let candidates = parse_key_query(fp).map_err(|_| Problem::invalid_fingerprint())?;
    fresh(s).await?;
    let mut retried = false;
    let (answer, commit, via, memberships) = loop {
        let (answer, commit, via) = find_key(s, &candidates).await?;
        let Some(user) = answer.as_ref().map(|a| a.identity.record.user_id.clone()) else {
            break (answer, commit, via, Vec::new());
        };
        match memberships_at(s, &user, commit).await? {
            Some(m) => break (answer, commit, via, m),
            None if !retried => retried = true,
            None => return Err(Problem::index_unavailable()),
        }
    };
    let now = OffsetDateTime::now_utc();
    match answer {
        None => {
            // FTR-022: a parked identity's key, then a provisional registration's.
            if let Some(found) = parked_or_provisional_key(s, &candidates, commit, now).await? {
                s.metrics
                    .lookup(LookupKey::Fingerprint, LookupResult::Found);
                return Ok(found);
            }
            s.metrics
                .lookup(LookupKey::Fingerprint, LookupResult::NotFound);
            Err(Problem::key_not_found(
                commit.to_string(),
                max_age(s.cache_max_age, now, &[]),
            ))
        }
        Some(a) => {
            let age = max_age(s.cache_max_age, now, &[&a.key]);
            let age = crate::cache::cut_to_proof(age, &a.identity.record, now);
            let (mirror, n) = mirror_block(s, age);
            let inst = instance(s, commit)?;
            s.metrics
                .lookup(LookupKey::Fingerprint, LookupResult::Found);
            let mut answer = KeyLookup::from_answer(&a, now, n, &inst);
            answer.matched_via = via;
            answer.mirror = mirror;
            answer.memberships = memberships;
            if let Some(st) = ca_state(s, &a.key).await {
                (answer.status, answer.ca_status, answer.ca_checked_at) =
                    CaStatus::apply(answer.status, st);
            }
            Ok((answer, n))
        }
    }
}

/// Looks up the identity `id` (folded to lower case): the answer and its cache lifetime. The id
/// is checked only against the grammar every stored user_id has ([`UserId::from_registry`]), not
/// the sign-up rules, so an id admitted on appeal answers too (FEAT-021, MNT-006).
pub async fn lookup_identity(s: &ApiState, id: &str) -> Result<(IdentityLookup, u32), Problem> {
    let id = UserId::from_registry(&id.to_lowercase()).map_err(|_| Problem::invalid_user_id())?;
    fresh(s).await?;
    let mut retried = false;
    let (answer, commit, memberships) = loop {
        let (answer, commit) = s.source.identity(&id).await?;
        if answer.is_none() {
            break (answer, commit, Vec::new());
        }
        match memberships_at(s, &id, commit).await? {
            Some(m) => break (answer, commit, m),
            None if !retried => retried = true,
            None => return Err(Problem::index_unavailable()),
        }
    };
    let now = OffsetDateTime::now_utc();
    match answer {
        None => {
            // FTR-022: a parked identity, then a provisional registration.
            if let Some(found) = parked_or_provisional_identity(s, &id, commit, now).await? {
                s.metrics.lookup(LookupKey::UserId, LookupResult::Found);
                return Ok(found);
            }
            s.metrics.lookup(LookupKey::UserId, LookupResult::NotFound);
            Err(Problem::identity_not_found(
                commit.to_string(),
                max_age(s.cache_max_age, now, &[]),
            ))
        }
        Some(a) => {
            let keys: Vec<_> = a.keys.iter().collect();
            let age = max_age(s.cache_max_age, now, &keys);
            let age = crate::cache::cut_to_proof(age, &a.identity.record, now);
            let (mirror, n) = mirror_block(s, age);
            let inst = instance(s, commit)?;
            s.metrics.lookup(LookupKey::UserId, LookupResult::Found);
            let mut answer = IdentityLookup::from_answer(&a, now, n, &inst);
            answer.mirror = mirror;
            answer.memberships = memberships;
            for (wire, record) in answer.keys.iter_mut().zip(&a.keys) {
                if let Some(st) = ca_state(s, record).await {
                    (wire.status, wire.ca_status, wire.ca_checked_at) =
                        CaStatus::apply(wire.status, st);
                }
            }
            Ok((answer, n))
        }
    }
}

/// The cache lifetime of a provisional answer: as for its key, and never past `expires_at`.
fn provisional_max_age(s: &ApiState, now: OffsetDateTime, hit: &crate::ProvisionalHit) -> u32 {
    let n = max_age(s.cache_max_age, now, &[&hit.key]);
    let left = u32::try_from((hit.expires_at - now).whole_seconds().max(0)).unwrap_or(u32::MAX);
    n.min(left)
}

/// A key the index does not bind (FTR-022): a parked identity's key answers with its last
/// status; a provisional registration's key answers `provisional`. `None` when neither.
async fn parked_or_provisional_key(
    s: &ApiState,
    candidates: &[Fingerprint],
    commit: CommitId,
    now: OffsetDateTime,
) -> Result<Option<(KeyLookup, u32)>, Problem> {
    for fp in candidates {
        let (found, at) = s.source.parked_key(fp).await?;
        if let Some(p) = found {
            let (mirror, n) = mirror_block(s, max_age(s.cache_max_age, now, &[]));
            let inst = instance(s, at)?;
            let mut answer = KeyLookup::from_parked(&p, now, n, &inst);
            answer.mirror = mirror;
            return Ok(Some((answer, n)));
        }
    }
    let Some(source) = &s.provisional else {
        return Ok(None);
    };
    for fp in candidates {
        if let Ok(Some(hit)) = source.by_fingerprint(fp).await {
            let n = provisional_max_age(s, now, &hit);
            let inst = instance(s, commit)?;
            return Ok(Some((
                KeyLookup::from_provisional(&hit, commit.to_string(), now, n, &inst),
                n,
            )));
        }
    }
    Ok(None)
}

/// An identity the index does not hold (FTR-022): a parked identity with its keys from the
/// tombstone, or a provisional registration. `None` when neither.
pub(crate) async fn parked_or_provisional_identity(
    s: &ApiState,
    id: &UserId,
    commit: CommitId,
    now: OffsetDateTime,
) -> Result<Option<(IdentityLookup, u32)>, Problem> {
    let (found, at) = s.source.parked_identity(id).await?;
    if let Some(p) = found {
        let (mirror, n) = mirror_block(s, max_age(s.cache_max_age, now, &[]));
        let inst = instance(s, at)?;
        let mut answer = IdentityLookup::from_parked(&p, now, n, &inst);
        answer.mirror = mirror;
        return Ok(Some((answer, n)));
    }
    let Some(source) = &s.provisional else {
        return Ok(None);
    };
    if let Ok(Some(hit)) = source.by_user_id(id).await {
        let n = provisional_max_age(s, now, &hit);
        let inst = instance(s, commit)?;
        return Ok(Some((
            IdentityLookup::from_provisional(&hit, commit.to_string(), now, n, &inst),
            n,
        )));
    }
    Ok(None)
}

/// Look up a key by fingerprint.
///
/// Returns the identity the key is bound to, the key's status and validity, the proofing
/// level and the registry commit the answer was read at.
#[utoipa::path(
    get,
    path = "/v1/keys/{fingerprint}",
    tag = "lookup",
    operation_id = "get_key",
    params(
        ("fingerprint" = String, Path,
         description = "`sha256:<64 hex>`, `sha256-<64 hex>`, `ssh:<64 hex>`, `ssh-<64 hex>`, bare 64 hex, \
                        or OpenSSH's `SHA256:<base64>`; case-insensitive except the base64. \
                        8- and 16-hex key ids and `MD5:` are refused")
    ),
    responses(
        (status = 200, description = "The key and its identity", body = KeyLookup,
         headers(
             ("Cache-Control" = String, description = "`public, max-age=<cache_max_age>`"),
             ("Sigillr-Registry-Commit" = String, description = "The registry commit read at"),
             ("Warning" = String, description = "`110 - \"Response is stale\"`, only from a mirror whose last sync is older than its limit")
         )),
        (status = 400, description = "`invalid_fingerprint`", body = Problem,
         content_type = "application/problem+json"),
        (status = 404, description = "`key_not_found`", body = Problem,
         content_type = "application/problem+json",
         headers(
             ("Cache-Control" = String, description = "`public, max-age=<cache_max_age>`"),
             ("Sigillr-Registry-Commit" = String, description = "The registry commit read at")
         )),
        (status = 503, description = "`index_behind`, `index_unavailable` or `registry_not_verified`", body = Problem,
         content_type = "application/problem+json",
         headers(
             ("Cache-Control" = String, description = "`no-store`"),
             ("Retry-After" = u32, description = "1 for `index_behind`, 5 for `index_unavailable`, 60 for `registry_not_verified`")
         ))
    )
)]
pub(crate) async fn get_key(
    State(s): State<ApiState>,
    Path(fp): Path<String>,
) -> Result<Answer<KeyLookup>, Problem> {
    let (body, n) = lookup_key(&s, &fp).await?;
    Ok(Answer {
        commit: body.registry_commit.clone(),
        cache_max_age: n,
        stale: body.mirror.as_ref().is_some_and(|m| m.stale),
        body,
    })
}

/// Look up an identity by user_id.
///
/// Returns the identity and each of its keys with its status, revoked and expired ones
/// included, sorted by fingerprint.
#[utoipa::path(
    get,
    path = "/v1/identities/{user_id}",
    tag = "lookup",
    operation_id = "get_identity",
    params(
        ("user_id" = String, Path, description = "The user_id, folded to lower case")
    ),
    responses(
        (status = 200, description = "The identity and its keys", body = IdentityLookup,
         headers(
             ("Cache-Control" = String, description = "`public, max-age=<cache_max_age>`"),
             ("Sigillr-Registry-Commit" = String, description = "The registry commit read at"),
             ("Warning" = String, description = "`110 - \"Response is stale\"`, only from a mirror whose last sync is older than its limit")
         )),
        (status = 400, description = "`invalid_user_id`", body = Problem,
         content_type = "application/problem+json"),
        (status = 404, description = "`identity_not_found`", body = Problem,
         content_type = "application/problem+json",
         headers(
             ("Cache-Control" = String, description = "`public, max-age=<cache_max_age>`"),
             ("Sigillr-Registry-Commit" = String, description = "The registry commit read at")
         )),
        (status = 503, description = "`index_behind`, `index_unavailable` or `registry_not_verified`", body = Problem,
         content_type = "application/problem+json",
         headers(
             ("Cache-Control" = String, description = "`no-store`"),
             ("Retry-After" = u32, description = "1 for `index_behind`, 5 for `index_unavailable`, 60 for `registry_not_verified`")
         ))
    )
)]
pub(crate) async fn get_identity(
    State(s): State<ApiState>,
    Path(id): Path<String>,
) -> Result<Answer<IdentityLookup>, Problem> {
    let (body, n) = lookup_identity(&s, &id).await?;
    Ok(Answer {
        commit: body.registry_commit.clone(),
        cache_max_age: n,
        stale: body.mirror.as_ref().is_some_and(|m| m.stale),
        body,
    })
}
