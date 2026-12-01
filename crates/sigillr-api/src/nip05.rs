//! NIP-05 names (FEAT-044): `GET /.well-known/nostr.json?name=<user_id>` answers the Nostr
//! public key a user has pointed their name `user_id@<host>` at, while they have the name on.
//!
//! Every case that names no one gets the same empty `names` object, so the route tells nothing
//! beyond what the public registry shows and never lists names. A failing index answers 503,
//! never an empty object, which a client would cache as "no such name". A state without
//! [`ApiState::nip05_source`] (a mirror, which does not hold the instance's host name) answers
//! 409 `not_served_by_a_mirror`. The route never redirects (NIP-05 fetchers ignore redirects).

#![allow(
    clippy::result_large_err,
    reason = "Problem is the error the Design names; an error answer is rare and leaves at once"
)]

use std::collections::BTreeMap;

use axum::Json;
use axum::extract::rejection::QueryRejection;
use axum::extract::{Query, State};
use axum::response::{IntoResponse, Response};
use http::{HeaderValue, StatusCode, header};
use serde::{Deserialize, Serialize};
use sigillr_model::UserId;
use sigillr_telemetry::Nip05Result;
use utoipa::ToSchema;

use crate::ApiState;
use crate::answer::Problem;
use crate::fresh::{fresh, index_problem};
use crate::lookup::COMMIT_HEADER;

/// The route's path.
pub const NOSTR_PATH: &str = "/.well-known/nostr.json";

/// The longest name looked up; a longer one answers the empty object.
pub const MAX_NAME_CHARS: usize = 64;

/// The query: `name`, the local part of the NIP-05 name (a user_id).
#[derive(Debug, Deserialize)]
pub struct NameQuery {
    /// The local part asked about.
    #[serde(default)]
    pub name: Option<String>,
}

/// The answer: a map of the name asked about to its 64-hex public key, or empty.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct NostrNames {
    /// The name (lower case) and its Nostr public key (64 lower-case hex), or nothing.
    pub names: BTreeMap<String, String>,
}

/// 409 `not_served_by_a_mirror`: this instance does not serve NIP-05 names.
fn not_served() -> Problem {
    Problem::new(
        409,
        "Conflict",
        "not_served_by_a_mirror",
        "A mirror does not serve this route; ask the instance that holds the registry.",
    )
}

fn names(
    s: &ApiState,
    names: BTreeMap<String, String>,
    commit: Option<sigillr_model::CommitId>,
) -> Response {
    let secs = s.cache_max_age.as_secs();
    let mut r = (StatusCode::OK, Json(NostrNames { names })).into_response();
    let h = r.headers_mut();
    if let Ok(v) = HeaderValue::from_str(&format!("public, max-age={secs}")) {
        h.insert(header::CACHE_CONTROL, v);
    }
    if let Some(v) = commit.and_then(|c| HeaderValue::from_str(&c.to_string()).ok()) {
        h.insert(COMMIT_HEADER, v);
    }
    r
}

/// The name asked about, as a user_id, when it can name one.
fn user_of(query: Result<Query<NameQuery>, QueryRejection>) -> Option<(String, UserId)> {
    let name = query.ok()?.0.name?;
    if name.chars().count() > MAX_NAME_CHARS {
        return None;
    }
    let lower = name.to_lowercase();
    let user = UserId::from_registry(&lower).ok()?;
    Some((lower, user))
}

async fn answer(
    s: &ApiState,
    query: Result<Query<NameQuery>, QueryRejection>,
) -> Result<(Response, Nip05Result), Problem> {
    let Some(index) = s.nip05_source.as_ref() else {
        return Err(not_served());
    };
    let Some((name, user)) = user_of(query) else {
        return Ok((names(s, BTreeMap::new(), None), Nip05Result::Empty));
    };
    fresh(s).await?;
    let (key, commit) = index
        .nip05_pubkey(&user)
        .await
        .map_err(|e| index_problem(&e))?;
    Ok(match key {
        Some(key) => (
            names(s, BTreeMap::from([(name, key)]), Some(commit)),
            Nip05Result::Hit,
        ),
        None => (names(s, BTreeMap::new(), Some(commit)), Nip05Result::Empty),
    })
}

/// The NIP-05 name of a user (Nostr).
///
/// Answers `{"names":{"<name>":"<64 hex>"}}` while the user has turned their name on, and
/// `{"names":{}}` for every other name, a missing one, or a query that cannot be read. The name
/// shows only that this user pointed it at that key: identification, not verification.
#[utoipa::path(
    get,
    path = "/.well-known/nostr.json",
    tag = "interop",
    operation_id = "get_nostr_json",
    params(
        ("name" = Option<String>, Query, description = "The local part of the NIP-05 name: a user_id, any case, at most 64 characters")
    ),
    responses(
        (status = 200, description = "The name's key, or an empty `names` object", body = NostrNames,
         content_type = "application/json",
         headers(
             ("Cache-Control" = String, description = "`public, max-age=<cache_max_age>`"),
             ("Sigillr-Registry-Commit" = String, description = "The registry commit read at, when the index was read")
         )),
        (status = 409, description = "`not_served_by_a_mirror`", body = Problem,
         content_type = "application/problem+json"),
        (status = 503, description = "`index_behind`, `index_unavailable` or `registry_not_verified`", body = Problem,
         content_type = "application/problem+json",
         headers(
             ("Cache-Control" = String, description = "`no-store`"),
             ("Retry-After" = u32, description = "1 for `index_behind`, 5 for `index_unavailable`, 60 for `registry_not_verified`")
         ))
    )
)]
pub(crate) async fn get_nostr_json(
    State(s): State<ApiState>,
    query: Result<Query<NameQuery>, QueryRejection>,
) -> Response {
    match answer(&s, query).await {
        Ok((r, result)) => {
            s.metrics.nip05_request(result);
            r
        }
        Err(p) => {
            s.metrics.nip05_request(Nip05Result::Unavailable);
            p.into_response()
        }
    }
}
