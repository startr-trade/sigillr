//! A user's keys over JSON (FEAT-030), on the certificate host: the list with each key's status,
//! and the revoke. Every route needs a login with a bound, valid certificate; only the
//! identity's own keys are listed or changed. Refusals are `Problem` bodies (`code`), except the
//! permanence notice's, which every publishing route answers the same way (`notice_required`).

use std::str::FromStr;

use axum::Json;
use axum::extract::{Path, State};
use axum::response::{IntoResponse, Response};
use http::{HeaderValue, StatusCode, header};
use serde::{Deserialize, Serialize};
use sigillr_account::key_revocation::{
    HolderReason, KeyRevokeError, KeyRevokeOutcome, key_status, mark_compromised, revoke_key,
};
use sigillr_account::{LoggedIn, NoticeAck};
use sigillr_api::answer::Problem;
use sigillr_model::Fingerprint;
use sigillr_model::format::rfc3339;
use utoipa::ToSchema;

use crate::AppState;
use crate::pages::me::status_word;
use crate::pages::notice;

/// The `200` body of `GET /v1/me/keys`.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct MeKeysAnswer {
    /// The identity's keys, sorted by fingerprint.
    pub keys: Vec<MeKeyEntry>,
}

/// One key of the logged-in identity.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct MeKeyEntry {
    /// The key's fingerprint (`sha256:<hex>` or `ssh:<hex>`).
    pub fingerprint: String,
    /// `x509` or `ssh`.
    #[serde(rename = "type")]
    pub key_type: String,
    /// `login` or `signing`.
    pub usage: String,
    /// `active`, `revoked`, `expired`, `not yet valid`, `lapsed` or `provisional`, as `/me` shows
    /// it.
    pub status: String,
    /// The start of validity (RFC 3339).
    pub valid_from: String,
    /// The end of validity (RFC 3339), if the key has one.
    pub valid_to: Option<String>,
    /// The revocation's code (`user`, `key_compromise`, `ca:<reason>`, `identity_disabled`),
    /// once revoked.
    pub revoked_reason: Option<String>,
    /// The key this request logged in with.
    pub this_one: bool,
    /// The binding's end (RFC 3339): the key lapses then unless a login with it confirms it
    /// (FTR-022); absent when the key has no binding end.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binding_until: Option<String>,
    /// The binding ends within the confirmation window or has lapsed: a login with this key
    /// (or `POST /v1/me/confirm`) confirms it (FTR-022).
    #[serde(default)]
    pub due: bool,
}

/// The body of `POST /v1/me/keys/{fingerprint}/revoke`.
#[derive(Debug, Deserialize, ToSchema)]
pub struct RevokeKeyBody {
    /// Why: `user` (the key is no longer used) or `key_compromise` (it may be compromised; its
    /// signatures are then distrusted whatever their date). Published with the revocation.
    #[serde(default)]
    pub reason: String,
    /// Revoke the identity's last active login key anyway: nothing then logs in to it.
    #[serde(default)]
    pub confirm_last_key: bool,
    /// The version of the permanence notice acknowledged (`GET /notice/permanence`), when the
    /// identity has not acknowledged the current one; with `notice_sha256`.
    #[serde(default)]
    pub notice_version: Option<u32>,
    /// The `sha256` of the acknowledged notice's text.
    #[serde(default)]
    pub notice_sha256: Option<String>,
}

/// The body of `POST /v1/me/keys/{fingerprint}/compromised`.
#[derive(Debug, Deserialize, ToSchema)]
pub struct MarkCompromisedBody {
    /// The version of the permanence notice acknowledged (`GET /notice/permanence`), when the
    /// identity has not acknowledged the current one; with `notice_sha256`.
    #[serde(default)]
    pub notice_version: Option<u32>,
    /// The `sha256` of the acknowledged notice's text.
    #[serde(default)]
    pub notice_sha256: Option<String>,
}

/// The `200` body of a revoke or a mark.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct RevokedKeyAnswer {
    /// The key's fingerprint.
    pub fingerprint: String,
    /// Always `revoked`.
    pub status: String,
    /// The revocation's code: `user` or `key_compromise`.
    pub reason: String,
    /// The registry commit that holds the revocation.
    pub commit: String,
    /// The grants (signed-in services) ended with the key.
    pub grants_revoked: usize,
    /// The grants are not ended yet; they are within 30 seconds. The key is revoked already:
    /// it no longer logs in, refreshes or introspects.
    pub grants_pending: bool,
}

fn problem(status: StatusCode, code: &str, detail: &str) -> Response {
    let mut r = Problem {
        problem_type: "about:blank".to_owned(),
        title: status.canonical_reason().unwrap_or("Error").to_owned(),
        status: status.as_u16(),
        detail: detail.to_owned(),
        code: code.to_owned(),
        registry_commit: None,
        cache_max_age: None,
        reason: None,
    }
    .into_response();
    r.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    r
}

fn unavailable() -> Response {
    let mut r = problem(
        StatusCode::SERVICE_UNAVAILABLE,
        "service_unavailable",
        "Try again later; nothing was changed.",
    );
    r.headers_mut()
        .insert(header::RETRY_AFTER, HeaderValue::from_static("60"));
    r
}

/// The JSON answer to a refused revoke or mark.
pub(crate) fn revoke_error(e: &KeyRevokeError) -> Response {
    match e {
        KeyRevokeError::NotYours => problem(
            StatusCode::NOT_FOUND,
            "not_yours",
            "No such key among this identity's keys.",
        ),
        KeyRevokeError::AlreadyRevoked => problem(
            StatusCode::CONFLICT,
            "already_revoked",
            "The key is already revoked.",
        ),
        KeyRevokeError::LastKeyNeedsConfirmation => problem(
            StatusCode::CONFLICT,
            "last_key",
            "This is the identity's last active login key; send confirm_last_key to revoke it anyway.",
        ),
        KeyRevokeError::NotRevoked => problem(
            StatusCode::CONFLICT,
            "not_revoked",
            "The key is not revoked; revoke it with the reason key_compromise instead.",
        ),
        KeyRevokeError::AlreadyCompromised => problem(
            StatusCode::CONFLICT,
            "already_compromised",
            "The key is already revoked as compromised.",
        ),
        KeyRevokeError::NotMarkable => problem(
            StatusCode::CONFLICT,
            "not_markable",
            "Only a key its holder revoked as no longer used can be marked compromised.",
        ),
        KeyRevokeError::Conflict => problem(
            StatusCode::CONFLICT,
            "conflict",
            "The identity changed meanwhile; try again.",
        ),
        KeyRevokeError::NoticeRequired(_) => notice::required_json(),
        KeyRevokeError::RegistryUnavailable | KeyRevokeError::StoreUnavailable => unavailable(),
    }
}

/// The `200` answer of a committed revoke, also when its grants are still pending.
pub(crate) fn revoked_answer(fp: &Fingerprint, o: &KeyRevokeOutcome) -> Response {
    let mut r = Json(RevokedKeyAnswer {
        fingerprint: fp.to_string(),
        status: "revoked".to_owned(),
        reason: o.reason.as_str().to_owned(),
        commit: o.commit.to_string(),
        grants_revoked: o.grants_revoked,
        grants_pending: o.grants_pending,
    })
    .into_response();
    r.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    r
}

/// The fingerprint in a path; anything else (the word `tickets` included) is no key of the
/// identity's.
pub(crate) fn path_fingerprint(s: &str) -> Result<Fingerprint, KeyRevokeError> {
    Fingerprint::from_str(s).map_err(|_| KeyRevokeError::NotYours)
}

/// The acknowledgement the body carries, if both fields are there.
pub(crate) fn ack_of(version: Option<u32>, sha256: Option<String>) -> Option<NoticeAck> {
    match (version, sha256) {
        (Some(version), Some(sha256)) => Some(NoticeAck { version, sha256 }),
        _ => None,
    }
}

/// A serialised enum's word (`x509`, `login`, ...).
fn word<T: Serialize>(v: &T) -> String {
    serde_json::to_value(v)
        .ok()
        .and_then(|v| v.as_str().map(str::to_owned))
        .unwrap_or_default()
}

/// `GET /v1/me/keys`: the logged-in identity's keys, each with the status `/me` shows.
#[utoipa::path(
    get,
    path = "/v1/me/keys",
    tag = "keys",
    operation_id = "list_my_keys",
    responses(
        (status = 200, description = "The identity's keys, sorted by fingerprint", body = MeKeysAnswer),
        (status = 403, description = "No login with a bound, valid certificate", body = crate::pages::signup::ErrorBody),
        (status = 503, description = "`service_unavailable`: the index cannot be read", body = Problem, content_type = "application/problem+json")
    )
)]
pub async fn list(State(st): State<AppState>, who: LoggedIn) -> Response {
    let keys = match st.account.index.identity(&who.user_id).await {
        Ok((answer, _)) => answer.map(|a| a.keys).unwrap_or_default(),
        Err(e) => {
            tracing::warn!(error = %e, "index unavailable: key list refused");
            return unavailable();
        }
    };
    let now = st.clock.now();
    let policy = st.login.lifecycle_policy();
    let cfg = st.account.lifecycle();
    let mut keys: Vec<MeKeyEntry> = keys
        .iter()
        .map(|k| {
            let life = sigillr_account::binding::key_life(k, policy.as_ref(), now, cfg);
            MeKeyEntry {
                fingerprint: k.fingerprint.to_string(),
                key_type: word(&k.key_type),
                usage: word(&k.usage),
                status: status_word(key_status(k, now)).to_owned(),
                valid_from: rfc3339(k.not_before).unwrap_or_default(),
                valid_to: k.not_after.and_then(|t| rfc3339(t).ok()),
                revoked_reason: k.revoked.as_ref().map(|r| r.reason.clone()),
                this_one: k.fingerprint == who.key_fingerprint,
                binding_until: life.binding_end.and_then(|t| rfc3339(t).ok()),
                due: !matches!(life.due, sigillr_account::binding::Due::NotDue),
            }
        })
        .collect();
    // FTR-022: a provisional identity has one key, the one it logged in with.
    if keys.is_empty() && crate::pages::lifecycle::is_provisional(&who) {
        keys.push(MeKeyEntry {
            fingerprint: who.key_fingerprint.to_string(),
            key_type: "x509".to_owned(),
            usage: "login".to_owned(),
            status: "provisional".to_owned(),
            valid_from: String::new(),
            valid_to: rfc3339(who.cert_not_after).ok(),
            revoked_reason: None,
            this_one: true,
            binding_until: None,
            due: false,
        });
    }
    keys.sort_by(|a, b| a.fingerprint.cmp(&b.fingerprint));
    let mut r = Json(MeKeysAnswer { keys }).into_response();
    r.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    r
}

/// `POST /v1/me/keys/{fingerprint}/revoke`: revokes one of the identity's keys with the
/// holder's reason, in one registry commit, then ends every grant made with it.
#[utoipa::path(
    post,
    path = "/v1/me/keys/{fingerprint}/revoke",
    tag = "keys",
    operation_id = "revoke_my_key",
    params(("fingerprint" = String, Path, description = "The key's fingerprint")),
    request_body(content = RevokeKeyBody, content_type = "application/json"),
    responses(
        (status = 200, description = "Revoked: lookups report it at once; `grants_pending` when its grants end shortly", body = RevokedKeyAnswer),
        (status = 403, description = "No login with a bound, valid certificate", body = crate::pages::signup::ErrorBody),
        (status = 404, description = "`not_yours`: no such key among the identity's keys", body = Problem, content_type = "application/problem+json"),
        (status = 409, description = "`already_revoked` (a client retrying may treat it as success), `last_key` (send `confirm_last_key`) or `conflict` (try again); nothing was committed", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "`bad_reason`: `reason` is missing or neither `user` nor `key_compromise`; or `notice_required`", body = Problem, content_type = "application/problem+json"),
        (status = 503, description = "`service_unavailable`, or `audit_unavailable`; nothing was changed", body = Problem, content_type = "application/problem+json")
    )
)]
pub async fn revoke(
    State(st): State<AppState>,
    Path(fingerprint): Path<String>,
    who: LoggedIn,
    Json(b): Json<RevokeKeyBody>,
) -> Response {
    let Some(reason) = HolderReason::parse(&b.reason) else {
        return problem(
            StatusCode::UNPROCESSABLE_ENTITY,
            "bad_reason",
            "reason must be user (no longer used) or key_compromise (may be compromised).",
        );
    };
    let fp = match path_fingerprint(&fingerprint) {
        Ok(fp) => fp,
        Err(e) => return revoke_error(&e),
    };
    let ack = ack_of(b.notice_version, b.notice_sha256);
    match revoke_key(
        &st.account,
        &who,
        &fp,
        reason,
        b.confirm_last_key,
        ack.as_ref(),
    )
    .await
    {
        Ok(o) => revoked_answer(&fp, &o),
        Err(e) => revoke_error(&e),
    }
}

/// `POST /v1/me/keys/{fingerprint}/compromised`: marks a key its holder revoked as no longer
/// used as compromised, in one registry commit; the revocation keeps its time. It cannot be
/// undone.
#[utoipa::path(
    post,
    path = "/v1/me/keys/{fingerprint}/compromised",
    tag = "keys",
    operation_id = "mark_my_key_compromised",
    params(("fingerprint" = String, Path, description = "The key's fingerprint")),
    request_body(content = MarkCompromisedBody, content_type = "application/json"),
    responses(
        (status = 200, description = "Marked: lookups report the reason `key_compromise` at once", body = RevokedKeyAnswer),
        (status = 403, description = "No login with a bound, valid certificate", body = crate::pages::signup::ErrorBody),
        (status = 404, description = "`not_yours`: no such key among the identity's keys", body = Problem, content_type = "application/problem+json"),
        (status = 409, description = "`not_revoked`, `already_compromised`, `not_markable` (revoked by its CA or by a disable) or `conflict`; nothing was committed", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "`notice_required`", body = Problem, content_type = "application/problem+json"),
        (status = 503, description = "`service_unavailable`, or `audit_unavailable`; nothing was changed", body = Problem, content_type = "application/problem+json")
    )
)]
pub async fn mark(
    State(st): State<AppState>,
    Path(fingerprint): Path<String>,
    who: LoggedIn,
    Json(b): Json<MarkCompromisedBody>,
) -> Response {
    let fp = match path_fingerprint(&fingerprint) {
        Ok(fp) => fp,
        Err(e) => return revoke_error(&e),
    };
    let ack = ack_of(b.notice_version, b.notice_sha256);
    match mark_compromised(&st.account, &who, &fp, ack.as_ref()).await {
        Ok(commit) => revoked_answer(
            &fp,
            &KeyRevokeOutcome {
                commit,
                reason: HolderReason::Compromised,
                grants_revoked: 0,
                grants_pending: false,
                was_login_key: fp == who.key_fingerprint,
            },
        ),
        Err(e) => revoke_error(&e),
    }
}

#[cfg(test)]
mod tests {
    use sigillr_account::key_revocation::finish_outcome;
    use sigillr_model::{CommitId, UserId};
    use sigillr_private::PrivateError;
    use sigillr_store::Committed;

    use super::*;

    /// R-2 support: a grant step that failed after the commit gives `grants_pending: true`, and
    /// the answer is `200` with it (the key is revoked; the resume job ends the grants).
    #[tokio::test]
    async fn revoke_answers_200_when_grant_step_fails() {
        let commit = CommitId::from_str(&"ab".repeat(20)).expect("a commit id");
        let c = Committed {
            commit,
            parent: commit,
            changed: vec![UserId::from_registry("alice-1").expect("a user id")],
        };
        let fp = Fingerprint::from_str(&"cd".repeat(32)).expect("a fingerprint");
        let o = finish_outcome(
            &c,
            HolderReason::Compromised,
            false,
            Err(PrivateError::Corrupt("down".to_owned())),
        );
        assert!(o.grants_pending);
        assert_eq!(o.grants_revoked, 0);
        let res = revoked_answer(&fp, &o);
        assert_eq!(res.status(), StatusCode::OK);
        let body = axum::body::to_bytes(res.into_body(), 1 << 16)
            .await
            .expect("body");
        let v: serde_json::Value = serde_json::from_slice(&body).expect("json");
        assert_eq!(v["grants_pending"], true);
        assert_eq!(v["grants_revoked"], 0);
        assert_eq!(v["reason"], "key_compromise");
        assert_eq!(v["status"], "revoked");
        assert_eq!(v["fingerprint"], fp.to_string());

        let ok = finish_outcome(&c, HolderReason::NoLongerUsed, true, Ok(2));
        assert!(!ok.grants_pending && ok.was_login_key);
        assert_eq!(ok.grants_revoked, 2);
    }
}
