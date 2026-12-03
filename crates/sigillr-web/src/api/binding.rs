//! `POST /v1/me/confirm` (FTR-022): a script confirms its key's binding from the command line.
//! The login itself confirms a due or lapsed key; the route answers what it did.

use axum::Json;
use axum::extract::State;
use axum::response::{IntoResponse, Response};
use http::{HeaderValue, StatusCode, header};
use serde::{Deserialize, Serialize};
use sigillr_account::binding::{self, ConfirmError, Due};
use sigillr_account::{LoggedIn, LoginNotice, Refusal};
use sigillr_model::format::rfc3339;
use utoipa::ToSchema;

use crate::AppState;
use crate::auth::refusal_response;

/// The `200` body of `POST /v1/me/confirm`.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct ConfirmAnswer {
    /// The key this request logged in with.
    pub fingerprint: String,
    /// Its binding's end now (RFC 3339); null for a provisional identity.
    pub binding_until: Option<String>,
    /// Whether this request confirmed it (false: not due, or a parallel request did).
    pub confirmed: bool,
}

/// The `200` body of `POST /me/unpark` with JSON.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct UnparkAnswer {
    /// The restored identity.
    pub user_id: String,
    /// The unpark commit.
    pub commit: String,
    /// The presented key's new binding end (RFC 3339).
    pub binding_until: String,
}

/// The `200` body of `POST /me/provisional/cancel` with JSON.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct CancelAnswer {
    /// The cancelled registration's user_id.
    pub user_id: String,
    /// Always true.
    pub cancelled: bool,
}

fn answer(fingerprint: String, until: Option<time::OffsetDateTime>, confirmed: bool) -> Response {
    let mut r = Json(ConfirmAnswer {
        fingerprint,
        binding_until: until.and_then(|t| rfc3339(t).ok()),
        confirmed,
    })
    .into_response();
    r.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    r
}

/// `POST /v1/me/confirm`: confirms the binding of the key this request logs in with, when it
/// is due. The login confirms first; the route then answers from it, and tries once itself if
/// the login's attempt failed while the key is still due.
#[utoipa::path(
    post,
    path = "/v1/me/confirm",
    tag = "keys",
    operation_id = "confirm_my_key",
    responses(
        (status = 200, description = "The key's binding end, and whether this request confirmed it", body = ConfirmAnswer),
        (status = 403, description = "No login with a bound, valid certificate (`key_revoked`, `certificate_expired`, ...)", body = crate::pages::signup::ErrorBody),
        (status = 503, description = "`registry_unavailable`: a due key could not be confirmed; `service_unavailable`: a lapsed one", body = crate::pages::signup::ErrorBody)
    )
)]
pub async fn confirm(State(st): State<AppState>, who: LoggedIn) -> Response {
    let fp = who.key_fingerprint.to_string();
    if crate::pages::lifecycle::is_provisional(&who) {
        return answer(fp, None, false);
    }
    if let Some(until) = who.notices.iter().find_map(|n| match n {
        LoginNotice::BindingConfirmed { until } => Some(*until),
        _ => None,
    }) {
        return answer(fp, Some(until), true);
    }
    let key = match st.account.index.key(&who.key_fingerprint).await {
        Ok((Some(a), _)) => a.key,
        Ok((None, _)) => return refusal_response(&Refusal::NotBound, true),
        Err(e) => {
            tracing::warn!(error = %e, "index unavailable: confirmation not read");
            return refusal_response(&Refusal::Unavailable, true);
        }
    };
    let policy = st.login.lifecycle_policy();
    let now = st.clock.now();
    match binding::due(
        &key,
        policy.as_ref(),
        now,
        st.account.lifecycle().confirm_window,
    ) {
        Due::NotDue | Due::Lapsed { .. } => answer(fp, key.binding_end(policy.as_ref()), false),
        Due::Due { .. } => {
            match binding::confirm(&st.account, &who.user_id, &who.key_fingerprint).await {
                Ok(c) => answer(fp, c.binding_until, c.commit.is_some()),
                Err(ConfirmError::Revoked) => refusal_response(&Refusal::KeyRevoked, true),
                Err(ConfirmError::CertificateExpired) => refusal_response(
                    &Refusal::KeyExpired {
                        not_after: key.not_after.unwrap_or(now),
                    },
                    true,
                ),
                Err(ConfirmError::NotYours | ConfirmError::NotPublished) => {
                    refusal_response(&Refusal::NotBound, true)
                }
                Err(ConfirmError::Store(e)) => {
                    tracing::warn!(error = %e, "registry write failed: key not confirmed");
                    let mut r = (
                        StatusCode::SERVICE_UNAVAILABLE,
                        Json(serde_json::json!({
                            "error": "registry_unavailable",
                            "message": "The registry cannot be written now. Try again in a minute.",
                        })),
                    )
                        .into_response();
                    r.headers_mut()
                        .insert(header::RETRY_AFTER, HeaderValue::from_static("60"));
                    r
                }
            }
        }
    }
}
