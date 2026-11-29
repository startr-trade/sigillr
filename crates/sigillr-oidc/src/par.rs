//! Pushed Authorisation Requests (RFC 9126, FTR-009): `POST /oauth2/par`.
//!
//! A public client pushes on the public host, with or without a DPoP proof; a confidential client
//! pushes on the certificate host's alias, authenticated exactly as at the token endpoint
//! ([`crate::client_auth::authenticate_par`]). The request is validated as the authorisation
//! endpoint would ([`crate::authorize::validate`]), stored under the SHA-256 of a fresh 256-bit
//! reference, and answered with `201 {"request_uri", "expires_in"}`. The reference is single use,
//! bound to the pushing client, and expires after `SIGILLR_PAR_LIFETIME` (60 s).
//!
//! 1. Client authentication; errors as at the token endpoint (401, 400 or 503).
//! 2. A pushed `request_uri` is `invalid_request` (RFC 9126 §2.1).
//! 3. `dpop_jkt`: taken from the proof when absent; refused when it differs (RFC 9449 §10.1).
//! 4. `validate`; any refusal is a `400` with its code and description.
//! 5. A client with [`PENDING_PER_CLIENT_MAX`] unused references gets `429 slow_down`.
//! 6. The row is stored (no assertion members); a store error is `503` with `Retry-After: 5`.
//!
//! No reference value is ever logged.

use std::collections::HashMap;
use std::sync::Arc;

use axum::Extension;
use axum::extract::{Form, State};
use axum::response::{IntoResponse, Response};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use http::header::{HeaderValue, RETRY_AFTER};
use http::{HeaderMap, Method, StatusCode};
use serde::Serialize;
use sigillr_pki::crypto::{random_bytes, sha256};
use sigillr_private::PushedRequest;
use sigillr_web::ConnInfo;

use crate::Provider;
use crate::authorize::{Invalid, validate};
use crate::client_auth::{ClientRequest, authenticate_par};
use crate::token::{client_auth_error, endpoint, oauth_error, uncached};

/// The prefix of every reference (RFC 9126 §2.2).
pub const REQUEST_URI_PREFIX: &str = "urn:ietf:params:oauth:request_uri:";
/// The largest PAR body accepted; a larger one is `413`.
pub const PAR_BODY_LIMIT: usize = 16 * 1024;
/// The most unused, unexpired references one client may hold.
pub const PENDING_PER_CLIENT_MAX: i64 = 1000;

/// The length of the reference value: 32 bytes in base64url without padding.
const REFERENCE_LEN: usize = 43;

/// The PAR answer (RFC 9126 §2.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct ParResponse {
    /// The single-use reference to send to the authorisation endpoint with `client_id`.
    pub request_uri: String,
    /// Seconds until the reference expires.
    pub expires_in: i64,
}

/// The form of a pushed request: the authorisation request's parameters, plus the client's
/// authentication (RFC 9126 §2.1).
#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
pub struct ParRequest {
    /// The client.
    pub client_id: Option<String>,
    /// `code`.
    pub response_type: Option<String>,
    /// A registered redirect URI.
    pub redirect_uri: Option<String>,
    /// `openid`, optionally `offline_access`.
    pub scope: Option<String>,
    /// Returned with the code.
    pub state: Option<String>,
    /// Put in the ID token.
    pub nonce: Option<String>,
    /// The PKCE S256 challenge (required).
    pub code_challenge: Option<String>,
    /// `S256`.
    pub code_challenge_method: Option<String>,
    /// A public client's DPoP key thumbprint (RFC 9449 §10); taken from the `DPoP` proof when
    /// absent.
    pub dpop_jkt: Option<String>,
    /// `urn:ietf:params:oauth:client-assertion-type:jwt-bearer` (`private_key_jwt`).
    pub client_assertion_type: Option<String>,
    /// The client assertion (`private_key_jwt`).
    pub client_assertion: Option<String>,
}

/// A new reference value (32 random bytes, base64url, 43 characters) and its SHA-256.
pub fn mint_reference() -> (String, [u8; 32]) {
    let value = URL_SAFE_NO_PAD.encode(random_bytes::<32>());
    let hash = sha256(value.as_bytes());
    (value, hash)
}

/// `Some(sha256(value))` when `uri` is [`REQUEST_URI_PREFIX`] plus 43 base64url characters;
/// `None` otherwise.
pub fn reference_hash(uri: &str) -> Option<[u8; 32]> {
    let value = uri.strip_prefix(REQUEST_URI_PREFIX)?;
    if value.len() != REFERENCE_LEN
        || !value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return None;
    }
    Some(sha256(value.as_bytes()))
}

fn bad_request(error: &str, description: &str) -> Response {
    oauth_error(StatusCode::BAD_REQUEST, error, description)
}

fn logged(client_id: &str, result: &'static str) {
    tracing::info!(
        target: "sigillr_oidc_authorizations_total",
        client_id,
        result,
        "pushed authorisation request"
    );
}

/// `POST /oauth2/par` (both hosts).
#[utoipa::path(
    post,
    path = "/oauth2/par",
    tag = "oidc",
    operation_id = "par",
    description = "Pushed Authorization Requests (RFC 9126). A public client pushes on the \
                   public host, optionally with a DPoP proof (`DPoP` header, or `dpop_jkt`; when \
                   both are sent they must agree); a confidential client pushes on the \
                   certificate host's alias (`mtls_endpoint_aliases.pushed_authorization_request_endpoint`) \
                   over mTLS. The request is validated as the authorisation endpoint would; the \
                   answer's `request_uri` is single use, bound to the client, and expires after \
                   `expires_in` seconds. Send it to the authorisation endpoint with `client_id`.",
    request_body(content = ParRequest, content_type = "application/x-www-form-urlencoded"),
    responses(
        (status = 201, description = "The request is stored; its single-use reference.", body = ParResponse),
        (status = 400, description = "`invalid_request`, `invalid_scope`, `invalid_target`, `unsupported_response_type`, `request_not_supported` or `invalid_dpop_proof`", body = crate::token::OAuthError),
        (status = 401, description = "`invalid_client`", body = crate::token::OAuthError),
        (status = 405, description = "Only POST is accepted"),
        (status = 413, description = "The body is larger than 16 KiB"),
        (status = 429, description = "`slow_down` (with `Retry-After`): the client holds too many unused references", body = crate::token::OAuthError),
        (status = 503, description = "`temporarily_unavailable` (with `Retry-After`): the client registry or the private store cannot be reached", body = crate::token::OAuthError)
    )
)]
pub async fn push(
    State(p): State<Arc<Provider>>,
    conn: Option<Extension<ConnInfo>>,
    headers: HeaderMap,
    Form(form): Form<HashMap<String, String>>,
) -> Response {
    let conn = conn.as_ref().map(|c| &c.0);
    let url = endpoint(&p, conn, "/oauth2/par");
    // 1. The client.
    let par = match authenticate_par(
        &p,
        ClientRequest {
            conn,
            headers: &headers,
            method: &Method::POST,
            endpoint: &url,
            form: &form,
        },
    )
    .await
    {
        Ok(c) => c,
        Err(e) => {
            tracing::info!(error = e.code(), "client authentication refused");
            return client_auth_error(&e);
        }
    };
    let client_id = par.client.client_id.as_str().to_owned();
    // 2. No nested reference.
    if form.contains_key("request_uri") {
        logged(&client_id, "par_refused");
        return bad_request("invalid_request", "request_uri must not be pushed");
    }
    // 3. dpop_jkt.
    let mut params = form;
    params.remove("client_assertion");
    params.remove("client_assertion_type");
    if let Some(d) = &par.dpop {
        match params.get("dpop_jkt") {
            None => {
                params.insert("dpop_jkt".into(), d.jkt.clone());
            }
            Some(j) if *j == d.jkt => {}
            Some(_) => {
                logged(&client_id, "par_refused");
                return bad_request("invalid_request", "dpop_jkt does not match the DPoP proof");
            }
        }
    }
    // 4. Validate as the authorisation endpoint would.
    if let Err(invalid) = validate(&params, &par.client) {
        logged(&client_id, "par_refused");
        return match invalid {
            Invalid::Early(e) => bad_request("invalid_request", e.description()),
            Invalid::Redirect { error, .. } => bad_request(error.error, error.description),
        };
    }
    // 5. The pending cap.
    let now = p.account.clock.now();
    let lifetime = p.cfg.flow.par_lifetime;
    let store = p.account.private.pushed_requests();
    match store.pending_for_client(&client_id, now).await {
        Ok(n) if n >= PENDING_PER_CLIENT_MAX => {
            logged(&client_id, "par_slow_down");
            let mut res = oauth_error(
                StatusCode::TOO_MANY_REQUESTS,
                "slow_down",
                "too many unused pushed requests",
            );
            res.headers_mut().insert(
                RETRY_AFTER,
                HeaderValue::from(lifetime.whole_seconds().max(1)),
            );
            return res;
        }
        Ok(_) => {}
        Err(e) => {
            tracing::warn!(error = %e, "pushed requests unavailable");
            return unavailable();
        }
    }
    // 6. Store it.
    let (value, ref_hash) = mint_reference();
    let row = PushedRequest {
        ref_hash,
        client_id: client_id.clone(),
        params: serde_json::to_value(&params).expect("a string map serialises"),
        created_at: now,
        expires_at: now + lifetime,
        used_at: None,
    };
    if let Err(e) = store.insert(&row).await {
        tracing::warn!(error = %e, "pushed request not stored");
        return unavailable();
    }
    // 7. Answer.
    logged(&client_id, "par_stored");
    uncached(
        (
            StatusCode::CREATED,
            axum::Json(ParResponse {
                request_uri: format!("{REQUEST_URI_PREFIX}{value}"),
                expires_in: lifetime.whole_seconds(),
            }),
        )
            .into_response(),
    )
}

/// `503 temporarily_unavailable` with `Retry-After: 5`.
fn unavailable() -> Response {
    let mut res = oauth_error(
        StatusCode::SERVICE_UNAVAILABLE,
        "temporarily_unavailable",
        "try again later",
    );
    res.headers_mut()
        .insert(RETRY_AFTER, HeaderValue::from_static("5"));
    res
}

#[cfg(test)]
mod tests {
    use super::*;

    /// FTR-009 R-1, R-2 support: only the minted form is read as a reference.
    #[test]
    fn reference_hash_accepts_only_the_minted_form() {
        let (value, hash) = mint_reference();
        assert_eq!(value.len(), 43);
        assert_eq!(
            reference_hash(&format!("{REQUEST_URI_PREFIX}{value}")),
            Some(hash)
        );
        let (other, other_hash) = mint_reference();
        assert_ne!(hash, other_hash, "{value} {other}");
        let good = "A".repeat(43);
        assert!(reference_hash(&format!("{REQUEST_URI_PREFIX}{good}")).is_some());
        for bad in [
            format!("urn:ietf:params:oauth:request_uri:{}", "A".repeat(42)),
            format!("urn:ietf:params:oauth:request_uri:{}", "A".repeat(44)),
            format!("urn:ietf:params:oauth:request_uri:{}=", "A".repeat(42)),
            format!("urn:ietf:params:oauth:request_uri:{}+", "A".repeat(42)),
            format!("urn:example:request_uri:{good}"),
            format!("https://rp.example/{good}"),
            good.clone(),
            String::new(),
        ] {
            assert_eq!(reference_hash(&bad), None, "{bad}");
        }
    }
}
