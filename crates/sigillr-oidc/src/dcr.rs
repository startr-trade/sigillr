//! Dynamic Client Registration (RFC 7591): `POST /oauth2/register` with
//! `Authorization: Bearer <initial access token>`.
//!
//! A token is accepted when its SHA-256 is one of `SIGILLR_DCR_INITIAL_TOKEN_HASHES`; otherwise
//! the answer is `401` with `WWW-Authenticate: Bearer error="invalid_token"`. Tokens look like
//! `sgr_iat_<base64url of 32 random bytes>`, a prefix secret scanning recognises;
//! [`new_initial_token`] makes one and its hash, with no database. The metadata goes through
//! `validate(meta, Dcr)`; the answer is `201` with `client_id`, `client_id_issued_at` and the
//! validated metadata, never a secret. RFC 7592 client management is not offered.

use std::sync::Arc;

use axum::Json;
use axum::body::Bytes;
use axum::extract::State;
use axum::response::{IntoResponse, Response};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use http::header::{AUTHORIZATION, WWW_AUTHENTICATE};
use http::{HeaderMap, HeaderValue, StatusCode};
use serde_json::json;

use crate::Provider;
use crate::clients::{ClientMetadata, DcrError};

/// The prefix of every initial access token.
pub const TOKEN_PREFIX: &str = "sgr_iat_";

/// An initial access token that was checked against the configured hashes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InitialToken {
    id: String,
}

impl InitialToken {
    /// The token `bearer`, if its SHA-256 is one of `hashes`.
    pub fn check(bearer: &str, hashes: &[[u8; 32]]) -> Option<Self> {
        let hash = sigillr_pki::crypto::sha256(bearer.as_bytes());
        // Compare every hash in full, so the time taken says nothing about which one matched.
        let mut found = false;
        for h in hashes {
            let diff = h
                .iter()
                .zip(hash.iter())
                .fold(0u8, |acc, (a, b)| acc | (a ^ b));
            found |= diff == 0;
        }
        found.then(|| Self {
            id: hex(&hash[..4]),
        })
    }

    /// The first 8 hex digits of the token's hash, recorded with the client for audit.
    pub fn id(&self) -> &str {
        &self.id
    }
}

/// A new initial access token and the hex SHA-256 the operator adds to
/// `SIGILLR_DCR_INITIAL_TOKEN_HASHES`.
pub fn new_initial_token() -> (String, String) {
    let token = format!(
        "{TOKEN_PREFIX}{}",
        URL_SAFE_NO_PAD.encode(sigillr_pki::crypto::random_bytes::<32>())
    );
    let hash = hex(&sigillr_pki::crypto::sha256(token.as_bytes()));
    (token, hash)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn refusal(status: StatusCode, error: &str, description: &str) -> Response {
    (
        status,
        Json(json!({ "error": error, "error_description": description })),
    )
        .into_response()
}

/// `POST /oauth2/register`.
#[utoipa::path(
    post,
    path = "/oauth2/register",
    tag = "oidc",
    operation_id = "register_client",
    description = "Dynamic Client Registration (RFC 7591) with an initial access token \
                   (`Authorization: Bearer sgr_iat_…`). Shared client secrets are not offered; \
                   unknown members are dropped. The answer echoes the validated metadata with \
                   `client_id` and `client_id_issued_at`, and no secret.",
    request_body(content = crate::clients::ClientMetadata, content_type = "application/json"),
    responses(
        (status = 201, description = "The client is registered: the validated metadata with `client_id` and `client_id_issued_at`.", body = crate::clients::ClientMetadata),
        (status = 400, description = "`invalid_client_metadata` or `invalid_redirect_uri`", body = crate::token::OAuthError),
        (status = 401, description = "`invalid_token`: no valid initial access token", body = crate::token::OAuthError),
        (status = 503, description = "`temporarily_unavailable`", body = crate::token::OAuthError)
    )
)]
pub async fn register(State(p): State<Arc<Provider>>, headers: HeaderMap, body: Bytes) -> Response {
    let bearer = headers
        .get(AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .map(str::trim);
    let Some(token) = bearer.and_then(|t| InitialToken::check(t, &p.cfg.dcr_initial_token_hashes))
    else {
        let mut res = refusal(
            StatusCode::UNAUTHORIZED,
            "invalid_token",
            "a valid initial access token is required",
        );
        res.headers_mut().insert(
            WWW_AUTHENTICATE,
            HeaderValue::from_static("Bearer error=\"invalid_token\""),
        );
        return res;
    };
    let meta: ClientMetadata = match serde_json::from_slice(&body) {
        Ok(m) => m,
        Err(e) => {
            return refusal(
                StatusCode::BAD_REQUEST,
                "invalid_client_metadata",
                &format!("the body is not client metadata: {e}"),
            );
        }
    };
    match p.clients.register(meta, &token).await {
        Ok((client, at)) => {
            let mut body = client.metadata_json();
            let obj = body.as_object_mut().expect("an object");
            obj.insert("client_id".into(), client.client_id.0.clone().into());
            obj.insert("client_id_issued_at".into(), at.unix_timestamp().into());
            (StatusCode::CREATED, Json(body)).into_response()
        }
        Err(DcrError::Metadata(e)) => {
            refusal(StatusCode::BAD_REQUEST, e.error_code(), &e.to_string())
        }
        Err(e) => {
            tracing::warn!(error = %e, "client registration unavailable");
            refusal(
                StatusCode::SERVICE_UNAVAILABLE,
                "temporarily_unavailable",
                "client registration is unavailable; try again later",
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn new_token_checks_against_its_own_hash_only() {
        let (token, hash) = new_initial_token();
        assert!(token.starts_with(TOKEN_PREFIX));
        let bytes: Vec<u8> = (0..64)
            .step_by(2)
            .map(|i| u8::from_str_radix(&hash[i..i + 2], 16).unwrap())
            .collect();
        let h: [u8; 32] = bytes.try_into().unwrap();
        let t = InitialToken::check(&token, &[[0; 32], h]).expect("accepted");
        assert_eq!(t.id(), &hash[..8]);
        assert!(InitialToken::check("sgr_iat_other", &[h]).is_none());
        assert!(InitialToken::check(&token, &[]).is_none());
    }
}
