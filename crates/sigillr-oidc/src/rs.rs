//! The reference resource-server check of a sender-constrained access token (RFC 9068 with
//! RFC 8705 or RFC 9449), used by userinfo and documented for resource servers such as Koshr.
//!
//! The signature (against the provider's JWKS, by `kid`), `typ: at+jwt`, `iss`, `aud` and
//! `exp`; then the binding: `cnf.x5t#S256` must equal the hash of the TLS client certificate the
//! token came over, or `cnf.jkt` the key of the DPoP proof that came with it. An unbound token,
//! or one presented the other way, is refused.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::Value;
use time::OffsetDateTime;
use url::Url;

use crate::dpop::DpopProof;
use crate::jwks::JwkSet;
use crate::jws::{Alg, verify_compact};
use crate::pkce::constant_time_eq;
use crate::tokens::issuer_text;

/// The access token's `typ`.
pub const AT_TYP: &str = "at+jwt";

/// How the token was presented.
#[derive(Debug, Clone, Copy)]
pub enum Presented<'a> {
    /// `Authorization: Bearer`, over a connection that sent this TLS client certificate (its
    /// SHA-256), or none.
    Bearer {
        /// SHA-256 of the TLS client certificate's DER.
        tls_cert_sha256: Option<[u8; 32]>,
    },
    /// `Authorization: DPoP` with this verified proof (made for this token).
    Dpop {
        /// The proof.
        proof: &'a DpopProof,
    },
}

/// The claims of an accepted access token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccessClaims {
    /// The user_id.
    pub sub: String,
    /// The client it was issued to.
    pub client_id: String,
    /// The scopes, space-separated.
    pub scope: String,
    /// The token's id.
    pub jti: String,
    /// When it expires.
    pub exp: OffsetDateTime,
}

/// Why a token was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum TokenError {
    /// Not a JWT signed by a published key with `typ: at+jwt`.
    #[error("the token does not verify")]
    BadToken,
    /// `iss` is not the issuer.
    #[error("the token is from another issuer")]
    WrongIssuer,
    /// `aud` does not name this resource.
    #[error("the token is for another audience")]
    WrongAudience,
    /// Expired.
    #[error("the token has expired")]
    Expired,
    /// No `cnf`, or a presentation that does not prove it.
    #[error("the token is not presented with its binding")]
    Unbound,
}

/// Verifies `token` for the resource `aud` of issuer `iss` at `now`, presented as `presented`.
pub fn verify_bound_token(
    token: &str,
    jwks: &JwkSet,
    iss: &Url,
    aud: &Url,
    presented: Presented<'_>,
    now: OffsetDateTime,
) -> Result<AccessClaims, TokenError> {
    let (_, claims) = verify_compact(token, jwks, &[Alg::ES256, Alg::RS256], Some(AT_TYP))
        .map_err(|_| TokenError::BadToken)?;
    let s = |n: &str| claims.get(n).and_then(Value::as_str);
    if s("iss") != Some(issuer_text(iss).as_str()) {
        return Err(TokenError::WrongIssuer);
    }
    let want = issuer_text(aud);
    let aud_ok = match claims.get("aud") {
        Some(Value::String(a)) => *a == want,
        Some(Value::Array(v)) => v.iter().any(|a| a.as_str() == Some(want.as_str())),
        _ => false,
    };
    if !aud_ok {
        return Err(TokenError::WrongAudience);
    }
    let exp = claims
        .get("exp")
        .and_then(Value::as_i64)
        .and_then(|t| OffsetDateTime::from_unix_timestamp(t).ok())
        .ok_or(TokenError::BadToken)?;
    if now >= exp {
        return Err(TokenError::Expired);
    }
    let cnf = claims.get("cnf").ok_or(TokenError::Unbound)?;
    let bound = match presented {
        Presented::Bearer { tls_cert_sha256 } => {
            match (cnf.get("x5t#S256").and_then(Value::as_str), tls_cert_sha256) {
                (Some(x5t), Some(hash)) => {
                    constant_time_eq(x5t.as_bytes(), URL_SAFE_NO_PAD.encode(hash).as_bytes())
                }
                _ => false,
            }
        }
        Presented::Dpop { proof } => cnf
            .get("jkt")
            .and_then(Value::as_str)
            .is_some_and(|jkt| constant_time_eq(jkt.as_bytes(), proof.jkt.as_bytes())),
    };
    if !bound {
        return Err(TokenError::Unbound);
    }
    let field = |n: &str| s(n).map(str::to_owned).ok_or(TokenError::BadToken);
    Ok(AccessClaims {
        sub: field("sub")?,
        client_id: field("client_id")?,
        scope: field("scope")?,
        jti: field("jti")?,
        exp,
    })
}
