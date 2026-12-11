//! The Back-Channel Logout token (OpenID Connect Back-Channel Logout 1.0 §2.4): a compact JWS
//! with `typ: logout+jwt`, signed by the provider's [`SigningKeys`] with the client's ID token
//! algorithm, carrying exactly `iss`, `sub` (the user_id), `aud` (the client_id), `iat`, `exp`,
//! `jti` and the back-channel logout `events` member. Never `nonce`, never `sid`: a revoked grant
//! is not a browser session, and `sub` ends every session of the user at the client. Nothing
//! identifying beyond the user_id (G-7). The token is never logged.

use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::{Value, json};
use sigillr_model::UserId;
use sigillr_pki::crypto::random_bytes;
use time::OffsetDateTime;
use url::Url;

use crate::clients::Client;
use crate::keys::{KeyError, SigningKeys};
use crate::tokens::issuer_text;

/// The JWS `typ` of a logout token.
pub const LOGOUT_TYP: &str = "logout+jwt";

/// The `events` member's one key.
pub const BACKCHANNEL_LOGOUT_EVENT: &str = "http://schemas.openid.net/event/backchannel-logout";

/// The logout token's claims, exactly: `iss`, `sub`, `aud`, `iat`, `exp` (`iat` + `ttl`), `jti`
/// and `events`.
pub fn claims(
    issuer: &Url,
    client_id: &str,
    user: &UserId,
    jti: &str,
    now: OffsetDateTime,
    ttl: Duration,
) -> Value {
    let iat = now.unix_timestamp();
    let ttl = i64::try_from(ttl.as_secs()).unwrap_or(i64::MAX);
    json!({
        "iss": issuer_text(issuer),
        "sub": user.as_str(),
        "aud": client_id,
        "iat": iat,
        "exp": iat.saturating_add(ttl),
        "jti": jti,
        "events": { BACKCHANNEL_LOGOUT_EVENT: {} },
    })
}

/// A fresh logout token for `client` about `user`: a new random 128-bit `jti`, signed with the
/// client's `id_token_alg` under `typ: logout+jwt`.
pub async fn build(
    keys: &SigningKeys,
    issuer: &Url,
    client: &Client,
    user: &UserId,
    now: OffsetDateTime,
    ttl: Duration,
) -> Result<String, KeyError> {
    let jti = URL_SAFE_NO_PAD.encode(random_bytes::<16>());
    let c = claims(issuer, client.client_id.as_str(), user, &jti, now, ttl);
    keys.sign(client.id_token_alg, Some(LOGOUT_TYP), &c).await
}

#[cfg(test)]
mod tests {
    use sigillr_pki::PrivateKey;

    use super::*;
    use crate::jwks::{Jwk, JwkSet};
    use crate::jws::{Alg, sign_compact, verify_compact};

    /// R-1 support: the token carries only the three identity claims the item names and the
    /// protocol claims the spec requires; no nonce, no sid, nothing else.
    #[test]
    fn logout_token_has_only_protocol_claims() {
        let issuer: Url = "https://sigillr.example.org".parse().unwrap();
        let user = UserId::from_registry("alice").unwrap();
        let now = OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap();
        let c = claims(
            &issuer,
            "dcr_ABC",
            &user,
            "jti-1",
            now,
            Duration::from_secs(120),
        );
        let obj = c.as_object().unwrap();
        let mut names: Vec<&str> = obj.keys().map(String::as_str).collect();
        names.sort_unstable();
        assert_eq!(names, ["aud", "events", "exp", "iat", "iss", "jti", "sub"]);
        assert_eq!(c["iss"], "https://sigillr.example.org");
        assert_eq!(c["sub"], "alice");
        assert_eq!(c["aud"], "dcr_ABC");
        assert_eq!(c["iat"], 1_800_000_000);
        assert_eq!(c["exp"], 1_800_000_120);
        assert_eq!(c["events"], json!({ BACKCHANNEL_LOGOUT_EVENT: {} }));
        assert!(obj.get("nonce").is_none() && obj.get("sid").is_none());

        // Signed as `build` signs it: the header names typ logout+jwt and it verifies.
        let key = PrivateKey::generate_p256().unwrap();
        let jwk = Jwk::from_public(&key.public_key().unwrap(), Alg::ES256);
        let kid = jwk.kid.clone().unwrap();
        let token = sign_compact(Alg::ES256, &kid, Some(LOGOUT_TYP), &c, &key).unwrap();
        let set = JwkSet { keys: vec![jwk] };
        let (header, back) = verify_compact(&token, &set, &[Alg::ES256], Some(LOGOUT_TYP)).unwrap();
        assert_eq!(header.typ.as_deref(), Some(LOGOUT_TYP));
        assert_eq!(back, c);
    }
}
