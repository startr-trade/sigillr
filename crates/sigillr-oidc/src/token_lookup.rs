//! What a token presented to the revocation or introspection endpoint is (FEAT-029): one of
//! our access tokens (an RFC 9068 JWT, its signature, `typ`, `iss` and `exp` checked), or one
//! of our refresh tokens (`srt_…`, found by its hash). Anything else is not recognised, and
//! the caller answers it like an unknown token (no oracle).

use serde_json::Value;
use sigillr_model::UserId;
use sigillr_private::{TOKEN_PREFIX, TokenHash};
use time::OffsetDateTime;

use crate::Provider;
use crate::jwks::JwkSet;
use crate::jws::{Alg, verify_compact};
use crate::rs::AT_TYP;

/// A token recognised as ours.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PresentedToken {
    /// An access token whose signature, `typ`, `iss` and `exp` hold.
    Access {
        /// Its `jti`.
        jti: String,
        /// The client it was issued to.
        client_id: String,
        /// Its audiences.
        aud: Vec<String>,
        /// The person.
        sub: UserId,
        /// Its scopes, space-separated.
        scope: String,
        /// When it expires.
        exp: OffsetDateTime,
    },
    /// A refresh token, by its hash (whether one is stored is the caller's lookup).
    Refresh {
        /// SHA-256 of the token.
        hash: TokenHash,
    },
}

/// The `token_type_hint` form field (RFC 7009 §2.1, RFC 7662 §2.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenTypeHint {
    /// `access_token`.
    AccessToken,
    /// `refresh_token`.
    RefreshToken,
}

impl TokenTypeHint {
    /// The hint named `text`; an unknown hint is `None` and is ignored, never an error.
    pub fn parse(text: &str) -> Option<TokenTypeHint> {
        match text {
            "access_token" => Some(TokenTypeHint::AccessToken),
            "refresh_token" => Some(TokenTypeHint::RefreshToken),
            _ => None,
        }
    }
}

/// The algorithms our access tokens are signed with.
const ALGS: [Alg; 2] = [Alg::ES256, Alg::RS256];

/// Classifies `raw`: the hinted kind is tried first. An access token must verify against
/// every published key with `typ` `at+jwt`, name our issuer and not be past `exp`; a refresh
/// token is recognised by its prefix and hashed. A token longer than
/// `cfg.flow.introspection_max_token_bytes` is `None` without parsing.
pub async fn classify(
    p: &Provider,
    raw: &str,
    hint: Option<TokenTypeHint>,
) -> Option<PresentedToken> {
    if raw.len() > p.cfg.flow.introspection_max_token_bytes {
        return None;
    }
    // The published keys, as `SigningKeys::verify_own` reads them; not needed for a token
    // that can only be a refresh token.
    let jwks = if raw.starts_with(TOKEN_PREFIX) {
        None
    } else {
        p.keys
            .jwks()
            .await
            .map_err(|e| tracing::warn!(error = %e, "no key set to verify against"))
            .ok()
    };
    classify_with(
        raw,
        hint,
        p.cfg.flow.introspection_max_token_bytes,
        jwks.as_ref(),
        &p.cfg.issuer_text(),
        p.account.clock.now(),
    )
}

/// [`classify`] against `jwks` (none: no access token verifies), `issuer` and `now`, with no
/// store or key fetch (its tests and the introspection benchmark use it).
pub fn classify_with(
    raw: &str,
    hint: Option<TokenTypeHint>,
    max_bytes: usize,
    jwks: Option<&JwkSet>,
    issuer: &str,
    now: OffsetDateTime,
) -> Option<PresentedToken> {
    if raw.len() > max_bytes {
        return None;
    }
    let order = match hint {
        Some(TokenTypeHint::RefreshToken) => {
            [TokenTypeHint::RefreshToken, TokenTypeHint::AccessToken]
        }
        _ => [TokenTypeHint::AccessToken, TokenTypeHint::RefreshToken],
    };
    order.into_iter().find_map(|kind| match kind {
        TokenTypeHint::AccessToken => access(raw, jwks?, issuer, now),
        TokenTypeHint::RefreshToken => refresh(raw),
    })
}

fn access(raw: &str, jwks: &JwkSet, issuer: &str, now: OffsetDateTime) -> Option<PresentedToken> {
    let (_, claims) = verify_compact(raw, jwks, &ALGS, Some(AT_TYP)).ok()?;
    let s = |n: &str| claims.get(n).and_then(Value::as_str);
    if s("iss") != Some(issuer) {
        return None;
    }
    let exp = claims
        .get("exp")
        .and_then(Value::as_i64)
        .and_then(|t| OffsetDateTime::from_unix_timestamp(t).ok())?;
    if now >= exp {
        return None;
    }
    let aud = match claims.get("aud") {
        Some(Value::String(a)) => vec![a.clone()],
        Some(Value::Array(v)) => v
            .iter()
            .filter_map(Value::as_str)
            .map(str::to_owned)
            .collect(),
        _ => Vec::new(),
    };
    Some(PresentedToken::Access {
        jti: s("jti")?.to_owned(),
        client_id: s("client_id")?.to_owned(),
        aud,
        sub: UserId::from_registry(s("sub")?).ok()?,
        scope: s("scope").unwrap_or_default().to_owned(),
        exp,
    })
}

fn refresh(raw: &str) -> Option<PresentedToken> {
    (raw.starts_with(TOKEN_PREFIX) && raw.len() > TOKEN_PREFIX.len()).then(|| {
        PresentedToken::Refresh {
            hash: TokenHash::of(raw),
        }
    })
}

#[cfg(test)]
mod tests {
    use serde_json::json;
    use sigillr_pki::PrivateKey;
    use sigillr_private::RefreshToken;
    use time::Duration;
    use time::macros::datetime;

    use super::*;
    use crate::jwks::Jwk;
    use crate::jws::sign_compact;

    const ISS: &str = "https://sigillr.example";
    const MAX: usize = 8192;

    fn now() -> OffsetDateTime {
        datetime!(2026-11-30 12:00 UTC)
    }

    fn keys() -> (PrivateKey, String, JwkSet) {
        let key = PrivateKey::generate_p256().expect("a key");
        let jwk = Jwk::from_public(&key.public_key().expect("public"), Alg::ES256);
        let kid = jwk.kid.clone().expect("a kid");
        (key, kid, JwkSet { keys: vec![jwk] })
    }

    fn claims(iss: &str, exp: OffsetDateTime) -> Value {
        json!({
            "iss": iss, "sub": "alice", "aud": "https://rs.example", "client_id": "client-a",
            "scope": "openid profile", "jti": "jti-1", "exp": exp.unix_timestamp(),
            "iat": (exp - Duration::minutes(10)).unix_timestamp(), "cnf": { "jkt": "x" },
        })
    }

    fn signed(key: &PrivateKey, kid: &str, typ: Option<&str>, c: &Value) -> String {
        sign_compact(Alg::ES256, kid, typ, c, key).expect("signed")
    }

    /// R-1 support: an access token is recognised only with `typ` `at+jwt`, our issuer, a
    /// published key and `exp` in the future; an expired, foreign or over-long token is not.
    #[test]
    fn classify_rejects_wrong_typ_and_expired() {
        let (key, kid, jwks) = keys();
        let live = claims(ISS, now() + Duration::minutes(5));
        let good = signed(&key, &kid, Some(AT_TYP), &live);
        let got = classify_with(&good, None, MAX, Some(&jwks), ISS, now()).expect("recognised");
        assert_eq!(
            got,
            PresentedToken::Access {
                jti: "jti-1".to_owned(),
                client_id: "client-a".to_owned(),
                aud: vec!["https://rs.example".to_owned()],
                sub: UserId::from_registry("alice").expect("a user id"),
                scope: "openid profile".to_owned(),
                exp: now() + Duration::minutes(5),
            }
        );
        // Also under either hint.
        for hint in [TokenTypeHint::AccessToken, TokenTypeHint::RefreshToken] {
            assert!(classify_with(&good, Some(hint), MAX, Some(&jwks), ISS, now()).is_some());
        }

        let id_token = signed(&key, &kid, Some("JWT"), &live);
        assert_eq!(
            classify_with(&id_token, None, MAX, Some(&jwks), ISS, now()),
            None,
            "wrong typ"
        );
        let untyped = signed(&key, &kid, None, &live);
        assert_eq!(
            classify_with(&untyped, None, MAX, Some(&jwks), ISS, now()),
            None,
            "no typ"
        );
        let expired = signed(&key, &kid, Some(AT_TYP), &claims(ISS, now()));
        assert_eq!(
            classify_with(&expired, None, MAX, Some(&jwks), ISS, now()),
            None,
            "at exp"
        );
        let foreign = signed(
            &key,
            &kid,
            Some(AT_TYP),
            &claims("https://other.example", now() + Duration::minutes(5)),
        );
        assert_eq!(
            classify_with(&foreign, None, MAX, Some(&jwks), ISS, now()),
            None,
            "other iss"
        );
        let (_, _, other_keys) = keys();
        assert_eq!(
            classify_with(&good, None, MAX, Some(&other_keys), ISS, now()),
            None,
            "unknown key"
        );
        assert_eq!(
            classify_with(&good, None, MAX, None, ISS, now()),
            None,
            "no key set"
        );
        assert_eq!(
            classify_with(&good, None, good.len() - 1, Some(&jwks), ISS, now()),
            None,
            "over the cap"
        );
        assert_eq!(
            classify_with("not a token", None, MAX, Some(&jwks), ISS, now()),
            None
        );
    }

    /// R-1 support: a refresh token is recognised by its prefix and found by the SHA-256 of
    /// its text, whatever the hint; the bare prefix and an over-long token are not.
    #[test]
    fn classify_finds_refresh_by_hash() {
        let (_, _, jwks) = keys();
        let rt = RefreshToken::generate();
        for hint in [
            None,
            Some(TokenTypeHint::AccessToken),
            Some(TokenTypeHint::RefreshToken),
        ] {
            assert_eq!(
                classify_with(rt.expose(), hint, MAX, Some(&jwks), ISS, now()),
                Some(PresentedToken::Refresh { hash: rt.hash() }),
                "hint {hint:?}"
            );
        }
        assert_eq!(rt.hash(), TokenHash::of(rt.expose()));
        assert_eq!(
            classify_with(TOKEN_PREFIX, None, MAX, Some(&jwks), ISS, now()),
            None
        );
        assert_eq!(
            classify_with(rt.expose(), None, rt.expose().len() - 1, None, ISS, now()),
            None
        );
        assert_eq!(
            TokenTypeHint::parse("access_token"),
            Some(TokenTypeHint::AccessToken)
        );
        assert_eq!(
            TokenTypeHint::parse("refresh_token"),
            Some(TokenTypeHint::RefreshToken)
        );
        assert_eq!(TokenTypeHint::parse("id_token"), None);
    }
}
