//! DPoP proofs (RFC 9449 §4.3): what binds a public client's access token to its key.
//!
//! A proof is a JWT in exactly one `DPoP` header, with `typ: dpop+jwt`, `alg` ES256 or RS256
//! and a public `jwk` it verifies under; `htm` the request's method and `htu` the configured
//! origin plus the path (never taken from `Host`); `iat` within `[now − max age, now + skew]`;
//! and, presented with an access token, `ath` = base64url(SHA-256(token)). `(jkt, jti)` is
//! single use across replicas (`oauth_replay`, kind `dpop`).

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use http::{HeaderMap, HeaderValue, Method};
use sigillr_pki::crypto::sha256;
use sigillr_private::ReplayKind;
use time::OffsetDateTime;
use url::Url;

use crate::Provider;
use crate::jwks::Jwk;
use crate::jws::{Alg, peek_header, verify_with_jwk};
use crate::pkce::constant_time_eq;

/// The header's name.
pub const DPOP_HEADER: &str = "dpop";

/// The token type a proof carries.
pub const DPOP_TYP: &str = "dpop+jwt";

/// Members only a private JWK has; a proof whose `jwk` has any is refused.
const PRIVATE_MEMBERS: [&str; 8] = ["d", "p", "q", "dp", "dq", "qi", "oth", "k"];

/// A verified proof.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DpopProof {
    /// The RFC 7638 thumbprint of the proof's key.
    pub jkt: String,
    /// The proof's id.
    pub jti: String,
    /// When it was made.
    pub iat: OffsetDateTime,
}

/// Why a proof was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum DpopError {
    /// No `DPoP` header.
    #[error("no DPoP proof")]
    Missing,
    /// Not a JWT of the required shape, more than one header, or a private or unusable key.
    #[error("malformed DPoP proof")]
    Malformed,
    /// The signature does not verify under the proof's key.
    #[error("the DPoP proof's signature does not verify")]
    BadSignature,
    /// `htm` is not the request's method.
    #[error("the DPoP proof is for another method")]
    WrongMethod,
    /// `htu` is not this endpoint.
    #[error("the DPoP proof is for another URL")]
    WrongUri,
    /// `iat` outside the accepted window.
    #[error("the DPoP proof is too old or too far ahead")]
    Stale,
    /// The proof was already used.
    #[error("the DPoP proof was already used")]
    Replayed,
    /// `ath` missing or not the hash of the access token presented.
    #[error("the DPoP proof is for another access token")]
    AthMismatch,
    /// The proof's key is not the one the code or token is bound to.
    #[error("the DPoP proof's key is not the bound key")]
    KeyMismatch,
    /// The replay store cannot be reached: the proof is not accepted (fail closed).
    #[error("the DPoP replay check is unavailable")]
    Unavailable,
}

/// The one `DPoP` header of `headers`: `Ok(None)` when there is none, `Malformed` when there
/// are several.
pub fn single_header(headers: &HeaderMap) -> Result<Option<&HeaderValue>, DpopError> {
    let mut all = headers.get_all(DPOP_HEADER).iter();
    match (all.next(), all.next()) {
        (None, _) => Ok(None),
        (Some(v), None) => Ok(Some(v)),
        (Some(_), Some(_)) => Err(DpopError::Malformed),
    }
}

/// `base64url(SHA-256(access_token))`, the `ath` of a proof sent with it.
pub fn ath_of(access_token: &str) -> String {
    URL_SAFE_NO_PAD.encode(sha256(access_token.as_bytes()))
}

/// `u` without its query and fragment, for the `htu` comparison (RFC 9449 §4.3).
fn htu_form(u: &Url) -> String {
    let mut u = u.clone();
    u.set_query(None);
    u.set_fragment(None);
    u.to_string()
}

/// Verifies the proof in `header` for a request of `method` to `htu` (the configured URL of the
/// endpoint), and, when one is presented with it, for `access_token`; then records its `jti`.
pub async fn verify_proof(
    p: &Provider,
    header: Option<&HeaderValue>,
    method: &Method,
    htu: &Url,
    access_token: Option<&str>,
) -> Result<DpopProof, DpopError> {
    let now = p.account.clock.now();
    let proof = check_proof(
        header,
        method,
        htu,
        access_token,
        now,
        p.cfg.flow.dpop_max_age,
        p.cfg.flow.dpop_skew,
    )?;
    let until = proof.iat + p.cfg.flow.dpop_max_age + p.cfg.flow.dpop_skew;
    match p
        .account
        .private
        .replay()
        .first_use(ReplayKind::Dpop, &proof.jkt, &proof.jti, until, now)
        .await
    {
        Ok(true) => Ok(proof),
        Ok(false) => Err(DpopError::Replayed),
        Err(e) => {
            tracing::warn!(error = %e, "DPoP replay check unavailable");
            Err(DpopError::Unavailable)
        }
    }
}

/// Every check of [`verify_proof`] but the replay check.
pub fn check_proof(
    header: Option<&HeaderValue>,
    method: &Method,
    htu: &Url,
    access_token: Option<&str>,
    now: OffsetDateTime,
    max_age: time::Duration,
    skew: time::Duration,
) -> Result<DpopProof, DpopError> {
    let token = header
        .ok_or(DpopError::Missing)?
        .to_str()
        .map_err(|_| DpopError::Malformed)?
        .trim();
    let h = peek_header(token).map_err(|_| DpopError::Malformed)?;
    let jwk_value = h.get("jwk").ok_or(DpopError::Malformed)?;
    let members = jwk_value.as_object().ok_or(DpopError::Malformed)?;
    if PRIVATE_MEMBERS.iter().any(|m| members.contains_key(*m)) {
        return Err(DpopError::Malformed);
    }
    let jwk: Jwk = serde_json::from_value(jwk_value.clone()).map_err(|_| DpopError::Malformed)?;
    jwk.to_public_key().map_err(|_| DpopError::Malformed)?;
    let (_, claims) = verify_with_jwk(token, &jwk, &[Alg::ES256, Alg::RS256], Some(DPOP_TYP))
        .map_err(|e| match e {
            crate::JwsError::BadSignature => DpopError::BadSignature,
            _ => DpopError::Malformed,
        })?;
    let str_claim = |name: &str| claims.get(name).and_then(serde_json::Value::as_str);
    let jti = str_claim("jti")
        .filter(|j| !j.is_empty() && j.len() <= 256)
        .ok_or(DpopError::Malformed)?;
    if str_claim("htm").ok_or(DpopError::Malformed)? != method.as_str() {
        return Err(DpopError::WrongMethod);
    }
    let claimed: Url = str_claim("htu")
        .ok_or(DpopError::Malformed)?
        .parse()
        .map_err(|_| DpopError::WrongUri)?;
    if htu_form(&claimed) != htu_form(htu) {
        return Err(DpopError::WrongUri);
    }
    let iat = claims
        .get("iat")
        .and_then(serde_json::Value::as_i64)
        .and_then(|t| OffsetDateTime::from_unix_timestamp(t).ok())
        .ok_or(DpopError::Malformed)?;
    if iat < now - max_age || iat > now + skew {
        return Err(DpopError::Stale);
    }
    if let Some(at) = access_token {
        let ath = str_claim("ath").ok_or(DpopError::AthMismatch)?;
        if !constant_time_eq(ath.as_bytes(), ath_of(at).as_bytes()) {
            return Err(DpopError::AthMismatch);
        }
    }
    Ok(DpopProof {
        jkt: jwk.thumbprint(),
        jti: jti.to_owned(),
        iat,
    })
}

#[cfg(test)]
mod tests {
    use serde_json::json;
    use sigillr_pki::PrivateKey;

    use super::*;

    fn now() -> OffsetDateTime {
        OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap()
    }

    fn proof(key: &PrivateKey, claims: serde_json::Value, jwk: serde_json::Value) -> HeaderValue {
        let header = json!({"typ": "dpop+jwt", "alg": "ES256", "jwk": jwk});
        let h = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).unwrap());
        let c = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims).unwrap());
        let input = format!("{h}.{c}");
        let sig = URL_SAFE_NO_PAD.encode(key.sign(input.as_bytes()).unwrap());
        HeaderValue::from_str(&format!("{input}.{sig}")).unwrap()
    }

    fn public_jwk(key: &PrivateKey) -> serde_json::Value {
        let mut j = Jwk::from_public(&key.public_key().unwrap(), Alg::ES256);
        j.kid = None;
        j.alg = None;
        j.use_ = None;
        serde_json::to_value(j).unwrap()
    }

    fn check(h: &HeaderValue, at: Option<&str>) -> Result<DpopProof, DpopError> {
        let htu: Url = "https://sigillr.example/oauth2/token".parse().unwrap();
        check_proof(
            Some(h),
            &Method::POST,
            &htu,
            at,
            now(),
            time::Duration::seconds(60),
            time::Duration::seconds(5),
        )
    }

    fn claims(iat: i64) -> serde_json::Value {
        json!({"jti": "j1", "htm": "POST", "htu": "https://sigillr.example/oauth2/token", "iat": iat})
    }

    #[test]
    fn a_good_proof_verifies_and_names_its_key() {
        let key = PrivateKey::generate_p256().unwrap();
        let p = check(
            &proof(&key, claims(now().unix_timestamp()), public_jwk(&key)),
            None,
        )
        .expect("verifies");
        let jwk: Jwk = serde_json::from_value(public_jwk(&key)).unwrap();
        assert_eq!(p.jkt, jwk.thumbprint());
        assert_eq!(p.jti, "j1");
    }

    #[test]
    fn wrong_method_uri_time_ath_and_keys_refused() {
        let key = PrivateKey::generate_p256().unwrap();
        let other = PrivateKey::generate_p256().unwrap();
        let t = now().unix_timestamp();
        let mut c = claims(t);
        c["htm"] = json!("GET");
        assert_eq!(
            check(&proof(&key, c, public_jwk(&key)), None),
            Err(DpopError::WrongMethod)
        );
        let mut c = claims(t);
        c["htu"] = json!("https://evil.example/oauth2/token");
        assert_eq!(
            check(&proof(&key, c, public_jwk(&key)), None),
            Err(DpopError::WrongUri)
        );
        assert_eq!(
            check(&proof(&key, claims(t - 61), public_jwk(&key)), None),
            Err(DpopError::Stale)
        );
        assert_eq!(
            check(&proof(&key, claims(t + 6), public_jwk(&key)), None),
            Err(DpopError::Stale)
        );
        assert_eq!(
            check(&proof(&key, claims(t), public_jwk(&other)), None),
            Err(DpopError::BadSignature)
        );
        let mut private = public_jwk(&key);
        private["d"] = json!("AAAA");
        assert_eq!(
            check(&proof(&key, claims(t), private), None),
            Err(DpopError::Malformed)
        );
        assert_eq!(
            check(&proof(&key, claims(t), public_jwk(&key)), Some("tok")),
            Err(DpopError::AthMismatch)
        );
        let mut c = claims(t);
        c["ath"] = json!(ath_of("tok"));
        assert!(check(&proof(&key, c.clone(), public_jwk(&key)), Some("tok")).is_ok());
        assert_eq!(
            check(&proof(&key, c, public_jwk(&key)), Some("other")),
            Err(DpopError::AthMismatch)
        );
        assert_eq!(
            check_proof(
                None,
                &Method::POST,
                &"https://x.example/".parse().unwrap(),
                None,
                now(),
                time::Duration::seconds(60),
                time::Duration::seconds(5)
            ),
            Err(DpopError::Missing)
        );
    }
}
