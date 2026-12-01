//! Compact JWS (RFC 7515 §7.1), ES256 and RS256 only (RFC 7518 §3.3, §3.4).
//!
//! `sign_compact` writes `base64url(header) "." base64url(claims) "." base64url(sig)`, the ES256
//! signature raw `r || s` (64 bytes). `verify_compact` checks against an allow-list and refuses
//! `alg: none`, every `HS*`, any algorithm not in the list, an unknown `kid`, a `typ` mismatch
//! and any `crit` header.
//!
//! The key is selected by `kid` only: a token without one is refused like an unknown `kid`.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::Serialize;
use sigillr_pki::{CryptoError, PrivateKey, SignatureAlg};

use crate::jwks::{Jwk, JwkError, JwkSet};

/// The signature algorithms the provider signs and accepts.
#[allow(clippy::upper_case_acronyms)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Alg {
    /// ECDSA P-256 with SHA-256.
    ES256,
    /// RSASSA-PKCS1-v1_5 with SHA-256.
    RS256,
}

impl Alg {
    /// The JOSE name.
    pub fn name(self) -> &'static str {
        match self {
            Self::ES256 => "ES256",
            Self::RS256 => "RS256",
        }
    }

    /// The algorithm with this JOSE name; `None` for every other name, `none` and `HS*` included.
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "ES256" => Some(Self::ES256),
            "RS256" => Some(Self::RS256),
            _ => None,
        }
    }

    fn signature_alg(self) -> SignatureAlg {
        match self {
            Self::ES256 => SignatureAlg::EcdsaP256Sha256,
            Self::RS256 => SignatureAlg::RsaPkcs1Sha256,
        }
    }
}

/// The protected header of a verified token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Header {
    /// The algorithm it was signed with.
    pub alg: Alg,
    /// The key id, if the token named one.
    pub kid: Option<String>,
    /// The token type, if the token named one.
    pub typ: Option<String>,
}

/// Why signing or verification failed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum JwsError {
    /// Not three base64url parts, or a header or payload that is not a JSON object.
    #[error("malformed JWS")]
    Malformed,
    /// `none`, `HS*`, an unknown algorithm, or one not in the allow-list.
    #[error("algorithm {0:?} is not accepted")]
    AlgNotAllowed(String),
    /// The header has no `kid`, or no key in the set has that `kid` and the token's algorithm.
    #[error("no matching key")]
    UnknownKid,
    /// The `typ` header is not the expected one.
    #[error("unexpected token type")]
    TypMismatch,
    /// A `crit` header, which this implementation never accepts.
    #[error("crit header present")]
    Crit,
    /// The signature does not verify.
    #[error("signature does not verify")]
    BadSignature,
    /// The signing key is not of the requested algorithm.
    #[error("the key does not sign with {0:?}")]
    KeyMismatch(Alg),
    /// The key cannot be used.
    #[error("unusable key: {0}")]
    Key(#[from] JwkError),
    /// The crypto facade refused.
    #[error("crypto: {0}")]
    Crypto(#[from] CryptoError),
}

#[derive(Serialize)]
struct HeaderOut<'a> {
    alg: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    typ: Option<&'a str>,
    kid: &'a str,
}

/// Signs `claims` as a compact JWS with `key`, which must be of `alg`'s type.
pub fn sign_compact(
    alg: Alg,
    kid: &str,
    typ: Option<&str>,
    claims: &serde_json::Value,
    key: &PrivateKey,
) -> Result<String, JwsError> {
    if key.alg() != alg.signature_alg() {
        return Err(JwsError::KeyMismatch(alg));
    }
    let header = serde_json::to_vec(&HeaderOut {
        alg: alg.name(),
        typ,
        kid,
    })
    .map_err(|_| JwsError::Malformed)?;
    let claims = serde_json::to_vec(claims).map_err(|_| JwsError::Malformed)?;
    let mut out = URL_SAFE_NO_PAD.encode(header);
    out.push('.');
    out.push_str(&URL_SAFE_NO_PAD.encode(claims));
    let sig = key.sign(out.as_bytes())?;
    out.push('.');
    out.push_str(&URL_SAFE_NO_PAD.encode(sig));
    Ok(out)
}

/// Verifies a compact JWS against `keys`, accepting only the algorithms in `allowed` and, when
/// `expected_typ` is given, only that `typ` (compared case-insensitively, RFC 7515 §4.1.9).
/// Returns the header and the claims.
pub fn verify_compact(
    token: &str,
    keys: &JwkSet,
    allowed: &[Alg],
    expected_typ: Option<&str>,
) -> Result<(Header, serde_json::Value), JwsError> {
    let mut parts = token.split('.');
    let (Some(h64), Some(p64), Some(s64), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(JwsError::Malformed);
    };
    let header = json_object(h64)?;
    if header.contains_key("crit") {
        return Err(JwsError::Crit);
    }
    let alg_name = header
        .get("alg")
        .and_then(serde_json::Value::as_str)
        .ok_or(JwsError::Malformed)?;
    let alg = Alg::from_name(alg_name)
        .filter(|a| allowed.contains(a))
        .ok_or_else(|| JwsError::AlgNotAllowed(alg_name.to_owned()))?;
    let kid = optional_str(&header, "kid")?;
    let typ = optional_str(&header, "typ")?;
    if let Some(expected) = expected_typ
        && !typ
            .as_deref()
            .is_some_and(|t| t.eq_ignore_ascii_case(expected))
    {
        return Err(JwsError::TypMismatch);
    }
    let jwk = select_key(keys, kid.as_deref(), alg)?;
    check_signature(token, h64, p64, s64, jwk)?;
    let claims = serde_json::Value::Object(json_object(p64)?);
    Ok((Header { alg, kid, typ }, claims))
}

/// The protected header of a compact JWS, unverified: for a token that carries its own key
/// (a DPoP proof's `jwk`) or names one by something other than a set's `kid`.
pub fn peek_header(token: &str) -> Result<serde_json::Map<String, serde_json::Value>, JwsError> {
    let h64 = token.split('.').next().ok_or(JwsError::Malformed)?;
    json_object(h64)
}

/// Verifies a compact JWS under the one key `jwk`, accepting only the algorithms in `allowed`
/// (and the key's own type), and, when `expected_typ` is given, only that `typ`. The header need
/// not carry a `kid`. Returns the header and the claims.
pub fn verify_with_jwk(
    token: &str,
    jwk: &Jwk,
    allowed: &[Alg],
    expected_typ: Option<&str>,
) -> Result<(Header, serde_json::Value), JwsError> {
    let mut parts = token.split('.');
    let (Some(h64), Some(p64), Some(s64), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(JwsError::Malformed);
    };
    let header = json_object(h64)?;
    if header.contains_key("crit") {
        return Err(JwsError::Crit);
    }
    let alg_name = header
        .get("alg")
        .and_then(serde_json::Value::as_str)
        .ok_or(JwsError::Malformed)?;
    let alg = Alg::from_name(alg_name)
        .filter(|a| allowed.contains(a))
        .ok_or_else(|| JwsError::AlgNotAllowed(alg_name.to_owned()))?;
    if jwk.kty_alg() != alg || jwk.alg.as_deref().is_some_and(|a| a != alg.name()) {
        return Err(JwsError::KeyMismatch(alg));
    }
    let kid = optional_str(&header, "kid")?;
    let typ = optional_str(&header, "typ")?;
    if let Some(expected) = expected_typ
        && !typ
            .as_deref()
            .is_some_and(|t| t.eq_ignore_ascii_case(expected))
    {
        return Err(JwsError::TypMismatch);
    }
    check_signature(token, h64, p64, s64, jwk)?;
    let claims = serde_json::Value::Object(json_object(p64)?);
    Ok((Header { alg, kid, typ }, claims))
}

fn check_signature(
    token: &str,
    h64: &str,
    p64: &str,
    s64: &str,
    jwk: &Jwk,
) -> Result<(), JwsError> {
    let sig = URL_SAFE_NO_PAD
        .decode(s64)
        .map_err(|_| JwsError::Malformed)?;
    let signed_len = h64.len() + 1 + p64.len();
    jwk.to_public_key()?
        .verify(&token.as_bytes()[..signed_len], &sig)
        .map_err(|e| match e {
            CryptoError::BadSignature | CryptoError::Malformed => JwsError::BadSignature,
            other => JwsError::Crypto(other),
        })
}

/// The key a token's header names by `kid`, which must be of the token's algorithm. A missing
/// `kid` is refused: everything sigillr signs carries one.
fn select_key<'a>(keys: &'a JwkSet, kid: Option<&str>, alg: Alg) -> Result<&'a Jwk, JwsError> {
    let fits = |k: &&Jwk| k.kty_alg() == alg && k.alg.as_deref().is_none_or(|a| a == alg.name());
    kid.and_then(|kid| keys.find(kid))
        .filter(fits)
        .ok_or(JwsError::UnknownKid)
}

fn json_object(b64: &str) -> Result<serde_json::Map<String, serde_json::Value>, JwsError> {
    let raw = URL_SAFE_NO_PAD
        .decode(b64)
        .map_err(|_| JwsError::Malformed)?;
    match serde_json::from_slice(&raw).map_err(|_| JwsError::Malformed)? {
        serde_json::Value::Object(m) => Ok(m),
        _ => Err(JwsError::Malformed),
    }
}

fn optional_str(
    header: &serde_json::Map<String, serde_json::Value>,
    name: &str,
) -> Result<Option<String>, JwsError> {
    match header.get(name) {
        None => Ok(None),
        Some(serde_json::Value::String(s)) => Ok(Some(s.clone())),
        Some(_) => Err(JwsError::Malformed),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::jwks::JwkParams;
    use serde_json::json;

    const RFC7515_A2: &str = "eyJhbGciOiJSUzI1NiJ9.eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ.cC4hiUPoj9Eetdgtv3hF80EGrhuB__dzERat0XF9g2VtQgr9PJbu3XOiZj5RZmh7AAuHIm4Bh-0Qc_lF5YKt_O8W2Fp5jujGbds9uJdbF9CUAr7t1dnZcAcQjbKBYNX4BAynRFdiuB--f_nZLgrnbyTyWzO75vRK5h6xBArLIARNPvkSjtQBMHlb1L07Qe7K0GarZRmB_eSN9383LcOLn6_dO--xi12jzDwusC-eOkHWEsqtFZESc6BfI7noOPqvhJ1phCnvWh6IeYI2w9QOYEUipUTI8np6LbgGY9Fs98rqVt5AXLIhWkWywlVmtVrBp0igcN_IoypGlUPQGe77Rw";
    const RFC7515_A2_N: &str = "ofgWCuLjybRlzo0tZWJjNiuSfb4p4fAkd_wWJcyQoTbji9k0l8W26mPddxHmfHQp-Vaw-4qPCJrcS2mJPMEzP1Pt0Bm4d4QlL-yRT-SFd2lZS-pCgNMsD1W_YpRPEwOWvG6b32690r2jZ47soMZo9wGzjb_7OMg0LOL-bSf63kpaSHSXndS5z5rexMdbBYUsLA9e-KXBdQOS-UTo7WTBEMa2R2CapHg665xsmtdVMTBQY4uDZlxvb3qCo5ZwKh9kG4LT6_I5IhlJH7aGhyxXFvUK-DWNmoudF8NAco9_h9iaGNj8q2ethFkMLs91kzk2PAcDTW9gb54h4FRWyuXpoQ";
    const RFC7515_A3: &str = "eyJhbGciOiJFUzI1NiJ9.eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ.DtEhU3ljbEg8L38VWAfUAqOyKAM6-Xx-F4GawxaepmXFCgfTjDxw5djxLa8ISlSApmWQxfKTUJqPP3-Kg6NU1Q";

    fn set(params: JwkParams) -> JwkSet {
        JwkSet {
            keys: vec![Jwk {
                params,
                kid: None,
                alg: None,
                use_: None,
            }],
        }
    }

    fn a2_key() -> JwkSet {
        set(JwkParams::Rsa {
            n: RFC7515_A2_N.into(),
            e: "AQAB".into(),
        })
    }

    fn a3_key() -> JwkSet {
        set(JwkParams::Ec {
            crv: "P-256".into(),
            x: "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU".into(),
            y: "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0".into(),
        })
    }

    fn joe() -> serde_json::Value {
        json!({"iss": "joe", "exp": 1300819380, "http://example.com/is_root": true})
    }

    fn b64(v: &serde_json::Value) -> String {
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(v).unwrap())
    }

    /// Verifies a vector's signature directly with the facade: the RFC tokens carry no `kid`, so
    /// `verify_compact` itself refuses them (`verify_refuses_missing_kid`).
    fn vector_signature(token: &str, keys: &JwkSet) -> Result<(), CryptoError> {
        let (input, sig) = token.rsplit_once('.').unwrap();
        keys.keys[0]
            .to_public_key()
            .unwrap()
            .verify(input.as_bytes(), &URL_SAFE_NO_PAD.decode(sig).unwrap())
    }

    fn vector_claims(token: &str) -> serde_json::Value {
        serde_json::Value::Object(json_object(token.split('.').nth(1).unwrap()).unwrap())
    }

    #[test]
    fn rfc7515_a2_rs256_vector_verifies() {
        vector_signature(RFC7515_A2, &a2_key()).unwrap();
        assert_eq!(vector_claims(RFC7515_A2), joe());
        let tampered = RFC7515_A2.replace(".cC4hiUPo", ".cC4hiUPp");
        assert_eq!(
            vector_signature(&tampered, &a2_key()),
            Err(CryptoError::BadSignature)
        );
    }

    #[test]
    fn rfc7515_a3_es256_vector_verifies() {
        vector_signature(RFC7515_A3, &a3_key()).unwrap();
        assert_eq!(vector_claims(RFC7515_A3), joe());
        // ES256 is not RS256: the allow-list decides, not the token.
        assert_eq!(
            verify_compact(RFC7515_A3, &a3_key(), &[Alg::RS256], None),
            Err(JwsError::AlgNotAllowed("ES256".into()))
        );
    }

    #[test]
    fn verify_refuses_missing_kid() {
        // The RFC vectors are validly signed but name no kid: refused, even with a single key.
        assert_eq!(
            verify_compact(RFC7515_A3, &a3_key(), &[Alg::ES256], None),
            Err(JwsError::UnknownKid)
        );
        assert_eq!(
            verify_compact(RFC7515_A2, &a2_key(), &[Alg::RS256], None),
            Err(JwsError::UnknownKid)
        );
        // A token sigillr signed, re-signed without its kid, against the set holding that key.
        let key = PrivateKey::generate_p256().unwrap();
        let jwk = Jwk::from_public(&key.public_key().unwrap(), Alg::ES256);
        let keys = JwkSet { keys: vec![jwk] };
        let input = format!("{}.{}", b64(&json!({"alg": "ES256"})), b64(&joe()));
        let sig = URL_SAFE_NO_PAD.encode(key.sign(input.as_bytes()).unwrap());
        assert_eq!(
            verify_compact(&format!("{input}.{sig}"), &keys, &[Alg::ES256], None),
            Err(JwsError::UnknownKid)
        );
    }

    #[test]
    fn verify_refuses_none_and_hs256() {
        let keys = a3_key();
        let both = [Alg::ES256, Alg::RS256];
        let body = b64(&joe());
        for alg in ["none", "HS256", "HS384", "HS512", "ES512", "PS256", "EdDSA"] {
            let token = format!("{}.{body}.", b64(&json!({ "alg": alg })));
            assert_eq!(
                verify_compact(&token, &keys, &both, None),
                Err(JwsError::AlgNotAllowed(alg.into())),
                "{alg}"
            );
            // Not even with a signature part.
            let token = format!("{}.{body}.c2ln", b64(&json!({ "alg": alg })));
            assert_eq!(
                verify_compact(&token, &keys, &both, None),
                Err(JwsError::AlgNotAllowed(alg.into())),
                "{alg}"
            );
        }
        // An RS256 key does not verify an HS256 token keyed with its public bytes either: the
        // algorithm is refused before any key is touched.
        let token = format!("{}.{body}.c2ln", b64(&json!({"alg": "HS256"})));
        assert_eq!(
            verify_compact(&token, &a2_key(), &both, None),
            Err(JwsError::AlgNotAllowed("HS256".into()))
        );
    }

    #[test]
    fn sign_and_verify_round_trip_both_algs() {
        for (key, alg) in [
            (PrivateKey::generate_p256().unwrap(), Alg::ES256),
            (PrivateKey::generate_rsa(2048).unwrap(), Alg::RS256),
        ] {
            let jwk = Jwk::from_public(&key.public_key().unwrap(), alg);
            let kid = jwk.kid.clone().unwrap();
            let keys = JwkSet { keys: vec![jwk] };
            let claims = json!({"iss": "https://sigillr.example", "sub": "u1"});
            let token = sign_compact(alg, &kid, Some("JWT"), &claims, &key).unwrap();
            if alg == Alg::ES256 {
                let sig = token.rsplit('.').next().unwrap();
                assert_eq!(URL_SAFE_NO_PAD.decode(sig).unwrap().len(), 64);
            }
            let (header, got) = verify_compact(&token, &keys, &[alg], Some("jwt")).unwrap();
            assert_eq!(header.alg, alg);
            assert_eq!(header.kid.as_deref(), Some(kid.as_str()));
            assert_eq!(header.typ.as_deref(), Some("JWT"));
            assert_eq!(got, claims);
            assert_eq!(
                verify_compact(&token, &keys, &[alg], Some("at+jwt")),
                Err(JwsError::TypMismatch)
            );
            let other = if alg == Alg::ES256 {
                Alg::RS256
            } else {
                Alg::ES256
            };
            assert_eq!(
                sign_compact(other, &kid, None, &claims, &key),
                Err(JwsError::KeyMismatch(other))
            );
        }
    }

    #[test]
    fn verify_refuses_unknown_kid_crit_and_malformed() {
        let key = PrivateKey::generate_p256().unwrap();
        let jwk = Jwk::from_public(&key.public_key().unwrap(), Alg::ES256);
        let keys = JwkSet { keys: vec![jwk] };
        let token = sign_compact(Alg::ES256, "not-a-kid", None, &joe(), &key).unwrap();
        assert_eq!(
            verify_compact(&token, &keys, &[Alg::ES256], None),
            Err(JwsError::UnknownKid)
        );
        // A kid that exists, but on a key of another type.
        let rsa = PrivateKey::generate_rsa(2048).unwrap();
        let rsa_jwk = Jwk::from_public(&rsa.public_key().unwrap(), Alg::RS256);
        let rsa_kid = rsa_jwk.kid.clone().unwrap();
        let mixed = JwkSet {
            keys: vec![rsa_jwk],
        };
        let token = sign_compact(Alg::ES256, &rsa_kid, None, &joe(), &key).unwrap();
        assert_eq!(
            verify_compact(&token, &mixed, &[Alg::ES256], None),
            Err(JwsError::UnknownKid)
        );
        let crit = format!(
            "{}.{}.c2ln",
            b64(&json!({"alg": "ES256", "crit": ["exp"], "exp": 1})),
            b64(&joe())
        );
        assert_eq!(
            verify_compact(&crit, &a3_key(), &[Alg::ES256], None),
            Err(JwsError::Crit)
        );
        assert_eq!(
            verify_compact(RFC7515_A3, &a3_key(), &[Alg::ES256], Some("JWT")),
            Err(JwsError::TypMismatch)
        );
        for bad in ["", "a.b", "a.b.c.d", "!!.e30.", "e30.e30.", "W10.e30."] {
            assert_eq!(
                verify_compact(bad, &a3_key(), &[Alg::ES256], None),
                Err(JwsError::Malformed),
                "{bad:?}"
            );
        }
    }
}
