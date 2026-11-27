//! Public JSON Web Keys (RFC 7517) and their thumbprints (RFC 7638).
//!
//! A [`Jwk`] holds only public members: `kty`, `crv`/`x`/`y` (EC) or `n`/`e` (RSA), and `kid`,
//! `alg`, `use`. There is no field for `d`, `p`, `q`, `dp`, `dq` or `qi`, so no private member
//! can be serialised; one present in input is dropped when it is read.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};
use sigillr_pki::PublicKey;

use crate::jws::Alg;

/// A JWK Set: `{"keys":[…]}`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
pub struct JwkSet {
    /// The keys.
    pub keys: Vec<Jwk>,
}

impl JwkSet {
    /// The key with this `kid`, if any.
    pub fn find(&self, kid: &str) -> Option<&Jwk> {
        self.keys.iter().find(|k| k.kid.as_deref() == Some(kid))
    }
}

/// A public JSON Web Key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
pub struct Jwk {
    /// The key type and its public parameters.
    #[serde(flatten)]
    pub params: JwkParams,
    /// The key id; sigillr's own keys use the RFC 7638 thumbprint.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kid: Option<String>,
    /// The algorithm the key is for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alg: Option<String>,
    /// The intended use (`sig`).
    #[serde(rename = "use", default, skip_serializing_if = "Option::is_none")]
    pub use_: Option<String>,
}

/// The key type (`kty`) and its public parameters, base64url without padding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(tag = "kty")]
pub enum JwkParams {
    /// An elliptic-curve key (`kty: EC`).
    #[serde(rename = "EC")]
    Ec {
        /// The curve; only `P-256` is accepted.
        crv: String,
        /// The x coordinate.
        x: String,
        /// The y coordinate.
        y: String,
    },
    /// An RSA key (`kty: RSA`).
    #[serde(rename = "RSA")]
    Rsa {
        /// The modulus.
        n: String,
        /// The public exponent.
        e: String,
    },
}

/// Why a JWK cannot be used.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum JwkError {
    /// A member is not base64url, or a coordinate has the wrong length.
    #[error("malformed JWK member {0}")]
    Malformed(&'static str),
    /// A curve other than P-256.
    #[error("unsupported curve {0:?}")]
    UnsupportedCurve(String),
}

impl Jwk {
    /// The public JWK of `key` for `alg`, with `use: sig` and the RFC 7638 thumbprint as `kid`.
    pub fn from_public(key: &PublicKey, alg: Alg) -> Self {
        let params = match key {
            PublicKey::P256 { x, y } => JwkParams::Ec {
                crv: "P-256".to_owned(),
                x: URL_SAFE_NO_PAD.encode(x),
                y: URL_SAFE_NO_PAD.encode(y),
            },
            PublicKey::Rsa { n, e } => JwkParams::Rsa {
                n: URL_SAFE_NO_PAD.encode(strip_zeros(n)),
                e: URL_SAFE_NO_PAD.encode(strip_zeros(e)),
            },
        };
        let mut jwk = Self {
            params,
            kid: None,
            alg: Some(alg.name().to_owned()),
            use_: Some("sig".to_owned()),
        };
        jwk.kid = Some(jwk.thumbprint());
        jwk
    }

    /// The RFC 7638 SHA-256 thumbprint, base64url: the hash of the required members in
    /// lexicographic order, with no whitespace.
    pub fn thumbprint(&self) -> String {
        // Written out rather than through a JSON map, so the member order does not depend on
        // whether some crate in the build enables serde_json's `preserve_order`.
        let q = |s: &str| serde_json::to_string(s).expect("a string serialises");
        let canonical = match &self.params {
            JwkParams::Ec { crv, x, y } => format!(
                r#"{{"crv":{},"kty":"EC","x":{},"y":{}}}"#,
                q(crv),
                q(x),
                q(y)
            ),
            JwkParams::Rsa { n, e } => format!(r#"{{"e":{},"kty":"RSA","n":{}}}"#, q(e), q(n)),
        };
        let bytes = canonical.as_bytes();
        URL_SAFE_NO_PAD.encode(sigillr_pki::crypto::sha256(bytes))
    }

    /// The algorithm this key's type verifies (`EC` P-256 → ES256, `RSA` → RS256).
    pub fn kty_alg(&self) -> Alg {
        match self.params {
            JwkParams::Ec { .. } => Alg::ES256,
            JwkParams::Rsa { .. } => Alg::RS256,
        }
    }

    /// The key as the crypto facade's [`PublicKey`].
    pub fn to_public_key(&self) -> Result<PublicKey, JwkError> {
        match &self.params {
            JwkParams::Ec { crv, x, y } => {
                if crv != "P-256" {
                    return Err(JwkError::UnsupportedCurve(crv.clone()));
                }
                Ok(PublicKey::P256 {
                    x: coordinate(x, "x")?,
                    y: coordinate(y, "y")?,
                })
            }
            JwkParams::Rsa { n, e } => Ok(PublicKey::Rsa {
                n: decode(n, "n")?,
                e: decode(e, "e")?,
            }),
        }
    }
}

fn strip_zeros(b: &[u8]) -> &[u8] {
    let lead = b
        .iter()
        .position(|x| *x != 0)
        .unwrap_or(b.len().saturating_sub(1));
    &b[lead..]
}

fn decode(s: &str, member: &'static str) -> Result<Vec<u8>, JwkError> {
    URL_SAFE_NO_PAD
        .decode(s)
        .map_err(|_| JwkError::Malformed(member))
}

fn coordinate(s: &str, member: &'static str) -> Result<[u8; 32], JwkError> {
    decode(s, member)?
        .try_into()
        .map_err(|_| JwkError::Malformed(member))
}

#[cfg(test)]
mod tests {
    use super::*;
    use sigillr_pki::PrivateKey;

    #[test]
    fn rfc7638_thumbprint_vector() {
        // RFC 7638 §3.1.
        let jwk: Jwk = serde_json::from_str(
            r#"{"kty":"RSA","n":"0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw","e":"AQAB","alg":"RS256","kid":"2011-04-29"}"#,
        )
        .unwrap();
        assert_eq!(
            jwk.thumbprint(),
            "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs"
        );
    }

    #[test]
    fn public_jwk_has_kid_alg_use_and_no_private_member() {
        for (key, alg) in [
            (PrivateKey::generate_p256().unwrap(), Alg::ES256),
            (PrivateKey::generate_rsa(2048).unwrap(), Alg::RS256),
        ] {
            let public = key.public_key().unwrap();
            let jwk = Jwk::from_public(&public, alg);
            let v = serde_json::to_value(JwkSet {
                keys: vec![jwk.clone()],
            })
            .unwrap();
            let obj = v["keys"][0].as_object().unwrap();
            assert_eq!(obj["kid"], jwk.thumbprint().as_str());
            assert_eq!(obj["alg"], alg.name());
            assert_eq!(obj["use"], "sig");
            for private in ["d", "p", "q", "dp", "dq", "qi"] {
                assert!(!obj.contains_key(private), "{private} serialised");
            }
            assert_eq!(jwk.to_public_key().unwrap(), public);
            assert_eq!(jwk.kty_alg(), alg);
        }
    }

    #[test]
    fn private_members_in_input_are_dropped() {
        let jwk: Jwk = serde_json::from_str(
            r#"{"kty":"EC","crv":"P-256","x":"f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU","y":"x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0","d":"jpsQnnGQmL-YBIffH1136cspYG6-0iY7X1fCE9-E9LI"}"#,
        )
        .unwrap();
        assert!(!serde_json::to_string(&jwk).unwrap().contains("\"d\""));
    }

    #[test]
    fn to_public_key_refuses_other_curves_and_bad_coordinates() {
        let ec = |crv: &str, x: &str| Jwk {
            params: JwkParams::Ec {
                crv: crv.into(),
                x: x.into(),
                y: "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0".into(),
            },
            kid: None,
            alg: None,
            use_: None,
        };
        let x = "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU";
        assert_eq!(
            ec("P-384", x).to_public_key(),
            Err(JwkError::UnsupportedCurve("P-384".into()))
        );
        assert_eq!(
            ec("P-256", "AAAA").to_public_key(),
            Err(JwkError::Malformed("x"))
        );
        assert_eq!(
            ec("P-256", "!!").to_public_key(),
            Err(JwkError::Malformed("x"))
        );
    }
}
