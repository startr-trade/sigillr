//! A key's public numbers as a JSON Web Key (RFC 7517, RFC 7518 section 6, RFC 8037).

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::Serialize;
use utoipa::ToSchema;

use super::material::{EcCurve, PublicMaterial};

/// A public JWK: an Ed25519 (`OKP`), EC or RSA key. Values are base64url without padding.
///
/// Named `DidJwk` in the contract: the merged contract already has a `Jwk` (the OpenID
/// provider's signing keys), of another shape.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
#[schema(as = DidJwk)]
#[serde(untagged)]
pub enum Jwk {
    /// An octet key pair (RFC 8037): `kty` `OKP`, `crv` `Ed25519`.
    Okp {
        /// `OKP`
        kty: &'static str,
        /// `Ed25519`
        crv: &'static str,
        /// The public key.
        x: String,
    },
    /// An EC key (RFC 7518 section 6.2): `kty` `EC`, `crv` `P-256`, `P-384` or `P-521`.
    Ec {
        /// `EC`
        kty: &'static str,
        /// The curve.
        crv: &'static str,
        /// The x coordinate, of the curve's size.
        x: String,
        /// The y coordinate, of the curve's size.
        y: String,
    },
    /// An RSA key (RFC 7518 section 6.3): `kty` `RSA`.
    Rsa {
        /// `RSA`
        kty: &'static str,
        /// The modulus, with no leading zero.
        n: String,
        /// The public exponent, with no leading zero.
        e: String,
    },
}

fn b64(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

/// Left-pad with zero bytes to `len` (a coordinate is always of the curve's size).
fn padded(bytes: &[u8], len: usize) -> Vec<u8> {
    let mut out = vec![0u8; len.saturating_sub(bytes.len())];
    out.extend_from_slice(bytes);
    out
}

/// Strip leading zero bytes (a JWK integer has none), keeping at least one byte.
fn unsigned(bytes: &[u8]) -> &[u8] {
    let start = bytes
        .iter()
        .position(|b| *b != 0)
        .unwrap_or(bytes.len().saturating_sub(1));
    &bytes[start..]
}

/// The JWK of a key's public numbers.
pub fn to_jwk(m: &PublicMaterial) -> Jwk {
    match m {
        PublicMaterial::Ed25519(k) => Jwk::Okp {
            kty: "OKP",
            crv: "Ed25519",
            x: b64(k),
        },
        PublicMaterial::Ec { curve, x, y } => {
            let len = curve.coordinate_len();
            Jwk::Ec {
                kty: "EC",
                crv: match curve {
                    EcCurve::P256 => "P-256",
                    EcCurve::P384 => "P-384",
                    EcCurve::P521 => "P-521",
                },
                x: b64(&padded(x, len)),
                y: b64(&padded(y, len)),
            }
        }
        PublicMaterial::Rsa { n, e } => Jwk::Rsa {
            kty: "RSA",
            n: b64(unsigned(n)),
            e: b64(unsigned(e)),
        },
    }
}
