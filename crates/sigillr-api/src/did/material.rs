//! The public numbers of a bound key, cut out of its stored encoding (FEAT-042).
//!
//! Parsing only: no curve or RSA arithmetic is done and no curve crate is used. An X.509 key is
//! read from its `SubjectPublicKeyInfo`, an SSH key from its OpenSSH line.

use sigillr_model::KeyType;
use ssh_key::public::KeyData;
use ssh_key::{EcdsaCurve, PublicKey};
use x509_cert::der::asn1::{ObjectIdentifier, UintRef};
use x509_cert::der::{Decode, Reader, SliceReader};
use x509_cert::spki::SubjectPublicKeyInfoRef;

use const_oid::db::rfc5912::{ID_EC_PUBLIC_KEY, RSA_ENCRYPTION, SECP_256_R_1, SECP_384_R_1};
use const_oid::db::rfc8410::ID_ED_25519;

/// The public numbers of a key, as a JWK carries them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PublicMaterial {
    /// An Ed25519 public key (32 bytes).
    Ed25519([u8; 32]),
    /// An EC point: the affine coordinates, each of the curve's size.
    Ec {
        /// The curve.
        curve: EcCurve,
        /// The x coordinate, big-endian, of the curve's size.
        x: Vec<u8>,
        /// The y coordinate, big-endian, of the curve's size.
        y: Vec<u8>,
    },
    /// An RSA public key: modulus and exponent, big-endian with no leading zero.
    Rsa {
        /// The modulus.
        n: Vec<u8>,
        /// The public exponent.
        e: Vec<u8>,
    },
}

/// The NIST curves a key may use.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EcCurve {
    /// P-256
    P256,
    /// P-384
    P384,
    /// P-521
    P521,
}

impl EcCurve {
    /// The size of one coordinate in bytes.
    pub fn coordinate_len(self) -> usize {
        match self {
            EcCurve::P256 => 32,
            EcCurve::P384 => 48,
            EcCurve::P521 => 66,
        }
    }
}

/// Why no material could be read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MaterialError {
    /// A key type or algorithm the document cannot list.
    Unsupported,
    /// The stored text does not decode.
    Malformed,
}

/// Read the public numbers of a stored key.
pub fn material(key_type: KeyType, public_key: &str) -> Result<PublicMaterial, MaterialError> {
    match key_type {
        KeyType::X509 => x509(public_key),
        KeyType::Ssh => ssh(public_key),
        KeyType::OpenPgp => Err(MaterialError::Unsupported),
    }
}

fn x509(pem: &str) -> Result<PublicMaterial, MaterialError> {
    let der = sigillr_model::format::spki_from_pem(pem).map_err(|_| MaterialError::Malformed)?;
    let spki = SubjectPublicKeyInfoRef::from_der(&der).map_err(|_| MaterialError::Malformed)?;
    let oid = spki.algorithm.oid;
    let bits = spki
        .subject_public_key
        .as_bytes()
        .ok_or(MaterialError::Malformed)?;
    if oid == ID_EC_PUBLIC_KEY {
        let curve: ObjectIdentifier = spki
            .algorithm
            .parameters
            .as_ref()
            .ok_or(MaterialError::Malformed)?
            .decode_as()
            .map_err(|_| MaterialError::Malformed)?;
        let curve = match curve {
            SECP_256_R_1 => EcCurve::P256,
            SECP_384_R_1 => EcCurve::P384,
            _ => return Err(MaterialError::Unsupported),
        };
        ec_point(curve, bits)
    } else if oid == ID_ED_25519 {
        let key: [u8; 32] = bits.try_into().map_err(|_| MaterialError::Malformed)?;
        Ok(PublicMaterial::Ed25519(key))
    } else if oid == RSA_ENCRYPTION {
        rsa_public_key(bits)
    } else {
        Err(MaterialError::Unsupported)
    }
}

/// A PKCS #1 RSAPublicKey: SEQUENCE { modulus INTEGER, publicExponent INTEGER }.
fn rsa_public_key(der: &[u8]) -> Result<PublicMaterial, MaterialError> {
    let mut reader = SliceReader::new(der).map_err(|_| MaterialError::Malformed)?;
    let (n, e) = reader
        .sequence(|r| {
            let n = UintRef::decode(r)?;
            let e = UintRef::decode(r)?;
            Ok((n.as_bytes().to_vec(), e.as_bytes().to_vec()))
        })
        .map_err(|_| MaterialError::Malformed)?;
    reader.finish(()).map_err(|_| MaterialError::Malformed)?;
    if n.is_empty() || e.is_empty() {
        return Err(MaterialError::Malformed);
    }
    Ok(PublicMaterial::Rsa { n, e })
}

/// A SEC1 uncompressed point `04 || x || y` of the curve's size, split in two.
fn ec_point(curve: EcCurve, point: &[u8]) -> Result<PublicMaterial, MaterialError> {
    let len = curve.coordinate_len();
    match point.split_first() {
        Some((0x04, rest)) if rest.len() == 2 * len => {
            let (x, y) = rest.split_at(len);
            Ok(PublicMaterial::Ec {
                curve,
                x: x.to_vec(),
                y: y.to_vec(),
            })
        }
        _ => Err(MaterialError::Malformed),
    }
}

fn ssh(line: &str) -> Result<PublicMaterial, MaterialError> {
    let key = PublicKey::from_openssh(line).map_err(|_| MaterialError::Malformed)?;
    match key.key_data() {
        KeyData::Ed25519(k) => Ok(PublicMaterial::Ed25519(*k.as_ref())),
        KeyData::Ecdsa(k) => {
            let curve = match k.curve() {
                EcdsaCurve::NistP256 => EcCurve::P256,
                EcdsaCurve::NistP384 => EcCurve::P384,
                EcdsaCurve::NistP521 => EcCurve::P521,
            };
            ec_point(curve, k.as_sec1_bytes())
        }
        KeyData::Rsa(k) => {
            let n = k.n().as_positive_bytes().ok_or(MaterialError::Malformed)?;
            let e = k.e().as_positive_bytes().ok_or(MaterialError::Malformed)?;
            if n.is_empty() || e.is_empty() {
                return Err(MaterialError::Malformed);
            }
            Ok(PublicMaterial::Rsa {
                n: n.to_vec(),
                e: e.to_vec(),
            })
        }
        _ => Err(MaterialError::Unsupported),
    }
}
