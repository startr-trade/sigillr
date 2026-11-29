//! COSE public keys (RFC 9052/9053) inside attested credential data (§7.1 step 20).
//!
//! The structure rule of §3a row "20 (structure)", as narrowed by the coordinator on
//! 2026-11-29 (decision (a); the Design is corrected at the fold):
//! - shape (phase 1, not counted): the value is not a well-formed COSE key map at all — not a
//!   map, a label that is not an integer, a label twice, no integer `kty` (1) — or it names a
//!   supported type and is not exactly that type's labels: EC2 with P-256
//!   {1:2, 3:int, -1:1, -2:bstr(32), -3:bstr(32)} or OKP with Ed25519
//!   {1:1, 3:int, -1:6, -2:bstr(32)}. Trailing bytes and the CBOR bounds are the caller's
//!   (`cbor_strict`), so an unknown key type cannot carry more than a supported one could;
//! - checked (phase 2, `UnsupportedAlgorithm`): a well-formed COSE key map whose key type or
//!   curve Sigillr does not support (RSA, P-384, P-521, Ed448, …); `alg` not -7 with P-256 or
//!   not -8 with Ed25519; a P-256 point off the curve.

use ciborium::Value;

use super::{CheckError, ShapeError};

/// A credential public key Sigillr accepts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CoseKey {
    /// ES256 (-7): an uncompressed SEC1 P-256 point (`0x04 || x || y`).
    Es256 {
        /// The 65-byte point.
        point: [u8; 65],
    },
    /// EdDSA (-8) on Ed25519.
    Ed25519 {
        /// The 32-byte public key.
        key: [u8; 32],
    },
}

/// The COSE algorithm numbers.
const ES256: i64 = -7;
const EDDSA: i64 = -8;

impl CoseKey {
    /// The COSE algorithm number.
    pub fn alg(&self) -> i16 {
        match self {
            Self::Es256 { .. } => ES256 as i16,
            Self::Ed25519 { .. } => EDDSA as i16,
        }
    }

    /// The stored form, sealed before it is kept: `alg (i16 BE) || key`.
    pub fn to_stored(&self) -> Vec<u8> {
        let mut out = self.alg().to_be_bytes().to_vec();
        match self {
            Self::Es256 { point } => out.extend_from_slice(point),
            Self::Ed25519 { key } => out.extend_from_slice(key),
        }
        out
    }

    /// The key from its stored form; `None` when it is not one.
    pub fn from_stored(b: &[u8]) -> Option<Self> {
        let (alg, key) = b.split_at_checked(2)?;
        match (i16::from_be_bytes([alg[0], alg[1]]) as i64, key.len()) {
            (ES256, 65) => Some(Self::Es256 {
                point: key.try_into().ok()?,
            }),
            (EDDSA, 32) => Some(Self::Ed25519 {
                key: key.try_into().ok()?,
            }),
            _ => None,
        }
    }
}

/// A COSE key as parsed in phase 1, not yet judged.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum CoseKeyRaw {
    /// kty 2 (EC2) with crv 1 (P-256), exactly its labels.
    Ec2P256 { alg: i64, x: [u8; 32], y: [u8; 32] },
    /// kty 1 (OKP) with crv 6 (Ed25519), exactly its labels.
    OkpEd25519 { alg: i64, x: [u8; 32] },
    /// A well-formed COSE key map of a key type or curve Sigillr does not support.
    Unsupported,
}

fn int(v: &Value) -> Option<i128> {
    v.as_integer().map(i128::from)
}

fn bstr32(v: &Value) -> Result<[u8; 32], ShapeError> {
    v.as_bytes()
        .and_then(|b| <[u8; 32]>::try_from(b.as_slice()).ok())
        .ok_or(ShapeError::Structure(
            "COSE coordinate is not a 32-byte string",
        ))
}

/// Phase 1: the COSE key's structure.
pub(crate) fn parse_value(v: &Value) -> Result<CoseKeyRaw, ShapeError> {
    let map = v
        .as_map()
        .ok_or(ShapeError::Structure("COSE key is not a map"))?;
    let mut labels: Vec<i128> = Vec::with_capacity(map.len());
    for (k, _) in map {
        let l = int(k).ok_or(ShapeError::Structure("COSE label is not an integer"))?;
        if labels.contains(&l) {
            return Err(ShapeError::Structure("COSE label repeated"));
        }
        labels.push(l);
    }
    let get = |label: i128| {
        map.iter()
            .find(|(k, _)| int(k) == Some(label))
            .map(|(_, v)| v)
    };
    let kty = get(1)
        .and_then(int)
        .ok_or(ShapeError::Structure("COSE key has no integer kty"))?;
    let crv = get(-1).and_then(int);
    let mut sorted = labels.clone();
    sorted.sort_unstable();
    let alg = || -> Result<i64, ShapeError> {
        get(3)
            .and_then(int)
            .and_then(|a| i64::try_from(a).ok())
            .ok_or(ShapeError::Structure("COSE alg is not an integer"))
    };
    match (kty, crv) {
        (2, Some(1)) => {
            if sorted != [-3, -2, -1, 1, 3] {
                return Err(ShapeError::Structure("EC2 key labels"));
            }
            Ok(CoseKeyRaw::Ec2P256 {
                alg: alg()?,
                x: bstr32(get(-2).expect("label present"))?,
                y: bstr32(get(-3).expect("label present"))?,
            })
        }
        (1, Some(6)) => {
            if sorted != [-2, -1, 1, 3] {
                return Err(ShapeError::Structure("OKP key labels"));
            }
            Ok(CoseKeyRaw::OkpEd25519 {
                alg: alg()?,
                x: bstr32(get(-2).expect("label present"))?,
            })
        }
        _ => Ok(CoseKeyRaw::Unsupported),
    }
}

/// Phase 2: the key's values (§7.1 step 20).
pub(crate) fn check(raw: &CoseKeyRaw) -> Result<CoseKey, CheckError> {
    match raw {
        CoseKeyRaw::Ec2P256 { alg: ES256, x, y } => {
            let mut point = [0u8; 65];
            point[0] = 0x04;
            point[1..33].copy_from_slice(x);
            point[33..].copy_from_slice(y);
            if !sigillr_pki::crypto::es256_point_valid(&point) {
                return Err(CheckError::UnsupportedAlgorithm);
            }
            Ok(CoseKey::Es256 { point })
        }
        CoseKeyRaw::OkpEd25519 { alg: EDDSA, x } => Ok(CoseKey::Ed25519 { key: *x }),
        _ => Err(CheckError::UnsupportedAlgorithm),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stored_form_roundtrips() {
        let k = CoseKey::Ed25519 { key: [3; 32] };
        assert_eq!(CoseKey::from_stored(&k.to_stored()), Some(k));
        let mut p = [5u8; 65];
        p[0] = 4;
        let k = CoseKey::Es256 { point: p };
        assert_eq!(CoseKey::from_stored(&k.to_stored()), Some(k));
        assert_eq!(CoseKey::from_stored(&[0xff, 0xf9, 1]), None);
        assert_eq!(CoseKey::from_stored(&[]), None);
    }
}
