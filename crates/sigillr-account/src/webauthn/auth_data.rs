//! Authenticator data (§6.1) and attested credential data (§6.5.1), decoded in phase 1.

use super::ShapeError;
use super::cbor_strict::decode_prefix;
use super::cose::{self, CoseKeyRaw};
use super::flags;
use super::limits::MAX_CREDENTIAL_ID;

/// Attested credential data.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AttestedCredential {
    pub(crate) aaguid: [u8; 16],
    pub(crate) credential_id: Vec<u8>,
    pub(crate) cose: CoseKeyRaw,
}

/// Authenticator data, every part kept so it can be re-encoded byte for byte.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AuthData {
    pub(crate) rp_id_hash: [u8; 32],
    pub(crate) flags: u8,
    pub(crate) sign_count: u32,
    /// The attested credential data as received, and its decoded form.
    pub(crate) attested: Option<(Vec<u8>, AttestedCredential)>,
    /// The extensions map's bytes as received.
    pub(crate) extensions: Option<Vec<u8>>,
}

impl AuthData {
    /// The bytes this was parsed from.
    pub(crate) fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(37);
        out.extend_from_slice(&self.rp_id_hash);
        out.push(self.flags);
        out.extend_from_slice(&self.sign_count.to_be_bytes());
        if let Some((raw, _)) = &self.attested {
            out.extend_from_slice(raw);
        }
        if let Some(ext) = &self.extensions {
            out.extend_from_slice(ext);
        }
        out
    }
}

fn fixed(b: &[u8]) -> Result<([u8; 32], u8, u32), ShapeError> {
    if b.len() < 37 {
        return Err(ShapeError::Structure("authData shorter than 37 bytes"));
    }
    let mut h = [0u8; 32];
    h.copy_from_slice(&b[..32]);
    let count = u32::from_be_bytes([b[33], b[34], b[35], b[36]]);
    Ok((h, b[32], count))
}

/// The extensions after `rest` when ED is set (a well-formed map, nothing after it); nothing
/// may follow when ED is clear.
fn extensions(flags_byte: u8, rest: &[u8]) -> Result<Option<Vec<u8>>, ShapeError> {
    if flags_byte & flags::ED == 0 {
        return if rest.is_empty() {
            Ok(None)
        } else {
            Err(ShapeError::Structure("trailing bytes in authData"))
        };
    }
    let (v, len) = decode_prefix(rest)?;
    if !v.is_map() {
        return Err(ShapeError::Structure("extensions are not a map"));
    }
    if len != rest.len() {
        return Err(ShapeError::Structure("trailing bytes in authData"));
    }
    Ok(Some(rest.to_vec()))
}

/// Registration authenticator data: AT set, attested credential data complete.
pub(crate) fn parse_registration(b: &[u8]) -> Result<AuthData, ShapeError> {
    let (rp_id_hash, flags_byte, sign_count) = fixed(b)?;
    if flags_byte & flags::AT == 0 {
        return Err(ShapeError::Structure("AT clear in registration"));
    }
    let rest = &b[37..];
    if rest.len() < 18 {
        return Err(ShapeError::Structure("attested credential data truncated"));
    }
    let mut aaguid = [0u8; 16];
    aaguid.copy_from_slice(&rest[..16]);
    let id_len = usize::from(u16::from_be_bytes([rest[16], rest[17]]));
    if id_len > MAX_CREDENTIAL_ID {
        return Err(ShapeError::TooLarge("credentialId"));
    }
    let after_id = 18 + id_len;
    let credential_id = rest
        .get(18..after_id)
        .ok_or(ShapeError::Structure("attested credential data truncated"))?
        .to_vec();
    let (value, key_len) = decode_prefix(&rest[after_id..])?;
    let cose = cose::parse_value(&value)?;
    let end = after_id + key_len;
    let ext = extensions(flags_byte, &rest[end..])?;
    Ok(AuthData {
        rp_id_hash,
        flags: flags_byte,
        sign_count,
        attested: Some((
            rest[..end].to_vec(),
            AttestedCredential {
                aaguid,
                credential_id,
                cose,
            },
        )),
        extensions: ext,
    })
}

/// Assertion authenticator data: AT clear.
pub(crate) fn parse_assertion(b: &[u8]) -> Result<AuthData, ShapeError> {
    let (rp_id_hash, flags_byte, sign_count) = fixed(b)?;
    if flags_byte & flags::AT != 0 {
        return Err(ShapeError::Structure("AT set in an assertion"));
    }
    let ext = extensions(flags_byte, &b[37..])?;
    Ok(AuthData {
        rp_id_hash,
        flags: flags_byte,
        sign_count,
        attested: None,
        extensions: ext,
    })
}
