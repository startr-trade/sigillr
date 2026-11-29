//! Registration (§7.1): the response to `navigator.credentials.create()` as the page posts it.
//!
//! | Steps | Phase |
//! |---|---|
//! | body bound, JSON members, `type`, `id`/`rawId` (5–6, 13, §6.1, §6.5.1, 20 structure) | shape |
//! | 7 type, 8 challenge, 9 origin, 10–11 cross-origin, 14 rpIdHash, 15 UP, 16 UV, 17 BS/BE, 20 values, 21–24 none | checked |
//!
//! Steps 12, 18–19 and 27–29 refuse nothing; step 26 (credential id already registered) is the
//! service's. The algorithm (step 20) is checked before the format (step 21).

use ciborium::Value;
use serde::Deserialize;

use super::auth_data::{self, AuthData};
use super::cbor_strict::decode_exact;
use super::client_data::{self, ClientData};
use super::limits::{self, MAX_ATTESTATION_OBJECT, MAX_BODY, MAX_CLIENT_DATA, MAX_CREDENTIAL_ID};
use super::{CheckError, NewCredential, RelyingParty, ShapeError, check_common, cose};

#[derive(Deserialize)]
struct Json {
    id: String,
    #[serde(rename = "rawId")]
    raw_id: String,
    #[serde(rename = "type")]
    ty: String,
    response: ResponseJson,
}

#[derive(Deserialize)]
struct ResponseJson {
    #[serde(rename = "clientDataJSON")]
    client_data_json: String,
    #[serde(rename = "attestationObject")]
    attestation_object: String,
}

/// A registration response that passed phase 1. Only [`ParsedRegistration::parse`] makes one.
#[derive(Debug, Clone)]
pub struct ParsedRegistration {
    pub(super) credential_id: Vec<u8>,
    pub(super) client_data_json: Vec<u8>,
    pub(super) client: ClientData,
    pub(super) auth_data: AuthData,
    pub(super) fmt: String,
    pub(super) att_stmt_empty: bool,
}

/// `id` and `rawId`: base64url within the bound, and equal.
pub(super) fn credential_ids(id: &str, raw_id: &str) -> Result<Vec<u8>, ShapeError> {
    let a = limits::b64("id", id, MAX_CREDENTIAL_ID)?;
    let b = limits::b64("id", raw_id, MAX_CREDENTIAL_ID)?;
    if a != b {
        return Err(ShapeError::Structure("id and rawId differ"));
    }
    Ok(a)
}

impl ParsedRegistration {
    /// Phase 1: decodes the whole response within the bounds of §3b. Pure.
    pub fn parse(body: &[u8]) -> Result<Self, ShapeError> {
        if body.len() > MAX_BODY {
            return Err(ShapeError::TooLarge("body"));
        }
        let j: Json = serde_json::from_slice(body).map_err(|_| ShapeError::Json)?;
        if j.ty != "public-key" {
            return Err(ShapeError::Structure("type is not public-key"));
        }
        let credential_id = credential_ids(&j.id, &j.raw_id)?;
        let client_data_json = limits::b64(
            "clientDataJSON",
            &j.response.client_data_json,
            MAX_CLIENT_DATA,
        )?;
        let client = client_data::parse(&client_data_json)?;
        let att = limits::b64(
            "attestationObject",
            &j.response.attestation_object,
            MAX_ATTESTATION_OBJECT,
        )?;
        let (fmt, att_stmt_empty, auth_bytes) = attestation_object(&att)?;
        let auth_data = auth_data::parse_registration(&auth_bytes)?;
        let (_, attested) = auth_data.attested.as_ref().expect("registration has AT");
        if attested.credential_id != credential_id {
            return Err(ShapeError::Structure("credentialId differs from rawId"));
        }
        Ok(Self {
            credential_id,
            client_data_json,
            client,
            auth_data,
            fmt,
            att_stmt_empty,
        })
    }

    /// The challenge the client data names.
    pub fn challenge(&self) -> &[u8; 32] {
        &self.client.challenge
    }

    /// The credential id.
    pub fn credential_id(&self) -> &[u8] {
        &self.credential_id
    }

    /// The decoded `clientDataJSON`, as received.
    pub fn client_data_json(&self) -> &[u8] {
        &self.client_data_json
    }
}

/// The attestation object: a strict CBOR map of exactly `fmt` (text), `attStmt` (map) and
/// `authData` (bytes), nothing after it.
fn attestation_object(b: &[u8]) -> Result<(String, bool, Vec<u8>), ShapeError> {
    let v = decode_exact(b)?;
    let map = v
        .into_map()
        .map_err(|_| ShapeError::Structure("attestationObject is not a map"))?;
    if map.len() != 3 {
        return Err(ShapeError::Structure("attestationObject members"));
    }
    let (mut fmt, mut stmt, mut auth) = (None, None, None);
    for (k, v) in map {
        match (k.as_text(), v) {
            (Some("fmt"), Value::Text(t)) if fmt.is_none() => fmt = Some(t),
            (Some("attStmt"), Value::Map(m)) if stmt.is_none() => stmt = Some(m.is_empty()),
            (Some("authData"), Value::Bytes(b)) if auth.is_none() => auth = Some(b),
            _ => return Err(ShapeError::Structure("attestationObject members")),
        }
    }
    match (fmt, stmt, auth) {
        (Some(f), Some(s), Some(a)) => Ok((f, s, a)),
        _ => Err(ShapeError::Structure("attestationObject members")),
    }
}

impl RelyingParty {
    /// Phase 2, §7.1's checked rows, for a response to options built with `challenge`.
    pub fn check_registration(
        &self,
        challenge: &[u8; 32],
        p: &ParsedRegistration,
    ) -> Result<NewCredential, CheckError> {
        check_common(self, "webauthn.create", challenge, &p.client, &p.auth_data)?;
        let (_, attested) = p.auth_data.attested.as_ref().expect("registration has AT");
        let key = cose::check(&attested.cose)?;
        if p.fmt != "none" || !p.att_stmt_empty {
            return Err(CheckError::AttestationNotNone);
        }
        Ok(NewCredential {
            credential_id: p.credential_id.clone(),
            key,
            sign_count: p.auth_data.sign_count,
        })
    }
}
