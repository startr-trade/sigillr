//! Assertion (§7.2): the response to `navigator.credentials.get()` as the page posts it.
//! `allowCredentials` is empty (discoverable credentials), so step 5 does not apply.
//!
//! | Steps | Phase |
//! |---|---|
//! | body bound, JSON members, `type`, `id`/`rawId`, `userHandle` bound, client data (7–9), authData (§6.1), signature length (20–21) | shape |
//! | 6 credential and user handle, 10 type, 11 challenge, 12 origin, 13–14 cross-origin, 15 rpIdHash, 16 UP, 17 UV, 18 BS/BE, 20–21 signature, 22 counter | checked |
//!
//! The challenge take, the credential lookup (step 6, by id within the typed identity) and the
//! counter's compare-and-set (step 24) are the service's, and count as checked.

use serde::Deserialize;
use subtle::ConstantTimeEq as _;

use super::auth_data::{self, AuthData};
use super::client_data::{self, ClientData};
use super::limits::{
    self, MAX_AUTH_DATA, MAX_BODY, MAX_CLIENT_DATA, MAX_SIGNATURE, MAX_USER_HANDLE, MIN_AUTH_DATA,
    MIN_SIGNATURE,
};
use super::registration::credential_ids;
use super::{
    AssertionOutcome, CheckError, CoseKey, CredentialRecord, RelyingParty, ShapeError, check_common,
};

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
    #[serde(rename = "authenticatorData")]
    authenticator_data: String,
    signature: String,
    #[serde(rename = "userHandle", default)]
    user_handle: Option<String>,
}

/// An assertion that passed phase 1. Only [`ParsedAssertion::parse`] makes one.
#[derive(Debug, Clone)]
pub struct ParsedAssertion {
    credential_id: Vec<u8>,
    client_data_json: Vec<u8>,
    client: ClientData,
    auth_data_bytes: Vec<u8>,
    auth_data: AuthData,
    signature: Vec<u8>,
    user_handle: Option<Vec<u8>>,
}

fn bounded(field: &'static str, s: &str, min: usize, max: usize) -> Result<Vec<u8>, ShapeError> {
    let b = limits::b64(field, s, max)?;
    if b.len() < min {
        return Err(ShapeError::TooLarge(field));
    }
    Ok(b)
}

impl ParsedAssertion {
    /// Phase 1: decodes the whole assertion within the bounds of §3b. Pure: no store, no key,
    /// no clock, no crypto.
    pub fn parse(body: &[u8]) -> Result<Self, ShapeError> {
        if body.len() > MAX_BODY {
            return Err(ShapeError::TooLarge("body"));
        }
        let j: Json = serde_json::from_slice(body).map_err(|_| ShapeError::Json)?;
        if j.ty != "public-key" {
            return Err(ShapeError::Structure("type is not public-key"));
        }
        let credential_id = credential_ids(&j.id, &j.raw_id)?;
        let user_handle = j
            .response
            .user_handle
            .as_deref()
            .map(|u| limits::b64("userHandle", u, MAX_USER_HANDLE))
            .transpose()?;
        let client_data_json = limits::b64(
            "clientDataJSON",
            &j.response.client_data_json,
            MAX_CLIENT_DATA,
        )?;
        let client = client_data::parse(&client_data_json)?;
        let auth_data_bytes = bounded(
            "authenticatorData",
            &j.response.authenticator_data,
            MIN_AUTH_DATA,
            MAX_AUTH_DATA,
        )?;
        let auth_data = auth_data::parse_assertion(&auth_data_bytes)?;
        let signature = bounded(
            "signature",
            &j.response.signature,
            MIN_SIGNATURE,
            MAX_SIGNATURE,
        )?;
        Ok(Self {
            credential_id,
            client_data_json,
            client,
            auth_data_bytes,
            auth_data,
            signature,
            user_handle,
        })
    }

    /// The credential id.
    pub fn credential_id(&self) -> &[u8] {
        &self.credential_id
    }

    /// The challenge the client data names.
    pub fn challenge(&self) -> &[u8; 32] {
        &self.client.challenge
    }

    /// The decoded `clientDataJSON`, as received.
    pub fn client_data_json(&self) -> &[u8] {
        &self.client_data_json
    }

    /// The authenticator data re-encoded from its parsed parts.
    pub fn authenticator_data(&self) -> Vec<u8> {
        self.auth_data.encode()
    }

    /// The decoded signature.
    pub fn signature(&self) -> &[u8] {
        &self.signature
    }

    /// The decoded user handle, if any.
    pub fn user_handle(&self) -> Option<&[u8]> {
        self.user_handle.as_deref()
    }
}

impl RelyingParty {
    /// Phase 2, §7.2's checked rows, for `cred` of the identity whose handle is `user_handle`.
    pub fn check_assertion(
        &self,
        challenge: &[u8; 32],
        p: &ParsedAssertion,
        cred: &CredentialRecord,
        user_handle: &[u8],
    ) -> Result<AssertionOutcome, CheckError> {
        if !bool::from(p.credential_id.as_slice().ct_eq(&cred.credential_id)) {
            return Err(CheckError::CredentialMismatch);
        }
        let Some(given) = &p.user_handle else {
            return Err(CheckError::UserHandleMissing);
        };
        if !bool::from(given.as_slice().ct_eq(user_handle)) {
            return Err(CheckError::UserHandleMismatch);
        }
        check_common(self, "webauthn.get", challenge, &p.client, &p.auth_data)?;
        let mut message = p.auth_data_bytes.clone();
        message.extend_from_slice(&sigillr_pki::crypto::sha256(&p.client_data_json));
        let verified = match &cred.key {
            CoseKey::Es256 { point } => {
                sigillr_pki::crypto::verify_es256_der(point, &message, &p.signature)
            }
            CoseKey::Ed25519 { key } => {
                sigillr_pki::crypto::verify_ed25519(key, &message, &p.signature)
            }
        };
        if verified.is_err() {
            return Err(CheckError::BadSignature);
        }
        let new = p.auth_data.sign_count;
        if (new != 0 || cred.sign_count != 0) && new <= cred.sign_count {
            return Err(CheckError::CounterNotIncreased);
        }
        Ok(AssertionOutcome {
            new_sign_count: new,
        })
    }
}
