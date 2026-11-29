//! The WebAuthn relying-party checks for passkeys (FTR-010), written in-house on the crypto
//! facade (`sigillr_pki::crypto`) and ciborium: attestation `none` only, ES256 and EdDSA only,
//! user verification required. Pure: no I/O, no store, no clock.
//!
//! The checks follow "Web Authentication: An API for accessing Public Key Credentials – Level 3",
//! W3C Recommendation, 25 August 2026 (<https://www.w3.org/TR/2026/REC-webauthn-3-20260825/>);
//! step numbers are the top-level steps of its §7.1 and §7.2.
//!
//! Two phases, kept apart by the types:
//! - **Phase 1, shape.** [`ParsedRegistration::parse`] and [`ParsedAssertion::parse`] decode the
//!   whole answer within the bounds of [`limits`], with no store, no key and no crypto. A
//!   refusal here is a [`ShapeError`]: the answer could never have been accepted, and the proof
//!   path does not count it.
//! - **Phase 2, checks.** [`RelyingParty::check_registration`] and
//!   [`RelyingParty::check_assertion`] take only a `Parsed*` value, which only `parse` makes. A
//!   refusal here is a [`CheckError`], and the proof path counts it.

mod assertion;
mod auth_data;
pub mod cbor_strict;
mod client_data;
mod cose;
pub mod limits;
mod registration;
#[cfg(test)]
mod soft_tests;
#[cfg(test)]
pub(crate) mod test_support;
#[cfg(test)]
mod vectors;

pub use assertion::ParsedAssertion;
pub use cose::CoseKey;
pub use registration::ParsedRegistration;

/// A relying party: the RP ID and the one expected origin, compared exactly.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelyingParty {
    rp_id: String,
    origin: String,
    require_uv: bool,
}

impl RelyingParty {
    /// Production: user verification is required, and there is no way to turn it off outside
    /// this module.
    pub fn new(rp_id: impl Into<String>, origin: impl Into<String>) -> Self {
        Self {
            rp_id: rp_id.into(),
            origin: origin.into(),
            require_uv: true,
        }
    }

    /// For the recorded vectors only, whose flags lack UV.
    #[cfg(test)]
    pub(crate) fn without_uv(rp_id: &str, origin: &str) -> Self {
        Self {
            rp_id: rp_id.to_owned(),
            origin: origin.to_owned(),
            require_uv: false,
        }
    }

    /// The RP ID.
    pub fn rp_id(&self) -> &str {
        &self.rp_id
    }

    /// The expected origin.
    pub fn origin(&self) -> &str {
        &self.origin
    }
}

/// The seam the proof path calls; [`RelyingParty`] implements it, and tests wrap it in a spy.
pub trait AssertionChecker: Send + Sync {
    /// §7.2's checks for `cred` of the identity whose handle is `user_handle`.
    fn check_assertion(
        &self,
        challenge: &[u8; 32],
        p: &ParsedAssertion,
        cred: &CredentialRecord,
        user_handle: &[u8],
    ) -> Result<AssertionOutcome, CheckError>;
}

impl AssertionChecker for RelyingParty {
    fn check_assertion(
        &self,
        challenge: &[u8; 32],
        p: &ParsedAssertion,
        cred: &CredentialRecord,
        user_handle: &[u8],
    ) -> Result<AssertionOutcome, CheckError> {
        RelyingParty::check_assertion(self, challenge, p, cred, user_handle)
    }
}

/// A credential that passed registration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewCredential {
    /// The credential id.
    pub credential_id: Vec<u8>,
    /// Its public key.
    pub key: CoseKey,
    /// The signature counter at registration.
    pub sign_count: u32,
}

/// A stored credential, as the assertion check needs it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CredentialRecord {
    /// The credential id.
    pub credential_id: Vec<u8>,
    /// Its public key.
    pub key: CoseKey,
    /// The last accepted signature counter.
    pub sign_count: u32,
}

/// What a passing assertion changes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AssertionOutcome {
    /// The counter to store (compare-and-set against the old one).
    pub new_sign_count: u32,
}

/// A phase-1 refusal: the answer is not of the expected shape (never counted).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ShapeError {
    /// A bound of §3b is exceeded.
    #[error("{0} is too large")]
    TooLarge(&'static str),
    /// Not JSON of the expected members.
    #[error("not JSON of the expected members")]
    Json,
    /// Not canonical unpadded base64url.
    #[error("{0} is not base64url")]
    Base64(&'static str),
    /// `clientDataJSON` is not UTF-8.
    #[error("clientDataJSON is not UTF-8")]
    Utf8,
    /// Not strict, well-formed CBOR.
    #[error("CBOR refused: {0}")]
    Cbor(&'static str),
    /// Well-formed, but not the structure expected.
    #[error("unexpected structure: {0}")]
    Structure(&'static str),
}

/// A phase-2 refusal (counted on the proof path).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum CheckError {
    /// `C.type` is not the ceremony's.
    #[error("wrong client data type")]
    WrongType,
    /// `C.challenge` is not the issued challenge.
    #[error("wrong challenge")]
    WrongChallenge,
    /// `C.origin` is not the expected origin.
    #[error("wrong origin")]
    WrongOrigin,
    /// `crossOrigin` is true, or `topOrigin` is present.
    #[error("cross-origin ceremony")]
    CrossOrigin,
    /// `rpIdHash` is not SHA-256 of the RP ID.
    #[error("wrong RP ID")]
    WrongRpId,
    /// UP is clear.
    #[error("user not present")]
    UserNotPresent,
    /// UV is clear.
    #[error("user not verified")]
    UserNotVerified,
    /// BS is set without BE.
    #[error("backup state without backup eligibility")]
    BackupStateWithoutEligibility,
    /// Not ES256 on P-256 or EdDSA on Ed25519, or a P-256 point off the curve.
    #[error("unsupported algorithm or key")]
    UnsupportedAlgorithm,
    /// The format is not `none`, or the statement is not empty.
    #[error("attestation is not none")]
    AttestationNotNone,
    /// The assertion names another credential.
    #[error("credential mismatch")]
    CredentialMismatch,
    /// No `userHandle`.
    #[error("user handle missing")]
    UserHandleMissing,
    /// `userHandle` is not the identity's.
    #[error("user handle mismatch")]
    UserHandleMismatch,
    /// The signature does not verify.
    #[error("bad signature")]
    BadSignature,
    /// The counter did not increase.
    #[error("signature counter did not increase")]
    CounterNotIncreased,
}

/// Authenticator-data flag bits (§6.1).
pub(crate) mod flags {
    /// User present.
    pub const UP: u8 = 0x01;
    /// User verified.
    pub const UV: u8 = 0x04;
    /// Backup eligible.
    pub const BE: u8 = 0x08;
    /// Backup state.
    pub const BS: u8 = 0x10;
    /// Attested credential data included.
    pub const AT: u8 = 0x40;
    /// Extension data included.
    pub const ED: u8 = 0x80;
}

/// The checks shared by both ceremonies, in the order of §7.1 steps 7–17 and §7.2 steps 10–18.
pub(crate) fn check_common(
    rp: &RelyingParty,
    expected_type: &str,
    challenge: &[u8; 32],
    client: &client_data::ClientData,
    auth: &auth_data::AuthData,
) -> Result<(), CheckError> {
    use subtle::ConstantTimeEq as _;
    if client.ty != expected_type {
        return Err(CheckError::WrongType);
    }
    if !bool::from(client.challenge.ct_eq(challenge)) {
        return Err(CheckError::WrongChallenge);
    }
    if client.origin != rp.origin {
        return Err(CheckError::WrongOrigin);
    }
    if client.cross_origin == Some(true) || client.top_origin_present {
        return Err(CheckError::CrossOrigin);
    }
    let want = sigillr_pki::crypto::sha256(rp.rp_id.as_bytes());
    if !bool::from(auth.rp_id_hash.ct_eq(&want)) {
        return Err(CheckError::WrongRpId);
    }
    if auth.flags & flags::UP == 0 {
        return Err(CheckError::UserNotPresent);
    }
    if rp.require_uv && auth.flags & flags::UV == 0 {
        return Err(CheckError::UserNotVerified);
    }
    if auth.flags & flags::BS != 0 && auth.flags & flags::BE == 0 {
        return Err(CheckError::BackupStateWithoutEligibility);
    }
    Ok(())
}
