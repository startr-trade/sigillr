//! Passkeys as a recovery factor (FTR-010): enrolment by a logged-in person who already has an
//! authenticator app, the list and removal on `/me/passkeys`, and the recovery page's challenge.
//! The assertion itself is checked by [`SecondFactor::verify_passkey`], the one proof path,
//! under the shared lockout.
//!
//! Everything lives in the private store; nothing reaches the registry. The public key is kept
//! only sealed (`SealPurpose::PasskeyKey`, context `user_id || 0x00 || credential_id`), so a
//! database writer cannot plant a key. No attestation, AAGUID, transports or label is kept.
//!
//! [`SecondFactor::verify_passkey`]: crate::second_factor::SecondFactor::verify_passkey

use std::sync::Mutex;

use async_trait::async_trait;
use data_encoding::BASE64URL_NOPAD;
use serde_json::json;
use sigillr_model::{Actor, AuditEvent, AuditSink, Clock, Subject, UserId};
use sigillr_pki::{SealError, SealPurpose, Sealed, Sealer, SealerKind};
use sigillr_private::{
    ChallengePurpose, ChallengeRow, PasskeyRow, PasskeySummary, PrivateError, PrivateStore,
    passkey_short_id,
};
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use crate::AccountDeps;
use crate::login::LoggedIn;
use crate::second_factor::CodeStore;
use crate::webauthn::{
    AssertionChecker, AssertionOutcome, CheckError, CoseKey, CredentialRecord, ParsedAssertion,
    ParsedRegistration, RelyingParty, ShapeError,
};

/// A passkey's row id, as `/me/passkeys/{id}/remove` names it.
pub use uuid::Uuid as PasskeyId;

/// Passkeys per identity.
pub const MAX_PASSKEYS: usize = 10;
/// How long a ceremony challenge can be answered.
pub const CHALLENGE_TTL: Duration = Duration::minutes(5);
/// The ceremonies' timeout in the options, milliseconds.
const TIMEOUT_MS: u64 = 300_000;

/// The relying party: the certificate host's name and origin, derived by the service from
/// `SIGILLR_CERT_ORIGIN` (else `SIGILLR_PUBLIC_ORIGIN`). No setting of its own.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PasskeyConfig {
    /// The RP ID: the certificate host's name.
    pub rp_id: String,
    /// The one expected origin, compared exactly.
    pub origin: String,
}

impl PasskeyConfig {
    /// The verifier for this relying party (user verification required).
    pub fn relying_party(&self) -> RelyingParty {
        RelyingParty::new(self.rp_id.clone(), self.origin.clone())
    }
}

impl AssertionChecker for PasskeyConfig {
    fn check_assertion(
        &self,
        challenge: &[u8; 32],
        p: &ParsedAssertion,
        cred: &CredentialRecord,
        user_handle: &[u8],
    ) -> Result<AssertionOutcome, CheckError> {
        self.relying_party()
            .check_assertion(challenge, p, cred, user_handle)
    }
}

/// The passkey tables, as the service sees them. [`PrivateStore`] implements it;
/// [`MemoryPasskeyStore`] is for unit tests.
#[async_trait]
pub trait PasskeyStore: Send + Sync {
    /// The identity's user handle.
    async fn handle(&self, user: &UserId) -> Result<Option<Vec<u8>>, PrivateError>;
    /// The identity's handle, storing `fresh` if it has none (insert-or-get).
    async fn ensure_handle(
        &self,
        user: &UserId,
        fresh: &[u8; 32],
        now: OffsetDateTime,
    ) -> Result<Vec<u8>, PrivateError>;
    /// Stores a challenge.
    async fn put_challenge(&self, c: &ChallengeRow) -> Result<(), PrivateError>;
    /// Deletes and returns the unexpired challenge of this hash, purpose and session: single use.
    async fn take_challenge(
        &self,
        sha: &[u8; 32],
        purpose: ChallengePurpose,
        session: &str,
        now: OffsetDateTime,
    ) -> Result<Option<Option<UserId>>, PrivateError>;
    /// How many passkeys the identity has.
    async fn count(&self, user: &UserId) -> Result<u32, PrivateError>;
    /// Whether any identity has this credential id.
    async fn credential_known(&self, credential_id: &[u8]) -> Result<bool, PrivateError>;
    /// The identity's credential ids (the options' `excludeCredentials`).
    async fn credential_ids(&self, user: &UserId) -> Result<Vec<Vec<u8>>, PrivateError>;
    /// Stores a passkey; `false` on a unique conflict.
    async fn insert(&self, row: &PasskeyRow) -> Result<bool, PrivateError>;
    /// The identity's passkey with this credential id.
    async fn by_credential(
        &self,
        user: &UserId,
        credential_id: &[u8],
    ) -> Result<Option<PasskeyRow>, PrivateError>;
    /// The identity's passkeys.
    async fn list(&self, user: &UserId) -> Result<Vec<PasskeySummary>, PrivateError>;
    /// Compare-and-set of the counter.
    async fn set_count(&self, id: Uuid, old: u32, new: u32) -> Result<bool, PrivateError>;
    /// Deletes the identity's passkey `id`.
    async fn remove(&self, user: &UserId, id: Uuid) -> Result<bool, PrivateError>;
}

#[async_trait]
impl PasskeyStore for PrivateStore {
    async fn handle(&self, user: &UserId) -> Result<Option<Vec<u8>>, PrivateError> {
        self.passkeys().handle(user).await
    }
    async fn ensure_handle(
        &self,
        user: &UserId,
        fresh: &[u8; 32],
        now: OffsetDateTime,
    ) -> Result<Vec<u8>, PrivateError> {
        self.passkeys().ensure_handle(user, fresh, now).await
    }
    async fn put_challenge(&self, c: &ChallengeRow) -> Result<(), PrivateError> {
        self.passkeys().put_challenge(c).await
    }
    async fn take_challenge(
        &self,
        sha: &[u8; 32],
        purpose: ChallengePurpose,
        session: &str,
        now: OffsetDateTime,
    ) -> Result<Option<Option<UserId>>, PrivateError> {
        self.passkeys()
            .take_challenge(sha, purpose, session, now)
            .await
    }
    async fn count(&self, user: &UserId) -> Result<u32, PrivateError> {
        self.passkeys().count(user).await
    }
    async fn credential_known(&self, credential_id: &[u8]) -> Result<bool, PrivateError> {
        self.passkeys().credential_known(credential_id).await
    }
    async fn credential_ids(&self, user: &UserId) -> Result<Vec<Vec<u8>>, PrivateError> {
        self.passkeys().credential_ids(user).await
    }
    async fn insert(&self, row: &PasskeyRow) -> Result<bool, PrivateError> {
        self.passkeys().insert(row).await
    }
    async fn by_credential(
        &self,
        user: &UserId,
        credential_id: &[u8],
    ) -> Result<Option<PasskeyRow>, PrivateError> {
        self.passkeys().by_credential(user, credential_id).await
    }
    async fn list(&self, user: &UserId) -> Result<Vec<PasskeySummary>, PrivateError> {
        self.passkeys().list(user).await
    }
    async fn set_count(&self, id: Uuid, old: u32, new: u32) -> Result<bool, PrivateError> {
        self.passkeys().set_count(id, old, new).await
    }
    async fn remove(&self, user: &UserId, id: Uuid) -> Result<bool, PrivateError> {
        self.passkeys().remove(user, id).await
    }
}

/// In-memory [`PasskeyStore`] for unit tests. It does not model the TOTP foreign key; the
/// service checks TOTP first.
#[derive(Debug, Default)]
pub struct MemoryPasskeyStore {
    inner: Mutex<MemoryPasskeys>,
}

#[derive(Debug, Default)]
struct MemoryPasskeys {
    handles: Vec<(UserId, Vec<u8>)>,
    challenges: Vec<ChallengeRow>,
    rows: Vec<PasskeyRow>,
}

impl MemoryPasskeyStore {
    fn with<T>(&self, f: impl FnOnce(&mut MemoryPasskeys) -> T) -> T {
        f(&mut self.inner.lock().expect("the memory store's lock"))
    }

    /// How many challenges are stored (tests).
    pub fn challenges(&self) -> usize {
        self.with(|m| m.challenges.len())
    }
}

#[async_trait]
impl PasskeyStore for MemoryPasskeyStore {
    async fn handle(&self, user: &UserId) -> Result<Option<Vec<u8>>, PrivateError> {
        Ok(self.with(|m| {
            m.handles
                .iter()
                .find(|(u, _)| u == user)
                .map(|(_, h)| h.clone())
        }))
    }
    async fn ensure_handle(
        &self,
        user: &UserId,
        fresh: &[u8; 32],
        _now: OffsetDateTime,
    ) -> Result<Vec<u8>, PrivateError> {
        Ok(self.with(|m| {
            if let Some((_, h)) = m.handles.iter().find(|(u, _)| u == user) {
                return h.clone();
            }
            m.handles.push((user.clone(), fresh.to_vec()));
            fresh.to_vec()
        }))
    }
    async fn put_challenge(&self, c: &ChallengeRow) -> Result<(), PrivateError> {
        self.with(|m| m.challenges.push(c.clone()));
        Ok(())
    }
    async fn take_challenge(
        &self,
        sha: &[u8; 32],
        purpose: ChallengePurpose,
        session: &str,
        now: OffsetDateTime,
    ) -> Result<Option<Option<UserId>>, PrivateError> {
        Ok(self.with(|m| {
            let i = m.challenges.iter().position(|c| {
                &c.challenge_sha256 == sha
                    && c.purpose == purpose
                    && c.session == session
                    && c.expires_at > now
            })?;
            Some(m.challenges.remove(i).user_id)
        }))
    }
    async fn count(&self, user: &UserId) -> Result<u32, PrivateError> {
        Ok(self.with(|m| m.rows.iter().filter(|r| &r.user_id == user).count() as u32))
    }
    async fn credential_known(&self, credential_id: &[u8]) -> Result<bool, PrivateError> {
        Ok(self.with(|m| m.rows.iter().any(|r| r.credential_id == credential_id)))
    }
    async fn credential_ids(&self, user: &UserId) -> Result<Vec<Vec<u8>>, PrivateError> {
        Ok(self.with(|m| {
            m.rows
                .iter()
                .filter(|r| &r.user_id == user)
                .map(|r| r.credential_id.clone())
                .collect()
        }))
    }
    async fn insert(&self, row: &PasskeyRow) -> Result<bool, PrivateError> {
        Ok(self.with(|m| {
            if m.rows
                .iter()
                .any(|r| r.id == row.id || r.credential_id == row.credential_id)
            {
                return false;
            }
            m.rows.push(row.clone());
            true
        }))
    }
    async fn by_credential(
        &self,
        user: &UserId,
        credential_id: &[u8],
    ) -> Result<Option<PasskeyRow>, PrivateError> {
        Ok(self.with(|m| {
            m.rows
                .iter()
                .find(|r| &r.user_id == user && r.credential_id == credential_id)
                .cloned()
        }))
    }
    async fn list(&self, user: &UserId) -> Result<Vec<PasskeySummary>, PrivateError> {
        Ok(self.with(|m| {
            m.rows
                .iter()
                .filter(|r| &r.user_id == user)
                .map(|r| PasskeySummary {
                    id: r.id,
                    created_at: r.created_at,
                    short_id: passkey_short_id(&r.credential_id),
                })
                .collect()
        }))
    }
    async fn set_count(&self, id: Uuid, old: u32, new: u32) -> Result<bool, PrivateError> {
        Ok(self.with(|m| {
            match m
                .rows
                .iter_mut()
                .find(|r| r.id == id && r.sign_count == old)
            {
                Some(r) => {
                    r.sign_count = new;
                    true
                }
                None => false,
            }
        }))
    }
    async fn remove(&self, user: &UserId, id: Uuid) -> Result<bool, PrivateError> {
        Ok(self.with(|m| {
            let before = m.rows.len();
            m.rows.retain(|r| !(r.id == id && &r.user_id == user));
            m.rows.len() != before
        }))
    }
}

/// `PublicKeyCredentialCreationOptionsJSON`, for the page's `data-passkey-options`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CreationOptions {
    /// The JSON.
    pub json: String,
}

/// `PublicKeyCredentialRequestOptionsJSON`, for the recovery page.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestOptions {
    /// The JSON.
    pub json: String,
}

/// Why a passkey operation was refused. Registration refusals are never counted.
#[derive(Debug, thiserror::Error)]
pub enum PasskeyError {
    /// No authenticator app is set up: a passkey is added only beside one.
    #[error("set up an authenticator app first")]
    TotpRequired,
    /// The identity already has [`MAX_PASSKEYS`].
    #[error("too many passkeys")]
    TooMany,
    /// The credential is already registered.
    #[error("this passkey is already registered")]
    Duplicate,
    /// No such passkey of this identity.
    #[error("no such passkey")]
    NotFound,
    /// The answer is not of the expected shape (the challenge is kept).
    #[error("the passkey answer could not be read: {0}")]
    Shape(ShapeError),
    /// A check refused the answer.
    #[error("the passkey was not accepted: {0}")]
    Check(CheckError),
    /// No such challenge for this session (missing, expired or used).
    #[error("the passkey request expired; try again")]
    ChallengeUnknown,
    /// The sealer is not a KMS.
    #[error("passkeys are not available on this instance")]
    KmsRequired,
    /// The KMS refused or could not be reached.
    #[error("the key service failed: {0}")]
    Kms(#[from] SealError),
    /// The private store failed.
    #[error("the private store failed: {0}")]
    Store(#[from] PrivateError),
}

/// The sealing context of a passkey's public key.
pub(crate) fn seal_context(user: &UserId, credential_id: &[u8]) -> Vec<u8> {
    let mut c = user.as_str().as_bytes().to_vec();
    c.push(0);
    c.extend_from_slice(credential_id);
    c
}

/// Opens a stored passkey's public key.
pub(crate) async fn open_key(
    sealer: &dyn Sealer,
    row: &PasskeyRow,
) -> Result<CoseKey, crate::second_factor::FactorError> {
    let scheme = row
        .public_key_scheme
        .split_once(':')
        .map_or(row.public_key_scheme.as_str(), |(s, _)| s);
    let sealed = Sealed {
        scheme: scheme.to_owned(),
        bytes: row.public_key_ct.clone(),
    };
    let plain = sealer
        .open(
            SealPurpose::PasskeyKey,
            &seal_context(&row.user_id, &row.credential_id),
            &sealed,
        )
        .await?;
    CoseKey::from_stored(&plain).ok_or_else(|| {
        crate::second_factor::FactorError::Store(PrivateError::Corrupt(
            "a passkey's stored key".into(),
        ))
    })
}

fn b64(b: &[u8]) -> String {
    BASE64URL_NOPAD.encode(b)
}

/// The passkey operations. The `&AccountDeps` entry points build one with
/// [`PasskeyService::of`]; unit tests build one over in-memory stores.
pub struct PasskeyService<'a> {
    /// The passkey tables.
    pub store: &'a dyn PasskeyStore,
    /// The second factor's tables (whether TOTP is live).
    pub codes: &'a dyn CodeStore,
    /// The sealer (the TOTP sealer; a KMS is required).
    pub sealer: &'a dyn Sealer,
    /// The relying party.
    pub cfg: &'a PasskeyConfig,
    /// The sealer's key reference, stored after the scheme (as for TOTP).
    pub key_ref: &'a str,
    /// The clock.
    pub clock: &'a dyn Clock,
    /// Where `passkey.enrolled` and `passkey.removed` go.
    pub audit: &'a dyn AuditSink,
}

impl<'a> PasskeyService<'a> {
    /// The service over `d`.
    pub fn of(d: &'a AccountDeps) -> Self {
        PasskeyService {
            store: &d.private,
            codes: &d.private,
            sealer: d.sealer.as_ref(),
            cfg: &d.cfg.passkey,
            key_ref: &d.cfg.second_factor.key_ref,
            clock: d.clock.as_ref(),
            audit: d.audit.as_ref(),
        }
    }

    fn event(&self, kind: &'static str, user: &UserId, now: OffsetDateTime) {
        self.audit.emit(AuditEvent {
            kind,
            at: now,
            actor: Actor::User(user.clone()),
            subjects: vec![Subject::User(user.clone())],
            correlation_id: None,
        });
    }

    async fn totp_live(&self, user: &UserId) -> Result<(), PasskeyError> {
        if self.codes.summary(user).await?.enrolled_at.is_none() {
            return Err(PasskeyError::TotpRequired);
        }
        Ok(())
    }

    async fn new_challenge(
        &self,
        purpose: ChallengePurpose,
        session: &str,
        user: Option<&UserId>,
    ) -> Result<[u8; 32], PasskeyError> {
        let challenge = sigillr_pki::crypto::random_bytes::<32>();
        self.store
            .put_challenge(&ChallengeRow {
                challenge_sha256: sigillr_pki::crypto::sha256(&challenge),
                purpose,
                session: session.to_owned(),
                user_id: user.cloned(),
                expires_at: self.clock.now() + CHALLENGE_TTL,
            })
            .await?;
        Ok(challenge)
    }

    /// The creation options for `user`, with a fresh `register` challenge bound to `session`.
    /// Refuses `TotpRequired` first.
    pub async fn begin_registration(
        &self,
        user: &UserId,
        session: &str,
    ) -> Result<CreationOptions, PasskeyError> {
        self.totp_live(user).await?;
        let now = self.clock.now();
        let handle = self
            .store
            .ensure_handle(user, &sigillr_pki::crypto::random_bytes::<32>(), now)
            .await?;
        let challenge = self
            .new_challenge(ChallengePurpose::Register, session, Some(user))
            .await?;
        let exclude: Vec<_> = self
            .store
            .credential_ids(user)
            .await?
            .iter()
            .map(|id| json!({"type": "public-key", "id": b64(id)}))
            .collect();
        let json = json!({
            "rp": {"id": self.cfg.rp_id, "name": "Sigillr"},
            "user": {"id": b64(&handle), "name": user.as_str(), "displayName": user.as_str()},
            "challenge": b64(&challenge),
            "pubKeyCredParams": [
                {"type": "public-key", "alg": -8},
                {"type": "public-key", "alg": -7},
            ],
            "timeout": TIMEOUT_MS,
            "excludeCredentials": exclude,
            "authenticatorSelection": {
                "residentKey": "required",
                "requireResidentKey": true,
                "userVerification": "required",
            },
            "hints": [],
            "attestation": "none",
        });
        Ok(CreationOptions {
            json: json.to_string(),
        })
    }

    /// Verifies and stores a registration (§4's ten steps). A shape refusal keeps the challenge;
    /// from the challenge take on, the challenge is consumed.
    pub async fn finish_registration(
        &self,
        user: &UserId,
        session: &str,
        resp_json: &str,
    ) -> Result<Uuid, PasskeyError> {
        self.totp_live(user).await?;
        if self.sealer.kind() != SealerKind::Kms {
            return Err(PasskeyError::KmsRequired);
        }
        if self.store.count(user).await? as usize >= MAX_PASSKEYS {
            return Err(PasskeyError::TooMany);
        }
        let parsed = ParsedRegistration::parse(resp_json.as_bytes()).map_err(|e| {
            tracing::info!(
                kind = "passkey",
                result = "shape",
                "passkey registration refused"
            );
            PasskeyError::Shape(e)
        })?;
        let now = self.clock.now();
        let sha = sigillr_pki::crypto::sha256(parsed.challenge());
        match self
            .store
            .take_challenge(&sha, ChallengePurpose::Register, session, now)
            .await?
        {
            Some(Some(owner)) if &owner == user => {}
            _ => return Err(PasskeyError::ChallengeUnknown),
        }
        let cred = self
            .cfg
            .relying_party()
            .check_registration(parsed.challenge(), &parsed)
            .map_err(|e| {
                tracing::info!(
                    kind = "passkey",
                    result = "checked",
                    "passkey registration refused"
                );
                PasskeyError::Check(e)
            })?;
        if self.store.credential_known(&cred.credential_id).await? {
            return Err(PasskeyError::Duplicate);
        }
        let sealed = self
            .sealer
            .seal(
                SealPurpose::PasskeyKey,
                &seal_context(user, &cred.credential_id),
                &cred.key.to_stored(),
            )
            .await?;
        let id = Uuid::new_v4();
        let row = PasskeyRow {
            id,
            user_id: user.clone(),
            credential_id: cred.credential_id,
            public_key_ct: sealed.bytes,
            public_key_scheme: format!("{}:{}", sealed.scheme, self.key_ref),
            sign_count: cred.sign_count,
            created_at: now,
        };
        if !self.store.insert(&row).await? {
            return Err(PasskeyError::Duplicate);
        }
        tracing::info!(kind = "passkey", result = "ok", "passkey enrolled");
        self.event("passkey.enrolled", user, now);
        Ok(id)
    }

    /// The identity's passkeys.
    pub async fn list(&self, user: &UserId) -> Result<Vec<PasskeySummary>, PasskeyError> {
        Ok(self.store.list(user).await?)
    }

    /// Removes the identity's passkey `id` (another identity's id is `NotFound`).
    pub async fn remove(&self, user: &UserId, id: Uuid) -> Result<(), PasskeyError> {
        if !self.store.remove(user, id).await? {
            return Err(PasskeyError::NotFound);
        }
        self.event("passkey.removed", user, self.clock.now());
        Ok(())
    }

    /// The recovery page's request options: a `recover` challenge bound to `session`, no user
    /// yet, and no credential ids (discoverable credentials).
    pub async fn begin_recovery(&self, session: &str) -> Result<RequestOptions, PasskeyError> {
        let challenge = self
            .new_challenge(ChallengePurpose::Recover, session, None)
            .await?;
        let json = json!({
            "challenge": b64(&challenge),
            "rpId": self.cfg.rp_id,
            "allowCredentials": [],
            "userVerification": "required",
            "timeout": TIMEOUT_MS,
            "hints": [],
        });
        Ok(RequestOptions {
            json: json.to_string(),
        })
    }
}

/// The creation options for the logged-in person; see [`PasskeyService::begin_registration`].
pub async fn begin_registration(
    d: &AccountDeps,
    who: &LoggedIn,
    session: &str,
) -> Result<CreationOptions, PasskeyError> {
    PasskeyService::of(d)
        .begin_registration(&who.user_id, session)
        .await
}

/// Verifies and stores a registration; see [`PasskeyService::finish_registration`].
pub async fn finish_registration(
    d: &AccountDeps,
    who: &LoggedIn,
    session: &str,
    resp_json: &str,
) -> Result<Uuid, PasskeyError> {
    PasskeyService::of(d)
        .finish_registration(&who.user_id, session, resp_json)
        .await
}

/// The logged-in person's passkeys.
pub async fn list(d: &AccountDeps, who: &LoggedIn) -> Result<Vec<PasskeySummary>, PasskeyError> {
    PasskeyService::of(d).list(&who.user_id).await
}

/// Removes one of the logged-in person's passkeys.
pub async fn remove(d: &AccountDeps, who: &LoggedIn, id: Uuid) -> Result<(), PasskeyError> {
    PasskeyService::of(d).remove(&who.user_id, id).await
}

/// The recovery page's challenge, bound to the presented certificate's session.
pub async fn begin_recovery(
    d: &AccountDeps,
    session: &str,
) -> Result<RequestOptions, PasskeyError> {
    PasskeyService::of(d).begin_recovery(session).await
}

/// The memory rig the passkey, proof-path and policy tests share: stores wrapped in spies that
/// count the calls the shape/checked boundary is about.
#[cfg(test)]
pub(crate) mod rig {
    #![allow(clippy::unwrap_used)]

    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    use async_trait::async_trait;
    use sigillr_model::{Clock as _, FixedClock, MemoryAuditSink, UserId};
    use sigillr_pki::{LocalSealer, SealError, SealPurpose, Sealed, Sealer, SealerKind};
    use sigillr_private::{
        AttemptState, ChallengePurpose, ChallengeRow, PasskeyRow, PasskeySummary, PrivateError,
    };
    use sigillr_testkit::webauthn::SoftAuthenticator;
    use time::{Duration, OffsetDateTime};
    use tokio::sync::Semaphore;
    use uuid::Uuid;
    use zeroize::Zeroizing;

    use super::{MemoryPasskeyStore, PasskeyConfig, PasskeyService, PasskeyStore};
    use crate::factor_policy::{FactorInput, SecondFactorProof, prove_with};
    use crate::second_factor::{
        AttemptPolicy, AttemptScope, AttemptStore, FactorError, MemoryAttemptStore,
        MemoryCodeStore, RecoveryHashParams, SecondFactor, SecondFactorConfig,
    };
    use crate::webauthn::{
        AssertionChecker, AssertionOutcome, CheckError, CredentialRecord, ParsedAssertion,
    };

    pub(crate) const RP: &str = "example.org";
    pub(crate) const ORIGIN: &str = "https://example.org";
    pub(crate) const SESSION: &str = "session-a";
    const SEAL_KEY: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";

    /// A local sealer that reports itself as a KMS.
    pub(crate) struct TestKms(pub(crate) LocalSealer);

    #[async_trait]
    impl Sealer for TestKms {
        fn kind(&self) -> SealerKind {
            SealerKind::Kms
        }
        async fn seal(&self, p: SealPurpose, c: &[u8], t: &[u8]) -> Result<Sealed, SealError> {
            self.0.seal(p, c, t).await
        }
        async fn open(
            &self,
            p: SealPurpose,
            c: &[u8],
            s: &Sealed,
        ) -> Result<Zeroizing<Vec<u8>>, SealError> {
            self.0.open(p, c, s).await
        }
    }

    /// Counts `take_challenge`, `by_credential` and `handle`; can lose the counter's race.
    #[derive(Default)]
    pub(crate) struct SpyStore {
        pub(crate) inner: MemoryPasskeyStore,
        pub(crate) takes: AtomicUsize,
        pub(crate) lookups: AtomicUsize,
        pub(crate) handles: AtomicUsize,
        pub(crate) lose_cas: AtomicBool,
    }

    impl SpyStore {
        pub(crate) fn calls(&self) -> usize {
            self.takes.load(Ordering::SeqCst)
                + self.lookups.load(Ordering::SeqCst)
                + self.handles.load(Ordering::SeqCst)
        }
    }

    #[async_trait]
    impl PasskeyStore for SpyStore {
        async fn handle(&self, user: &UserId) -> Result<Option<Vec<u8>>, PrivateError> {
            self.handles.fetch_add(1, Ordering::SeqCst);
            self.inner.handle(user).await
        }
        async fn ensure_handle(
            &self,
            user: &UserId,
            fresh: &[u8; 32],
            now: OffsetDateTime,
        ) -> Result<Vec<u8>, PrivateError> {
            self.inner.ensure_handle(user, fresh, now).await
        }
        async fn put_challenge(&self, c: &ChallengeRow) -> Result<(), PrivateError> {
            self.inner.put_challenge(c).await
        }
        async fn take_challenge(
            &self,
            sha: &[u8; 32],
            purpose: ChallengePurpose,
            session: &str,
            now: OffsetDateTime,
        ) -> Result<Option<Option<UserId>>, PrivateError> {
            self.takes.fetch_add(1, Ordering::SeqCst);
            self.inner.take_challenge(sha, purpose, session, now).await
        }
        async fn count(&self, user: &UserId) -> Result<u32, PrivateError> {
            self.inner.count(user).await
        }
        async fn credential_known(&self, id: &[u8]) -> Result<bool, PrivateError> {
            self.inner.credential_known(id).await
        }
        async fn credential_ids(&self, user: &UserId) -> Result<Vec<Vec<u8>>, PrivateError> {
            self.inner.credential_ids(user).await
        }
        async fn insert(&self, row: &PasskeyRow) -> Result<bool, PrivateError> {
            self.inner.insert(row).await
        }
        async fn by_credential(
            &self,
            user: &UserId,
            id: &[u8],
        ) -> Result<Option<PasskeyRow>, PrivateError> {
            self.lookups.fetch_add(1, Ordering::SeqCst);
            self.inner.by_credential(user, id).await
        }
        async fn list(&self, user: &UserId) -> Result<Vec<PasskeySummary>, PrivateError> {
            self.inner.list(user).await
        }
        async fn set_count(&self, id: Uuid, old: u32, new: u32) -> Result<bool, PrivateError> {
            if self.lose_cas.load(Ordering::SeqCst) {
                return Ok(false);
            }
            self.inner.set_count(id, old, new).await
        }
        async fn remove(&self, user: &UserId, id: Uuid) -> Result<bool, PrivateError> {
            self.inner.remove(user, id).await
        }
    }

    /// Counts `check_assertion` calls.
    pub(crate) struct SpyChecker {
        pub(crate) inner: PasskeyConfig,
        pub(crate) calls: AtomicUsize,
    }

    impl AssertionChecker for SpyChecker {
        fn check_assertion(
            &self,
            challenge: &[u8; 32],
            p: &ParsedAssertion,
            cred: &CredentialRecord,
            user_handle: &[u8],
        ) -> Result<AssertionOutcome, CheckError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            self.inner.check_assertion(challenge, p, cred, user_handle)
        }
    }

    /// Counts `record_failure` calls.
    #[derive(Default)]
    pub(crate) struct SpyAttempts {
        pub(crate) inner: MemoryAttemptStore,
        pub(crate) failures: AtomicUsize,
    }

    #[async_trait]
    impl AttemptStore for SpyAttempts {
        async fn locked_until(
            &self,
            subject: &str,
            now: OffsetDateTime,
        ) -> Result<Option<OffsetDateTime>, PrivateError> {
            self.inner.locked_until(subject, now).await
        }
        async fn record_failure(
            &self,
            subject: &str,
            user: &UserId,
            policy: AttemptPolicy,
            now: OffsetDateTime,
        ) -> Result<AttemptState, PrivateError> {
            self.failures.fetch_add(1, Ordering::SeqCst);
            self.inner.record_failure(subject, user, policy, now).await
        }
        async fn clear(&self, subject: &str) -> Result<(), PrivateError> {
            self.inner.clear(subject).await
        }
    }

    pub(crate) struct Rig {
        pub(crate) sealer: Box<dyn Sealer>,
        pub(crate) codes: MemoryCodeStore,
        pub(crate) attempts: SpyAttempts,
        pub(crate) store: SpyStore,
        pub(crate) checker: SpyChecker,
        pub(crate) cfg: SecondFactorConfig,
        pub(crate) passkey: PasskeyConfig,
        pub(crate) clock: Arc<FixedClock>,
        pub(crate) audit: MemoryAuditSink,
        pub(crate) slow: Arc<Semaphore>,
    }

    impl Rig {
        /// A rig whose counter locks after `max_failures` failures a day (as recovery's).
        pub(crate) fn new(kms: bool, max_failures: u32) -> Rig {
            let local = LocalSealer::from_base64(SEAL_KEY).unwrap();
            let sealer: Box<dyn Sealer> = if kms {
                Box::new(TestKms(local))
            } else {
                Box::new(local)
            };
            let passkey = PasskeyConfig {
                rp_id: RP.to_owned(),
                origin: ORIGIN.to_owned(),
            };
            Rig {
                sealer,
                codes: MemoryCodeStore::default(),
                attempts: SpyAttempts::default(),
                store: SpyStore::default(),
                checker: SpyChecker {
                    inner: passkey.clone(),
                    calls: AtomicUsize::new(0),
                },
                cfg: SecondFactorConfig {
                    policy: AttemptPolicy {
                        max_failures,
                        window: Duration::days(1),
                        lockout: Duration::days(1),
                    },
                    hash: RecoveryHashParams {
                        m_kib: 64,
                        t: 1,
                        p: 1,
                    },
                    ..SecondFactorConfig::default()
                },
                passkey,
                clock: FixedClock::new(OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap()),
                audit: MemoryAuditSink::new(),
                slow: Arc::new(Semaphore::new(2)),
            }
        }

        pub(crate) fn sf(&self) -> SecondFactor<'_> {
            SecondFactor {
                sealer: self.sealer.as_ref(),
                codes: &self.codes,
                attempts: &self.attempts,
                cfg: &self.cfg,
                clock: self.clock.as_ref(),
                audit: &self.audit,
                slow_hash: &self.slow,
                passkeys: &self.store,
                checker: &self.checker,
            }
        }

        pub(crate) fn svc(&self) -> PasskeyService<'_> {
            PasskeyService {
                store: &self.store,
                codes: &self.codes,
                sealer: self.sealer.as_ref(),
                cfg: &self.passkey,
                key_ref: "transit/sigillr-totp",
                clock: self.clock.as_ref(),
                audit: &self.audit,
            }
        }

        /// Sets up TOTP for `user`.
        pub(crate) async fn totp(&self, user: &UserId) {
            let sf = self.sf();
            let e = sf.begin_enrolment(user).await.unwrap();
            let secret = data_encoding::BASE32_NOPAD
                .decode(e.secret_b32.as_bytes())
                .unwrap();
            let code = format!(
                "{:06}",
                crate::totp::hotp(&secret, crate::totp::step(self.clock.now()))
            );
            sf.confirm_enrolment(user, &code).await.unwrap();
        }

        /// Enrols `a` for `user` (who has TOTP); returns the row id.
        pub(crate) async fn enrol(&self, user: &UserId, a: &SoftAuthenticator) -> Uuid {
            let o = self.svc().begin_registration(user, "reg").await.unwrap();
            self.svc()
                .finish_registration(user, "reg", &a.create(&o.json))
                .await
                .unwrap()
        }

        /// A recovery page's options for `session`.
        pub(crate) async fn options(&self, session: &str) -> String {
            self.svc().begin_recovery(session).await.unwrap().json
        }

        pub(crate) async fn handle(&self, user: &UserId) -> Vec<u8> {
            self.store.inner.handle(user).await.unwrap().unwrap()
        }

        /// A correct assertion from `a` on a fresh challenge for `session`.
        pub(crate) async fn good(
            &self,
            user: &UserId,
            a: &mut SoftAuthenticator,
            session: &str,
        ) -> String {
            let o = self.options(session).await;
            a.get(&o, &self.handle(user).await)
        }

        /// `response` through the one proof path, recovery scope.
        pub(crate) async fn answer(
            &self,
            user: &UserId,
            response: &str,
            session: &str,
        ) -> Result<SecondFactorProof, FactorError> {
            prove_with(
                &self.sf(),
                user,
                AttemptScope::Recovery,
                FactorInput::Passkey { response, session },
            )
            .await
        }

        pub(crate) fn failures(&self) -> usize {
            self.attempts.failures.load(Ordering::SeqCst)
        }

        pub(crate) fn checks(&self) -> usize {
            self.checker.calls.load(Ordering::SeqCst)
        }

        /// Zeroes the spies after a test's setup (enrolment takes its own challenge).
        pub(crate) fn reset_spies(&self) {
            for c in [
                &self.store.takes,
                &self.store.lookups,
                &self.store.handles,
                &self.checker.calls,
                &self.attempts.failures,
            ] {
                c.store(0, Ordering::SeqCst);
            }
        }
    }

    /// `json` with `response.<field>` decoded, changed by `f`, and encoded again.
    pub(crate) fn bend(json: &str, field: &str, f: impl FnOnce(&mut Vec<u8>)) -> String {
        let mut v: serde_json::Value = serde_json::from_str(json).unwrap();
        let mut b = data_encoding::BASE64URL_NOPAD
            .decode(v["response"][field].as_str().unwrap().as_bytes())
            .unwrap();
        f(&mut b);
        v["response"][field] = serde_json::json!(data_encoding::BASE64URL_NOPAD.encode(&b));
        v.to_string()
    }

    /// `json` with the client data's text changed by `f` (the signature then no longer matches,
    /// but the client-data checks come first).
    pub(crate) fn bend_client_data(json: &str, f: impl FnOnce(String) -> String) -> String {
        bend(json, "clientDataJSON", |b| {
            *b = f(String::from_utf8(b.clone()).unwrap()).into_bytes();
        })
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use std::sync::atomic::Ordering;

    use sigillr_model::UserId;
    use sigillr_testkit::webauthn::SoftAuthenticator;
    use time::Duration;

    use super::rig::{Rig, SESSION};
    use super::{MAX_PASSKEYS, PasskeyError, PasskeyStore};
    use crate::second_factor::FactorError;

    fn user(n: u32) -> UserId {
        UserId::from_registry(&format!("pk-user-{n}")).unwrap()
    }

    #[tokio::test]
    async fn enrolment_needs_totp() {
        let r = Rig::new(true, 20);
        let u = user(1);
        let a = SoftAuthenticator::new_es256();
        assert!(matches!(
            r.svc().begin_registration(&u, "reg").await,
            Err(PasskeyError::TotpRequired)
        ));
        // A forged finish without a begin is refused before anything is parsed or stored.
        assert!(matches!(
            r.svc().finish_registration(&u, "reg", "{}").await,
            Err(PasskeyError::TotpRequired)
        ));
        assert_eq!(r.store.inner.count(&u).await.unwrap(), 0);
        assert_eq!(r.store.inner.challenges(), 0);
        r.totp(&u).await;
        r.enrol(&u, &a).await;
        assert_eq!(r.svc().list(&u).await.unwrap().len(), 1);
        assert_eq!(r.handle(&u).await.len(), 32);
        assert!(
            r.audit
                .events()
                .iter()
                .any(|e| e.kind == "passkey.enrolled")
        );
    }

    #[tokio::test]
    async fn renewal_keeps_passkeys() {
        let r = Rig::new(true, 20);
        let u = user(1);
        let mut a = SoftAuthenticator::new_es256();
        r.totp(&u).await;
        r.enrol(&u, &a).await;
        let fresh = r
            .sealer
            .seal(
                sigillr_pki::SealPurpose::TotpSecret,
                u.as_str().as_bytes(),
                &[7; 20],
            )
            .await
            .unwrap();
        assert!(r.codes.renew(
            &u,
            sigillr_private::SealedSecret {
                ct: fresh.bytes,
                key_id: format!("{}:transit/sigillr-totp", fresh.scheme),
            },
            &[],
        ));
        assert_eq!(
            r.svc().list(&u).await.unwrap().len(),
            1,
            "renewal keeps the passkey"
        );
        let ok = r.good(&u, &mut a, SESSION).await;
        r.answer(&u, &ok, SESSION).await.expect("it still recovers");
    }

    #[tokio::test]
    async fn eleventh_passkey_refused() {
        let r = Rig::new(true, 20);
        let u = user(1);
        r.totp(&u).await;
        for _ in 0..MAX_PASSKEYS {
            r.enrol(&u, &SoftAuthenticator::new_ed25519()).await;
        }
        let o = r.svc().begin_registration(&u, "reg").await.unwrap();
        let resp = SoftAuthenticator::new_ed25519().create(&o.json);
        assert!(matches!(
            r.svc().finish_registration(&u, "reg", &resp).await,
            Err(PasskeyError::TooMany)
        ));
        assert_eq!(
            r.store.inner.count(&u).await.unwrap() as usize,
            MAX_PASSKEYS
        );
    }

    #[tokio::test]
    async fn duplicate_credential_id_refused() {
        let r = Rig::new(true, 20);
        let (u, v) = (user(1), user(2));
        r.totp(&u).await;
        r.totp(&v).await;
        let a = SoftAuthenticator::new_es256();
        r.enrol(&u, &a).await;
        for who in [&u, &v] {
            let o = r.svc().begin_registration(who, "reg").await.unwrap();
            assert!(matches!(
                r.svc()
                    .finish_registration(who, "reg", &a.create(&o.json))
                    .await,
                Err(PasskeyError::Duplicate)
            ));
        }
        // The options exclude the person's own credentials.
        let o = r.svc().begin_registration(&u, "reg").await.unwrap();
        let v: serde_json::Value = serde_json::from_str(&o.json).unwrap();
        assert_eq!(v["excludeCredentials"].as_array().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn registration_needs_kms() {
        let u = user(1);
        // TOTP itself needs a KMS: set it up on a KMS rig, then move its store to a local one.
        let kms = Rig::new(true, 20);
        kms.totp(&u).await;
        let r = Rig {
            codes: kms.codes,
            ..Rig::new(false, 20)
        };
        let o = r.svc().begin_registration(&u, "reg").await.unwrap();
        let resp = SoftAuthenticator::new_es256().create(&o.json);
        assert!(matches!(
            r.svc().finish_registration(&u, "reg", &resp).await,
            Err(PasskeyError::KmsRequired)
        ));
        assert_eq!(r.store.inner.count(&u).await.unwrap(), 0);
    }

    #[tokio::test]
    async fn challenge_is_single_use() {
        let r = Rig::new(true, 20);
        let u = user(1);
        let mut a = SoftAuthenticator::new_es256().with_counter(1);
        r.totp(&u).await;
        r.enrol(&u, &a).await;
        let ok = r.good(&u, &mut a, SESSION).await;
        r.answer(&u, &ok, SESSION).await.unwrap();
        assert!(matches!(
            r.answer(&u, &ok, SESSION).await,
            Err(FactorError::WrongCode)
        ));
        assert_eq!(r.failures(), 1, "the replay counts");
        // Registration challenges are single use too.
        let o = r.svc().begin_registration(&u, "reg").await.unwrap();
        let b = SoftAuthenticator::new_es256();
        r.svc()
            .finish_registration(&u, "reg", &b.create(&o.json))
            .await
            .unwrap();
        let c = SoftAuthenticator::new_es256();
        assert!(matches!(
            r.svc()
                .finish_registration(&u, "reg", &c.create(&o.json))
                .await,
            Err(PasskeyError::ChallengeUnknown)
        ));
    }

    #[tokio::test]
    async fn challenge_bound_to_session() {
        let r = Rig::new(true, 20);
        let u = user(1);
        let mut a = SoftAuthenticator::new_es256();
        r.totp(&u).await;
        r.enrol(&u, &a).await;
        let ok = r.good(&u, &mut a, SESSION).await;
        assert!(matches!(
            r.answer(&u, &ok, "session-b").await,
            Err(FactorError::WrongCode)
        ));
        assert_eq!(r.failures(), 1);
        r.answer(&u, &ok, SESSION)
            .await
            .expect("still takeable by its own session");
        let o = r.svc().begin_registration(&u, "reg").await.unwrap();
        let b = SoftAuthenticator::new_es256();
        assert!(matches!(
            r.svc()
                .finish_registration(&u, "other", &b.create(&o.json))
                .await,
            Err(PasskeyError::ChallengeUnknown)
        ));
    }

    #[tokio::test]
    async fn expired_challenge_refused() {
        let r = Rig::new(true, 20);
        let u = user(1);
        let mut a = SoftAuthenticator::new_es256();
        r.totp(&u).await;
        r.enrol(&u, &a).await;
        let ok = r.good(&u, &mut a, SESSION).await;
        r.clock.advance(Duration::minutes(6));
        assert!(matches!(
            r.answer(&u, &ok, SESSION).await,
            Err(FactorError::WrongCode)
        ));
        assert_eq!(r.failures(), 1);
    }

    #[tokio::test]
    async fn set_count_race_counts_as_failure() {
        let r = Rig::new(true, 20);
        let u = user(1);
        let mut a = SoftAuthenticator::new_es256().with_counter(1);
        r.totp(&u).await;
        r.enrol(&u, &a).await;
        r.store.lose_cas.store(true, Ordering::SeqCst);
        let ok = r.good(&u, &mut a, SESSION).await;
        assert!(matches!(
            r.answer(&u, &ok, SESSION).await,
            Err(FactorError::WrongCode)
        ));
        assert_eq!(r.failures(), 1);
        assert_eq!(r.checks(), 1, "the checks passed; the race lost");
    }

    #[tokio::test]
    async fn remove_is_scoped_to_the_identity() {
        let r = Rig::new(true, 20);
        let (u, v) = (user(1), user(2));
        r.totp(&u).await;
        let id = r.enrol(&u, &SoftAuthenticator::new_es256()).await;
        assert!(matches!(
            r.svc().remove(&v, id).await,
            Err(PasskeyError::NotFound)
        ));
        r.svc().remove(&u, id).await.unwrap();
        assert!(r.audit.events().iter().any(|e| e.kind == "passkey.removed"));
        assert!(r.svc().list(&u).await.unwrap().is_empty());
    }
}
