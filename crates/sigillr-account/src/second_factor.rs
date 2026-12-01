//! The second factor (FEAT-032): TOTP enrolment shown once, recovery codes issued once and kept
//! only as Argon2id hashes, and one attempt counter with a lockout shared by every check.
//!
//! Recovery codes: 10 per identity. Each is a slot digit (`0`–`9`) followed by 15 random Crockford
//! base32 characters (75 bits), shown as `4K7Q-M2XZ-9TRP-WD3H`. The slot names the stored row, so
//! a check costs one hash. The stored value is the Argon2id PHC string of the 15 random characters
//! with a random 16-byte salt; the code itself is never stored or logged.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use argon2::password_hash::{PasswordHash, PasswordHasher as _, PasswordVerifier as _, SaltString};
use argon2::{Algorithm, Argon2, Params, Version};
use async_trait::async_trait;
use sigillr_model::{Actor, AuditEvent, AuditSink, Clock, Subject, UserId};
use sigillr_pki::{SealError, SealPurpose, Sealed, Sealer, SealerKind};
use sigillr_private::{
    AttemptLimits, AttemptState, FactorSummary, PrivateError, PrivateStore, SealedSecret,
};
use time::{Duration, OffsetDateTime};
use tokio::sync::Semaphore;
use zeroize::Zeroizing;

use crate::AccountDeps;
use crate::passkey::{PasskeyStore, open_key};
use crate::totp::{matching_step, matching_steps, otpauth_uri};
use crate::webauthn::{AssertionChecker, CredentialRecord, ParsedAssertion};

/// How many recovery codes an identity gets (Q-33).
pub const RECOVERY_CODES: usize = 10;

/// Random characters in a recovery code after its slot digit (75 bits).
pub const RECOVERY_CODE_RANDOM_CHARS: usize = 15;

/// Crockford base32: no `I`, `L`, `O` or `U`.
const CROCKFORD: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// The Argon2id cost of a recovery-code hash (`SIGILLR_ARGON2_M_KIB`, `_T`, `_P`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecoveryHashParams {
    /// Memory in KiB.
    pub m_kib: u32,
    /// Iterations.
    pub t: u32,
    /// Parallelism.
    pub p: u32,
}

impl Default for RecoveryHashParams {
    /// `19456`, `2`, `1`: the OWASP minimum, a placeholder until `benches/recovery_hash.rs`
    /// picks the largest memory cost with one verify at p95 ≤ 100 ms on the production node class.
    fn default() -> Self {
        Self {
            m_kib: 19456,
            t: 2,
            p: 1,
        }
    }
}

impl RecoveryHashParams {
    fn argon2(&self) -> Argon2<'static> {
        let params =
            Params::new(self.m_kib, self.t, self.p, None).expect("the Argon2 parameters are valid");
        Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
    }
}

/// The Argon2id PHC string of `body` (a code's 15 random characters) with a random 16-byte salt.
fn hash_code_body(params: &RecoveryHashParams, body: &str) -> String {
    let salt_bytes = sigillr_pki::crypto::random_bytes::<16>();
    let salt = SaltString::encode_b64(&salt_bytes).expect("16 bytes make a valid salt");
    params
        .argon2()
        .hash_password(body.as_bytes(), &salt)
        .expect("Argon2id hashing does not fail with valid parameters")
        .to_string()
}

/// Whether `body` (15 canonical characters) matches the PHC string `phc`. The cost is read from
/// the PHC string, so codes hashed under earlier parameters still verify.
pub(crate) fn verify_code_body(phc: &str, body: &str) -> bool {
    let Ok(parsed) = PasswordHash::new(phc) else {
        return false;
    };
    Argon2::default()
        .verify_password(body.as_bytes(), &parsed)
        .is_ok()
}

/// `slot` and 15 random characters, grouped by four with hyphens: `4K7Q-M2XZ-9TRP-WD3H`.
fn display_code(slot: u8, body: &str) -> String {
    let mut all = String::with_capacity(1 + body.len());
    all.push(char::from(b'0' + slot));
    all.push_str(body);
    let mut out = String::with_capacity(all.len() + 3);
    for (i, c) in all.chars().enumerate() {
        if i > 0 && i % 4 == 0 {
            out.push('-');
        }
        out.push(c);
    }
    all.clear();
    out
}

/// 15 random Crockford base32 characters (each from 5 random bits).
fn random_body() -> Zeroizing<String> {
    let bytes = Zeroizing::new(sigillr_pki::crypto::random_bytes::<
        RECOVERY_CODE_RANDOM_CHARS,
    >());
    Zeroizing::new(
        bytes
            .iter()
            .map(|b| char::from(CROCKFORD[usize::from(b & 0x1f)]))
            .collect(),
    )
}

/// 10 fresh recovery codes with the default Argon2id cost: the codes to show once, and the
/// `(slot, PHC)` rows to store.
pub fn generate_recovery_codes() -> (Zeroizing<Vec<String>>, Vec<(i16, String)>) {
    generate_recovery_codes_with(&RecoveryHashParams::default())
}

/// [`generate_recovery_codes`] with an explicit Argon2id cost.
pub fn generate_recovery_codes_with(
    params: &RecoveryHashParams,
) -> (Zeroizing<Vec<String>>, Vec<(i16, String)>) {
    let mut codes = Zeroizing::new(Vec::with_capacity(RECOVERY_CODES));
    let mut rows = Vec::with_capacity(RECOVERY_CODES);
    for slot in 0..RECOVERY_CODES as u8 {
        let body = random_body();
        rows.push((i16::from(slot), hash_code_body(params, &body)));
        codes.push(display_code(slot, &body));
    }
    (codes, rows)
}

/// The default of `SIGILLR_2FA_MAX_FAILURES` (pending Q-33).
pub const DEFAULT_MAX_FAILURES: u32 = 5;
/// The default of `SIGILLR_2FA_WINDOW` (pending Q-33).
pub const DEFAULT_WINDOW: Duration = Duration::minutes(15);
/// The default of `SIGILLR_2FA_LOCKOUT` (pending Q-33).
pub const DEFAULT_LOCKOUT: Duration = Duration::minutes(15);
/// The default of `SIGILLR_2FA_ENROL_TTL`: time to scan and type.
pub const DEFAULT_ENROL_TTL: Duration = Duration::minutes(10);
/// The default of `SIGILLR_TOTP_ISSUER`.
pub const DEFAULT_TOTP_ISSUER: &str = "Sigillr";
/// The default of `SIGILLR_SLOW_HASH_CONCURRENCY`: two cores' worth.
pub const DEFAULT_SLOW_HASH_CONCURRENCY: usize = 2;
/// Bytes of a TOTP secret (160 bits, RFC 4226 §4).
pub const TOTP_SECRET_BYTES: usize = 20;
/// The default key reference of the TOTP sealer: `SIGILLR_TRANSIT_MOUNT`/`SIGILLR_TRANSIT_TOTP_KEY`.
pub const DEFAULT_TOTP_KEY_REF: &str = "transit/sigillr-totp";

/// How many failed second-factor checks lock, within what window, for how long.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AttemptPolicy {
    /// Failures within the window that lock (`SIGILLR_2FA_MAX_FAILURES`).
    pub max_failures: u32,
    /// The counting window (`SIGILLR_2FA_WINDOW`).
    pub window: Duration,
    /// How long a lock lasts (`SIGILLR_2FA_LOCKOUT`).
    pub lockout: Duration,
}

impl Default for AttemptPolicy {
    fn default() -> Self {
        Self {
            max_failures: DEFAULT_MAX_FAILURES,
            window: DEFAULT_WINDOW,
            lockout: DEFAULT_LOCKOUT,
        }
    }
}

impl From<AttemptPolicy> for AttemptLimits {
    fn from(p: AttemptPolicy) -> Self {
        AttemptLimits {
            max_failures: p.max_failures,
            window: p.window,
            lockout: p.lockout,
        }
    }
}

/// Which counter a check counts under.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttemptScope {
    /// A person holding a bound certificate: `user:<user_id>`, shared by TOTP and recovery codes.
    Signed,
    /// FEAT-033's recovery form, open to anyone who types a user_id: `recovery:<user_id>`.
    Recovery,
    /// FEAT-036's cancel-by-code form, open to anyone who types a user_id:
    /// `disable-cancel:<user_id>`. A counter of its own, so burning the recovery form's counter
    /// does not lock the owner out of cancelling a disable, nor the other way round.
    DisableCancel,
}

impl AttemptScope {
    /// The counter's subject for `user`.
    pub fn subject(self, user: &UserId) -> String {
        match self {
            Self::Signed => format!("user:{}", user.as_str()),
            Self::Recovery => format!("recovery:{}", user.as_str()),
            Self::DisableCancel => format!("disable-cancel:{}", user.as_str()),
        }
    }
}

/// Why a second-factor operation was refused.
#[derive(Debug, thiserror::Error)]
pub enum FactorError {
    /// The identity has no live second factor.
    #[error("no second factor is set up")]
    NotEnrolled,
    /// The identity already has a live second factor.
    #[error("a second factor is already set up")]
    AlreadyEnrolled,
    /// No unexpired enrolment is waiting for its first code.
    #[error("no enrolment is waiting for confirmation")]
    NoPendingEnrolment,
    /// The code is wrong, already used or replayed (a failure was recorded), or not of a code's
    /// shape (refused without counting).
    #[error("the code is not valid")]
    WrongCode,
    /// Too many failures: refused without checking the code until `until`.
    #[error("too many attempts; locked until {until}")]
    Locked {
        /// When the lock ends.
        until: OffsetDateTime,
    },
    /// The TOTP sealer is not a KMS: two-factor is not available on this instance.
    #[error("two-factor is not available on this instance")]
    KmsRequired,
    /// The KMS refused or could not be reached.
    #[error("the key service failed: {0}")]
    Kms(#[from] SealError),
    /// The private store failed.
    #[error("the private store failed: {0}")]
    Store(#[from] PrivateError),
}

/// What the enrolment page shows, once.
pub struct Enrolment {
    /// The QR code of [`Enrolment::uri`], an inline SVG.
    pub qr_svg: Zeroizing<String>,
    /// The secret in base32 (RFC 4648, no padding) for manual entry.
    pub secret_b32: Zeroizing<String>,
    /// The `otpauth://` URI.
    pub uri: Zeroizing<String>,
}

impl std::fmt::Debug for Enrolment {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Enrolment(…redacted)")
    }
}

/// A recovery code just used; [`SecondFactor::release_recovery_code`] undoes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveryCodeUse {
    /// Whose code.
    pub user: UserId,
    /// Its slot.
    pub slot: i16,
}

/// What `/me/2fa` shows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FactorStatus {
    /// When the factor was set up; `None` when it is not.
    pub enrolled_at: Option<OffsetDateTime>,
    /// The generation (0 when not set up).
    pub generation: i32,
    /// Unused recovery codes.
    pub codes_left: u32,
    /// Passkeys kept beside the factor (FTR-010; display only: `enrolled()` stays TOTP's).
    pub passkeys: u32,
}

impl FactorStatus {
    /// Whether a factor is live.
    pub fn enrolled(&self) -> bool {
        self.enrolled_at.is_some()
    }
}

/// The second factor's settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecondFactorConfig {
    /// The attempt limits.
    pub policy: AttemptPolicy,
    /// How long a shown secret can be confirmed (`SIGILLR_2FA_ENROL_TTL`).
    pub enrol_ttl: Duration,
    /// The name authenticator apps show (`SIGILLR_TOTP_ISSUER`).
    pub issuer: String,
    /// The Argon2id cost of recovery-code hashes.
    pub hash: RecoveryHashParams,
    /// The TOTP sealer's key reference, stored after the scheme in `totp_key_id`
    /// (`transit/sigillr-totp`).
    pub key_ref: String,
}

impl Default for SecondFactorConfig {
    fn default() -> Self {
        Self {
            policy: AttemptPolicy::default(),
            enrol_ttl: DEFAULT_ENROL_TTL,
            issuer: DEFAULT_TOTP_ISSUER.to_owned(),
            hash: RecoveryHashParams::default(),
            key_ref: DEFAULT_TOTP_KEY_REF.to_owned(),
        }
    }
}

/// The second factor's tables, as the service sees them. [`PrivateStore`] implements it;
/// [`MemoryCodeStore`] is for unit tests.
#[async_trait]
pub trait CodeStore: Send + Sync {
    /// Stores a pending enrolment, replacing any earlier one.
    async fn upsert_enrolment(
        &self,
        user: &UserId,
        secret: &SealedSecret,
        now: OffsetDateTime,
        expires_at: OffsetDateTime,
    ) -> Result<(), PrivateError>;
    /// The unexpired pending enrolment's secret.
    async fn pending_secret(
        &self,
        user: &UserId,
        now: OffsetDateTime,
    ) -> Result<Option<SealedSecret>, PrivateError>;
    /// One transaction: the live factor, the pending row deleted, the code hashes; `false` when
    /// a live factor already exists.
    async fn confirm(
        &self,
        user: &UserId,
        secret: &SealedSecret,
        last_step: i64,
        codes: &[(i16, String)],
        now: OffsetDateTime,
    ) -> Result<bool, PrivateError>;
    /// The live factor's secret.
    async fn live_secret(&self, user: &UserId) -> Result<Option<SealedSecret>, PrivateError>;
    /// Accepts `step` once (`totp_last_step < step`).
    async fn accept_step(&self, user: &UserId, step: i64) -> Result<bool, PrivateError>;
    /// The PHC string of the unused code in `slot`.
    async fn unused_code(&self, user: &UserId, slot: i16) -> Result<Option<String>, PrivateError>;
    /// Marks the code in `slot` used; `true` for the one caller that used it.
    async fn use_code(
        &self,
        user: &UserId,
        slot: i16,
        now: OffsetDateTime,
    ) -> Result<bool, PrivateError>;
    /// Sets a used code back to unused.
    async fn release_code(&self, user: &UserId, slot: i16) -> Result<bool, PrivateError>;
    /// Enrolled when, generation, codes left.
    async fn summary(&self, user: &UserId) -> Result<FactorSummary, PrivateError>;
}

/// The attempt counter, as the service sees it. [`PrivateStore`] implements it;
/// [`MemoryAttemptStore`] is for unit tests.
#[async_trait]
pub trait AttemptStore: Send + Sync {
    /// The end of the lock on `subject`, if locked at `now`.
    async fn locked_until(
        &self,
        subject: &str,
        now: OffsetDateTime,
    ) -> Result<Option<OffsetDateTime>, PrivateError>;
    /// Records one failure.
    async fn record_failure(
        &self,
        subject: &str,
        user: &UserId,
        policy: AttemptPolicy,
        now: OffsetDateTime,
    ) -> Result<AttemptState, PrivateError>;
    /// Clears the counter after a success.
    async fn clear(&self, subject: &str) -> Result<(), PrivateError>;
}

#[async_trait]
impl CodeStore for PrivateStore {
    async fn upsert_enrolment(
        &self,
        user: &UserId,
        secret: &SealedSecret,
        now: OffsetDateTime,
        expires_at: OffsetDateTime,
    ) -> Result<(), PrivateError> {
        self.second_factor()
            .upsert_enrolment(user, secret, now, expires_at)
            .await
    }
    async fn pending_secret(
        &self,
        user: &UserId,
        now: OffsetDateTime,
    ) -> Result<Option<SealedSecret>, PrivateError> {
        Ok(self
            .second_factor()
            .pending_enrolment(user, now)
            .await?
            .map(|p| p.secret))
    }
    async fn confirm(
        &self,
        user: &UserId,
        secret: &SealedSecret,
        last_step: i64,
        codes: &[(i16, String)],
        now: OffsetDateTime,
    ) -> Result<bool, PrivateError> {
        self.second_factor()
            .confirm(user, secret, last_step, codes, now)
            .await
    }
    async fn live_secret(&self, user: &UserId) -> Result<Option<SealedSecret>, PrivateError> {
        Ok(self.second_factor().live(user).await?.map(|l| l.secret))
    }
    async fn accept_step(&self, user: &UserId, step: i64) -> Result<bool, PrivateError> {
        self.second_factor().accept_step(user, step).await
    }
    async fn unused_code(&self, user: &UserId, slot: i16) -> Result<Option<String>, PrivateError> {
        self.second_factor().unused_code(user, slot).await
    }
    async fn use_code(
        &self,
        user: &UserId,
        slot: i16,
        now: OffsetDateTime,
    ) -> Result<bool, PrivateError> {
        self.second_factor().use_code(user, slot, now).await
    }
    async fn release_code(&self, user: &UserId, slot: i16) -> Result<bool, PrivateError> {
        self.second_factor().release_code(user, slot).await
    }
    async fn summary(&self, user: &UserId) -> Result<FactorSummary, PrivateError> {
        self.second_factor().summary(user).await
    }
}

#[async_trait]
impl AttemptStore for PrivateStore {
    async fn locked_until(
        &self,
        subject: &str,
        now: OffsetDateTime,
    ) -> Result<Option<OffsetDateTime>, PrivateError> {
        self.second_factor().locked_until(subject, now).await
    }
    async fn record_failure(
        &self,
        subject: &str,
        user: &UserId,
        policy: AttemptPolicy,
        now: OffsetDateTime,
    ) -> Result<AttemptState, PrivateError> {
        self.second_factor()
            .record_failure(subject, user, policy.into(), now)
            .await
    }
    async fn clear(&self, subject: &str) -> Result<(), PrivateError> {
        self.second_factor().clear_attempts(subject).await
    }
}

/// Everything a second-factor operation needs. The `&AccountDeps` entry points below build one
/// with [`SecondFactor::of`]; unit tests build one over in-memory stores.
pub struct SecondFactor<'a> {
    /// The TOTP sealer; enrolment needs it to be [`SealerKind::Kms`].
    pub sealer: &'a dyn Sealer,
    /// The second factor's tables.
    pub codes: &'a dyn CodeStore,
    /// The attempt counter.
    pub attempts: &'a dyn AttemptStore,
    /// The settings.
    pub cfg: &'a SecondFactorConfig,
    /// The clock.
    pub clock: &'a dyn Clock,
    /// Where `second_factor.enrolled` and `second_factor.locked` go.
    pub audit: &'a dyn AuditSink,
    /// Bounds the Argon2 work on the blocking pool (`SIGILLR_SLOW_HASH_CONCURRENCY`).
    pub slow_hash: &'a Arc<Semaphore>,
    /// The passkey tables (FTR-010).
    pub passkeys: &'a dyn PasskeyStore,
    /// The passkey assertion checks: the relying party of `AccountConfig.passkey`.
    pub checker: &'a dyn AssertionChecker,
}

/// A [`Sealer`] that counts each failed call of a KMS sealer in
/// `sigillr_kms_errors_total{operation}` (FEAT-032's `KmsErrors` alert). The service wraps the
/// account's sealer in it once, so every seal and open (second factor, renewal, passkeys) is
/// counted; a local sealer's failures are not KMS errors and are not counted.
pub struct MeteredSealer {
    inner: Arc<dyn Sealer>,
    metrics: sigillr_telemetry::Metrics,
}

impl MeteredSealer {
    /// `inner`, counted in `metrics`.
    pub fn new(inner: Arc<dyn Sealer>, metrics: sigillr_telemetry::Metrics) -> Self {
        MeteredSealer { inner, metrics }
    }

    fn count<T>(
        &self,
        op: sigillr_telemetry::KmsOperation,
        r: Result<T, SealError>,
    ) -> Result<T, SealError> {
        if r.is_err() && self.inner.kind() == SealerKind::Kms {
            self.metrics.kms_error(op);
        }
        r
    }
}

impl std::fmt::Debug for MeteredSealer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MeteredSealer")
            .field("kind", &self.inner.kind())
            .finish_non_exhaustive()
    }
}

#[async_trait]
impl Sealer for MeteredSealer {
    fn kind(&self) -> SealerKind {
        self.inner.kind()
    }

    async fn seal(
        &self,
        purpose: SealPurpose,
        context: &[u8],
        plaintext: &[u8],
    ) -> Result<Sealed, SealError> {
        let r = self.inner.seal(purpose, context, plaintext).await;
        self.count(sigillr_telemetry::KmsOperation::Seal, r)
    }

    async fn open(
        &self,
        purpose: SealPurpose,
        context: &[u8],
        sealed: &Sealed,
    ) -> Result<Zeroizing<Vec<u8>>, SealError> {
        let r = self.inner.open(purpose, context, sealed).await;
        self.count(sigillr_telemetry::KmsOperation::Open, r)
    }
}

/// Normalises typed recovery-code input: uppercase, spaces and hyphens dropped, `O`→`0`, `I` and
/// `L`→`1`. `(slot, the 15 random characters)` when the result has the shape of a code.
fn normalise_recovery_code(input: &str) -> Option<(i16, Zeroizing<String>)> {
    let mut s = Zeroizing::new(String::with_capacity(16));
    for c in input.chars() {
        match c.to_ascii_uppercase() {
            ' ' | '-' => {}
            'O' => s.push('0'),
            'I' | 'L' => s.push('1'),
            c => s.push(c),
        }
    }
    if s.len() != 1 + RECOVERY_CODE_RANDOM_CHARS || !s.bytes().all(|b| CROCKFORD.contains(&b)) {
        return None;
    }
    let slot = s.as_bytes()[0];
    if !slot.is_ascii_digit() {
        return None;
    }
    Some((i16::from(slot - b'0'), Zeroizing::new(s[1..].to_owned())))
}

pub(crate) fn sealed_of(secret: &SealedSecret) -> Sealed {
    let scheme = secret
        .key_id
        .split_once(':')
        .map_or(secret.key_id.as_str(), |(s, _)| s);
    Sealed {
        scheme: scheme.to_owned(),
        bytes: secret.ct.clone(),
    }
}

fn qr_svg(uri: &str) -> Zeroizing<String> {
    let code = qrcode::QrCode::new(uri.as_bytes()).expect("an otpauth URI fits in a QR code");
    Zeroizing::new(
        code.render::<qrcode::render::svg::Color<'_>>()
            .min_dimensions(200, 200)
            .build(),
    )
}

/// Whether `code` has a TOTP code's shape: six ASCII digits.
pub(crate) fn totp_shaped(code: &str) -> bool {
    code.len() == 6 && code.bytes().all(|b| b.is_ascii_digit())
}

impl<'a> SecondFactor<'a> {
    /// The service over `d`: its TOTP sealer, private store, second-factor settings, clock, audit
    /// sink and slow-hash limit.
    pub fn of(d: &'a AccountDeps) -> Self {
        SecondFactor {
            sealer: d.sealer.as_ref(),
            codes: &d.private,
            attempts: &d.private,
            cfg: &d.cfg.second_factor,
            clock: d.clock.as_ref(),
            audit: d.audit.as_ref(),
            slow_hash: &d.slow_hash,
            passkeys: &d.private,
            checker: &d.cfg.passkey,
        }
    }
}

/// Starts an enrolment; see [`SecondFactor::begin_enrolment`].
pub async fn begin_enrolment(d: &AccountDeps, user: &UserId) -> Result<Enrolment, FactorError> {
    SecondFactor::of(d).begin_enrolment(user).await
}

/// The pending enrolment shown again, after a wrong first code; see
/// [`SecondFactor::pending_enrolment`].
pub async fn pending_enrolment(
    d: &AccountDeps,
    user: &UserId,
) -> Result<Option<Enrolment>, FactorError> {
    SecondFactor::of(d).pending_enrolment(user).await
}

/// Confirms an enrolment and returns the 10 recovery codes, once; see
/// [`SecondFactor::confirm_enrolment`].
pub async fn confirm_enrolment(
    d: &AccountDeps,
    user: &UserId,
    code: &str,
) -> Result<Zeroizing<Vec<String>>, FactorError> {
    SecondFactor::of(d).confirm_enrolment(user, code).await
}

/// Checks a TOTP code; see [`SecondFactor::verify_totp`].
pub async fn verify_totp(
    d: &AccountDeps,
    user: &UserId,
    scope: AttemptScope,
    code: &str,
) -> Result<(), FactorError> {
    SecondFactor::of(d).verify_totp(user, scope, code).await
}

/// Checks and spends a recovery code; see [`SecondFactor::verify_recovery_code`].
pub async fn verify_recovery_code(
    d: &AccountDeps,
    user: &UserId,
    scope: AttemptScope,
    code: &str,
) -> Result<RecoveryCodeUse, FactorError> {
    SecondFactor::of(d)
        .verify_recovery_code(user, scope, code)
        .await
}

/// Sets a used recovery code back to unused (FEAT-033's compensation only).
pub async fn release_recovery_code(
    d: &AccountDeps,
    use_: RecoveryCodeUse,
) -> Result<(), PrivateError> {
    SecondFactor::of(d).release_recovery_code(use_).await
}

/// Enrolled when, generation, codes left.
pub async fn status(d: &AccountDeps, user: &UserId) -> Result<FactorStatus, PrivateError> {
    SecondFactor::of(d).status(user).await
}

impl SecondFactor<'_> {
    fn event(&self, kind: &'static str, user: &UserId, now: OffsetDateTime) {
        self.audit.emit(AuditEvent {
            kind,
            at: now,
            actor: Actor::User(user.clone()),
            subjects: vec![Subject::User(user.clone())],
            correlation_id: None,
        });
    }

    /// `Locked` if the subject is locked at `now`.
    pub(crate) async fn guard(
        &self,
        subject: &str,
        now: OffsetDateTime,
    ) -> Result<(), FactorError> {
        match self.attempts.locked_until(subject, now).await? {
            Some(until) => {
                tracing::info!(result = "locked", "second-factor check refused");
                Err(FactorError::Locked { until })
            }
            None => Ok(()),
        }
    }

    /// Records a failure and answers `WrongCode`, or `Locked { until }` when this failure set the
    /// lock (and emits `second_factor.locked`).
    pub(crate) async fn fail(
        &self,
        subject: &str,
        user: &UserId,
        now: OffsetDateTime,
    ) -> FactorError {
        match self
            .attempts
            .record_failure(subject, user, self.cfg.policy, now)
            .await
        {
            Ok(state) => {
                tracing::info!(
                    result = "wrong",
                    failures = state.failures,
                    "second-factor check failed"
                );
                match state.locked_until {
                    Some(until) => {
                        self.event("second_factor.locked", user, now);
                        FactorError::Locked { until }
                    }
                    None => FactorError::WrongCode,
                }
            }
            Err(e) => FactorError::Store(e),
        }
    }

    pub(crate) async fn open(
        &self,
        user: &UserId,
        secret: &SealedSecret,
    ) -> Result<Zeroizing<Vec<u8>>, FactorError> {
        Ok(self
            .sealer
            .open(
                SealPurpose::TotpSecret,
                user.as_str().as_bytes(),
                &sealed_of(secret),
            )
            .await?)
    }

    /// Starts an enrolment: refuses `AlreadyEnrolled`; requires a KMS sealer (else `KmsRequired`);
    /// generates 20 random bytes, seals them (purpose `TotpSecret`, context the user_id), stores
    /// the pending enrolment (replacing any earlier one, expiring after the enrolment TTL), and
    /// returns what the page shows once.
    pub async fn begin_enrolment(&self, user: &UserId) -> Result<Enrolment, FactorError> {
        if self.codes.summary(user).await?.enrolled_at.is_some() {
            return Err(FactorError::AlreadyEnrolled);
        }
        if self.sealer.kind() != SealerKind::Kms {
            return Err(FactorError::KmsRequired);
        }
        let now = self.clock.now();
        let secret = Zeroizing::new(sigillr_pki::crypto::random_bytes::<TOTP_SECRET_BYTES>());
        let sealed = self
            .sealer
            .seal(
                SealPurpose::TotpSecret,
                user.as_str().as_bytes(),
                &secret[..],
            )
            .await?;
        let stored = SealedSecret {
            key_id: format!("{}:{}", sealed.scheme, self.cfg.key_ref),
            ct: sealed.bytes,
        };
        self.codes
            .upsert_enrolment(user, &stored, now, now + self.cfg.enrol_ttl)
            .await?;
        Ok(self.enrolment_of(user, &secret[..]))
    }

    /// What the enrolment page shows for `secret`.
    pub(crate) fn enrolment_of(&self, user: &UserId, secret: &[u8]) -> Enrolment {
        let secret_b32 = Zeroizing::new(data_encoding::BASE32_NOPAD.encode(secret));
        let uri = otpauth_uri(&self.cfg.issuer, user, &secret_b32);
        let qr_svg = qr_svg(&uri);
        Enrolment {
            qr_svg,
            secret_b32,
            uri,
        }
    }

    /// The unexpired pending enrolment's page again (the same secret), so a person who typed a
    /// wrong first code can retry while the pending row lives; `None` when none is waiting.
    pub async fn pending_enrolment(&self, user: &UserId) -> Result<Option<Enrolment>, FactorError> {
        let now = self.clock.now();
        let Some(pending) = self.codes.pending_secret(user, now).await? else {
            return Ok(None);
        };
        let secret = self.open(user, &pending).await?;
        Ok(Some(self.enrolment_of(user, &secret)))
    }

    /// Confirms an enrolment with its first code: guards the lockout, opens the pending secret,
    /// matches the code, and in one transaction stores the live factor (last step = the matched
    /// one), deletes the pending row and stores 10 recovery-code hashes. Returns the 10 codes, to
    /// show once. A wrong code records a failure; a code not of six digits is refused without
    /// counting.
    pub async fn confirm_enrolment(
        &self,
        user: &UserId,
        code: &str,
    ) -> Result<Zeroizing<Vec<String>>, FactorError> {
        let now = self.clock.now();
        let subject = AttemptScope::Signed.subject(user);
        self.guard(&subject, now).await?;
        if self.codes.summary(user).await?.enrolled_at.is_some() {
            return Err(FactorError::AlreadyEnrolled);
        }
        let Some(pending) = self.codes.pending_secret(user, now).await? else {
            return Err(FactorError::NoPendingEnrolment);
        };
        if !totp_shaped(code) {
            return Err(FactorError::WrongCode);
        }
        let secret = self.open(user, &pending).await?;
        let Some(step) = matching_step(&secret, code, now) else {
            return Err(self.fail(&subject, user, now).await);
        };
        let params = self.cfg.hash;
        let (codes, rows) = self
            .slow(move || generate_recovery_codes_with(&params))
            .await;
        let last_step = i64::try_from(step).unwrap_or(i64::MAX);
        if !self
            .codes
            .confirm(user, &pending, last_step, &rows, now)
            .await?
        {
            return Err(FactorError::AlreadyEnrolled);
        }
        self.attempts.clear(&subject).await?;
        tracing::info!(result = "ok", "second factor enrolled");
        self.event("second_factor.enrolled", user, now);
        Ok(codes)
    }

    /// Checks a TOTP code: guards the lockout, opens the live secret, matches the code, and
    /// accepts its step once (a replay is refused). A wrong or replayed code records a failure; a
    /// code not of six digits is refused without counting.
    pub async fn verify_totp(
        &self,
        user: &UserId,
        scope: AttemptScope,
        code: &str,
    ) -> Result<(), FactorError> {
        let now = self.clock.now();
        let subject = scope.subject(user);
        self.guard(&subject, now).await?;
        let Some(live) = self.codes.live_secret(user).await? else {
            return Err(FactorError::NotEnrolled);
        };
        if !totp_shaped(code) {
            return Err(FactorError::WrongCode);
        }
        let secret = self.open(user, &live).await?;
        // Adjacent steps can share a code: the first matching step not yet used is accepted.
        let mut accepted = false;
        for step in matching_steps(&secret, code, now) {
            let step = i64::try_from(step).unwrap_or(i64::MAX);
            if self.codes.accept_step(user, step).await? {
                accepted = true;
                break;
            }
        }
        if !accepted {
            return Err(self.fail(&subject, user, now).await);
        }
        self.attempts.clear(&subject).await?;
        tracing::info!(result = "ok", kind = "totp", "second-factor check");
        Ok(())
    }

    /// Checks a recovery code: guards the lockout, normalises the input, loads the unused code of
    /// its slot, verifies the Argon2id hash on the blocking pool, and marks it used (single use).
    /// A wrong or used code records a failure; input not in the issued format is refused without
    /// counting.
    pub async fn verify_recovery_code(
        &self,
        user: &UserId,
        scope: AttemptScope,
        code: &str,
    ) -> Result<RecoveryCodeUse, FactorError> {
        let now = self.clock.now();
        let subject = scope.subject(user);
        self.guard(&subject, now).await?;
        if self.codes.summary(user).await?.enrolled_at.is_none() {
            return Err(FactorError::NotEnrolled);
        }
        let Some((slot, body)) = normalise_recovery_code(code) else {
            return Err(FactorError::WrongCode);
        };
        let Some(phc) = self.codes.unused_code(user, slot).await? else {
            return Err(self.fail(&subject, user, now).await);
        };
        let ok = self.slow(move || verify_code_body(&phc, &body)).await;
        if !ok || !self.codes.use_code(user, slot, now).await? {
            return Err(self.fail(&subject, user, now).await);
        }
        self.attempts.clear(&subject).await?;
        tracing::info!(result = "ok", kind = "recovery", "second-factor check");
        Ok(RecoveryCodeUse {
            user: user.clone(),
            slot,
        })
    }

    /// Sets a used recovery code back to unused; only for FEAT-033's compensation when its
    /// commit fails.
    pub async fn release_recovery_code(&self, use_: RecoveryCodeUse) -> Result<(), PrivateError> {
        self.codes.release_code(&use_.user, use_.slot).await?;
        Ok(())
    }

    /// Enrolled when, generation, codes left.
    pub async fn status(&self, user: &UserId) -> Result<FactorStatus, PrivateError> {
        let s = self.codes.summary(user).await?;
        let passkeys = self.passkeys.count(user).await?;
        Ok(FactorStatus {
            enrolled_at: s.enrolled_at,
            generation: s.generation,
            codes_left: u32::try_from(s.codes_left).unwrap_or(0),
            passkeys,
        })
    }

    /// Checks a passkey assertion as the second factor (FTR-010 §4), in exactly this order:
    /// 1. the lockout guard (locked: nothing parsed, nothing counted);
    /// 2. **shape**: [`ParsedAssertion::parse`], pure; a refusal is `WrongCode` without counting
    ///    and without touching any store, so no challenge is consumed;
    /// 3. only the `Recovery` scope takes a passkey (a `Signed` caller is a programming error:
    ///    `WrongCode`, not counted);
    /// 4. from here on, **every refusal counts**:
    /// 5. the `recover` challenge for `session` is taken (deleted) — consumed by this first
    ///    well-formed answer, right or wrong; missing, expired, used or another session's counts;
    /// 6. the identity's credential with this id (unknown, or another identity's, counts);
    /// 7. the sealed key opened, and the identity's user handle;
    /// 8. the checker's §7.2 checks;
    /// 9. the counter's compare-and-set (a lost race counts);
    /// 10. the counter cleared.
    ///
    /// The KMS or the store failing is `Kms`/`Store`, not counted. Logs carry `kind` and
    /// `result` only, never ids, keys or signatures.
    pub async fn verify_passkey(
        &self,
        user: &UserId,
        scope: AttemptScope,
        response: &str,
        session: &str,
    ) -> Result<(), FactorError> {
        let now = self.clock.now();
        let subject = scope.subject(user);
        self.guard(&subject, now).await?;
        let Ok(parsed) = ParsedAssertion::parse(response.as_bytes()) else {
            tracing::info!(
                kind = "passkey",
                result = "shape",
                "second-factor check refused"
            );
            return Err(FactorError::WrongCode);
        };
        if scope != AttemptScope::Recovery {
            return Err(FactorError::WrongCode);
        }
        let challenge_sha = sigillr_pki::crypto::sha256(parsed.challenge());
        if self
            .passkeys
            .take_challenge(
                &challenge_sha,
                sigillr_private::ChallengePurpose::Recover,
                session,
                now,
            )
            .await?
            .is_none()
        {
            return Err(self.passkey_fail(&subject, user, now).await);
        }
        let Some(row) = self
            .passkeys
            .by_credential(user, parsed.credential_id())
            .await?
        else {
            return Err(self.passkey_fail(&subject, user, now).await);
        };
        let key = open_key(self.sealer, &row).await?;
        let Some(handle) = self.passkeys.handle(user).await? else {
            return Err(self.passkey_fail(&subject, user, now).await);
        };
        let record = CredentialRecord {
            credential_id: row.credential_id.clone(),
            key,
            sign_count: row.sign_count,
        };
        let Ok(outcome) =
            self.checker
                .check_assertion(parsed.challenge(), &parsed, &record, &handle)
        else {
            return Err(self.passkey_fail(&subject, user, now).await);
        };
        if !self
            .passkeys
            .set_count(row.id, row.sign_count, outcome.new_sign_count)
            .await?
        {
            return Err(self.passkey_fail(&subject, user, now).await);
        }
        self.attempts.clear(&subject).await?;
        tracing::info!(kind = "passkey", result = "ok", "second-factor check");
        Ok(())
    }

    /// A counted passkey refusal.
    async fn passkey_fail(&self, subject: &str, user: &UserId, now: OffsetDateTime) -> FactorError {
        tracing::info!(
            kind = "passkey",
            result = "checked",
            "second-factor check refused"
        );
        self.fail(subject, user, now).await
    }

    /// Runs Argon2 work on the blocking pool, behind the slow-hash semaphore.
    pub(crate) async fn slow<T: Send + 'static>(
        &self,
        f: impl FnOnce() -> T + Send + 'static,
    ) -> T {
        let permit = Arc::clone(self.slow_hash)
            .acquire_owned()
            .await
            .expect("the slow-hash semaphore is never closed");
        let out = tokio::task::spawn_blocking(move || {
            let out = f();
            drop(permit);
            out
        })
        .await;
        match out {
            Ok(v) => v,
            Err(e) => std::panic::resume_unwind(e.into_panic()),
        }
    }
}

/// In-memory [`CodeStore`] for unit tests.
#[derive(Debug, Default)]
pub struct MemoryCodeStore {
    inner: Mutex<MemoryCodes>,
}

#[derive(Debug, Default)]
struct MemoryCodes {
    pending: HashMap<String, (SealedSecret, OffsetDateTime)>,
    live: HashMap<String, (SealedSecret, Option<i64>, OffsetDateTime)>,
    codes: HashMap<(String, i16), (String, Option<OffsetDateTime>)>,
}

impl MemoryCodeStore {
    fn lock(&self) -> std::sync::MutexGuard<'_, MemoryCodes> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// FEAT-034's renewal as the memory store sees it (tests): the live secret replaced in
    /// place, its last step cleared, every recovery code replaced.
    #[cfg(test)]
    pub(crate) fn renew(
        &self,
        user: &UserId,
        secret: SealedSecret,
        codes: &[(i16, String)],
    ) -> bool {
        let mut m = self.lock();
        let Some(live) = m.live.get_mut(user.as_str()) else {
            return false;
        };
        *live = (secret, None, live.2);
        m.codes.retain(|(u, _), _| u != user.as_str());
        for (slot, phc) in codes {
            m.codes
                .insert((user.as_str().to_owned(), *slot), (phc.clone(), None));
        }
        true
    }
}

#[async_trait]
impl CodeStore for MemoryCodeStore {
    async fn upsert_enrolment(
        &self,
        user: &UserId,
        secret: &SealedSecret,
        _now: OffsetDateTime,
        expires_at: OffsetDateTime,
    ) -> Result<(), PrivateError> {
        self.lock()
            .pending
            .insert(user.as_str().to_owned(), (secret.clone(), expires_at));
        Ok(())
    }
    async fn pending_secret(
        &self,
        user: &UserId,
        now: OffsetDateTime,
    ) -> Result<Option<SealedSecret>, PrivateError> {
        Ok(self
            .lock()
            .pending
            .get(user.as_str())
            .filter(|(_, exp)| *exp > now)
            .map(|(s, _)| s.clone()))
    }
    async fn confirm(
        &self,
        user: &UserId,
        secret: &SealedSecret,
        last_step: i64,
        codes: &[(i16, String)],
        now: OffsetDateTime,
    ) -> Result<bool, PrivateError> {
        let mut m = self.lock();
        let u = user.as_str().to_owned();
        if m.live.contains_key(&u) {
            return Ok(false);
        }
        m.live
            .insert(u.clone(), (secret.clone(), Some(last_step), now));
        m.pending.remove(&u);
        m.codes.retain(|(who, _), _| *who != u);
        for (slot, phc) in codes {
            m.codes.insert((u.clone(), *slot), (phc.clone(), None));
        }
        Ok(true)
    }
    async fn live_secret(&self, user: &UserId) -> Result<Option<SealedSecret>, PrivateError> {
        Ok(self
            .lock()
            .live
            .get(user.as_str())
            .map(|(s, _, _)| s.clone()))
    }
    async fn accept_step(&self, user: &UserId, step: i64) -> Result<bool, PrivateError> {
        let mut m = self.lock();
        match m.live.get_mut(user.as_str()) {
            Some((_, last, _)) if last.is_none_or(|l| l < step) => {
                *last = Some(step);
                Ok(true)
            }
            _ => Ok(false),
        }
    }
    async fn unused_code(&self, user: &UserId, slot: i16) -> Result<Option<String>, PrivateError> {
        Ok(self
            .lock()
            .codes
            .get(&(user.as_str().to_owned(), slot))
            .filter(|(_, used)| used.is_none())
            .map(|(phc, _)| phc.clone()))
    }
    async fn use_code(
        &self,
        user: &UserId,
        slot: i16,
        now: OffsetDateTime,
    ) -> Result<bool, PrivateError> {
        match self.lock().codes.get_mut(&(user.as_str().to_owned(), slot)) {
            Some((_, used @ None)) => {
                *used = Some(now);
                Ok(true)
            }
            _ => Ok(false),
        }
    }
    async fn release_code(&self, user: &UserId, slot: i16) -> Result<bool, PrivateError> {
        match self.lock().codes.get_mut(&(user.as_str().to_owned(), slot)) {
            Some((_, used @ Some(_))) => {
                *used = None;
                Ok(true)
            }
            _ => Ok(false),
        }
    }
    async fn summary(&self, user: &UserId) -> Result<FactorSummary, PrivateError> {
        let m = self.lock();
        let live = m.live.get(user.as_str());
        let left = m
            .codes
            .iter()
            .filter(|((who, _), (_, used))| who == user.as_str() && used.is_none())
            .count();
        Ok(FactorSummary {
            enrolled_at: live.map(|(_, _, at)| *at),
            generation: i32::from(live.is_some()),
            codes_left: i64::try_from(left).unwrap_or(0),
        })
    }
}

/// (failures, window started at, locked until).
type AttemptRow = (u32, OffsetDateTime, Option<OffsetDateTime>);

/// In-memory [`AttemptStore`] for unit tests, with the same window and lockout rules as the
/// PostgreSQL statement.
#[derive(Debug, Default)]
pub struct MemoryAttemptStore {
    rows: Mutex<HashMap<String, AttemptRow>>,
}

#[async_trait]
impl AttemptStore for MemoryAttemptStore {
    async fn locked_until(
        &self,
        subject: &str,
        now: OffsetDateTime,
    ) -> Result<Option<OffsetDateTime>, PrivateError> {
        let rows = self.rows.lock().unwrap_or_else(|e| e.into_inner());
        Ok(rows
            .get(subject)
            .and_then(|(_, _, l)| *l)
            .filter(|l| *l > now))
    }
    async fn record_failure(
        &self,
        subject: &str,
        _user: &UserId,
        policy: AttemptPolicy,
        now: OffsetDateTime,
    ) -> Result<AttemptState, PrivateError> {
        let mut rows = self.rows.lock().unwrap_or_else(|e| e.into_inner());
        let row = rows.entry(subject.to_owned()).or_insert((0, now, None));
        if row.1 + policy.window <= now {
            *row = (1, now, row.2);
        } else {
            row.0 += 1;
        }
        let mut locked_until = None;
        if row.0 >= policy.max_failures {
            row.2 = Some(now + policy.lockout);
            locked_until = row.2;
        }
        Ok(AttemptState {
            failures: row.0,
            locked_until,
        })
    }
    async fn clear(&self, subject: &str) -> Result<(), PrivateError> {
        self.rows
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(subject);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A shown code's 15 random characters (slot and hyphens dropped).
    fn body_of(code: &str) -> String {
        code.chars().filter(|c| *c != '-').skip(1).collect()
    }

    #[test]
    fn recovery_codes_slow_hashed() {
        let (codes, rows) = generate_recovery_codes();
        assert_eq!(codes.len(), RECOVERY_CODES);
        assert_eq!(rows.len(), RECOVERY_CODES);
        for (i, (code, (slot, phc))) in codes.iter().zip(rows.iter()).enumerate() {
            assert_eq!(usize::try_from(*slot).unwrap(), i);
            assert_eq!(code.len(), 19, "{code}");
            assert!(code.starts_with(char::from(b'0' + i as u8)));
            let body = body_of(code);
            assert_eq!(body.len(), RECOVERY_CODE_RANDOM_CHARS);
            assert!(body.bytes().all(|b| CROCKFORD.contains(&b)));
            assert!(phc.starts_with("$argon2id$v=19$m=19456,t=2,p=1$"), "{phc}");
            assert!(!phc.contains(&body), "the hash does not hold its code");
            assert!(!phc.contains(code.as_str()));
            assert!(
                verify_code_body(phc, &body),
                "a code verifies against its own hash"
            );
        }
        // And not against another's.
        for (i, code) in codes.iter().enumerate() {
            let other = &rows[(i + 1) % RECOVERY_CODES].1;
            assert!(!verify_code_body(other, &body_of(code)));
        }
        // Salts differ, so equal bodies would still hash differently.
        let p = RecoveryHashParams::default();
        assert_ne!(
            hash_code_body(&p, "AAAAAAAAAAAAAAA"),
            hash_code_body(&p, "AAAAAAAAAAAAAAA")
        );
    }

    #[test]
    fn recovery_code_display_groups_by_four() {
        assert_eq!(display_code(4, "K7QM2XZ9TRPWD3H"), "4K7Q-M2XZ-9TRP-WD3H");
    }

    // ---- T4: the service over in-memory stores ----

    use sigillr_model::{FixedClock, MemoryAuditSink};
    use sigillr_pki::LocalSealer;

    const TEST_SEAL_KEY: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";

    /// A local AES-GCM sealer that reports itself as a KMS, standing in for Transit.
    struct TestKms(LocalSealer);

    #[async_trait]
    impl Sealer for TestKms {
        fn kind(&self) -> SealerKind {
            SealerKind::Kms
        }
        async fn seal(
            &self,
            purpose: SealPurpose,
            context: &[u8],
            plaintext: &[u8],
        ) -> Result<Sealed, SealError> {
            self.0.seal(purpose, context, plaintext).await
        }
        async fn open(
            &self,
            purpose: SealPurpose,
            context: &[u8],
            sealed: &Sealed,
        ) -> Result<Zeroizing<Vec<u8>>, SealError> {
            self.0.open(purpose, context, sealed).await
        }
    }

    struct Rig {
        sealer: Box<dyn Sealer>,
        codes: MemoryCodeStore,
        attempts: MemoryAttemptStore,
        cfg: SecondFactorConfig,
        clock: Arc<FixedClock>,
        audit: MemoryAuditSink,
        slow: Arc<Semaphore>,
        passkeys: crate::passkey::MemoryPasskeyStore,
        passkey_cfg: crate::passkey::PasskeyConfig,
    }

    impl Rig {
        fn new(kms: bool) -> Rig {
            let local = LocalSealer::from_base64(TEST_SEAL_KEY).unwrap();
            let sealer: Box<dyn Sealer> = if kms {
                Box::new(TestKms(local))
            } else {
                Box::new(local)
            };
            let cfg = SecondFactorConfig {
                // Cheap hashes for unit tests; the default cost is pinned by recovery_codes_slow_hashed.
                hash: RecoveryHashParams {
                    m_kib: 64,
                    t: 1,
                    p: 1,
                },
                ..SecondFactorConfig::default()
            };
            Rig {
                sealer,
                codes: MemoryCodeStore::default(),
                attempts: MemoryAttemptStore::default(),
                cfg,
                clock: FixedClock::new(OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap()),
                audit: MemoryAuditSink::new(),
                slow: Arc::new(Semaphore::new(DEFAULT_SLOW_HASH_CONCURRENCY)),
                passkeys: crate::passkey::MemoryPasskeyStore::default(),
                passkey_cfg: crate::passkey::PasskeyConfig::default(),
            }
        }

        fn sf(&self) -> SecondFactor<'_> {
            SecondFactor {
                sealer: self.sealer.as_ref(),
                codes: &self.codes,
                attempts: &self.attempts,
                cfg: &self.cfg,
                clock: self.clock.as_ref(),
                audit: &self.audit,
                slow_hash: &self.slow,
                passkeys: &self.passkeys,
                checker: &self.passkey_cfg,
            }
        }

        /// The current code for a base32 secret.
        fn code(&self, secret_b32: &str) -> String {
            let secret = data_encoding::BASE32_NOPAD
                .decode(secret_b32.as_bytes())
                .unwrap();
            format!(
                "{:06}",
                crate::totp::hotp(&secret, crate::totp::step(self.clock.now()))
            )
        }

        /// A code that is not valid now for `secret_b32`.
        fn wrong(&self, secret_b32: &str) -> String {
            let good = self.code(secret_b32);
            let n: u32 = good.parse().unwrap();
            format!("{:06}", (n + 500_000) % 1_000_000)
        }

        async fn enrol(&self, user: &UserId) -> (String, Vec<String>) {
            let e = self.sf().begin_enrolment(user).await.unwrap();
            let b32 = e.secret_b32.to_string();
            let codes = self
                .sf()
                .confirm_enrolment(user, &self.code(&b32))
                .await
                .unwrap();
            (b32, codes.to_vec())
        }
    }

    fn alice() -> UserId {
        UserId::from_registry("alice").unwrap()
    }

    #[tokio::test]
    async fn enrolment_needs_a_kms_sealer() {
        let rig = Rig::new(false);
        assert!(matches!(
            rig.sf().begin_enrolment(&alice()).await,
            Err(FactorError::KmsRequired)
        ));
        assert!(
            rig.codes
                .pending_secret(&alice(), rig.clock.now())
                .await
                .unwrap()
                .is_none(),
            "no row"
        );
    }

    #[tokio::test]
    async fn enrolment_shows_once_and_confirms_once() {
        let rig = Rig::new(true);
        let u = alice();
        let e = rig.sf().begin_enrolment(&u).await.unwrap();
        assert!(e.qr_svg.contains("<svg"));
        assert_eq!(e.secret_b32.len(), 32, "160 bits in base32");
        assert!(e.uri.starts_with("otpauth://totp/Sigillr:alice?secret="));
        let pending = rig
            .codes
            .pending_secret(&u, rig.clock.now())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            pending.key_id,
            format!("{}:transit/sigillr-totp", sigillr_pki::seal::LOCAL_SCHEME)
        );
        assert!(
            !pending
                .ct
                .windows(8)
                .any(|w| e.secret_b32.as_bytes().windows(8).any(|s| s == w))
        );

        // A second begin replaces the secret: the first one is never confirmable.
        let e2 = rig.sf().begin_enrolment(&u).await.unwrap();
        assert_ne!(*e.secret_b32, *e2.secret_b32);
        assert!(matches!(
            rig.sf()
                .confirm_enrolment(&u, &rig.code(&e.secret_b32))
                .await,
            Err(FactorError::WrongCode)
        ));
        let codes = rig
            .sf()
            .confirm_enrolment(&u, &rig.code(&e2.secret_b32))
            .await
            .unwrap();
        assert_eq!(codes.len(), RECOVERY_CODES);
        let st = rig.sf().status(&u).await.unwrap();
        assert!(st.enrolled());
        assert_eq!(st.codes_left, 10);
        assert!(matches!(
            rig.sf().begin_enrolment(&u).await,
            Err(FactorError::AlreadyEnrolled)
        ));
        assert!(matches!(
            rig.sf()
                .confirm_enrolment(&u, &rig.code(&e2.secret_b32))
                .await,
            Err(FactorError::AlreadyEnrolled)
        ));
        assert!(
            rig.audit
                .events()
                .iter()
                .any(|ev| ev.kind == "second_factor.enrolled")
        );
    }

    #[tokio::test]
    async fn confirm_without_pending_or_after_expiry() {
        let rig = Rig::new(true);
        let u = alice();
        assert!(matches!(
            rig.sf().confirm_enrolment(&u, "123456").await,
            Err(FactorError::NoPendingEnrolment)
        ));
        let e = rig.sf().begin_enrolment(&u).await.unwrap();
        rig.clock.advance(DEFAULT_ENROL_TTL);
        assert!(matches!(
            rig.sf()
                .confirm_enrolment(&u, &rig.code(&e.secret_b32))
                .await,
            Err(FactorError::NoPendingEnrolment)
        ));
    }

    #[tokio::test]
    async fn verify_totp_refuses_replay_and_unenrolled() {
        let rig = Rig::new(true);
        let u = alice();
        assert!(matches!(
            rig.sf()
                .verify_totp(&u, AttemptScope::Signed, "123456")
                .await,
            Err(FactorError::NotEnrolled)
        ));
        let (b32, _) = rig.enrol(&u).await;
        // The confirm's own code cannot be used again.
        assert!(matches!(
            rig.sf()
                .verify_totp(&u, AttemptScope::Signed, &rig.code(&b32))
                .await,
            Err(FactorError::WrongCode)
        ));
        rig.clock.advance(Duration::seconds(30));
        let code = rig.code(&b32);
        rig.sf()
            .verify_totp(&u, AttemptScope::Signed, &code)
            .await
            .unwrap();
        assert!(matches!(
            rig.sf().verify_totp(&u, AttemptScope::Signed, &code).await,
            Err(FactorError::WrongCode)
        ));
    }

    #[tokio::test]
    async fn totp_accepts_current_step_when_previous_step_collides() {
        // Steps C-1 and C share a code for this secret (found by search); FEAT-032 T10.
        const SECRET: &[u8] = b"12345678901234567890";
        const C: u64 = 62_075_369;
        assert_eq!(
            crate::totp::hotp(SECRET, C - 1),
            crate::totp::hotp(SECRET, C)
        );
        let at = |step: u64| {
            OffsetDateTime::from_unix_timestamp(i64::try_from(step * 30).unwrap() + 1).unwrap()
        };
        let rig = Rig::new(true);
        let u = alice();
        // Enrol this known secret, sealed as begin_enrolment seals it, confirmed well before C.
        rig.clock.set(at(C - 10));
        let sealed = rig
            .sealer
            .seal(SealPurpose::TotpSecret, u.as_str().as_bytes(), SECRET)
            .await
            .unwrap();
        let stored = SealedSecret {
            key_id: format!("{}:{}", sealed.scheme, rig.cfg.key_ref),
            ct: sealed.bytes,
        };
        let now = rig.clock.now();
        rig.codes
            .upsert_enrolment(&u, &stored, now, now + rig.cfg.enrol_ttl)
            .await
            .unwrap();
        let b32 = data_encoding::BASE32_NOPAD.encode(SECRET);
        rig.sf()
            .confirm_enrolment(&u, &rig.code(&b32))
            .await
            .unwrap();

        let code = format!("{:06}", crate::totp::hotp(SECRET, C));
        // At C-1 the code is accepted for step C-1.
        rig.clock.set(at(C - 1));
        rig.sf()
            .verify_totp(&u, AttemptScope::Signed, &code)
            .await
            .unwrap();
        // At C step C-1 is used, so the same code is accepted for step C, once.
        rig.clock.set(at(C));
        rig.sf()
            .verify_totp(&u, AttemptScope::Signed, &code)
            .await
            .unwrap();
        assert!(matches!(
            rig.sf().verify_totp(&u, AttemptScope::Signed, &code).await,
            Err(FactorError::WrongCode)
        ));
    }

    #[tokio::test]
    async fn recovery_codes_single_use_and_normalised() {
        let rig = Rig::new(true);
        let u = alice();
        let (_, codes) = rig.enrol(&u).await;
        // Lower case, spaces instead of hyphens, and O/I/L typed for 0/1 all match.
        let typed = codes[3]
            .to_lowercase()
            .replace('-', " ")
            .replace('0', "o")
            .replace('1', "l");
        let used = rig
            .sf()
            .verify_recovery_code(&u, AttemptScope::Signed, &typed)
            .await
            .unwrap();
        assert_eq!(used.slot, 3);
        assert_eq!(rig.sf().status(&u).await.unwrap().codes_left, 9);
        assert!(matches!(
            rig.sf()
                .verify_recovery_code(&u, AttemptScope::Signed, &codes[3])
                .await,
            Err(FactorError::WrongCode)
        ));
        rig.sf().release_recovery_code(used).await.unwrap();
        rig.sf()
            .verify_recovery_code(&u, AttemptScope::Signed, &codes[3])
            .await
            .unwrap();
        // Another code's random part under this slot does not verify.
        let mut forged = codes[4].clone();
        forged.replace_range(0..1, "5");
        assert!(matches!(
            rig.sf()
                .verify_recovery_code(&u, AttemptScope::Signed, &forged)
                .await,
            Err(FactorError::WrongCode)
        ));
    }

    /// FEAT-033 R-5: a code verifies once and fails the second time with `WrongCode`; two
    /// concurrent verifies of one code give exactly one success; a released code verifies again.
    #[tokio::test]
    async fn recovery_code_single_use() {
        let rig = Rig::new(true);
        let u = alice();
        let (_, codes) = rig.enrol(&u).await;
        let sf = rig.sf();
        sf.verify_recovery_code(&u, AttemptScope::Recovery, &codes[0])
            .await
            .unwrap();
        assert!(matches!(
            sf.verify_recovery_code(&u, AttemptScope::Recovery, &codes[0])
                .await,
            Err(FactorError::WrongCode)
        ));

        let (a, b) = tokio::join!(
            sf.verify_recovery_code(&u, AttemptScope::Recovery, &codes[1]),
            sf.verify_recovery_code(&u, AttemptScope::Recovery, &codes[1]),
        );
        let ok: Vec<RecoveryCodeUse> = [a, b].into_iter().filter_map(Result::ok).collect();
        assert_eq!(ok.len(), 1, "exactly one of two concurrent uses succeeds");

        sf.release_recovery_code(ok[0].clone()).await.unwrap();
        sf.verify_recovery_code(&u, AttemptScope::Recovery, &codes[1])
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn totp_and_recovery_share_one_counter() {
        let rig = Rig::new(true);
        let u = alice();
        let (b32, codes) = rig.enrol(&u).await;
        rig.clock.advance(Duration::seconds(30));
        for _ in 0..3 {
            assert!(matches!(
                rig.sf()
                    .verify_totp(&u, AttemptScope::Signed, &rig.wrong(&b32))
                    .await,
                Err(FactorError::WrongCode)
            ));
        }
        // A malformed recovery code is refused without counting.
        assert!(matches!(
            rig.sf()
                .verify_recovery_code(&u, AttemptScope::Signed, "not a code")
                .await,
            Err(FactorError::WrongCode)
        ));
        // Two well-formed wrong recovery codes: the fourth failure, then the fifth, which locks.
        assert!(matches!(
            rig.sf()
                .verify_recovery_code(&u, AttemptScope::Signed, "0AAA-AAAA-AAAA-AAAA")
                .await,
            Err(FactorError::WrongCode)
        ));
        assert!(matches!(
            rig.sf()
                .verify_recovery_code(&u, AttemptScope::Signed, "1AAA-AAAA-AAAA-AAAA")
                .await,
            Err(FactorError::Locked { .. })
        ));
        assert!(
            rig.audit
                .events()
                .iter()
                .any(|ev| ev.kind == "second_factor.locked")
        );
        // Locked: the right codes are refused without being checked.
        let until = match rig
            .sf()
            .verify_totp(&u, AttemptScope::Signed, &rig.code(&b32))
            .await
        {
            Err(FactorError::Locked { until }) => until,
            other => panic!("expected Locked, got {other:?}"),
        };
        assert_eq!(until, rig.clock.now() + DEFAULT_LOCKOUT);
        assert!(matches!(
            rig.sf()
                .verify_recovery_code(&u, AttemptScope::Signed, &codes[0])
                .await,
            Err(FactorError::Locked { .. })
        ));
        assert_eq!(
            rig.sf().status(&u).await.unwrap().codes_left,
            10,
            "no code was spent"
        );
        // The recovery form's own counter is separate.
        rig.sf()
            .verify_recovery_code(&u, AttemptScope::Recovery, &codes[0])
            .await
            .unwrap();
        // After the lockout the right code is accepted, and the counter is cleared.
        rig.clock.advance(DEFAULT_LOCKOUT + Duration::seconds(1));
        rig.sf()
            .verify_totp(&u, AttemptScope::Signed, &rig.code(&b32))
            .await
            .unwrap();
        assert_eq!(
            rig.attempts
                .locked_until(&AttemptScope::Signed.subject(&u), rig.clock.now())
                .await
                .unwrap(),
            None
        );
    }

    #[tokio::test]
    async fn wrong_confirm_codes_lock_enrolment() {
        let rig = Rig::new(true);
        let u = alice();
        let e = rig.sf().begin_enrolment(&u).await.unwrap();
        for _ in 1..DEFAULT_MAX_FAILURES {
            assert!(matches!(
                rig.sf()
                    .confirm_enrolment(&u, &rig.wrong(&e.secret_b32))
                    .await,
                Err(FactorError::WrongCode)
            ));
        }
        assert!(matches!(
            rig.sf()
                .confirm_enrolment(&u, &rig.wrong(&e.secret_b32))
                .await,
            Err(FactorError::Locked { .. })
        ));
        assert!(matches!(
            rig.sf()
                .confirm_enrolment(&u, &rig.code(&e.secret_b32))
                .await,
            Err(FactorError::Locked { .. })
        ));
        // A new window starts 16 minutes after the first failure.
        rig.clock.advance(Duration::minutes(16));
        // The pending row expired meanwhile (10 min), so start again; the right code now works.
        let e = rig.sf().begin_enrolment(&u).await.unwrap();
        rig.sf()
            .confirm_enrolment(&u, &rig.code(&e.secret_b32))
            .await
            .unwrap();
    }

    /// A code of the wrong shape is refused without counting; a well-formed wrong code and a
    /// replayed step each count.
    #[tokio::test]
    async fn malformed_code_does_not_count() {
        let rig = Rig::new(true);
        let u = alice();
        let (b32, _) = rig.enrol(&u).await;
        let subject = AttemptScope::Signed.subject(&u);
        let failures = |rig: &Rig| {
            rig.attempts
                .rows
                .lock()
                .unwrap()
                .get(&subject)
                .map_or(0, |r| r.0)
        };
        // Far more malformed codes than the limit: none counts, nothing locks.
        for _ in 0..DEFAULT_MAX_FAILURES * 2 {
            for bad in ["12345", "1234567", "12a456", "１２３４５６", ""] {
                assert!(matches!(
                    rig.sf().verify_totp(&u, AttemptScope::Signed, bad).await,
                    Err(FactorError::WrongCode)
                ));
            }
            for bad in [
                "4K7Q-M2XZ-9TRP-WD3",
                "AK7Q-M2XZ-9TRP-WD3H",
                "4K7Q-M2XZ-9TRP-WD3U",
            ] {
                assert!(matches!(
                    rig.sf()
                        .verify_recovery_code(&u, AttemptScope::Signed, bad)
                        .await,
                    Err(FactorError::WrongCode)
                ));
            }
        }
        assert_eq!(failures(&rig), 0);
        // The confirm's own step replayed counts.
        assert!(matches!(
            rig.sf()
                .verify_totp(&u, AttemptScope::Signed, &rig.code(&b32))
                .await,
            Err(FactorError::WrongCode)
        ));
        assert_eq!(failures(&rig), 1);
        // A well-formed wrong TOTP code counts, and so does a well-formed wrong recovery code.
        assert!(matches!(
            rig.sf()
                .verify_totp(&u, AttemptScope::Signed, &rig.wrong(&b32))
                .await,
            Err(FactorError::WrongCode)
        ));
        assert!(matches!(
            rig.sf()
                .verify_recovery_code(&u, AttemptScope::Signed, "2AAA-AAAA-AAAA-AAAA")
                .await,
            Err(FactorError::WrongCode)
        ));
        assert_eq!(failures(&rig), 3);
        // A malformed code at confirmation does not count either.
        let v = UserId::from_registry("bob").unwrap();
        rig.sf().begin_enrolment(&v).await.unwrap();
        for _ in 0..DEFAULT_MAX_FAILURES * 2 {
            assert!(matches!(
                rig.sf().confirm_enrolment(&v, "abcdef").await,
                Err(FactorError::WrongCode)
            ));
        }
        assert_eq!(
            rig.attempts
                .locked_until(&AttemptScope::Signed.subject(&v), rig.clock.now())
                .await
                .unwrap(),
            None
        );
    }

    /// The failure that reaches the limit answers `Locked { until }`, not `WrongCode`.
    #[tokio::test]
    async fn locking_attempt_answers_locked() {
        let rig = Rig::new(true);
        let u = alice();
        let (b32, _) = rig.enrol(&u).await;
        rig.clock.advance(Duration::seconds(30));
        for _ in 1..DEFAULT_MAX_FAILURES {
            assert!(matches!(
                rig.sf()
                    .verify_totp(&u, AttemptScope::Signed, &rig.wrong(&b32))
                    .await,
                Err(FactorError::WrongCode)
            ));
        }
        assert!(
            !rig.audit
                .events()
                .iter()
                .any(|ev| ev.kind == "second_factor.locked")
        );
        match rig
            .sf()
            .verify_totp(&u, AttemptScope::Signed, &rig.wrong(&b32))
            .await
        {
            Err(FactorError::Locked { until }) => {
                assert_eq!(until, rig.clock.now() + DEFAULT_LOCKOUT);
            }
            other => panic!("expected Locked, got {other:?}"),
        }
        assert!(
            rig.audit
                .events()
                .iter()
                .any(|ev| ev.kind == "second_factor.locked")
        );
    }

    #[test]
    fn recovery_code_input_is_normalised() {
        let (slot, body) = normalise_recovery_code(" 4k7q-m2xz 9trp-wd3h ").unwrap();
        assert_eq!((slot, body.as_str()), (4, "K7QM2XZ9TRPWD3H"));
        assert_eq!(normalise_recovery_code("Oabc-defg-hjkm-npqr").unwrap().0, 0);
        assert!(
            normalise_recovery_code("4K7Q-M2XZ-9TRP-WD3").is_none(),
            "too short"
        );
        assert!(
            normalise_recovery_code("AK7Q-M2XZ-9TRP-WD3H").is_none(),
            "no slot digit"
        );
        assert!(
            normalise_recovery_code("4K7Q-M2XZ-9TRP-WD3U").is_none(),
            "U is not Crockford"
        );
    }

    // ---- FTR-010: the shape/checked boundary of the passkey proof path ----

    mod passkey_boundary {
        use std::sync::atomic::Ordering;

        use sigillr_model::UserId;
        use sigillr_testkit::webauthn::SoftAuthenticator;
        use time::Duration;

        use crate::passkey::PasskeyStore as _;
        use crate::passkey::rig::{Rig, SESSION, bend, bend_client_data};
        use crate::second_factor::FactorError;

        fn user(n: u32) -> UserId {
            UserId::from_registry(&format!("pk-user-{n}")).unwrap()
        }

        /// A rig with `u` holding TOTP and the passkey `a`.
        async fn rig(limit: u32, a: &SoftAuthenticator) -> (Rig, UserId) {
            let r = Rig::new(true, limit);
            let u = user(1);
            r.totp(&u).await;
            r.enrol(&u, a).await;
            (r, u)
        }

        /// Unparseable answers, every one naming the page's challenge where it names one.
        fn unparseable(good: &str) -> Vec<String> {
            vec![
                "{}".to_owned(),
                "not json".to_owned(),
                String::new(),
                good.replace("\"signature\":\"", "\"signature\":\"!"),
                good[..good.len() / 2].to_owned(),
                format!("{good}{}", " ".repeat(16_384)),
                bend(good, "userHandle", |b| b.resize(65, 0)),
                bend(good, "authenticatorData", |b| b.truncate(10)),
                bend(good, "authenticatorData", |b| b[32] |= 0x40),
                bend(good, "authenticatorData", |b| {
                    // ED set with an indefinite-length map.
                    b[32] |= 0x80;
                    b.extend_from_slice(&[0xbf, 0xff]);
                }),
                bend(good, "signature", |b| b.clear()),
                bend_client_data(good, |c| c.replace("\"challenge\"", "\"challengf\"")),
            ]
        }

        #[tokio::test]
        async fn unparseable_answers_never_lock_or_look_up() {
            let limit = 5;
            let mut a = SoftAuthenticator::new_es256();
            let (r, u) = rig(limit, &a).await;
            let good = r.good(&u, &mut a, SESSION).await;
            r.reset_spies();
            let corpus = unparseable(&good);
            for i in 0..(10 * limit as usize) {
                let bad = &corpus[i % corpus.len()];
                assert!(
                    matches!(
                        r.answer(&u, bad, SESSION).await,
                        Err(FactorError::WrongCode)
                    ),
                    "corpus item {}",
                    i % corpus.len()
                );
            }
            assert_eq!(r.failures(), 0, "record_failure never called");
            assert_eq!(
                r.store.calls(),
                0,
                "no challenge take, lookup or handle read"
            );
            assert_eq!(r.checks(), 0, "no check ran");
            assert_eq!(
                r.store.inner.challenges(),
                1,
                "the page's challenge is still there"
            );
            r.answer(&u, &good, SESSION)
                .await
                .expect("a correct answer afterwards succeeds");
        }

        #[tokio::test]
        async fn well_formed_wrong_answers_each_count_and_lock() {
            let limit = 25;
            let mut a = SoftAuthenticator::new_es256();
            let (r, u) = rig(limit, &a).await;
            let v = user(2);
            let mut b = SoftAuthenticator::new_es256();
            r.totp(&v).await;
            r.enrol(&v, &b).await;
            let mut c = SoftAuthenticator::new_es256().with_counter(5);
            let c_id = r.enrol(&u, &c).await;
            r.store.inner.set_count(c_id, 5, 1_000).await.unwrap();
            let handle = r.handle(&u).await;
            const KINDS: usize = 19;
            let mut last = String::new();
            let mut answered = 0u32;
            let mut kind = 0usize;
            loop {
                let opts = r.options(SESSION).await;
                let resp = match kind % KINDS {
                    0 => SoftAuthenticator::new_es256().get(&opts, &handle),
                    1 => b.get(&opts, &handle),
                    2 => {
                        let never = data_encoding::BASE64URL_NOPAD
                            .encode(&sigillr_pki::crypto::random_bytes::<32>());
                        a.get(
                            &format!(r#"{{"rpId":"example.org","challenge":"{never}"}}"#),
                            &handle,
                        )
                    }
                    3 => {
                        let resp = a.get(&opts, &handle);
                        r.clock.advance(Duration::minutes(6));
                        resp
                    }
                    4 => last.clone(),
                    5 => a.get(&r.options("session-b").await, &handle),
                    6 => bend_client_data(&a.get(&opts, &handle), |c| {
                        c.replace("webauthn.get", "webauthn.create")
                    }),
                    7 => {
                        let resp = a.origin("https://evil.example").get(&opts, &handle);
                        a.origin("https://example.org");
                        resp
                    }
                    8 => bend_client_data(&a.get(&opts, &handle), |c| {
                        c.replace("\"crossOrigin\":false", "\"crossOrigin\":true")
                    }),
                    9 => bend_client_data(&a.get(&opts, &handle), |c| {
                        c.replace('}', ",\"topOrigin\":\"https://example.com\"}")
                    }),
                    10 => {
                        let resp = a.rp_id("evil.example").get(&opts, &handle);
                        a.rp_id("example.org");
                        resp
                    }
                    11 => a.flags(false, true, false, false).get(&opts, &handle),
                    12 => a.flags(true, false, false, false).get(&opts, &handle),
                    13 => a.flags(true, true, false, true).get(&opts, &handle),
                    14 => {
                        a.flags(true, true, false, false);
                        let resp = a.user_handle(None).get(&opts, &handle);
                        a.user_handle(Some(handle.clone()));
                        resp
                    }
                    15 => {
                        let resp = a.user_handle(Some(vec![1; 32])).get(&opts, &handle);
                        a.user_handle(Some(handle.clone()));
                        resp
                    }
                    16 => a.tamper_signature().get(&opts, &handle),
                    17 => c.get(&opts, &handle),
                    _ => {
                        r.store.lose_cas.store(true, Ordering::SeqCst);
                        a.get(&opts, &handle)
                    }
                };
                // The page's own challenge stays unanswered by the kinds that answer another.
                let before = r.failures();
                let out = r.answer(&u, &resp, SESSION).await;
                r.store.lose_cas.store(false, Ordering::SeqCst);
                assert_eq!(
                    r.failures(),
                    before + 1,
                    "kind {} counts once",
                    kind % KINDS
                );
                answered += 1;
                if answered == limit {
                    assert!(
                        matches!(out, Err(FactorError::Locked { .. })),
                        "the limit locks"
                    );
                    break;
                }
                assert!(
                    matches!(out, Err(FactorError::WrongCode)),
                    "kind {}: {out:?}",
                    kind % KINDS
                );
                if kind.is_multiple_of(KINDS) {
                    last = resp;
                }
                kind += 1;
            }
            assert!(
                r.audit
                    .events()
                    .iter()
                    .any(|e| e.kind == "second_factor.locked")
            );
            let (calls, checks) = (r.store.calls(), r.checks());
            let good = r.good(&u, &mut a, SESSION).await;
            assert!(matches!(
                r.answer(&u, &good, SESSION).await,
                Err(FactorError::Locked { .. })
            ));
            assert_eq!(
                (r.store.calls(), r.checks()),
                (calls, checks),
                "locked: no spy reached"
            );
        }

        #[tokio::test]
        async fn challenge_consumed_by_first_well_formed_answer() {
            let mut a = SoftAuthenticator::new_es256();
            let (r, u) = rig(20, &a).await;
            let handle = r.handle(&u).await;
            let opts = r.options(SESSION).await;
            let wrong = a.tamper_signature().get(&opts, &handle);
            assert!(matches!(
                r.answer(&u, &wrong, SESSION).await,
                Err(FactorError::WrongCode)
            ));
            assert_eq!(
                (r.failures(), r.store.inner.challenges()),
                (1, 0),
                "counted and consumed"
            );
            let right = a.get(&opts, &handle);
            assert!(matches!(
                r.answer(&u, &right, SESSION).await,
                Err(FactorError::WrongCode)
            ));
            assert_eq!(r.failures(), 2, "the used challenge counts");
        }

        #[tokio::test]
        async fn unparseable_answer_leaves_challenge() {
            let mut a = SoftAuthenticator::new_es256();
            let (r, u) = rig(20, &a).await;
            let good = r.good(&u, &mut a, SESSION).await;
            let bad = bend(&good, "authenticatorData", |b| b.truncate(10));
            assert!(matches!(
                r.answer(&u, &bad, SESSION).await,
                Err(FactorError::WrongCode)
            ));
            assert_eq!((r.failures(), r.store.inner.challenges()), (0, 1));
            r.answer(&u, &good, SESSION)
                .await
                .expect("the challenge is still takeable");
        }

        #[tokio::test]
        async fn other_session_answer_leaves_challenge() {
            let mut a = SoftAuthenticator::new_es256();
            let (r, u) = rig(20, &a).await;
            let good = r.good(&u, &mut a, SESSION).await;
            assert!(matches!(
                r.answer(&u, &good, "session-b").await,
                Err(FactorError::WrongCode)
            ));
            assert_eq!((r.failures(), r.store.inner.challenges()), (1, 1));
            let proof = r
                .answer(&u, &good, SESSION)
                .await
                .expect("its own session takes it");
            assert_eq!(proof.method(), crate::FactorMethod::Passkey);
        }
    }
}
