//! The login check: every request to the certificate host is a fresh certificate login.
//!
//! [`LoginCheck::certificate`] checks a presented certificate on its own (sign-up, the key claim,
//! recovery); [`LoginCheck::login`] adds the binding, key and identity status from the index.
//! No session state exists.

use std::sync::Arc;

use async_trait::async_trait;
use http::StatusCode;
use sigillr_index::{Index, IndexError, KeyAnswer};
use sigillr_model::{
    Clock, EffectiveKeyStatus, Fingerprint, IdentityStatus, Issuer, KeyStatus as RecordStatus,
    KeyType, LifecyclePolicy, Proofing, UserId,
};
use sigillr_pki::revocation::CaStatus;
use sigillr_pki::{
    CertError, CertKind, ClientCert, PresentedChain, TrustAnchors, TrustError, VerifiedIssuer,
    parse_client_cert,
};
use time::OffsetDateTime;

use crate::binding::{BindingLife, NoLife};

/// Why a certificate login was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    /// No client certificate was presented.
    NoCertificate,
    /// The certificate does not parse, or a self-signed one does not verify.
    Malformed,
    /// The key type is not supported (including RSA below 2048 bits).
    UnsupportedKey,
    /// The certificate is not valid yet.
    NotYetValid {
        /// Start of validity.
        not_before: OffsetDateTime,
    },
    /// The certificate's validity has ended.
    Expired {
        /// End of validity.
        not_after: OffsetDateTime,
    },
    /// A CA-issued certificate whose issuer is not accepted.
    IssuerNotAccepted,
    /// A certificate from a public CA marked for server authentication: not a personal
    /// identity (FTR-012 R-2).
    ServerCertificate,
    /// The key is not bound to any identity.
    NotBound,
    /// The bound key was revoked in the registry.
    KeyRevoked,
    /// The bound key's record has expired.
    KeyExpired {
        /// The key record's end of validity.
        not_after: OffsetDateTime,
    },
    /// The identity is neither active nor in its cancellation window.
    IdentityNotActive,
    /// No fresh revocation answer for a CA-issued certificate (FEAT-017).
    RevocationUnknown,
    /// The issuing CA revoked the certificate (FEAT-017).
    RevokedByCa,
    /// The issuing CA put the certificate, or the key's recorded certificate, on hold: the key
    /// is suspended while the hold lasts (FTR-013). Nothing is published.
    HeldByCa,
    /// The index cannot be reached: login fails closed, never treating an unknown key as bound.
    Unavailable,
    /// The key record has expired, and the presented certificate renews it (FTR-011).
    RenewalNeeded {
        /// The key record's end of validity.
        recorded_not_after: OffsetDateTime,
        /// The presented certificate's end of validity.
        presented_not_after: OffsetDateTime,
    },
    /// The presented certificate does not extend its key's recorded validity (FTR-011).
    NotRenewable,
    /// The key's binding has lapsed and a refresh cannot confirm it (FTR-022).
    KeyLapsed {
        /// The binding's end.
        since: OffsetDateTime,
    },
    /// The key belongs to a parked identity (FTR-022).
    IdentityParked {
        /// When the identity was parked.
        since: OffsetDateTime,
        /// The key's last status: lapsed, expired or revoked.
        last_status: EffectiveKeyStatus,
    },
}

/// The key status a refusal reports (`key_status` in the JSON body).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyStatus {
    /// The certificate or key record has expired.
    Expired,
    /// The key or certificate is revoked.
    Revoked,
    /// The revocation status is not known.
    Unknown,
    /// The key is suspended by its CA's hold (FTR-013).
    Suspended,
    /// The key's binding has lapsed (FTR-022).
    Lapsed,
}

impl KeyStatus {
    /// The wire spelling.
    pub fn as_str(self) -> &'static str {
        match self {
            KeyStatus::Expired => "expired",
            KeyStatus::Revoked => "revoked",
            KeyStatus::Unknown => "unknown",
            KeyStatus::Suspended => "suspended",
            KeyStatus::Lapsed => "lapsed",
        }
    }
}

impl Refusal {
    /// The `error` code of the JSON body.
    pub fn code(&self) -> &'static str {
        match self {
            Refusal::NoCertificate => "no_certificate",
            Refusal::Malformed | Refusal::UnsupportedKey => "certificate_unusable",
            Refusal::NotYetValid { .. } => "certificate_not_yet_valid",
            Refusal::Expired { .. } | Refusal::KeyExpired { .. } => "certificate_expired",
            Refusal::IssuerNotAccepted => "issuer_not_accepted",
            Refusal::ServerCertificate => "server_certificate",
            Refusal::NotBound => "not_registered",
            Refusal::KeyRevoked | Refusal::RevokedByCa => "key_revoked",
            Refusal::IdentityNotActive => "identity_not_active",
            Refusal::RevocationUnknown => "certificate_status_unknown",
            Refusal::HeldByCa => "certificate_on_hold",
            Refusal::Unavailable => "service_unavailable",
            Refusal::RenewalNeeded { .. } => "renewal_required",
            Refusal::NotRenewable => "not_renewable",
            Refusal::KeyLapsed { .. } => "key_lapsed",
            Refusal::IdentityParked { .. } => "identity_parked",
        }
    }

    /// The `key_status` of the JSON body, where the refusal has one.
    pub fn key_status(&self) -> Option<KeyStatus> {
        match self {
            Refusal::Expired { .. }
            | Refusal::KeyExpired { .. }
            | Refusal::RenewalNeeded { .. } => Some(KeyStatus::Expired),
            Refusal::KeyRevoked | Refusal::RevokedByCa => Some(KeyStatus::Revoked),
            Refusal::RevocationUnknown => Some(KeyStatus::Unknown),
            Refusal::HeldByCa => Some(KeyStatus::Suspended),
            Refusal::KeyLapsed { .. } => Some(KeyStatus::Lapsed),
            Refusal::IdentityParked { last_status, .. } => match last_status {
                EffectiveKeyStatus::Lapsed => Some(KeyStatus::Lapsed),
                EffectiveKeyStatus::Expired => Some(KeyStatus::Expired),
                EffectiveKeyStatus::Revoked => Some(KeyStatus::Revoked),
                EffectiveKeyStatus::Active | EffectiveKeyStatus::NotYetValid => None,
            },
            _ => None,
        }
    }

    /// The HTTP status: 503 when the answer may change on retry, 403 otherwise.
    pub fn http_status(&self) -> StatusCode {
        match self {
            Refusal::RevocationUnknown | Refusal::Unavailable => StatusCode::SERVICE_UNAVAILABLE,
            _ => StatusCode::FORBIDDEN,
        }
    }
}

/// A presented certificate that passed [`LoginCheck::certificate`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckedCert {
    /// What sigillr reads from it.
    pub cert: ClientCert,
    /// The verified issuer, for a CA-issued certificate.
    pub issuer: Option<VerifiedIssuer>,
}

/// Something a logged-in page tells the person. FEAT-033 and FEAT-036 add more variants.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum LoginNotice {
    /// The identity has no second factor; `/me` offers enrolment (FEAT-032, Q-34).
    SecondFactorMissing,
    /// A recovery is pending: every logged-in page shows it with a Cancel button (FEAT-033).
    PendingRecovery(crate::recovery::PendingRecovery),
    /// The presented certificate renews its key's recorded validity: `/me` offers
    /// `/keys/renew` (FTR-011). Nothing is published until the person confirms it there.
    RenewalAvailable(RenewalOffer),
    /// A disable waits for its deadline: `/me` shows it with a Cancel button (FEAT-036).
    PendingDisable {
        /// When the disable takes effect.
        effective_at: OffsetDateTime,
    },
    /// This login confirmed the key's binding until `until` (FTR-022).
    BindingConfirmed {
        /// The new binding end.
        until: OffsetDateTime,
    },
    /// The identity is a provisional registration, not published yet (FTR-022).
    Provisional {
        /// From when a login publishes it.
        confirmable_at: OffsetDateTime,
        /// When it is deleted unless published.
        expires_at: OffsetDateTime,
    },
}

/// A presented certificate over a bound key that would extend the key record's validity
/// (FTR-011): the same SubjectPublicKeyInfo, a later end, from any accepted issuer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenewalOffer {
    /// The key.
    pub fingerprint: Fingerprint,
    /// The key record's end of validity.
    pub recorded_not_after: OffsetDateTime,
    /// The presented certificate's end of validity, the record's after the renewal.
    pub presented_not_after: OffsetDateTime,
    /// The key record's issuer.
    pub recorded_issuer: Issuer,
    /// The presented certificate's issuer, the record's after the renewal.
    pub presented_issuer: Issuer,
}

/// A certificate that may renew its key (from [`LoginCheck::renewal`]), for `/keys/renew`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenewalCandidate {
    /// The identity the key is bound to.
    pub user_id: UserId,
    /// What the renewal changes.
    pub offer: RenewalOffer,
    /// The presented certificate, checked.
    pub checked: CheckedCert,
}

/// The notices for a login of `user`: [`LoginNotice::SecondFactorMissing`] while no second
/// factor is set up. A private store that cannot be read adds no notice (login does not depend
/// on it).
pub async fn login_notices(d: &crate::AccountDeps, user: &UserId) -> Vec<LoginNotice> {
    match crate::second_factor::status(d, user).await {
        Ok(s) if s.enrolled() => Vec::new(),
        Ok(_) => vec![LoginNotice::SecondFactorMissing],
        Err(e) => {
            tracing::warn!(error = %e, "second-factor status unavailable; no login notice");
            Vec::new()
        }
    }
}

/// A request whose certificate is bound to a usable identity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoggedIn {
    /// The identity.
    pub user_id: UserId,
    /// The bound key that logged in.
    pub key_fingerprint: Fingerprint,
    /// SHA-256 of the presented certificate DER.
    pub cert_der_sha256: [u8; 32],
    /// The presented certificate's end of validity.
    pub cert_not_after: OffsetDateTime,
    /// The identity's proofing level.
    pub proofing: Proofing,
    /// When this login was checked.
    pub auth_time: OffsetDateTime,
    /// Notices for the person's pages.
    pub notices: Vec<LoginNotice>,
}

/// The revocation status of a CA-issued certificate. FEAT-017 implements it; [`NoCaChecks`]
/// until then.
#[async_trait]
pub trait RevocationCheck: Send + Sync {
    /// The status of a presented certificate, with an OCSP staple if the request carried one.
    async fn check_presented(
        &self,
        cert: &ClientCert,
        issuer: &VerifiedIssuer,
        staple: Option<&[u8]>,
    ) -> CaStatus;
    /// The status of a bound CA-issued key, from its stored revocation inputs.
    async fn check_bound(&self, fp: &Fingerprint) -> CaStatus;
    /// Whether the bound CA-issued key `fp` is suspended by a hold (a `ca_holds` row, FTR-013).
    /// An unreadable private store is an error, and the login refuses (fail closed, CA-issued
    /// keys only).
    async fn suspended(&self, fp: &Fingerprint) -> Result<bool, ()>;
}

/// No CA revocation source: every CA-issued certificate's status is unknown, so CA-issued
/// logins are refused until FEAT-017 is wired in. Self-signed logins never ask.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoCaChecks;

#[async_trait]
impl RevocationCheck for NoCaChecks {
    async fn check_presented(
        &self,
        _: &ClientCert,
        _: &VerifiedIssuer,
        _: Option<&[u8]>,
    ) -> CaStatus {
        CaStatus::Unknown { tried: vec![] }
    }

    async fn check_bound(&self, _: &Fingerprint) -> CaStatus {
        CaStatus::Unknown { tried: vec![] }
    }

    async fn suspended(&self, _: &Fingerprint) -> Result<bool, ()> {
        Ok(false)
    }
}

/// The key lookup the login check needs from the index (a seam for unit tests).
#[async_trait]
pub(crate) trait KeyLookup: Send + Sync {
    async fn key(&self, fp: &Fingerprint) -> Result<Option<KeyAnswer>, IndexError>;
}

#[async_trait]
impl KeyLookup for Index {
    async fn key(&self, fp: &Fingerprint) -> Result<Option<KeyAnswer>, IndexError> {
        Ok(Index::key(self, fp).await?.0)
    }
}

/// The certificate login check.
pub struct LoginCheck {
    index: Arc<dyn KeyLookup>,
    trust: Arc<TrustAnchors>,
    revocation: Arc<dyn RevocationCheck>,
    clock: Arc<dyn Clock>,
    life: Arc<dyn BindingLife>,
}

impl std::fmt::Debug for LoginCheck {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LoginCheck").finish_non_exhaustive()
    }
}

impl LoginCheck {
    /// A login check over the index, the accepted issuers and a revocation source.
    pub fn new(
        index: Index,
        trust: Arc<TrustAnchors>,
        revocation: Arc<dyn RevocationCheck>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self::with_lookup(Arc::new(index), trust, revocation, clock)
    }

    pub(crate) fn with_lookup(
        index: Arc<dyn KeyLookup>,
        trust: Arc<TrustAnchors>,
        revocation: Arc<dyn RevocationCheck>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            index,
            trust,
            revocation,
            clock,
            life: Arc::new(NoLife),
        }
    }

    /// The same check with binding life (FTR-022): confirmation at login, parked keys and
    /// provisional registrations.
    #[must_use]
    pub fn with_life(mut self, life: Arc<dyn BindingLife>) -> LoginCheck {
        self.life = life;
        self
    }

    /// The registry's lifecycle policy, as the binding life read it at start (FTR-022); the
    /// account page and the dashboard read it here.
    pub fn lifecycle_policy(&self) -> Option<LifecyclePolicy> {
        self.life.policy()
    }

    /// Marks `user`'s provisional registration used (after an OpenID Connect sign-in, FTR-022).
    pub async fn mark_used(&self, user: &UserId) {
        self.life.mark_used(user).await;
    }

    /// Checks a presented certificate on its own: present, parseable, valid now, and for a
    /// CA-issued one an accepted issuer and a good revocation status. Used where the key is not
    /// bound yet (sign-up, the key claim, recovery).
    pub async fn certificate(
        &self,
        chain: Option<&PresentedChain>,
        staple: Option<&[u8]>,
    ) -> Result<CheckedCert, Refusal> {
        let chain = chain.ok_or(Refusal::NoCertificate)?;
        let cert = parse_client_cert(chain).map_err(|e| match e {
            CertError::Malformed | CertError::BadSelfSignature => Refusal::Malformed,
            CertError::UnsupportedKey | CertError::WeakRsa { .. } => Refusal::UnsupportedKey,
        })?;
        let now = self.clock.now();
        if now < cert.not_before {
            return Err(Refusal::NotYetValid {
                not_before: cert.not_before,
            });
        }
        if now >= cert.not_after {
            return Err(Refusal::Expired {
                not_after: cert.not_after,
            });
        }
        let issuer = match cert.kind {
            CertKind::SelfSigned => None,
            CertKind::CaIssued => {
                let issuer = self.trust.verify(chain, now).map_err(|e| match e {
                    TrustError::ServerCertificate => Refusal::ServerCertificate,
                    _ => Refusal::IssuerNotAccepted,
                })?;
                ca_status(
                    self.revocation
                        .check_presented(&cert, &issuer, staple)
                        .await,
                )?;
                Some(issuer)
            }
        };
        Ok(CheckedCert { cert, issuer })
    }

    /// A full login: [`Self::certificate`], then the binding, key and identity status from the
    /// index. A revoked key is reported revoked even if it has also expired.
    pub async fn login(
        &self,
        chain: Option<&PresentedChain>,
        staple: Option<&[u8]>,
    ) -> Result<LoggedIn, Refusal> {
        let checked = self.certificate(chain, staple).await?;
        let fp = checked.cert.fingerprint;
        let now = self.clock.now();
        // FTR-022 step 1: a key the index does not know may be parked or provisional.
        let answer = match self.bound(&fp).await {
            Err(Refusal::NotBound) => match self.unbound(&checked, now).await? {
                Unbound::Answer(a) => *a,
                Unbound::Provisional(who) => return Ok(*who),
            },
            other => other?,
        };
        let offer = renewable(&checked, &answer);
        match key_and_identity_usable(&answer, now) {
            Ok(()) => {}
            // FTR-011: an expired record that this certificate renews is a renewal, not a dead end.
            Err(Refusal::KeyExpired { not_after }) if offer.is_some() => {
                return Err(Refusal::RenewalNeeded {
                    recorded_not_after: not_after,
                    presented_not_after: checked.cert.not_after,
                });
            }
            Err(r) => return Err(r),
        }
        // FTR-013: a hold suspends the key as a whole, so another certificate over it (a newer
        // one, say) is refused too.
        self.not_suspended(&answer).await?;
        // FEAT-033: a `LoggedIn` exists only for a bound, valid, unrevoked key, so every login
        // that sees the pending recovery can cancel it.
        let mut notices: Vec<LoginNotice> = answer
            .identity
            .pending_recovery
            .as_ref()
            .and_then(crate::recovery::PendingRecovery::from_index)
            .map(LoginNotice::PendingRecovery)
            .into_iter()
            .collect();
        // FEAT-036: every login sees a pending disable and its deadline.
        if let Some(effective_at) = answer
            .identity
            .pending_disable
            .as_ref()
            .and_then(|v| v.get("effective_at"))
            .and_then(serde_json::Value::as_str)
            .and_then(|s| sigillr_model::format::parse_rfc3339(s).ok())
        {
            notices.push(LoginNotice::PendingDisable { effective_at });
        }
        if let Some(offer) = offer {
            notices.push(LoginNotice::RenewalAvailable(offer));
        }
        // FTR-022 step 5: a login in the confirmation window confirms the key; a failure lets a
        // due key's login go on, and refuses a lapsed one (it is not valid until confirmed).
        let user = answer.identity.record.user_id.clone();
        match crate::binding::due(
            &answer.key,
            self.life.policy().as_ref(),
            now,
            self.life.window(),
        ) {
            crate::binding::Due::NotDue => {}
            crate::binding::Due::Due { .. } => match self.life.confirm(&user, &fp).await {
                Ok(Some(until)) => notices.push(LoginNotice::BindingConfirmed { until }),
                Ok(None) => {}
                Err(()) => {
                    tracing::warn!("a due binding was not confirmed; the login goes on");
                }
            },
            crate::binding::Due::Lapsed { .. } => match self.life.confirm(&user, &fp).await {
                Ok(Some(until)) => notices.push(LoginNotice::BindingConfirmed { until }),
                Ok(None) => {}
                Err(()) => return Err(Refusal::Unavailable),
            },
        }
        Ok(LoggedIn {
            user_id: answer.identity.record.user_id.clone(),
            key_fingerprint: fp,
            cert_der_sha256: checked.cert.cert_sha256,
            cert_not_after: checked.cert.not_after,
            proofing: sigillr_model::effective_proofing(&answer.identity.record, now),
            auth_time: now,
            notices,
        })
    }

    /// For `/keys/renew` only (FTR-011): [`Self::certificate`], then the binding, then the
    /// renewal rule. The key record may have expired. Refusals: those of `certificate()`,
    /// `NotBound`, `KeyRevoked`, `IdentityNotActive`, `Unavailable`, and `NotRenewable` when
    /// the certificate does not extend the record (or is not over the recorded key).
    pub async fn renewal(
        &self,
        chain: Option<&PresentedChain>,
        staple: Option<&[u8]>,
    ) -> Result<RenewalCandidate, Refusal> {
        let checked = self.certificate(chain, staple).await?;
        let answer = self.bound(&checked.cert.fingerprint).await?;
        let key = &answer.key;
        if key.status == RecordStatus::Revoked || key.revoked.is_some() {
            return Err(Refusal::KeyRevoked);
        }
        if !matches!(
            answer.identity.record.status,
            IdentityStatus::Active | IdentityStatus::Disabling
        ) {
            return Err(Refusal::IdentityNotActive);
        }
        let offer = renewable(&checked, &answer).ok_or(Refusal::NotRenewable)?;
        Ok(RenewalCandidate {
            user_id: answer.identity.record.user_id.clone(),
            offer,
            checked,
        })
    }

    /// For a refresh (FEAT-020), where no certificate is presented: the key is bound to
    /// `user`, the key and identity are usable, and a CA-issued key is not revoked by its CA.
    pub async fn recheck_key(&self, user: &UserId, fp: &Fingerprint) -> Result<(), Refusal> {
        let answer = self.bound(fp).await?;
        if &answer.identity.record.user_id != user {
            return Err(Refusal::NotBound);
        }
        let now = self.clock.now();
        key_and_identity_usable(&answer, now)?;
        // FTR-022: a refresh presents no certificate, so it never confirms; a lapsed key is
        // refused until its owner logs in with it.
        if let Some(since) = answer.key.binding_end(self.life.policy().as_ref())
            && since <= now
        {
            return Err(Refusal::KeyLapsed { since });
        }
        if matches!(answer.key.issuer, Issuer::Ca { .. }) {
            ca_status(self.revocation.check_bound(fp).await)?;
        }
        self.not_suspended(&answer).await
    }

    /// A key the index does not know (FTR-022): a parked identity's key refuses with
    /// `IdentityParked`; a provisional registration's key logs in as provisional, or, once it
    /// is confirmable, is published and then logs in as bound; else `NotBound`. Either read
    /// failing refuses `Unavailable`.
    async fn unbound(
        &self,
        checked: &CheckedCert,
        now: OffsetDateTime,
    ) -> Result<Unbound, Refusal> {
        let fp = checked.cert.fingerprint;
        match self.life.parked(&fp).await {
            Ok(Some(p)) => {
                return Err(Refusal::IdentityParked {
                    since: p.parked_at,
                    last_status: p.status,
                });
            }
            Ok(None) => {}
            Err(()) => return Err(Refusal::Unavailable),
        }
        let k = match self.life.provisional(&fp).await {
            Ok(Some(k)) => k,
            Ok(None) => return Err(Refusal::NotBound),
            Err(()) => return Err(Refusal::Unavailable),
        };
        if now < k.confirmable_at {
            return Ok(Unbound::Provisional(Box::new(LoggedIn {
                user_id: k.user_id,
                key_fingerprint: fp,
                cert_der_sha256: checked.cert.cert_sha256,
                cert_not_after: checked.cert.not_after,
                proofing: Proofing::SelfAsserted,
                auth_time: now,
                notices: vec![LoginNotice::Provisional {
                    confirmable_at: k.confirmable_at,
                    expires_at: k.expires_at,
                }],
            })));
        }
        self.life
            .publish_provisional(&fp)
            .await
            .map_err(|()| Refusal::Unavailable)?;
        self.bound(&fp).await.map(|a| Unbound::Answer(Box::new(a)))
    }

    /// `HeldByCa` if the bound CA-issued key is suspended by a hold; `Unavailable` if that
    /// cannot be read. Self-signed keys are never asked.
    async fn not_suspended(&self, answer: &KeyAnswer) -> Result<(), Refusal> {
        if !matches!(answer.key.issuer, Issuer::Ca { .. }) {
            return Ok(());
        }
        match self.revocation.suspended(&answer.key.fingerprint).await {
            Ok(false) => Ok(()),
            Ok(true) => Err(Refusal::HeldByCa),
            Err(()) => Err(Refusal::Unavailable),
        }
    }

    async fn bound(&self, fp: &Fingerprint) -> Result<KeyAnswer, Refusal> {
        match self.index.key(fp).await {
            Ok(Some(answer)) => Ok(answer),
            Ok(None) => Err(Refusal::NotBound),
            Err(e) => {
                tracing::warn!(error = %e, "index unavailable: login refused");
                Err(Refusal::Unavailable)
            }
        }
    }
}

/// What a key the index does not know turned out to be.
enum Unbound {
    /// A provisional registration published by this login: bound now.
    Answer(Box<KeyAnswer>),
    /// A provisional registration not confirmable yet.
    Provisional(Box<LoggedIn>),
}

/// The renewal rule (FTR-011): `checked` passed [`LoginCheck::certificate`]; its key is the one
/// `answer` binds (same fingerprint and the same stored public key PEM, a byte check behind the
/// fingerprint); the record is an unrevoked X.509 key of an Active or Disabling identity; and the
/// certificate ends later than the record. Any accepted issuer renews; an end at or before the
/// record's never changes it (no shortening).
pub(crate) fn renewable(checked: &CheckedCert, answer: &KeyAnswer) -> Option<RenewalOffer> {
    let key = &answer.key;
    let cert = &checked.cert;
    let recorded_not_after = key.not_after?;
    let same_key = key.fingerprint == cert.fingerprint
        && key.public_key == sigillr_model::format::spki_to_pem(&cert.spki_der);
    let usable = key.key_type == KeyType::X509
        && key.status != RecordStatus::Revoked
        && key.revoked.is_none()
        && matches!(
            answer.identity.record.status,
            IdentityStatus::Active | IdentityStatus::Disabling
        );
    if !same_key || !usable || cert.not_after <= recorded_not_after {
        return None;
    }
    // FTR-012 adds to `CheckedCert` whether the issuer is the operator's or a public root; the
    // published issuer is the DN (or `self-signed`) as at sign-up, from the data it has today.
    Some(RenewalOffer {
        fingerprint: key.fingerprint,
        recorded_not_after,
        presented_not_after: cert.not_after,
        recorded_issuer: key.issuer.clone(),
        presented_issuer: crate::register::new_key(cert).issuer,
    })
}

fn ca_status(status: CaStatus) -> Result<(), Refusal> {
    match status {
        CaStatus::Good { .. } => Ok(()),
        CaStatus::Revoked { .. } => Err(Refusal::RevokedByCa),
        CaStatus::Unknown { .. } => Err(Refusal::RevocationUnknown),
        CaStatus::Held { .. } => Err(Refusal::HeldByCa),
    }
}

/// The fixed order: revoked, then expired, then the identity.
fn key_and_identity_usable(answer: &KeyAnswer, now: OffsetDateTime) -> Result<(), Refusal> {
    let key = &answer.key;
    if key.status == RecordStatus::Revoked || key.revoked.is_some() {
        return Err(Refusal::KeyRevoked);
    }
    if let Some(not_after) = key.not_after
        && now >= not_after
    {
        return Err(Refusal::KeyExpired { not_after });
    }
    if crate::guard::identity_usable(answer.identity.record.status) {
        Ok(())
    } else {
        Err(Refusal::IdentityNotActive)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::pki_types::CertificateDer;
    use rustls::pki_types::pem::PemObject;
    use sigillr_index::IdentityView;
    use sigillr_model::{
        Bound, By, CommitId, FixedClock, IdentityRecord, KeyRecord, KeyUsage, Kind, OpSeq,
        Pseudonym, Revocation,
    };
    use sigillr_pki::revocation::Source;
    use std::path::PathBuf;
    use time::macros::datetime;

    const INSIDE: OffsetDateTime = datetime!(2026-06-01 00:00 UTC);

    fn fixture(name: &str) -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../sigillr/tests/all/fixtures/pki")
            .join(name)
    }

    fn der(name: &str) -> CertificateDer<'static> {
        CertificateDer::from_pem_file(fixture(&format!("{name}.cert.pem"))).unwrap()
    }

    fn chain(name: &str) -> PresentedChain {
        let intermediates = if name.starts_with("ca_") {
            vec![der("int")]
        } else {
            vec![]
        };
        PresentedChain {
            leaf: der(name),
            intermediates,
        }
    }

    fn fp(name: &str) -> Fingerprint {
        sigillr_pki::parse_client_cert(&chain(name))
            .unwrap()
            .fingerprint
    }

    /// The key `name` bound to `alice`, active, with the record valid until 2036.
    fn answer(name: &str) -> KeyAnswer {
        let now = datetime!(2026-01-01 00:00 UTC);
        let user = UserId::from_registry("alice").unwrap();
        KeyAnswer {
            forge_attestation: false,
            key: KeyRecord {
                fingerprint: fp(name),
                key_type: KeyType::X509,
                usage: KeyUsage::Login,
                algorithm: "ecdsa-p256".into(),
                public_key: String::new(),
                not_before: now,
                not_after: Some(datetime!(2036-01-01 00:00 UTC)),
                issuer: Issuer::SelfSigned,
                status: RecordStatus::Active,
                bound: Bound {
                    at: now,
                    op: OpSeq::FIRST,
                },
                binding_until: None,
                revoked: None,
                subkeys: vec![],
            },
            identity: IdentityView {
                record: IdentityRecord::new(
                    user,
                    Kind::Person,
                    Pseudonym::from_registry("Alice").unwrap(),
                    vec![],
                    now,
                ),
                pending_recovery: None,
                pending_disable: None,
                profile_retired_at: None,
            },
            commit: "0000000000000000000000000000000000000001"
                .parse::<CommitId>()
                .unwrap(),
        }
    }

    enum FakeIndex {
        Has(Box<KeyAnswer>),
        Empty,
        Down,
    }

    #[async_trait]
    impl KeyLookup for FakeIndex {
        async fn key(&self, fp: &Fingerprint) -> Result<Option<KeyAnswer>, IndexError> {
            match self {
                FakeIndex::Has(a) if &a.key.fingerprint == fp => Ok(Some((**a).clone())),
                FakeIndex::Has(_) | FakeIndex::Empty => Ok(None),
                FakeIndex::Down => Err(IndexError::Empty),
            }
        }
    }

    struct Answers(CaStatus);

    #[async_trait]
    impl RevocationCheck for Answers {
        async fn check_presented(
            &self,
            _: &ClientCert,
            _: &VerifiedIssuer,
            _: Option<&[u8]>,
        ) -> CaStatus {
            self.0.clone()
        }
        async fn check_bound(&self, _: &Fingerprint) -> CaStatus {
            self.0.clone()
        }
        async fn suspended(&self, _: &Fingerprint) -> Result<bool, ()> {
            Ok(false)
        }
    }

    /// Answers `status` for every certificate, and says whether the key is suspended
    /// (`Err` for an unreadable store), FTR-013.
    struct Holding(CaStatus, Result<bool, ()>);

    #[async_trait]
    impl RevocationCheck for Holding {
        async fn check_presented(
            &self,
            _: &ClientCert,
            _: &VerifiedIssuer,
            _: Option<&[u8]>,
        ) -> CaStatus {
            self.0.clone()
        }
        async fn check_bound(&self, _: &Fingerprint) -> CaStatus {
            self.0.clone()
        }
        async fn suspended(&self, _: &Fingerprint) -> Result<bool, ()> {
            self.1
        }
    }

    fn good() -> CaStatus {
        CaStatus::Good {
            source: Source::Ocsp,
            fresh_until: None,
        }
    }

    fn held() -> CaStatus {
        CaStatus::Held {
            source: Source::Ocsp,
            held_at: datetime!(2026-05-01 00:00 UTC),
            fresh_until: None,
            issuer_dn: "CN=Sigillr Test Intermediate CA,O=Sigillr Test".into(),
        }
    }

    /// The CA-issued key `ca_good` bound to alice.
    fn ca_answer() -> KeyAnswer {
        let mut a = answer("ca_good");
        a.key.issuer = Issuer::Ca {
            dn: "CN=Sigillr Test Intermediate CA,O=Sigillr Test".into(),
        };
        a
    }

    /// FTR-013 R-1: a held certificate is refused at login, sign-up and refresh with
    /// `certificate_on_hold` and key status `suspended`, 403.
    #[tokio::test]
    async fn held_answer_refuses_login() {
        let a = ca_answer();
        let user = a.identity.record.user_id.clone();
        let (c, _) = check_with(
            FakeIndex::Has(Box::new(a)),
            root(),
            Arc::new(Holding(held(), Ok(true))),
            INSIDE,
        );
        assert_eq!(
            c.login(Some(&chain("ca_good")), None).await,
            Err(Refusal::HeldByCa)
        );
        assert_eq!(
            c.certificate(Some(&chain("ca_good")), None).await,
            Err(Refusal::HeldByCa),
            "sign-up, claim and recovery refuse a held certificate"
        );
        assert_eq!(
            c.recheck_key(&user, &fp("ca_good")).await,
            Err(Refusal::HeldByCa)
        );
        let r = Refusal::HeldByCa;
        assert_eq!(r.code(), "certificate_on_hold");
        assert_eq!(r.key_status(), Some(KeyStatus::Suspended));
        assert_eq!(KeyStatus::Suspended.as_str(), "suspended");
        assert_eq!(r.http_status(), StatusCode::FORBIDDEN);
    }

    /// FTR-013 R-1: a certificate the CA calls good over a suspended key is refused, because the
    /// hold suspends the key as a whole; an unreadable hold store fails closed; a self-signed
    /// key is never asked.
    #[tokio::test]
    async fn suspended_key_refuses_other_certificate() {
        let a = ca_answer();
        let user = a.identity.record.user_id.clone();
        let (c, _) = check_with(
            FakeIndex::Has(Box::new(a.clone())),
            root(),
            Arc::new(Holding(good(), Ok(true))),
            INSIDE,
        );
        assert_eq!(
            c.login(Some(&chain("ca_good")), None).await,
            Err(Refusal::HeldByCa)
        );
        assert_eq!(
            c.recheck_key(&user, &fp("ca_good")).await,
            Err(Refusal::HeldByCa)
        );
        let (c, _) = check_with(
            FakeIndex::Has(Box::new(a)),
            root(),
            Arc::new(Holding(good(), Err(()))),
            INSIDE,
        );
        assert_eq!(
            c.login(Some(&chain("ca_good")), None).await,
            Err(Refusal::Unavailable)
        );
        let (c, _) = check_with(
            FakeIndex::Has(Box::new(answer("s1"))),
            TrustAnchors::empty(),
            Arc::new(Holding(good(), Err(()))),
            INSIDE,
        );
        assert!(c.login(Some(&chain("s1")), None).await.is_ok());
    }

    /// FTR-013 R-2: once the CA answers good and the hold is gone, the key logs in again.
    #[tokio::test]
    async fn good_after_hold_lifts() {
        let a = ca_answer();
        let user = a.identity.record.user_id.clone();
        let (c, _) = check_with(
            FakeIndex::Has(Box::new(a)),
            root(),
            Arc::new(Holding(good(), Ok(false))),
            INSIDE,
        );
        let who = c.login(Some(&chain("ca_good")), None).await.unwrap();
        assert_eq!(who.user_id, user);
        assert_eq!(c.recheck_key(&user, &fp("ca_good")).await, Ok(()));
    }

    fn check_with(
        index: FakeIndex,
        trust: TrustAnchors,
        revocation: Arc<dyn RevocationCheck>,
        now: OffsetDateTime,
    ) -> (LoginCheck, Arc<FixedClock>) {
        let clock = FixedClock::new(now);
        let check =
            LoginCheck::with_lookup(Arc::new(index), Arc::new(trust), revocation, clock.clone());
        (check, clock)
    }

    fn check(index: FakeIndex, now: OffsetDateTime) -> LoginCheck {
        check_with(index, TrustAnchors::empty(), Arc::new(NoCaChecks), now).0
    }

    fn root() -> TrustAnchors {
        TrustAnchors::from_pem_file(&fixture("root.cert.pem")).unwrap()
    }

    #[tokio::test]
    async fn bound_self_signed_cert_logs_in() {
        let a = answer("s1");
        let who = check(FakeIndex::Has(Box::new(a.clone())), INSIDE)
            .login(Some(&chain("s1")), None)
            .await
            .unwrap();
        assert_eq!(who.user_id, a.identity.record.user_id);
        assert_eq!(who.key_fingerprint, fp("s1"));
        assert_eq!(who.proofing, Proofing::SelfAsserted);
        assert_eq!(who.auth_time, INSIDE);
        assert_eq!(who.cert_not_after, datetime!(2036-01-01 00:00 UTC));
    }

    #[test]
    fn server_certificate_refusal_code_and_status() {
        let r = Refusal::ServerCertificate;
        assert_eq!(r.code(), "server_certificate");
        assert_eq!(r.http_status(), StatusCode::FORBIDDEN);
        assert_eq!(r.key_status(), None);
    }

    #[tokio::test]
    async fn no_certificate_refused() {
        let r = check(FakeIndex::Has(Box::new(answer("s1"))), INSIDE)
            .login(None, None)
            .await;
        assert_eq!(r, Err(Refusal::NoCertificate));
        assert_eq!(Refusal::NoCertificate.code(), "no_certificate");
        assert_eq!(Refusal::NoCertificate.http_status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn expired_certificate_refused_as_expired() {
        // `expired` is valid for January 2026 only; it logs in inside, and is refused after.
        let (login, clock) = check_with(
            FakeIndex::Has(Box::new(answer("expired"))),
            TrustAnchors::empty(),
            Arc::new(NoCaChecks),
            datetime!(2026-01-15 00:00 UTC),
        );
        assert!(login.login(Some(&chain("expired")), None).await.is_ok());
        clock.set(datetime!(2026-03-01 00:00 UTC));
        let r = login
            .login(Some(&chain("expired")), None)
            .await
            .unwrap_err();
        assert_eq!(
            r,
            Refusal::Expired {
                not_after: datetime!(2026-02-01 00:00 UTC)
            }
        );
        assert_eq!(r.code(), "certificate_expired");
        assert_eq!(r.key_status(), Some(KeyStatus::Expired));
    }

    #[tokio::test]
    async fn not_yet_valid_refused() {
        let r = check(FakeIndex::Empty, datetime!(2025-06-01 00:00 UTC))
            .certificate(Some(&chain("s1")), None)
            .await;
        assert_eq!(
            r,
            Err(Refusal::NotYetValid {
                not_before: datetime!(2026-01-01 00:00 UTC)
            })
        );
    }

    #[tokio::test]
    async fn unusable_certificates_refused() {
        let c = check(FakeIndex::Empty, INSIDE);
        assert_eq!(
            c.certificate(Some(&chain("rsa1024")), None).await,
            Err(Refusal::UnsupportedKey)
        );
        let mut tampered = der("s1").as_ref().to_vec();
        *tampered.last_mut().unwrap() ^= 1;
        let tampered = PresentedChain {
            leaf: CertificateDer::from(tampered),
            intermediates: vec![],
        };
        assert_eq!(
            c.certificate(Some(&tampered), None).await,
            Err(Refusal::Malformed)
        );
    }

    #[tokio::test]
    async fn unbound_key_refused() {
        let r = check(FakeIndex::Has(Box::new(answer("s2"))), INSIDE)
            .login(Some(&chain("s1")), None)
            .await;
        assert_eq!(r, Err(Refusal::NotBound));
        assert_eq!(Refusal::NotBound.code(), "not_registered");
    }

    #[tokio::test]
    async fn revoked_key_reported_revoked_even_if_expired() {
        let mut a = answer("s1");
        a.key.status = RecordStatus::Revoked;
        a.key.not_after = Some(datetime!(2026-02-01 00:00 UTC));
        a.key.revoked = Some(Revocation {
            at: datetime!(2026-01-10 00:00 UTC),
            by: By::User,
            reason: "lost".into(),
            op: OpSeq::new(2),
        });
        let r = check(FakeIndex::Has(Box::new(a)), INSIDE)
            .login(Some(&chain("s1")), None)
            .await;
        assert_eq!(r, Err(Refusal::KeyRevoked));
        assert_eq!(Refusal::KeyRevoked.key_status(), Some(KeyStatus::Revoked));
    }

    #[tokio::test]
    async fn expired_key_record_refused() {
        let mut a = answer("s1");
        a.key.not_after = Some(datetime!(2026-02-01 00:00 UTC));
        let r = check(FakeIndex::Has(Box::new(a)), INSIDE)
            .login(Some(&chain("s1")), None)
            .await;
        assert_eq!(
            r,
            Err(Refusal::KeyExpired {
                not_after: datetime!(2026-02-01 00:00 UTC)
            })
        );
    }

    #[tokio::test]
    async fn identity_must_be_active_or_disabling() {
        let mut a = answer("s1");
        a.identity.record.status = IdentityStatus::Disabling;
        let c = check(FakeIndex::Has(Box::new(a.clone())), INSIDE);
        assert!(c.login(Some(&chain("s1")), None).await.is_ok());
        for status in [IdentityStatus::Disabled, IdentityStatus::Retired] {
            a.identity.record.status = status;
            let r = check(FakeIndex::Has(Box::new(a.clone())), INSIDE)
                .login(Some(&chain("s1")), None)
                .await;
            assert_eq!(r, Err(Refusal::IdentityNotActive));
        }
    }

    #[tokio::test]
    async fn index_down_fails_closed() {
        let r = check(FakeIndex::Down, INSIDE)
            .login(Some(&chain("s1")), None)
            .await;
        assert_eq!(r, Err(Refusal::Unavailable));
        assert_eq!(
            Refusal::Unavailable.http_status(),
            StatusCode::SERVICE_UNAVAILABLE
        );
    }

    #[tokio::test]
    async fn ca_issued_needs_an_accepted_issuer() {
        let r = check(FakeIndex::Empty, INSIDE)
            .certificate(Some(&chain("ca_good")), None)
            .await;
        assert_eq!(r, Err(Refusal::IssuerNotAccepted));
    }

    #[tokio::test]
    async fn no_ca_checks_leaves_ca_status_unknown() {
        let (c, _) = check_with(FakeIndex::Empty, root(), Arc::new(NoCaChecks), INSIDE);
        let r = c.certificate(Some(&chain("ca_good")), None).await;
        assert_eq!(r, Err(Refusal::RevocationUnknown));
        assert_eq!(
            Refusal::RevocationUnknown.http_status(),
            StatusCode::SERVICE_UNAVAILABLE
        );
        assert_eq!(
            Refusal::RevocationUnknown.key_status(),
            Some(KeyStatus::Unknown)
        );
    }

    #[tokio::test]
    async fn ca_status_decides_ca_issued_certificates() {
        let good = CaStatus::Good {
            source: Source::Ocsp,
            fresh_until: None,
        };
        let (c, _) = check_with(FakeIndex::Empty, root(), Arc::new(Answers(good)), INSIDE);
        let checked = c.certificate(Some(&chain("ca_good")), None).await.unwrap();
        assert_eq!(checked.issuer.unwrap().issuer_der, der("int").as_ref());

        let revoked = CaStatus::Revoked {
            source: Source::Crl,
            revoked_at: datetime!(2026-06-01 00:00 UTC),
            reason: None,
            issuer_dn: "CN=Sigillr Test Intermediate CA,O=Sigillr Test".into(),
        };
        let (c, _) = check_with(FakeIndex::Empty, root(), Arc::new(Answers(revoked)), INSIDE);
        assert_eq!(
            c.certificate(Some(&chain("ca_revoked")), None).await,
            Err(Refusal::RevokedByCa)
        );
    }

    /// FEAT-036 R-4: a disabled identity cannot log in; while disabling it can, and every
    /// login carries the pending disable's deadline.
    #[tokio::test]
    async fn login_refused_for_disabled_identity() {
        let mut a = answer("s1");
        a.identity.record.status = IdentityStatus::Disabling;
        a.identity.pending_disable = Some(serde_json::json!({
            "requested_at": "2026-03-01T00:00:00Z",
            "effective_at": "2026-03-03T00:00:00Z",
        }));
        let who = check(FakeIndex::Has(Box::new(a.clone())), INSIDE)
            .login(Some(&chain("s1")), None)
            .await
            .expect("usable while disabling");
        assert!(who.notices.contains(&LoginNotice::PendingDisable {
            effective_at: datetime!(2026-03-03 00:00 UTC)
        }));
        a.identity.record.status = IdentityStatus::Disabled;
        a.identity.pending_disable = None;
        let r = check(FakeIndex::Has(Box::new(a)), INSIDE)
            .login(Some(&chain("s1")), None)
            .await;
        assert_eq!(r, Err(Refusal::IdentityNotActive));
    }

    /// FEAT-036 R-4: a refresh re-checks the identity, so a disabled one gets no new token.
    #[tokio::test]
    async fn refresh_refused_for_disabled_identity() {
        let user = UserId::from_registry("alice").unwrap();
        let mut a = answer("s1");
        a.identity.record.status = IdentityStatus::Disabling;
        let c = check(FakeIndex::Has(Box::new(a.clone())), INSIDE);
        assert_eq!(c.recheck_key(&user, &fp("s1")).await, Ok(()));
        a.identity.record.status = IdentityStatus::Disabled;
        let c = check(FakeIndex::Has(Box::new(a)), INSIDE);
        assert_eq!(
            c.recheck_key(&user, &fp("s1")).await,
            Err(Refusal::IdentityNotActive)
        );
    }

    #[tokio::test]
    async fn recheck_key_needs_the_same_user() {
        let c = check(FakeIndex::Has(Box::new(answer("s1"))), INSIDE);
        let alice = UserId::from_registry("alice").unwrap();
        let bob = UserId::from_registry("bob").unwrap();
        assert_eq!(c.recheck_key(&alice, &fp("s1")).await, Ok(()));
        assert_eq!(c.recheck_key(&bob, &fp("s1")).await, Err(Refusal::NotBound));
    }

    #[tokio::test]
    async fn recheck_key_asks_the_ca_for_a_ca_key() {
        let mut a = answer("ca_good");
        a.key.issuer = Issuer::Ca {
            dn: "CN=Sigillr Test Intermediate CA,O=Sigillr Test".into(),
        };
        let user = a.identity.record.user_id.clone();
        let c = check(FakeIndex::Has(Box::new(a)), INSIDE);
        assert_eq!(
            c.recheck_key(&user, &fp("ca_good")).await,
            Err(Refusal::RevocationUnknown)
        );
    }

    /// `answer(name)` with the stored public key PEM the certificate's (as at sign-up).
    fn bound_answer(name: &str) -> KeyAnswer {
        let mut a = answer(name);
        let cert = sigillr_pki::parse_client_cert(&chain(name)).unwrap();
        a.key.public_key = sigillr_model::format::spki_to_pem(&cert.spki_der);
        a
    }

    fn checked(name: &str) -> CheckedCert {
        CheckedCert {
            cert: sigillr_pki::parse_client_cert(&chain(name)).unwrap(),
            issuer: None,
        }
    }

    #[test]
    fn renewable_needs_same_spki_and_later_end() {
        // s1's certificate ends 2036-01-01.
        let c = checked("s1");
        let mut a = bound_answer("s1");

        // Later end: renews, from the record's issuer to the certificate's.
        a.key.not_after = Some(datetime!(2030-01-01 00:00 UTC));
        let offer = renewable(&c, &a).expect("a later end renews");
        assert_eq!(offer.fingerprint, fp("s1"));
        assert_eq!(offer.recorded_not_after, datetime!(2030-01-01 00:00 UTC));
        assert_eq!(offer.presented_not_after, datetime!(2036-01-01 00:00 UTC));
        assert_eq!(offer.presented_issuer, Issuer::SelfSigned);

        // Equal and earlier ends: no shortening, no renewal.
        a.key.not_after = Some(datetime!(2036-01-01 00:00 UTC));
        assert_eq!(renewable(&c, &a), None, "equal end");
        a.key.not_after = Some(datetime!(2040-01-01 00:00 UTC));
        assert_eq!(renewable(&c, &a), None, "earlier end");

        // An issuer change is accepted: a CA-recorded key renewed by a self-signed certificate.
        a.key.not_after = Some(datetime!(2030-01-01 00:00 UTC));
        a.key.issuer = Issuer::Ca {
            dn: "CN=Old CA,O=Example".into(),
        };
        let offer = renewable(&c, &a).expect("an issuer change renews");
        assert_eq!(
            offer.recorded_issuer,
            Issuer::Ca {
                dn: "CN=Old CA,O=Example".into()
            }
        );
        assert_eq!(offer.presented_issuer, Issuer::SelfSigned);

        // A different SPKI: another certificate's key, or a stored PEM that is not this key's.
        assert_eq!(renewable(&checked("s2"), &a), None, "another key");
        let mut other_pem = a.clone();
        other_pem.key.public_key = bound_answer("s2").key.public_key;
        assert_eq!(renewable(&c, &other_pem), None, "stored PEM differs");

        // A revoked record or an identity that is not usable never renews.
        let mut revoked = a.clone();
        revoked.key.status = RecordStatus::Revoked;
        assert_eq!(renewable(&c, &revoked), None);
        let mut gone = a.clone();
        gone.identity.record.status = IdentityStatus::Disabled;
        assert_eq!(renewable(&c, &gone), None);
    }

    #[tokio::test]
    async fn expired_record_with_renewing_certificate_is_renewal_needed() {
        let mut a = bound_answer("s1");
        a.key.not_after = Some(datetime!(2026-02-01 00:00 UTC));
        let c = check(FakeIndex::Has(Box::new(a.clone())), INSIDE);
        let r = c.login(Some(&chain("s1")), None).await.unwrap_err();
        assert_eq!(
            r,
            Refusal::RenewalNeeded {
                recorded_not_after: datetime!(2026-02-01 00:00 UTC),
                presented_not_after: datetime!(2036-01-01 00:00 UTC),
            }
        );
        assert_eq!(r.code(), "renewal_required");
        assert_eq!(r.key_status(), Some(KeyStatus::Expired));
        assert_eq!(r.http_status(), StatusCode::FORBIDDEN);

        // Only /keys/renew accepts it.
        let cand = c.renewal(Some(&chain("s1")), None).await.unwrap();
        assert_eq!(cand.user_id, a.identity.record.user_id);
        assert_eq!(
            cand.offer.presented_not_after,
            datetime!(2036-01-01 00:00 UTC)
        );

        // Inside the record's validity: login is accepted with the notice.
        let mut valid = a.clone();
        valid.key.not_after = Some(datetime!(2030-01-01 00:00 UTC));
        let who = check(FakeIndex::Has(Box::new(valid)), INSIDE)
            .login(Some(&chain("s1")), None)
            .await
            .unwrap();
        assert!(
            who.notices
                .iter()
                .any(|n| matches!(n, LoginNotice::RenewalAvailable(_)))
        );

        // A record that the certificate does not extend: expired stays expired, and the renew
        // page refuses it.
        let mut later = a.clone();
        later.key.not_after = Some(datetime!(2040-01-01 00:00 UTC));
        let c = check(FakeIndex::Has(Box::new(later)), INSIDE);
        assert!(matches!(
            c.renewal(Some(&chain("s1")), None).await,
            Err(Refusal::NotRenewable)
        ));
        assert_eq!(Refusal::NotRenewable.code(), "not_renewable");
        assert_eq!(Refusal::NotRenewable.key_status(), None);

        // A revoked record: KeyRevoked, not a renewal.
        let mut revoked = a;
        revoked.key.status = RecordStatus::Revoked;
        let c = check(FakeIndex::Has(Box::new(revoked)), INSIDE);
        assert_eq!(
            c.login(Some(&chain("s1")), None).await,
            Err(Refusal::KeyRevoked)
        );
        assert!(matches!(
            c.renewal(Some(&chain("s1")), None).await,
            Err(Refusal::KeyRevoked)
        ));
    }

    /// A stub binding life (FTR-022): a fixed policy and window, a `confirm` that answers
    /// `confirm`, and a parked or provisional key.
    struct StubLife {
        confirm: Result<Option<OffsetDateTime>, ()>,
        parked: Option<sigillr_index::ParkedKeyAnswer>,
        provisional: Option<crate::binding::ProvisionalKey>,
        confirms: std::sync::atomic::AtomicUsize,
    }

    impl StubLife {
        fn new(confirm: Result<Option<OffsetDateTime>, ()>) -> StubLife {
            StubLife {
                confirm,
                parked: None,
                provisional: None,
                confirms: std::sync::atomic::AtomicUsize::new(0),
            }
        }
    }

    fn lifecycle() -> LifecyclePolicy {
        LifecyclePolicy {
            legacy_binding_until: datetime!(2026-07-01 00:00 UTC),
            binding_life_days: 395,
            confirm_window_days: 60,
            park_after_days: 365,
            written: datetime!(2025-06-01 00:00 UTC),
        }
    }

    #[async_trait]
    impl BindingLife for StubLife {
        fn policy(&self) -> Option<LifecyclePolicy> {
            Some(lifecycle())
        }
        fn window(&self) -> time::Duration {
            time::Duration::days(60)
        }
        async fn confirm(&self, _: &UserId, _: &Fingerprint) -> Result<Option<OffsetDateTime>, ()> {
            self.confirms
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            self.confirm
        }
        async fn parked(
            &self,
            _: &Fingerprint,
        ) -> Result<Option<sigillr_index::ParkedKeyAnswer>, ()> {
            Ok(self.parked.clone())
        }
        async fn provisional(
            &self,
            _: &Fingerprint,
        ) -> Result<Option<crate::binding::ProvisionalKey>, ()> {
            Ok(self.provisional.clone())
        }
        async fn publish_provisional(&self, _: &Fingerprint) -> Result<(), ()> {
            Err(())
        }
        async fn mark_used(&self, _: &UserId) {}
    }

    fn with_life(index: FakeIndex, now: OffsetDateTime, life: Arc<StubLife>) -> LoginCheck {
        check(index, now).with_life(life)
    }

    /// FTR-022: a lapsed key whose record has expired, and whose presented certificate renews
    /// it, answers `RenewalNeeded`, not a confirmation.
    #[tokio::test]
    async fn lapsed_and_expired_key_offers_renewal() {
        let mut a = bound_answer("s1");
        a.key.not_after = Some(datetime!(2026-02-01 00:00 UTC));
        a.key.binding_until = Some(datetime!(2026-01-15 00:00 UTC));
        let life = Arc::new(StubLife::new(Ok(Some(datetime!(2027-07-01 00:00 UTC)))));
        let c = with_life(FakeIndex::Has(Box::new(a)), INSIDE, Arc::clone(&life));
        let r = c.login(Some(&chain("s1")), None).await.unwrap_err();
        assert!(matches!(r, Refusal::RenewalNeeded { .. }), "{r:?}");
        assert_eq!(life.confirms.load(std::sync::atomic::Ordering::SeqCst), 0);
    }

    /// FTR-022: a due key whose confirmation fails still logs in (the next request tries again).
    #[tokio::test]
    async fn due_confirm_failure_lets_login_go_on() {
        let mut a = answer("s1");
        a.key.binding_until = Some(INSIDE + time::Duration::days(30));
        let life = Arc::new(StubLife::new(Err(())));
        let c = with_life(FakeIndex::Has(Box::new(a)), INSIDE, Arc::clone(&life));
        let who = c.login(Some(&chain("s1")), None).await.expect("logs in");
        assert!(
            !who.notices
                .iter()
                .any(|n| matches!(n, LoginNotice::BindingConfirmed { .. }))
        );
        assert_eq!(life.confirms.load(std::sync::atomic::Ordering::SeqCst), 1);
        // A confirmation that writes adds its notice.
        let mut a = answer("s1");
        a.key.binding_until = Some(INSIDE + time::Duration::days(30));
        let until = INSIDE + time::Duration::days(395);
        let c = with_life(
            FakeIndex::Has(Box::new(a)),
            INSIDE,
            Arc::new(StubLife::new(Ok(Some(until)))),
        );
        let who = c.login(Some(&chain("s1")), None).await.expect("logs in");
        assert!(
            who.notices
                .contains(&LoginNotice::BindingConfirmed { until })
        );
        // Outside the window nothing is asked.
        let mut a = answer("s1");
        a.key.binding_until = Some(INSIDE + time::Duration::days(61));
        let life = Arc::new(StubLife::new(Err(())));
        let c = with_life(FakeIndex::Has(Box::new(a)), INSIDE, Arc::clone(&life));
        assert!(c.login(Some(&chain("s1")), None).await.is_ok());
        assert_eq!(life.confirms.load(std::sync::atomic::Ordering::SeqCst), 0);
    }

    /// FTR-022: a lapsed key whose confirmation fails is refused `Unavailable`; a refresh of a
    /// lapsed key is refused `KeyLapsed` and never confirms.
    #[tokio::test]
    async fn lapsed_confirm_failure_refuses_unavailable() {
        let since = INSIDE - time::Duration::days(1);
        let mut a = answer("s1");
        a.key.binding_until = Some(since);
        let user = a.identity.record.user_id.clone();
        let life = Arc::new(StubLife::new(Err(())));
        let c = with_life(FakeIndex::Has(Box::new(a)), INSIDE, Arc::clone(&life));
        assert_eq!(
            c.login(Some(&chain("s1")), None).await,
            Err(Refusal::Unavailable)
        );
        let r = c.recheck_key(&user, &fp("s1")).await.unwrap_err();
        assert_eq!(r, Refusal::KeyLapsed { since });
        assert_eq!(r.code(), "key_lapsed");
        assert_eq!(r.key_status(), Some(KeyStatus::Lapsed));
        assert_eq!(r.http_status(), StatusCode::FORBIDDEN);
        assert_eq!(life.confirms.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    /// FTR-022: a key the index does not know answers `IdentityParked` or the provisional
    /// `LoggedIn`, and `NotBound` when the binding life knows neither.
    #[tokio::test]
    async fn parked_and_provisional_keys_are_recognised_after_not_bound() {
        let alice = UserId::from_registry("alice").unwrap();
        let parked_at = datetime!(2026-05-01 00:00 UTC);
        let a = answer("s1");
        let mut parked = StubLife::new(Ok(None));
        parked.parked = Some(sigillr_index::ParkedKeyAnswer {
            key: sigillr_model::ParkedKey {
                fingerprint: fp("s1"),
                key_type: KeyType::X509,
                usage: KeyUsage::Login,
                algorithm: "ecdsa-p256".into(),
                public_key: a.key.public_key.clone(),
                not_before: a.key.not_before,
                not_after: a.key.not_after,
                binding_until: Some(parked_at),
                issuer: Issuer::SelfSigned,
                status: EffectiveKeyStatus::Lapsed,
                revoked: None,
            },
            user_id: alice.clone(),
            kind: Kind::Person,
            proofing: Proofing::SelfAsserted,
            parked_at,
            status: EffectiveKeyStatus::Lapsed,
            commit: a.commit,
        });
        let c = with_life(FakeIndex::Empty, INSIDE, Arc::new(parked));
        let r = c.login(Some(&chain("s1")), None).await.unwrap_err();
        assert_eq!(
            r,
            Refusal::IdentityParked {
                since: parked_at,
                last_status: EffectiveKeyStatus::Lapsed
            }
        );
        assert_eq!(r.code(), "identity_parked");
        assert_eq!(r.key_status(), Some(KeyStatus::Lapsed));

        let mut prov = StubLife::new(Ok(None));
        let (confirmable_at, expires_at) = (
            INSIDE + time::Duration::hours(1),
            INSIDE + time::Duration::days(7),
        );
        prov.provisional = Some(crate::binding::ProvisionalKey {
            user_id: alice.clone(),
            confirmable_at,
            expires_at,
            used: false,
        });
        let c = with_life(FakeIndex::Empty, INSIDE, Arc::new(prov));
        let who = c
            .login(Some(&chain("s1")), None)
            .await
            .expect("provisional");
        assert_eq!(who.user_id, alice);
        assert_eq!(
            who.notices,
            vec![LoginNotice::Provisional {
                confirmable_at,
                expires_at
            }]
        );
        // Confirmable, but the publication fails: refused Unavailable.
        let mut due = StubLife::new(Ok(None));
        due.provisional = Some(crate::binding::ProvisionalKey {
            user_id: alice,
            confirmable_at: INSIDE,
            expires_at,
            used: false,
        });
        let c = with_life(FakeIndex::Empty, INSIDE, Arc::new(due));
        assert_eq!(
            c.login(Some(&chain("s1")), None).await,
            Err(Refusal::Unavailable)
        );

        let c = with_life(FakeIndex::Empty, INSIDE, Arc::new(StubLife::new(Ok(None))));
        assert_eq!(
            c.login(Some(&chain("s1")), None).await,
            Err(Refusal::NotBound)
        );
    }
}
