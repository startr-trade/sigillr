//! sigillr-account: the identity rules behind the screens.
//!
//! The login check ([`login`]), registration ([`register`]) and key tickets ([`key_ticket`]);
//! the second factor, recovery and the permanence notice join them in later items. Every
//! account function takes [`AccountDeps`].

use sigillr_telemetry::Metrics;
use std::sync::Arc;

use sigillr_index::Index;
use sigillr_model::{AuditSink, Clock, UserId};
use sigillr_pki::Sealer;
use sigillr_pki::revocation::RevocationChecker;
use sigillr_private::PrivateStore;
use sigillr_store::{Committed, Edit, Reader, Registry, StoreError};
use time::Duration;

pub mod binding;
pub mod ca_revocation;
pub mod disable;
pub mod domain_proof;
pub mod factor_policy;
pub mod guard;
pub mod jobs;
pub mod key_revocation;
pub mod key_ticket;
pub mod login;
pub mod moderation;
pub mod nip05;
pub mod notice;
/// The index crate, for the pages that read its answers (FTR-034).
pub use sigillr_index as index;
pub mod orgs;
pub mod park;
pub mod passkey;
pub mod profile;
pub mod provisional;
pub mod publish;
pub mod recovery;
pub mod register;
pub mod renew;
pub mod renewal;
pub mod second_factor;
pub mod signing_keys;
pub mod totp;
pub mod webauthn;

pub use ca_revocation::{
    CaChecks, CaOutcome, apply_ca_status, hold_of, record_revocation_inputs, sweep_job,
};
pub use factor_policy::{
    FactorInput, FactorMethod, PolicyError, Proof, SecondFactorProof, authorise_renew_2fa,
    authorise_replace_certificate, prove_second_factor,
};
pub use jobs::{Job, JobError, Scheduler};
pub use key_ticket::{TicketCode, TicketError, TicketId, claim, confirm, open_ticket, reject};
pub use login::{
    CheckedCert, KeyStatus, LoggedIn, LoginCheck, LoginNotice, NoCaChecks, Refusal,
    RenewalCandidate, RenewalOffer, RevocationCheck, login_notices,
};
pub use notice::{NoticeAck, NoticeRequired};
pub use passkey::{PasskeyConfig, PasskeyError};
pub use publish::{PublishError, PublishTarget, publish, publish_new, publish_new_with};
pub use recovery::{
    Factor, FactorKind, PendingRecovery, RecoveryConfig, RecoveryError, RecoveryId,
    RecoveryRequest, finaliser_job, recovery_allowed,
};
pub use register::{
    RegisteredIdentity, SignUp, SignUpError, SignUpProfile, new_key, register, register_published,
    register_published_with, register_with,
};
pub use renew::{RenewError, RenewRequest, Renewed, renew};
pub use renewal::{NewFactors, RenewalConfig, RenewalError};
pub use second_factor::SecondFactorConfig;

/// The default of `SIGILLR_KEY_TICKET_TTL`: time to switch browser profile, set without a
/// benchmark.
pub const DEFAULT_KEY_TICKET_TTL: Duration = Duration::minutes(10);

/// The account settings. Later items add one field each.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountConfig {
    /// How long a key ticket stays open (`SIGILLR_KEY_TICKET_TTL`).
    pub key_ticket_ttl: Duration,
    /// The second factor's settings and the TOTP sealer's key reference (FEAT-032).
    pub second_factor: SecondFactorConfig,
    /// The recovery settings (FEAT-033).
    pub recovery: RecoveryConfig,
    /// The second-factor renewal settings (FEAT-034).
    pub renewal: RenewalConfig,
    /// The passkeys' relying party (FTR-010), derived from the certificate origin.
    pub passkey: PasskeyConfig,
    /// The signing-key settings (FEAT-041).
    pub signing_keys: signing_keys::SigningKeysConfig,
    /// How long reports, appeals and allowances are kept (FEAT-048).
    pub moderation: moderation::ModerationConfig,
    /// Organisation invitations and invite codes (FEAT-046).
    pub orgs: orgs::OrgConfig,
    /// The disable settings (FEAT-036).
    pub disable: disable::DisableConfig,
    /// Binding life, parking and provisional registrations (FTR-022).
    pub lifecycle: binding::LifecycleConfig,
    /// Organisations' domain proofs (FTR-030).
    pub domain_proof: domain_proof::DomainProofConfig,
}

impl Default for AccountConfig {
    fn default() -> Self {
        AccountConfig {
            key_ticket_ttl: DEFAULT_KEY_TICKET_TTL,
            second_factor: SecondFactorConfig::default(),
            recovery: RecoveryConfig::default(),
            renewal: RenewalConfig::default(),
            passkey: PasskeyConfig::default(),
            signing_keys: signing_keys::SigningKeysConfig::default(),
            moderation: moderation::ModerationConfig::default(),
            orgs: orgs::OrgConfig::default(),
            disable: disable::DisableConfig::default(),
            lifecycle: binding::LifecycleConfig::default(),
            domain_proof: domain_proof::DomainProofConfig::default(),
        }
    }
}

/// The dependencies every account function takes.
#[derive(Clone)]
pub struct AccountDeps {
    /// The registry writer.
    pub registry: Arc<Registry>,
    /// A reader of the registry, for the index.
    pub reader: Reader,
    /// The index.
    pub index: Index,
    /// The private store.
    pub private: PrivateStore,
    /// The clock.
    pub clock: Arc<dyn Clock>,
    /// Where audit events go.
    pub audit: Arc<dyn AuditSink>,
    /// The recorders (FEAT-024); [`Metrics::noop`] records nothing.
    pub metrics: Metrics,
    /// The account settings.
    pub cfg: Arc<AccountConfig>,
    /// The TOTP sealer; enrolment needs it to be a KMS (FEAT-032).
    pub sealer: Arc<dyn Sealer>,
    /// The limit on concurrent slow hashes (`SIGILLR_SLOW_HASH_CONCURRENCY`, FEAT-032).
    pub slow_hash: Arc<tokio::sync::Semaphore>,
    /// The CA revocation checker (FEAT-017); `None`: no CA source, so every CA-issued
    /// certificate's status is unknown and it cannot log in.
    pub ca_checks: Option<Arc<RevocationChecker>>,
    /// The domain checker of organisations' domain proofs (FTR-030); `None`: the feature
    /// answers `Unavailable`.
    pub domain_checker: Option<Arc<dyn domain_proof::DomainChecker>>,
    /// The user_ids this instance reserves beyond the built-in list (lowercase); the operator's
    /// name, when it is a valid user_id.
    pub reserved_user_ids: Vec<String>,
}

impl std::fmt::Debug for AccountDeps {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AccountDeps").finish_non_exhaustive()
    }
}

impl AccountDeps {
    /// The lifecycle settings (FTR-022): the account page and the dashboard read the periods
    /// here.
    pub fn lifecycle(&self) -> &binding::LifecycleConfig {
        &self.cfg.lifecycle
    }

    /// One registry commit for `user`, built by `f`, then the index brought up to it, so a page
    /// read after this returns sees the commit. An index failure is logged and left to
    /// `Index::follow`; the commit stands.
    pub async fn commit_and_index<F>(&self, user: &UserId, f: F) -> Result<Committed, StoreError>
    where
        F: FnOnce(&mut Edit<'_>) -> Result<(), StoreError> + Send + 'static,
    {
        let registry = Arc::clone(&self.registry);
        let user = user.clone();
        let now = self.clock.now();
        let committed = blocking(move || registry.commit(&user, now, f)).await?;
        self.index_to(&committed).await;
        Ok(committed)
    }

    /// Brings the index up to `committed`; a failure is logged, never returned.
    pub(crate) async fn index_to(&self, committed: &Committed) {
        if let Err(e) = self.index.apply(&self.reader, committed.commit).await {
            tracing::warn!(error = %e, commit = %committed.commit, "index apply failed; left to follow");
        }
    }
}

/// The text a person sees when a registry write was refused for a record cap (FTR-032): the
/// field, what they hold and the cap, never a value. `None` for any other store error.
pub fn cap_text(e: &StoreError) -> Option<String> {
    match e {
        StoreError::CapExceeded(c) => Some(format!(
            "this identity is at the most a record may hold: {} ({} of {})",
            c.field, c.found, c.cap
        )),
        _ => None,
    }
}

/// Runs a registry write on the blocking pool.
pub(crate) async fn blocking<T, F>(f: F) -> Result<T, StoreError>
where
    F: FnOnce() -> Result<T, StoreError> + Send + 'static,
    T: Send + 'static,
{
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|e| StoreError::Io(std::io::Error::other(e.to_string())))?
}

#[cfg(test)]
mod cap_text_tests {
    use super::*;

    /// FTR-032 R-4: a cap error has text naming the cap; no other store error does.
    #[test]
    fn cap_text_names_the_cap_for_a_cap_error_only() {
        let cap = StoreError::CapExceeded(sigillr_model::caps::CapError {
            field: "identity.keys",
            cap: 100,
            found: 101,
        });
        let text = cap_text(&cap).expect("text for a cap error");
        assert!(text.contains("identity.keys") && text.contains("101") && text.contains("100"));
        assert_eq!(cap_text(&StoreError::Locked), None);
        let user = UserId::from_registry("alice").unwrap();
        assert_eq!(cap_text(&StoreError::UnknownIdentity(user)), None);
    }
}
