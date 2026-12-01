//! Which factor may replace which (FEAT-034): "the certificate resets 2FA; 2FA restores the
//! certificate", and neither factor alone can replace both.
//!
//! A request proves one thing, a [`Proof`]: a certificate login ([`LoggedIn`]) or a second
//! factor ([`SecondFactorProof`], made only by [`prove_second_factor`]). Renewing the second
//! factor needs the certificate ([`authorise_renew_2fa`]); replacing the certificate (FEAT-033's
//! recovery) needs the second factor ([`authorise_replace_certificate`]). The two rules share
//! one type, so neither proof can be routed to the other's operation.

use sigillr_model::UserId;

use crate::AccountDeps;
use crate::login::LoggedIn;
use crate::recovery::recovery_factor_cfg;
use crate::second_factor::{AttemptScope, FactorError, RecoveryCodeUse, SecondFactor};

/// Which second factor a proof was made with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FactorMethod {
    /// A code from the authenticator app.
    Totp,
    /// One of the ten recovery codes (spent by the proof).
    RecoveryCode,
    /// A passkey (FTR-010; recovery only).
    Passkey,
}

/// What a person offered as their second factor.
#[derive(Clone, Copy)]
pub enum FactorInput<'a> {
    /// A typed code: six digits for TOTP, anything else as a recovery code.
    Code(&'a str),
    /// A passkey assertion (the page's JSON) and the certificate session its challenge was
    /// issued to.
    Passkey {
        /// The assertion JSON.
        response: &'a str,
        /// The session.
        session: &'a str,
    },
}

impl std::fmt::Debug for FactorInput<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Neither a code nor an assertion is ever logged.
        f.write_str(match self {
            FactorInput::Code(_) => "Code(…)",
            FactorInput::Passkey { .. } => "Passkey(…)",
        })
    }
}

/// A second factor checked for one identity. Its fields are private: only
/// [`prove_second_factor`] makes one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecondFactorProof {
    user_id: UserId,
    method: FactorMethod,
    spent: Option<RecoveryCodeUse>,
}

impl SecondFactorProof {
    /// Whose factor was proved.
    pub fn user_id(&self) -> &UserId {
        &self.user_id
    }

    /// Which factor proved it.
    pub fn method(&self) -> FactorMethod {
        self.method
    }

    /// The recovery code the proof spent, if it was one; a caller whose operation then fails
    /// releases it (FEAT-033's compensation).
    pub fn spent(&self) -> Option<&RecoveryCodeUse> {
        self.spent.as_ref()
    }
}

/// Checks `input` as `user`'s second factor under `scope`. A code of six digits goes to
/// FEAT-032's `verify_totp`, any other code to `verify_recovery_code` (which spends it), and a
/// passkey to `verify_passkey` (FTR-010). All count under the one attempt counter of `scope`
/// (`Signed`: FEAT-032's policy; `Recovery`: FEAT-033's daily limit), so an answer of the wrong
/// shape is refused without counting, a wrong or replayed one counts, and the attempt that locks
/// answers `Locked`.
pub async fn prove_second_factor(
    d: &AccountDeps,
    user: &UserId,
    scope: AttemptScope,
    input: FactorInput<'_>,
) -> Result<SecondFactorProof, FactorError> {
    let recovery_cfg;
    let sf = match scope {
        AttemptScope::Signed => SecondFactor::of(d),
        // The cancel-by-code form of FEAT-036 has the recovery form's limits, on its own counter.
        AttemptScope::Recovery | AttemptScope::DisableCancel => {
            recovery_cfg = recovery_factor_cfg(d);
            SecondFactor {
                cfg: &recovery_cfg,
                ..SecondFactor::of(d)
            }
        }
    };
    prove_with(&sf, user, scope, input).await
}

/// [`prove_second_factor`] over an already-built [`SecondFactor`] (unit tests use memory stores).
pub(crate) async fn prove_with(
    sf: &SecondFactor<'_>,
    user: &UserId,
    scope: AttemptScope,
    input: FactorInput<'_>,
) -> Result<SecondFactorProof, FactorError> {
    let code = match input {
        FactorInput::Code(code) => code.trim(),
        FactorInput::Passkey { response, session } => {
            sf.verify_passkey(user, scope, response, session).await?;
            return Ok(SecondFactorProof {
                user_id: user.clone(),
                method: FactorMethod::Passkey,
                spent: None,
            });
        }
    };
    if code.len() == 6 && code.bytes().all(|b| b.is_ascii_digit()) {
        sf.verify_totp(user, scope, code).await?;
        Ok(SecondFactorProof {
            user_id: user.clone(),
            method: FactorMethod::Totp,
            spent: None,
        })
    } else {
        let used = sf.verify_recovery_code(user, scope, code).await?;
        Ok(SecondFactorProof {
            user_id: user.clone(),
            method: FactorMethod::RecoveryCode,
            spent: Some(used),
        })
    }
}

/// What a request proved.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Proof {
    /// A login with a bound, valid certificate.
    Certificate(LoggedIn),
    /// A second factor.
    SecondFactor(SecondFactorProof),
}

/// Why an operation was refused for the proof given (both answer `403`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum PolicyError {
    /// The operation needs a certificate login.
    #[error("this needs a login with your registered certificate")]
    CertificateRequired,
    /// The operation needs the second factor.
    #[error("this needs your second factor")]
    SecondFactorRequired,
}

/// Renewing the second factor needs the certificate: `Ok` only for [`Proof::Certificate`] (a
/// [`LoggedIn`] is only made for a bound, valid, not revoked key with a fresh CA status).
pub fn authorise_renew_2fa(p: &Proof) -> Result<&LoggedIn, PolicyError> {
    match p {
        Proof::Certificate(who) => Ok(who),
        Proof::SecondFactor(_) => Err(PolicyError::CertificateRequired),
    }
}

/// Replacing the certificate needs the second factor: `Ok` only for [`Proof::SecondFactor`].
pub fn authorise_replace_certificate(p: &Proof) -> Result<&SecondFactorProof, PolicyError> {
    match p {
        Proof::SecondFactor(f) => Ok(f),
        Proof::Certificate(_) => Err(PolicyError::SecondFactorRequired),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sigillr_model::{Fingerprint, Proofing};
    use time::OffsetDateTime;

    fn user() -> UserId {
        sigillr_testkit::fixtures::user_id(1)
    }

    fn logged_in() -> LoggedIn {
        LoggedIn {
            user_id: user(),
            key_fingerprint: Fingerprint::of_spki(b"a key"),
            cert_der_sha256: [7; 32],
            cert_not_after: OffsetDateTime::UNIX_EPOCH,
            proofing: Proofing::SelfAsserted,
            auth_time: OffsetDateTime::UNIX_EPOCH,
            notices: Vec::new(),
        }
    }

    fn second_factor(method: FactorMethod) -> SecondFactorProof {
        SecondFactorProof {
            user_id: user(),
            method,
            spent: (method == FactorMethod::RecoveryCode).then(|| RecoveryCodeUse {
                user: user(),
                slot: 3,
            }),
        }
    }

    #[test]
    fn policy_renew_needs_certificate() {
        let cert = Proof::Certificate(logged_in());
        assert_eq!(authorise_renew_2fa(&cert), Ok(&logged_in()));
        for m in [FactorMethod::Totp, FactorMethod::RecoveryCode] {
            let p = Proof::SecondFactor(second_factor(m));
            assert_eq!(
                authorise_renew_2fa(&p),
                Err(PolicyError::CertificateRequired),
                "{m:?} alone cannot renew the second factor"
            );
        }
    }

    #[test]
    fn policy_replace_cert_needs_second_factor() {
        let cert = Proof::Certificate(logged_in());
        assert_eq!(
            authorise_replace_certificate(&cert),
            Err(PolicyError::SecondFactorRequired),
            "a certificate alone cannot replace the certificate"
        );
        for m in [FactorMethod::Totp, FactorMethod::RecoveryCode] {
            let f = second_factor(m);
            let p = Proof::SecondFactor(f.clone());
            assert_eq!(authorise_replace_certificate(&p), Ok(&f));
            assert_eq!(f.method(), m);
            assert_eq!(f.user_id(), &user());
            assert_eq!(f.spent().is_some(), m == FactorMethod::RecoveryCode);
        }
    }
}

#[cfg(test)]
mod passkey_tests {
    #![allow(clippy::unwrap_used)]

    use sigillr_model::{Clock as _, UserId};
    use sigillr_testkit::webauthn::SoftAuthenticator;

    use super::{FactorInput, FactorMethod, prove_with};
    use crate::passkey::rig::{Rig, SESSION};
    use crate::second_factor::{AttemptScope, AttemptStore as _, FactorError};

    #[tokio::test]
    async fn passkey_input_counts_under_scope() {
        let r = Rig::new(true, 1);
        let u = UserId::from_registry("pk-user-1").unwrap();
        let mut a = SoftAuthenticator::new_es256();
        r.totp(&u).await;
        r.enrol(&u, &a).await;
        let good = r.good(&u, &mut a, SESSION).await;
        r.reset_spies();
        // A passkey under the Signed scope is refused without counting (no caller exists).
        let signed = prove_with(
            &r.sf(),
            &u,
            AttemptScope::Signed,
            FactorInput::Passkey {
                response: &good,
                session: SESSION,
            },
        )
        .await;
        assert!(matches!(signed, Err(FactorError::WrongCode)));
        assert_eq!((r.failures(), r.store.calls()), (0, 0));
        let proof = r.answer(&u, &good, SESSION).await.unwrap();
        assert_eq!(proof.method(), FactorMethod::Passkey);
        assert!(proof.spent().is_none());
        // One counted failure on the recovery counter locks it (limit 1); the signed one is free.
        let replay = r.answer(&u, &good, SESSION).await;
        assert!(matches!(replay, Err(FactorError::Locked { .. })));
        let now = r.clock.now();
        let recovery = AttemptScope::Recovery.subject(&u);
        let signed = AttemptScope::Signed.subject(&u);
        assert!(
            r.attempts
                .locked_until(&recovery, now)
                .await
                .unwrap()
                .is_some()
        );
        assert!(
            r.attempts
                .locked_until(&signed, now)
                .await
                .unwrap()
                .is_none()
        );
    }

    #[tokio::test]
    async fn locked_before_parsing() {
        let r = Rig::new(true, 1);
        let u = UserId::from_registry("pk-user-1").unwrap();
        let mut a = SoftAuthenticator::new_es256();
        r.totp(&u).await;
        r.enrol(&u, &a).await;
        let unknown = r
            .good(&u, &mut SoftAuthenticator::new_es256(), SESSION)
            .await;
        assert!(matches!(
            r.answer(&u, &unknown, SESSION).await,
            Err(FactorError::Locked { .. })
        ));
        let (calls, checks, failures) = (r.store.calls(), r.checks(), r.failures());
        let good = r.good(&u, &mut a, SESSION).await;
        for answer in ["not json", good.as_str()] {
            assert!(matches!(
                r.answer(&u, answer, SESSION).await,
                Err(FactorError::Locked { .. })
            ));
        }
        assert_eq!(
            (r.store.calls(), r.checks(), r.failures()),
            (calls, checks, failures)
        );
        assert_eq!(
            r.store.inner.challenges(),
            1,
            "the page's challenge is untouched"
        );
    }
}
