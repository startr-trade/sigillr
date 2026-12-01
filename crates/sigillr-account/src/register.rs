//! Registration: a presented certificate's key becomes a new identity's first login key.
//!
//! [`register`] checks the names (FEAT-013's rules), checks the key is not bound already, and
//! writes one registry commit (`identity.yaml`, the key file and the bind operation), then
//! brings the index up to it so the next page sees the new identity.

use sigillr_model::names::{self, Refusal as NameError};
use sigillr_model::{
    Actor, AuditEvent, CommitId, Issuer, KeyType, KeyUsage, Kind, Subject, UserId, format,
};
use sigillr_pki::{CertKind, ClientCert, KeyAlg};
use sigillr_store::{Allow, NewKey, Register, StoreError};

use crate::AccountDeps;
use crate::ca_revocation::record_revocation_inputs;
use crate::login::{CheckedCert, Refusal};
use crate::moderation::{self, ModerationDeps};
use crate::notice::{self, NoticeAck, NoticeRequired};
use crate::orgs::{self, OrgCode, OrgCodeRefusal};
use crate::profile::{ProfileError, check_tags};
use crate::publish::{PublishError, publish_new_with};

/// The sign-up form: what the person types.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SignUp {
    /// The user_id asked for.
    pub user_id: String,
    /// The pseudonym, if any; an empty or blank one counts as none.
    pub pseudonym: Option<String>,
    /// The permanence notice acknowledgement the form sent back (FEAT-037).
    pub notice: Option<NoticeAck>,
}

/// What else a sign-up says: the kind of identity and, for an organisation, the invite code it
/// registers with (FEAT-046), and the tags (FEAT-047). The default registers a person with no
/// tag.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SignUpProfile {
    /// Person (the default) or organisation.
    pub kind: Kind,
    /// The invite code typed, for an organisation; a person's sign-up ignores it.
    pub org_code: Option<String>,
    /// The tags as typed, one per entry (FEAT-047); checked with
    /// [`check_tags`](crate::profile::check_tags) and published in its stored encoding.
    pub tags: Vec<String>,
}

/// A registered identity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegisteredIdentity {
    /// The new user_id, in its stored form.
    pub user_id: UserId,
    /// The registry commit that holds it.
    pub commit: CommitId,
}

/// Why a sign-up was refused.
#[derive(Debug, thiserror::Error)]
pub enum SignUpError {
    /// The certificate (or the service) refused before any name was looked at.
    #[error("refused: {}", .0.code())]
    Refused(Refusal),
    /// The key is already bound, to `user_id`.
    #[error("the key is already bound to `{user_id}`")]
    AlreadyBound {
        /// The identity it is bound to.
        user_id: UserId,
    },
    /// The user_id or pseudonym breaks the naming rules.
    #[error("{0}")]
    Name(NameError),
    /// The current permanence notice was not acknowledged; nothing was stored or committed.
    #[error("the permanence notice must be acknowledged first")]
    NoticeRequired(NoticeRequired),
    /// The user_id is taken.
    #[error("the user_id is taken")]
    UserIdTaken,
    /// The registry could not be written; nothing was committed.
    #[error("the registry could not be written: {0}")]
    Store(StoreError),
    /// An organisation's invite code is missing, not valid, or cannot be checked (FEAT-046);
    /// nothing was stored or committed.
    #[error("the organisation's invite code was refused")]
    OrgCode(OrgCodeRefusal),
    /// A tag breaks the tag rules (FEAT-047); every error found. Nothing was stored or
    /// committed, and no appeal overrides a tag rule.
    #[error("the tags were refused")]
    Tags(Vec<ProfileError>),
}

/// The registry's `NewKey` for a presented certificate: an X.509 login key with the
/// certificate's SPKI (as PEM), validity and issuer (`self-signed`, or the CA's DN only). The
/// subject, its alternative names, the serial and the URLs are never part of it.
pub fn new_key(cert: &ClientCert) -> NewKey {
    let issuer = match (cert.kind, &cert.issuer_dn) {
        (CertKind::CaIssued, Some(dn)) => Issuer::Ca { dn: dn.clone() },
        (CertKind::CaIssued, None) => Issuer::Ca { dn: String::new() },
        (CertKind::SelfSigned, _) => Issuer::SelfSigned,
    };
    NewKey {
        fingerprint: cert.fingerprint,
        public_key: format::spki_to_pem(&cert.spki_der),
        algorithm: algorithm_name(cert.key_alg),
        key_type: KeyType::X509,
        usage: KeyUsage::Login,
        not_before: cert.not_before,
        not_after: Some(cert.not_after),
        issuer,
        subkeys: Vec::new(),
    }
}

/// The issuer's kind as an audit event names it: `self-signed` or `ca` (never the DN).
fn issuer_kind(issuer: &Issuer) -> &'static str {
    match issuer {
        Issuer::SelfSigned => "self-signed",
        Issuer::Ca { .. } => "ca",
    }
}

/// The key record's `algorithm`: `ecdsa-p256`, `ecdsa-p384`, `rsa-<bits>`.
fn algorithm_name(alg: KeyAlg) -> String {
    match alg {
        KeyAlg::EcP256 => "ecdsa-p256".to_owned(),
        KeyAlg::EcP384 => "ecdsa-p384".to_owned(),
        KeyAlg::Rsa { bits } => format!("rsa-{bits}"),
    }
}

/// The rule an upheld appeal lets `value` break, if `refusal` is that rule (FEAT-048);
/// otherwise the refusal itself. A store that cannot be asked keeps the refusal.
async fn allowance(
    deps: &AccountDeps,
    value: &str,
    refusal: NameError,
) -> Result<names::Reason, SignUpError> {
    let m = ModerationDeps::from(deps);
    match moderation::allowed_name(&m, refusal.field, value, &refusal.reason).await {
        Ok(true) => Ok(refusal.reason),
        Ok(false) => Err(SignUpError::Name(refusal)),
        Err(e) => {
            tracing::warn!(error = %e, "name allowances unreadable: the refusal stands");
            Err(SignUpError::Name(refusal))
        }
    }
}

/// Spends the allowances a committed sign-up used. A failure is logged: the identity is
/// committed, and the unspent allowance ends with its retention.
async fn spend_allowances(deps: &AccountDeps, form: &SignUp, used: &Allow) {
    let m = ModerationDeps::from(deps);
    let mut spend = Vec::new();
    if used.user_id.is_some() {
        spend.push((names::Field::UserId, form.user_id.as_str()));
    }
    if used.pseudonym.is_some()
        && let Some(p) = form.pseudonym.as_deref()
    {
        spend.push((names::Field::Pseudonym, p.trim()));
    }
    for (field, value) in spend {
        if let Err(e) = moderation::consume_allowance(&m, field, value).await {
            tracing::warn!(error = %e, "name allowance not spent");
        }
    }
}

/// Registers a new person identity with the checked certificate's key as its first login key.
///
/// Names are checked first (FEAT-013), then the index says whether the key is bound (an
/// unreachable index refuses with [`Refusal::Unavailable`]), then one registry commit, which
/// itself refuses a taken user_id or a bound key if a racing sign-up got there first. The
/// form must carry the acknowledgement of the current permanence notice; the commit goes
/// through [`publish_new_with`], which records it first. The index is brought up to the commit
/// before this returns.
pub async fn register(
    deps: &AccountDeps,
    cert: CheckedCert,
    form: SignUp,
) -> Result<RegisteredIdentity, SignUpError> {
    register_with(deps, cert, form, SignUpProfile::default()).await
}

/// [`register`] for the kind `profile` names. An organisation needs an invite code issued by an
/// active identity (FEAT-046): it is taken after the names, the key and the notice are checked
/// and before anything is stored, and released again if the registration then fails.
pub async fn register_with(
    deps: &AccountDeps,
    cert: CheckedCert,
    form: SignUp,
    profile: SignUpProfile,
) -> Result<RegisteredIdentity, SignUpError> {
    let mut allow = Allow::default();
    let user_id = match names::check_user_id(&form.user_id) {
        Ok(u) => u,
        Err(r) => {
            let reason = allowance(deps, &form.user_id, r).await?;
            let checked =
                names::check_user_id_allowing(&form.user_id, &reason).map_err(SignUpError::Name)?;
            allow.user_id = Some(reason);
            checked
        }
    };
    let pseudonym = match form.pseudonym.as_deref().map(str::trim) {
        Some(p) if !p.is_empty() => Some(match names::check_pseudonym(p) {
            Ok(p) => p,
            Err(r) => {
                let reason = allowance(deps, p, r).await?;
                let checked =
                    names::check_pseudonym_allowing(p, &reason).map_err(SignUpError::Name)?;
                allow.pseudonym = Some(reason);
                checked
            }
        }),
        _ => None,
    };
    // FEAT-047: the tags follow the profile page's rules, every error at once.
    let tags = check_tags(&profile.tags).map_err(SignUpError::Tags)?;
    let fingerprint = new_key(&cert.cert).fingerprint;
    match deps.index.key(&fingerprint).await {
        Ok((Some(answer), _)) => {
            return Err(SignUpError::AlreadyBound {
                user_id: answer.identity.record.user_id,
            });
        }
        Ok((None, _)) => {}
        Err(e) => {
            tracing::warn!(error = %e, "index unavailable: sign-up refused");
            return Err(SignUpError::Refused(Refusal::Unavailable));
        }
    }
    // The acknowledgement is checked before anything is stored or committed (FEAT-037);
    // `publish_new` checks it again at the commit.
    notice::require(None, form.notice.as_ref()).map_err(SignUpError::NoticeRequired)?;
    // An organisation spends its invite code before anything is stored; on any later error
    // the code is released so the person can retry.
    let code = match profile.kind {
        Kind::Organisation => {
            let typed = profile.org_code.as_deref().map(str::trim).unwrap_or("");
            if typed.is_empty() {
                return Err(SignUpError::OrgCode(OrgCodeRefusal::Required));
            }
            let code =
                OrgCode::parse(typed).ok_or(SignUpError::OrgCode(OrgCodeRefusal::Invalid))?;
            let issuer = orgs::take_code(deps, &code, &user_id)
                .await
                .map_err(SignUpError::OrgCode)?;
            Some((code, issuer))
        }
        Kind::Person => None,
    };
    let result = commit_sign_up(
        deps,
        &cert,
        &form,
        &user_id,
        (pseudonym, tags),
        allow,
        profile.kind,
    );
    let committed = match result.await {
        Ok(c) => c,
        Err(e) => {
            if let Some((code, _)) = &code {
                orgs::release_code(deps, code).await;
            }
            return Err(e);
        }
    };
    if let Some((_, issuer)) = code {
        deps.audit.emit(AuditEvent {
            kind: orgs::ORG_CODE_USED,
            at: deps.clock.now(),
            actor: Actor::User(user_id.clone()),
            subjects: vec![
                Subject::User(user_id.clone()),
                Subject::Other("issuer", issuer.as_str().to_owned()),
            ],
            correlation_id: None,
        });
    }
    Ok(committed)
}

/// The rest of a sign-up once every check passed: the revocation inputs of a CA-issued key, the
/// registration commit and its audit events.
async fn commit_sign_up(
    deps: &AccountDeps,
    cert: &CheckedCert,
    form: &SignUp,
    user_id: &UserId,
    (pseudonym, tags): (Option<sigillr_model::Pseudonym>, Vec<String>),
    allow: Allow,
    kind: Kind,
) -> Result<RegisteredIdentity, SignUpError> {
    let user_id = user_id.clone();
    let key = new_key(&cert.cert);
    let fingerprint = key.fingerprint;
    let issuer_kind = issuer_kind(&key.issuer);
    // A CA-issued key: keep what a later revocation check needs (serial, issuing CA, responder
    // addresses) in the private store only; the key file names just the issuer's DN. It is
    // stored before the commit, so a bound CA-issued key always has its inputs: if the write
    // fails the sign-up is refused with nothing committed. If the commit then fails, the row
    // stays: it holds no public data, names a key that is not bound (the sweep reads only bound
    // keys) and `PrivateStore::delete_user` removes it with the user's other private data.
    if let Some(issuer) = &cert.issuer
        && let Err(e) = record_revocation_inputs(deps, &user_id, &cert.cert, issuer).await
    {
        tracing::error!(error = %e, "revocation inputs not stored: sign-up refused");
        return Err(SignUpError::Refused(Refusal::Unavailable));
    }
    let req = Register {
        user_id: user_id.clone(),
        kind,
        pseudonym,
        tags,
        key,
        notice_version: None,
        binding_until: None,
    };
    let used = allow.clone();
    let committed = publish_new_with(deps, req, form.notice.as_ref(), allow)
        .await
        .map_err(|e| match e {
            PublishError::NoticeRequired(n) => SignUpError::NoticeRequired(n),
            PublishError::Store(StoreError::UserIdTaken(_)) => SignUpError::UserIdTaken,
            PublishError::Store(StoreError::KeyAlreadyBound { owner }) => {
                SignUpError::AlreadyBound { user_id: owner }
            }
            PublishError::Store(StoreError::NameRefused(r)) => SignUpError::Name(r),
            PublishError::Store(other) => SignUpError::Store(other),
        })?;
    // An allowance an upheld appeal granted is spent once the commit stands (FEAT-048).
    spend_allowances(deps, form, &used).await;
    // The audit gate refused the sign-up before this point if the sink did not accept (FTR-001).
    // The events carry the user_id, the fingerprint, the issuer's kind and the commit, and
    // nothing of the certificate's subject or alternative names (B-078).
    let at = deps.clock.now();
    deps.audit.emit(AuditEvent {
        kind: "identity.registered",
        at,
        actor: Actor::User(user_id.clone()),
        subjects: vec![
            Subject::User(user_id.clone()),
            Subject::Commit(committed.commit),
        ],
        correlation_id: None,
    });
    deps.audit.emit(AuditEvent {
        kind: "key.bound",
        at,
        actor: Actor::User(user_id.clone()),
        subjects: vec![
            Subject::User(user_id.clone()),
            Subject::Key(fingerprint),
            Subject::Other("issuer", issuer_kind.to_owned()),
            Subject::Commit(committed.commit),
        ],
        correlation_id: None,
    });
    Ok(RegisteredIdentity {
        user_id,
        commit: committed.commit,
    })
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use rustls::pki_types::CertificateDer;
    use rustls::pki_types::pem::PemObject;
    use sigillr_pki::{PresentedChain, parse_client_cert};

    use super::*;

    fn cert(name: &str) -> ClientCert {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join(format!("../sigillr/tests/fixtures/pki/{name}.cert.pem"));
        let chain = PresentedChain {
            leaf: CertificateDer::from_pem_file(path).expect("fixture"),
            intermediates: Vec::new(),
        };
        parse_client_cert(&chain).expect("fixture parses")
    }

    #[test]
    fn new_key_is_a_self_signed_login_key() {
        let c = cert("s1");
        let k = new_key(&c);
        assert_eq!(k.fingerprint, c.fingerprint);
        assert_eq!(k.key_type, KeyType::X509);
        assert_eq!(k.usage, KeyUsage::Login);
        assert_eq!(k.issuer, Issuer::SelfSigned);
        assert_eq!(k.algorithm, "ecdsa-p256");
        assert_eq!(k.not_after, Some(c.not_after));
        assert!(k.public_key.starts_with("-----BEGIN PUBLIC KEY-----"));
    }

    #[test]
    fn new_key_keeps_only_the_ca_dn() {
        let c = cert("ca_good");
        let k = new_key(&c);
        match &k.issuer {
            Issuer::Ca { dn } => {
                assert!(dn.contains("Sigillr Test Intermediate CA"), "{dn}");
                assert!(!dn.contains("Erika"), "{dn}");
            }
            Issuer::SelfSigned => panic!("ca_good is CA-issued"),
        }
        assert!(!format!("{k:?}").contains("Erika"));
    }

    #[test]
    fn new_key_names_rsa_bits() {
        assert_eq!(new_key(&cert("s_rsa")).algorithm, "rsa-2048");
    }
}
