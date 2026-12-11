//! Registration: a presented certificate's key becomes a new identity's first login key.
//!
//! [`register`] checks the names (FEAT-013's rules), checks the key is not bound already, and
//! holds the registration provisional in the private store (FTR-022): nothing is committed until
//! a later login or a second key publishes it ([`crate::provisional`]).

use sigillr_model::names::{self, Refusal as NameError};
use sigillr_model::{Actor, AuditEvent, Issuer, KeyType, KeyUsage, Kind, Subject, UserId, format};
use sigillr_pki::{CertKind, ClientCert, KeyAlg};
use sigillr_private::{NewProvisional, ProvisionalError};
use sigillr_store::{Allow, NewKey, StoreError};
use time::OffsetDateTime;

use crate::ca_revocation::record_revocation_inputs;
use crate::login::{CheckedCert, Refusal};
use crate::moderation::{self, ModerationDeps};
use crate::notice::{self, NoticeAck, NoticeRequired};
use crate::orgs::{self, OrgCode, OrgCodeRefusal};
use crate::profile::{ProfileError, check_tags};
use crate::{AccountDeps, blocking};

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

/// A registration held provisional (FTR-022): nothing is published until a later login or a
/// second key publishes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegisteredIdentity {
    /// The new user_id, in its stored form.
    pub user_id: UserId,
    /// From when a login publishes it.
    pub confirmable_at: OffsetDateTime,
    /// When it is deleted unless published.
    pub expires_at: OffsetDateTime,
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
    /// A provisional registration already holds the key (FTR-022).
    #[error("the key is held by a provisional registration")]
    KeyHeld,
    /// As many registrations are held as the instance allows (FTR-022).
    #[error("the provisional registrations are full")]
    Full,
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

/// Registers a new person identity with the checked certificate's key as its first login key.
///
/// Names are checked first (FEAT-013), then the index says whether the key is bound (an
/// unreachable index refuses with [`Refusal::Unavailable`]), then whether the registry, a
/// provisional registration or the reserved names hold the name or the key (FTR-022), then the
/// registration is held provisional. The form must carry the acknowledgement of the current
/// permanence notice; the publication records it.
pub async fn register(
    deps: &AccountDeps,
    cert: CheckedCert,
    form: SignUp,
) -> Result<RegisteredIdentity, SignUpError> {
    register_with(deps, cert, form, SignUpProfile::default()).await
}

/// [`register`], then the publication at once, as a second key would publish it (FTR-022): for
/// tests and tools that need a published identity in one call. The answer carries the
/// registration commit.
#[doc(hidden)]
pub async fn register_published(
    deps: &AccountDeps,
    cert: CheckedCert,
    form: SignUp,
) -> Result<crate::provisional::Published, SignUpError> {
    register_published_with(deps, cert, form, SignUpProfile::default()).await
}

/// [`register_published`] for the kind `profile` names.
#[doc(hidden)]
pub async fn register_published_with(
    deps: &AccountDeps,
    cert: CheckedCert,
    form: SignUp,
    profile: SignUpProfile,
) -> Result<crate::provisional::Published, SignUpError> {
    let fp = cert.cert.fingerprint;
    register_with(deps, cert, form, profile).await?;
    crate::provisional::publish_now(deps, &fp)
        .await
        .map_err(|e| match e {
            crate::provisional::PublishProvisionalError::NoticeRequired(n) => {
                SignUpError::NoticeRequired(n)
            }
            crate::provisional::PublishProvisionalError::Store(e) => SignUpError::Store(e),
            other => {
                tracing::warn!(error = %other, "registration not published");
                SignUpError::Refused(Refusal::Unavailable)
            }
        })
}

/// [`names::check_user_id`], then a refusal of the user_ids this instance reserves
/// (`AccountDeps::reserved_user_ids`, compared folded).
pub(crate) fn check_user_id_here(deps: &AccountDeps, s: &str) -> Result<UserId, names::Refusal> {
    let user_id = names::check_user_id(s)?;
    let folded = names::fold(user_id.as_str());
    if deps.reserved_user_ids.iter().any(|r| *r == folded) {
        return Err(names::Refusal {
            field: names::Field::UserId,
            reason: names::Reason::Reserved,
        });
    }
    Ok(user_id)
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
    let user_id = match check_user_id_here(deps, &form.user_id) {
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
    // FTR-022: a name the registry holds (active, disabled or parked), a held or reserved name,
    // and a key held by a provisional registration are refused before anything is stored.
    taken_elsewhere(deps, &user_id, fingerprint).await?;
    // The acknowledgement is checked before anything is stored (FEAT-037); the publication
    // checks it again at the commit.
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
    // An allowance an upheld appeal granted is spent when the registration is published
    // (FEAT-048); here it only lets the names pass.
    let _ = allow;
    let result = hold_sign_up(
        deps,
        &cert,
        &form,
        &user_id,
        (pseudonym, tags),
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

/// The rest of a sign-up once every check passed (FTR-022): the revocation inputs of a
/// CA-issued key, then the provisional row (the checked names, tags and kind, the key as its
/// record will hold it, the acknowledgement, and the confirmable and expiry times). Nothing is
/// committed: a later login or a second key publishes it ([`crate::provisional::publish`]).
async fn hold_sign_up(
    deps: &AccountDeps,
    cert: &CheckedCert,
    form: &SignUp,
    user_id: &UserId,
    (pseudonym, tags): (Option<sigillr_model::Pseudonym>, Vec<String>),
    kind: Kind,
) -> Result<RegisteredIdentity, SignUpError> {
    let user_id = user_id.clone();
    let key = new_key(&cert.cert);
    let fingerprint = key.fingerprint;
    let issuer_kind = issuer_kind(&key.issuer);
    // A CA-issued key: keep what a later revocation check needs (serial, issuing CA, responder
    // addresses) in the private store only; the key file names just the issuer's DN. It is
    // stored before the row, so a held CA-issued key always has its inputs: if the write fails
    // the sign-up is refused with nothing held. `PrivateStore::delete_user` removes it with the
    // user's other private data (the purge does so for an expired registration).
    if let Some(issuer) = &cert.issuer
        && let Err(e) = record_revocation_inputs(deps, &user_id, &cert.cert, issuer).await
    {
        tracing::error!(error = %e, "revocation inputs not stored: sign-up refused");
        return Err(SignUpError::Refused(Refusal::Unavailable));
    }
    let ack = form
        .notice
        .clone()
        .ok_or(SignUpError::NoticeRequired(NoticeRequired::Missing))?;
    let now = deps.clock.now();
    let cfg = &deps.cfg.lifecycle;
    let row = NewProvisional {
        user_id: user_id.clone(),
        kind,
        pseudonym: pseudonym.map(|p| p.as_str().to_owned()),
        tags,
        fingerprint,
        key: serde_json::to_value(crate::provisional::HeldKey::of(&key))
            .map_err(|e| SignUpError::Store(StoreError::Git(e.to_string())))?,
        notice_version: ack.version,
        notice_sha256: ack.sha256,
        created_at: now,
        confirmable_at: now + cfg.provisional_confirm_after,
        expires_at: now + cfg.provisional_lifetime,
    };
    match deps
        .private
        .provisional()
        .insert(&row, cfg.provisional_max)
        .await
    {
        Ok(()) => {}
        Err(ProvisionalError::UserIdTaken) => return Err(SignUpError::UserIdTaken),
        Err(ProvisionalError::KeyHeld) => return Err(SignUpError::KeyHeld),
        Err(ProvisionalError::Full) => return Err(SignUpError::Full),
        Err(ProvisionalError::Db(e)) => {
            tracing::warn!(error = %e, "private store unavailable: sign-up refused");
            return Err(SignUpError::Refused(Refusal::Unavailable));
        }
    }
    // The audit gate refused the sign-up before this point if the sink did not accept (FTR-001).
    // The event carries the user_id, the fingerprint and the issuer's kind, and nothing of the
    // certificate's subject or alternative names (B-078).
    deps.audit.emit(AuditEvent {
        kind: "identity.provisional",
        at: now,
        actor: Actor::User(user_id.clone()),
        subjects: vec![
            Subject::User(user_id.clone()),
            Subject::Key(fingerprint),
            Subject::Other("issuer", issuer_kind.to_owned()),
        ],
        correlation_id: None,
    });
    Ok(RegisteredIdentity {
        user_id,
        confirmable_at: row.confirmable_at,
        expires_at: row.expires_at,
    })
}

/// Whether `user_id` is taken outside the index (FTR-022): its directory exists in the registry
/// (active, disabled or parked), a provisional registration holds it, or it is reserved. Also
/// `Some(owner)` when the key was ever bound (a parked identity's key keeps its fingerprint
/// file).
async fn taken_elsewhere(
    deps: &AccountDeps,
    user_id: &UserId,
    fingerprint: sigillr_model::Fingerprint,
) -> Result<(), SignUpError> {
    let reader = deps.reader.clone();
    let (uid, fp) = (user_id.clone(), fingerprint);
    let (dir, owner) = blocking(move || {
        let snap = reader.snapshot(reader.head()?)?;
        Ok((
            snap.exists(&sigillr_store::layout::identity_dir(&uid))?,
            snap.owner_of(&fp)?,
        ))
    })
    .await
    .map_err(|e| {
        tracing::warn!(error = %e, "registry unreadable: sign-up refused");
        SignUpError::Refused(Refusal::Unavailable)
    })?;
    if let Some(owner) = owner {
        return Err(SignUpError::AlreadyBound { user_id: owner });
    }
    if dir {
        return Err(SignUpError::UserIdTaken);
    }
    let store = deps.private.provisional();
    let unavailable = |e: sigillr_private::PrivateError| {
        tracing::warn!(error = %e, "private store unavailable: sign-up refused");
        SignUpError::Refused(Refusal::Unavailable)
    };
    if store
        .by_fingerprint(&fingerprint)
        .await
        .map_err(unavailable)?
        .is_some()
    {
        return Err(SignUpError::KeyHeld);
    }
    if store
        .by_user_id(user_id)
        .await
        .map_err(unavailable)?
        .is_some()
        || store
            .is_reserved(sigillr_model::id::sha256(user_id.as_str().as_bytes()))
            .await
            .map_err(unavailable)?
    {
        return Err(SignUpError::UserIdTaken);
    }
    Ok(())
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
            .join(format!("../sigillr/tests/all/fixtures/pki/{name}.cert.pem"));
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
