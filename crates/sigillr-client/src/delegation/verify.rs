//! [`Client::verify_delegation`]: the ordered checks, offline first, then the lookups.

use ssh_key::PublicKey;
use time::OffsetDateTime;

use super::error::DelegationError;
use super::sig::{self, SigFault};
use super::statement::Statement;
use super::{Accepted, Envelope, NAMESPACE, OnBehalf, Policy, RESERVED_NAMESPACES};
use crate::wire::IdentityKind;
use crate::{Client, IdentityStatus, KeyLookup, KeyStatus, KeyType, KeyUsage};

impl Client {
    /// Checks that `work_signature` (SSHSIG armour over `work`, in `policy`'s work namespace)
    /// was made under the delegation in `envelope`, at the client clock's `now_utc()`.
    ///
    /// The offline checks come first (form, cap, audience, window, the delegate's signature
    /// over the work, the statement's signature and the key it embeds), so a malformed,
    /// expired or misdirected statement costs no lookup. Then the delegator's key is looked up
    /// (one lookup for a person, two for an organisation's own key, three for an admin of an
    /// organisation), each served from the cache when fresh.
    ///
    /// # Errors
    /// A [`DelegationError`]: a refusal, or [`DelegationError::Lookup`] when the registry could
    /// not answer, which is no verdict. An error never carries an acceptance.
    pub fn verify_delegation(
        &self,
        envelope: &Envelope,
        work: &[u8],
        work_signature: &str,
        policy: &Policy,
    ) -> Result<Accepted, DelegationError> {
        let now = self.inner.clock.now_utc();

        // 1. Parse.
        let statement = Statement::parse(envelope.statement())?;

        // 2. Cap (R-3). A window equal to the cap is accepted.
        let window = statement.not_after - statement.not_before;
        let window = std::time::Duration::try_from(window).unwrap_or(std::time::Duration::MAX);
        if window > policy.max_window {
            return Err(DelegationError::WindowOverCap {
                window,
                cap: policy.max_window,
            });
        }

        // 3. Audience.
        if statement.audience != policy.audience {
            return Err(DelegationError::WrongAudience);
        }

        // 4. Window, at the verifier's time.
        if now < statement.not_before {
            return Err(DelegationError::NotYetValid {
                not_before: statement.not_before,
            });
        }
        if now >= statement.not_after {
            return Err(DelegationError::Expired {
                not_after: statement.not_after,
            });
        }

        // 5. The delegate's signature over the work.
        if RESERVED_NAMESPACES.contains(&policy.work_namespace.as_str()) {
            return Err(DelegationError::WorkNamespaceNotAllowed {
                namespace: policy.work_namespace.clone(),
            });
        }
        let delegate = sig::delegate_key(&statement.delegate_key)?;
        let work_sig = sig::parse_armour(work_signature)?;
        sig::verify_in(&policy.work_namespace, &delegate, work, &work_sig).map_err(
            |f| match f {
                SigFault::KeyMismatch => DelegationError::WorkNotByDelegate,
                SigFault::Namespace | SigFault::WeakHash | SigFault::Invalid => {
                    DelegationError::WorkSignatureInvalid
                }
            },
        )?;

        // 6. The statement's signature, by the key it embeds, which must be the named one.
        let statement_sig = sig::parse_armour(envelope.signature())?;
        let signer = PublicKey::new(statement_sig.public_key().clone(), "");
        sig::verify_in(NAMESPACE, &signer, envelope.statement(), &statement_sig)
            .map_err(|_| DelegationError::StatementSignatureInvalid)?;
        if sig::registry_fingerprint(&signer) != statement.delegator_key {
            return Err(DelegationError::DelegatorKeyMismatch);
        }

        let mut commits = Vec::with_capacity(3);

        // 7. The delegator key's lookup.
        let key = self
            .key(&statement.delegator_key)
            .map_err(DelegationError::Lookup)?
            .into_found()
            .ok_or(DelegationError::UnknownDelegatorKey)?;
        commits.push(key.registry_commit.clone());
        if key.key_type != KeyType::Ssh || key.usage != KeyUsage::Signing {
            return Err(DelegationError::DelegatorKeyNotAllowed);
        }
        let status = key.status_at(now);
        if status != KeyStatus::Active {
            return Err(DelegationError::DelegatorKeyNotValid(status));
        }
        if !identity_usable(key.identity.status) {
            return Err(DelegationError::DelegatorIdentityNotActive(
                key.identity.status,
            ));
        }

        // 8. On whose behalf.
        let accepted = |delegator: String,
                        on_behalf: OnBehalf,
                        delegate_user_id: Option<String>,
                        commits: Vec<String>| Accepted {
            id: statement.id.clone(),
            purpose: statement.purpose.clone(),
            delegator,
            on_behalf,
            delegate_fingerprint: sig::registry_fingerprint(&delegate),
            delegate_user_id,
            not_after: statement.not_after,
            checked_at: now,
            registry_commits: commits,
        };
        let owner_named = key
            .user_id
            .eq_ignore_ascii_case(&statement.delegator_user_id);
        match (owner_named, key.identity.kind) {
            (true, IdentityKind::Person) => {
                Ok(accepted(key.user_id, OnBehalf::Person, None, commits))
            }
            _ => self
                .on_behalf_of_organisation(&statement, &key, owner_named, &delegate, now, commits)
                .map(|(org, how, member, commits)| accepted(org, how, Some(member), commits)),
        }
    }

    /// Step 8's organisation branches and step 9: returns the organisation's user_id as the
    /// registry spells it, how its authority was shown, the member's user_id and the commits.
    fn on_behalf_of_organisation(
        &self,
        statement: &Statement,
        key: &KeyLookup,
        owner_named: bool,
        delegate: &PublicKey,
        now: OffsetDateTime,
        mut commits: Vec<String>,
    ) -> Result<(String, OnBehalf, String, Vec<String>), DelegationError> {
        let named = statement.delegator_user_id.as_str();
        let (org, how) = match (owner_named, key.identity.kind) {
            // The organisation's own key.
            (true, IdentityKind::Organisation) => (key.user_id.clone(), OnBehalf::Organisation),
            // An admin of the named organisation.
            (false, _) => {
                let admin = key
                    .memberships
                    .iter()
                    .any(|m| m.admin && m.org_user_id.eq_ignore_ascii_case(named));
                if !admin {
                    return Err(DelegationError::NotOnBehalfOf);
                }
                let answer = self.identity(named).map_err(DelegationError::Lookup)?;
                let org = answer
                    .into_found()
                    .ok_or(DelegationError::NotAnOrganisation)?;
                commits.push(org.registry_commit.clone());
                if org.identity.kind != IdentityKind::Organisation {
                    return Err(DelegationError::NotAnOrganisation);
                }
                if !identity_usable(org.identity.status) {
                    return Err(DelegationError::DelegatorIdentityNotActive(
                        org.identity.status,
                    ));
                }
                (org.identity.user_id, OnBehalf::OrganisationByAdmin)
            }
            // A person's key naming itself is accepted before this; any other kind fails
            // closed.
            (true, _) => return Err(DelegationError::NotOnBehalfOf),
        };

        // 9. The member (R-2).
        let member = self
            .key(&sig::registry_fingerprint(delegate))
            .map_err(DelegationError::Lookup)?
            .into_found()
            .ok_or(DelegationError::DelegateNotMember)?;
        commits.push(member.registry_commit.clone());
        let status = member.status_at(now);
        if member.key_type != KeyType::Ssh
            || member.usage != KeyUsage::Signing
            || status != KeyStatus::Active
            || !identity_usable(member.identity.status)
        {
            return Err(DelegationError::DelegateKeyNotValid(status));
        }
        if !member
            .memberships
            .iter()
            .any(|m| m.org_user_id.eq_ignore_ascii_case(&org))
        {
            return Err(DelegationError::DelegateNotMember);
        }
        Ok((org, how, member.user_id, commits))
    }
}

/// An identity whose keys are usable: `active`, or `disabling` until the disable takes effect.
fn identity_usable(status: IdentityStatus) -> bool {
    matches!(status, IdentityStatus::Active | IdentityStatus::Disabling)
}
