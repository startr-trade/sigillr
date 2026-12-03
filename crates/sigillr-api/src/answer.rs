//! The wire types of the lookup API and the mapping from the index's answers.
//!
//! These are the contract (`openapi.json`, `lookup.proto`): adding a field is compatible,
//! removing or renaming one needs `/v2`.

use serde::{Deserialize, Serialize};
use sigillr_index::{
    IdentityAnswer, IdentityView, KeyAnswer, MemberRef, MemberRow, ParkedIdentityAnswer,
    ParkedKeyAnswer,
};
use sigillr_model::{
    By, EffectiveKeyStatus, IdentityRecord, IdentityStatus as ModelIdentityStatus,
    Issuer as ModelIssuer, KeyRecord, KeyType as ModelKeyType, KeyUsage as ModelKeyUsage,
    Kind as ModelKind, ParkedKey, Proofing as ModelProofing, UserId,
};
use time::OffsetDateTime;
use utoipa::ToSchema;

use crate::ca::{CaState, CaVerdict};
use crate::provisional::ProvisionalHit;

/// The kind of public key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub enum KeyType {
    /// An X.509 certificate's key.
    #[serde(rename = "x509")]
    X509,
    /// An SSH key.
    #[serde(rename = "ssh")]
    Ssh,
    /// An OpenPGP key.
    #[serde(rename = "openpgp")]
    Openpgp,
}

/// Whether a key lookup matched the key itself or one of its subkeys (FEAT-041).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum MatchedVia {
    /// The key's own fingerprint.
    Primary,
    /// A subkey the key lists (OpenPGP).
    Subkey,
}

/// What the key is used for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum KeyUsage {
    /// Logging in to the site.
    Login,
    /// Signing.
    Signing,
}

/// The key's status at `checked_at`: revoked wins over expired, which wins over suspended, which
/// wins over not yet valid. Clients must treat any value they do not know as not valid.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum KeyStatus {
    /// Bound, within its validity, not revoked.
    Active,
    /// `not_before` is still in the future.
    NotYetValid,
    /// `not_after` has passed.
    Expired,
    /// Revoked.
    Revoked,
    /// The issuing CA has put the certificate on hold (FTR-013): not usable while the hold
    /// lasts, and not final. Nothing about a hold is in the registry.
    Suspended,
    /// The binding's end has passed while the certificate is still valid: not valid until its
    /// owner confirms it by logging in (FTR-022).
    Lapsed,
    /// The key belongs to a registration that is not published yet: not valid (FTR-022).
    Provisional,
}

impl KeyStatus {
    /// The status once a CA-issued key's suspension is known: a suspended key is `suspended`
    /// unless it is revoked, expired or lapsed (revoked, expired, lapsed, suspended, not yet valid,
    /// active).
    pub fn with_suspension(self, suspended: bool) -> KeyStatus {
        match self {
            KeyStatus::Active | KeyStatus::NotYetValid if suspended => KeyStatus::Suspended,
            s => s,
        }
    }
}

/// Who revoked a key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum RevokedBy {
    /// The key's owner.
    User,
    /// The certificate's issuing CA (CRL or OCSP).
    Ca,
    /// The service (for example when the identity is disabled).
    Service,
}

/// How a key was revoked.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct Revocation {
    /// When.
    #[serde(with = "time::serde::rfc3339")]
    pub at: OffsetDateTime,
    /// Who.
    pub by: RevokedBy,
    /// A literal code: `user`, `key_compromise`, `ca:<crl reason>` or `identity_disabled`.
    pub reason: String,
}

/// The literal `"self-signed"`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub enum SelfSigned {
    /// `self-signed`
    #[serde(rename = "self-signed")]
    SelfSigned,
}

/// A certificate authority, named by its distinguished name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct CaIssuer {
    /// The issuer distinguished name.
    pub dn: String,
}

/// The issuer of the key's certificate: `"self-signed"`, or the CA.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(untagged)]
pub enum Issuer {
    /// `"self-signed"`
    SelfSigned(SelfSigned),
    /// `{"dn": …}`
    Ca(CaIssuer),
}

/// A CA-issued key's status at its issuing CA, as the last revocation check found it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum CaStatus {
    /// Not revoked, by an answer that is still fresh (at most 1 hour old).
    Good,
    /// Revoked by the issuing CA.
    Revoked,
    /// No fresh answer; treat the key as not valid.
    Unknown,
    /// On hold by the issuing CA, by an answer that is still fresh (FTR-013); not valid.
    Held,
}

impl CaStatus {
    /// The answer fields for `v`: the status, and for a good one when it was checked.
    pub fn fields(v: CaVerdict) -> (Option<CaStatus>, Option<OffsetDateTime>) {
        match v {
            CaVerdict::Good { checked_at } => (Some(CaStatus::Good), Some(checked_at)),
            CaVerdict::Revoked => (Some(CaStatus::Revoked), None),
            CaVerdict::Unknown => (Some(CaStatus::Unknown), None),
            CaVerdict::Held => (Some(CaStatus::Held), None),
        }
    }

    /// The key's status, CA status and check time for a CA-issued key whose registry status is
    /// `status` and whose CA state is `state` (FTR-013).
    pub fn apply(
        status: KeyStatus,
        state: CaState,
    ) -> (KeyStatus, Option<CaStatus>, Option<OffsetDateTime>) {
        let (ca_status, checked_at) = CaStatus::fields(state.verdict);
        (
            status.with_suspension(state.suspended),
            ca_status,
            checked_at,
        )
    }
}

/// A person or an organisation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum IdentityKind {
    /// A person.
    Person,
    /// An organisation.
    Organisation,
}

/// How far the identity has been proofed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "kebab-case")]
pub enum Proofing {
    /// Every identity starts here.
    SelfAsserted,
    /// Verified.
    Verified,
}

/// What a proof rests on (FTR-030): `domain`, the organisation proved control of the domain.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "kebab-case")]
pub enum ProofBasis {
    /// The organisation proved control of the domain in `basis_ref`.
    Domain,
}

/// The proof behind a `verified` level (FTR-030): present only while the proof stands.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct ProofAnswer {
    /// What the proof rests on.
    pub basis: ProofBasis,
    /// For `domain`, the domain the organisation proved.
    pub basis_ref: String,
    /// When the proof was made or last renewed.
    #[serde(with = "time::serde::rfc3339")]
    pub verified_at: OffsetDateTime,
    /// When the proof ends unless it is renewed; from then the identity reads `self-asserted`.
    #[serde(with = "time::serde::rfc3339")]
    pub expires_at: OffsetDateTime,
}

/// The identity's lifecycle status.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum IdentityStatus {
    /// Active.
    Active,
    /// A disable request is in its cancellation window.
    Disabling,
    /// Irrevocably disabled.
    Disabled,
    /// Retired.
    Retired,
    /// Parked: it had no valid key for a year and left the current registry; its keys answer
    /// with their last status (FTR-022).
    Parked,
    /// A registration not published yet: not valid (FTR-022).
    Provisional,
}

/// An identity.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct Identity {
    /// The user_id.
    pub user_id: String,
    /// Person or organisation.
    pub kind: IdentityKind,
    /// The pseudonym; null once blanked by a retire or disable.
    #[schema(required = true)]
    pub pseudonym: Option<String>,
    /// The proofing level at the time of the answer: `verified` only while its proof stands.
    pub proofing: Proofing,
    /// The proof behind a `verified` level; absent otherwise (FTR-030).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proof: Option<ProofAnswer>,
    /// The lifecycle status.
    pub status: IdentityStatus,
    /// The recovery waiting for its deadline; null when none is pending.
    #[schema(required = true)]
    pub pending_recovery: Option<PendingRecovery>,
    /// The disable waiting for its deadline; null when none is pending. Until `effective_at`
    /// the identity stays `disabling` and its keys stay valid.
    #[schema(required = true)]
    pub pending_disable: Option<PendingDisable>,
    /// Whether the public profile (pseudonym and tags) is active or retired. Retiring leaves
    /// `status` alone.
    pub profile_state: IdentityProfileState,
    /// When a parked identity was parked; absent otherwise (FTR-022).
    #[serde(
        default,
        with = "time::serde::rfc3339::option",
        skip_serializing_if = "Option::is_none"
    )]
    pub parked_since: Option<OffsetDateTime>,
}

/// The public profile's state: `active`, or `retired` (blanked and frozen for good) since
/// `retired_at`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct IdentityProfileState {
    /// `active` or `retired`.
    #[schema(required = true)]
    pub state: ProfileStateKind,
    /// When the profile was retired; null while it is active.
    #[schema(required = true)]
    #[serde(with = "time::serde::rfc3339::option")]
    pub retired_at: Option<OffsetDateTime>,
}

/// Whether the profile is active or retired.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ProfileStateKind {
    /// The profile can be edited.
    Active,
    /// The profile is retired for good.
    Retired,
}

impl IdentityProfileState {
    /// The state of a profile retired at `retired_at`, or active when `None`.
    pub fn from_retired_at(retired_at: Option<OffsetDateTime>) -> IdentityProfileState {
        IdentityProfileState {
            state: if retired_at.is_some() {
                ProfileStateKind::Retired
            } else {
                ProfileStateKind::Active
            },
            retired_at,
        }
    }
}

/// A disable waiting for its deadline: when it was asked for and when it takes effect unless
/// the owner cancels it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct PendingDisable {
    /// When it was requested.
    #[serde(with = "time::serde::rfc3339")]
    pub requested_at: OffsetDateTime,
    /// When it takes effect unless cancelled.
    #[serde(with = "time::serde::rfc3339")]
    pub effective_at: OffsetDateTime,
}

impl PendingDisable {
    /// The pending disable in the index's `pending_disable` JSON; `None` (logged) when it does
    /// not read.
    fn from_index(v: &serde_json::Value) -> Option<PendingDisable> {
        let p = serde_json::from_value(v.clone());
        if let Err(e) = &p {
            tracing::warn!(error = %e, "unreadable pending disable in the index");
        }
        p.ok()
    }
}

/// The second factor that authorised a recovery.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum RecoveryFactor {
    /// A code from an authenticator app.
    Totp,
    /// One of the identity's recovery codes.
    RecoveryCode,
    /// A passkey (FTR-010). The record never names the passkey itself.
    Passkey,
}

/// A recovery waiting for its deadline: the key it will bind, the second factor that
/// authorised it, and when it takes effect unless one of the identity's bound keys cancels it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct PendingRecovery {
    /// The recovery's id: 26 Crockford base32 characters.
    pub recovery_id: String,
    /// The fingerprint of the key it will bind.
    pub new_key: String,
    /// The second factor that authorised it.
    pub authorised_by: RecoveryFactor,
    /// When it was requested.
    #[serde(with = "time::serde::rfc3339")]
    pub requested_at: OffsetDateTime,
    /// When it takes effect unless cancelled.
    #[serde(with = "time::serde::rfc3339")]
    pub effective_after: OffsetDateTime,
}

impl PendingRecovery {
    /// The pending recovery in the index's `pending_recovery` JSON; `None` (logged) when it does
    /// not read.
    fn from_index(v: &serde_json::Value) -> Option<PendingRecovery> {
        let p = serde_json::from_value(v.clone());
        if let Err(e) = &p {
            tracing::warn!(error = %e, "unreadable pending recovery in the index");
        }
        p.ok()
    }
}

/// A key, as listed in an identity lookup.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct Key {
    /// `sha256:<64 hex>` (X.509), `ssh:<hex>` or `gpg:<hex>`.
    pub fingerprint: String,
    /// x509, ssh or openpgp.
    pub key_type: KeyType,
    /// login or signing.
    pub usage: KeyUsage,
    /// The status at `checked_at`.
    pub status: KeyStatus,
    /// Start of validity.
    #[serde(with = "time::serde::rfc3339")]
    pub not_before: OffsetDateTime,
    /// End of validity; null when the key does not expire.
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(required = true)]
    pub not_after: Option<OffsetDateTime>,
    /// The revocation, or null.
    #[schema(required = true)]
    pub revoked: Option<Revocation>,
    /// The binding's end: the key is `lapsed` from then until its owner confirms it by logging
    /// in (FTR-022); absent when the key has no binding end.
    #[serde(
        default,
        with = "time::serde::rfc3339::option",
        skip_serializing_if = "Option::is_none"
    )]
    pub binding_until: Option<OffsetDateTime>,
    /// The certificate's issuer.
    pub issuer: Issuer,
    /// CA-issued keys only: `good`, `revoked`, `held` or `unknown`, the issuing CA's answer at
    /// the last check; `good` and `held` only while that answer is fresh. Absent for self-signed keys. Clients must
    /// treat any value but `good` as not valid.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_status: Option<CaStatus>,
    /// When the CA's `good` answer was checked; absent otherwise.
    #[serde(
        default,
        with = "time::serde::rfc3339::option",
        skip_serializing_if = "Option::is_none"
    )]
    pub ca_checked_at: Option<OffsetDateTime>,
    /// The public key: SSH `<algorithm> <base64>` with no comment, or X.509 the PEM
    /// `SubjectPublicKeyInfo`, as the registry record holds it (FTR-005).
    pub public_key: String,
}

/// The answer to `GET /v1/keys/{fingerprint}`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct KeyLookup {
    /// `sha256:<64 hex>` (X.509), `ssh:<hex>` or `gpg:<hex>`.
    pub fingerprint: String,
    /// x509, ssh or openpgp.
    pub key_type: KeyType,
    /// The key algorithm, e.g. `ssh-ed25519` or `ecdsa-sha2-nistp256` (FEAT-041).
    pub algorithm: String,
    /// login or signing.
    pub usage: KeyUsage,
    /// The status at `checked_at`.
    pub status: KeyStatus,
    /// Start of validity.
    #[serde(with = "time::serde::rfc3339")]
    pub not_before: OffsetDateTime,
    /// End of validity; null when the key does not expire.
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(required = true)]
    pub not_after: Option<OffsetDateTime>,
    /// The revocation, or null.
    #[schema(required = true)]
    pub revoked: Option<Revocation>,
    /// The binding's end: the key is `lapsed` from then until its owner confirms it by logging
    /// in (FTR-022); absent when the key has no binding end.
    #[serde(
        default,
        with = "time::serde::rfc3339::option",
        skip_serializing_if = "Option::is_none"
    )]
    pub binding_until: Option<OffsetDateTime>,
    /// The certificate's issuer.
    pub issuer: Issuer,
    /// CA-issued keys only: `good`, `revoked`, `held` or `unknown`, the issuing CA's answer at
    /// the last check; `good` and `held` only while that answer is fresh. Absent for self-signed keys. Clients must
    /// treat any value but `good` as not valid.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_status: Option<CaStatus>,
    /// When the CA's `good` answer was checked; absent otherwise.
    #[serde(
        default,
        with = "time::serde::rfc3339::option",
        skip_serializing_if = "Option::is_none"
    )]
    pub ca_checked_at: Option<OffsetDateTime>,
    /// The public key: SSH `<algorithm> <base64>` with no comment, or X.509 the PEM
    /// `SubjectPublicKeyInfo`, as the registry record holds it (FTR-005).
    pub public_key: String,
    /// Whether the query matched the key itself (`primary`) or one of its subkeys (`subkey`).
    pub matched_via: MatchedVia,
    /// The user_id the key is bound to.
    pub user_id: String,
    /// The identity the key is bound to.
    pub identity: Identity,
    /// The registry commit the answer was read at (40 hex).
    pub registry_commit: String,
    /// When the status was computed.
    #[serde(with = "time::serde::rfc3339")]
    pub checked_at: OffsetDateTime,
    /// How many seconds the answer may be cached.
    pub cache_max_age: u32,
    /// The instance that answered: its origin, the same value as its OpenID Connect `iss`.
    pub instance: String,
    /// Present only when a mirror answered (FTR-002): where it syncs from, when it last synced,
    /// and whether that is older than its staleness limit. Absent from the online service.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mirror: Option<MirrorFreshness>,
    /// The active organisations whose member list names the identity the key is bound to, by
    /// organisation user_id (FEAT-046); empty when there are none.
    #[serde(default)]
    pub memberships: Vec<Membership>,
    /// Whether the organisation that owns the key designates it for its forge (FTR-036): its
    /// SSH signatures in the namespace `sigillr-forge-time` attest when the forge recorded a
    /// push. False when absent.
    #[serde(default)]
    pub forge_attestation: bool,
}

/// The answer to `GET /v1/identities/{user_id}`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct IdentityLookup {
    /// The identity.
    pub identity: Identity,
    /// Its keys, sorted by fingerprint, revoked and expired ones included.
    pub keys: Vec<Key>,
    /// The registry commit the answer was read at (40 hex).
    pub registry_commit: String,
    /// When the statuses were computed.
    #[serde(with = "time::serde::rfc3339")]
    pub checked_at: OffsetDateTime,
    /// How many seconds the answer may be cached.
    pub cache_max_age: u32,
    /// The instance that answered: its origin, the same value as its OpenID Connect `iss`.
    pub instance: String,
    /// Present only when a mirror answered (FTR-002): where it syncs from, when it last synced,
    /// and whether that is older than its staleness limit. Absent from the online service.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mirror: Option<MirrorFreshness>,
    /// The active organisations whose member list names this identity, by organisation user_id
    /// (FEAT-046); empty when there are none.
    #[serde(default)]
    pub memberships: Vec<Membership>,
}

/// An organisation an identity is a member of (FEAT-046).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct Membership {
    /// The organisation's user_id.
    pub org_user_id: String,
    /// The organisation's pseudonym, or its user_id when it has none.
    pub org_pseudonym: String,
    /// When the member was listed (their acceptance's commit time).
    #[serde(with = "time::serde::rfc3339")]
    pub since: OffsetDateTime,
    /// Whether the member holds the organisation's admin role.
    pub admin: bool,
}

impl From<&MemberRef> for Membership {
    fn from(m: &MemberRef) -> Membership {
        Membership {
            org_user_id: m.org_user_id.as_str().to_owned(),
            org_pseudonym: m.org_pseudonym.clone(),
            since: m.since,
            admin: m.admin,
        }
    }
}

/// A member of an organisation (FEAT-046).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct Member {
    /// The member's user_id.
    pub user_id: String,
    /// When they were listed.
    #[serde(with = "time::serde::rfc3339")]
    pub since: OffsetDateTime,
    /// Whether they hold the admin role.
    pub admin: bool,
}

impl From<&MemberRow> for Member {
    fn from(m: &MemberRow) -> Member {
        Member {
            user_id: m.user_id.as_str().to_owned(),
            since: m.since,
            admin: m.admin,
        }
    }
}

/// The answer to `GET /v1/orgs/{org}/members` (FEAT-046).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct MembersPage {
    /// The members, by user_id.
    pub members: Vec<Member>,
    /// The cursor of the next page (pass it as `after`); null on the last page.
    #[schema(required = true)]
    pub next: Option<String>,
    /// The registry commit the answer was read at (40 hex).
    pub registry_commit: String,
}

/// A former member of an organisation (FTR-034): only the user_id, the span's dates and how it
/// ended, every one already public in the registry history.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct FormerMember {
    /// The member's user_id.
    pub user_id: String,
    /// When the membership began.
    #[serde(with = "time::serde::rfc3339")]
    pub from: OffsetDateTime,
    /// When it ended.
    #[serde(with = "time::serde::rfc3339")]
    pub to: OffsetDateTime,
    /// `left`, `removed` (by an admin) or `ended` (the member's own identity ended).
    pub how: String,
    /// Why it ended (FTR-036): `left`, `removed`, `ended` or `for_cause`. A removal recorded
    /// before reasons existed reads `removed`.
    pub reason: String,
    /// Until when the organisation vouched for the member (FTR-036): for cause, the effective
    /// time the admin set (possibly before `to`); otherwise `to`. UTC.
    #[serde(with = "time::serde::rfc3339")]
    pub vouched_until: OffsetDateTime,
}

impl From<&sigillr_index::FormerMember> for FormerMember {
    fn from(f: &sigillr_index::FormerMember) -> FormerMember {
        FormerMember {
            user_id: f.user_id.as_str().to_owned(),
            from: f.from,
            to: f.to,
            how: f.how.as_str().to_owned(),
            reason: f.reason.as_str().to_owned(),
            vouched_until: f.vouched_until,
        }
    }
}

/// One ended membership of one identity in one organisation (FTR-036).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct MembershipSpan {
    /// When the membership began. UTC.
    #[serde(with = "time::serde::rfc3339")]
    pub from: OffsetDateTime,
    /// When it ended. UTC.
    #[serde(with = "time::serde::rfc3339")]
    pub to: OffsetDateTime,
    /// `left`, `removed` (by an admin) or `ended` (the member's own identity ended).
    pub how: String,
    /// Why it ended: `left`, `removed`, `ended` or `for_cause`.
    pub reason: String,
    /// Until when the organisation vouched for the member: for cause, the effective time;
    /// otherwise `to`. UTC.
    #[serde(with = "time::serde::rfc3339")]
    pub vouched_until: OffsetDateTime,
}

impl From<&sigillr_index::FormerMember> for MembershipSpan {
    fn from(f: &sigillr_index::FormerMember) -> MembershipSpan {
        MembershipSpan {
            from: f.from,
            to: f.to,
            how: f.how.as_str().to_owned(),
            reason: f.reason.as_str().to_owned(),
            vouched_until: f.vouched_until,
        }
    }
}

/// The current membership of an identity in an organisation (FTR-036).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct CurrentMembership {
    /// When it began. UTC.
    #[serde(with = "time::serde::rfc3339")]
    pub since: OffsetDateTime,
    /// Whether the member holds the admin role.
    pub admin: bool,
}

/// The answer to `GET /v1/orgs/{org}/members/{user_id}/spans` (FTR-036): one identity's
/// membership of one organisation over time, from which a verifier judges whether it was a
/// member at a trusted time. Only user_ids, fixed words and UTC times.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct MembershipSpansAnswer {
    /// The organisation's user_id.
    pub org_user_id: String,
    /// The organisation's status now.
    pub org_status: IdentityStatus,
    /// The identity asked about.
    pub user_id: String,
    /// The current membership, or null when the identity is not listed now.
    #[schema(required = true)]
    pub current: Option<CurrentMembership>,
    /// The ended memberships, newest end first, at most 1,000.
    pub spans: Vec<MembershipSpan>,
    /// True when older ended memberships exist than `spans` holds.
    pub truncated: bool,
    /// The registry commit the answer was read at (40 hex).
    pub registry_commit: String,
    /// When the answer was computed.
    #[serde(with = "time::serde::rfc3339")]
    pub checked_at: OffsetDateTime,
    /// How many seconds the answer may be cached.
    pub cache_max_age: u32,
    /// The instance that answered: its origin, the same value as its OpenID Connect `iss`.
    pub instance: String,
    /// Present only when a mirror answered (FTR-002).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mirror: Option<MirrorFreshness>,
}

impl MembershipSpansAnswer {
    /// The wire answer for `sp`, checked at `now`, cacheable for `cache_max_age` seconds, from
    /// the instance `instance`.
    pub fn from_spans(
        sp: &sigillr_index::MembershipSpans,
        now: OffsetDateTime,
        cache_max_age: u32,
        instance: &str,
    ) -> MembershipSpansAnswer {
        MembershipSpansAnswer {
            org_user_id: sp.org.as_str().to_owned(),
            org_status: identity_status(sp.org_status),
            user_id: sp.member.as_str().to_owned(),
            current: sp.current.map(|c| CurrentMembership {
                since: c.since,
                admin: c.admin,
            }),
            spans: sp.ended.iter().map(MembershipSpan::from).collect(),
            truncated: sp.truncated,
            registry_commit: sp.commit.to_string(),
            checked_at: checked_at(now),
            cache_max_age,
            instance: instance.to_owned(),
            mirror: None,
        }
    }
}

/// The wire status of a registry status.
fn identity_status(s: ModelIdentityStatus) -> IdentityStatus {
    match s {
        ModelIdentityStatus::Active => IdentityStatus::Active,
        ModelIdentityStatus::Disabling => IdentityStatus::Disabling,
        ModelIdentityStatus::Disabled => IdentityStatus::Disabled,
        ModelIdentityStatus::Retired => IdentityStatus::Retired,
    }
}

/// The answer to `GET /v1/orgs/{org}/former-members` (FTR-034).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct FormerMembersPage {
    /// The former members, newest end first.
    pub former_members: Vec<FormerMember>,
    /// The cursor of the next page (pass it as `after`); null on the last page.
    #[schema(required = true)]
    pub next: Option<String>,
    /// The registry commit the answer was read at (40 hex).
    pub registry_commit: String,
}

/// The answer to `GET /v1/identities/{user_id}/memberships` (FEAT-046).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct Memberships {
    /// The active organisations whose member list names the identity, by organisation user_id.
    pub memberships: Vec<Membership>,
    /// The registry commit the answer was read at (40 hex).
    pub registry_commit: String,
}

/// How fresh a mirror's answer is (FTR-002): the `mirror` block of a lookup answered by a
/// mirror. A stale answer is still served, with `Warning: 110` and a cache lifetime of at most
/// 60 s.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct MirrorFreshness {
    /// The upstream registry address the mirror syncs from.
    pub upstream: String,
    /// When the mirror last synced.
    #[serde(with = "time::serde::rfc3339")]
    pub synced_at: OffsetDateTime,
    /// True when the last sync is older than `stale_after_seconds`.
    pub stale: bool,
    /// The mirror's staleness limit, in seconds.
    pub stale_after_seconds: u64,
}

/// An error, as `application/problem+json` (RFC 9457).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct Problem {
    /// Always `about:blank`: `code` tells the problems apart.
    #[serde(rename = "type")]
    pub problem_type: String,
    /// The HTTP status phrase.
    pub title: String,
    /// The HTTP status.
    pub status: u16,
    /// What went wrong, for people.
    pub detail: String,
    /// The stable code: `invalid_fingerprint`, `invalid_user_id`, `key_not_found`,
    /// `identity_not_found`, `identity_disabled`, `index_behind`, `index_unavailable` or
    /// `registry_not_verified`; for the organisation routes (FEAT-046) also
    /// `not_an_organisation`, `bad_limit`, `bad_cursor` and `not_served_by_a_mirror`; for the
    /// directory routes (FEAT-047) also `query_too_short`, `query_too_long`, `invalid_tag`, `too_many_tags`,
    /// `bad_kind` and `rate_limited`.
    pub code: String,
    /// The registry commit, when the index answered.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub registry_commit: Option<String>,
    /// How many seconds the answer may be cached (on a 404, as on a 200).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_max_age: Option<u32>,
    /// Why, more precisely than `code`, where a code has several causes (FEAT-048:
    /// `not_appealable` with `rule_never_overridden`, `refused_by_several_rules` or
    /// `user_id_never_reused`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

impl Problem {
    pub(crate) fn new(status: u16, title: &str, code: &str, detail: &str) -> Problem {
        Problem {
            problem_type: "about:blank".to_owned(),
            title: title.to_owned(),
            status,
            detail: detail.to_owned(),
            code: code.to_owned(),
            registry_commit: None,
            cache_max_age: None,
            reason: None,
        }
    }

    /// 400 `invalid_fingerprint`.
    pub fn invalid_fingerprint() -> Problem {
        Problem::new(
            400,
            "Bad Request",
            "invalid_fingerprint",
            "The fingerprint is not `sha256:<64 hex>`, `sha256-<64 hex>` or 64 hex.",
        )
    }

    /// 400 `invalid_user_id`.
    pub fn invalid_user_id() -> Problem {
        Problem::new(
            400,
            "Bad Request",
            "invalid_user_id",
            "The user_id is not one the registry can hold.",
        )
    }

    /// 404 `key_not_found`, read at `commit`, cacheable for `cache_max_age` seconds.
    pub fn key_not_found(commit: String, cache_max_age: u32) -> Problem {
        Problem {
            registry_commit: Some(commit),
            cache_max_age: Some(cache_max_age),
            ..Problem::new(
                404,
                "Not Found",
                "key_not_found",
                "No key with this fingerprint is registered.",
            )
        }
    }

    /// 404 `identity_not_found`, read at `commit`, cacheable for `cache_max_age` seconds.
    pub fn identity_not_found(commit: String, cache_max_age: u32) -> Problem {
        Problem {
            registry_commit: Some(commit),
            cache_max_age: Some(cache_max_age),
            ..Problem::new(
                404,
                "Not Found",
                "identity_not_found",
                "No identity with this user_id is registered.",
            )
        }
    }

    /// 404 `not_an_organisation` (FEAT-046): the user_id is not an active organisation.
    pub fn not_an_organisation() -> Problem {
        Problem::new(
            404,
            "Not Found",
            "not_an_organisation",
            "No active organisation with this user_id is registered.",
        )
    }

    /// 400 `bad_limit` (FEAT-046, shared with FEAT-047): a `limit` that is not a whole number or
    /// is 0. A limit above a route's maximum is clamped to it, not refused.
    pub fn bad_limit() -> Problem {
        Problem::new(
            400,
            "Bad Request",
            "bad_limit",
            "The limit is not a whole number of at least 1.",
        )
    }

    /// 400 `bad_cursor` (FEAT-046): the `after` cursor is not a user_id.
    pub fn bad_cursor() -> Problem {
        Problem::new(
            400,
            "Bad Request",
            "bad_cursor",
            "The cursor is not one this route gave.",
        )
    }

    /// 400 `query_too_short` (FEAT-047): no search query, or a word of it used under 2
    /// characters.
    pub fn query_too_short() -> Problem {
        Problem::new(
            400,
            "Bad Request",
            "query_too_short",
            "Give at least one word to search for, each word at least 2 characters long.",
        )
    }

    /// 400 `query_too_long` (FEAT-047): a search query over 128 bytes.
    pub fn query_too_long() -> Problem {
        Problem::new(
            400,
            "Bad Request",
            "query_too_long",
            "The search query is longer than 128 bytes.",
        )
    }

    /// 400 `invalid_tag` (FEAT-047): a tag that folds to nothing or to more than 64 characters.
    pub fn invalid_tag() -> Problem {
        Problem::new(
            400,
            "Bad Request",
            "invalid_tag",
            "The tag is empty or longer than 64 characters.",
        )
    }

    /// 400 `too_many_tags` (FTR-035): a selection of more than three tags (the path tag and two
    /// `also`).
    pub fn too_many_tags() -> Problem {
        Problem::new(
            400,
            "Bad Request",
            "too_many_tags",
            "A selection holds at most three tags: the tag and two also.",
        )
    }

    /// 400 `bad_kind` (FEAT-047): a `kind` other than `person` or `organisation`.
    pub fn bad_kind() -> Problem {
        Problem::new(
            400,
            "Bad Request",
            "bad_kind",
            "The kind is neither person nor organisation.",
        )
    }

    /// 409 `not_served_by_a_mirror` (FTR-002): a route that is not a lookup, asked of a mirror.
    pub fn not_served_by_a_mirror() -> Problem {
        Problem {
            problem_type: "urn:sigillr:problem:mirror-read-only".to_owned(),
            ..Problem::new(
                409,
                "Not served by a mirror",
                "not_served_by_a_mirror",
                "This is a read-only mirror; ask the online service.",
            )
        }
    }

    /// 410 `identity_disabled` (FEAT-042): the identity is disabled or retired for good, read at
    /// `commit`, cacheable for `cache_max_age` seconds.
    pub fn identity_disabled(commit: String, cache_max_age: u32) -> Problem {
        Problem {
            registry_commit: Some(commit),
            cache_max_age: Some(cache_max_age),
            ..Problem::new(
                410,
                "Gone",
                "identity_disabled",
                "This identity is disabled for good; it has no DID document.",
            )
        }
    }

    /// 503 `index_behind`: retry after 1 s.
    pub fn index_behind() -> Problem {
        Problem::new(
            503,
            "Service Unavailable",
            "index_behind",
            "The index has not yet caught up with the registry; retry shortly.",
        )
    }

    /// 503 `index_unavailable`: retry after 5 s.
    pub fn index_unavailable() -> Problem {
        Problem::new(
            503,
            "Service Unavailable",
            "index_unavailable",
            "The index cannot answer now; retry later.",
        )
    }

    /// 503 `registry_not_verified` (DEF-007): retry after 60 s, never stored.
    pub fn registry_not_verified() -> Problem {
        Problem::new(
            503,
            "Service Unavailable",
            "registry_not_verified",
            "The registry failed its integrity check; this instance answers again once its operator has repaired it.",
        )
    }

    /// 429 `rate_limited` (FEAT-048): too many requests of one kind from this client; the
    /// window ends in `retry_after_secs` seconds (the limiter also sends `Retry-After`).
    pub fn rate_limited(retry_after_secs: u64) -> Problem {
        Problem::new(
            429,
            "Too Many Requests",
            "rate_limited",
            &format!(
                "Too many requests of this kind from your network; try again in {retry_after_secs} seconds."
            ),
        )
    }

    /// The seconds a client should wait before retrying, for a 503.
    pub fn retry_after(&self) -> Option<u32> {
        match self.code.as_str() {
            "index_behind" => Some(1),
            "index_unavailable" => Some(5),
            "registry_not_verified" => Some(60),
            _ => None,
        }
    }
}

/// The time an answer is checked at, in whole seconds as the wire shows it.
pub fn checked_at(now: OffsetDateTime) -> OffsetDateTime {
    now.replace_nanosecond(0).unwrap_or(now)
}

fn key_type(t: ModelKeyType) -> KeyType {
    match t {
        ModelKeyType::X509 => KeyType::X509,
        ModelKeyType::Ssh => KeyType::Ssh,
        ModelKeyType::OpenPgp => KeyType::Openpgp,
    }
}

fn usage(u: ModelKeyUsage) -> KeyUsage {
    match u {
        ModelKeyUsage::Login => KeyUsage::Login,
        ModelKeyUsage::Signing => KeyUsage::Signing,
    }
}

fn status(s: EffectiveKeyStatus) -> KeyStatus {
    match s {
        EffectiveKeyStatus::Active => KeyStatus::Active,
        EffectiveKeyStatus::NotYetValid => KeyStatus::NotYetValid,
        EffectiveKeyStatus::Expired => KeyStatus::Expired,
        EffectiveKeyStatus::Revoked => KeyStatus::Revoked,
        EffectiveKeyStatus::Lapsed => KeyStatus::Lapsed,
    }
}

fn issuer(i: &ModelIssuer) -> Issuer {
    match i {
        ModelIssuer::SelfSigned => Issuer::SelfSigned(SelfSigned::SelfSigned),
        ModelIssuer::Ca { dn } => Issuer::Ca(CaIssuer { dn: dn.clone() }),
    }
}

fn identity_record(
    r: &IdentityRecord,
    pending_recovery: Option<PendingRecovery>,
    pending_disable: Option<PendingDisable>,
    profile_retired_at: Option<OffsetDateTime>,
    now: OffsetDateTime,
) -> Identity {
    // FTR-030: the level at the request's time; a proof past its end reads self-asserted at
    // once, whether or not its lapse is committed.
    let effective = sigillr_model::effective_proofing(r, now);
    let proof = match (effective, &r.proof) {
        (ModelProofing::Verified, Some(p)) => Some(ProofAnswer {
            basis: match p.basis {
                sigillr_model::ProofBasis::Domain => ProofBasis::Domain,
            },
            basis_ref: p.basis_ref.clone(),
            verified_at: p.verified_at,
            expires_at: p.expires_at,
        }),
        _ => None,
    };
    Identity {
        user_id: r.user_id.as_str().to_owned(),
        kind: match r.kind {
            ModelKind::Person => IdentityKind::Person,
            ModelKind::Organisation => IdentityKind::Organisation,
        },
        pseudonym: r.pseudonym.as_ref().map(|p| p.as_str().to_owned()),
        proofing: match effective {
            ModelProofing::SelfAsserted => Proofing::SelfAsserted,
            ModelProofing::Verified => Proofing::Verified,
        },
        proof,
        status: match r.status {
            ModelIdentityStatus::Active => IdentityStatus::Active,
            ModelIdentityStatus::Disabling => IdentityStatus::Disabling,
            ModelIdentityStatus::Disabled => IdentityStatus::Disabled,
            ModelIdentityStatus::Retired => IdentityStatus::Retired,
        },
        pending_recovery,
        pending_disable,
        profile_state: IdentityProfileState::from_retired_at(profile_retired_at),
        parked_since: None,
    }
}

impl Identity {
    /// The identity of `v` as answered at `now` (the proofing level is the one at `now`).
    pub fn from_view(v: &IdentityView, now: OffsetDateTime) -> Identity {
        identity_record(
            &v.record,
            v.pending_recovery
                .as_ref()
                .and_then(PendingRecovery::from_index),
            v.pending_disable
                .as_ref()
                .and_then(PendingDisable::from_index),
            v.profile_retired_at,
            now,
        )
    }
}

impl Key {
    /// The key `k` with its status at `now`.
    pub fn from_record(k: &KeyRecord, now: OffsetDateTime) -> Key {
        Key {
            fingerprint: k.fingerprint.to_string(),
            key_type: key_type(k.key_type),
            usage: usage(k.usage),
            status: status(k.effective_status(now, None)),
            not_before: k.not_before,
            not_after: k.not_after,
            revoked: k.revoked.as_ref().map(|r| Revocation {
                at: r.at,
                by: match r.by {
                    By::User => RevokedBy::User,
                    By::Ca => RevokedBy::Ca,
                    By::Service => RevokedBy::Service,
                },
                reason: r.reason.clone(),
            }),
            binding_until: k.binding_until,
            issuer: issuer(&k.issuer),
            ca_status: None,
            ca_checked_at: None,
            public_key: k.public_key.clone(),
        }
    }

    /// A parked identity's key (FTR-022): its last status and dates, from the tombstone.
    pub fn from_parked(k: &ParkedKey) -> Key {
        Key {
            fingerprint: k.fingerprint.to_string(),
            key_type: key_type(k.key_type),
            usage: usage(k.usage),
            status: status(k.status),
            not_before: k.not_before,
            not_after: k.not_after,
            revoked: k.revoked.as_ref().map(|r| Revocation {
                at: r.at,
                by: match r.by {
                    By::User => RevokedBy::User,
                    By::Ca => RevokedBy::Ca,
                    By::Service => RevokedBy::Service,
                },
                reason: r.reason.clone(),
            }),
            binding_until: k.binding_until,
            issuer: issuer(&k.issuer),
            ca_status: None,
            ca_checked_at: None,
            public_key: k.public_key.clone(),
        }
    }
}

/// The identity of a parked tombstone (FTR-022): pseudonym null, no pending recovery or
/// disable, `parked` since `parked_at`.
fn parked_identity(
    user_id: &UserId,
    kind: ModelKind,
    proofing: ModelProofing,
    parked_at: OffsetDateTime,
) -> Identity {
    Identity {
        user_id: user_id.as_str().to_owned(),
        kind: identity_kind(kind),
        pseudonym: None,
        proofing: match proofing {
            ModelProofing::SelfAsserted => Proofing::SelfAsserted,
            ModelProofing::Verified => Proofing::Verified,
        },
        proof: None,
        status: IdentityStatus::Parked,
        pending_recovery: None,
        pending_disable: None,
        profile_state: IdentityProfileState::from_retired_at(None),
        parked_since: Some(parked_at),
    }
}

/// The identity of a provisional registration (FTR-022): pseudonym null (nothing typed is
/// shown before publication), self-asserted, `provisional`.
fn provisional_identity(hit: &ProvisionalHit) -> Identity {
    Identity {
        user_id: hit.user_id.as_str().to_owned(),
        kind: identity_kind(hit.kind),
        pseudonym: None,
        proofing: Proofing::SelfAsserted,
        proof: None,
        status: IdentityStatus::Provisional,
        pending_recovery: None,
        pending_disable: None,
        profile_state: IdentityProfileState::from_retired_at(None),
        parked_since: None,
    }
}

fn identity_kind(k: ModelKind) -> IdentityKind {
    match k {
        ModelKind::Person => IdentityKind::Person,
        ModelKind::Organisation => IdentityKind::Organisation,
    }
}

/// The key of a provisional registration: status `provisional`, no binding end.
fn provisional_key(hit: &ProvisionalHit) -> Key {
    let mut k = Key::from_record(&hit.key, hit.key.not_before);
    k.status = KeyStatus::Provisional;
    k.binding_until = None;
    k
}

impl KeyLookup {
    /// The wire answer for `a`, checked at `now`, cacheable for `cache_max_age` seconds, from
    /// the instance `instance`.
    pub fn from_answer(
        a: &KeyAnswer,
        now: OffsetDateTime,
        cache_max_age: u32,
        instance: &str,
    ) -> KeyLookup {
        let now = checked_at(now);
        let k = Key::from_record(&a.key, now);
        KeyLookup {
            fingerprint: k.fingerprint,
            key_type: k.key_type,
            algorithm: a.key.algorithm.clone(),
            matched_via: MatchedVia::Primary,
            usage: k.usage,
            status: k.status,
            not_before: k.not_before,
            not_after: k.not_after,
            revoked: k.revoked,
            binding_until: k.binding_until,
            issuer: k.issuer,
            ca_status: k.ca_status,
            ca_checked_at: k.ca_checked_at,
            public_key: k.public_key,
            user_id: a.identity.record.user_id.as_str().to_owned(),
            identity: Identity::from_view(&a.identity, now),
            registry_commit: a.commit.to_string(),
            checked_at: now,
            cache_max_age,
            instance: instance.to_owned(),
            mirror: None,
            memberships: Vec::new(),
            forge_attestation: a.forge_attestation,
        }
    }
}

impl IdentityLookup {
    /// The wire answer for `a`, checked at `now`, cacheable for `cache_max_age` seconds, from
    /// the instance `instance`. Keys keep the index's order (by fingerprint).
    pub fn from_answer(
        a: &IdentityAnswer,
        now: OffsetDateTime,
        cache_max_age: u32,
        instance: &str,
    ) -> IdentityLookup {
        let now = checked_at(now);
        IdentityLookup {
            identity: Identity::from_view(&a.identity, now),
            keys: a.keys.iter().map(|k| Key::from_record(k, now)).collect(),
            registry_commit: a.commit.to_string(),
            checked_at: now,
            cache_max_age,
            instance: instance.to_owned(),
            mirror: None,
            memberships: Vec::new(),
        }
    }
}

impl KeyLookup {
    /// The answer for a key `k` with `identity`, built the way [`KeyLookup::from_answer`] builds
    /// one.
    fn of(
        k: Key,
        algorithm: String,
        identity: Identity,
        commit: String,
        now: OffsetDateTime,
        cache_max_age: u32,
        instance: &str,
    ) -> KeyLookup {
        KeyLookup {
            fingerprint: k.fingerprint,
            key_type: k.key_type,
            algorithm,
            matched_via: MatchedVia::Primary,
            usage: k.usage,
            status: k.status,
            not_before: k.not_before,
            not_after: k.not_after,
            revoked: k.revoked,
            binding_until: k.binding_until,
            issuer: k.issuer,
            ca_status: k.ca_status,
            ca_checked_at: k.ca_checked_at,
            public_key: k.public_key,
            user_id: identity.user_id.clone(),
            identity,
            registry_commit: commit,
            checked_at: now,
            cache_max_age,
            instance: instance.to_owned(),
            mirror: None,
            memberships: Vec::new(),
            forge_attestation: false,
        }
    }

    /// The answer for a parked identity's key (FTR-022): its last status, its dates, the
    /// identity `parked` since `parked_at`.
    pub fn from_parked(
        p: &ParkedKeyAnswer,
        now: OffsetDateTime,
        cache_max_age: u32,
        instance: &str,
    ) -> KeyLookup {
        KeyLookup::of(
            Key::from_parked(&p.key),
            p.key.algorithm.clone(),
            parked_identity(&p.user_id, p.kind, p.proofing, p.parked_at),
            p.commit.to_string(),
            checked_at(now),
            cache_max_age,
            instance,
        )
    }

    /// The answer for a provisional registration's key (FTR-022), at the registry commit
    /// `commit`.
    pub fn from_provisional(
        hit: &ProvisionalHit,
        commit: String,
        now: OffsetDateTime,
        cache_max_age: u32,
        instance: &str,
    ) -> KeyLookup {
        KeyLookup::of(
            provisional_key(hit),
            hit.key.algorithm.clone(),
            provisional_identity(hit),
            commit,
            checked_at(now),
            cache_max_age,
            instance,
        )
    }
}

impl IdentityLookup {
    /// The answer for a parked identity (FTR-022): its keys from the tombstone.
    pub fn from_parked(
        p: &ParkedIdentityAnswer,
        now: OffsetDateTime,
        cache_max_age: u32,
        instance: &str,
    ) -> IdentityLookup {
        let r = &p.record;
        IdentityLookup {
            identity: parked_identity(&r.user_id, r.kind, r.proofing, r.parked_at),
            keys: r.keys.iter().map(Key::from_parked).collect(),
            registry_commit: p.commit.to_string(),
            checked_at: checked_at(now),
            cache_max_age,
            instance: instance.to_owned(),
            mirror: None,
            memberships: Vec::new(),
        }
    }

    /// The answer for a provisional registration (FTR-022), at the registry commit `commit`.
    pub fn from_provisional(
        hit: &ProvisionalHit,
        commit: String,
        now: OffsetDateTime,
        cache_max_age: u32,
        instance: &str,
    ) -> IdentityLookup {
        IdentityLookup {
            identity: provisional_identity(hit),
            keys: vec![provisional_key(hit)],
            registry_commit: commit,
            checked_at: checked_at(now),
            cache_max_age,
            instance: instance.to_owned(),
            mirror: None,
            memberships: Vec::new(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// FTR-013 R-1: revoked, then expired, then suspended, then not yet valid, then active; a
    /// stale held answer reports `unknown` while the key stays `suspended`.
    #[test]
    fn suspended_status_wins_over_not_yet_valid() {
        assert_eq!(
            KeyStatus::NotYetValid.with_suspension(true),
            KeyStatus::Suspended
        );
        assert_eq!(
            KeyStatus::Active.with_suspension(true),
            KeyStatus::Suspended
        );
        assert_eq!(KeyStatus::Expired.with_suspension(true), KeyStatus::Expired);
        assert_eq!(KeyStatus::Revoked.with_suspension(true), KeyStatus::Revoked);
        assert_eq!(KeyStatus::Lapsed.with_suspension(true), KeyStatus::Lapsed);
        assert_eq!(KeyStatus::Active.with_suspension(false), KeyStatus::Active);
        assert_eq!(
            KeyStatus::NotYetValid.with_suspension(false),
            KeyStatus::NotYetValid
        );

        let held = CaState {
            verdict: CaVerdict::Held,
            suspended: true,
        };
        assert_eq!(
            CaStatus::apply(KeyStatus::Active, held),
            (KeyStatus::Suspended, Some(CaStatus::Held), None)
        );
        let stale = CaState {
            verdict: CaVerdict::Unknown,
            suspended: true,
        };
        assert_eq!(
            CaStatus::apply(KeyStatus::Active, stale),
            (KeyStatus::Suspended, Some(CaStatus::Unknown), None)
        );
        let at = OffsetDateTime::UNIX_EPOCH;
        let lifted = CaState {
            verdict: CaVerdict::Good { checked_at: at },
            suspended: false,
        };
        assert_eq!(
            CaStatus::apply(KeyStatus::Active, lifted),
            (KeyStatus::Active, Some(CaStatus::Good), Some(at))
        );
        assert_eq!(
            serde_json::to_value(KeyStatus::Suspended).unwrap(),
            "suspended"
        );
        assert_eq!(serde_json::to_value(CaStatus::Held).unwrap(), "held");
    }

    #[test]
    fn recovery_factor_passkey_serialises() {
        assert_eq!(
            serde_json::to_value(RecoveryFactor::Passkey).unwrap(),
            serde_json::json!("passkey")
        );
        let back: RecoveryFactor = serde_json::from_value(serde_json::json!("passkey")).unwrap();
        assert_eq!(back, RecoveryFactor::Passkey);
        for (f, w) in [
            (RecoveryFactor::Totp, "totp"),
            (RecoveryFactor::RecoveryCode, "recovery_code"),
        ] {
            assert_eq!(serde_json::to_value(f).unwrap(), serde_json::json!(w));
        }
        // An index record with the word reads as a pending recovery.
        let p = super::PendingRecovery::from_index(&serde_json::json!({
            "recovery_id": "0123456789ABCDEFGHJKMNPQRS",
            "new_key": "sha256:00",
            "authorised_by": "passkey",
            "requested_at": "2026-11-29T00:00:00Z",
            "effective_after": "2026-12-01T00:00:00Z",
        }))
        .expect("reads");
        assert_eq!(p.authorised_by, RecoveryFactor::Passkey);
    }
}
