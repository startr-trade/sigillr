//! The serde mirror of the `/v1` lookup wire types (FEAT-021, FEAT-041, FTR-002, FEAT-046).
//!
//! Forward compatibility: a field the server adds is ignored (no `deny_unknown_fields`), a
//! field that is absent or `null` decodes as `None` where the type is an `Option`, and an
//! enum value the client does not know decodes as `Other`. Every `Other` status is not valid,
//! and neither is a key whose `key_type` is `Other`.

use std::fmt;

use serde::de::{self, IgnoredAny, MapAccess, Visitor};
use serde::ser::SerializeMap;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use time::OffsetDateTime;

/// The answer to `GET /v1/keys/{fingerprint}`.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct KeyLookup {
    /// `sha256:<64 hex>` (X.509), `ssh:<hex>` or `gpg:<hex>`.
    pub fingerprint: String,
    /// x509, ssh or openpgp.
    pub key_type: KeyType,
    /// The key algorithm, e.g. `ssh-ed25519`; `None` from a server without it.
    #[serde(default)]
    pub algorithm: Option<String>,
    /// login or signing.
    pub usage: KeyUsage,
    /// The status at `checked_at`.
    pub status: KeyStatus,
    /// Start of validity.
    #[serde(with = "time::serde::rfc3339")]
    pub not_before: OffsetDateTime,
    /// End of validity; `None` when the key does not expire.
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub not_after: Option<OffsetDateTime>,
    /// The revocation, if any.
    #[serde(default)]
    pub revoked: Option<Revoked>,
    /// The binding's end: `Lapsed` from then until the owner confirms it; `None` when the key
    /// has none or the server does not report it.
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub binding_until: Option<OffsetDateTime>,
    /// The certificate's issuer.
    pub issuer: Issuer,
    /// Whether the query matched the primary key or a subkey (OpenPGP).
    #[serde(default)]
    pub matched_via: Option<MatchedVia>,
    /// The public key itself; `None` from a server that does not send it (FEAT-021 as built,
    /// before FTR-005 T1).
    #[serde(default)]
    pub public_key: Option<String>,
    /// The issuing CA's last answer for a CA-issued key (FTR-013); `None` when the server sends
    /// none (a self-signed key, or a server without CA checks).
    #[serde(default)]
    pub ca_status: Option<CaStatus>,
    /// When the CA's `good` answer was checked; `None` otherwise.
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub ca_checked_at: Option<OffsetDateTime>,
    /// The user_id the key is bound to.
    pub user_id: String,
    /// The identity the key is bound to.
    pub identity: Identity,
    /// The origin of the instance that answered.
    pub instance: String,
    /// The registry commit the answer was read at (40 or 64 lowercase hex).
    pub registry_commit: String,
    /// When the status was computed.
    #[serde(with = "time::serde::rfc3339")]
    pub checked_at: OffsetDateTime,
    /// How many seconds the answer may be cached.
    pub cache_max_age: u32,
    /// The mirror's freshness; present only on answers from a mirror.
    #[serde(default)]
    pub mirror: Option<MirrorFreshness>,
    /// The active organisations whose member list names the identity (FEAT-046); empty when
    /// there are none or the server predates them.
    #[serde(default)]
    pub memberships: Vec<Membership>,
    /// Whether the organisation owning the key designates it for its forge (FTR-036); false
    /// when the server predates it.
    #[serde(default)]
    pub forge_attestation: bool,
}

/// A key, as listed in an [`IdentityLookup`].
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct KeyEntry {
    /// `sha256:<64 hex>` (X.509), `ssh:<hex>` or `gpg:<hex>`.
    pub fingerprint: String,
    /// x509, ssh or openpgp.
    pub key_type: KeyType,
    /// The key algorithm; `None` from a server without it.
    #[serde(default)]
    pub algorithm: Option<String>,
    /// login or signing.
    pub usage: KeyUsage,
    /// The status at `checked_at`.
    pub status: KeyStatus,
    /// Start of validity.
    #[serde(with = "time::serde::rfc3339")]
    pub not_before: OffsetDateTime,
    /// End of validity; `None` when the key does not expire.
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub not_after: Option<OffsetDateTime>,
    /// The revocation, if any.
    #[serde(default)]
    pub revoked: Option<Revoked>,
    /// The binding's end: `Lapsed` from then until the owner confirms it; `None` when the key
    /// has none or the server does not report it.
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub binding_until: Option<OffsetDateTime>,
    /// The certificate's issuer.
    pub issuer: Issuer,
    /// Whether the key is a primary key or a subkey (OpenPGP).
    #[serde(default)]
    pub matched_via: Option<MatchedVia>,
    /// The public key itself; `None` from a server that does not send it.
    #[serde(default)]
    pub public_key: Option<String>,
    /// The issuing CA's last answer for a CA-issued key (FTR-013); `None` when the server sends
    /// none (a self-signed key, or a server without CA checks).
    #[serde(default)]
    pub ca_status: Option<CaStatus>,
    /// When the CA's `good` answer was checked; `None` otherwise.
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub ca_checked_at: Option<OffsetDateTime>,
}

/// The answer to `GET /v1/identities/{user_id}`.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct IdentityLookup {
    /// The identity.
    pub identity: Identity,
    /// Its keys, sorted by fingerprint, revoked and expired ones included.
    pub keys: Vec<KeyEntry>,
    /// The origin of the instance that answered.
    pub instance: String,
    /// The registry commit the answer was read at.
    pub registry_commit: String,
    /// When the statuses were computed.
    #[serde(with = "time::serde::rfc3339")]
    pub checked_at: OffsetDateTime,
    /// How many seconds the answer may be cached.
    pub cache_max_age: u32,
    /// The mirror's freshness; present only on answers from a mirror.
    #[serde(default)]
    pub mirror: Option<MirrorFreshness>,
    /// The active organisations whose member list names the identity (FEAT-046); empty when
    /// there are none or the server predates them.
    #[serde(default)]
    pub memberships: Vec<Membership>,
}

/// An identity: a person or an organisation.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Identity {
    /// The user_id.
    pub user_id: String,
    /// A person or an organisation.
    pub kind: IdentityKind,
    /// The pseudonym; `None` once blanked by a retire or disable.
    #[serde(default)]
    pub pseudonym: Option<String>,
    /// The proofing level.
    pub proofing: Proofing,
    /// The lifecycle status.
    pub status: IdentityStatus,
    /// A pending or recent recovery; `None` until recovery exists.
    #[serde(default)]
    pub pending_recovery: Option<serde_json::Value>,
    /// A pending disable, `{requested_at, effective_at}`; `None` when none is pending or the
    /// server predates it. The identity stays `disabling`, and its keys valid, until then.
    #[serde(default)]
    pub pending_disable: Option<serde_json::Value>,
    /// The public profile's state (`state`: `active` or `retired`, and `retired_at`); `None`
    /// from a server that does not report it. Retiring a profile leaves keys valid.
    #[serde(default)]
    pub profile_state: Option<serde_json::Value>,
    /// When a parked identity was parked; `None` otherwise.
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub parked_since: Option<OffsetDateTime>,
}

/// Whether an identity is a person or an organisation.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IdentityKind {
    /// A person.
    Person,
    /// An organisation.
    Organisation,
    /// A kind this client does not know.
    #[serde(other)]
    Other,
}

/// How a key was revoked.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Revoked {
    /// When.
    #[serde(with = "time::serde::rfc3339")]
    pub at: OffsetDateTime,
    /// Who.
    pub by: RevokedBy,
    /// A literal code: `user`, `key_compromise`, `ca:<crl reason>` or `identity_disabled`.
    pub reason: String,
}

/// An organisation an identity is a member of (FEAT-046).
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Membership {
    /// The organisation's user_id.
    pub org_user_id: String,
    /// The organisation's pseudonym, or its user_id when it has none.
    pub org_pseudonym: String,
    /// When the member was listed.
    #[serde(with = "time::serde::rfc3339")]
    pub since: OffsetDateTime,
    /// Whether the member holds the organisation's admin role.
    pub admin: bool,
}

/// A mirror's freshness (FTR-002).
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MirrorFreshness {
    /// The upstream the mirror syncs from.
    pub upstream: String,
    /// When the mirror last synced.
    #[serde(with = "time::serde::rfc3339")]
    pub synced_at: OffsetDateTime,
    /// True when the mirror is older than `stale_after_seconds`.
    pub stale: bool,
    /// The mirror's staleness limit.
    pub stale_after_seconds: u64,
}

/// An error body, as `application/problem+json` (RFC 9457).
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Problem {
    /// The problem type (`about:blank`).
    #[serde(rename = "type", default)]
    pub type_: Option<String>,
    /// The HTTP status phrase.
    #[serde(default)]
    pub title: Option<String>,
    /// The HTTP status.
    pub status: u16,
    /// The stable code, e.g. `key_not_found` or `index_behind`.
    pub code: String,
    /// What went wrong, for people.
    #[serde(default)]
    pub detail: Option<String>,
    /// The registry commit, when the index answered.
    #[serde(default)]
    pub registry_commit: Option<String>,
    /// How many seconds a not-found answer may be cached; `None` when the body gives none.
    #[serde(default)]
    pub cache_max_age: Option<u32>,
}

/// The issuer of a key's certificate: `"self-signed"` or `{"dn": …}`.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Issuer {
    /// `"self-signed"`.
    SelfSigned,
    /// A certificate authority.
    Ca {
        /// The issuer distinguished name.
        dn: String,
    },
}

const SELF_SIGNED: &str = "self-signed";

impl Serialize for Issuer {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self {
            Issuer::SelfSigned => s.serialize_str(SELF_SIGNED),
            Issuer::Ca { dn } => {
                let mut m = s.serialize_map(Some(1))?;
                m.serialize_entry("dn", dn)?;
                m.end()
            }
        }
    }
}

impl<'de> Deserialize<'de> for Issuer {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct IssuerVisitor;

        impl<'de> Visitor<'de> for IssuerVisitor {
            type Value = Issuer;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("\"self-signed\" or an object with \"dn\"")
            }

            fn visit_str<E: de::Error>(self, v: &str) -> Result<Issuer, E> {
                if v == SELF_SIGNED {
                    Ok(Issuer::SelfSigned)
                } else {
                    Err(E::invalid_value(de::Unexpected::Str(v), &self))
                }
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Issuer, A::Error> {
                let mut dn: Option<String> = None;
                while let Some(k) = map.next_key::<String>()? {
                    match k.as_str() {
                        "dn" => dn = Some(map.next_value()?),
                        _ => {
                            map.next_value::<IgnoredAny>()?;
                        }
                    }
                }
                Ok(Issuer::Ca {
                    dn: dn.ok_or_else(|| de::Error::missing_field("dn"))?,
                })
            }
        }

        d.deserialize_any(IssuerVisitor)
    }
}

/// The kind of public key.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum KeyType {
    /// An X.509 certificate's key.
    X509,
    /// An SSH key.
    Ssh,
    /// An OpenPGP key.
    Openpgp,
    /// A key type this client does not know.
    #[serde(other)]
    Other,
}

/// What the key is used for.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyUsage {
    /// Logging in to the site.
    Login,
    /// Signing.
    Signing,
    /// A usage this client does not know.
    #[serde(other)]
    Other,
}

/// A key's status. Any value this client does not know is `Other`, which is never valid.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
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
    /// The registry cannot tell (FEAT-017).
    Unknown,
    /// The issuing CA has put the certificate on hold (FTR-013): not valid while it lasts.
    Suspended,
    /// The binding's end has passed: not valid until the owner confirms it by logging in.
    Lapsed,
    /// The key belongs to a registration that is not published yet: not valid.
    Provisional,
    /// A status this client does not know: not valid.
    #[serde(other)]
    Other,
}

/// The issuing CA's answer for a CA-issued key (FTR-013). Only `Good` leaves the key usable;
/// `Held`, `Revoked`, `Unknown` and any value this client does not know (`Other`) do not.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CaStatus {
    /// Not revoked, by an answer that is still fresh.
    Good,
    /// Revoked by the CA.
    Revoked,
    /// No fresh answer from the CA: not valid.
    Unknown,
    /// The CA has put the certificate on hold: not valid.
    Held,
    /// A value this client does not know: not valid.
    #[serde(other)]
    Other,
}

/// An identity's lifecycle status.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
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
    /// Parked: no valid key for the park period; its keys answer with their last status.
    Parked,
    /// A registration that is not published yet.
    Provisional,
    /// A status this client does not know.
    #[serde(other)]
    Other,
}

/// How far an identity has been proofed.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Proofing {
    /// Self-asserted: every identity starts here.
    SelfAsserted,
    /// Verified.
    Verified,
    /// A level this client does not know.
    #[serde(other)]
    Other,
}

/// Who revoked a key.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RevokedBy {
    /// The key's owner.
    User,
    /// The certificate's issuing CA (CRL or OCSP).
    Ca,
    /// The service (for example when the identity is disabled).
    Service,
    /// A revoker this client does not know.
    #[serde(other)]
    Other,
}

/// Whether a query matched a primary key or a subkey (OpenPGP, FEAT-041).
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MatchedVia {
    /// The primary key.
    Primary,
    /// A subkey.
    Subkey,
    /// A value this client does not know.
    #[serde(other)]
    Other,
}

/// Why a membership ended (FTR-036).
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RemovalReason {
    /// The member left, or an admin recorded that they left.
    Left,
    /// An admin removed the member.
    Removed,
    /// The member's identity ended.
    Ended,
    /// An admin removed the member for cause.
    ForCause,
    /// A reason this client does not know.
    #[serde(other)]
    Other,
}

impl fmt::Display for RemovalReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            RemovalReason::Left => "left",
            RemovalReason::Removed => "removed",
            RemovalReason::Ended => "identity ended",
            RemovalReason::ForCause => "removed for cause",
            RemovalReason::Other => "other",
        })
    }
}

/// How a membership ended (FTR-034).
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EndedHow {
    /// The member left.
    Left,
    /// An admin removed the member.
    Removed,
    /// The member's own identity ended.
    Ended,
    /// A value this client does not know.
    #[serde(other)]
    Other,
}

/// One ended membership of an identity in an organisation (FTR-036). Times are UTC.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Span {
    /// When it began.
    #[serde(with = "time::serde::rfc3339")]
    pub from: OffsetDateTime,
    /// When it ended: the member is not a member at `to`.
    #[serde(with = "time::serde::rfc3339")]
    pub to: OffsetDateTime,
    /// How it ended.
    pub how: EndedHow,
    /// Why it ended.
    pub reason: RemovalReason,
    /// Until when the organisation vouched for the member: for cause, the effective time;
    /// otherwise `to`.
    #[serde(with = "time::serde::rfc3339")]
    pub vouched_until: OffsetDateTime,
}

/// The current membership of an identity in an organisation (FTR-036).
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CurrentMembership {
    /// When it began.
    #[serde(with = "time::serde::rfc3339")]
    pub since: OffsetDateTime,
    /// Whether the member holds the admin role.
    pub admin: bool,
}

/// The answer to `GET /v1/orgs/{org}/members/{user_id}/spans` (FTR-036).
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MembershipSpans {
    /// The organisation.
    pub org_user_id: String,
    /// The organisation's status now.
    pub org_status: IdentityStatus,
    /// The identity asked about.
    pub user_id: String,
    /// The current membership, if the identity is listed now.
    #[serde(default)]
    pub current: Option<CurrentMembership>,
    /// The ended memberships, newest end first.
    #[serde(default)]
    pub spans: Vec<Span>,
    /// True when older ended memberships exist than `spans` holds.
    #[serde(default)]
    pub truncated: bool,
    /// The registry commit the answer was read at.
    pub registry_commit: String,
    /// When the answer was computed.
    #[serde(with = "time::serde::rfc3339")]
    pub checked_at: OffsetDateTime,
    /// How many seconds the answer may be cached.
    pub cache_max_age: u32,
    /// The origin of the instance that answered.
    pub instance: String,
    /// The mirror's freshness; present only on answers from a mirror.
    #[serde(default)]
    pub mirror: Option<MirrorFreshness>,
}
