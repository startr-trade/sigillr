//! The registry's records: `identity.yaml`, `keys/<alg>-<hex>.yaml` and `ops/<seq>.yaml`.
//!
//! Serialisation is hand-written so that every file starts with its `format:` line and lists
//! its fields in struct order (deterministic bytes). Reading ignores unknown fields, so a minor
//! addition never breaks an older reader; [`crate::format::from_yaml`] refuses an unknown major
//! version.

use std::borrow::Cow;

use serde::ser::SerializeStruct;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use time::OffsetDateTime;

use crate::format::{Versioned, rfc3339};
use crate::id::{CommitId, Fingerprint, OpSeq, Pseudonym, UserId, from_hex, to_hex};

/// A person or an organisation.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Kind {
    /// `person` (the default, FEAT-046)
    #[default]
    Person,
    /// `organisation`
    Organisation,
}

/// How far the identity has been proofed (G-6).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Proofing {
    /// `self-asserted`: every identity starts here.
    SelfAsserted,
    /// `verified`
    Verified,
}

/// The identity's lifecycle status.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum IdentityStatus {
    /// `active`: set at registration.
    Active,
    /// `disabling`: a disable request is in its cancellation window (FEAT-036).
    Disabling,
    /// `disabled`: irrevocably disabled (FEAT-036).
    Disabled,
    /// `retired`: reserved; set by no v1 item.
    Retired,
}

/// The kind of public key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum KeyType {
    /// `x509`
    #[serde(rename = "x509")]
    X509,
    /// `ssh` (FEAT-041)
    #[serde(rename = "ssh")]
    Ssh,
    /// `openpgp` (FEAT-041)
    #[serde(rename = "openpgp")]
    OpenPgp,
}

/// What the key is used for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum KeyUsage {
    /// `login`
    Login,
    /// `signing`
    Signing,
}

/// The stored status of a key. Expired is derived from `not_after` at answer time.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum KeyStatus {
    /// `active`
    Active,
    /// `revoked`
    Revoked,
}

/// The status of a key at a given time; stored as a word in a parked tombstone (FTR-022).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EffectiveKeyStatus {
    /// Bound, valid now, not revoked.
    Active,
    /// Revoked (takes precedence over every other status).
    Revoked,
    /// `not_after` has passed.
    Expired,
    /// `not_before` is still in the future.
    NotYetValid,
    /// The binding's end has passed while the certificate is still valid (FTR-022).
    Lapsed,
}

/// Who performed an operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum By {
    /// `user`
    User,
    /// `ca`: the certificate's issuing CA (CRL or OCSP).
    Ca,
    /// `service`
    Service,
}

/// The issuer of a key's certificate. Only the issuer DN is public (Q-4 (a)); a self-signed
/// certificate's issuer is its subject, which can carry a legal name, so it is recorded only as
/// `self-signed`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Issuer {
    /// `self-signed`
    SelfSigned,
    /// `{dn: "CN=Example CA,O=…"}`
    Ca {
        /// The issuer distinguished name.
        dn: String,
    },
}

impl Serialize for Issuer {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self {
            Issuer::SelfSigned => s.serialize_str("self-signed"),
            Issuer::Ca { dn } => {
                let mut st = s.serialize_struct("Issuer", 1)?;
                st.serialize_field("dn", dn)?;
                st.end()
            }
        }
    }
}

impl<'de> Deserialize<'de> for Issuer {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Repr {
            Word(String),
            Ca { dn: String },
        }
        match Repr::deserialize(d)? {
            Repr::Word(w) if w == "self-signed" => Ok(Issuer::SelfSigned),
            Repr::Word(w) => Err(serde::de::Error::custom(format!(
                "issuer must be `self-signed` or a map with `dn`, found `{w}`"
            ))),
            Repr::Ca { dn } => Ok(Issuer::Ca { dn }),
        }
    }
}

/// An op kind: an open set, stored as the op's `op:` string. Later items declare their kinds
/// as constants in their own module (with [`OpKind::new_static`]); the store keeps unknown kinds.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct OpKind(Cow<'static, str>);

impl OpKind {
    /// `acknowledge`: the user acknowledged the publication notice (FEAT-037).
    pub const ACKNOWLEDGE: OpKind = OpKind::new_static("acknowledge");
    /// `bind`: a key was bound to the identity.
    pub const BIND: OpKind = OpKind::new_static("bind");
    /// `revoke`: a key was revoked.
    pub const REVOKE: OpKind = OpKind::new_static("revoke");
    /// `renew`: a key's validity was extended from a renewed certificate over the same key
    /// (FTR-011). Its detail holds `not_after`, `previous_not_after`, `cert_not_before`, `issuer`
    /// and, when the issuer changed, `previous_issuer`.
    pub const RENEW: OpKind = OpKind::new_static("renew");
    /// `confirm`: a login confirmed a key's binding (FTR-022). Its detail holds
    /// `binding_until`, `previous_binding_until` when the key had a binding end, and `also`: the
    /// signing keys confirmed with it.
    pub const CONFIRM: OpKind = OpKind::new_static("confirm");
    /// `park`: the identity had no valid key for the park period and left the current tree
    /// (FTR-022). Its detail holds `no_valid_key_since` and `parked_from`.
    pub const PARK: OpKind = OpKind::new_static("park");
    /// `unpark`: the owner restored a parked identity (FTR-022). Its detail holds
    /// `restored_from` and `binding_until`.
    pub const UNPARK: OpKind = OpKind::new_static("unpark");

    /// A kind named by a literal.
    pub const fn new_static(s: &'static str) -> OpKind {
        OpKind(Cow::Borrowed(s))
    }

    /// The kind as stored.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for OpKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl Serialize for OpKind {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for OpKind {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        Ok(OpKind(Cow::Owned(String::deserialize(d)?)))
    }
}

/// A timestamp serialised as RFC 3339 in UTC.
pub(crate) struct Ts<'a>(pub(crate) &'a OffsetDateTime);

impl Serialize for Ts<'_> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&rfc3339(*self.0).map_err(serde::ser::Error::custom)?)
    }
}

pub(crate) mod ts {
    use serde::{Deserialize, Deserializer, Serializer};
    use time::OffsetDateTime;

    pub fn serialize<S: Serializer>(t: &OffsetDateTime, s: S) -> Result<S::Ok, S::Error> {
        serde::Serialize::serialize(&super::Ts(t), s)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<OffsetDateTime, D::Error> {
        let s = String::deserialize(d)?;
        crate::format::parse_rfc3339(&s).map_err(serde::de::Error::custom)
    }

    pub mod opt {
        use serde::{Deserialize, Deserializer};
        use time::OffsetDateTime;

        pub fn deserialize<'de, D: Deserializer<'de>>(
            d: D,
        ) -> Result<Option<OffsetDateTime>, D::Error> {
            match Option::<String>::deserialize(d)? {
                None => Ok(None),
                Some(s) => crate::format::parse_rfc3339(&s)
                    .map(Some)
                    .map_err(serde::de::Error::custom),
            }
        }
    }
}

/// An identity: `identity.yaml`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct IdentityRecord {
    /// The user_id.
    pub user_id: UserId,
    /// Person or organisation.
    pub kind: Kind,
    /// `None`: blanked by a retire or disable tombstone (FEAT-039, FEAT-036); absent in YAML.
    #[serde(default)]
    pub pseudonym: Option<Pseudonym>,
    /// Tags; their rules are FEAT-039's (`sigillr_account::profile::check_tags`).
    #[serde(default)]
    pub tags: Vec<String>,
    /// The proofing level (G-6).
    pub proofing: Proofing,
    /// The proof behind a `verified` level (FTR-030); omitted when `None`.
    #[serde(default)]
    pub proof: Option<crate::proof::Proof>,
    /// The lifecycle status.
    pub status: IdentityStatus,
    /// Whether the user_id may be used as a NIP-05 name (FEAT-044).
    #[serde(default)]
    pub nip05: bool,
    /// 64 lower-case hex, x-only secp256k1 (FEAT-044); omitted when `None`.
    #[serde(default)]
    pub nip05_pubkey: Option<String>,
    /// Members, for organisations only (FEAT-046).
    #[serde(default)]
    pub members: Vec<UserId>,
    /// The members with the admin role, for organisations only: always a subset of `members`,
    /// sorted (FEAT-046); omitted when empty.
    #[serde(default)]
    pub admins: Vec<UserId>,
    /// When the identity was registered.
    #[serde(with = "ts")]
    pub created: OffsetDateTime,
}

impl Versioned for IdentityRecord {
    const FORMAT: &'static str = "sigillr.identity/v1";
}

impl IdentityRecord {
    /// A new identity: `proofing: self-asserted`, `status: active` (R-2).
    pub fn new(
        user_id: UserId,
        kind: Kind,
        pseudonym: Pseudonym,
        tags: Vec<String>,
        now: OffsetDateTime,
    ) -> Self {
        IdentityRecord {
            user_id,
            kind,
            pseudonym: Some(pseudonym),
            tags,
            proofing: Proofing::SelfAsserted,
            proof: None,
            status: IdentityStatus::Active,
            nip05: false,
            nip05_pubkey: None,
            members: Vec::new(),
            admins: Vec::new(),
            created: now,
        }
    }
}

impl Serialize for IdentityRecord {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut st = s.serialize_struct("IdentityRecord", 13)?;
        st.serialize_field("format", Self::FORMAT)?;
        st.serialize_field("user_id", &self.user_id)?;
        st.serialize_field("kind", &self.kind)?;
        match &self.pseudonym {
            Some(p) => st.serialize_field("pseudonym", p)?,
            None => st.skip_field("pseudonym")?,
        }
        st.serialize_field("tags", &self.tags)?;
        st.serialize_field("proofing", &self.proofing)?;
        match &self.proof {
            Some(p) => st.serialize_field("proof", p)?,
            None => st.skip_field("proof")?,
        }
        st.serialize_field("status", &self.status)?;
        st.serialize_field("nip05", &self.nip05)?;
        match &self.nip05_pubkey {
            Some(k) => st.serialize_field("nip05_pubkey", k)?,
            None => st.skip_field("nip05_pubkey")?,
        }
        st.serialize_field("members", &self.members)?;
        if self.admins.is_empty() {
            st.skip_field("admins")?;
        } else {
            st.serialize_field("admins", &self.admins)?;
        }
        st.serialize_field("created", &Ts(&self.created))?;
        st.end()
    }
}

/// When and by which op a key was bound.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Bound {
    /// When.
    #[serde(with = "ts")]
    pub at: OffsetDateTime,
    /// The `bind` op.
    pub op: OpSeq,
}

/// How a key was revoked.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Revocation {
    /// When.
    #[serde(with = "ts")]
    pub at: OffsetDateTime,
    /// The user, the issuing CA or the service.
    pub by: By,
    /// A literal code: `user`, `key_compromise`, `ca:<crl reason>` or `identity_disabled`.
    pub reason: String,
    /// The `revoke` op.
    pub op: OpSeq,
}

/// A bound public key: `keys/<alg>-<hex>.yaml`. It never holds the certificate.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct KeyRecord {
    /// The fingerprint.
    pub fingerprint: Fingerprint,
    /// x509, ssh or openpgp.
    #[serde(rename = "type")]
    pub key_type: KeyType,
    /// login or signing.
    pub usage: KeyUsage,
    /// `"ecdsa-p256"`, `"rsa-2048"`, `"ssh-ed25519"`, `"openpgp-ed25519"`, …
    pub algorithm: String,
    /// X.509: PEM SPKI; SSH: the OpenSSH line with no comment; OpenPGP: armored key without
    /// user ids (FEAT-041).
    pub public_key: String,
    /// Start of validity.
    #[serde(with = "ts")]
    pub not_before: OffsetDateTime,
    /// `None`: no expiry (SSH, non-expiring OpenPGP); always `Some` for X.509.
    #[serde(default, deserialize_with = "ts::opt::deserialize")]
    pub not_after: Option<OffsetDateTime>,
    /// The certificate's issuer.
    pub issuer: Issuer,
    /// The stored status.
    pub status: KeyStatus,
    /// When and by which op it was bound.
    pub bound: Bound,
    /// The binding's end (FTR-022): the last bind, renewal, claim or confirmation plus the
    /// binding life. `None`: written before the lifecycle policy; the policy's
    /// `legacy_binding_until` applies ([`KeyRecord::binding_end`]).
    #[serde(default, deserialize_with = "ts::opt::deserialize")]
    pub binding_until: Option<OffsetDateTime>,
    /// The revocation, if revoked.
    #[serde(default)]
    pub revoked: Option<Revocation>,
    /// OpenPGP signing subkeys resolved to this key (FEAT-041); omitted when empty.
    #[serde(default)]
    pub subkeys: Vec<Fingerprint>,
}

impl Versioned for KeyRecord {
    const FORMAT: &'static str = "sigillr.key/v1";
}

impl KeyRecord {
    /// The binding's end: `binding_until`, else the policy's `legacy_binding_until`, else `None`
    /// (a registry without `.sigillr/lifecycle.yaml`: no binding end).
    pub fn binding_end(&self, policy: Option<&LifecyclePolicy>) -> Option<OffsetDateTime> {
        self.binding_until
            .or_else(|| policy.map(|p| p.legacy_binding_until))
    }

    /// The earliest of `not_after`, the binding's end and the revocation time; `None`: no end.
    pub fn valid_until(&self, policy: Option<&LifecyclePolicy>) -> Option<OffsetDateTime> {
        [
            self.not_after,
            self.binding_end(policy),
            self.revoked.as_ref().map(|r| r.at),
        ]
        .into_iter()
        .flatten()
        .min()
    }

    /// The status at `now`: Revoked > Expired > Lapsed > NotYetValid > Active.
    pub fn effective_status(
        &self,
        now: OffsetDateTime,
        policy: Option<&LifecyclePolicy>,
    ) -> EffectiveKeyStatus {
        if self.status == KeyStatus::Revoked {
            EffectiveKeyStatus::Revoked
        } else if self.not_after.is_some_and(|na| now >= na) {
            EffectiveKeyStatus::Expired
        } else if self.binding_end(policy).is_some_and(|end| now >= end) {
            EffectiveKeyStatus::Lapsed
        } else if now < self.not_before {
            EffectiveKeyStatus::NotYetValid
        } else {
            EffectiveKeyStatus::Active
        }
    }
}

impl Serialize for KeyRecord {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut st = s.serialize_struct("KeyRecord", 14)?;
        st.serialize_field("format", Self::FORMAT)?;
        st.serialize_field("fingerprint", &self.fingerprint)?;
        st.serialize_field("type", &self.key_type)?;
        st.serialize_field("usage", &self.usage)?;
        st.serialize_field("algorithm", &self.algorithm)?;
        st.serialize_field("public_key", &self.public_key)?;
        st.serialize_field("not_before", &Ts(&self.not_before))?;
        match &self.not_after {
            Some(t) => st.serialize_field("not_after", &Ts(t))?,
            None => st.skip_field("not_after")?,
        }
        st.serialize_field("issuer", &self.issuer)?;
        st.serialize_field("status", &self.status)?;
        st.serialize_field("bound", &self.bound)?;
        match &self.binding_until {
            Some(t) => st.serialize_field("binding_until", &Ts(t))?,
            None => st.skip_field("binding_until")?,
        }
        st.serialize_field("revoked", &self.revoked)?;
        if self.subkeys.is_empty() {
            st.skip_field("subkeys")?;
        } else {
            st.serialize_field("subkeys", &self.subkeys)?;
        }
        st.end()
    }
}

/// The registry's lifecycle policy: `.sigillr/lifecycle.yaml` (FTR-022), committed once by the
/// service on a registry without it. Readers use only `legacy_binding_until`; the periods record
/// what the instance used when the policy was written.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct LifecyclePolicy {
    /// The binding end of every key written before the policy (one without `binding_until`).
    #[serde(with = "ts")]
    pub legacy_binding_until: OffsetDateTime,
    /// The binding life in days when the policy was written.
    pub binding_life_days: u32,
    /// The confirmation window in days when the policy was written.
    pub confirm_window_days: u32,
    /// The park period in days when the policy was written.
    pub park_after_days: u32,
    /// When the policy was written.
    #[serde(with = "ts")]
    pub written: OffsetDateTime,
}

impl Versioned for LifecyclePolicy {
    const FORMAT: &'static str = "sigillr.lifecycle/v1";
}

impl Serialize for LifecyclePolicy {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut st = s.serialize_struct("LifecyclePolicy", 6)?;
        st.serialize_field("format", Self::FORMAT)?;
        st.serialize_field("legacy_binding_until", &Ts(&self.legacy_binding_until))?;
        st.serialize_field("binding_life_days", &self.binding_life_days)?;
        st.serialize_field("confirm_window_days", &self.confirm_window_days)?;
        st.serialize_field("park_after_days", &self.park_after_days)?;
        st.serialize_field("written", &Ts(&self.written))?;
        st.end()
    }
}

/// One key of a parked identity, as it was when the identity was parked (FTR-022), public key
/// included, so a commit signed while the key was valid still verifies.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct ParkedKey {
    /// The fingerprint.
    pub fingerprint: Fingerprint,
    /// x509, ssh or openpgp.
    #[serde(rename = "type")]
    pub key_type: KeyType,
    /// login or signing.
    pub usage: KeyUsage,
    /// The algorithm, as in the key record.
    pub algorithm: String,
    /// The public key, as in the key record (decided on 2026-12-01: the key is public and
    /// already in the registry's history).
    pub public_key: String,
    /// Start of validity.
    #[serde(with = "ts")]
    pub not_before: OffsetDateTime,
    /// End of validity; `None`: no expiry.
    #[serde(default, deserialize_with = "ts::opt::deserialize")]
    pub not_after: Option<OffsetDateTime>,
    /// The binding's end (the effective one, with the policy).
    #[serde(default, deserialize_with = "ts::opt::deserialize")]
    pub binding_until: Option<OffsetDateTime>,
    /// The certificate's issuer.
    pub issuer: Issuer,
    /// `lapsed`, `expired` or `revoked`, at `parked_at`.
    pub status: EffectiveKeyStatus,
    /// The revocation, as in the key record.
    #[serde(default)]
    pub revoked: Option<Revocation>,
}

impl Serialize for ParkedKey {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut st = s.serialize_struct("ParkedKey", 11)?;
        st.serialize_field("fingerprint", &self.fingerprint)?;
        st.serialize_field("type", &self.key_type)?;
        st.serialize_field("usage", &self.usage)?;
        st.serialize_field("algorithm", &self.algorithm)?;
        st.serialize_field("public_key", &self.public_key)?;
        st.serialize_field("not_before", &Ts(&self.not_before))?;
        match &self.not_after {
            Some(t) => st.serialize_field("not_after", &Ts(t))?,
            None => st.skip_field("not_after")?,
        }
        match &self.binding_until {
            Some(t) => st.serialize_field("binding_until", &Ts(t))?,
            None => st.skip_field("binding_until")?,
        }
        st.serialize_field("issuer", &self.issuer)?;
        st.serialize_field("status", &self.status)?;
        st.serialize_field("revoked", &self.revoked)?;
        st.end()
    }
}

/// A parked identity's tombstone: `parked.yaml` (FTR-022). It never grows after it is written.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct ParkedRecord {
    /// The user_id.
    pub user_id: UserId,
    /// Person or organisation.
    pub kind: Kind,
    /// The proofing level when parked.
    pub proofing: Proofing,
    /// When it was parked.
    #[serde(with = "ts")]
    pub parked_at: OffsetDateTime,
    /// The latest `valid_until` of its keys.
    #[serde(with = "ts")]
    pub no_valid_key_since: OffsetDateTime,
    /// The commit whose tree held the identity's records.
    pub parked_from: CommitId,
    /// The park op, the one op file left in `ops/`.
    pub last_op: OpSeq,
    /// Its keys as they were.
    #[serde(default)]
    pub keys: Vec<ParkedKey>,
}

impl Versioned for ParkedRecord {
    const FORMAT: &'static str = "sigillr.parked/v1";
}

impl Serialize for ParkedRecord {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut st = s.serialize_struct("ParkedRecord", 9)?;
        st.serialize_field("format", Self::FORMAT)?;
        st.serialize_field("user_id", &self.user_id)?;
        st.serialize_field("kind", &self.kind)?;
        st.serialize_field("proofing", &self.proofing)?;
        st.serialize_field("parked_at", &Ts(&self.parked_at))?;
        st.serialize_field("no_valid_key_since", &Ts(&self.no_valid_key_since))?;
        st.serialize_field("parked_from", &self.parked_from)?;
        st.serialize_field("last_op", &self.last_op)?;
        st.serialize_field("keys", &self.keys)?;
        st.end()
    }
}

/// An operation in an identity's ledger: `ops/<seq:06>.yaml`.
#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct OpRecord {
    /// 1, 2, 3, … per identity, no gaps.
    pub seq: OpSeq,
    /// The kind (`op:`).
    pub op: OpKind,
    /// When.
    #[serde(with = "ts")]
    pub at: OffsetDateTime,
    /// The identity.
    pub user_id: UserId,
    /// Who.
    pub by: By,
    /// The key, for bind and revoke.
    #[serde(default)]
    pub key: Option<Fingerprint>,
    /// Op-specific fields; unknown keys are kept and re-emitted as read.
    #[serde(default)]
    pub detail: crate::format::Mapping,
    /// SHA-256 of the previous op file's bytes; `None` for seq 1.
    #[serde(default, deserialize_with = "de_prev")]
    pub prev: Option<[u8; 32]>,
}

impl Versioned for OpRecord {
    const FORMAT: &'static str = "sigillr.op/v1";
}

struct Prev<'a>(&'a Option<[u8; 32]>);

impl Serialize for Prev<'_> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self.0 {
            None => s.serialize_none(),
            Some(d) => s.serialize_str(&format!("sha256:{}", to_hex(d))),
        }
    }
}

fn de_prev<'de, D: Deserializer<'de>>(d: D) -> Result<Option<[u8; 32]>, D::Error> {
    let Some(s) = Option::<String>::deserialize(d)? else {
        return Ok(None);
    };
    let hex = s
        .strip_prefix("sha256:")
        .ok_or_else(|| serde::de::Error::custom("prev must be `sha256:<hex>` or null"))?;
    let bytes = from_hex(hex).ok_or_else(|| serde::de::Error::custom("prev is not hex"))?;
    <[u8; 32]>::try_from(bytes.as_slice())
        .map(Some)
        .map_err(|_| serde::de::Error::custom("prev must be 32 bytes"))
}

impl Serialize for OpRecord {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut st = s.serialize_struct("OpRecord", 9)?;
        st.serialize_field("format", Self::FORMAT)?;
        st.serialize_field("seq", &self.seq)?;
        st.serialize_field("op", &self.op)?;
        st.serialize_field("at", &Ts(&self.at))?;
        st.serialize_field("user_id", &self.user_id)?;
        st.serialize_field("by", &self.by)?;
        match &self.key {
            Some(k) => st.serialize_field("key", k)?,
            None => st.skip_field("key")?,
        }
        st.serialize_field("detail", &self.detail)?;
        st.serialize_field("prev", &Prev(&self.prev))?;
        st.end()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn op_kind_renew_round_trips() {
        assert_eq!(OpKind::RENEW.as_str(), "renew");
        let yaml = serde_saphyr::to_string(&OpKind::RENEW).unwrap();
        assert_eq!(yaml.trim(), "renew");
        let back: OpKind = serde_saphyr::from_slice(yaml.as_bytes()).unwrap();
        assert_eq!(back, OpKind::RENEW);
        assert_ne!(back, OpKind::BIND);
        assert_ne!(back, OpKind::REVOKE);
    }

    fn round_trips(kind: &OpKind, word: &str) {
        assert_eq!(kind.as_str(), word);
        let yaml = serde_saphyr::to_string(kind).unwrap();
        assert_eq!(yaml.trim(), word);
        let back: OpKind = serde_saphyr::from_slice(yaml.as_bytes()).unwrap();
        assert_eq!(&back, kind);
    }

    #[test]
    fn op_kind_confirm_round_trips() {
        round_trips(&OpKind::CONFIRM, "confirm");
    }

    #[test]
    fn op_kind_park_round_trips() {
        round_trips(&OpKind::PARK, "park");
    }

    #[test]
    fn op_kind_unpark_round_trips() {
        round_trips(&OpKind::UNPARK, "unpark");
    }
}
