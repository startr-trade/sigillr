//! The closed label sets. Every label value is a variant of one of these enums; no constructor
//! takes a string, so no identifying value can become a label.

/// The attribute key of [`RegistrationOutcome`].
pub const OUTCOME: &str = "outcome";
/// The attribute key of [`RevokedBy`].
pub const BY: &str = "by";
/// The attribute key of [`LookupKey`].
pub const KEY: &str = "key";
/// The attribute key of [`LookupResult`], [`LogoutResult`], [`CheckResult`], [`RecoveryResult`]
/// and [`CommitResult`].
pub const RESULT: &str = "result";
/// The attribute key of an introspection's answer: `"true"` or `"false"`.
pub const ACTIVE: &str = "active";
/// The attribute key of [`TokenKind`].
pub const KIND: &str = "kind";
/// The attribute key of [`CheckSource`].
pub const SOURCE: &str = "source";
/// The attribute key of [`KmsOperation`].
pub const OPERATION: &str = "operation";
/// The attribute key of [`HoldEvent`].
pub const EVENT: &str = "event";
/// The attribute key of [`RateClass`] (FEAT-048).
pub const CLASS: &str = "class";

/// The label value of an introspection's `active`.
pub const fn active_as_str(active: bool) -> &'static str {
    if active { "true" } else { "false" }
}

/// How a registration attempt ended at the decision point.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RegistrationOutcome {
    Accepted,
    Refused,
}

impl RegistrationOutcome {
    /// Every variant, in declaration order.
    pub const ALL: [Self; 2] = [Self::Accepted, Self::Refused];

    /// The label value: `"accepted"` or `"refused"`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Accepted => "accepted",
            Self::Refused => "refused",
        }
    }
}

/// Who revoked a key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RevokedBy {
    User,
    Ca,
}

impl RevokedBy {
    /// Every variant, in declaration order.
    pub const ALL: [Self; 2] = [Self::User, Self::Ca];

    /// The label value: `"user"` or `"ca"`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::User => "user",
            Self::Ca => "ca",
        }
    }
}

/// What a public lookup was keyed by.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LookupKey {
    Fingerprint,
    UserId,
}

impl LookupKey {
    /// Every variant, in declaration order.
    pub const ALL: [Self; 2] = [Self::Fingerprint, Self::UserId];

    /// The label value: `"fingerprint"` or `"user_id"`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Fingerprint => "fingerprint",
            Self::UserId => "user_id",
        }
    }
}

/// Whether a public lookup found a binding.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LookupResult {
    Found,
    NotFound,
}

impl LookupResult {
    /// Every variant, in declaration order.
    pub const ALL: [Self; 2] = [Self::Found, Self::NotFound];

    /// The label value: `"found"` or `"not_found"`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Found => "found",
            Self::NotFound => "not_found",
        }
    }
}

/// How one back-channel logout delivery to a client ended (FEAT-028).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LogoutResult {
    Delivered,
    Retry,
    Failed,
    NoUri,
}

impl LogoutResult {
    /// Every variant, in declaration order.
    pub const ALL: [Self; 4] = [Self::Delivered, Self::Retry, Self::Failed, Self::NoUri];

    /// The label value: `"delivered"`, `"retry"`, `"failed"` or `"no_uri"`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Delivered => "delivered",
            Self::Retry => "retry",
            Self::Failed => "failed",
            Self::NoUri => "no_uri",
        }
    }
}

/// The kind of OAuth token revoked (FEAT-029).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TokenKind {
    Access,
    Refresh,
}

impl TokenKind {
    /// Every variant, in declaration order.
    pub const ALL: [Self; 2] = [Self::Access, Self::Refresh];

    /// The label value: `"access"` or `"refresh"`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Access => "access",
            Self::Refresh => "refresh",
        }
    }
}

/// Where a CA revocation check got its answer (FEAT-017); `None` when no source answered.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CheckSource {
    Staple,
    Ocsp,
    Crl,
    None,
}

impl CheckSource {
    /// Every variant, in declaration order.
    pub const ALL: [Self; 4] = [Self::Staple, Self::Ocsp, Self::Crl, Self::None];

    /// The label value.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Staple => "staple",
            Self::Ocsp => "ocsp",
            Self::Crl => "crl",
            Self::None => "none",
        }
    }
}

/// What a CA revocation check answered (FEAT-017).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CheckResult {
    Good,
    Revoked,
    Unknown,
    /// The issuing CA put the certificate on hold (FTR-013).
    Held,
}

impl CheckResult {
    /// Every variant, in declaration order.
    pub const ALL: [Self; 4] = [Self::Good, Self::Revoked, Self::Unknown, Self::Held];

    /// The label value.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Good => "good",
            Self::Revoked => "revoked",
            Self::Unknown => "unknown",
            Self::Held => "held",
        }
    }
}

/// The key-management operation that failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KmsOperation {
    Seal,
    Open,
}

impl KmsOperation {
    /// Every variant, in declaration order.
    pub const ALL: [Self; 2] = [Self::Seal, Self::Open];

    /// The label value.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Seal => "seal",
            Self::Open => "open",
        }
    }
}

/// How a registry commit ended (DEF-027).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CommitResult {
    Committed,
    Failed,
}

impl CommitResult {
    /// Every variant, in declaration order.
    pub const ALL: [Self; 2] = [Self::Committed, Self::Failed];

    /// The label value.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Committed => "committed",
            Self::Failed => "failed",
        }
    }
}

/// The stage of an account recovery.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecoveryResult {
    Requested,
    Effective,
    Cancelled,
    Lapsed,
}

impl RecoveryResult {
    /// Every variant, in declaration order.
    pub const ALL: [Self; 4] = [
        Self::Requested,
        Self::Effective,
        Self::Cancelled,
        Self::Lapsed,
    ];

    /// The label value.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Requested => "requested",
            Self::Effective => "effective",
            Self::Cancelled => "cancelled",
            Self::Lapsed => "lapsed",
        }
    }
}

/// A change in a CA's hold on a bound key (FTR-013).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HoldEvent {
    /// The CA put the key's certificate on hold.
    Held,
    /// The CA lifted the hold.
    Lifted,
    /// The hold became a final revocation, which was published.
    Final,
}

impl HoldEvent {
    /// Every variant, in declaration order.
    pub const ALL: [Self; 3] = [Self::Held, Self::Lifted, Self::Final];

    /// The label value: `"held"`, `"lifted"` or `"final"`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Held => "held",
            Self::Lifted => "lifted",
            Self::Final => "final",
        }
    }
}

/// The kind of signing key bound by a challenge (FEAT-041); `kind` on the key metrics.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SigningKeyKind {
    /// An SSH signing key.
    Ssh,
}

impl SigningKeyKind {
    /// Every variant, in declaration order.
    pub const ALL: [Self; 1] = [Self::Ssh];

    /// The label value.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ssh => "ssh",
        }
    }
}

/// How a signing-key bind ended (FEAT-041); `outcome` on `sigillr_key_bind_total`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyBindOutcome {
    /// The key was bound.
    Bound,
    /// The signature did not verify over the challenge.
    BadSignature,
    /// The challenge had expired.
    Expired,
    /// The challenge was already used.
    Reused,
    /// The key is (or was) bound already.
    AlreadyBound,
    /// The key itself was refused (type, size, form).
    RefusedKey,
}

impl KeyBindOutcome {
    /// Every variant, in declaration order.
    pub const ALL: [Self; 6] = [
        Self::Bound,
        Self::BadSignature,
        Self::Expired,
        Self::Reused,
        Self::AlreadyBound,
        Self::RefusedKey,
    ];

    /// The label value.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Bound => "bound",
            Self::BadSignature => "bad_signature",
            Self::Expired => "expired",
            Self::Reused => "reused",
            Self::AlreadyBound => "already_bound",
            Self::RefusedKey => "refused_key",
        }
    }
}

/// The rate-limit class a refusal was counted under (FEAT-048); `class` on
/// `sigillr_ratelimit_refused_total`. Never a client address or any other free text.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RateClass {
    /// Sign-up attempts.
    Signup,
    /// Impersonation reports.
    Report,
    /// Refusal appeals.
    Appeal,
    /// Organisation invitations.
    Invite,
    /// Directory listings.
    Directory,
}

impl RateClass {
    /// Every variant, in declaration order.
    pub const ALL: [Self; 5] = [
        Self::Signup,
        Self::Report,
        Self::Appeal,
        Self::Invite,
        Self::Directory,
    ];

    /// The label value.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Signup => "signup",
            Self::Report => "report",
            Self::Appeal => "appeal",
            Self::Invite => "invite",
            Self::Directory => "directory",
        }
    }
}
