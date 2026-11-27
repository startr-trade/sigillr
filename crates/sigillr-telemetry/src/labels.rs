//! The closed label sets. Every label value is a variant of one of these enums; no constructor
//! takes a string, so no identifying value can become a label.

/// The attribute key of [`RegistrationOutcome`].
pub const OUTCOME: &str = "outcome";
/// The attribute key of [`RevokedBy`].
pub const BY: &str = "by";
/// The attribute key of [`LookupKey`].
pub const KEY: &str = "key";
/// The attribute key of [`LookupResult`] and [`LogoutResult`].
pub const RESULT: &str = "result";
/// The attribute key of an introspection's answer: `"true"` or `"false"`.
pub const ACTIVE: &str = "active";
/// The attribute key of [`TokenKind`].
pub const KIND: &str = "kind";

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
