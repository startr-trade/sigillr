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
/// The attribute key of [`HostKind`] (MNT-008).
pub const HOST: &str = "host";
/// The attribute key of [`RouteGroup`] (MNT-008).
pub const ROUTE: &str = "route";
/// The attribute key of [`StatusClass`] (MNT-008).
pub const STATUS: &str = "status";
/// The attribute key of [`PoolDatabase`] (MNT-008).
pub const DATABASE: &str = "database";
/// The attribute key of a pool connection's state: `"in_use"` or `"idle"` (MNT-008).
pub const STATE: &str = "state";
/// The attribute key of [`PackStored`] (FTR-025).
pub const STORED: &str = "stored";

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

/// A step of an identity's disable (FEAT-036); `event` on `sigillr.disable.events`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DisableEvent {
    /// A disable was asked for.
    Requested,
    /// A pending disable was cancelled.
    Cancelled,
    /// A disable took effect: every key revoked, the identity disabled.
    Completed,
}

impl DisableEvent {
    /// Every variant, in declaration order.
    pub const ALL: [Self; 3] = [Self::Requested, Self::Cancelled, Self::Completed];

    /// The label value: `"requested"`, `"cancelled"` or `"completed"`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Requested => "requested",
            Self::Cancelled => "cancelled",
            Self::Completed => "completed",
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

/// How a Sigstore certificate resolution ended (FEAT-043); `outcome` on
/// `sigillr_sigstore_resolve_total`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResolveOutcome {
    /// The certificate resolved to an identity.
    Ok,
    /// The body or the certificate was not of the expected form.
    Malformed,
    /// The body or the certificate was over the cap.
    TooLarge,
    /// Not a code-signing leaf.
    NotCodeSigning,
    /// No path to a configured root at issue time.
    UntrustedChain,
    /// Issued for another issuer.
    WrongIssuer,
    /// No identity of this instance in the certificate's SAN.
    NoIdentityInSan,
    /// No identity with that user_id.
    NotFound,
    /// No trust roots are configured.
    NotConfigured,
    /// The index or the registry could not answer.
    Unavailable,
}

impl ResolveOutcome {
    /// Every variant, in declaration order.
    pub const ALL: [Self; 10] = [
        Self::Ok,
        Self::Malformed,
        Self::TooLarge,
        Self::NotCodeSigning,
        Self::UntrustedChain,
        Self::WrongIssuer,
        Self::NoIdentityInSan,
        Self::NotFound,
        Self::NotConfigured,
        Self::Unavailable,
    ];

    /// The label value.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Malformed => "malformed",
            Self::TooLarge => "too_large",
            Self::NotCodeSigning => "not_code_signing",
            Self::UntrustedChain => "untrusted_chain",
            Self::WrongIssuer => "wrong_issuer",
            Self::NoIdentityInSan => "no_identity_in_san",
            Self::NotFound => "not_found",
            Self::NotConfigured => "not_configured",
            Self::Unavailable => "unavailable",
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
    /// Sign-ups counted per IPv6 /48 (FTR-033).
    SignupWide,
    /// Batch removal previews and confirmations, per organisation (FTR-034).
    OrgBatch,
}

impl RateClass {
    /// Every variant, in declaration order.
    pub const ALL: [Self; 7] = [
        Self::Signup,
        Self::Report,
        Self::Appeal,
        Self::Invite,
        Self::Directory,
        Self::SignupWide,
        Self::OrgBatch,
    ];

    /// The label value.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Signup => "signup",
            Self::Report => "report",
            Self::Appeal => "appeal",
            Self::Invite => "invite",
            Self::Directory => "directory",
            Self::SignupWide => "signup_wide",
            Self::OrgBatch => "org_batch",
        }
    }
}

/// How a did:web document request ended (FEAT-042); `outcome` on `sigillr_did_requests_total`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DidOutcome {
    /// The document was served.
    Ok,
    /// The client's copy is current (304).
    NotModified,
    /// The user_id is outside the registry grammar (400).
    Invalid,
    /// No such identity (404).
    NotFound,
    /// The identity is disabled or retired (410).
    Deactivated,
    /// The index or the registry could not answer (503).
    Unavailable,
}

impl DidOutcome {
    /// Every variant, in declaration order.
    pub const ALL: [Self; 6] = [
        Self::Ok,
        Self::NotModified,
        Self::Invalid,
        Self::NotFound,
        Self::Deactivated,
        Self::Unavailable,
    ];

    /// The label value.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::NotModified => "not_modified",
            Self::Invalid => "invalid",
            Self::NotFound => "not_found",
            Self::Deactivated => "deactivated",
            Self::Unavailable => "unavailable",
        }
    }
}

/// The kind of a key left out of a did:web document because its stored text did not parse
/// (FEAT-042); `kind` on `sigillr_did_key_skipped_total`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DidKeyKind {
    /// An X.509 key.
    X509,
    /// An SSH key.
    Ssh,
    /// Any other key type.
    Other,
}

impl DidKeyKind {
    /// Every variant, in declaration order.
    pub const ALL: [Self; 3] = [Self::X509, Self::Ssh, Self::Other];

    /// The label value.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::X509 => "x509",
            Self::Ssh => "ssh",
            Self::Other => "other",
        }
    }
}

/// Which listener answered a request (MNT-008): the public host or the certificate host.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HostKind {
    /// The public host: lookups, the registry, the API.
    Public,
    /// The certificate host: sign-up, sign-in and the account pages, behind mutual TLS.
    Cert,
}

impl HostKind {
    /// Every variant, in declaration order.
    pub const ALL: [Self; 2] = [Self::Public, Self::Cert];

    /// The label value: `"public"` or `"cert"`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Public => "public",
            Self::Cert => "cert",
        }
    }
}

/// The class of an HTTP status (MNT-008): `1xx` to `5xx`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StatusClass {
    Informational,
    Success,
    Redirect,
    ClientError,
    ServerError,
}

impl StatusClass {
    /// Every variant, in declaration order.
    pub const ALL: [Self; 5] = [
        Self::Informational,
        Self::Success,
        Self::Redirect,
        Self::ClientError,
        Self::ServerError,
    ];

    /// The class of the status code `code`; anything outside 100–499 counts as a server error.
    pub const fn of(code: u16) -> Self {
        match code {
            100..=199 => Self::Informational,
            200..=299 => Self::Success,
            300..=399 => Self::Redirect,
            400..=499 => Self::ClientError,
            _ => Self::ServerError,
        }
    }

    /// The label value: `"1xx"` to `"5xx"`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Informational => "1xx",
            Self::Success => "2xx",
            Self::Redirect => "3xx",
            Self::ClientError => "4xx",
            Self::ServerError => "5xx",
        }
    }
}

/// Which database pool a gauge describes (MNT-008).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PoolDatabase {
    /// The relational index's pool.
    Index,
    /// The private store's pool.
    Private,
}

impl PoolDatabase {
    /// Every variant, in declaration order.
    pub const ALL: [Self; 2] = [Self::Index, Self::Private];

    /// The label value: `"index"` or `"private"`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Index => "index",
            Self::Private => "private",
        }
    }
}

/// The group a request's path belongs to (MNT-008), from a closed prefix table: a path is never
/// a label value, so a scan of random paths cannot add series.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RouteGroup {
    LookupKey,
    LookupIdentity,
    RegistryGit,
    OidcToken,
    OidcAuthorize,
    OidcUserinfo,
    OidcOther,
    SecondFactor,
    Account,
    Signup,
    Recover,
    Reports,
    Health,
    Assets,
    Pages,
    Other,
}

/// The prefix table of [`RouteGroup::of`]: first match wins, in this order. `/` alone is matched
/// exactly, before the table.
const ROUTE_PREFIXES: [(&str, RouteGroup); 30] = [
    ("/v1/keys/", RouteGroup::LookupKey),
    ("/key/", RouteGroup::LookupKey),
    ("/v1/identities/", RouteGroup::LookupIdentity),
    ("/id/", RouteGroup::LookupIdentity),
    ("/registry.git/", RouteGroup::RegistryGit),
    ("/r/", RouteGroup::RegistryGit),
    ("/oauth2/token", RouteGroup::OidcToken),
    ("/oauth2/authorize", RouteGroup::OidcAuthorize),
    ("/oauth2/par", RouteGroup::OidcAuthorize),
    ("/oauth2/userinfo", RouteGroup::OidcUserinfo),
    ("/oauth2/", RouteGroup::OidcOther),
    ("/.well-known/", RouteGroup::OidcOther),
    ("/me/2fa", RouteGroup::SecondFactor),
    ("/v1/me/2fa", RouteGroup::SecondFactor),
    ("/me", RouteGroup::Account),
    ("/keys/", RouteGroup::Account),
    ("/signup", RouteGroup::Signup),
    ("/recover", RouteGroup::Recover),
    ("/report", RouteGroup::Reports),
    ("/appeal", RouteGroup::Reports),
    ("/v1/reports", RouteGroup::Reports),
    ("/v1/appeals", RouteGroup::Reports),
    ("/healthz", RouteGroup::Health),
    ("/readyz", RouteGroup::Health),
    ("/assets/", RouteGroup::Assets),
    ("/docs", RouteGroup::Assets),
    ("/openapi.json", RouteGroup::Assets),
    ("/lookup", RouteGroup::Pages),
    ("/notice/", RouteGroup::Pages),
    ("/elsewhere", RouteGroup::Pages),
];

impl RouteGroup {
    /// Every variant, in declaration order.
    pub const ALL: [Self; 16] = [
        Self::LookupKey,
        Self::LookupIdentity,
        Self::RegistryGit,
        Self::OidcToken,
        Self::OidcAuthorize,
        Self::OidcUserinfo,
        Self::OidcOther,
        Self::SecondFactor,
        Self::Account,
        Self::Signup,
        Self::Recover,
        Self::Reports,
        Self::Health,
        Self::Assets,
        Self::Pages,
        Self::Other,
    ];

    /// The group of the request path `path` (without its query): a prefix match against the
    /// table, first match wins; `/` exactly is [`RouteGroup::Pages`]; anything else is
    /// [`RouteGroup::Other`].
    pub fn of(path: &str) -> Self {
        if path == "/" {
            return Self::Pages;
        }
        ROUTE_PREFIXES
            .iter()
            .find(|(prefix, _)| path.starts_with(prefix))
            .map_or(Self::Other, |(_, group)| *group)
    }

    /// The label value.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LookupKey => "lookup_key",
            Self::LookupIdentity => "lookup_identity",
            Self::RegistryGit => "registry_git",
            Self::OidcToken => "oidc_token",
            Self::OidcAuthorize => "oidc_authorize",
            Self::OidcUserinfo => "oidc_userinfo",
            Self::OidcOther => "oidc_other",
            Self::SecondFactor => "second_factor",
            Self::Account => "account",
            Self::Signup => "signup",
            Self::Recover => "recover",
            Self::Reports => "reports",
            Self::Health => "health",
            Self::Assets => "assets",
            Self::Pages => "pages",
            Self::Other => "other",
        }
    }
}

/// How a packing pass stored an object it wrote (FTR-025).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PackStored {
    /// As a git offset delta against an earlier object of the same pack.
    Delta,
    /// As a full object.
    Full,
}

impl PackStored {
    /// Every variant, in declaration order.
    pub const ALL: [Self; 2] = [Self::Delta, Self::Full];

    /// The label value: `"delta"` or `"full"`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Delta => "delta",
            Self::Full => "full",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// MNT-008 R-5: every path the service mounts (from the routers of sigillr-api, sigillr-web,
    /// sigillr-oidc and sigillr) maps to its group; unknown paths map to `other`.
    #[test]
    fn route_group_covers_every_route() {
        use RouteGroup as G;
        let mounted: &[(&str, RouteGroup)] = &[
            ("/v1/keys/SHA256:abc", G::LookupKey),
            ("/key/SHA256:abc", G::LookupKey),
            ("/v1/identities/alice", G::LookupIdentity),
            ("/id/alice", G::LookupIdentity),
            ("/registry.git/info/refs", G::RegistryGit),
            ("/registry.git/objects/info/packs", G::RegistryGit),
            ("/r/info/refs", G::RegistryGit),
            ("/oauth2/token", G::OidcToken),
            ("/oauth2/authorize", G::OidcAuthorize),
            ("/oauth2/authorize/decision", G::OidcAuthorize),
            ("/oauth2/par", G::OidcAuthorize),
            ("/oauth2/userinfo", G::OidcUserinfo),
            ("/oauth2/introspect", G::OidcOther),
            ("/oauth2/jwks.json", G::OidcOther),
            ("/oauth2/logout", G::OidcOther),
            ("/oauth2/logout/decision", G::OidcOther),
            ("/oauth2/register", G::OidcOther),
            ("/oauth2/revoke", G::OidcOther),
            ("/.well-known/openid-configuration", G::OidcOther),
            ("/.well-known/sigillr-instance.json", G::OidcOther),
            ("/me/2fa", G::SecondFactor),
            ("/me/2fa/confirm", G::SecondFactor),
            ("/me/2fa/enrol", G::SecondFactor),
            ("/me/2fa/renew", G::SecondFactor),
            ("/me/2fa/renew/confirm", G::SecondFactor),
            ("/v1/me/2fa/renew", G::SecondFactor),
            ("/v1/me/2fa/renew/confirm", G::SecondFactor),
            ("/me", G::Account),
            ("/me/authorisations", G::Account),
            ("/me/authorisations/rp-1/revoke", G::Account),
            ("/me/keys/tickets", G::Account),
            ("/me/keys/tickets/7/confirm", G::Account),
            ("/me/keys/tickets/7/reject", G::Account),
            ("/me/passkeys", G::Account),
            ("/me/passkeys/7/remove", G::Account),
            ("/me/recoveries/7/cancel", G::Account),
            ("/me/signing-keys", G::Account),
            ("/me/signing-keys/challenge", G::Account),
            ("/keys/claim", G::Account),
            ("/keys/renew", G::Account),
            ("/signup", G::Signup),
            ("/recover", G::Recover),
            ("/report", G::Reports),
            ("/appeal", G::Reports),
            ("/appeal/status", G::Reports),
            ("/v1/reports", G::Reports),
            ("/v1/appeals", G::Reports),
            ("/v1/appeals/42", G::Reports),
            ("/healthz", G::Health),
            ("/readyz", G::Health),
            ("/assets/app.css", G::Assets),
            ("/docs", G::Assets),
            ("/docs/redoc.js", G::Assets),
            ("/openapi.json", G::Assets),
            ("/lookup", G::Pages),
            ("/notice/permanence", G::Pages),
            ("/elsewhere", G::Pages),
            ("/", G::Pages),
            // `/v1/me/authorisations` is not in the table: it falls to `other`.
            ("/v1/me/authorisations", G::Other),
            ("/sigillr.lookup.v1.Lookup/GetKey", G::Other),
        ];
        for (path, want) in mounted {
            assert_eq!(RouteGroup::of(path), *want, "{path}");
        }
        for unknown in ["/x", "/wp-login.php", "", "/v1", "/oauth", "/../etc/passwd"] {
            assert_eq!(RouteGroup::of(unknown), G::Other, "{unknown}");
        }
        // Every group is reachable and has a distinct label value.
        let mut seen: Vec<&str> = RouteGroup::ALL.iter().map(|g| g.as_str()).collect();
        seen.sort_unstable();
        seen.dedup();
        assert_eq!(seen.len(), RouteGroup::ALL.len());
        for g in RouteGroup::ALL {
            assert!(
                g == G::Other || ROUTE_PREFIXES.iter().any(|(_, t)| *t == g) || g == G::Pages,
                "{g:?} unreachable"
            );
        }
        assert_eq!(StatusClass::of(204).as_str(), "2xx");
        assert_eq!(StatusClass::of(404).as_str(), "4xx");
        assert_eq!(StatusClass::of(101).as_str(), "1xx");
        assert_eq!(StatusClass::of(302).as_str(), "3xx");
        assert_eq!(StatusClass::of(503).as_str(), "5xx");
    }
}

/// How a NIP-05 name request ended (FEAT-044); `result` on `sigillr_nip05_requests_total`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Nip05Result {
    /// The name was answered with its key.
    Hit,
    /// The answer named no one (unknown, off, unusable or a bad query).
    Empty,
    /// No answer: the index could not answer or the instance does not serve names (503, 409).
    Unavailable,
}

impl Nip05Result {
    /// Every variant, in declaration order.
    pub const ALL: [Self; 3] = [Self::Hit, Self::Empty, Self::Unavailable];

    /// The label value.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Hit => "hit",
            Self::Empty => "empty",
            Self::Unavailable => "unavailable",
        }
    }
}

/// How one domain-proof check or proof change ended (FTR-030); `outcome` on
/// `sigillr_domain_proof_checks_total`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DomainProofOutcome {
    /// The challenge was found.
    Ok,
    /// Neither the record nor the file exists.
    Absent,
    /// A record or a file holds another value.
    Mismatch,
    /// The record or the file could not be read.
    Unreachable,
    /// A proof lapsed.
    Lapsed,
    /// A proof was renewed.
    Renewed,
}

impl DomainProofOutcome {
    /// Every variant, in declaration order.
    pub const ALL: [Self; 6] = [
        Self::Ok,
        Self::Absent,
        Self::Mismatch,
        Self::Unreachable,
        Self::Lapsed,
        Self::Renewed,
    ];

    /// The label value.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Absent => "absent",
            Self::Mismatch => "mismatch",
            Self::Unreachable => "unreachable",
            Self::Lapsed => "lapsed",
            Self::Renewed => "renewed",
        }
    }
}
