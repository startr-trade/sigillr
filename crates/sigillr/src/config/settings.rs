//! The one table of settings that the loader, `sigillr config show` and the guide's
//! configuration page are all checked against (FEAT-022 R-1).

/// How a setting's text is parsed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// A filesystem path.
    Path,
    /// A URL (not secret).
    Url,
    /// A `postgres://` or `postgresql://` URL that carries a password; never printed.
    SecretUrl,
    /// A path to a file whose content is secret (the content is never printed).
    SecretFile,
    /// An `https://host[:port]` origin with no path.
    Origin,
    /// A socket address such as `0.0.0.0:8443`.
    SocketAddr,
    /// A duration in the `humantime` notation (`60s`, `5m`, `48h`, `7d`).
    Duration,
    /// A decimal `u32` of at least 1.
    Count,
    /// Free text.
    Text,
}

/// A setting's default.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Default {
    /// No default: the service refuses to start without it (R-2).
    Required,
    /// Optional, and nothing when not given.
    Unset,
    /// This text, parsed by the setting's [`Kind`].
    Value(&'static str),
}

/// Whether this release's binary reads a setting.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    /// Parsed and checked by this release.
    Read,
    /// Documented, accepted by the unknown-variable check, and not read yet.
    Reserved,
}

/// One setting.
#[derive(Debug)]
pub struct Setting {
    /// The guide's "Setting" column, e.g. "index database".
    pub name: &'static str,
    /// The environment variable, e.g. `SIGILLR_INDEX_DATABASE_URL`.
    pub env: &'static str,
    /// How its text is parsed.
    pub kind: Kind,
    /// Its default.
    pub default: Default,
    /// Accepts `<env>_FILE`; its value is never printed.
    pub secret: bool,
    /// The item that reads it.
    pub owner: &'static str,
    /// Whether this release reads it.
    pub status: Status,
}

const fn s(
    name: &'static str,
    env: &'static str,
    kind: Kind,
    default: Default,
    secret: bool,
    owner: &'static str,
) -> Setting {
    Setting {
        name,
        env,
        kind,
        default,
        secret,
        owner,
        status: Status::Read,
    }
}

use self::Default::{Required, Unset, Value};

/// The default text of `SIGILLR_LOG_FORMAT`: chosen by whether stdout is a terminal.
pub const LOG_FORMAT_DEFAULT: &str = "json when stdout is not a terminal, else text";

/// Every setting, in the guide's order.
#[rustfmt::skip]
pub static SETTINGS: &[Setting] = &[
    s("registry repository location", "SIGILLR_REGISTRY_PATH", Kind::Path, Required, false, "FEAT-011"),
    s("registry signing key", "SIGILLR_REGISTRY_SIGNING_KEY_FILE", Kind::SecretFile, Required, false, "FEAT-011"),
    s("extra trusted registry signers", "SIGILLR_REGISTRY_EXTRA_SIGNERS_FILE", Kind::Path, Unset, false, "FEAT-011"),
    s("commits between registry packing passes", "SIGILLR_REGISTRY_GC_EVERY", Kind::Count, Value("1000"), false, "FEAT-011"),
    s("registry pack grace", "SIGILLR_REGISTRY_PACK_GRACE", Kind::Duration, Value("24h"), false, "DEF-026"),
    s("index database", "SIGILLR_INDEX_DATABASE_URL", Kind::SecretUrl, Required, true, "FEAT-012"),
    s("index connections", "SIGILLR_INDEX_MAX_CONNECTIONS", Kind::Count, Value("10"), false, "FEAT-012"),
    s("index follow interval", "SIGILLR_INDEX_FOLLOW_INTERVAL", Kind::Duration, Value("5s"), false, "FEAT-012"),
    s("index catch-up timeout", "SIGILLR_INDEX_CATCHUP_TIMEOUT", Kind::Duration, Value("2s"), false, "FEAT-012"),
    s("index database TLS", "SIGILLR_INDEX_DATABASE_TLS", Kind::Text, Value("off"), false, "MNT-004"),
    s("index database CA certificates", "SIGILLR_INDEX_DATABASE_CA_FILE", Kind::Path, Unset, false, "MNT-004"), // required while the TLS row is verify-full
    s("registry clone address", "SIGILLR_SYNC_UPSTREAM", Kind::Url, Unset, false, "FTR-008"),
    s("pinned registry instance", "SIGILLR_SYNC_INSTANCE", Kind::Origin, Unset, false, "FTR-008"),
    s("pinned registry signers", "SIGILLR_SYNC_TRUSTED_SIGNERS", Kind::Path, Unset, false, "FTR-008"),
    s("registry copy directory", "SIGILLR_SYNC_CLONE", Kind::Path, Unset, false, "FTR-008"),
    s("registry clone connection host", "SIGILLR_SYNC_CONNECT_TO", Kind::Text, Unset, false, "FTR-008"),
    s("registry clone CA certificates", "SIGILLR_SYNC_CA_FILE", Kind::Path, Unset, false, "FTR-008"),
    s("registry clone time limit", "SIGILLR_SYNC_TIMEOUT", Kind::Duration, Value("120s"), false, "FTR-008"),
    s("registry clone connect timeout", "SIGILLR_SYNC_CONNECT_TIMEOUT", Kind::Duration, Value("5s"), false, "FTR-008"),
    s("registry clone size limit", "SIGILLR_SYNC_MAX_BYTES", Kind::Text, Value("512MiB"), false, "FTR-008"),
    s("registry clone object limit", "SIGILLR_SYNC_MAX_OBJECTS", Kind::Count, Value("5000000"), false, "FTR-008"),
    s("registry copy full check interval", "SIGILLR_SYNC_FULL_CHECK_EVERY", Kind::Duration, Value("24h"), false, "DEF-044"),
    s("serving mode", "SIGILLR_MODE", Kind::Text, Value("service"), false, "FTR-002"),
    s("mirror sync interval", "SIGILLR_MIRROR_SYNC_INTERVAL", Kind::Duration, Value("15m"), false, "FTR-002"),
    s("mirror staleness limit", "SIGILLR_MIRROR_STALE_AFTER", Kind::Duration, Value("24h"), false, "FTR-002"),
    s("private store database", "SIGILLR_PRIVATE_DATABASE_URL", Kind::SecretUrl, Required, true, "FEAT-014"),
    s("private store connections", "SIGILLR_PRIVATE_MAX_CONNECTIONS", Kind::Count, Value("5"), false, "FEAT-014"),
    s("ended authorisations kept", "SIGILLR_PRIVATE_KEEP_ENDED_GRANTS", Kind::Duration, Value("30d"), false, "FEAT-014"),
    s("private store database TLS", "SIGILLR_PRIVATE_DATABASE_TLS", Kind::Text, Value("off"), false, "MNT-004"),
    s("private store database CA certificates", "SIGILLR_PRIVATE_DATABASE_CA_FILE", Kind::Path, Unset, false, "MNT-004"), // required while the TLS row is verify-full
    s("public origin (OIDC issuer)", "SIGILLR_PUBLIC_ORIGIN", Kind::Origin, Required, false, "FEAT-018"),
    s("listen address", "SIGILLR_LISTEN", Kind::SocketAddr, Value("0.0.0.0:8443"), false, "FEAT-016"),
    s("certificate host origin", "SIGILLR_CERT_ORIGIN", Kind::Origin, Unset, false, "FEAT-016"),
    s("public host TLS certificate", "SIGILLR_TLS_CERT_FILE", Kind::Path, Required, false, "FEAT-016"),
    s("public host TLS key", "SIGILLR_TLS_KEY_FILE", Kind::Path, Required, false, "FEAT-016"),
    s("certificate host TLS certificate", "SIGILLR_CERT_ORIGIN_TLS_CERT_FILE", Kind::Path, Unset, false, "FEAT-016"),
    s("certificate host TLS key", "SIGILLR_CERT_ORIGIN_TLS_KEY_FILE", Kind::Path, Unset, false, "FEAT-016"),
    s("public host next TLS certificate", "SIGILLR_TLS_NEXT_CERT_FILE", Kind::Path, Unset, false, "FTR-006"),
    s("certificate host next TLS certificate", "SIGILLR_CERT_ORIGIN_TLS_NEXT_CERT_FILE", Kind::Path, Unset, false, "FTR-006"),
    s("form token key", "SIGILLR_CSRF_KEY", Kind::Text, Required, true, "FEAT-016"),
    s("key ticket lifetime", "SIGILLR_KEY_TICKET_TTL", Kind::Duration, Value("10m"), false, "FEAT-016"),
    s("signing-key challenge lifetime", "SIGILLR_KEY_CHALLENGE_TTL", Kind::Duration, Value("10m"), false, "FEAT-041"),
    s("signing-key challenges per hour", "SIGILLR_KEY_CHALLENGES_PER_HOUR", Kind::Count, Value("10"), false, "FEAT-041"),
    s("keys per identity", "SIGILLR_MAX_KEYS_PER_IDENTITY", Kind::Count, Value("20"), false, "FEAT-041"),
    s("smallest RSA signing key (bits)", "SIGILLR_KEY_MIN_RSA_BITS", Kind::Count, Value("3072"), false, "FEAT-041"),
    s("largest signing key (bytes)", "SIGILLR_KEY_MAX_BYTES", Kind::Count, Value("65536"), false, "FEAT-041"),
    s("largest key signature (bytes)", "SIGILLR_SIG_MAX_BYTES", Kind::Count, Value("8192"), false, "FEAT-041"),
    s("shutdown grace", "SIGILLR_SHUTDOWN_GRACE", Kind::Duration, Value("25s"), false, "FEAT-016"),
    s("log filter", "SIGILLR_LOG", Kind::Text, Value("info"), false, "FEAT-022"),
    s("log format", "SIGILLR_LOG_FORMAT", Kind::Text, Value(LOG_FORMAT_DEFAULT), false, "FEAT-022"),
    s("lookup cache lifetime", "SIGILLR_LOOKUP_CACHE_MAX_AGE", Kind::Duration, Value("60s"), false, "FEAT-021"),
    s("waiting window for recovery and disable", "SIGILLR_WAITING_WINDOW", Kind::Duration, Value("48h"), false, "FEAT-033"),
    s("authorisation code lifetime", "SIGILLR_AUTH_CODE_LIFETIME", Kind::Duration, Value("60s"), false, "FEAT-019"),
    s("ID token lifetime", "SIGILLR_ID_TOKEN_LIFETIME", Kind::Duration, Value("5m"), false, "FEAT-019"),
    s("access token lifetime", "SIGILLR_ACCESS_TOKEN_LIFETIME", Kind::Duration, Value("10m"), false, "FEAT-019"),
    s("authorisation screen lifetime", "SIGILLR_AUTHORIZE_TXN_TTL", Kind::Duration, Value("10m"), false, "FEAT-019"),
    s("oldest DPoP proof accepted", "SIGILLR_DPOP_MAX_AGE", Kind::Duration, Value("60s"), false, "FEAT-019"),
    s("DPoP clock skew", "SIGILLR_DPOP_SKEW", Kind::Duration, Value("5s"), false, "FEAT-019"),
    s("client assertion lifetime, at most", "SIGILLR_CLIENT_ASSERTION_MAX_LIFETIME", Kind::Duration, Value("5m"), false, "FEAT-019"),
    s("pushed request lifetime", "SIGILLR_PAR_LIFETIME", Kind::Duration, Value("60s"), false, "FTR-009"),
    s("every client must push its requests", "SIGILLR_REQUIRE_PAR", Kind::Text, Value("false"), false, "FTR-009"),
    s("longest token introspected or revoked (bytes)", "SIGILLR_INTROSPECTION_MAX_TOKEN_BYTES", Kind::Count, Value("8192"), false, "FEAT-029"),
    s("revocation and introspection requests per client per second", "SIGILLR_OIDC_CLIENT_RPS", Kind::Count, Value("50"), false, "FEAT-029"),
    s("refresh idle limit", "SIGILLR_REFRESH_IDLE", Kind::Duration, Value("7d"), false, "FEAT-020"),
    s("refresh absolute limit", "SIGILLR_REFRESH_ABSOLUTE", Kind::Duration, Value("30d"), false, "FEAT-020"),
    s("cached OCSP/CRL answer reuse, at most", "SIGILLR_REVOCATION_CACHE_MAX", Kind::Duration, Value("1h"), false, "FEAT-017"),
    s("OCSP/CRL clock skew allowed", "SIGILLR_REVOCATION_SKEW", Kind::Duration, Value("5m"), false, "FEAT-017"),
    s("OCSP/CRL request timeout", "SIGILLR_REVOCATION_FETCH_TIMEOUT", Kind::Duration, Value("3s"), false, "FEAT-017"),
    s("revocation check timeout", "SIGILLR_REVOCATION_TOTAL_TIMEOUT", Kind::Duration, Value("6s"), false, "FEAT-017"),
    s("CA revocation sweep interval", "SIGILLR_REVOCATION_SWEEP_INTERVAL", Kind::Duration, Value("1h"), false, "FEAT-017"),
    s("CRL cache size", "SIGILLR_REVOCATION_CRL_CACHE_BYTES", Kind::Text, Value("64MiB"), false, "FEAT-017"),
    s("revocation fetches to private addresses", "SIGILLR_REVOCATION_ALLOW_PRIVATE_ADDRESSES", Kind::Text, Value("false"), false, "FEAT-017"),
    s("accepted certificate issuers", "SIGILLR_ACCEPTED_ISSUERS", Kind::Path, Unset, false, "FEAT-016, FEAT-017"),
    s("accept public certificate authorities", "SIGILLR_PUBLIC_ROOTS", Kind::Text, Value("true"), false, "FTR-012"),
    s("public root bundle, replacing the built-in one", "SIGILLR_PUBLIC_ROOTS_FILE", Kind::Path, Unset, false, "FTR-012"),
    s("OIDC operator clients file", "SIGILLR_CLIENTS_FILE", Kind::Path, Unset, false, "FEAT-018"),
    s("client registration initial token hashes", "SIGILLR_DCR_INITIAL_TOKEN_HASHES", Kind::Text, Unset, true, "FEAT-018"),
    s("sealer", "SIGILLR_SEALER", Kind::Text, Value("local"), false, "FEAT-018"),
    s("sealing key", "SIGILLR_SEAL_KEY", Kind::Text, Required, true, "FEAT-018"), // required while the only sealer is `local`
    s("OIDC signing key lifetime", "SIGILLR_OIDC_KEY_LIFETIME", Kind::Duration, Value("90d"), false, "FEAT-018"),
    s("OIDC signing key pre-publication", "SIGILLR_OIDC_KEY_PREPUBLISH", Kind::Duration, Value("7d"), false, "FEAT-018"),
    s("OIDC signing key overlap", "SIGILLR_OIDC_KEY_OVERLAP", Kind::Duration, Value("14d"), false, "FEAT-018"),
    s("OIDC RSA key size", "SIGILLR_OIDC_RSA_BITS", Kind::Count, Value("2048"), false, "FEAT-018"),
    s("Sigstore trust roots", "SIGILLR_SIGSTORE_ROOTS", Kind::Path, Unset, false, "FEAT-043"),
    s("largest Sigstore certificate (bytes)", "SIGILLR_SIGSTORE_MAX_CERT_BYTES", Kind::Count, Value("16384"), false, "FEAT-043"),
    s("longest Sigstore chain", "SIGILLR_SIGSTORE_MAX_CHAIN_DEPTH", Kind::Count, Value("4"), false, "FEAT-043"),
    s("TOTP key service address", "SIGILLR_TRANSIT_ADDR", Kind::Url, Unset, false, "FEAT-032"),
    s("TOTP key service mount", "SIGILLR_TRANSIT_MOUNT", Kind::Text, Value("transit"), false, "FEAT-032"),
    s("TOTP key name", "SIGILLR_TRANSIT_TOTP_KEY", Kind::Text, Value("sigillr-totp"), false, "FEAT-032"),
    s("TOTP key service token file", "SIGILLR_TRANSIT_TOKEN_FILE", Kind::SecretFile, Unset, false, "FEAT-032"),
    s("TOTP key service CA certificates", "SIGILLR_TRANSIT_CA_FILE", Kind::Path, Unset, false, "FEAT-032"),
    s("TOTP key service timeout", "SIGILLR_TRANSIT_TIMEOUT", Kind::Duration, Value("2s"), false, "FEAT-032"),
    s("second-factor failures before lockout", "SIGILLR_2FA_MAX_FAILURES", Kind::Count, Value("5"), false, "FEAT-032"),
    s("second-factor failure window", "SIGILLR_2FA_WINDOW", Kind::Duration, Value("15m"), false, "FEAT-032"),
    s("second-factor lockout", "SIGILLR_2FA_LOCKOUT", Kind::Duration, Value("15m"), false, "FEAT-032"),
    s("two-factor set-up lifetime", "SIGILLR_2FA_ENROL_TTL", Kind::Duration, Value("10m"), false, "FEAT-032"),
    s("name shown by authenticator apps", "SIGILLR_TOTP_ISSUER", Kind::Text, Value("Sigillr"), false, "FEAT-032"),
    s("recovery-code hash memory (KiB)", "SIGILLR_ARGON2_M_KIB", Kind::Count, Value("19456"), false, "FEAT-032"),
    s("recovery-code hash passes", "SIGILLR_ARGON2_T", Kind::Count, Value("2"), false, "FEAT-032"),
    s("recovery-code hash lanes", "SIGILLR_ARGON2_P", Kind::Count, Value("1"), false, "FEAT-032"),
    s("concurrent slow hashes", "SIGILLR_SLOW_HASH_CONCURRENCY", Kind::Count, Value("2"), false, "FEAT-032"),
    s("pending second-factor renewal lifetime (seconds)", "SIGILLR_2FA_RENEW_PENDING_TTL_SECS", Kind::Count, Value("600"), false, "FEAT-034"),
    s("second-factor renewals per hour", "SIGILLR_2FA_RENEW_PER_HOUR", Kind::Count, Value("3"), false, "FEAT-034"),
    s("recovery finaliser interval", "SIGILLR_RECOVERY_FINALISER_INTERVAL", Kind::Duration, Value("60s"), false, "FEAT-033"),
    s("recovery failures a day before lockout", "SIGILLR_RECOVERY_MAX_FAILURES_PER_DAY", Kind::Count, Value("20"), false, "FEAT-033"),
    s("disable finaliser interval", "SIGILLR_DISABLE_FINALISER_INTERVAL", Kind::Duration, Value("60s"), false, "FEAT-036"),
    s("wait for logout notices before a disable's purge", "SIGILLR_DISABLE_LOGOUT_WAIT", Kind::Duration, Value("60s"), false, "FEAT-036"),
    s("wait after a cancelled disable before another", "SIGILLR_DISABLE_COOLDOWN", Kind::Duration, Value("24h"), false, "FEAT-036"),
    s("audit object store endpoint", "SIGILLR_AUDIT_S3_ENDPOINT", Kind::Url, Unset, false, "FTR-001"),
    s("audit bucket", "SIGILLR_AUDIT_S3_BUCKET", Kind::Text, Unset, false, "FTR-001"),
    s("audit object store region", "SIGILLR_AUDIT_S3_REGION", Kind::Text, Value("us-east-1"), false, "FTR-001"),
    s("audit writer key id", "SIGILLR_AUDIT_S3_ACCESS_KEY_ID", Kind::Text, Unset, false, "FTR-001"),
    s("audit writer secret key", "SIGILLR_AUDIT_S3_SECRET_ACCESS_KEY", Kind::Text, Unset, true, "FTR-001"),
    s("audit retention", "SIGILLR_AUDIT_RETENTION", Kind::Duration, Value("2557d"), false, "FTR-001"),
    s("audit spool directory", "SIGILLR_AUDIT_SPOOL_DIR", Kind::Path, Unset, false, "FTR-001"),
    s("audit spool limit", "SIGILLR_AUDIT_SPOOL_MAX", Kind::Text, Value("1GiB"), false, "FTR-001"),
    s("audit batch size", "SIGILLR_AUDIT_BATCH_MAX_BYTES", Kind::Text, Value("1MiB"), false, "FTR-001"),
    s("audit batch age", "SIGILLR_AUDIT_BATCH_MAX_AGE", Kind::Duration, Value("5s"), false, "FTR-001"),
    s("logout delivery timeout (seconds)", "SIGILLR_LOGOUT_TIMEOUT_SECS", Kind::Count, Value("5"), false, "FEAT-028"),
    s("logout token lifetime (seconds)", "SIGILLR_LOGOUT_TOKEN_TTL_SECS", Kind::Count, Value("120"), false, "FEAT-028"),
    s("logout retry waits (seconds)", "SIGILLR_LOGOUT_BACKOFF_SECS", Kind::Text, Value("10,60,300,1800,7200"), false, "FEAT-028"),
    s("logout deliveries in flight", "SIGILLR_LOGOUT_MAX_IN_FLIGHT", Kind::Count, Value("8"), false, "FEAT-028"),
    s("logout deliveries to private addresses", "SIGILLR_LOGOUT_ALLOW_PRIVATE_TARGETS", Kind::Text, Value("false"), false, "FEAT-028"),
    s("sign-ups per client", "SIGILLR_LIMIT_SIGNUP", Kind::Text, Value("5/3600"), false, "FEAT-048"),
    s("sign-ups per IPv6 /48", "SIGILLR_LIMIT_SIGNUP_WIDE", Kind::Text, Value("50/3600"), false, "FTR-033"),
    s("impersonation reports per client", "SIGILLR_LIMIT_REPORT", Kind::Text, Value("10/86400"), false, "FEAT-048"),
    s("appeals per client", "SIGILLR_LIMIT_APPEAL", Kind::Text, Value("3/86400"), false, "FEAT-048"),
    s("directory requests per client", "SIGILLR_LIMIT_DIRECTORY", Kind::Text, Value("120/60"), false, "FEAT-048"),
    s("IPv4 client prefix (bits)", "SIGILLR_LIMIT_V4_PREFIX", Kind::Count, Value("32"), false, "FEAT-048"),
    s("IPv6 client prefix (bits)", "SIGILLR_LIMIT_V6_PREFIX", Kind::Count, Value("64"), false, "FEAT-048"),
    s("rate-limit table size", "SIGILLR_LIMIT_MAX_ENTRIES", Kind::Count, Value("100000"), false, "FEAT-048"),
    s("decided reports kept (days)", "SIGILLR_REPORT_RETENTION_DAYS", Kind::Count, Value("90"), false, "FEAT-048"),
    s("decided appeals kept (days)", "SIGILLR_APPEAL_RETENTION_DAYS", Kind::Count, Value("30"), false, "FEAT-048"),
    s("unused name allowances kept (days)", "SIGILLR_ALLOWANCE_DAYS", Kind::Count, Value("30"), false, "FEAT-048"),
    s("organisation invitation lifetime (days)", "SIGILLR_ORG_INVITE_TTL_DAYS", Kind::Count, Value("14"), false, "FEAT-046"),
    s("members per organisation", "SIGILLR_ORG_MAX_MEMBERS", Kind::Count, Value("1000"), false, "FEAT-046"),
    s("organisation invitations per organisation a day", "SIGILLR_ORG_INVITES_PER_ORG_PER_DAY", Kind::Count, Value("50"), false, "FEAT-046"),
    s("organisation code lifetime (days)", "SIGILLR_ORG_CODE_TTL_DAYS", Kind::Count, Value("14"), false, "FEAT-046"),
    s("organisation codes per identity in 30 days", "SIGILLR_ORG_CODES_PER_IDENTITY", Kind::Count, Value("5"), false, "FEAT-046"),
    s("days members see that an organisation ended or removed them (0 off)", "SIGILLR_ORG_END_NOTICE_DAYS", Kind::Count, Value("30"), false, "FTR-034"),
    s("batch removals per organisation a day", "SIGILLR_ORG_BATCH_PER_ORG_PER_DAY", Kind::Count, Value("20"), false, "FTR-034"),
    s("directory page length", "SIGILLR_DIRECTORY_PAGE_SIZE", Kind::Count, Value("50"), false, "FEAT-047"),
    s("longest directory page", "SIGILLR_DIRECTORY_MAX_PAGE_SIZE", Kind::Count, Value("100"), false, "FEAT-047"),
    s("directory probation", "SIGILLR_DIRECTORY_PROBATION", Kind::Duration, Value("7d"), false, "FTR-031"),
    s("directory facet scan limit", "SIGILLR_DIRECTORY_FACET_SCAN_MAX", Kind::Count, Value("50000"), false, "FTR-035"),
    s("key binding life", "SIGILLR_BINDING_LIFE", Kind::Duration, Value("395d"), false, "FTR-022"),
    s("confirmation window before a binding ends", "SIGILLR_BINDING_CONFIRM_WINDOW", Kind::Duration, Value("60d"), false, "FTR-022"),
    s("time with no valid key before parking", "SIGILLR_PARK_AFTER", Kind::Duration, Value("365d"), false, "FTR-022"),
    s("park job interval", "SIGILLR_PARK_EVERY", Kind::Duration, Value("1h"), false, "FTR-022"),
    s("identities parked per run", "SIGILLR_PARK_BATCH", Kind::Count, Value("100"), false, "FTR-022"),
    s("wait before a login publishes a registration", "SIGILLR_PROVISIONAL_CONFIRM_AFTER", Kind::Duration, Value("24h"), false, "FTR-022"),
    s("provisional registration lifetime", "SIGILLR_PROVISIONAL_LIFETIME", Kind::Duration, Value("7d"), false, "FTR-022"),
    s("provisional registrations held at once", "SIGILLR_PROVISIONAL_MAX", Kind::Count, Value("50000"), false, "FTR-022"),
    s("reserved names before provisional identities stop", "SIGILLR_RESERVED_NAMES_MAX", Kind::Count, Value("1000000"), false, "FTR-022"),
    s("domain proof re-check interval", "SIGILLR_DOMAIN_PROOF_RECHECK", Kind::Duration, Value("24h"), false, "FTR-030"),
    s("domain proof grace window", "SIGILLR_DOMAIN_PROOF_GRACE", Kind::Duration, Value("7d"), false, "FTR-030"),
    s("domain proof life", "SIGILLR_DOMAIN_PROOF_LIFE", Kind::Duration, Value("90d"), false, "FTR-030"),
    s("domain proof checks to private addresses", "SIGILLR_DOMAIN_PROOF_ALLOW_PRIVATE_ADDRESSES", Kind::Text, Value("false"), false, "FTR-030"),
    s("operator name", "SIGILLR_OPERATOR_NAME", Kind::Text, Unset, false, "FTR-037"),
    s("operator website", "SIGILLR_OPERATOR_URL", Kind::Url, Unset, false, "FTR-037"),
    s("operator privacy page", "SIGILLR_OPERATOR_PRIVACY_URL", Kind::Url, Unset, false, "FTR-037"),
    s("operator terms page", "SIGILLR_OPERATOR_TERMS_URL", Kind::Url, Unset, false, "FTR-037"),
    s("operator security contact", "SIGILLR_OPERATOR_SECURITY_CONTACT", Kind::Text, Unset, false, "FTR-037"),
    s("operator abuse contact", "SIGILLR_OPERATOR_ABUSE_CONTACT", Kind::Text, Unset, false, "FTR-037"),
    s("security.txt validity", "SIGILLR_SECURITY_TXT_VALIDITY", Kind::Duration, Value("90d"), false, "FTR-037"),
];

/// The settings that may only be shortened from their default (security lifetimes, pending Q-28).
pub const SHORTEN_ONLY: &[&str] = &[
    "SIGILLR_AUTH_CODE_LIFETIME",
    "SIGILLR_ID_TOKEN_LIFETIME",
    "SIGILLR_ACCESS_TOKEN_LIFETIME",
    "SIGILLR_REFRESH_IDLE",
    "SIGILLR_REFRESH_ABSOLUTE",
    "SIGILLR_REVOCATION_CACHE_MAX",
    "SIGILLR_PAR_LIFETIME",
];

/// The settings that may only be lengthened from their default (the audit retention, B-078).
pub const LENGTHEN_ONLY: &[&str] = &["SIGILLR_AUDIT_RETENTION"];

/// The setting whose variable is `env`.
pub fn setting(env: &str) -> Option<&'static Setting> {
    SETTINGS.iter().find(|s| s.env == env)
}

#[cfg(test)]
mod tests {
    use super::SETTINGS;

    /// Whether `name` has the shape of a variable Kubernetes injects for a Service (`N_SERVICE_HOST`,
    /// `N_SERVICE_PORT[_<PORTNAME>]`, `N_PORT`, `N_PORT_<n>_<PROTO>[_PROTO|_PORT|_ADDR]`) for some
    /// Service name `N`.
    fn has_service_link_shape(name: &str) -> bool {
        if name.ends_with("_SERVICE_HOST")
            || name.ends_with("_PORT")
            || name.contains("_SERVICE_PORT")
        {
            return true;
        }
        name.match_indices("_PORT_").any(|(at, m)| {
            let rest = &name[at + m.len()..];
            let digits = rest.chars().take_while(char::is_ascii_digit).count();
            digits > 0
                && ["_TCP", "_UDP", "_SCTP"]
                    .iter()
                    .any(|p| rest[digits..].starts_with(p))
        })
    }

    /// DEF-027 R-1 supporting. No setting name, nor a secret's `_FILE` form, has the shape of a
    /// Kubernetes service variable, so an injected one can never be read as a setting.
    #[test]
    fn no_setting_has_a_service_link_shape() {
        for probe in [
            "SIGILLR_PORT",
            "SIGILLR_SERVICE_HOST",
            "SIGILLR_SERVICE_PORT",
            "SIGILLR_SERVICE_PORT_HTTPS",
            "SIGILLR_PORT_443_TCP",
            "SIGILLR_PORT_443_TCP_ADDR",
            "SIGILLR_PORT_53_UDP_PROTO",
            "SIGILLR_PORT_9_SCTP_PORT",
        ] {
            assert!(has_service_link_shape(probe), "{probe} not recognised");
        }
        for s in SETTINGS {
            let mut names = vec![s.env.to_string()];
            if s.secret {
                names.push(format!("{}_FILE", s.env));
            }
            for name in names {
                assert!(
                    !has_service_link_shape(&name),
                    "{name} has the shape of a Kubernetes service variable"
                );
            }
        }
    }
}
