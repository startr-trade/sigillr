//! Configuration from the environment (FEAT-022): every setting is `SIGILLR_<NAME>`, a secret
//! may instead be given as `SIGILLR_<NAME>_FILE`, and every default is the one in
//! `docs/guide/configuration.md` (R-1). Read once at start; immutable afterwards.

pub mod parse;
pub mod settings;

use std::collections::BTreeMap;
use std::fmt;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use secrecy::SecretString;
use sigillr_index::IndexConfig;
use sigillr_private::PrivateConfig;
use sigillr_store::RegistryConfig;
use url::Url;

pub use settings::{
    Default, Kind, LENGTHEN_ONLY, LOG_FORMAT_DEFAULT, SETTINGS, SHORTEN_ONLY, Setting, Status,
    setting,
};

/// The prefix every variable carries.
pub const PREFIX: &str = "SIGILLR_";

/// Where a setting's effective value came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    /// Its documented default (or unset).
    Default,
    /// The variable itself.
    Env,
    /// The `<env>_FILE` variable's file.
    File,
}

/// The security and protocol lifetimes (ADR-0003, RFC 9700; the waiting window of 2026-11-19).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lifetimes {
    /// Authorisation code (`SIGILLR_AUTH_CODE_LIFETIME`, 60 s).
    pub auth_code: Duration,
    /// ID token (`SIGILLR_ID_TOKEN_LIFETIME`, 5 min).
    pub id_token: Duration,
    /// Access token (`SIGILLR_ACCESS_TOKEN_LIFETIME`, 10 min).
    pub access_token: Duration,
    /// Refresh token idle limit (`SIGILLR_REFRESH_IDLE`, 7 d).
    pub refresh_idle: Duration,
    /// Refresh token absolute limit (`SIGILLR_REFRESH_ABSOLUTE`, 30 d).
    pub refresh_absolute: Duration,
    /// Waiting window for recovery and disable (`SIGILLR_WAITING_WINDOW`, 48 h).
    pub waiting_window: Duration,
    /// Longest reuse of a cached OCSP/CRL answer (`SIGILLR_REVOCATION_CACHE_MAX`, 1 h).
    pub revocation_cache_max: Duration,
}

/// The log output format.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogFormat {
    /// One JSON object per line.
    Json,
    /// Human-readable text.
    Text,
}

/// Logging (`SIGILLR_LOG`, `SIGILLR_LOG_FORMAT`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogConfig {
    /// The `tracing` filter, default `info`.
    pub filter: String,
    /// The format; `None` picks JSON when stdout is not a terminal, else text.
    pub format: Option<LogFormat>,
}

/// A server certificate chain and its private key, both PEM files.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsFiles {
    /// The certificate chain, leaf first.
    pub cert_file: PathBuf,
    /// The private key.
    pub key_file: PathBuf,
}

/// The listener and the certificate login (FEAT-016).
#[derive(Debug, Clone)]
pub struct WebSettings {
    /// The certificate host's origin; `None` is single-host development mode.
    pub cert_origin: Option<Url>,
    /// The public host's server certificate.
    pub tls: TlsFiles,
    /// The certificate host's server certificate: `Some` when both files are given, which is
    /// required when `cert_origin` is set.
    pub cert_origin_tls: Option<TlsFiles>,
    /// `SIGILLR_TLS_NEXT_CERT_FILE`: the public host's next certificate, read for its pin only
    /// (FTR-006).
    pub tls_next: Option<PathBuf>,
    /// `SIGILLR_CERT_ORIGIN_TLS_NEXT_CERT_FILE`: the certificate host's next certificate, read for
    /// its pin only; valid only while `SIGILLR_CERT_ORIGIN` is set.
    pub cert_origin_tls_next: Option<PathBuf>,
    /// A PEM bundle of the accepted certificate issuers; `None` accepts self-signed only.
    pub accepted_issuers: Option<PathBuf>,
    /// Whether certificates from public CAs are accepted (`SIGILLR_PUBLIC_ROOTS`, true; FTR-012).
    pub public_roots: bool,
    /// A PEM bundle replacing the built-in public roots (`SIGILLR_PUBLIC_ROOTS_FILE`); `None` is
    /// the built-in bundle.
    pub public_roots_file: Option<PathBuf>,
    /// The form-token key (secret; its `Debug` prints nothing of it).
    pub csrf_key: sigillr_web::CsrfKey,
    /// How long a key ticket stays open.
    pub key_ticket_ttl: Duration,
    /// How long a signing-key challenge is accepted (`SIGILLR_KEY_CHALLENGE_TTL`, 10m; FEAT-041).
    pub key_challenge_ttl: Duration,
    /// Signing-key challenges per identity per hour (`SIGILLR_KEY_CHALLENGES_PER_HOUR`, 10).
    pub key_challenges_per_hour: u32,
    /// Keys one identity may hold (`SIGILLR_MAX_KEYS_PER_IDENTITY`, 20).
    pub max_keys_per_identity: u32,
    /// The smallest RSA signing key accepted, in bits (`SIGILLR_KEY_MIN_RSA_BITS`, 3072).
    pub key_min_rsa_bits: u32,
    /// The largest public key accepted, in bytes (`SIGILLR_KEY_MAX_BYTES`, 65536).
    pub key_max_bytes: u32,
    /// The largest signature accepted, in bytes (`SIGILLR_SIG_MAX_BYTES`, 8192).
    pub sig_max_bytes: u32,
    /// How long requests in flight get at shutdown.
    pub shutdown_grace: Duration,
}

/// Which sealer seals the provider's keys at rest (`SIGILLR_SEALER`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SealerChoice {
    /// AES-256-GCM under `SIGILLR_SEAL_KEY` (the only one so far; FEAT-032 adds `transit`).
    Local,
}

/// The OpenID Connect provider's settings (FEAT-018).
#[derive(Debug, Clone)]
pub struct OidcSettings {
    /// The operator clients file (`SIGILLR_CLIENTS_FILE`); `None`: no operator clients.
    pub clients_file: Option<PathBuf>,
    /// The SHA-256 hashes of the accepted initial access tokens
    /// (`SIGILLR_DCR_INITIAL_TOKEN_HASHES`); empty: every registration is refused.
    pub dcr_initial_token_hashes: Vec<[u8; 32]>,
    /// The sealer.
    pub sealer: SealerChoice,
    /// The local sealer's key, 32 bytes in base64 (`SIGILLR_SEAL_KEY`; secret).
    pub seal_key: Option<SecretString>,
    /// How long a signing key signs (`SIGILLR_OIDC_KEY_LIFETIME`).
    pub key_lifetime: Duration,
    /// How long before it signs a key is published (`SIGILLR_OIDC_KEY_PREPUBLISH`).
    pub key_prepublish: Duration,
    /// How long after it stops signing a key stays published (`SIGILLR_OIDC_KEY_OVERLAP`).
    pub key_overlap: Duration,
    /// The RSA modulus size (`SIGILLR_OIDC_RSA_BITS`).
    pub rsa_bits: u32,
    /// How long the consent screen's transaction is accepted (`SIGILLR_AUTHORIZE_TXN_TTL`).
    pub authorize_txn_ttl: Duration,
    /// The oldest DPoP proof accepted (`SIGILLR_DPOP_MAX_AGE`).
    pub dpop_max_age: Duration,
    /// How far ahead a DPoP proof's `iat` may be (`SIGILLR_DPOP_SKEW`).
    pub dpop_skew: Duration,
    /// The longest a client assertion may live (`SIGILLR_CLIENT_ASSERTION_MAX_LIFETIME`).
    pub client_assertion_max_lifetime: Duration,
    /// How long a pushed authorisation request is accepted (`SIGILLR_PAR_LIFETIME`, 60 s, at
    /// least 10 s; FTR-009).
    pub par_lifetime: Duration,
    /// Whether every client must push its authorisation requests (`SIGILLR_REQUIRE_PAR`,
    /// false; FTR-009).
    pub require_par: bool,
    /// The longest token the revocation and introspection endpoints parse
    /// (`SIGILLR_INTROSPECTION_MAX_TOKEN_BYTES`, 8192; FEAT-029).
    pub introspection_max_token_bytes: u32,
    /// Revocation and introspection requests each client may make a second, per replica
    /// (`SIGILLR_OIDC_CLIENT_RPS`, 50; FEAT-029).
    pub client_rps: u32,
}

/// Parses `SIGILLR_DCR_INITIAL_TOKEN_HASHES`: comma-separated SHA-256 hashes in hex.
fn token_hashes(text: &str) -> Result<Vec<[u8; 32]>, String> {
    text.split(',')
        .map(str::trim)
        .filter(|h| !h.is_empty())
        .map(|h| {
            let bytes = (0..h.len())
                .step_by(2)
                .map(|i| h.get(i..i + 2).and_then(|b| u8::from_str_radix(b, 16).ok()))
                .collect::<Option<Vec<u8>>>();
            bytes
                .and_then(|b| <[u8; 32]>::try_from(b).ok())
                .ok_or_else(|| "must be comma-separated SHA-256 hashes in hex".to_owned())
        })
        .collect()
}

/// The second factor's settings (FEAT-032).
#[derive(Debug, Clone)]
pub struct SecondFactorSettings {
    /// The Transit engine that seals TOTP secrets; `None`: two-factor is unavailable.
    pub transit: Option<sigillr_pki::TransitConfig>,
    /// Failures in one window before the lockout (`SIGILLR_2FA_MAX_FAILURES`).
    pub max_failures: u32,
    /// The failure window (`SIGILLR_2FA_WINDOW`).
    pub window: Duration,
    /// How long a lockout lasts (`SIGILLR_2FA_LOCKOUT`).
    pub lockout: Duration,
    /// How long a shown secret can be confirmed (`SIGILLR_2FA_ENROL_TTL`).
    pub enrol_ttl: Duration,
    /// The name authenticator apps show (`SIGILLR_TOTP_ISSUER`).
    pub issuer: String,
    /// The Argon2id memory cost in KiB (`SIGILLR_ARGON2_M_KIB`).
    pub argon2_m_kib: u32,
    /// The Argon2id passes (`SIGILLR_ARGON2_T`).
    pub argon2_t: u32,
    /// The Argon2id lanes (`SIGILLR_ARGON2_P`).
    pub argon2_p: u32,
    /// The limit on concurrent slow hashes (`SIGILLR_SLOW_HASH_CONCURRENCY`).
    pub slow_hash_concurrency: u32,
    /// How long renewed factors can be confirmed, in seconds
    /// (`SIGILLR_2FA_RENEW_PENDING_TTL_SECS`, 600; FEAT-034).
    pub renew_pending_ttl_secs: u32,
    /// Renewal starts per identity per hour (`SIGILLR_2FA_RENEW_PER_HOUR`, 3; FEAT-034).
    pub renew_per_hour: u32,
}

/// Recovery (FEAT-033); the waiting window is [`Lifetimes::waiting_window`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoverySettings {
    /// How often the finaliser runs (`SIGILLR_RECOVERY_FINALISER_INTERVAL`, 60 s).
    pub finaliser_interval: Duration,
    /// Failed recovery checks a day before the form locks for an identity
    /// (`SIGILLR_RECOVERY_MAX_FAILURES_PER_DAY`, 20).
    pub max_failures_per_day: u32,
}

/// Disable (FEAT-036); the waiting window is [`Lifetimes::waiting_window`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DisableSettings {
    /// How often the completion job runs (`SIGILLR_DISABLE_FINALISER_INTERVAL`, 60 s).
    pub finaliser_interval: Duration,
    /// How long a completion waits for the logout notices before the purge
    /// (`SIGILLR_DISABLE_LOGOUT_WAIT`, 60 s).
    pub logout_wait: Duration,
    /// How long after a cancelled disable another may start (`SIGILLR_DISABLE_COOLDOWN`, 24 h).
    pub cooldown: Duration,
}

/// The CA revocation checks (FEAT-017); the cache bound is [`Lifetimes::revocation_cache_max`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevocationSettings {
    /// Clock skew allowed on OCSP and CRL times (`SIGILLR_REVOCATION_SKEW`, 5 min).
    pub skew: Duration,
    /// One OCSP or CRL request (`SIGILLR_REVOCATION_FETCH_TIMEOUT`, 3 s).
    pub fetch_timeout: Duration,
    /// One whole check (`SIGILLR_REVOCATION_TOTAL_TIMEOUT`, 6 s).
    pub total_timeout: Duration,
    /// How often the sweep runs (`SIGILLR_REVOCATION_SWEEP_INTERVAL`, 1 h).
    pub sweep_interval: Duration,
    /// The parsed-CRL cache's size in bytes (`SIGILLR_REVOCATION_CRL_CACHE_BYTES`, 64 MiB).
    pub crl_cache_bytes: u64,
    /// Whether responder URLs may reach private addresses
    /// (`SIGILLR_REVOCATION_ALLOW_PRIVATE_ADDRESSES`, false).
    pub allow_private_addresses: bool,
}

/// The Sigstore resolver's settings (FEAT-043).
#[derive(Debug, Clone)]
pub struct SigstoreSettings {
    /// The Fulcio roots and intermediates (`SIGILLR_SIGSTORE_ROOTS`); `None`: the resolver
    /// answers 501.
    pub roots: Option<PathBuf>,
    /// The largest certificate accepted, in bytes (`SIGILLR_SIGSTORE_MAX_CERT_BYTES`).
    pub max_cert_bytes: usize,
    /// The most certificates above the leaf (`SIGILLR_SIGSTORE_MAX_CHAIN_DEPTH`).
    pub max_chain_depth: usize,
}

/// The whole configuration.
#[derive(Debug)]
pub struct Config {
    /// The public origin, also the OIDC issuer.
    pub public_origin: Url,
    /// The address the service listens on.
    pub listen: SocketAddr,
    /// Logging.
    pub log: LogConfig,
    /// The registry (sigillr-store).
    pub registry: RegistryConfig,
    /// The index (sigillr-index).
    pub index: IndexConfig,
    /// The private store (sigillr-private).
    pub private: PrivateConfig,
    /// The lifetimes.
    pub lifetimes: Lifetimes,
    /// The listener and the certificate login.
    pub web: WebSettings,
    /// How long a lookup answer may be cached (FEAT-021).
    pub lookup_cache_max_age: Duration,
    /// The OpenID Connect provider (FEAT-018).
    pub oidc: OidcSettings,
    /// The Sigstore resolver (FEAT-043).
    pub sigstore: SigstoreSettings,
    /// The second factor (FEAT-032).
    pub second_factor: SecondFactorSettings,
    /// The CA revocation checks (FEAT-017).
    pub revocation: RevocationSettings,
    /// Recovery (FEAT-033).
    pub recovery: RecoverySettings,
    /// Disable (FEAT-036).
    pub disable: DisableSettings,
    /// Back-channel logout delivery (FEAT-028).
    pub logout: sigillr_oidc::logout::LogoutConfig,
    /// The audit sink (FTR-001); `None` without `SIGILLR_AUDIT_S3_ENDPOINT`: events are only
    /// logged (development only).
    pub audit: Option<sigillr_audit::AuditConfig>,
    /// The rate limits (FEAT-048).
    pub limits: sigillr_api::ratelimit::RateLimitConfig,
    /// How long reports, appeals and allowances are kept (FEAT-048).
    pub moderation: sigillr_account::moderation::ModerationConfig,
    /// Organisation invitations and codes (FEAT-046).
    pub orgs: sigillr_account::orgs::OrgConfig,
    /// The directory's page sizes (FEAT-047).
    pub directory: sigillr_api::directory::DirectoryConfig,
    /// Binding life, parking and provisional registrations (FTR-022).
    pub lifecycle: sigillr_account::binding::LifecycleConfig,
    /// Organisations' domain proofs (FTR-030).
    pub domain_proof: sigillr_account::domain_proof::DomainProofConfig,
    /// The domain checker's address rule (FTR-030).
    pub domain_check: crate::domain_check::DomainCheckSettings,
    /// What the operator says about themselves (FTR-037), all unset by default.
    pub operator: sigillr_web::operator::OperatorInfo,
    /// `SIGILLR_*` variables that name no setting (likely typos); logged as warnings at start.
    pub unknown: Vec<String>,
    sources: Vec<(&'static Setting, Source)>,
    shown: BTreeMap<&'static str, String>,
}

/// Every problem found while loading, so an operator fixes them all in one pass.
#[derive(Debug, Default)]
pub struct ConfigError {
    /// Required settings that were not given.
    pub missing: Vec<&'static Setting>,
    /// Settings whose value was refused, with why (never the value of a secret).
    pub invalid: Vec<(&'static Setting, String)>,
    /// Settings required only while another setting has some value, with that condition
    /// (MNT-004: a database CA file while its TLS setting is verify-full).
    pub missing_while: Vec<(&'static Setting, String)>,
}

impl ConfigError {
    /// No problem was found.
    pub fn is_empty(&self) -> bool {
        self.missing.is_empty() && self.invalid.is_empty() && self.missing_while.is_empty()
    }
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut first = true;
        for s in &self.missing {
            if !first {
                writeln!(f)?;
            }
            first = false;
            write!(f, "missing required setting {} ({})", s.env, s.name)?;
        }
        for (s, why) in &self.invalid {
            if !first {
                writeln!(f)?;
            }
            first = false;
            write!(f, "invalid setting {} ({}): {}", s.env, s.name, why)?;
        }
        for (s, why) in &self.missing_while {
            if !first {
                writeln!(f)?;
            }
            first = false;
            write!(f, "missing setting {} ({})", s.env, why)?;
        }
        Ok(())
    }
}

impl std::error::Error for ConfigError {}

/// The raw text of each setting, after `_FILE` resolution.
struct Raw {
    values: BTreeMap<&'static str, (String, Source)>,
    err: ConfigError,
}

impl Raw {
    fn text(&self, env: &str) -> Option<&str> {
        self.values.get(env).map(|(v, _)| v.as_str())
    }

    /// The setting's text, or its default text; `None` if unset or required-and-missing.
    fn effective(&self, s: &'static Setting) -> Option<&str> {
        match self.text(s.env) {
            Some(v) => Some(v),
            None => match s.default {
                Default::Value(v) => Some(v),
                Default::Required | Default::Unset => None,
            },
        }
    }

    fn parse<T>(&mut self, env: &str, f: impl FnOnce(&str) -> Result<T, String>) -> Option<T> {
        let s = setting(env).expect("a setting in SETTINGS");
        let text = self.effective(s)?;
        match f(text) {
            Ok(v) => Some(v),
            Err(why) => {
                self.err.invalid.push((s, why));
                None
            }
        }
    }

    fn duration(&mut self, env: &str) -> Option<Duration> {
        let s = setting(env).expect("a setting in SETTINGS");
        let d = self.parse(env, parse::duration)?;
        if SHORTEN_ONLY.contains(&env)
            && let Default::Value(dflt) = s.default
        {
            let max = parse::duration(dflt).expect("SETTINGS defaults parse");
            if d > max {
                self.err
                    .invalid
                    .push((s, format!("may only be shortened, at most {dflt}")));
                return None;
            }
        }
        Some(d)
    }
}

fn limits(raw: &mut Raw) -> Option<sigillr_api::ratelimit::RateLimitConfig> {
    use sigillr_api::ratelimit::{Class, RateLimitConfig, parse_limit};
    let limit =
        |raw: &mut Raw, env: &str| raw.parse(env, |t| parse_limit(t).map_err(|e| e.to_string()));
    let signup = limit(raw, "SIGILLR_LIMIT_SIGNUP");
    let signup_wide = limit(raw, "SIGILLR_LIMIT_SIGNUP_WIDE");
    let report = limit(raw, "SIGILLR_LIMIT_REPORT");
    let appeal = limit(raw, "SIGILLR_LIMIT_APPEAL");
    let directory = limit(raw, "SIGILLR_LIMIT_DIRECTORY");
    let prefix = |raw: &mut Raw, env: &str, max: u32| {
        raw.parse(env, |t| {
            let n = parse::count(t)?;
            if n > max {
                return Err(format!("must be at most {max}"));
            }
            u8::try_from(n).map_err(|_| format!("must be at most {max}"))
        })
    };
    let v4 = prefix(raw, "SIGILLR_LIMIT_V4_PREFIX", 32);
    let v6 = prefix(raw, "SIGILLR_LIMIT_V6_PREFIX", 128);
    let max_entries = raw.parse("SIGILLR_LIMIT_MAX_ENTRIES", parse::count);
    // Organisation invitations, per organisation a day (FEAT-046); `count` refuses 0.
    let invites = raw.parse("SIGILLR_ORG_INVITES_PER_ORG_PER_DAY", parse::count);
    // Batch removal previews and confirmations, per organisation a day (FTR-034).
    let batches = raw.parse("SIGILLR_ORG_BATCH_PER_ORG_PER_DAY", parse::count);
    Some(RateLimitConfig {
        limits: [
            (Class::Signup, signup?),
            (Class::SignupWide, signup_wide?),
            (Class::Report, report?),
            (Class::Appeal, appeal?),
            (Class::Directory, directory?),
            (
                Class::Invite,
                sigillr_api::ratelimit::Limit {
                    max: invites?,
                    window: Duration::from_secs(86_400),
                },
            ),
            (
                Class::OrgBatch,
                sigillr_api::ratelimit::Limit {
                    max: batches?,
                    window: Duration::from_secs(86_400),
                },
            ),
        ]
        .into_iter()
        .collect(),
        v4_prefix: v4?,
        v6_prefix: v6?,
        max_entries: usize::try_from(max_entries?).unwrap_or(usize::MAX),
    })
}

/// `n`, or why it is over the record cap `cap` of `what` (FTR-032).
fn at_most_the_cap(n: u32, cap: usize, what: &str) -> Result<u32, String> {
    if usize::try_from(n).is_ok_and(|n| n <= cap) {
        Ok(n)
    } else {
        Err(format!(
            "must be at most {cap}, the record cap on {what} per identity"
        ))
    }
}

/// The organisation settings (FEAT-046); the invitations a day go to the limiter instead.
fn orgs(raw: &mut Raw) -> Option<sigillr_account::orgs::OrgConfig> {
    let days = |n: u32| time::Duration::days(i64::from(n));
    let invite_ttl = raw.parse("SIGILLR_ORG_INVITE_TTL_DAYS", parse::count);
    // FTR-032: an organisation's members are held to the record cap.
    let max_members = raw.parse("SIGILLR_ORG_MAX_MEMBERS", |t| {
        at_most_the_cap(
            parse::count(t)?,
            sigillr_model::caps::MEMBERS_MAX,
            "members",
        )
    });
    let code_ttl = raw.parse("SIGILLR_ORG_CODE_TTL_DAYS", parse::count);
    let codes = raw.parse("SIGILLR_ORG_CODES_PER_IDENTITY", parse::count);
    // FTR-034: 0 turns the organisation notices off.
    let notice = raw.parse("SIGILLR_ORG_END_NOTICE_DAYS", parse::count_or_zero);
    Some(sigillr_account::orgs::OrgConfig {
        invite_ttl: days(invite_ttl?),
        max_members: usize::try_from(max_members?).unwrap_or(usize::MAX),
        code_ttl: days(code_ttl?),
        codes_per_window: codes?,
        end_notice_days: u32::try_from(notice?).unwrap_or(u32::MAX),
    })
}

/// Binding life, parking and provisional registrations (FTR-022). The confirm-after wait may be
/// 0 (the test harness and the quickstart), and so may the reserved-names limit.
fn lifecycle(raw: &mut Raw) -> Option<sigillr_account::binding::LifecycleConfig> {
    let dur = |d: Duration| time::Duration::try_from(d).unwrap_or(time::Duration::MAX);
    let life = raw.duration("SIGILLR_BINDING_LIFE");
    let window = raw.duration("SIGILLR_BINDING_CONFIRM_WINDOW");
    let park_after = raw.duration("SIGILLR_PARK_AFTER");
    let park_every = raw.duration("SIGILLR_PARK_EVERY");
    let park_batch = raw.parse("SIGILLR_PARK_BATCH", parse::count);
    let confirm_after = raw.parse("SIGILLR_PROVISIONAL_CONFIRM_AFTER", parse::duration_or_zero);
    let lifetime = raw.duration("SIGILLR_PROVISIONAL_LIFETIME");
    let max = raw.parse("SIGILLR_PROVISIONAL_MAX", parse::count);
    let reserved = raw.parse("SIGILLR_RESERVED_NAMES_MAX", parse::count_or_zero);
    Some(sigillr_account::binding::LifecycleConfig {
        binding_life: dur(life?),
        confirm_window: dur(window?),
        park_after: dur(park_after?),
        park_every: park_every?,
        park_batch: park_batch?,
        provisional_confirm_after: dur(confirm_after?),
        provisional_lifetime: dur(lifetime?),
        provisional_max: max?,
        reserved_names_max: reserved?,
    })
}

/// Organisations' domain proofs (FTR-030): three durations, none of them 0, and a life longer
/// than the grace window plus the re-check interval; the rest are the module's constants.
fn domain_proof(
    raw: &mut Raw,
) -> Option<(
    sigillr_account::domain_proof::DomainProofConfig,
    crate::domain_check::DomainCheckSettings,
)> {
    let dur = |d: Duration| time::Duration::try_from(d).unwrap_or(time::Duration::MAX);
    let recheck = raw.duration("SIGILLR_DOMAIN_PROOF_RECHECK");
    let grace = raw.duration("SIGILLR_DOMAIN_PROOF_GRACE");
    let life = raw.duration("SIGILLR_DOMAIN_PROOF_LIFE");
    let private = raw.parse(
        "SIGILLR_DOMAIN_PROOF_ALLOW_PRIVATE_ADDRESSES",
        parse::boolean,
    );
    let (recheck, grace, life, private) = (recheck?, grace?, life?, private?);
    if life <= grace.saturating_add(recheck) {
        let s = setting("SIGILLR_DOMAIN_PROOF_LIFE").expect("in SETTINGS");
        raw.err.invalid.push((
            s,
            "must be longer than SIGILLR_DOMAIN_PROOF_GRACE plus SIGILLR_DOMAIN_PROOF_RECHECK"
                .into(),
        ));
        return None;
    }
    Some((
        sigillr_account::domain_proof::DomainProofConfig {
            recheck: dur(recheck),
            grace: dur(grace),
            life: dur(life),
            ..sigillr_account::domain_proof::DomainProofConfig::default()
        },
        crate::domain_check::DomainCheckSettings {
            allow_private: private,
            ..crate::domain_check::DomainCheckSettings::default()
        },
    ))
}

/// The directory's page sizes (FEAT-047; `count` refuses 0) and probation (FTR-031; `0s` turns
/// it off).
fn directory(raw: &mut Raw) -> Option<sigillr_api::directory::DirectoryConfig> {
    let page_size = raw.parse("SIGILLR_DIRECTORY_PAGE_SIZE", parse::count);
    let max_page_size = raw.parse("SIGILLR_DIRECTORY_MAX_PAGE_SIZE", parse::count);
    let probation = raw.parse("SIGILLR_DIRECTORY_PROBATION", parse::duration_or_zero);
    let facet_scan_max = raw.parse("SIGILLR_DIRECTORY_FACET_SCAN_MAX", parse::count);
    Some(sigillr_api::directory::DirectoryConfig {
        page_size: page_size?,
        max_page_size: max_page_size?,
        probation: probation?,
        facet_scan_max: facet_scan_max?,
    })
}

/// The operator's name, pages and contacts (FTR-037). Each is unset unless given; a bad value is
/// refused naming its setting.
fn operator(raw: &mut Raw) -> Option<sigillr_web::operator::OperatorInfo> {
    use sigillr_web::operator::Contact;
    fn opt<T>(
        raw: &mut Raw,
        env: &str,
        f: impl FnOnce(&str) -> Result<T, String>,
    ) -> Option<Option<T>> {
        if raw.text(env).is_none() {
            return Some(None);
        }
        raw.parse(env, f).map(Some)
    }
    fn https(text: &str) -> Result<url::Url, String> {
        match parse::url(text) {
            Ok(u) if u.scheme() == "https" && u.host_str().is_some() => Ok(u),
            Ok(_) => Err("must be an https URL".into()),
            Err(e) => Err(e),
        }
    }
    fn contact(text: &str) -> Result<Contact, String> {
        Contact::parse(text).map_err(|e| e.to_string())
    }
    let name = opt(raw, "SIGILLR_OPERATOR_NAME", |t| {
        let t = t.trim();
        if t.is_empty() || t.chars().count() > 100 || t.chars().any(char::is_control) {
            Err("must be text of 1 to 100 characters".into())
        } else {
            Ok(t.to_owned())
        }
    });
    let url = opt(raw, "SIGILLR_OPERATOR_URL", https);
    let privacy_url = opt(raw, "SIGILLR_OPERATOR_PRIVACY_URL", https);
    let terms_url = opt(raw, "SIGILLR_OPERATOR_TERMS_URL", https);
    let security = opt(raw, "SIGILLR_OPERATOR_SECURITY_CONTACT", contact);
    let abuse = opt(raw, "SIGILLR_OPERATOR_ABUSE_CONTACT", contact);
    let validity = raw.parse("SIGILLR_SECURITY_TXT_VALIDITY", |t| {
        let d = parse::duration(t)?;
        if d < Duration::from_secs(86_400) || d > Duration::from_secs(365 * 86_400) {
            return Err("must be from 1d to 365d".into());
        }
        Ok(d)
    });
    Some(sigillr_web::operator::OperatorInfo {
        name: name?,
        url: url?,
        privacy_url: privacy_url?,
        terms_url: terms_url?,
        security: security?,
        abuse: abuse?,
        security_txt_validity: validity?,
    })
}

fn moderation(raw: &mut Raw) -> Option<sigillr_account::moderation::ModerationConfig> {
    let reports = raw.parse("SIGILLR_REPORT_RETENTION_DAYS", parse::count);
    let appeals = raw.parse("SIGILLR_APPEAL_RETENTION_DAYS", parse::count);
    let allowances = raw.parse("SIGILLR_ALLOWANCE_DAYS", parse::count);
    Some(sigillr_account::moderation::ModerationConfig {
        report_retention_days: reports?,
        appeal_retention_days: appeals?,
        allowance_days: allowances?,
    })
}

/// The second factor's settings: the Transit engine when `SIGILLR_TRANSIT_ADDR` is set (its
/// token file then required), the attempt limits and the Argon2id cost.
fn second_factor(raw: &mut Raw) -> Option<SecondFactorSettings> {
    let addr = match raw.text("SIGILLR_TRANSIT_ADDR") {
        None => Some(None),
        Some(_) => raw.parse("SIGILLR_TRANSIT_ADDR", |t| {
            let url = parse::url(t)?;
            if url.scheme() == "https" {
                Ok(Some(url))
            } else {
                Err("must be an https URL".into())
            }
        }),
    };
    let mount = raw.parse("SIGILLR_TRANSIT_MOUNT", |t| Ok(t.to_owned()));
    let key = raw.parse("SIGILLR_TRANSIT_TOTP_KEY", |t| Ok(t.to_owned()));
    let token_file = raw.text("SIGILLR_TRANSIT_TOKEN_FILE").map(PathBuf::from);
    let ca_file = raw.text("SIGILLR_TRANSIT_CA_FILE").map(PathBuf::from);
    let timeout = raw.duration("SIGILLR_TRANSIT_TIMEOUT");
    let max_failures = raw.parse("SIGILLR_2FA_MAX_FAILURES", parse::count);
    let window = raw.duration("SIGILLR_2FA_WINDOW");
    let lockout = raw.duration("SIGILLR_2FA_LOCKOUT");
    let enrol_ttl = raw.duration("SIGILLR_2FA_ENROL_TTL");
    let issuer = raw.parse("SIGILLR_TOTP_ISSUER", |t| Ok(t.to_owned()));
    let m_kib = raw.parse("SIGILLR_ARGON2_M_KIB", parse::count);
    let t = raw.parse("SIGILLR_ARGON2_T", parse::count);
    let p = raw.parse("SIGILLR_ARGON2_P", parse::count);
    let slow = raw.parse("SIGILLR_SLOW_HASH_CONCURRENCY", parse::count);
    let renew_ttl = raw.parse("SIGILLR_2FA_RENEW_PENDING_TTL_SECS", parse::count);
    let renew_per_hour = raw.parse("SIGILLR_2FA_RENEW_PER_HOUR", parse::count);
    // Argon2 needs at least 8 KiB of memory per lane.
    if let (Some(m), Some(p)) = (m_kib, p)
        && u64::from(m) < 8 * u64::from(p)
    {
        let s = setting("SIGILLR_ARGON2_M_KIB").expect("in SETTINGS");
        raw.err
            .invalid
            .push((s, "must be at least 8 × SIGILLR_ARGON2_P".into()));
        return None;
    }
    let transit = match addr? {
        None => None,
        Some(addr) => {
            let Some(token_file) = token_file else {
                raw.err
                    .missing
                    .push(setting("SIGILLR_TRANSIT_TOKEN_FILE").expect("in SETTINGS"));
                return None;
            };
            Some(sigillr_pki::TransitConfig {
                addr,
                mount: mount?,
                key: key?,
                token_file,
                ca_file,
                timeout: timeout?,
            })
        }
    };
    Some(SecondFactorSettings {
        transit,
        max_failures: max_failures?,
        window: window?,
        lockout: lockout?,
        enrol_ttl: enrol_ttl?,
        issuer: issuer?,
        argon2_m_kib: m_kib?,
        argon2_t: t?,
        argon2_p: p?,
        slow_hash_concurrency: slow?,
        renew_pending_ttl_secs: renew_ttl?,
        renew_per_hour: renew_per_hour?,
    })
}

/// The audit sink's settings when `SIGILLR_AUDIT_S3_ENDPOINT` is set: the bucket, the writer
/// credential and the spool directory are then required; the retention may only be lengthened.
fn audit(raw: &mut Raw) -> Option<Option<sigillr_audit::AuditConfig>> {
    let region = raw.parse("SIGILLR_AUDIT_S3_REGION", |t| Ok(t.to_owned()));
    let retention = raw.duration("SIGILLR_AUDIT_RETENTION");
    let spool_max = raw.parse("SIGILLR_AUDIT_SPOOL_MAX", parse::bytes);
    let batch_bytes = raw.parse("SIGILLR_AUDIT_BATCH_MAX_BYTES", parse::bytes);
    let batch_age = raw.duration("SIGILLR_AUDIT_BATCH_MAX_AGE");
    let retention = retention.and_then(|d| {
        let s = setting("SIGILLR_AUDIT_RETENTION").expect("in SETTINGS");
        let Default::Value(dflt) = s.default else {
            return Some(d);
        };
        let min = parse::duration(dflt).expect("SETTINGS defaults parse");
        if LENGTHEN_ONLY.contains(&s.env) && d < min {
            raw.err
                .invalid
                .push((s, format!("may only be lengthened, at least {dflt}")));
            return None;
        }
        Some(d)
    });
    if raw.text("SIGILLR_AUDIT_S3_ENDPOINT").is_none() {
        return Some(None);
    }
    let endpoint = raw.parse("SIGILLR_AUDIT_S3_ENDPOINT", |t| {
        let url = parse::url(t)?;
        match url.scheme() {
            "https" | "http" => Ok(url),
            _ => Err("must be an https URL".into()),
        }
    });
    let required = |raw: &mut Raw, env: &'static str| {
        let v = raw.text(env).map(str::to_owned);
        if v.is_none() {
            raw.err.missing.push(setting(env).expect("in SETTINGS"));
        }
        v
    };
    let bucket = required(raw, "SIGILLR_AUDIT_S3_BUCKET");
    let key_id = required(raw, "SIGILLR_AUDIT_S3_ACCESS_KEY_ID");
    let secret = required(raw, "SIGILLR_AUDIT_S3_SECRET_ACCESS_KEY");
    let spool_dir = required(raw, "SIGILLR_AUDIT_SPOOL_DIR");
    Some(Some(sigillr_audit::AuditConfig {
        endpoint: endpoint?,
        bucket: bucket?,
        region: region?,
        access_key_id: key_id?,
        secret_access_key: SecretString::from(secret?),
        retention: retention?,
        spool_dir: PathBuf::from(spool_dir?),
        spool_max_bytes: spool_max?,
        batch_max_bytes: batch_bytes?,
        batch_max_age: batch_age?,
    }))
}

/// One setting's text: the variable itself, or (for a secret) the file `<env>_FILE` names. An
/// empty value counts as unset; both set is refused. The error never holds the value.
fn read_setting(
    s: &Setting,
    get: impl Fn(&str) -> Option<String>,
) -> Result<Option<(String, Source)>, String> {
    let direct = get(s.env).filter(|v| !v.is_empty());
    let file_var = format!("{}_FILE", s.env);
    let file = if s.secret {
        get(&file_var).filter(|v| !v.is_empty())
    } else {
        None
    };
    match (direct, file) {
        (Some(_), Some(_)) => Err(format!("set either {} or {file_var}, not both", s.env)),
        (Some(v), None) => Ok(Some((v, Source::Env))),
        (None, Some(path)) => parse::secret_file(path.as_ref()).map(|v| Some((v, Source::File))),
        (None, None) => Ok(None),
    }
}

/// One of Sigillr's two databases, each with its own TLS and CA file settings (MNT-004).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Database {
    /// The index (`SIGILLR_INDEX_DATABASE_*`).
    Index,
    /// The private store (`SIGILLR_PRIVATE_DATABASE_*`).
    Private,
}

impl Database {
    /// Its TLS and CA file settings.
    fn settings(self) -> (&'static str, &'static str) {
        match self {
            Database::Index => (
                "SIGILLR_INDEX_DATABASE_TLS",
                "SIGILLR_INDEX_DATABASE_CA_FILE",
            ),
            Database::Private => (
                "SIGILLR_PRIVATE_DATABASE_TLS",
                "SIGILLR_PRIVATE_DATABASE_CA_FILE",
            ),
        }
    }
}

/// `db`'s TLS from its two settings: exactly `verify-full` (the default) or `off`; the CA file
/// required, and loaded, while it is verify-full, and refused while it is off.
fn database_tls(raw: &mut Raw, db: Database) -> Option<sigillr_pg::DbTls> {
    use sigillr_pg::{DbTls, DbTlsMode};
    let (tls_env, ca_env) = db.settings();
    let mode = raw.parse(tls_env, |t| {
        DbTls::parse_mode(t).map_err(|_| "must be verify-full or off".to_owned())
    })?;
    let ca = setting(ca_env).expect("a setting in SETTINGS");
    match (mode, raw.text(ca_env).is_some()) {
        (DbTlsMode::VerifyFull, false) => {
            raw.err.missing_while.push((
                ca,
                format!(
                    "required while {tls_env} is verify-full; give the CA file, or set {tls_env} \
                     to off for a connection without TLS"
                ),
            ));
            None
        }
        (DbTlsMode::VerifyFull, true) => raw.parse(ca_env, |t| {
            let ca_file = PathBuf::from(t);
            sigillr_pg::load_ca(&ca_file).map_err(|e| e.to_string())?;
            Ok(DbTls::VerifyFull { ca_file })
        }),
        (DbTlsMode::Off, true) => {
            raw.err
                .invalid
                .push((ca, format!("{ca_env} is set but {tls_env} is off")));
            None
        }
        (DbTlsMode::Off, false) => Some(DbTls::Off),
    }
}

/// Refuses, at load, a database URL that conflicts with its TLS setting (`sigillr_pg::check_url`);
/// the reason never holds the URL.
fn check_database_url(
    raw: &mut Raw,
    url_env: &'static str,
    url: Option<&SecretString>,
    tls: Option<&sigillr_pg::DbTls>,
) {
    let (Some(url), Some(tls)) = (url, tls) else {
        return;
    };
    if let Err(e) = sigillr_pg::check_url(url, tls_mode(tls)) {
        let s = setting(url_env).expect("a setting in SETTINGS");
        raw.err.invalid.push((s, e.to_string()));
    }
}

/// The mode of `tls`.
pub fn tls_mode(tls: &sigillr_pg::DbTls) -> sigillr_pg::DbTlsMode {
    match tls {
        sigillr_pg::DbTls::VerifyFull { .. } => sigillr_pg::DbTlsMode::VerifyFull,
        sigillr_pg::DbTls::Off => sigillr_pg::DbTlsMode::Off,
    }
}

/// Reads `db`'s TLS and CA file settings from the process environment with the same rules as
/// [`Config::from_env`]; the one-off commands (`migrate`, `index`) use it.
pub fn database_tls_from_env(db: Database) -> Result<sigillr_pg::DbTls, ConfigError> {
    let (tls_env, ca_env) = db.settings();
    let mut raw = Raw {
        values: BTreeMap::new(),
        err: ConfigError::default(),
    };
    for env in [tls_env, ca_env] {
        let s = setting(env).expect("a setting in SETTINGS");
        match read_setting(s, |k| std::env::var(k).ok()) {
            Ok(Some(v)) => {
                raw.values.insert(s.env, v);
            }
            Ok(None) => {}
            Err(why) => raw.err.invalid.push((s, why)),
        }
    }
    let tls = if raw.err.is_empty() {
        database_tls(&mut raw, db)
    } else {
        None
    };
    match tls {
        Some(tls) if raw.err.is_empty() => Ok(tls),
        _ => Err(raw.err),
    }
}

/// `db`'s URL and TLS from the process environment, as `serve` reads them, with the URL checked
/// against the TLS setting; for the one-off commands. `Err` is the message for an `EXIT_CONFIG`
/// refusal, never holding the URL.
pub fn database_from_env(db: Database) -> Result<(SecretString, sigillr_pg::DbTls), String> {
    let url_env = match db {
        Database::Index => "SIGILLR_INDEX_DATABASE_URL",
        Database::Private => "SIGILLR_PRIVATE_DATABASE_URL",
    };
    let url = SecretString::from(setting_from_env(url_env)?);
    let tls = database_tls_from_env(db).map_err(|e| e.to_string())?;
    sigillr_pg::check_url(&url, tls_mode(&tls))
        .map_err(|e| format!("invalid setting {url_env}: {e}"))?;
    Ok((url, tls))
}

/// Reads one setting from the process environment the way `serve` does ([`Config::from_env`]):
/// `<env>_FILE` is accepted for a secret, the plain variable still works, both set is refused.
/// The one-off commands (`migrate`, `index prepare`, `index status`) use it for their database
/// addresses. `Err` says what is wrong without the value.
pub fn setting_from_env(env: &str) -> Result<String, String> {
    let s = setting(env).ok_or_else(|| format!("{env} names no setting"))?;
    match read_setting(s, |k| std::env::var(k).ok()) {
        Ok(Some((v, _))) => Ok(v),
        Ok(None) if s.secret => Err(format!("{env} is not set (or set {env}_FILE)")),
        Ok(None) => Err(format!("{env} is not set")),
        Err(why) => Err(format!("{env}: {why}")),
    }
}

impl Config {
    /// Loads from the process environment (`std::env::vars_os`); variables that are not
    /// valid UTF-8 are reported as invalid if they are `SIGILLR_*` settings.
    pub fn from_env() -> Result<Config, ConfigError> {
        let mut vars = BTreeMap::new();
        let mut bad = Vec::new();
        for (k, v) in std::env::vars_os() {
            let Some(k) = k.to_str().map(str::to_owned) else {
                continue;
            };
            match v.into_string() {
                Ok(v) => {
                    vars.insert(k, v);
                }
                Err(_) => bad.push(k),
            }
        }
        let bad: Vec<&'static Setting> = bad
            .iter()
            .filter_map(|k| {
                let base = k.strip_suffix("_FILE").unwrap_or(k);
                setting(k).or_else(|| setting(base).filter(|s| s.secret))
            })
            .collect();
        let result = Config::from_map(&vars);
        if bad.is_empty() {
            return result;
        }
        let mut e = result.err().unwrap_or_default();
        e.missing.retain(|m| !bad.iter().any(|b| b.env == m.env));
        e.invalid
            .extend(bad.into_iter().map(|s| (s, "not valid UTF-8".to_owned())));
        Err(e)
    }

    /// Loads from `vars` with the same logic as [`Config::from_env`]; tests use it.
    pub fn from_map(vars: &BTreeMap<String, String>) -> Result<Config, ConfigError> {
        let mut raw = Raw {
            values: BTreeMap::new(),
            err: ConfigError::default(),
        };
        // 1. Read each setting, or its `_FILE` form if secret. An empty value counts as unset.
        for s in SETTINGS {
            match read_setting(s, |k| vars.get(k).cloned()) {
                Ok(Some(v)) => {
                    raw.values.insert(s.env, v);
                }
                Err(why) => raw.err.invalid.push((s, why)),
                Ok(None) => {
                    // 2. A missing required value; every problem is collected.
                    if s.default == Default::Required {
                        raw.err.missing.push(s);
                    }
                }
            }
        }
        // 3. Unknown `SIGILLR_*` variables: warnings, not errors.
        let unknown: Vec<String> = vars
            .keys()
            .filter(|k| k.starts_with(PREFIX))
            .filter(|k| {
                let base = k.strip_suffix("_FILE");
                setting(k).is_none() && base.and_then(setting).is_none_or(|s| !s.secret)
            })
            .cloned()
            .collect();

        let config = Config::build(&mut raw, unknown);
        // 4. Any problem refuses the whole configuration.
        if !raw.err.is_empty() {
            return Err(raw.err);
        }
        Ok(config.expect("every setting parsed when there are no problems"))
    }

    fn build(raw: &mut Raw, unknown: Vec<String>) -> Option<Config> {
        let public_origin = raw.parse("SIGILLR_PUBLIC_ORIGIN", parse::origin);
        let listen = raw.parse("SIGILLR_LISTEN", parse::socket_addr);
        let log_filter = raw.parse("SIGILLR_LOG", |t| Ok(t.to_owned()));
        let log_format = match raw.text("SIGILLR_LOG_FORMAT") {
            None => Some(None),
            Some(_) => raw.parse("SIGILLR_LOG_FORMAT", |t| match t {
                "json" => Ok(Some(LogFormat::Json)),
                "text" => Ok(Some(LogFormat::Text)),
                _ => Err("must be json or text".into()),
            }),
        };
        let registry_path = raw.parse("SIGILLR_REGISTRY_PATH", |t| Ok(PathBuf::from(t)));
        let signing_key = raw.parse("SIGILLR_REGISTRY_SIGNING_KEY_FILE", |t| {
            Ok(PathBuf::from(t))
        });
        let extra_signers = match raw.text("SIGILLR_REGISTRY_EXTRA_SIGNERS_FILE") {
            None => Some(None),
            Some(_) => raw.parse("SIGILLR_REGISTRY_EXTRA_SIGNERS_FILE", |t| {
                Ok(Some(PathBuf::from(t)))
            }),
        };
        let gc_every = raw.parse("SIGILLR_REGISTRY_GC_EVERY", parse::count);
        // zero is allowed: loose copies go at the next pass (the quickstart test uses it)
        let pack_grace = raw.parse("SIGILLR_REGISTRY_PACK_GRACE", parse::duration_or_zero);
        let index_url = raw.parse("SIGILLR_INDEX_DATABASE_URL", |t| {
            parse::postgres_url(t).map(|()| SecretString::from(t.to_owned()))
        });
        let index_max = raw.parse("SIGILLR_INDEX_MAX_CONNECTIONS", parse::count);
        let follow = raw.duration("SIGILLR_INDEX_FOLLOW_INTERVAL");
        let catchup = raw.duration("SIGILLR_INDEX_CATCHUP_TIMEOUT");
        let private_url = raw.parse("SIGILLR_PRIVATE_DATABASE_URL", |t| {
            parse::postgres_url(t).map(|()| SecretString::from(t.to_owned()))
        });
        let private_max = raw.parse("SIGILLR_PRIVATE_MAX_CONNECTIONS", parse::count);
        let index_tls = database_tls(raw, Database::Index);
        let private_tls = database_tls(raw, Database::Private);
        check_database_url(
            raw,
            "SIGILLR_INDEX_DATABASE_URL",
            index_url.as_ref(),
            index_tls.as_ref(),
        );
        check_database_url(
            raw,
            "SIGILLR_PRIVATE_DATABASE_URL",
            private_url.as_ref(),
            private_tls.as_ref(),
        );
        let keep_ended = raw.duration("SIGILLR_PRIVATE_KEEP_ENDED_GRANTS");
        let lookup = raw.duration("SIGILLR_LOOKUP_CACHE_MAX_AGE");
        let waiting = raw.duration("SIGILLR_WAITING_WINDOW");
        let finaliser = raw.duration("SIGILLR_RECOVERY_FINALISER_INTERVAL");
        let recovery_failures = raw.parse("SIGILLR_RECOVERY_MAX_FAILURES_PER_DAY", parse::count);
        let disable_interval = raw.duration("SIGILLR_DISABLE_FINALISER_INTERVAL");
        let disable_logout_wait = raw.duration("SIGILLR_DISABLE_LOGOUT_WAIT");
        let disable_cooldown = raw.duration("SIGILLR_DISABLE_COOLDOWN");
        let auth_code = raw.duration("SIGILLR_AUTH_CODE_LIFETIME");
        let id_token = raw.duration("SIGILLR_ID_TOKEN_LIFETIME");
        let access = raw.duration("SIGILLR_ACCESS_TOKEN_LIFETIME");
        let idle = raw.duration("SIGILLR_REFRESH_IDLE");
        let absolute = raw.duration("SIGILLR_REFRESH_ABSOLUTE");
        let revocation = raw.duration("SIGILLR_REVOCATION_CACHE_MAX");
        let cert_origin = match raw.text("SIGILLR_CERT_ORIGIN") {
            None => Some(None),
            Some(_) => raw.parse("SIGILLR_CERT_ORIGIN", |t| parse::origin(t).map(Some)),
        };
        let tls_cert = raw.parse("SIGILLR_TLS_CERT_FILE", |t| Ok(PathBuf::from(t)));
        let tls_key = raw.parse("SIGILLR_TLS_KEY_FILE", |t| Ok(PathBuf::from(t)));
        let cert_origin_cert = raw
            .text("SIGILLR_CERT_ORIGIN_TLS_CERT_FILE")
            .map(PathBuf::from);
        let cert_origin_key = raw
            .text("SIGILLR_CERT_ORIGIN_TLS_KEY_FILE")
            .map(PathBuf::from);
        // Required when the certificate origin is set.
        if raw.text("SIGILLR_CERT_ORIGIN").is_some() {
            for (env, given) in [
                (
                    "SIGILLR_CERT_ORIGIN_TLS_CERT_FILE",
                    cert_origin_cert.is_some(),
                ),
                (
                    "SIGILLR_CERT_ORIGIN_TLS_KEY_FILE",
                    cert_origin_key.is_some(),
                ),
            ] {
                if !given {
                    raw.err.missing.push(setting(env).expect("in SETTINGS"));
                }
            }
        }
        let tls_next = raw.text("SIGILLR_TLS_NEXT_CERT_FILE").map(PathBuf::from);
        let cert_origin_tls_next = raw
            .text("SIGILLR_CERT_ORIGIN_TLS_NEXT_CERT_FILE")
            .map(PathBuf::from);
        if cert_origin_tls_next.is_some() && raw.text("SIGILLR_CERT_ORIGIN").is_none() {
            raw.err.missing_while.push((
                setting("SIGILLR_CERT_ORIGIN").expect("in SETTINGS"),
                "required while SIGILLR_CERT_ORIGIN_TLS_NEXT_CERT_FILE is set; set the certificate \
                 host's origin, or unset the next certificate"
                    .into(),
            ));
        }
        let cert_origin_tls = match (cert_origin_cert, cert_origin_key) {
            (Some(cert_file), Some(key_file)) => Some(TlsFiles {
                cert_file,
                key_file,
            }),
            _ => None,
        };
        let accepted_issuers = raw.text("SIGILLR_ACCEPTED_ISSUERS").map(PathBuf::from);
        let public_roots = raw.parse("SIGILLR_PUBLIC_ROOTS", parse::boolean);
        let public_roots_file = raw.text("SIGILLR_PUBLIC_ROOTS_FILE").map(PathBuf::from);
        let csrf_key = raw.parse("SIGILLR_CSRF_KEY", |t| {
            sigillr_web::CsrfKey::from_base64(t).map_err(|_| "must be 32 bytes in base64".into())
        });
        let key_ticket_ttl = raw.duration("SIGILLR_KEY_TICKET_TTL");
        let key_challenge_ttl = raw.duration("SIGILLR_KEY_CHALLENGE_TTL");
        let key_challenges_per_hour = raw.parse("SIGILLR_KEY_CHALLENGES_PER_HOUR", parse::count);
        // FTR-032: an identity's keys are held to the record cap.
        let max_keys_per_identity = raw.parse("SIGILLR_MAX_KEYS_PER_IDENTITY", |t| {
            at_most_the_cap(parse::count(t)?, sigillr_model::caps::KEYS_MAX, "keys")
        });
        let key_min_rsa_bits = raw.parse("SIGILLR_KEY_MIN_RSA_BITS", parse::count);
        let key_max_bytes = raw.parse("SIGILLR_KEY_MAX_BYTES", parse::count);
        let sig_max_bytes = raw.parse("SIGILLR_SIG_MAX_BYTES", parse::count);
        let shutdown_grace = raw.duration("SIGILLR_SHUTDOWN_GRACE");
        let clients_file = raw.text("SIGILLR_CLIENTS_FILE").map(PathBuf::from);
        let dcr_hashes = match raw.text("SIGILLR_DCR_INITIAL_TOKEN_HASHES") {
            None => Some(Vec::new()),
            Some(_) => raw.parse("SIGILLR_DCR_INITIAL_TOKEN_HASHES", token_hashes),
        };
        let sealer = raw.parse("SIGILLR_SEALER", |t| match t {
            "local" => Ok(SealerChoice::Local),
            _ => Err("must be local".into()),
        });
        let seal_key = match raw.text("SIGILLR_SEAL_KEY") {
            // Required while the only sealer is `local`: the settings table marks it so, and step
            // 2 has reported it missing.
            None => Some(None),
            Some(_) => raw.parse("SIGILLR_SEAL_KEY", |t| {
                sigillr_pki::seal::LocalSealer::from_base64(t)
                    .map(|_| Some(SecretString::from(t.to_owned())))
                    .map_err(|_| "must be 32 bytes in base64".into())
            }),
        };
        let key_lifetime = raw.duration("SIGILLR_OIDC_KEY_LIFETIME");
        let key_prepublish = raw.duration("SIGILLR_OIDC_KEY_PREPUBLISH");
        let key_overlap = raw.duration("SIGILLR_OIDC_KEY_OVERLAP");
        let txn_ttl = raw.duration("SIGILLR_AUTHORIZE_TXN_TTL");
        let dpop_max_age = raw.duration("SIGILLR_DPOP_MAX_AGE");
        let dpop_skew = raw.duration("SIGILLR_DPOP_SKEW");
        let assertion_max = raw.duration("SIGILLR_CLIENT_ASSERTION_MAX_LIFETIME");
        let par_lifetime = raw.duration("SIGILLR_PAR_LIFETIME").and_then(|d| {
            if d < Duration::from_secs(10) {
                let s = setting("SIGILLR_PAR_LIFETIME").expect("in SETTINGS");
                raw.err.invalid.push((s, "must be at least 10s".into()));
                None
            } else {
                Some(d)
            }
        });
        let require_par = raw.parse("SIGILLR_REQUIRE_PAR", parse::boolean);
        let introspection_max_token_bytes =
            raw.parse("SIGILLR_INTROSPECTION_MAX_TOKEN_BYTES", parse::count);
        let client_rps = raw.parse("SIGILLR_OIDC_CLIENT_RPS", parse::count);
        let rsa_bits = raw.parse("SIGILLR_OIDC_RSA_BITS", |t| {
            let n = parse::count(t)?;
            if n < 2048 {
                return Err("must be at least 2048 (RFC 7518)".into());
            }
            Ok(n)
        });
        let sigstore_roots = raw.text("SIGILLR_SIGSTORE_ROOTS").map(PathBuf::from);
        let sigstore_max_cert_bytes = raw.parse("SIGILLR_SIGSTORE_MAX_CERT_BYTES", parse::count);
        let sigstore_max_chain_depth = raw.parse("SIGILLR_SIGSTORE_MAX_CHAIN_DEPTH", parse::count);
        let second_factor = second_factor(raw);
        let rev_skew = raw.duration("SIGILLR_REVOCATION_SKEW");
        let rev_fetch = raw.duration("SIGILLR_REVOCATION_FETCH_TIMEOUT");
        let rev_total = raw.duration("SIGILLR_REVOCATION_TOTAL_TIMEOUT");
        let rev_sweep = raw.duration("SIGILLR_REVOCATION_SWEEP_INTERVAL");
        let rev_crl_bytes = raw.parse("SIGILLR_REVOCATION_CRL_CACHE_BYTES", parse::bytes);
        let rev_private = raw.parse("SIGILLR_REVOCATION_ALLOW_PRIVATE_ADDRESSES", parse::boolean);
        let audit = audit(raw);
        let logout_timeout = raw.parse("SIGILLR_LOGOUT_TIMEOUT_SECS", parse::count);
        let logout_ttl = raw.parse("SIGILLR_LOGOUT_TOKEN_TTL_SECS", parse::count);
        let logout_backoff = raw.parse("SIGILLR_LOGOUT_BACKOFF_SECS", |t| {
            t.split(',')
                .map(|n| {
                    parse::count(n.trim())
                        .map(|n| Duration::from_secs(u64::from(n)))
                        .map_err(|_| {
                            "must be a comma-separated list of whole seconds of at least 1"
                                .to_owned()
                        })
                })
                .collect::<Result<Vec<_>, _>>()
        });
        let logout_in_flight = raw.parse("SIGILLR_LOGOUT_MAX_IN_FLIGHT", parse::count);
        let logout_private = raw.parse("SIGILLR_LOGOUT_ALLOW_PRIVATE_TARGETS", parse::boolean);
        let limits = limits(raw);
        let moderation = moderation(raw);
        let orgs = orgs(raw);
        let directory = directory(raw);
        let lifecycle = lifecycle(raw);
        let domain_proof = domain_proof(raw);
        let operator = operator(raw);

        let keep_ended = keep_ended.and_then(|d| match time::Duration::try_from(d) {
            Ok(d) => Some(d),
            Err(_) => {
                let s = setting("SIGILLR_PRIVATE_KEEP_ENDED_GRANTS").expect("in SETTINGS");
                raw.err.invalid.push((s, "is too long".into()));
                None
            }
        });

        let mut sources = Vec::with_capacity(SETTINGS.len());
        let mut shown = BTreeMap::new();
        for s in SETTINGS {
            let (text, source) = match raw.values.get(s.env) {
                Some((v, src)) => (Some(v.as_str()), *src),
                None => (raw.effective(s), Source::Default),
            };
            let text = match text {
                None => "(unset)".to_owned(),
                Some(_) if s.secret || s.kind == Kind::SecretUrl => "(set)".to_owned(),
                Some(t) => t.to_owned(),
            };
            sources.push((s, source));
            shown.insert(s.env, text);
        }

        let public_origin = public_origin?;
        let committer_host = public_origin.host_str()?.to_owned();
        let origin = parse::origin_text(&public_origin);
        Some(Config {
            listen: listen?,
            log: LogConfig {
                filter: log_filter?,
                format: log_format?,
            },
            registry: RegistryConfig {
                path: registry_path?,
                signing_key: signing_key?,
                extra_signers: extra_signers?,
                origin,
                committer_host,
                gc_every: gc_every?,
                pack: sigillr_store::PackPolicy {
                    grace: pack_grace?,
                    ..sigillr_store::PackPolicy::default()
                },
            },
            index: IndexConfig {
                database_url: index_url?,
                tls: index_tls?,
                max_connections: index_max?,
                follow_interval: follow?,
                catchup_timeout: catchup?,
            },
            private: PrivateConfig {
                database_url: private_url?,
                tls: private_tls?,
                max_connections: private_max?,
                keep_ended_grants: keep_ended?,
            },
            lifetimes: Lifetimes {
                auth_code: auth_code?,
                id_token: id_token?,
                access_token: access?,
                refresh_idle: idle?,
                refresh_absolute: absolute?,
                waiting_window: waiting?,
                revocation_cache_max: revocation?,
            },
            lookup_cache_max_age: lookup?,
            oidc: OidcSettings {
                clients_file,
                dcr_initial_token_hashes: dcr_hashes?,
                sealer: sealer?,
                seal_key: seal_key?,
                key_lifetime: key_lifetime?,
                key_prepublish: key_prepublish?,
                key_overlap: key_overlap?,
                rsa_bits: rsa_bits?,
                authorize_txn_ttl: txn_ttl?,
                dpop_max_age: dpop_max_age?,
                dpop_skew: dpop_skew?,
                client_assertion_max_lifetime: assertion_max?,
                par_lifetime: par_lifetime?,
                require_par: require_par?,
                introspection_max_token_bytes: introspection_max_token_bytes?,
                client_rps: client_rps?,
            },
            second_factor: second_factor?,
            sigstore: SigstoreSettings {
                roots: sigstore_roots,
                max_cert_bytes: usize::try_from(sigstore_max_cert_bytes?).unwrap_or(usize::MAX),
                max_chain_depth: usize::try_from(sigstore_max_chain_depth?).unwrap_or(usize::MAX),
            },
            revocation: RevocationSettings {
                skew: rev_skew?,
                fetch_timeout: rev_fetch?,
                total_timeout: rev_total?,
                sweep_interval: rev_sweep?,
                crl_cache_bytes: rev_crl_bytes?,
                allow_private_addresses: rev_private?,
            },
            recovery: RecoverySettings {
                finaliser_interval: finaliser?,
                max_failures_per_day: recovery_failures?,
            },
            disable: DisableSettings {
                finaliser_interval: disable_interval?,
                logout_wait: disable_logout_wait?,
                cooldown: disable_cooldown?,
            },
            audit: audit?,
            logout: sigillr_oidc::logout::LogoutConfig {
                timeout: Duration::from_secs(u64::from(logout_timeout?)),
                token_ttl: Duration::from_secs(u64::from(logout_ttl?)),
                backoff: logout_backoff?,
                max_in_flight: usize::try_from(logout_in_flight?).unwrap_or(usize::MAX),
                allow_private_targets: logout_private?,
                ..sigillr_oidc::logout::LogoutConfig::default()
            },
            web: WebSettings {
                cert_origin: cert_origin?,
                tls: TlsFiles {
                    cert_file: tls_cert?,
                    key_file: tls_key?,
                },
                cert_origin_tls,
                tls_next,
                cert_origin_tls_next,
                accepted_issuers,
                public_roots: public_roots?,
                public_roots_file,
                csrf_key: csrf_key?,
                key_ticket_ttl: key_ticket_ttl?,
                key_challenge_ttl: key_challenge_ttl?,
                key_challenges_per_hour: key_challenges_per_hour?,
                max_keys_per_identity: max_keys_per_identity?,
                key_min_rsa_bits: key_min_rsa_bits?,
                key_max_bytes: key_max_bytes?,
                sig_max_bytes: sig_max_bytes?,
                shutdown_grace: shutdown_grace?,
            },
            limits: limits?,
            moderation: moderation?,
            orgs: orgs?,
            directory: directory?,
            lifecycle: lifecycle?,
            domain_proof: domain_proof.as_ref()?.0.clone(),
            domain_check: domain_proof?.1,
            operator: operator?,
            public_origin,
            unknown,
            sources,
            shown,
        })
    }

    /// The figures the keeps page states (FTR-037). Without an audit sink the audit retention is
    /// the setting's default, which is the figure the setting would have.
    pub fn keeps(&self) -> sigillr_web::pages::keeps::KeepsInfo {
        let audit_retention = self.audit.as_ref().map_or_else(
            || match setting("SIGILLR_AUDIT_RETENTION").map(|s| s.default) {
                Some(Default::Value(v)) => parse::duration(v).expect("SETTINGS defaults parse"),
                _ => Duration::ZERO,
            },
            |a| a.retention,
        );
        sigillr_web::pages::keeps::KeepsInfo {
            audit_retention,
            report_days: self.moderation.report_retention_days,
            appeal_days: self.moderation.appeal_retention_days,
            allowance_days: self.moderation.allowance_days,
            ended_grants: self.private.keep_ended_grants.unsigned_abs(),
            operator_name: self.operator.name.clone(),
            privacy_url: self.operator.privacy_url.clone(),
        }
    }

    /// Each setting with where its effective value came from.
    pub fn sources(&self) -> Vec<(&'static Setting, Source)> {
        self.sources.clone()
    }

    /// The text `sigillr config show` prints for a setting: its effective value, `(set)` for a
    /// secret, or `(unset)`.
    pub fn shown(&self, s: &Setting) -> &str {
        self.shown.get(s.env).map_or("(unset)", String::as_str)
    }
}

/// The lines `sigillr config show` prints: `VARIABLE = value (source)`, one per setting.
pub fn show(config: &Config) -> String {
    let mut out = String::new();
    for (s, source) in config.sources() {
        let source = match source {
            Source::Default => "default",
            Source::Env => "env",
            Source::File => "file",
        };
        out.push_str(&format!("{} = {} ({source})\n", s.env, config.shown(s)));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn required() -> BTreeMap<String, String> {
        [
            ("SIGILLR_REGISTRY_PATH", "/var/lib/sigillr/registry.git"),
            (
                "SIGILLR_REGISTRY_SIGNING_KEY_FILE",
                "/run/secrets/signing_key",
            ),
            (
                "SIGILLR_INDEX_DATABASE_URL",
                "postgres://s:i@db.internal/index",
            ),
            (
                "SIGILLR_PRIVATE_DATABASE_URL",
                "postgresql://s:p@db.internal/private",
            ),
            ("SIGILLR_PUBLIC_ORIGIN", "https://sigillr.example"),
            ("SIGILLR_TLS_CERT_FILE", "/run/secrets/tls/tls.crt"),
            ("SIGILLR_TLS_KEY_FILE", "/run/secrets/tls/tls.key"),
            (
                "SIGILLR_CSRF_KEY",
                "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=",
            ),
            (
                "SIGILLR_SEAL_KEY",
                "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=",
            ),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_owned(), v.to_owned()))
        .collect()
    }

    const OPERATOR_ENVS: [&str; 6] = [
        "SIGILLR_OPERATOR_NAME",
        "SIGILLR_OPERATOR_URL",
        "SIGILLR_OPERATOR_PRIVACY_URL",
        "SIGILLR_OPERATOR_TERMS_URL",
        "SIGILLR_OPERATOR_SECURITY_CONTACT",
        "SIGILLR_OPERATOR_ABUSE_CONTACT",
    ];

    /// FTR-037 R-1: every operator setting is unset by default, with no default contact, and the
    /// security.txt validity is 90 days.
    #[test]
    fn operator_settings_have_no_default() {
        for env in OPERATOR_ENVS {
            assert_eq!(
                setting(env).expect("in SETTINGS").default,
                Default::Unset,
                "{env}"
            );
        }
        let c = Config::from_map(&required()).expect("required settings suffice");
        let o = &c.operator;
        assert!(o.name.is_none() && o.url.is_none() && o.privacy_url.is_none());
        assert!(o.terms_url.is_none() && o.security.is_none() && o.abuse.is_none());
        assert_eq!(o.security_txt_validity, Duration::from_secs(90 * 86_400));
    }

    /// FTR-037 R-1: a URL that is not https, or a contact that is not a mailto: address or an
    /// https URL, stops the load and names its setting; good values are read.
    #[test]
    fn operator_urls_must_be_https_or_mailto() {
        for (env, bad) in [
            ("SIGILLR_OPERATOR_URL", "http://operator.example.org"),
            (
                "SIGILLR_OPERATOR_PRIVACY_URL",
                "ftp://operator.example.org/privacy",
            ),
            ("SIGILLR_OPERATOR_TERMS_URL", "operator.example.org/terms"),
            (
                "SIGILLR_OPERATOR_SECURITY_CONTACT",
                "http://operator.example.org/sec",
            ),
            ("SIGILLR_OPERATOR_SECURITY_CONTACT", "report@startr.trade"),
            (
                "SIGILLR_OPERATOR_ABUSE_CONTACT",
                "mailto:a@b.example,c@d.example",
            ),
            (
                "SIGILLR_OPERATOR_ABUSE_CONTACT",
                "mailto:a@b.example?cc=x@y.example",
            ),
            ("SIGILLR_OPERATOR_NAME", ""),
            ("SIGILLR_SECURITY_TXT_VALIDITY", "400d"),
            ("SIGILLR_SECURITY_TXT_VALIDITY", "1h"),
        ] {
            let mut vars = required();
            vars.insert(env.to_owned(), bad.to_owned());
            let result = Config::from_map(&vars);
            if bad.is_empty() {
                // an empty value counts as unset
                assert!(result.is_ok(), "{env}");
                continue;
            }
            let err = result
                .err()
                .unwrap_or_else(|| panic!("{env}={bad} accepted"));
            assert!(err.invalid.iter().any(|(s, _)| s.env == env), "{env}={bad}");
            assert!(err.to_string().contains(env));
        }
        let mut vars = required();
        for (env, v) in [
            ("SIGILLR_OPERATOR_NAME", "Example Operator"),
            ("SIGILLR_OPERATOR_URL", "https://operator.example.org"),
            (
                "SIGILLR_OPERATOR_PRIVACY_URL",
                "https://operator.example.org/privacy",
            ),
            (
                "SIGILLR_OPERATOR_TERMS_URL",
                "https://operator.example.org/terms",
            ),
            (
                "SIGILLR_OPERATOR_SECURITY_CONTACT",
                "mailto:report-security@startr.trade",
            ),
            (
                "SIGILLR_OPERATOR_ABUSE_CONTACT",
                "https://operator.example.org/abuse",
            ),
            ("SIGILLR_SECURITY_TXT_VALIDITY", "30d"),
        ] {
            vars.insert(env.to_owned(), v.to_owned());
        }
        let o = Config::from_map(&vars).expect("good values load").operator;
        assert_eq!(o.name.as_deref(), Some("Example Operator"));
        assert_eq!(
            o.security.expect("set").href(),
            "mailto:report-security@startr.trade"
        );
        assert_eq!(o.security_txt_validity, Duration::from_secs(30 * 86_400));
    }
}
