//! The tokens' lifetimes and the claim builders (ADR-0003).
//!
//! An ID token's identity claims are only `iss` and `sub` (the user_id); besides them it carries
//! exactly `aud`, `exp`, `iat`, `auth_time`, `acr`, `amr` and `nonce` when one was sent. An
//! access token (RFC 9068) carries exactly `iss`, `sub`, `aud`, `client_id`, `scope`, `jti`,
//! `exp`, `iat` and `cnf`.

use std::collections::BTreeSet;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::{Value, json};
use sigillr_model::{Proofing, UserId};
use time::{Duration, OffsetDateTime};
use url::Url;

use crate::client_auth::Binding;
use crate::clients::ClientId;

/// The decided upper bound of the code lifetime (ADR-0003; Q-28 option a, only shorter).
pub const MAX_CODE_LIFETIME: Duration = Duration::seconds(60);
/// The decided upper bound of the ID token lifetime.
pub const MAX_ID_TOKEN_LIFETIME: Duration = Duration::minutes(5);
/// The decided upper bound of the access token lifetime.
pub const MAX_ACCESS_TOKEN_LIFETIME: Duration = Duration::minutes(10);

/// How long codes and tokens live.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TokenLifetimes {
    /// The authorisation code (`SIGILLR_AUTH_CODE_LIFETIME`).
    pub code: Duration,
    /// The ID token (`SIGILLR_ID_TOKEN_LIFETIME`).
    pub id_token: Duration,
    /// The access token (`SIGILLR_ACCESS_TOKEN_LIFETIME`).
    pub access_token: Duration,
}

impl Default for TokenLifetimes {
    /// 60 s, 5 min, 10 min.
    fn default() -> Self {
        Self {
            code: MAX_CODE_LIFETIME,
            id_token: MAX_ID_TOKEN_LIFETIME,
            access_token: MAX_ACCESS_TOKEN_LIFETIME,
        }
    }
}

/// A lifetime outside its decided bounds.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum LifetimeError {
    /// Zero or negative.
    #[error("{0} must be positive")]
    NotPositive(&'static str),
    /// Longer than the decided bound.
    #[error("{0} may only be shortened, at most {1}")]
    TooLong(&'static str, &'static str),
}

impl TokenLifetimes {
    /// The lifetimes, refused when one is not positive or is longer than its decided bound
    /// (code 60 s, ID token 5 min, access token 10 min).
    pub fn new(
        code: Duration,
        id_token: Duration,
        access_token: Duration,
    ) -> Result<Self, LifetimeError> {
        let check = |d: Duration, max: Duration, env: &'static str, bound: &'static str| {
            if d <= Duration::ZERO {
                Err(LifetimeError::NotPositive(env))
            } else if d > max {
                Err(LifetimeError::TooLong(env, bound))
            } else {
                Ok(d)
            }
        };
        Ok(Self {
            code: check(code, MAX_CODE_LIFETIME, "SIGILLR_AUTH_CODE_LIFETIME", "60s")?,
            id_token: check(
                id_token,
                MAX_ID_TOKEN_LIFETIME,
                "SIGILLR_ID_TOKEN_LIFETIME",
                "5m",
            )?,
            access_token: check(
                access_token,
                MAX_ACCESS_TOKEN_LIFETIME,
                "SIGILLR_ACCESS_TOKEN_LIFETIME",
                "10m",
            )?,
        })
    }
}

/// A scope this provider grants.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Scope {
    /// `openid`: required.
    OpenId,
    /// `offline_access`: a refresh token (FEAT-020).
    OfflineAccess,
}

impl Scope {
    /// The scope's name.
    pub fn as_str(self) -> &'static str {
        match self {
            Scope::OpenId => "openid",
            Scope::OfflineAccess => "offline_access",
        }
    }

    /// The scope named `s`; `None` for every other name (`profile`, `email`, …).
    pub fn from_name(s: &str) -> Option<Self> {
        match s {
            "openid" => Some(Scope::OpenId),
            "offline_access" => Some(Scope::OfflineAccess),
            _ => None,
        }
    }
}

/// Space-separated scope names, in order.
pub fn scope_text(scopes: &BTreeSet<Scope>) -> String {
    scopes
        .iter()
        .map(|s| s.as_str())
        .collect::<Vec<_>>()
        .join(" ")
}

/// An authentication context class: the identity's proofing level (G-6). Ordered
/// `self-asserted` < `verified`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Acr {
    /// `urn:sigillr:acr:self-asserted`
    SelfAsserted,
    /// `urn:sigillr:acr:verified`
    Verified,
}

impl Acr {
    /// The URN.
    pub fn as_str(self) -> &'static str {
        match self {
            Acr::SelfAsserted => "urn:sigillr:acr:self-asserted",
            Acr::Verified => "urn:sigillr:acr:verified",
        }
    }

    /// The level named by `s`; `None` for an unknown value.
    pub fn from_name(s: &str) -> Option<Self> {
        match s {
            "urn:sigillr:acr:self-asserted" => Some(Acr::SelfAsserted),
            "urn:sigillr:acr:verified" => Some(Acr::Verified),
            _ => None,
        }
    }

    /// The level of an identity proofed to `p`.
    pub fn of(p: Proofing) -> Self {
        match p {
            Proofing::SelfAsserted => Acr::SelfAsserted,
            Proofing::Verified => Acr::Verified,
        }
    }
}

/// An authentication method reference (RFC 8176).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Amr {
    /// `mtls`: the registered certificate over mTLS (Q-30).
    Mtls,
    /// `otp`: the second factor, verified in this transaction.
    Otp,
}

impl Amr {
    /// The RFC 8176 value.
    pub fn as_str(self) -> &'static str {
        match self {
            Amr::Mtls => "mtls",
            Amr::Otp => "otp",
        }
    }

    /// The method named `s`.
    pub fn from_name(s: &str) -> Option<Self> {
        match s {
            "mtls" => Some(Amr::Mtls),
            "otp" => Some(Amr::Otp),
            _ => None,
        }
    }
}

/// The ID token's claims, exactly: `iss`, `sub`, `aud`, `exp` (`now` + the ID token lifetime),
/// `iat`, `auth_time`, `nonce` (when sent), `acr` and `amr`.
#[allow(clippy::too_many_arguments)]
pub fn id_token_claims(
    iss: &Url,
    sub: &UserId,
    aud: &ClientId,
    now: OffsetDateTime,
    life: &TokenLifetimes,
    auth_time: OffsetDateTime,
    nonce: Option<&str>,
    acr: Acr,
    amr: &[Amr],
) -> Value {
    let iat = now.unix_timestamp();
    let mut claims = json!({
        "iss": issuer_text(iss),
        "sub": sub.as_str(),
        "aud": aud.as_str(),
        "exp": iat + life.id_token.whole_seconds(),
        "iat": iat,
        "auth_time": auth_time.unix_timestamp(),
        "acr": acr.as_str(),
        "amr": amr.iter().map(|a| a.as_str()).collect::<Vec<_>>(),
    });
    if let (Some(n), Some(map)) = (nonce, claims.as_object_mut()) {
        map.insert("nonce".into(), Value::String(n.to_owned()));
    }
    claims
}

/// The access token's claims (RFC 9068), exactly: `iss`, `sub`, `aud`, `client_id`, `scope`,
/// `jti`, `exp` (`now` + the access token lifetime), `iat` and `cnf` (`x5t#S256` or `jkt`; none
/// for [`Binding::None`], DEF-046).
#[allow(clippy::too_many_arguments)]
pub fn access_token_claims(
    iss: &Url,
    sub: &UserId,
    aud: &Url,
    client: &ClientId,
    scopes: &BTreeSet<Scope>,
    jti: &str,
    now: OffsetDateTime,
    life: &TokenLifetimes,
    binding: &Binding,
) -> Value {
    let iat = now.unix_timestamp();
    let cnf = match binding {
        Binding::Certificate { x5t_s256 } => {
            Some(json!({ "x5t#S256": URL_SAFE_NO_PAD.encode(x5t_s256) }))
        }
        Binding::Dpop { jkt } => Some(json!({ "jkt": jkt })),
        Binding::None => None,
    };
    let mut claims = json!({
        "iss": issuer_text(iss),
        "sub": sub.as_str(),
        "aud": issuer_text(aud),
        "client_id": client.as_str(),
        "scope": scope_text(scopes),
        "jti": jti,
        "exp": iat + life.access_token.whole_seconds(),
        "iat": iat,
    });
    if let (Some(cnf), Some(map)) = (cnf, claims.as_object_mut()) {
        map.insert("cnf".into(), cnf);
    }
    claims
}

/// An origin with no trailing slash (as the issuer appears in discovery), else the URL as is.
pub(crate) fn issuer_text(u: &Url) -> String {
    if u.path() == "/" && u.query().is_none() && u.fragment().is_none() {
        u.origin().ascii_serialization()
    } else {
        u.as_str().to_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The configuration guide's default for `env`, parsed as `<n>s` or `<n>m`.
    fn documented_default(env: &str) -> Duration {
        let doc = include_str!("../../../docs/guide/configuration.md");
        let row = doc
            .lines()
            .find(|l| l.contains(&format!("`{env}`")))
            .unwrap_or_else(|| panic!("{env} is in the configuration guide"));
        let cell = row.split('|').nth(3).expect("a default column").trim();
        humantime_like(cell.trim_matches('`'))
    }

    fn humantime_like(text: &str) -> Duration {
        let (n, unit) = text.split_at(text.len() - 1);
        let n: i64 = n.parse().expect("a number");
        match unit {
            "s" => Duration::seconds(n),
            "m" => Duration::minutes(n),
            other => panic!("unit {other}"),
        }
    }

    fn claims(life: &TokenLifetimes) -> (Value, Value) {
        let iss: Url = "https://sigillr.example".parse().unwrap();
        let sub = UserId::from_registry("alice").unwrap();
        let now = OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap();
        let id = id_token_claims(
            &iss,
            &sub,
            &ClientId("rp".into()),
            now,
            life,
            now,
            Some("n-1"),
            Acr::SelfAsserted,
            &[Amr::Mtls],
        );
        let at = access_token_claims(
            &iss,
            &sub,
            &iss,
            &ClientId("rp".into()),
            &BTreeSet::from([Scope::OpenId]),
            "jti-1",
            now,
            life,
            &Binding::Dpop { jkt: "k".into() },
        );
        (id, at)
    }

    fn lifetime_of(claims: &Value) -> i64 {
        claims["exp"].as_i64().unwrap() - claims["iat"].as_i64().unwrap()
    }

    #[test]
    fn token_lifetimes_match_configuration() {
        let life = TokenLifetimes::default();
        let (id, at) = claims(&life);
        assert_eq!(lifetime_of(&id), 300);
        assert_eq!(lifetime_of(&at), 600);
        assert_eq!(life.code.whole_seconds(), 60);
        assert_eq!(life.code, documented_default("SIGILLR_AUTH_CODE_LIFETIME"));
        assert_eq!(
            life.id_token,
            documented_default("SIGILLR_ID_TOKEN_LIFETIME")
        );
        assert_eq!(
            life.access_token,
            documented_default("SIGILLR_ACCESS_TOKEN_LIFETIME")
        );

        // SIGILLR_ID_TOKEN_LIFETIME=2m
        let shorter =
            TokenLifetimes::new(life.code, humantime_like("2m"), life.access_token).unwrap();
        assert_eq!(lifetime_of(&claims(&shorter).0), 120);

        assert_eq!(
            TokenLifetimes::new(Duration::seconds(61), life.id_token, life.access_token),
            Err(LifetimeError::TooLong("SIGILLR_AUTH_CODE_LIFETIME", "60s"))
        );
        assert!(TokenLifetimes::new(life.code, life.id_token, Duration::minutes(11)).is_err());
    }

    #[test]
    fn id_token_carries_only_iss_and_sub_as_identity() {
        let (id, at) = claims(&TokenLifetimes::default());
        let names: BTreeSet<&str> = id.as_object().unwrap().keys().map(String::as_str).collect();
        assert_eq!(
            names,
            BTreeSet::from([
                "iss",
                "sub",
                "aud",
                "exp",
                "iat",
                "auth_time",
                "nonce",
                "acr",
                "amr"
            ])
        );
        assert_eq!(id["iss"], "https://sigillr.example");
        assert_eq!(id["sub"], "alice");
        let names: BTreeSet<&str> = at.as_object().unwrap().keys().map(String::as_str).collect();
        assert_eq!(
            names,
            BTreeSet::from([
                "iss",
                "sub",
                "aud",
                "client_id",
                "scope",
                "jti",
                "exp",
                "iat",
                "cnf"
            ])
        );
        assert_eq!(at["cnf"]["jkt"], "k");
    }
}
