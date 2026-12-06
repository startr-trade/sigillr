//! What an instance's operator says about themselves (FTR-037): a name, pages and contacts, all
//! unset by default. Built once at start from the settings and shared, immutable, by both hosts.

use std::time::Duration;

use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use url::Url;

/// A contact the operator gives: a `mailto:` address or an https URL.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Contact {
    /// `mailto:` and one plain address.
    Mailto(String),
    /// An `https://` URL with a host.
    Https(Url),
}

/// Why a contact was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ContactError;

impl std::fmt::Display for ContactError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("not a mailto: address or https URL")
    }
}

impl std::error::Error for ContactError {}

impl Contact {
    /// The contact as a link target.
    pub fn href(&self) -> &str {
        match self {
            Contact::Mailto(s) => s,
            Contact::Https(u) => u.as_str(),
        }
    }

    /// Accepts only `mailto:` with one plain address, or an `https://` URL with a host.
    pub fn parse(text: &str) -> Result<Contact, ContactError> {
        let text = text.trim();
        if let Some(addr) = text.strip_prefix("mailto:") {
            let plain = |c: char| c.is_ascii_alphanumeric() || "._+-".contains(c);
            let ok = addr.split_once('@').is_some_and(|(local, domain)| {
                !local.is_empty()
                    && local.chars().all(plain)
                    && domain.contains('.')
                    && !domain.starts_with('.')
                    && !domain.ends_with('.')
                    && domain.chars().all(|c| plain(c) && c != '+' && c != '_')
            });
            return if ok {
                Ok(Contact::Mailto(text.to_owned()))
            } else {
                Err(ContactError)
            };
        }
        match Url::parse(text) {
            Ok(u) if u.scheme() == "https" && u.host_str().is_some() => Ok(Contact::Https(u)),
            _ => Err(ContactError),
        }
    }
}

/// The operator's values. Every field is unset unless the operator set it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OperatorInfo {
    /// `SIGILLR_OPERATOR_NAME`.
    pub name: Option<String>,
    /// `SIGILLR_OPERATOR_URL`.
    pub url: Option<Url>,
    /// `SIGILLR_OPERATOR_PRIVACY_URL`.
    pub privacy_url: Option<Url>,
    /// `SIGILLR_OPERATOR_TERMS_URL`.
    pub terms_url: Option<Url>,
    /// `SIGILLR_OPERATOR_SECURITY_CONTACT`.
    pub security: Option<Contact>,
    /// `SIGILLR_OPERATOR_ABUSE_CONTACT`.
    pub abuse: Option<Contact>,
    /// `SIGILLR_SECURITY_TXT_VALIDITY`: `Expires` is now plus this.
    pub security_txt_validity: Duration,
}

impl Default for OperatorInfo {
    /// Nothing set, and the default validity of 90 days.
    fn default() -> Self {
        OperatorInfo {
            name: None,
            url: None,
            privacy_url: None,
            terms_url: None,
            security: None,
            abuse: None,
            security_txt_validity: Duration::from_secs(90 * 86_400),
        }
    }
}

impl OperatorInfo {
    /// The RFC 9116 body, or `None` without a security contact.
    pub fn security_txt(&self, canonical_origin: &str, now: OffsetDateTime) -> Option<String> {
        let contact = self.security.as_ref()?;
        let expires = now + self.security_txt_validity;
        let expires = expires
            .to_offset(time::UtcOffset::UTC)
            .format(&Rfc3339)
            .ok()?;
        Some(format!(
            "Contact: {}\nExpires: {expires}\nPreferred-Languages: en\nCanonical: {}/.well-known/security.txt\n",
            contact.href(),
            canonical_origin.trim_end_matches('/'),
        ))
    }
}
