//! The public pages' view models (FTR-019), mapped from the lookup API's wire types, so the
//! templates hold no logic: every word a page shows is chosen here.

use sigillr_api::answer::{
    CaStatus, Identity, IdentityKind, IdentityLookup, IdentityStatus, Issuer, Key, KeyLookup,
    KeyStatus, KeyType, KeyUsage, MatchedVia, Membership, Proofing, RevokedBy,
};
use time::OffsetDateTime;
use time::macros::format_description;

/// How a key's status badge looks, besides its word: never colour alone (an icon too).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Tone {
    /// Active: in order.
    Plain,
    /// Expired, not yet valid or on hold: due soon.
    Warn,
    /// Revoked: needs action.
    Danger,
}

impl Tone {
    /// The state the badge shows.
    pub(crate) fn state(self) -> crate::ui::State {
        match self {
            Tone::Plain => crate::ui::State::Ok,
            Tone::Warn => crate::ui::State::DueSoon,
            Tone::Danger => crate::ui::State::NeedsAction,
        }
    }

    /// The badge's classes.
    pub(crate) fn badge(self) -> &'static str {
        self.state().badge()
    }
}

/// A key's status in words, and its tone: a CA hold on a key the registry holds active (or not
/// yet valid) is shown "On hold", as a suspended key is.
pub(crate) fn key_status(status: KeyStatus, ca: Option<CaStatus>) -> (&'static str, Tone) {
    match (status, ca) {
        (KeyStatus::Revoked, _) => ("Revoked", Tone::Danger),
        (KeyStatus::Expired, _) => ("Expired", Tone::Warn),
        (KeyStatus::Lapsed, _) => ("Lapsed", Tone::Warn),
        (KeyStatus::Provisional, _) => ("Not published yet", Tone::Warn),
        (KeyStatus::Suspended, _)
        | (KeyStatus::Active | KeyStatus::NotYetValid, Some(CaStatus::Held)) => {
            ("On hold", Tone::Warn)
        }
        (KeyStatus::NotYetValid, _) => ("Not yet valid", Tone::Warn),
        (KeyStatus::Active, _) => ("Active", Tone::Plain),
    }
}

/// `2026-06-01`.
pub(crate) fn day(t: OffsetDateTime) -> String {
    t.format(format_description!("[year]-[month]-[day]"))
        .unwrap_or_default()
}

/// `2026-06-01 12:30 UTC`.
pub(crate) fn moment(t: OffsetDateTime) -> String {
    t.to_offset(time::UtcOffset::UTC)
        .format(format_description!(
            "[year]-[month]-[day] [hour]:[minute] UTC"
        ))
        .unwrap_or_default()
}

/// `sha256:3b0c9a1f…e1d2`: the prefix, the first 8 and the last 4 hex digits; any other form is
/// shown whole.
pub(crate) fn short_fingerprint(fp: &str) -> String {
    match fp.split_once(':') {
        Some((alg, hex)) if hex.len() > 12 && hex.is_ascii() => {
            format!("{alg}:{}…{}", &hex[..8], &hex[hex.len() - 4..])
        }
        _ => fp.to_owned(),
    }
}

/// One key, as a card shows it.
pub(crate) struct KeyCard {
    /// The full fingerprint: never shortened, so it can be selected and compared.
    pub(crate) fingerprint: String,
    /// `X.509`, `SSH` or `OpenPGP`.
    pub(crate) key_type: &'static str,
    /// `login` or `signing`.
    pub(crate) usage: &'static str,
    /// The algorithm (key page only).
    pub(crate) algorithm: Option<String>,
    /// The status word.
    pub(crate) status: &'static str,
    /// The badge's classes.
    pub(crate) badge: &'static str,
    /// The badge's icon: the state's inline SVG, a compile-time constant.
    pub(crate) badge_icon: &'static str,
    /// `Valid from … until …` or `Valid from …, no end`.
    pub(crate) validity: String,
    /// `Self-signed` or `Issued by <dn>`.
    pub(crate) issuer: String,
    /// `Revoked <date> by <who>: <reason>`, when revoked.
    pub(crate) revocation: Option<String>,
    /// `CA status: …`, for a CA-issued key.
    pub(crate) ca_status: Option<String>,
    /// The lookup matched a subkey of this key (key page only).
    pub(crate) matched_subkey: bool,
}

impl KeyCard {
    /// A key as an identity lookup lists it.
    pub(crate) fn from_key(k: &Key) -> KeyCard {
        let (status, tone) = key_status(k.status, k.ca_status);
        KeyCard {
            fingerprint: k.fingerprint.clone(),
            key_type: match k.key_type {
                KeyType::X509 => "X.509",
                KeyType::Ssh => "SSH",
                KeyType::Openpgp => "OpenPGP",
            },
            usage: match k.usage {
                KeyUsage::Login => "login",
                KeyUsage::Signing => "signing",
            },
            algorithm: None,
            status,
            badge: tone.badge(),
            badge_icon: tone.state().icon(),
            validity: match k.not_after {
                Some(end) => format!("Valid from {} until {}", day(k.not_before), day(end)),
                None => format!("Valid from {}, no end", day(k.not_before)),
            },
            issuer: match &k.issuer {
                Issuer::SelfSigned(_) => "Self-signed".to_owned(),
                Issuer::Ca(ca) => format!("Issued by {}", ca.dn),
            },
            revocation: k.revoked.as_ref().map(|r| {
                let by = match r.by {
                    RevokedBy::User => "the user",
                    RevokedBy::Ca => "the issuing CA",
                    RevokedBy::Service => "the service",
                };
                format!("Revoked {} by {by}: {}", day(r.at), r.reason)
            }),
            ca_status: k.ca_status.map(|c| match (c, k.ca_checked_at) {
                (CaStatus::Good, Some(at)) => format!("CA status: good, checked {}", moment(at)),
                (CaStatus::Good, None) => "CA status: good".to_owned(),
                (CaStatus::Held, _) => "CA status: held".to_owned(),
                (CaStatus::Unknown, _) => "CA status: unknown".to_owned(),
                (CaStatus::Revoked, _) => "CA status: revoked".to_owned(),
            }),
            matched_subkey: false,
        }
    }

    /// The key a key lookup found, with its algorithm and how it matched.
    pub(crate) fn from_lookup(k: &KeyLookup) -> KeyCard {
        let key = Key {
            fingerprint: k.fingerprint.clone(),
            key_type: k.key_type,
            usage: k.usage,
            status: k.status,
            not_before: k.not_before,
            not_after: k.not_after,
            revoked: k.revoked.clone(),
            binding_until: k.binding_until,
            issuer: k.issuer.clone(),
            ca_status: k.ca_status,
            ca_checked_at: k.ca_checked_at,
            public_key: k.public_key.clone(),
        };
        KeyCard {
            algorithm: Some(k.algorithm.clone()),
            matched_subkey: k.matched_via == MatchedVia::Subkey,
            ..KeyCard::from_key(&key)
        }
    }
}

/// An identity's facts, in words.
pub(crate) struct IdentityFacts {
    pub(crate) user_id: String,
    /// `Person` or `Organisation`.
    pub(crate) kind: &'static str,
    /// The pseudonym, or `none`.
    pub(crate) pseudonym: String,
    /// `Self-asserted` or `Verified`.
    pub(crate) proofing: &'static str,
    /// `Active`, `Being disabled`, `Disabled`, `Retired`, `Parked` or `Not published yet`.
    pub(crate) status: &'static str,
    /// When a pending key recovery takes effect.
    pub(crate) recovery_after: Option<String>,
    /// When a pending disable takes effect, in UTC (FEAT-036).
    pub(crate) disable_after: Option<String>,
    /// The day the profile was retired; `None` while it is active.
    pub(crate) profile_retired: Option<String>,
}

impl IdentityFacts {
    pub(crate) fn from_identity(i: &Identity) -> IdentityFacts {
        IdentityFacts {
            user_id: i.user_id.clone(),
            kind: match i.kind {
                IdentityKind::Person => "Person",
                IdentityKind::Organisation => "Organisation",
            },
            pseudonym: i.pseudonym.clone().unwrap_or_else(|| "none".to_owned()),
            proofing: match i.proofing {
                Proofing::SelfAsserted => "Self-asserted",
                Proofing::Verified => "Verified",
            },
            status: match i.status {
                IdentityStatus::Active => "Active",
                IdentityStatus::Disabling => "Being disabled",
                IdentityStatus::Disabled => "Disabled",
                IdentityStatus::Retired => "Retired",
                IdentityStatus::Parked => "Parked",
                IdentityStatus::Provisional => "Not published yet",
            },
            recovery_after: i
                .pending_recovery
                .as_ref()
                .map(|p| moment(p.effective_after)),
            disable_after: i.pending_disable.as_ref().map(|p| moment(p.effective_at)),
            profile_retired: i.profile_state.retired_at.map(day),
        }
    }
}

/// One organisation an identity is a member of, as the lookup pages show it (FEAT-046).
pub(crate) struct MembershipBadge {
    /// The organisation's user_id.
    pub(crate) org: String,
    /// Its pseudonym, or its user_id.
    pub(crate) name: String,
    /// The member holds the admin role.
    pub(crate) admin: bool,
}

impl MembershipBadge {
    pub(crate) fn from_membership(m: &Membership) -> MembershipBadge {
        MembershipBadge {
            org: m.org_user_id.clone(),
            name: m.org_pseudonym.clone(),
            admin: m.admin,
        }
    }
}

/// Where and when an answer was read: the result's footer.
pub(crate) struct ReadAt {
    /// The first 12 hex digits of the registry commit.
    pub(crate) commit: String,
    pub(crate) checked_at: String,
    pub(crate) max_age: u32,
    /// The same answer as JSON.
    pub(crate) json: String,
}

/// The first 12 characters of a commit id.
pub(crate) fn commit_prefix(commit: &str) -> String {
    commit.chars().take(12).collect()
}

impl ReadAt {
    pub(crate) fn of_identity(a: &IdentityLookup) -> ReadAt {
        ReadAt {
            commit: commit_prefix(&a.registry_commit),
            checked_at: moment(a.checked_at),
            max_age: a.cache_max_age,
            json: format!("/v1/identities/{}", a.identity.user_id),
        }
    }

    pub(crate) fn of_key(a: &KeyLookup) -> ReadAt {
        ReadAt {
            commit: commit_prefix(&a.registry_commit),
            checked_at: moment(a.checked_at),
            max_age: a.cache_max_age,
            json: format!("/v1/keys/{}", a.fingerprint),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// FTR-022: a parked identity reads "Parked", a provisional one "Not published yet".
    #[test]
    fn identity_states_are_shown_in_words() {
        let facts = |status| {
            IdentityFacts::from_identity(&Identity {
                user_id: "alice".to_owned(),
                kind: IdentityKind::Person,
                pseudonym: None,
                proofing: Proofing::SelfAsserted,
                status,
                pending_recovery: None,
                pending_disable: None,
                profile_state: sigillr_api::answer::IdentityProfileState::from_retired_at(None),
                parked_since: None,
                proof: None,
            })
            .status
        };
        assert_eq!(facts(IdentityStatus::Parked), "Parked");
        assert_eq!(facts(IdentityStatus::Provisional), "Not published yet");
        assert_eq!(facts(IdentityStatus::Active), "Active");
    }

    #[test]
    fn key_states_are_shown_in_words() {
        let cases = [
            (KeyStatus::Active, None, "Active", Tone::Plain),
            (KeyStatus::NotYetValid, None, "Not yet valid", Tone::Warn),
            (KeyStatus::Expired, None, "Expired", Tone::Warn),
            (KeyStatus::Revoked, None, "Revoked", Tone::Danger),
            (KeyStatus::Suspended, None, "On hold", Tone::Warn),
            (KeyStatus::Lapsed, None, "Lapsed", Tone::Warn),
            (
                KeyStatus::Provisional,
                None,
                "Not published yet",
                Tone::Warn,
            ),
            (
                KeyStatus::Lapsed,
                Some(CaStatus::Held),
                "Lapsed",
                Tone::Warn,
            ),
            (
                KeyStatus::Active,
                Some(CaStatus::Held),
                "On hold",
                Tone::Warn,
            ),
            (
                KeyStatus::Active,
                Some(CaStatus::Good),
                "Active",
                Tone::Plain,
            ),
            (
                KeyStatus::Revoked,
                Some(CaStatus::Held),
                "Revoked",
                Tone::Danger,
            ),
            (
                KeyStatus::Expired,
                Some(CaStatus::Held),
                "Expired",
                Tone::Warn,
            ),
        ];
        for (status, ca, word, tone) in cases {
            assert_eq!(key_status(status, ca), (word, tone), "{status:?} {ca:?}");
        }
        assert!(Tone::Danger.badge().contains("ui-badge-danger"));
        assert!(Tone::Warn.badge().contains("ui-badge-warn"));
        assert!(Tone::Plain.badge().contains("ui-badge-ok"));

        // a revoked key keeps its card, with the revocation in words
        let at = time::macros::datetime!(2026-05-01 10:00 UTC);
        let key = Key {
            fingerprint: format!("sha256:{}", "ab".repeat(32)),
            key_type: KeyType::X509,
            usage: KeyUsage::Login,
            status: KeyStatus::Revoked,
            not_before: at,
            not_after: None,
            revoked: Some(sigillr_api::answer::Revocation {
                at,
                by: RevokedBy::Ca,
                reason: "ca:key_compromise".to_owned(),
            }),
            binding_until: None,
            issuer: Issuer::Ca(sigillr_api::answer::CaIssuer {
                dn: "CN=Example CA".to_owned(),
            }),
            ca_status: Some(CaStatus::Revoked),
            ca_checked_at: None,
            public_key: String::new(),
        };
        let card = KeyCard::from_key(&key);
        assert_eq!(card.status, "Revoked");
        assert_eq!(card.fingerprint, key.fingerprint);
        assert_eq!(card.validity, "Valid from 2026-05-01, no end");
        assert_eq!(card.issuer, "Issued by CN=Example CA");
        assert_eq!(
            card.revocation.as_deref(),
            Some("Revoked 2026-05-01 by the issuing CA: ca:key_compromise")
        );
        assert_eq!(card.ca_status.as_deref(), Some("CA status: revoked"));
    }

    #[test]
    fn short_fingerprint_keeps_prefix_head_and_tail() {
        let fp = format!("sha256:{}", "0123456789abcdef".repeat(4));
        assert_eq!(short_fingerprint(&fp), "sha256:01234567…cdef");
        assert_eq!(short_fingerprint("odd"), "odd");
    }
}
