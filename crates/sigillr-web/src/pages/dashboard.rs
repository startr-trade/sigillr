//! The account page's "At a glance" tiles (FTR-027): a pure function from what `/me` already
//! reads about the signed-in identity to the tiles, attention first. It reads no activity
//! record: no login history, no use times, no event log, no lookup count.

use sigillr_account::binding::{Due, IdentityLife, KeyLife, texts};
use sigillr_account::index::{EndedOrg, OrgEnd};
use sigillr_model::RemovalReason;
use sigillr_model::{EffectiveKeyStatus, Fingerprint, KeyRecord, KeyUsage};
use sigillr_pki::fingerprint::short;
use time::OffsetDateTime;
use time::macros::format_description;

use crate::ui::State;

/// A certificate whose latest end is within this many days is "due soon".
pub(crate) const CERT_DUE_SOON_DAYS: i64 = 60;

/// Everything a tile needs; `me::render` reads it and nothing else is read.
pub(crate) struct DashboardInputs<'a> {
    /// The identity's keys, as the index answers them.
    pub(crate) keys: &'a [KeyRecord],
    /// The number of live grants of OpenID Connect clients; `None` when unreadable.
    pub(crate) live_grants: Option<usize>,
    /// The login found no second factor.
    pub(crate) second_factor_missing: bool,
    /// The binding life's answers (FTR-022); `None` when the instance has no binding life.
    pub(crate) lifecycle: Option<Lifecycle>,
    /// The organisations this identity administers (or is) whose verified domain fails its
    /// re-checks inside the grace window (FTR-030 R-8).
    pub(crate) domain_failures: Vec<DomainFailure>,
    /// The time the page is built for.
    pub(crate) now: OffsetDateTime,
    /// The organisations of the person that ended, and the removals of the person, as the
    /// index answers them (FTR-034).
    pub(crate) org_notices: &'a [EndedOrg],
    /// `SIGILLR_ORG_END_NOTICE_DAYS`: how long each shows; 0 shows none.
    pub(crate) org_notice_days: u32,
}

/// A verified domain whose re-checks are failing (FTR-030 R-8).
pub(crate) struct DomainFailure {
    /// The organisation's user_id.
    pub(crate) org: String,
    /// The domain.
    pub(crate) domain: String,
    /// The date the proof lapses unless a check passes.
    pub(crate) lapses: OffsetDateTime,
}

/// The binding life of this identity, as `binding::key_life` and `binding::identity_life` give it.
pub(crate) struct Lifecycle {
    /// Each unrevoked key whose certificate has not ended, with its binding life.
    pub(crate) keys: Vec<(Fingerprint, KeyLife)>,
    /// How close the identity is to being parked.
    pub(crate) identity: IdentityLife,
    /// The binding end this login confirmed for the key in use, if it confirmed one.
    pub(crate) confirmed: Option<OffsetDateTime>,
}

/// One tile: its id (`data-tile`), title, state, value, detail and the action that resolves it.
pub(crate) struct Tile {
    pub(crate) id: &'static str,
    pub(crate) title: &'static str,
    pub(crate) state: State,
    pub(crate) value: String,
    pub(crate) detail: String,
    pub(crate) action: Option<Action>,
}

/// What a tile offers to resolve its state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Action {
    /// A link.
    Link {
        href: &'static str,
        text: &'static str,
    },
    /// The "Add a key" form (a key ticket).
    AddKey,
}

impl Tile {
    /// The link of the action, if it is one.
    pub(crate) fn link(&self) -> Option<(&'static str, &'static str)> {
        match self.action {
            Some(Action::Link { href, text }) => Some((href, text)),
            _ => None,
        }
    }

    /// The action is the "Add a key" form.
    pub(crate) fn add_key(&self) -> bool {
        self.action == Some(Action::AddKey)
    }
}

/// Whole days from `now` to `t`, rounded up; 0 when `t` is not after `now`.
pub(crate) fn days_left(now: OffsetDateTime, t: OffsetDateTime) -> i64 {
    let secs = (t - now).whole_seconds();
    if secs <= 0 {
        0
    } else {
        (secs + 86_399) / 86_400
    }
}

fn day(t: OffsetDateTime) -> String {
    t.format(format_description!("[year]-[month]-[day]"))
        .unwrap_or_default()
}

/// `1 day left`, `12 days left`.
fn days_text(n: i64) -> String {
    if n == 1 {
        "1 day left".to_owned()
    } else {
        format!("{n} days left")
    }
}

/// `1 key`, `3 services`.
fn count(n: usize, one: &str, many: &str) -> String {
    if n == 1 {
        format!("1 {one}")
    } else {
        format!("{n} {many}")
    }
}

/// How urgently a state asks for attention: needs action first.
fn rank(s: State) -> u8 {
    match s {
        State::NeedsAction => 0,
        State::DueSoon => 1,
        State::Ok => 2,
        State::None => 3,
    }
}

fn two_factor(i: &DashboardInputs<'_>) -> Tile {
    if i.second_factor_missing {
        Tile {
            id: "two-factor",
            title: "Two-factor",
            state: State::NeedsAction,
            value: "Not set up".into(),
            detail: "Without it, a lost certificate means a lost identity.".into(),
            action: Some(Action::Link {
                href: "/me/2fa",
                text: "Set up two-factor",
            }),
        }
    } else {
        Tile {
            id: "two-factor",
            title: "Two-factor",
            state: State::Ok,
            value: "Set up".into(),
            detail: "You can recover your identity if you lose your certificate.".into(),
            action: None,
        }
    }
}

fn certificate(i: &DashboardInputs<'_>) -> Tile {
    let login = |k: &&KeyRecord| k.usage == KeyUsage::Login;
    let active: Vec<&KeyRecord> = i
        .keys
        .iter()
        .filter(login)
        .filter(|k| k.effective_status(i.now, None) == EffectiveKeyStatus::Active)
        .collect();
    // the latest end among the active login keys; a key without an end never ends
    let latest = if active.iter().any(|k| k.not_after.is_none()) {
        None
    } else {
        active.iter().filter_map(|k| k.not_after).max()
    };
    let (state, value, mut detail) = if active.is_empty() {
        (
            State::NeedsAction,
            "Ended".to_owned(),
            "Add a key from a current certificate.".to_owned(),
        )
    } else {
        match latest {
            None => (State::None, "No end date".to_owned(), String::new()),
            Some(end) => {
                let left = days_left(i.now, end);
                if left <= CERT_DUE_SOON_DAYS {
                    (
                        State::DueSoon,
                        days_text(left),
                        format!("This certificate ends on {}.", day(end)),
                    )
                } else {
                    (
                        State::Ok,
                        format!("Until {}", day(end)),
                        "Your certificates are valid.".to_owned(),
                    )
                }
            }
        }
    };
    for k in i
        .keys
        .iter()
        .filter(login)
        .filter(|k| k.effective_status(i.now, None) == EffectiveKeyStatus::Expired)
    {
        if !detail.is_empty() {
            detail.push(' ');
        }
        detail.push_str(&format!(
            "The certificate {} has ended; revoke it when you no longer need it.",
            short(&k.fingerprint)
        ));
    }
    let action = matches!(state, State::NeedsAction | State::DueSoon).then_some(Action::AddKey);
    Tile {
        id: "certificate",
        title: "Certificate",
        state,
        value,
        detail,
        action,
    }
}

fn bound_keys(i: &DashboardInputs<'_>) -> Tile {
    let active: Vec<&KeyRecord> = i
        .keys
        .iter()
        .filter(|k| k.effective_status(i.now, None) == EffectiveKeyStatus::Active)
        .collect();
    let login = active.iter().filter(|k| k.usage == KeyUsage::Login).count();
    let signing = active.len() - login;
    let mut detail = format!("{login} login, {signing} signing.");
    if login == 1 {
        detail.push_str(" A second login key keeps you in if this certificate is lost.");
    }
    Tile {
        id: "keys",
        title: "Bound keys",
        state: if login > 0 { State::Ok } else { State::None },
        value: count(active.len(), "key", "keys"),
        detail,
        action: Some(Action::AddKey),
    }
}

fn services(i: &DashboardInputs<'_>) -> Tile {
    let review = Some(Action::Link {
        href: "/me/authorisations",
        text: "Review them",
    });
    let (state, value, detail, action) = match i.live_grants {
        Some(0) => (
            State::None,
            "None".to_owned(),
            "No service can log you in with your identity.",
            None,
        ),
        Some(n) => (
            State::Ok,
            count(n, "service", "services"),
            "They can log you in with your identity. Revoke any you no longer use.",
            review,
        ),
        None => (
            State::None,
            "Not available now".to_owned(),
            "Open authorised services to try again.",
            review,
        ),
    };
    Tile {
        id: "services",
        title: "Authorised services",
        state,
        value,
        detail: detail.to_owned(),
        action,
    }
}

/// Key confirmation (FTR-022): lapsed keys first, then the soonest due one, else the earliest
/// binding end. Its details are `binding::texts` sentences only.
fn confirmation(i: &DashboardInputs<'_>, life: &Lifecycle) -> Tile {
    let see_keys = Some(Action::Link {
        href: "/me#keys",
        text: "See your keys",
    });
    let lapsed: Vec<String> = life
        .keys
        .iter()
        .filter_map(|(fp, l)| match l.due {
            Due::Lapsed { since } => Some(format!(
                "{} {}",
                short(fp),
                texts::fill(texts::LAPSED, since.date())
            )),
            _ => None,
        })
        .collect();
    let soonest_due = life
        .keys
        .iter()
        .filter_map(|(_, l)| match l.due {
            Due::Due { until } => Some(until),
            _ => None,
        })
        .min();
    let earliest_end = life.keys.iter().filter_map(|(_, l)| l.binding_end).min();
    let (state, value, detail, action) = if !lapsed.is_empty() {
        (
            State::NeedsAction,
            "Lapsed".to_owned(),
            lapsed.join(" "),
            see_keys,
        )
    } else if let Some(until) = soonest_due {
        (
            State::DueSoon,
            days_text(days_left(i.now, until)),
            texts::fill(texts::DUE_OTHER_KEY, until.date()),
            see_keys,
        )
    } else if let Some(end) = earliest_end {
        let detail = match life.confirmed {
            Some(until) => texts::fill(texts::CONFIRMED, until.date()),
            None => texts::fill(texts::BOUND_UNTIL, end.date()),
        };
        (State::Ok, format!("Until {}", day(end)), detail, None)
    } else {
        (State::None, "No end date".to_owned(), String::new(), None)
    };
    Tile {
        id: "confirmation",
        title: "Key confirmation",
        state,
        value,
        detail,
        action,
    }
}

/// Parking (FTR-022): the date the identity would be parked, while no key is valid.
fn parking(i: &DashboardInputs<'_>, life: &Lifecycle) -> Tile {
    match life.identity.park_on {
        Some(on) => Tile {
            id: "parking",
            title: "Parking",
            state: State::NeedsAction,
            value: days_text(days_left(i.now, on)),
            detail: texts::fill(texts::PARK_WARNING, on.date()),
            action: Some(Action::AddKey),
        },
        None => Tile {
            id: "parking",
            title: "Parking",
            state: State::Ok,
            value: "Not at risk".into(),
            detail: "You have a valid key.".into(),
            action: None,
        },
    }
}

/// The notices still inside the window: `ended_at + days` is after `now`.
fn org_notices_shown<'a>(i: &'a DashboardInputs<'_>) -> Vec<&'a EndedOrg> {
    let days = time::Duration::days(i64::from(i.org_notice_days));
    i.org_notices
        .iter()
        .filter(|e| i.org_notice_days > 0 && i.now < e.ended_at + days)
        .collect()
}

/// `2026-11-20 08:30:00`, in UTC.
fn day_time(t: OffsetDateTime) -> String {
    t.to_offset(time::UtcOffset::UTC)
        .format(format_description!(
            "[year]-[month]-[day] [hour]:[minute]:[second]"
        ))
        .unwrap_or_default()
}

/// One notice of the organisations tile, its dates UTC and labelled. A removal names its reason
/// and, for cause, the time from which the organisation no longer vouches (FTR-036).
fn org_notice_line(e: &EndedOrg) -> String {
    let on = day(e.ended_at);
    let org = &e.org_name;
    match e.state {
        OrgEnd::Removed => match e.reason.unwrap_or(RemovalReason::Removed) {
            RemovalReason::Removed => format!("{org} removed you on {on} (UTC)."),
            RemovalReason::Left => format!("{org} recorded that you left on {on} (UTC)."),
            RemovalReason::Ended => {
                format!("{org} removed you on {on} (UTC) because your identity ended.")
            }
            RemovalReason::ForCause => format!(
                "{org} removed you for cause on {on} (UTC). From {} UTC it no longer vouches \
                 for work you signed as its member. This is public.",
                day_time(e.vouched_until.unwrap_or(e.ended_at))
            ),
        },
        OrgEnd::Disabling => format!("{org} started its disabling window on {on} (UTC)."),
        OrgEnd::Parked => format!("{org} was parked on {on} (UTC)."),
        OrgEnd::Retired => format!("{org} was retired on {on} (UTC)."),
        OrgEnd::Disabled => format!("{org} was disabled on {on} (UTC)."),
    }
}

/// The organisations tile (FTR-034): present only while an organisation of the person ended,
/// or removed them, within the notice window.
fn organisations(i: &DashboardInputs<'_>) -> Option<Tile> {
    let shown = org_notices_shown(i);
    if shown.is_empty() {
        return None;
    }
    let removals = shown.iter().any(|e| e.state == OrgEnd::Removed);
    let value = if removals {
        count(
            shown.len(),
            "change to your organisations",
            "changes to your organisations",
        )
    } else {
        count(shown.len(), "organisation ended", "organisations ended")
    };
    Some(Tile {
        id: "organisations",
        title: "Organisations",
        state: State::NeedsAction,
        value,
        detail: shown
            .iter()
            .map(|e| org_notice_line(e))
            .collect::<Vec<_>>()
            .join(" "),
        action: Some(Action::Link {
            href: "/me/orgs",
            text: "Your organisations",
        }),
    })
}

/// FTR-030 R-8: a warning tile per verified domain whose re-checks fail, naming the domain and
/// the date the proof lapses.
fn domain_failure(f: &DomainFailure) -> Tile {
    Tile {
        id: "domain-proof",
        title: "Verified domain",
        state: State::DueSoon,
        value: f.domain.clone(),
        detail: format!(
            "The checks of {} for {} are failing. The proof lapses on {} unless a check passes.",
            f.domain,
            f.org,
            day(f.lapses)
        ),
        action: None,
    }
}

/// The tiles, attention first (needs action, due soon, in order, none), and within a state in
/// the order two-factor, certificate, key confirmation, parking, bound keys, services; the
/// confirmation and parking tiles only with a binding life. Pure: no I/O, no clock read.
pub(crate) fn build(i: &DashboardInputs<'_>) -> Vec<Tile> {
    let mut tiles = vec![two_factor(i), certificate(i)];
    if let Some(life) = &i.lifecycle {
        tiles.push(confirmation(i, life));
        tiles.push(parking(i, life));
    }
    tiles.push(bound_keys(i));
    tiles.push(services(i));
    tiles.extend(organisations(i));
    tiles.extend(i.domain_failures.iter().map(domain_failure));
    tiles.sort_by_key(|t| rank(t.state));
    tiles
}

#[cfg(test)]
mod tests {
    use askama::Template;
    use sigillr_model::{Bound, Fingerprint, Issuer, KeyStatus, KeyType, OpSeq};
    use time::Duration;
    use time::macros::datetime;

    use super::*;

    const NOW: OffsetDateTime = datetime!(2026-06-01 00:00 UTC);

    fn fp(n: u8) -> Fingerprint {
        format!("sha256:{}", format!("{n:02x}").repeat(32))
            .parse()
            .unwrap()
    }

    fn key(n: u8, usage: KeyUsage, end: Option<OffsetDateTime>, revoked: bool) -> KeyRecord {
        KeyRecord {
            fingerprint: fp(n),
            key_type: KeyType::X509,
            usage,
            algorithm: "ed25519".into(),
            public_key: String::new(),
            not_before: NOW - Duration::days(400),
            not_after: end,
            issuer: Issuer::SelfSigned,
            status: if revoked {
                KeyStatus::Revoked
            } else {
                KeyStatus::Active
            },
            bound: Bound {
                at: NOW - Duration::days(400),
                op: OpSeq::FIRST,
            },
            binding_until: None,
            revoked: None,
            subkeys: Vec::new(),
        }
    }

    fn inputs(keys: &[KeyRecord]) -> DashboardInputs<'_> {
        DashboardInputs {
            keys,
            live_grants: Some(1),
            second_factor_missing: false,
            lifecycle: None,
            domain_failures: Vec::new(),
            now: NOW,
            org_notices: &[],
            org_notice_days: 30,
        }
    }

    fn ended(name: &str, state: OrgEnd, days_ago: i64) -> EndedOrg {
        EndedOrg {
            org_user_id: sigillr_model::UserId::from_registry(name).unwrap(),
            org_name: name.to_owned(),
            state,
            ended_at: NOW - Duration::days(days_ago),
            reason: (state == OrgEnd::Removed).then_some(RemovalReason::Removed),
            vouched_until: None,
        }
    }

    fn removal(name: &str, reason: RemovalReason, vouched_until: OffsetDateTime) -> EndedOrg {
        EndedOrg {
            reason: Some(reason),
            vouched_until: Some(vouched_until),
            ..ended(name, OrgEnd::Removed, 10)
        }
    }

    /// FTR-036 R-4: a removal for cause names the reason, the UTC date and the UTC time from
    /// which the organisation no longer vouches.
    #[test]
    fn removal_notice_names_cause_and_effective_time() {
        let notices = [removal(
            "acme",
            RemovalReason::ForCause,
            NOW - Duration::days(14) + Duration::hours(3),
        )];
        let i = DashboardInputs {
            org_notices: &notices,
            ..inputs(&[])
        };
        let tiles = build(&i);
        let t = tile(&tiles, "organisations");
        let on = day(NOW - Duration::days(10));
        let from = day_time(NOW - Duration::days(14) + Duration::hours(3));
        assert_eq!(
            t.detail,
            format!(
                "acme removed you for cause on {on} (UTC). From {from} UTC it no longer vouches \
                 for work you signed as its member. This is public."
            )
        );
    }

    /// FTR-036 R-4: any other reason names the reason and the UTC date, and no time.
    #[test]
    fn removal_notice_names_reason_without_time_otherwise() {
        let at = NOW - Duration::days(10);
        let on = day(at);
        for (reason, want) in [
            (
                RemovalReason::Removed,
                format!("acme removed you on {on} (UTC)."),
            ),
            (
                RemovalReason::Left,
                format!("acme recorded that you left on {on} (UTC)."),
            ),
            (
                RemovalReason::Ended,
                format!("acme removed you on {on} (UTC) because your identity ended."),
            ),
        ] {
            let notices = [removal("acme", reason, at)];
            let i = DashboardInputs {
                org_notices: &notices,
                ..inputs(&[])
            };
            let tiles = build(&i);
            let t = tile(&tiles, "organisations");
            assert_eq!(t.detail, want, "{reason}");
            assert!(!t.detail.contains("vouches"));
        }
    }

    /// FTR-034 R-4.
    #[test]
    fn organisations_tile_names_org_and_state() {
        let notices = [
            ended("acme", OrgEnd::Parked, 2),
            ended("beta", OrgEnd::Retired, 3),
            ended("gamma", OrgEnd::Disabled, 4),
        ];
        let i = DashboardInputs {
            org_notices: &notices,
            ..inputs(&[])
        };
        let tiles = build(&i);
        let t = tile(&tiles, "organisations");
        assert_eq!(t.state, State::NeedsAction);
        assert_eq!(t.value, "3 organisations ended");
        assert!(
            t.detail.contains("acme was parked on 2026-05-30"),
            "{}",
            t.detail
        );
        assert!(
            t.detail.contains("beta was retired on 2026-05-29"),
            "{}",
            t.detail
        );
        assert!(
            t.detail.contains("gamma was disabled on 2026-05-28"),
            "{}",
            t.detail
        );
        assert_eq!(t.link(), Some(("/me/orgs", "Your organisations")));
        // No notice: no tile.
        assert!(build(&inputs(&[])).iter().all(|t| t.id != "organisations"));
    }

    /// FTR-034 R-4.
    #[test]
    fn organisations_tile_ends_after_the_window() {
        let notices = [
            ended("acme", OrgEnd::Parked, 30),
            ended("beta", OrgEnd::Retired, 29),
        ];
        let i = DashboardInputs {
            org_notices: &notices,
            ..inputs(&[])
        };
        let tiles = build(&i);
        let t = tile(&tiles, "organisations");
        assert_eq!(t.value, "1 organisation ended");
        assert!(!t.detail.contains("acme"), "{}", t.detail);
        let i = DashboardInputs {
            org_notices: &notices[..1],
            ..inputs(&[])
        };
        assert!(build(&i).iter().all(|t| t.id != "organisations"));
        let i = DashboardInputs {
            org_notices: &notices,
            org_notice_days: 0,
            ..inputs(&[])
        };
        assert!(build(&i).iter().all(|t| t.id != "organisations"));
    }

    /// FTR-034 R-12.
    #[test]
    fn organisations_tile_names_a_removal() {
        let notices = [ended("acme", OrgEnd::Removed, 10)];
        let i = DashboardInputs {
            org_notices: &notices,
            ..inputs(&[])
        };
        let tiles = build(&i);
        let t = tile(&tiles, "organisations");
        assert!(
            t.detail.contains("acme removed you on 2026-05-22"),
            "{}",
            t.detail
        );
        assert_eq!(t.value, "1 change to your organisations");
        let both = [
            ended("acme", OrgEnd::Removed, 10),
            ended("beta", OrgEnd::Parked, 1),
        ];
        let i = DashboardInputs {
            org_notices: &both,
            ..inputs(&[])
        };
        let tiles = build(&i);
        assert_eq!(
            tile(&tiles, "organisations").value,
            "2 changes to your organisations"
        );
    }

    /// FTR-034 R-12: the removal notice follows the same setting and window.
    #[test]
    fn removal_notice_uses_the_same_setting() {
        let notices = [
            ended("acme", OrgEnd::Removed, 10),
            ended("beta", OrgEnd::Parked, 10),
        ];
        for days in [0, 5] {
            let i = DashboardInputs {
                org_notices: &notices,
                org_notice_days: days,
                ..inputs(&[])
            };
            assert!(build(&i).iter().all(|t| t.id != "organisations"), "{days}");
        }
        let i = DashboardInputs {
            org_notices: &notices,
            org_notice_days: 11,
            ..inputs(&[])
        };
        assert!(build(&i).iter().any(|t| t.id == "organisations"));
    }

    fn tile<'a>(tiles: &'a [Tile], id: &str) -> &'a Tile {
        tiles
            .iter()
            .find(|t| t.id == id)
            .unwrap_or_else(|| panic!("{id}"))
    }

    /// R-8: the tiles of the Design's table, with their values and actions, attention first.
    #[test]
    fn dashboard_tiles_from_identity_data() {
        // one login key ending in 60 days: due soon; no second factor; one service
        let keys = [key(
            1,
            KeyUsage::Login,
            Some(NOW + Duration::days(60)),
            false,
        )];
        let mut i = inputs(&keys);
        i.second_factor_missing = true;
        let tiles = build(&i);
        let ids: Vec<&str> = tiles.iter().map(|t| t.id).collect();
        assert_eq!(ids, ["two-factor", "certificate", "keys", "services"]);
        let t = tile(&tiles, "two-factor");
        assert_eq!(
            (t.state, t.value.as_str()),
            (State::NeedsAction, "Not set up")
        );
        assert_eq!(t.link(), Some(("/me/2fa", "Set up two-factor")));
        let c = tile(&tiles, "certificate");
        assert_eq!(
            (c.state, c.value.as_str()),
            (State::DueSoon, "60 days left")
        );
        assert_eq!(c.detail, "This certificate ends on 2026-07-31.");
        assert!(c.add_key());
        let k = tile(&tiles, "keys");
        assert_eq!((k.state, k.value.as_str()), (State::Ok, "1 key"));
        assert_eq!(
            k.detail,
            "1 login, 0 signing. A second login key keeps you in if this certificate is lost."
        );
        assert!(k.add_key());
        let s = tile(&tiles, "services");
        assert_eq!((s.state, s.value.as_str()), (State::Ok, "1 service"));
        assert_eq!(s.link(), Some(("/me/authorisations", "Review them")));

        // 61 days: in order, and the order puts the in-order tiles after the two-factor one
        let keys = [key(
            1,
            KeyUsage::Login,
            Some(NOW + Duration::days(61)),
            false,
        )];
        let tiles = build(&inputs(&keys));
        let c = tile(&tiles, "certificate");
        assert_eq!((c.state, c.value.as_str()), (State::Ok, "Until 2026-08-01"));
        assert_eq!(c.detail, "Your certificates are valid.");
        assert_eq!(c.action, None);

        // renewed: one active key ending in 300 days, one unrevoked key that ended yesterday
        let keys = [
            key(1, KeyUsage::Login, Some(NOW + Duration::days(300)), false),
            key(2, KeyUsage::Login, Some(NOW - Duration::days(1)), false),
            key(3, KeyUsage::Signing, None, false),
        ];
        let tiles = build(&inputs(&keys));
        let c = tile(&tiles, "certificate");
        assert_eq!(c.state, State::Ok);
        assert!(
            c.detail.ends_with(&format!(
                "The certificate {} has ended; revoke it when you no longer need it.",
                short(&fp(2))
            )),
            "{}",
            c.detail
        );
        let k = tile(&tiles, "keys");
        assert_eq!(
            (k.value.as_str(), k.detail.as_str()),
            (
                "2 keys",
                "1 login, 1 signing. A second login key keeps you in if this certificate is lost."
            )
        );

        // no active login key: needs action; a revoked key is not "ended"
        let keys = [
            key(1, KeyUsage::Login, Some(NOW - Duration::days(1)), false),
            key(2, KeyUsage::Login, Some(NOW + Duration::days(30)), true),
        ];
        let tiles = build(&inputs(&keys));
        assert_eq!(tiles[0].id, "certificate");
        let c = &tiles[0];
        assert_eq!((c.state, c.value.as_str()), (State::NeedsAction, "Ended"));
        assert!(
            c.detail
                .starts_with("Add a key from a current certificate.")
        );
        assert_eq!(c.detail.matches("has ended").count(), 1);
        assert_eq!(tile(&tiles, "keys").state, State::None);

        // no end date
        let keys = [key(1, KeyUsage::Login, None, false)];
        let tiles = build(&inputs(&keys));
        let c = tile(&tiles, "certificate");
        assert_eq!((c.state, c.value.as_str()), (State::None, "No end date"));

        // services: none, unreadable, several
        let keys = [key(1, KeyUsage::Login, None, false)];
        let mut i = inputs(&keys);
        i.live_grants = Some(0);
        let s = build(&i).into_iter().find(|t| t.id == "services").unwrap();
        assert_eq!(
            (s.state, s.value.as_str(), s.action),
            (State::None, "None", None)
        );
        i.live_grants = None;
        let s = build(&i).into_iter().find(|t| t.id == "services").unwrap();
        assert_eq!(
            (s.state, s.value.as_str()),
            (State::None, "Not available now")
        );
        assert_eq!(s.detail, "Open authorised services to try again.");
        assert_eq!(s.link(), Some(("/me/authorisations", "Review them")));
        i.live_grants = Some(3);
        let s = build(&i).into_iter().find(|t| t.id == "services").unwrap();
        assert_eq!(s.value, "3 services");

        // attention first, then the table's order within a state
        let keys = [key(1, KeyUsage::Login, None, false)];
        let mut i = inputs(&keys);
        i.live_grants = None;
        let ids: Vec<&str> = build(&i).iter().map(|t| t.id).collect();
        assert_eq!(ids, ["two-factor", "keys", "certificate", "services"]);
    }

    #[test]
    fn days_left_rounds_up() {
        assert_eq!(days_left(NOW, NOW), 0);
        assert_eq!(days_left(NOW, NOW - Duration::days(3)), 0);
        assert_eq!(days_left(NOW, NOW + Duration::seconds(1)), 1);
        assert_eq!(days_left(NOW, NOW + Duration::days(1)), 1);
        assert_eq!(
            days_left(NOW, NOW + Duration::days(1) + Duration::seconds(1)),
            2
        );
        assert_eq!(days_left(NOW, NOW + Duration::days(60)), 60);
    }

    #[derive(Template)]
    #[template(
        source = r#"<ul class="ui-tiles">{% for t in tiles %}{% include "partials/tile.html" %}{% endfor %}</ul>"#,
        ext = "html"
    )]
    struct Tiles {
        tiles: Vec<Tile>,
        open_csrf: String,
    }

    /// R-10: every state has its own word and icon shape, and a tile shows both, never the
    /// colour alone.
    #[test]
    fn dashboard_states_carry_words_and_icons() {
        for (n, a) in State::ALL.iter().enumerate() {
            assert!(!a.word().is_empty());
            assert!(a.icon().starts_with("<svg aria-hidden=\"true\""), "{a:?}");
            for b in &State::ALL[n + 1..] {
                assert_ne!(a.word(), b.word());
                assert_ne!(a.icon(), b.icon());
            }
        }
        let tiles = State::ALL
            .iter()
            .map(|s| Tile {
                id: "probe",
                title: "Probe",
                state: *s,
                value: "v".into(),
                detail: "d".into(),
                action: Some(Action::AddKey),
            })
            .collect();
        let html = Tiles {
            tiles,
            open_csrf: "c".into(),
        }
        .render()
        .unwrap();
        for s in State::ALL {
            assert!(
                html.contains(&format!("<span>{}</span>", s.word())),
                "{html}"
            );
            assert!(html.contains(s.icon()), "{html}");
            assert!(html.contains(&format!("class=\"{}\"", s.tile())), "{html}");
        }
        assert!(html.contains("action=\"/me/keys/tickets\""));
    }

    /// R-9: the confirmation and parking tiles quote `binding::texts`, from a `Lifecycle` that
    /// FTR-022's `key_life` and `identity_life` build under a non-default configuration.
    #[test]
    fn binding_and_parking_tiles_follow_lifecycle() {
        use sigillr_account::binding::{LifecycleConfig, identity_life, key_life};
        use sigillr_model::LifecyclePolicy;
        use time::macros::date;

        let cfg = LifecycleConfig {
            binding_life: Duration::days(100),
            confirm_window: Duration::days(20),
            park_after: Duration::days(50),
            ..LifecycleConfig::default()
        };
        let policy = LifecyclePolicy {
            legacy_binding_until: NOW + Duration::days(100),
            binding_life_days: 100,
            confirm_window_days: 20,
            park_after_days: 50,
            written: NOW - Duration::days(200),
        };
        let bound_until = |n: u8, until: OffsetDateTime| {
            let mut k = key(n, KeyUsage::Login, None, false);
            k.binding_until = Some(until);
            k
        };
        let life = |keys: &[KeyRecord]| Lifecycle {
            keys: keys
                .iter()
                .map(|k| (k.fingerprint, key_life(k, Some(&policy), NOW, &cfg)))
                .collect(),
            identity: identity_life(keys, Some(&policy), NOW, &cfg),
            confirmed: None,
        };

        // a key whose binding ends in 15 days, inside the 20-day window: due soon
        let keys = [bound_until(1, NOW + Duration::days(15))];
        let mut i = inputs(&keys);
        i.lifecycle = Some(life(&keys));
        let tiles = build(&i);
        let c = tile(&tiles, "confirmation");
        assert_eq!(
            (c.state, c.value.as_str()),
            (State::DueSoon, "15 days left")
        );
        assert_eq!(
            c.detail,
            texts::fill(texts::DUE_OTHER_KEY, date!(2026 - 06 - 16))
        );
        assert_eq!(c.link(), Some(("/me#keys", "See your keys")));
        let p = tile(&tiles, "parking");
        assert_eq!((p.state, p.value.as_str()), (State::Ok, "Not at risk"));

        // the only key lapsed 5 days ago: needs action, and parking in 50 - 5 = 45 days
        let keys = [bound_until(2, NOW - Duration::days(5))];
        let mut i = inputs(&keys);
        i.lifecycle = Some(life(&keys));
        let tiles = build(&i);
        let c = tile(&tiles, "confirmation");
        assert_eq!((c.state, c.value.as_str()), (State::NeedsAction, "Lapsed"));
        assert!(
            c.detail.contains(&short(&fp(2)))
                && c.detail
                    .contains(&texts::fill(texts::LAPSED, date!(2026 - 05 - 27))),
            "{}",
            c.detail
        );
        assert_eq!(c.link(), Some(("/me#keys", "See your keys")));
        let p = tile(&tiles, "parking");
        assert_eq!(
            (p.state, p.value.as_str()),
            (State::NeedsAction, "45 days left")
        );
        assert_eq!(
            p.detail,
            texts::fill(texts::PARK_WARNING, date!(2026 - 07 - 16))
        );
        assert!(p.add_key());

        // a key bound well beyond the window, confirmed by this login: in order
        let keys = [bound_until(3, NOW + Duration::days(90))];
        let mut i = inputs(&keys);
        let mut l = life(&keys);
        l.confirmed = Some(NOW + Duration::days(90));
        i.lifecycle = Some(l);
        let tiles = build(&i);
        let c = tile(&tiles, "confirmation");
        assert_eq!((c.state, c.value.as_str()), (State::Ok, "Until 2026-08-30"));
        assert_eq!(
            c.detail,
            texts::fill(texts::CONFIRMED, date!(2026 - 08 - 30))
        );
        assert_eq!(c.action, None);

        // no binding life on the instance: both tiles are absent
        let i = inputs(&keys);
        let ids: Vec<&str> = build(&i).iter().map(|t| t.id).collect();
        assert!(
            !ids.contains(&"confirmation") && !ids.contains(&"parking"),
            "{ids:?}"
        );
    }
}
