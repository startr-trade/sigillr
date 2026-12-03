//! Membership questions (FTR-036): is an identity a member of an organisation now
//! ([`crate::Client::member_now`]), and was it one at a trusted time (`member_at`, with the
//! `trusted-time` feature). A membership claim about the past is judged only at a time that
//! verification made, never at a date the signer chose. Every time is UTC.

use time::OffsetDateTime;

use crate::answer::Source;
use crate::wire::{MembershipSpans, RemovalReason};

/// Whether an identity is listed in an organisation now (R-6).
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemberNow {
    /// True when the identity lookup lists the organisation among its memberships.
    pub member: bool,
    /// When the current membership began, when there is one.
    pub since: Option<OffsetDateTime>,
    /// Whether the member holds the admin role.
    pub admin: bool,
    /// The registry commit the answer was read at (empty when a not-found answer named none).
    pub registry_commit: String,
    /// When the answer was computed.
    pub checked_at: OffsetDateTime,
    /// The online service or a mirror.
    pub source: Source,
}

/// Whether an identity was a member of an organisation at a trusted time, and if not, why
/// (R-12).
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemberAtVerdict {
    /// One membership covers the whole interval of the time, before its vouching ended.
    Member {
        /// When that membership began.
        since: OffsetDateTime,
    },
    /// The identity never was a member (as far as the registry records).
    NeverMember,
    /// The identity joined only after the time began.
    NotYetMember {
        /// When it joined.
        joined: OffsetDateTime,
    },
    /// The membership had ended (or ended within the time's interval).
    Ended {
        /// When it ended.
        at: OffsetDateTime,
        /// Why.
        reason: RemovalReason,
    },
    /// The organisation removed the member for cause and stopped vouching before the time
    /// ended.
    VouchingWithdrawn {
        /// The effective time from which it no longer vouches.
        from: OffsetDateTime,
    },
}

impl std::fmt::Display for MemberAtVerdict {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let utc = |t: &OffsetDateTime| {
            t.format(&time::format_description::well_known::Rfc3339)
                .unwrap_or_default()
        };
        match self {
            MemberAtVerdict::Member { since } => write!(f, "a member since {}", utc(since)),
            MemberAtVerdict::NeverMember => f.write_str("never a member"),
            MemberAtVerdict::NotYetMember { joined } => {
                write!(f, "not yet a member: joined {}", utc(joined))
            }
            MemberAtVerdict::Ended { at, reason } => {
                write!(f, "the membership ended {} ({reason})", utc(at))
            }
            MemberAtVerdict::VouchingWithdrawn { from } => write!(
                f,
                "the organisation stopped vouching from {} (removed for cause)",
                utc(from)
            ),
        }
    }
}

/// Why spans cannot judge a time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(not(feature = "trusted-time"), allow(dead_code))]
pub(crate) enum AtRefusal {
    /// A forge time of another organisation.
    WrongOrg,
    /// The answer was truncated and the time is older than the oldest span it holds.
    SpansTruncated,
}

/// The rule of R-12 over the interval `[lo, hi]` of a trusted time; `forge_org` is the
/// organisation a forge time holds for. Intervals are half-open at the end: a member removed at
/// `to` is not a member at `to`.
#[cfg_attr(not(feature = "trusted-time"), allow(dead_code))]
pub(crate) fn verdict_at(
    s: &MembershipSpans,
    lo: OffsetDateTime,
    hi: OffsetDateTime,
    forge_org: Option<&str>,
) -> Result<MemberAtVerdict, AtRefusal> {
    if let Some(o) = forge_org
        && !o.eq_ignore_ascii_case(&s.org_user_id)
    {
        return Err(AtRefusal::WrongOrg);
    }
    // 1. The current membership began at or before the interval.
    if let Some(c) = &s.current
        && c.since <= lo
    {
        return Ok(MemberAtVerdict::Member { since: c.since });
    }
    // 2. An ended span covers the interval before its vouching ended (the newest such).
    if let Some(sp) = s
        .spans
        .iter()
        .filter(|sp| sp.from <= lo && hi < sp.vouched_until && hi < sp.to)
        .max_by_key(|sp| sp.to)
    {
        return Ok(MemberAtVerdict::Member { since: sp.from });
    }
    // 3. A span covers the interval's start but not its end, or its vouching ended.
    if let Some(sp) = s
        .spans
        .iter()
        .filter(|sp| sp.from <= lo && lo < sp.to)
        .max_by_key(|sp| sp.to)
    {
        if sp.reason == RemovalReason::ForCause && hi >= sp.vouched_until {
            return Ok(MemberAtVerdict::VouchingWithdrawn {
                from: sp.vouched_until,
            });
        }
        return Ok(MemberAtVerdict::Ended {
            at: sp.to,
            reason: sp.reason,
        });
    }
    // Nothing returned covers the start: an older span might, if the answer was cut.
    if s.truncated
        && s.spans
            .iter()
            .map(|sp| sp.from)
            .min()
            .is_none_or(|f| lo < f)
    {
        return Err(AtRefusal::SpansTruncated);
    }
    let starts = s
        .spans
        .iter()
        .map(|sp| sp.from)
        .chain(s.current.as_ref().map(|c| c.since));
    let first_after = starts.filter(|t| *t > lo).min();
    // A membership that starts inside the interval.
    if let Some(joined) = first_after.filter(|t| *t <= hi) {
        return Ok(MemberAtVerdict::NotYetMember { joined });
    }
    // 4. The newest span that ended at or before the interval.
    if let Some(sp) = s
        .spans
        .iter()
        .filter(|sp| sp.to <= lo)
        .max_by_key(|sp| sp.to)
    {
        return Ok(MemberAtVerdict::Ended {
            at: sp.to,
            reason: sp.reason,
        });
    }
    match first_after {
        Some(joined) => Ok(MemberAtVerdict::NotYetMember { joined }),
        None => Ok(MemberAtVerdict::NeverMember),
    }
}

#[cfg(test)]
mod tests {
    use time::Duration;

    use super::*;
    use crate::wire::{CurrentMembership, EndedHow, IdentityStatus, Span};

    /// 2026-01-01T00:00:00Z plus `n` days.
    fn d(n: i64) -> OffsetDateTime {
        OffsetDateTime::from_unix_timestamp(1_767_225_600).expect("t0") + Duration::days(n)
    }

    fn span(from: i64, to: i64, reason: RemovalReason, vouched: Option<i64>) -> Span {
        Span {
            from: d(from),
            to: d(to),
            how: match reason {
                RemovalReason::Left => EndedHow::Left,
                RemovalReason::Ended => EndedHow::Ended,
                _ => EndedHow::Removed,
            },
            reason,
            vouched_until: d(vouched.unwrap_or(to)),
        }
    }

    fn spans(current: Option<i64>, ended: Vec<Span>) -> MembershipSpans {
        MembershipSpans {
            org_user_id: "acme".into(),
            org_status: IdentityStatus::Active,
            user_id: "alice".into(),
            current: current.map(|c| CurrentMembership {
                since: d(c),
                admin: false,
            }),
            spans: ended,
            truncated: false,
            registry_commit: "0".repeat(40),
            checked_at: d(400),
            cache_max_age: 60,
            instance: "https://sigillr.test".into(),
            mirror: None,
        }
    }

    fn at(s: &MembershipSpans, day: i64) -> MemberAtVerdict {
        verdict_at(s, d(day), d(day), None).expect("a verdict")
    }

    /// FTR-036 R-12: inside a span, current or ended, the identity was a member.
    #[test]
    fn member_at_inside_span_is_member() {
        let s = spans(Some(10), vec![]);
        assert_eq!(at(&s, 20), MemberAtVerdict::Member { since: d(10) });
        assert_eq!(at(&s, 10), MemberAtVerdict::Member { since: d(10) });
        let s = spans(None, vec![span(10, 50, RemovalReason::Removed, None)]);
        assert_eq!(at(&s, 30), MemberAtVerdict::Member { since: d(10) });
    }

    /// FTR-036 R-12: at or after the removal, the membership had ended, with its reason.
    #[test]
    fn member_at_after_removal_is_not_member() {
        let s = spans(None, vec![span(10, 50, RemovalReason::Removed, None)]);
        let ended = MemberAtVerdict::Ended {
            at: d(50),
            reason: RemovalReason::Removed,
        };
        assert_eq!(at(&s, 50), ended, "not a member at `to`");
        assert_eq!(at(&s, 80), ended);
        let s = spans(None, vec![span(10, 50, RemovalReason::Left, None)]);
        assert_eq!(
            at(&s, 60),
            MemberAtVerdict::Ended {
                at: d(50),
                reason: RemovalReason::Left
            }
        );
    }

    /// FTR-036 R-12: after a for-cause effective time, even before the removal, the
    /// organisation no longer vouches.
    #[test]
    fn member_at_after_for_cause_effective_time_is_not_member() {
        let s = spans(None, vec![span(10, 50, RemovalReason::ForCause, Some(30))]);
        assert_eq!(at(&s, 29), MemberAtVerdict::Member { since: d(10) });
        let withdrawn = MemberAtVerdict::VouchingWithdrawn { from: d(30) };
        assert_eq!(at(&s, 30), withdrawn);
        assert_eq!(at(&s, 40), withdrawn);
        assert_eq!(
            at(&s, 60),
            MemberAtVerdict::Ended {
                at: d(50),
                reason: RemovalReason::ForCause
            }
        );
    }

    /// FTR-036 R-12: before the identity joined, it was not yet a member; with no span at all,
    /// never a member.
    #[test]
    fn member_at_before_join_is_not_member() {
        let s = spans(Some(10), vec![]);
        assert_eq!(at(&s, 5), MemberAtVerdict::NotYetMember { joined: d(10) });
        let s = spans(None, vec![span(10, 50, RemovalReason::Removed, None)]);
        assert_eq!(at(&s, 5), MemberAtVerdict::NotYetMember { joined: d(10) });
        assert_eq!(at(&spans(None, vec![]), 5), MemberAtVerdict::NeverMember);
    }

    /// FTR-036 R-12: the whole interval must lie inside one span, before its vouching ended.
    #[test]
    fn member_at_needs_the_whole_interval() {
        let s = spans(None, vec![span(10, 50, RemovalReason::Removed, None)]);
        assert_eq!(
            verdict_at(&s, d(5), d(15), None),
            Ok(MemberAtVerdict::NotYetMember { joined: d(10) })
        );
        assert_eq!(
            verdict_at(&s, d(45), d(55), None),
            Ok(MemberAtVerdict::Ended {
                at: d(50),
                reason: RemovalReason::Removed
            })
        );
        assert_eq!(
            verdict_at(&s, d(20), d(40), None),
            Ok(MemberAtVerdict::Member { since: d(10) })
        );
        let cause = spans(None, vec![span(10, 50, RemovalReason::ForCause, Some(30))]);
        assert_eq!(
            verdict_at(&cause, d(25), d(35), None),
            Ok(MemberAtVerdict::VouchingWithdrawn { from: d(30) })
        );
        let now = spans(Some(10), vec![]);
        assert_eq!(
            verdict_at(&now, d(5), d(15), None),
            Ok(MemberAtVerdict::NotYetMember { joined: d(10) })
        );
        // A forge time holds for its own organisation only.
        assert_eq!(
            verdict_at(&now, d(20), d(20), Some("other")),
            Err(AtRefusal::WrongOrg)
        );
        assert_eq!(
            verdict_at(&now, d(20), d(20), Some("ACME")),
            Ok(MemberAtVerdict::Member { since: d(10) })
        );
    }

    /// FTR-036 R-12: after leaving and joining again, the new membership counts from its start;
    /// the gap between them does not.
    #[test]
    fn member_at_after_rejoining_is_member() {
        let s = spans(Some(70), vec![span(10, 50, RemovalReason::Left, None)]);
        assert_eq!(at(&s, 80), MemberAtVerdict::Member { since: d(70) });
        assert_eq!(at(&s, 30), MemberAtVerdict::Member { since: d(10) });
        assert_eq!(
            at(&s, 60),
            MemberAtVerdict::Ended {
                at: d(50),
                reason: RemovalReason::Left
            }
        );
        let twice = spans(
            None,
            vec![
                span(70, 90, RemovalReason::Removed, None),
                span(10, 50, RemovalReason::Left, None),
            ],
        );
        assert_eq!(at(&twice, 75), MemberAtVerdict::Member { since: d(70) });
        let mut cut = spans(None, vec![span(70, 90, RemovalReason::Removed, None)]);
        cut.truncated = true;
        assert_eq!(
            verdict_at(&cut, d(30), d(30), None),
            Err(AtRefusal::SpansTruncated)
        );
        assert_eq!(at(&cut, 80), MemberAtVerdict::Member { since: d(70) });
    }

    /// FTR-036 R-12: a member whose identity ended was a member until it ended.
    #[test]
    fn member_at_identity_ended_span() {
        let s = spans(None, vec![span(10, 50, RemovalReason::Ended, None)]);
        assert_eq!(at(&s, 49), MemberAtVerdict::Member { since: d(10) });
        assert_eq!(
            at(&s, 50),
            MemberAtVerdict::Ended {
                at: d(50),
                reason: RemovalReason::Ended
            }
        );
    }
}
