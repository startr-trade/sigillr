//! Why a membership ended, and until when the organisation vouched for the member (FTR-036).
//!
//! Pure rules shared by the account write path, the index projection, the mirror and the tests, so
//! that every reader derives the same reason and vouching end from the same registry ops. Every
//! time here is UTC.

use time::format_description::BorrowedFormatItem;
use time::{Date, OffsetDateTime, PrimitiveDateTime, UtcOffset};

use crate::{Fingerprint, OpRecord, Value};

/// `member-leave`: the member left on their own.
const MEMBER_LEAVE: &str = "member-leave";
/// `member-remove`: an admin removed one member.
const MEMBER_REMOVE: &str = "member-remove";
/// `member-remove-batch`: an admin removed several members in one op.
const MEMBER_REMOVE_BATCH: &str = "member-remove-batch";

/// `forge-key-set`: an organisation designates (or withdraws) one of its SSH signing keys for its
/// forge. Detail `{forge_key: <fingerprint>, forge: true|false, acting?}`.
pub const FORGE_KEY_SET: &str = "forge-key-set";
/// At most this many keys are designated for an organisation's forge at once.
pub const FORGE_KEYS_MAX: usize = 4;

/// Why a membership ended. Text: `left`, `removed`, `ended`, `for_cause`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RemovalReason {
    /// The member left (or an admin recorded that they left).
    Left,
    /// An admin removed the member.
    Removed,
    /// The member's identity ended.
    Ended,
    /// An admin removed the member for cause.
    ForCause,
}

impl RemovalReason {
    /// Every reason, in the order the forms list them.
    pub const ALL: [RemovalReason; 4] = [
        RemovalReason::Removed,
        RemovalReason::Left,
        RemovalReason::Ended,
        RemovalReason::ForCause,
    ];

    /// The word written to the registry and the API.
    pub fn as_str(self) -> &'static str {
        match self {
            RemovalReason::Left => "left",
            RemovalReason::Removed => "removed",
            RemovalReason::Ended => "ended",
            RemovalReason::ForCause => "for_cause",
        }
    }

    /// The reason a word names, if any.
    pub fn parse(s: &str) -> Option<RemovalReason> {
        match s {
            "left" => Some(RemovalReason::Left),
            "removed" => Some(RemovalReason::Removed),
            "ended" => Some(RemovalReason::Ended),
            "for_cause" => Some(RemovalReason::ForCause),
            _ => None,
        }
    }
}

impl std::fmt::Display for RemovalReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// What a removal op says about its end.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Removal {
    /// Why the membership ended.
    pub reason: RemovalReason,
    /// For cause only: the UTC time from which the organisation stopped vouching.
    pub effective_from: Option<OffsetDateTime>,
}

/// Why an effective time was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum EffectiveTimeError {
    /// The input carries an offset other than `Z`.
    #[error("the time must be UTC: a date (YYYY-MM-DD) or a date and time ending in Z")]
    NotUtc,
    /// The input is neither a date nor an RFC 3339 date-time at second precision.
    #[error("the time must be a date (YYYY-MM-DD) or a date and time ending in Z")]
    Malformed,
    /// The time is before the member's current membership began.
    #[error("the time is before the member joined")]
    BeforeJoin {
        /// When the current membership began.
        joined: OffsetDateTime,
    },
    /// The time is after the removal.
    #[error("the time is after the removal")]
    AfterRemoval,
    /// An effective time was given with a reason other than for cause.
    #[error("only a removal for cause takes an effective time")]
    OnlyForCause,
}

/// The removal an end op records: `member-leave` → `Left`; `member-remove` /
/// `member-remove-batch` → `detail.reason` (absent or unknown → `Removed`) and
/// `detail.effective_from` only when the reason is `ForCause` and the value parses as RFC 3339 UTC
/// (otherwise `None`). Any other op reads as `Removed`. Never fails: a registry op is already
/// published.
pub fn removal_of(op: &OpRecord) -> Removal {
    match op.op.as_str() {
        MEMBER_LEAVE => Removal {
            reason: RemovalReason::Left,
            effective_from: None,
        },
        MEMBER_REMOVE | MEMBER_REMOVE_BATCH => {
            let reason = op
                .detail
                .get("reason")
                .and_then(Value::as_str)
                .and_then(RemovalReason::parse)
                .unwrap_or(RemovalReason::Removed);
            let effective_from = match reason {
                RemovalReason::ForCause => op
                    .detail
                    .get("effective_from")
                    .and_then(Value::as_str)
                    .and_then(parse_registry_utc),
                _ => None,
            };
            Removal {
                reason,
                effective_from,
            }
        }
        _ => Removal {
            reason: RemovalReason::Removed,
            effective_from: None,
        },
    }
}

/// Whether a removal op's `reason` or `effective_from` cannot be read as written (an unknown
/// word, or a for-cause time that is not RFC 3339 UTC). `removal_of` still reads such an op; the
/// index logs it once per rebuild.
pub fn removal_unreadable(op: &OpRecord) -> bool {
    if !matches!(op.op.as_str(), MEMBER_REMOVE | MEMBER_REMOVE_BATCH) {
        return false;
    }
    let reason = match op.detail.get("reason") {
        None => return op.detail.get("effective_from").is_some(),
        Some(v) => match v.as_str().and_then(RemovalReason::parse) {
            Some(r) => r,
            None => return true,
        },
    };
    match (reason, op.detail.get("effective_from")) {
        (RemovalReason::ForCause, Some(v)) => v.as_str().and_then(parse_registry_utc).is_none(),
        (RemovalReason::ForCause, None) => false,
        (_, Some(_)) => true,
        (_, None) => false,
    }
}

/// When the organisation stopped vouching: `effective_from` for `ForCause`, else `end`.
pub fn vouched_until(r: &Removal, end: OffsetDateTime) -> OffsetDateTime {
    match (r.reason, r.effective_from) {
        (RemovalReason::ForCause, Some(t)) => t,
        _ => end,
    }
}

fn format(s: &'static str) -> Vec<BorrowedFormatItem<'static>> {
    time::format_description::parse_borrowed::<1>(s).expect("a fixed format description")
}

/// An RFC 3339 time from the registry, accepted only in UTC.
fn parse_registry_utc(s: &str) -> Option<OffsetDateTime> {
    let t = OffsetDateTime::parse(s, &time::format_description::well_known::Rfc3339).ok()?;
    (t.offset() == UtcOffset::UTC && s.ends_with(['Z', 'z'])).then_some(t)
}

/// An admin's input: `YYYY-MM-DD` (→ 00:00:00 UTC) or RFC 3339 ending in `Z` at second precision;
/// another offset → [`EffectiveTimeError::NotUtc`]; fractional seconds or anything else →
/// [`EffectiveTimeError::Malformed`].
pub fn parse_utc_input(s: &str) -> Result<OffsetDateTime, EffectiveTimeError> {
    let s = s.trim();
    if let Ok(d) = Date::parse(s, &format("[year]-[month]-[day]")) {
        return Ok(d.midnight().assume_utc());
    }
    if let Ok(t) =
        PrimitiveDateTime::parse(s, &format("[year]-[month]-[day]T[hour]:[minute]:[second]Z"))
    {
        return Ok(t.assume_utc());
    }
    match OffsetDateTime::parse(s, &time::format_description::well_known::Rfc3339) {
        Ok(_) if s.ends_with(['Z', 'z']) => Err(EffectiveTimeError::Malformed),
        Ok(_) => Err(EffectiveTimeError::NotUtc),
        Err(_) => Err(EffectiveTimeError::Malformed),
    }
}

/// For cause: `span_from <= t <= now`, else `BeforeJoin { joined }` or `AfterRemoval`. Another
/// reason with `Some(t)`: `OnlyForCause`. No time is always accepted (for cause, the removal's own
/// time is taken).
pub fn check_effective_from(
    reason: RemovalReason,
    t: Option<OffsetDateTime>,
    span_from: OffsetDateTime,
    now: OffsetDateTime,
) -> Result<(), EffectiveTimeError> {
    let Some(t) = t else { return Ok(()) };
    if reason != RemovalReason::ForCause {
        return Err(EffectiveTimeError::OnlyForCause);
    }
    if t < span_from {
        return Err(EffectiveTimeError::BeforeJoin { joined: span_from });
    }
    if t > now {
        return Err(EffectiveTimeError::AfterRemoval);
    }
    Ok(())
}

/// The fingerprints whose last `forge-key-set` op says `forge: true`, in the order they were
/// (last) designated. Ops with an unreadable detail are skipped. Pure.
pub fn forge_keys_of(ops: &[OpRecord]) -> Vec<Fingerprint> {
    let mut out: Vec<Fingerprint> = Vec::new();
    for op in ops.iter().filter(|o| o.op.as_str() == FORGE_KEY_SET) {
        let Some(fp) = op
            .detail
            .get("forge_key")
            .and_then(Value::as_str)
            .and_then(|s| s.parse::<Fingerprint>().ok())
        else {
            continue;
        };
        let Some(Value::Bool(forge)) = op.detail.get("forge") else {
            continue;
        };
        out.retain(|f| *f != fp);
        if *forge {
            out.push(fp);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use time::macros::datetime;

    use super::*;
    use crate::{By, Mapping, OpKind, OpSeq, UserId};

    fn op(kind: &'static str, detail: Mapping) -> OpRecord {
        OpRecord {
            seq: OpSeq::new(7),
            op: OpKind::new_static(kind),
            at: datetime!(2026-12-03 10:00:00 UTC),
            user_id: UserId::from_registry("acme").expect("user_id"),
            by: By::User,
            key: None,
            detail,
            prev: None,
        }
    }

    fn removal(reason: Option<&str>, effective_from: Option<&str>) -> OpRecord {
        let mut d = Mapping::new();
        d.insert("member", "alice");
        if let Some(r) = reason {
            d.insert("reason", r);
        }
        if let Some(t) = effective_from {
            d.insert("effective_from", t);
        }
        op("member-remove", d)
    }

    /// FTR-036 R-1: every reason written to a removal op reads back as written.
    #[test]
    fn removal_op_records_reason() {
        for r in RemovalReason::ALL {
            assert_eq!(RemovalReason::parse(r.as_str()), Some(r));
            let got = removal_of(&removal(Some(r.as_str()), None));
            assert_eq!(got.reason, r);
            assert_eq!(got.effective_from, None);
        }
        let mut d = Mapping::new();
        d.insert(
            "members",
            Value::Seq(vec![Value::from("a"), Value::from("b")]),
        );
        d.insert("count", 2_u64);
        d.insert("reason", "for_cause");
        d.insert("effective_from", "2026-11-20T00:00:00Z");
        let got = removal_of(&op("member-remove-batch", d));
        assert_eq!(got.reason, RemovalReason::ForCause);
        assert_eq!(got.effective_from, Some(datetime!(2026-11-20 00:00:00 UTC)));
        assert!(!removal_unreadable(&removal(Some("ended"), None)));
    }

    /// FTR-036 R-1, B-074: an earlier removal op without a reason (or with a word this release
    /// does not know) reads as `removed`, with no effective time.
    #[test]
    fn removal_without_reason_reads_as_removed() {
        let old = removal(None, None);
        assert_eq!(
            removal_of(&old),
            Removal {
                reason: RemovalReason::Removed,
                effective_from: None
            }
        );
        assert!(!removal_unreadable(&old));
        let unknown = removal(Some("expelled"), None);
        assert_eq!(removal_of(&unknown).reason, RemovalReason::Removed);
        assert!(removal_unreadable(&unknown));
        // A for-cause time that is not UTC is not read; a time on another reason is ignored.
        let bad = removal(Some("for_cause"), Some("2026-11-20T00:00:00+02:00"));
        assert_eq!(removal_of(&bad).reason, RemovalReason::ForCause);
        assert_eq!(removal_of(&bad).effective_from, None);
        assert!(removal_unreadable(&bad));
        let stray = removal(Some("removed"), Some("2026-11-20T00:00:00Z"));
        assert_eq!(removal_of(&stray).effective_from, None);
        assert!(removal_unreadable(&stray));
    }

    /// FTR-036 R-1: a member-leave op reads as `left`.
    #[test]
    fn leave_reads_as_left() {
        let mut d = Mapping::new();
        d.insert("member", "alice");
        d.insert("reason", "for_cause");
        let got = removal_of(&op("member-leave", d));
        assert_eq!(got.reason, RemovalReason::Left);
        assert_eq!(got.effective_from, None);
    }

    /// FTR-036 R-2: for cause, the effective time may be earlier than the removal, and it is the
    /// vouching end.
    #[test]
    fn for_cause_effective_time_may_be_earlier_than_removal() {
        let joined = datetime!(2026-01-01 00:00:00 UTC);
        let now = datetime!(2026-12-03 10:00:00 UTC);
        let t = datetime!(2026-11-20 00:00:00 UTC);
        assert_eq!(
            check_effective_from(RemovalReason::ForCause, Some(t), joined, now),
            Ok(())
        );
        assert_eq!(
            check_effective_from(RemovalReason::ForCause, Some(joined), joined, now),
            Ok(())
        );
        assert_eq!(
            check_effective_from(RemovalReason::ForCause, Some(now), joined, now),
            Ok(())
        );
        assert_eq!(
            check_effective_from(RemovalReason::ForCause, None, joined, now),
            Ok(())
        );
        let r = Removal {
            reason: RemovalReason::ForCause,
            effective_from: Some(t),
        };
        assert_eq!(vouched_until(&r, now), t);
    }

    /// FTR-036 R-2: a for-cause time before the current membership began is refused.
    #[test]
    fn for_cause_effective_time_before_join_is_refused() {
        let joined = datetime!(2026-06-01 12:00:00 UTC);
        let now = datetime!(2026-12-03 10:00:00 UTC);
        assert_eq!(
            check_effective_from(
                RemovalReason::ForCause,
                Some(datetime!(2026-06-01 11:59:59 UTC)),
                joined,
                now
            ),
            Err(EffectiveTimeError::BeforeJoin { joined })
        );
    }

    /// FTR-036 R-2: a for-cause time after the removal is refused.
    #[test]
    fn for_cause_effective_time_after_removal_is_refused() {
        let joined = datetime!(2026-06-01 12:00:00 UTC);
        let now = datetime!(2026-12-03 10:00:00 UTC);
        assert_eq!(
            check_effective_from(
                RemovalReason::ForCause,
                Some(datetime!(2026-12-03 10:00:01 UTC)),
                joined,
                now
            ),
            Err(EffectiveTimeError::AfterRemoval)
        );
    }

    /// FTR-036 R-2: any reason but for cause refuses an effective time and takes the end.
    #[test]
    fn effective_time_refused_for_other_reasons() {
        let joined = datetime!(2026-06-01 12:00:00 UTC);
        let now = datetime!(2026-12-03 10:00:00 UTC);
        let t = datetime!(2026-11-20 00:00:00 UTC);
        for r in [
            RemovalReason::Left,
            RemovalReason::Removed,
            RemovalReason::Ended,
        ] {
            assert_eq!(
                check_effective_from(r, Some(t), joined, now),
                Err(EffectiveTimeError::OnlyForCause)
            );
            assert_eq!(check_effective_from(r, None, joined, now), Ok(()));
            let removal = Removal {
                reason: r,
                effective_from: Some(t),
            };
            assert_eq!(vouched_until(&removal, now), now);
        }
    }

    /// FTR-036 R-2: an admin's input is a UTC date or a date-time ending in `Z`.
    #[test]
    fn effective_time_must_be_utc() {
        assert_eq!(
            parse_utc_input("2026-11-20"),
            Ok(datetime!(2026-11-20 00:00:00 UTC))
        );
        assert_eq!(
            parse_utc_input("2026-11-20T08:30:15Z"),
            Ok(datetime!(2026-11-20 08:30:15 UTC))
        );
        assert_eq!(
            parse_utc_input("2026-11-20T08:30:15+01:00"),
            Err(EffectiveTimeError::NotUtc)
        );
        assert_eq!(
            parse_utc_input("2026-11-20T08:30:15+00:00"),
            Err(EffectiveTimeError::NotUtc)
        );
        for bad in [
            "2026-11-20T08:30:15.5Z",
            "2026-11-20 08:30",
            "20/11/2026",
            "",
            "2026-13-01",
            "2026-11-20T08:30Z",
        ] {
            assert_eq!(
                parse_utc_input(bad),
                Err(EffectiveTimeError::Malformed),
                "{bad}"
            );
        }
    }

    fn forge_set(fp: Fingerprint, forge: bool) -> OpRecord {
        let mut d = Mapping::new();
        d.insert("forge_key", fp.to_string().as_str());
        d.insert("forge", Value::Bool(forge));
        op(FORGE_KEY_SET, d)
    }

    /// FTR-036 R-11: the last `forge-key-set` op naming a key decides; a withdrawn key is not
    /// designated.
    #[test]
    fn withdrawn_forge_key_is_not_designated() {
        let a = Fingerprint::of_ssh_blob(b"a");
        let b = Fingerprint::of_ssh_blob(b"b");
        let ops = vec![forge_set(a, true), forge_set(b, true), forge_set(a, false)];
        assert_eq!(forge_keys_of(&ops), vec![b]);
        let mut again = ops.clone();
        again.push(forge_set(a, true));
        assert_eq!(forge_keys_of(&again), vec![b, a]);
        assert!(forge_keys_of(&[]).is_empty());
    }
}
