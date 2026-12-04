//! The memberships projection (FEAT-046): one `memberships` row per entry of `members` of an
//! organisation's `identity.yaml`, with the seq and time of the latest `member-add` op naming
//! that member. An organisation with no `identity.yaml` at head (parked) passes no dir, so its
//! rows go with its `identities` row. Admin roles are read from `identities.admins`.

use std::collections::HashMap;

use sigillr_model::membership::{RemovalReason, removal_of, removal_unreadable, vouched_until};
use sigillr_model::{
    CommitId, IdentityRecord, IdentityStatus, Kind, OpRecord, OpSeq, ParkedRecord, UserId,
    from_yaml,
};
use sigillr_pg::{GenericClient, Pool};
use sigillr_store::{IdentityDir, Reader, layout};
use time::OffsetDateTime;

use crate::IndexError;
use crate::core::{op_from_db, op_to_db, user_id};
use crate::schema::commit_id;

/// Whether a member whose own identity has this status is listed in an organisation's members
/// and in their lookup's organisations (FTR-034): active or disabling (a disable can still be
/// cancelled). Disabled, retired or parked members have ended. The index and a mirror apply it.
pub fn member_is_listed(status: IdentityStatus) -> bool {
    matches!(status, IdentityStatus::Active | IdentityStatus::Disabling)
}

/// How a membership ended (FTR-034).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EndedHow {
    /// The member left (`member-leave`).
    Left,
    /// An admin removed the member (`member-remove` or `member-remove-batch`).
    Removed,
    /// The member's own identity ended (disabled, retired or parked).
    Ended,
}

impl EndedHow {
    /// `left`, `removed` or `ended`.
    pub fn as_str(self) -> &'static str {
        match self {
            EndedHow::Left => "left",
            EndedHow::Removed => "removed",
            EndedHow::Ended => "ended",
        }
    }

    /// The word back; `None` for any other text.
    pub fn parse(s: &str) -> Option<EndedHow> {
        match s {
            "left" => Some(EndedHow::Left),
            "removed" => Some(EndedHow::Removed),
            "ended" => Some(EndedHow::Ended),
            _ => None,
        }
    }
}

/// One membership that ended by leaving or removal, read from an organisation's ops.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Span {
    /// The member.
    pub member: UserId,
    /// The `member-add` op that began it (0: listed without one).
    pub from_op: OpSeq,
    /// When it began.
    pub from_at: OffsetDateTime,
    /// The op that ended it.
    pub to_op: OpSeq,
    /// When it ended.
    pub to_at: OffsetDateTime,
    /// `Left` or `Removed`.
    pub how: EndedHow,
    /// Whether the member held the admin role when it ended.
    pub was_admin: bool,
    /// Why it ended ([`removal_of`] on the end op, FTR-036).
    pub reason: RemovalReason,
    /// Until when the organisation vouched for the member ([`vouched_until`]): the for-cause
    /// effective time, else `to_at`.
    pub vouched_until: OffsetDateTime,
}

fn detail_member(o: &OpRecord) -> Option<&str> {
    o.detail.get("member").and_then(|v| v.as_str())
}

/// The spans of an organisation's `ops`: each `member-add` paired with the next
/// `member-remove`, `member-leave` or `member-remove-batch` (the member is in
/// `detail.members`) naming the same member; `member-role` ops set the admin flag and a
/// `member-add` clears it. An add with no end is an open membership, not a span. An end naming
/// a member never added is dated from the first op (a member listed without an add, op 0); a
/// batch naming a member whose membership already ended skips that name with one warning.
/// Unknown `detail` fields are ignored. Pure.
pub fn history_spans(ops: &[OpRecord]) -> Vec<Span> {
    let Some(first) = ops.first() else {
        return Vec::new();
    };
    // member -> (from_op, from_at); `seen` holds every member an op named.
    let mut open: HashMap<String, (OpSeq, OffsetDateTime)> = HashMap::new();
    let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut admin: HashMap<String, bool> = HashMap::new();
    let mut out = Vec::new();
    let mut end = |m: &str,
                   o: &OpRecord,
                   how: EndedHow,
                   open: &mut HashMap<String, (OpSeq, OffsetDateTime)>,
                   seen: &mut std::collections::HashSet<String>,
                   admin: &mut HashMap<String, bool>|
     -> bool {
        let from = match open.remove(m) {
            Some(f) => Some(f),
            None if !seen.contains(m) => Some((OpSeq::new(0), first.at)),
            None => None,
        };
        seen.insert(m.to_owned());
        let was_admin = admin.remove(m).unwrap_or(false);
        let (Some((from_op, from_at)), Ok(member)) = (from, UserId::from_registry(m)) else {
            return false;
        };
        let removal = removal_of(o);
        out.push(Span {
            member,
            from_op,
            from_at,
            to_op: o.seq,
            to_at: o.at,
            how,
            was_admin,
            reason: removal.reason,
            vouched_until: vouched_until(&removal, o.at),
        });
        true
    };
    for o in ops {
        match o.op.as_str() {
            "member-add" => {
                if let Some(m) = detail_member(o) {
                    seen.insert(m.to_owned());
                    admin.insert(m.to_owned(), false);
                    open.entry(m.to_owned()).or_insert((o.seq, o.at));
                }
            }
            "member-role" => {
                if let Some(m) = detail_member(o) {
                    let flag = matches!(
                        o.detail.get("admin"),
                        Some(sigillr_model::Value::Bool(true))
                    );
                    admin.insert(m.to_owned(), flag);
                }
            }
            "member-remove" => {
                if let Some(m) = detail_member(o) {
                    end(m, o, EndedHow::Removed, &mut open, &mut seen, &mut admin);
                }
            }
            "member-leave" => {
                if let Some(m) = detail_member(o) {
                    end(m, o, EndedHow::Left, &mut open, &mut seen, &mut admin);
                }
            }
            "member-remove-batch" => {
                let names: Vec<&str> = match o.detail.get("members") {
                    Some(sigillr_model::Value::Seq(v)) => {
                        v.iter().filter_map(|v| v.as_str()).collect()
                    }
                    _ => Vec::new(),
                };
                let mut skipped = false;
                for m in names {
                    if !end(m, o, EndedHow::Removed, &mut open, &mut seen, &mut admin) {
                        skipped = true;
                    }
                }
                if skipped {
                    tracing::warn!(
                        org = %o.user_id,
                        seq = o.seq.get(),
                        "batch_names_non_member"
                    );
                }
            }
            _ => {}
        }
    }
    out
}

/// When an identity in `dir` ended: the time of its last `disable_effective` or `retire` op,
/// else of its last op, else its registration; `None` unless it is disabled or retired.
pub fn ended_at(dir: &IdentityDir) -> Option<OffsetDateTime> {
    if !matches!(
        dir.identity.status,
        IdentityStatus::Disabled | IdentityStatus::Retired
    ) {
        return None;
    }
    let closing = dir
        .ops
        .iter()
        .rev()
        .find(|o| matches!(o.op.as_str(), "disable_effective" | "retire"));
    Some(
        closing
            .or(dir.ops.last())
            .map_or(dir.identity.created, |o| o.at),
    )
}

/// The members of a parked organisation, read from its `identity.yaml` at the tombstone's
/// `parked_from` commit; empty for a parked person. A commit that cannot be read gives none and
/// one warning line (`parked_members_unreadable`), never a failed build.
pub(crate) fn parked_members(reader: &Reader, p: &ParkedRecord) -> Vec<UserId> {
    if p.kind != Kind::Organisation {
        return Vec::new();
    }
    let read = reader
        .snapshot(p.parked_from)
        .and_then(|s| s.read(&layout::identity_file(&p.user_id)));
    match read
        .ok()
        .flatten()
        .and_then(|b| from_yaml::<IdentityRecord>(&b).ok())
    {
        Some(r) => r.members,
        None => {
            tracing::warn!(org = %p.user_id, "parked_members_unreadable");
            Vec::new()
        }
    }
}

/// An organisation a member belongs to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemberRef {
    /// The organisation.
    pub org_user_id: UserId,
    /// Its pseudonym, or its user_id when it has none.
    pub org_pseudonym: String,
    /// When the member was listed (the latest `member-add` op naming them).
    pub since: OffsetDateTime,
    /// Whether the member holds the organisation's admin role.
    pub admin: bool,
}

/// A member of an organisation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemberRow {
    /// The member.
    pub user_id: UserId,
    /// When they were listed.
    pub since: OffsetDateTime,
    /// Whether they hold the admin role.
    pub admin: bool,
}

/// One page of an organisation's members.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MembersPage {
    /// The members, by user_id.
    pub members: Vec<MemberRow>,
    /// The cursor of the next page: the last member returned when the page was full.
    pub next: Option<UserId>,
    /// The commit read at.
    pub commit: CommitId,
}

/// The seq and time of the latest `member-add` op of `ops` whose `detail.member` is `member`.
pub(crate) fn listed_since<'a>(ops: &'a [OpRecord], member: &UserId) -> Option<&'a OpRecord> {
    ops.iter().rev().find(|o| {
        o.op.as_str() == "member-add"
            && o.detail.get("member").and_then(|v| v.as_str()) == Some(member.as_str())
    })
}

/// When `member` was listed by the organisation `dir`: the time of the latest `member-add` op
/// naming them, else the organisation's registration. The index and a mirror (FTR-002) both
/// date a membership with it.
pub fn member_since(dir: &IdentityDir, member: &UserId) -> OffsetDateTime {
    listed_since(&dir.ops, member).map_or(dir.identity.created, |o| o.at)
}

/// Deletes the membership rows of the organisations `ids`.
pub(crate) async fn delete(tx: &impl GenericClient, ids: &[UserId]) -> Result<(), IndexError> {
    if ids.is_empty() {
        return Ok(());
    }
    let ids: Vec<&str> = ids.iter().map(UserId::as_str).collect();
    let st = tx
        .prepare_cached("DELETE FROM memberships WHERE org_user_id = ANY($1::text[])")
        .await?;
    tx.execute(&st, &[&ids]).await?;
    let st = tx
        .prepare_cached("DELETE FROM membership_history WHERE org_user_id = ANY($1::text[])")
        .await?;
    tx.execute(&st, &[&ids]).await?;
    Ok(())
}

/// Inserts the history spans ([`history_spans`]) of each organisation dir of `dirs`, in one
/// statement.
pub(crate) async fn insert_history(
    tx: &impl GenericClient,
    dirs: &[IdentityDir],
) -> Result<(), IndexError> {
    let (mut org, mut member, mut from_op, mut from_at) = (vec![], vec![], vec![], vec![]);
    let (mut to_op, mut to_at, mut how, mut was_admin) = (vec![], vec![], vec![], vec![]);
    let (mut reason, mut vouched) = (vec![], vec![]);
    for d in dirs
        .iter()
        .filter(|d| d.identity.kind == Kind::Organisation)
    {
        for o in d.ops.iter().filter(|o| removal_unreadable(o)) {
            tracing::warn!(
                org = %d.identity.user_id,
                seq = o.seq.get(),
                "removal_reason_unreadable"
            );
        }
        for sp in history_spans(&d.ops) {
            reason.push(sp.reason.as_str());
            vouched.push(sp.vouched_until);
            org.push(d.identity.user_id.as_str().to_owned());
            member.push(sp.member.into_string());
            from_op.push(op_to_db(sp.from_op)?);
            from_at.push(sp.from_at);
            to_op.push(op_to_db(sp.to_op)?);
            to_at.push(sp.to_at);
            how.push(sp.how.as_str());
            was_admin.push(sp.was_admin);
        }
    }
    if org.is_empty() {
        return Ok(());
    }
    // Two spans of one member starting at the same op cannot exist; ON CONFLICT keeps a
    // hand-made ledger from failing the build.
    let st = tx
        .prepare_cached(
            "INSERT INTO membership_history (org_user_id, member_user_id, from_op, from_at, \
             to_op, to_at, how, was_admin, reason, vouched_until) \
             SELECT * FROM UNNEST($1::text[], $2::text[], $3::int4[], $4::timestamptz[], \
             $5::int4[], $6::timestamptz[], $7::text[], $8::bool[], $9::text[], \
             $10::timestamptz[]) ON CONFLICT DO NOTHING",
        )
        .await?;
    tx.execute(
        &st,
        &[
            &org, &member, &from_op, &from_at, &to_op, &to_at, &how, &was_admin, &reason, &vouched,
        ],
    )
    .await?;
    Ok(())
}

/// Marks the keys each organisation of `dirs` designates for its forge
/// ([`sigillr_model::membership::forge_keys_of`], FTR-036): `keys.forge_attestation`. The key
/// rows are already inserted; one statement.
pub(crate) async fn insert_forge_keys(
    tx: &impl GenericClient,
    dirs: &[IdentityDir],
) -> Result<(), IndexError> {
    let (mut owner, mut fp) = (vec![], vec![]);
    for d in dirs
        .iter()
        .filter(|d| d.identity.kind == Kind::Organisation)
    {
        for f in sigillr_model::membership::forge_keys_of(&d.ops) {
            owner.push(d.identity.user_id.as_str().to_owned());
            fp.push(f.to_string());
        }
    }
    if owner.is_empty() {
        return Ok(());
    }
    let st = tx
        .prepare_cached(
            "UPDATE keys k SET forge_attestation = true \
             FROM UNNEST($1::text[], $2::text[]) AS f(user_id, fingerprint) \
             WHERE k.user_id = f.user_id AND k.fingerprint = f.fingerprint",
        )
        .await?;
    tx.execute(&st, &[&owner, &fp]).await?;
    Ok(())
}

/// Inserts the member names of parked organisations: `(organisation, members)` pairs, the
/// organisation's tombstone already inserted. One statement.
pub(crate) async fn insert_parked(
    tx: &impl GenericClient,
    parked: &[(UserId, Vec<UserId>)],
) -> Result<(), IndexError> {
    let (mut org, mut member) = (Vec::new(), Vec::new());
    for (o, ms) in parked {
        for m in ms {
            org.push(o.as_str());
            member.push(m.as_str());
        }
    }
    if org.is_empty() {
        return Ok(());
    }
    let st = tx
        .prepare_cached(
            "INSERT INTO parked_memberships (org_user_id, member_user_id) \
             SELECT * FROM UNNEST($1::text[], $2::text[]) ON CONFLICT DO NOTHING",
        )
        .await?;
    tx.execute(&st, &[&org, &member]).await?;
    Ok(())
}

/// Inserts one row per member of each organisation dir of `dirs`, in one statement. A member
/// listed without a `member-add` op (a record written another way) is dated by the
/// organisation's registration, with op 0.
pub(crate) async fn insert(
    tx: &impl GenericClient,
    dirs: &[IdentityDir],
) -> Result<(), IndexError> {
    let mut orgs = Vec::new();
    let mut members = Vec::new();
    let mut ops = Vec::new();
    let mut since = Vec::new();
    for d in dirs
        .iter()
        .filter(|d| d.identity.kind == Kind::Organisation)
    {
        for m in &d.identity.members {
            let (op, at) = match listed_since(&d.ops, m) {
                Some(o) => (op_to_db(o.seq)?, o.at),
                None => (op_to_db(OpSeq::new(0))?, d.identity.created),
            };
            orgs.push(d.identity.user_id.as_str().to_owned());
            members.push(m.as_str().to_owned());
            ops.push(op);
            since.push(at);
        }
    }
    if orgs.is_empty() {
        return Ok(());
    }
    let st = tx
        .prepare_cached(
            "INSERT INTO memberships (org_user_id, member_user_id, since_op, since) \
             SELECT * FROM UNNEST($1::text[], $2::text[], $3::int4[], $4::timestamptz[])",
        )
        .await?;
    tx.execute(&st, &[&orgs, &members, &ops, &since]).await?;
    Ok(())
}

/// The active organisations listing `member`, by organisation user_id, and the commit; one
/// statement, so the answer comes from one snapshot.
pub(crate) async fn memberships_of(
    pool: &Pool,
    member: &UserId,
) -> Result<(Vec<MemberRef>, CommitId), IndexError> {
    // DEF-044: a lookup statement is prepared once per connection, so the server plans it once
    // rather than on every request
    let c = pool.get().await?;
    let st = c
        .prepare_cached(
            "SELECT mt.commit AS commit, x.org_user_id, x.org_pseudonym, x.since, x.admin \
             FROM index_meta mt LEFT JOIN ( \
               SELECT m.org_user_id, coalesce(o.pseudonym, o.user_id) AS org_pseudonym, \
                      m.since, m.member_user_id = ANY(o.admins) AS admin \
               FROM memberships m JOIN identities o ON o.user_id = m.org_user_id \
               JOIN identities mi ON mi.user_id = m.member_user_id \
                 AND mi.status IN ('active', 'disabling') \
               WHERE m.member_user_id = $1 AND o.status = 'active' AND o.kind = 'organisation' \
             ) x ON true ORDER BY x.org_user_id",
        )
        .await?;
    let rows = c.query(&st, &[&member.as_str()]).await?;
    let first = rows.first().ok_or(IndexError::Empty)?;
    let commit = commit_id(first.try_get("commit")?)?;
    let mut out = Vec::new();
    for row in &rows {
        let Some(org) = row.try_get::<_, Option<String>>("org_user_id")? else {
            continue;
        };
        out.push(MemberRef {
            org_user_id: user_id(org)?,
            org_pseudonym: row.try_get("org_pseudonym")?,
            since: row.try_get("since")?,
            admin: row.try_get("admin")?,
        });
    }
    Ok((out, commit))
}

/// One page of the members of the active organisation `org` after `after`, at most `limit`,
/// by user_id, and the commit; one statement.
pub(crate) async fn members_of(
    pool: &Pool,
    org: &UserId,
    after: Option<&UserId>,
    limit: u32,
) -> Result<MembersPage, IndexError> {
    let c = pool.get().await?;
    let after = after.map(UserId::as_str);
    let limit = i64::from(limit);
    let rows = c
        .query(
            "SELECT mt.commit AS commit, x.member_user_id, x.since, x.admin \
             FROM index_meta mt LEFT JOIN ( \
               SELECT m.member_user_id, m.since, m.member_user_id = ANY(o.admins) AS admin \
               FROM memberships m JOIN identities o ON o.user_id = m.org_user_id \
               JOIN identities mi ON mi.user_id = m.member_user_id \
                 AND mi.status IN ('active', 'disabling') \
               WHERE m.org_user_id = $1 AND o.status = 'active' AND o.kind = 'organisation' \
                 AND ($2::text IS NULL OR m.member_user_id > $2::text) \
               ORDER BY m.member_user_id LIMIT $3 \
             ) x ON true ORDER BY x.member_user_id",
            &[&org.as_str(), &after, &limit],
        )
        .await?;
    let first = rows.first().ok_or(IndexError::Empty)?;
    let commit = commit_id(first.try_get("commit")?)?;
    let mut members = Vec::new();
    for row in &rows {
        let Some(m) = row.try_get::<_, Option<String>>("member_user_id")? else {
            continue;
        };
        members.push(MemberRow {
            user_id: user_id(m)?,
            since: row.try_get("since")?,
            admin: row.try_get("admin")?,
        });
    }
    let full = limit > 0 && i64::try_from(members.len()).ok() == Some(limit);
    let next = if full {
        members.last().map(|m| m.user_id.clone())
    } else {
        None
    };
    Ok(MembersPage {
        members,
        next,
        commit,
    })
}

// ---- FTR-034: former members, ended organisations, search, drill-down, timelines ----

/// The ended spans of the organisation `$1`: its `membership_history` rows, and its members
/// whose own identity ended (disabled or retired, dated by `ended_at`; parked, dated by
/// `parked_at`). Columns: `member, from_op, from_at, to_at, how, was_admin, reason,
/// vouched_until` (FTR-036: an ended identity's span reads `ended`, vouched until its end). A
/// fixed fragment, never built from input text; every former-members view reads it.
const ENDED_SPANS: &str = "SELECT h.member_user_id AS member, h.from_op, h.from_at, h.to_at, \
       h.how, h.was_admin, h.reason, coalesce(h.vouched_until, h.to_at) AS vouched_until \
     FROM membership_history h WHERE h.org_user_id = $1 \
     UNION ALL \
     SELECT m.member_user_id, m.since_op, m.since, coalesce(i.ended_at, p.parked_at, i.created), \
       'ended', m.member_user_id = ANY(o.admins), 'ended', \
       coalesce(i.ended_at, p.parked_at, i.created) \
     FROM memberships m JOIN identities o ON o.user_id = m.org_user_id \
     LEFT JOIN identities i ON i.user_id = m.member_user_id \
     LEFT JOIN parked p ON p.user_id = m.member_user_id \
     WHERE m.org_user_id = $1 \
       AND (i.status IN ('disabled', 'retired') OR (i.user_id IS NULL AND p.user_id IS NOT NULL))";

/// `$1` is an active organisation.
const ACTIVE_ORG: &str = "EXISTS (SELECT 1 FROM identities ao WHERE ao.user_id = $1 \
     AND ao.status = 'active' AND ao.kind = 'organisation')";

/// One former member: a membership that ended by leaving, removal or the member's identity
/// ending.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FormerMember {
    /// The member.
    pub user_id: UserId,
    /// When the membership began.
    pub from: OffsetDateTime,
    /// When it ended.
    pub to: OffsetDateTime,
    /// How it ended.
    pub how: EndedHow,
    /// Whether the member was an admin when it ended.
    pub was_admin: bool,
    /// The op that began it (the cursor's third part).
    pub from_op: OpSeq,
    /// Why it ended (FTR-036).
    pub reason: RemovalReason,
    /// Until when the organisation vouched for the member (FTR-036).
    pub vouched_until: OffsetDateTime,
}

/// One page of an organisation's former members.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FormerMembersPage {
    /// Newest end first, then user_id, then the op that began it.
    pub former: Vec<FormerMember>,
    /// The next page's cursor ([`FormerCursor`] text), when the page was full.
    pub next: Option<String>,
    /// The commit read at.
    pub commit: CommitId,
}

/// Where a former-members page continues: `<to_micros>:<member>:<from_op>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FormerCursor {
    /// The previous page's last `to`.
    pub to: OffsetDateTime,
    /// Its member.
    pub member: UserId,
    /// Its `from_op`.
    pub from_op: OpSeq,
}

impl FormerCursor {
    /// The cursor after `f`.
    pub fn after(f: &FormerMember) -> FormerCursor {
        FormerCursor {
            to: f.to,
            member: f.user_id.clone(),
            from_op: f.from_op,
        }
    }

    /// The text form back; `None` for anything else (`bad_cursor`).
    pub fn parse(s: &str) -> Option<FormerCursor> {
        let mut parts = s.split(':');
        let micros: i64 = parts.next()?.parse().ok()?;
        let member = UserId::from_registry(parts.next()?).ok()?;
        let op: u32 = parts.next()?.parse().ok()?;
        if parts.next().is_some() {
            return None;
        }
        let to = OffsetDateTime::from_unix_timestamp_nanos(i128::from(micros) * 1_000).ok()?;
        Some(FormerCursor {
            to,
            member,
            from_op: OpSeq::new(op),
        })
    }
}

impl std::fmt::Display for FormerCursor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let micros = self.to.unix_timestamp_nanos() / 1_000;
        write!(f, "{micros}:{}:{}", self.member, self.from_op.get())
    }
}

/// Filters of the former-members drill-down.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Filters {
    /// Only spans that ended this way.
    pub how: Option<EndedHow>,
    /// Only spans whose member was an admin when it ended.
    pub was_admin: bool,
}

/// A year in which spans ended, with their count.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct YearCount {
    /// The year (UTC).
    pub year: i32,
    /// Spans that ended in it.
    pub count: u32,
}

/// A month of a year, with the count of spans that ended in it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MonthCount {
    /// 1 to 12.
    pub month: u8,
    /// Spans that ended in it (UTC).
    pub count: u32,
}

fn commit_of(rows: &[sigillr_pg::Row]) -> Result<CommitId, IndexError> {
    let first = rows.first().ok_or(IndexError::Empty)?;
    commit_id(first.try_get("commit")?)
}

fn count_u32(n: i64) -> u32 {
    u32::try_from(n.max(0)).unwrap_or(u32::MAX)
}

/// One page of the spans of `org` (active) under `f`, ending in `[window.0, window.1)` when
/// given, ordered `to DESC, member, from_op`, keyset-paged by `after`; one statement.
async fn spans_page(
    pool: &Pool,
    org: &UserId,
    window: Option<(OffsetDateTime, OffsetDateTime)>,
    f: &Filters,
    after: Option<&FormerCursor>,
    limit: i64,
) -> Result<FormerMembersPage, IndexError> {
    let sql = format!(
        "SELECT mt.commit AS commit, x.member, x.from_op, x.from_at, x.to_at, x.how, x.was_admin, \
           x.reason, x.vouched_until \
         FROM index_meta mt LEFT JOIN ( \
           SELECT s.* FROM ({ENDED_SPANS}) s \
           WHERE {ACTIVE_ORG} \
             AND ($2::timestamptz IS NULL OR s.to_at < $2 OR (s.to_at = $2 AND \
                  (s.member > $3::text OR (s.member = $3::text AND s.from_op > $4::int4)))) \
             AND ($5::text IS NULL OR s.how = $5::text) \
             AND (NOT $6::bool OR s.was_admin) \
             AND ($7::timestamptz IS NULL OR (s.to_at >= $7 AND s.to_at < $8::timestamptz)) \
           ORDER BY s.to_at DESC, s.member, s.from_op LIMIT $9 \
         ) x ON true ORDER BY x.to_at DESC, x.member, x.from_op"
    );
    let c_to = after.map(|a| a.to);
    let c_member = after.map(|a| a.member.as_str());
    let c_op = after.map(|a| op_to_db(a.from_op)).transpose()?;
    let how = f.how.map(EndedHow::as_str);
    let (w_from, w_to) = (window.map(|w| w.0), window.map(|w| w.1));
    let c = pool.get().await?;
    let rows = c
        .query(
            sql.as_str(),
            &[
                &org.as_str(),
                &c_to,
                &c_member,
                &c_op,
                &how,
                &f.was_admin,
                &w_from,
                &w_to,
                &limit,
            ],
        )
        .await?;
    let commit = commit_of(&rows)?;
    let mut former = Vec::new();
    for row in &rows {
        let Some(m) = row.try_get::<_, Option<String>>("member")? else {
            continue;
        };
        former.push(former_of_row(row, m)?);
    }
    let full = i64::try_from(former.len()).ok() == Some(limit);
    let next = if full {
        former.last().map(|f| FormerCursor::after(f).to_string())
    } else {
        None
    };
    Ok(FormerMembersPage {
        former,
        next,
        commit,
    })
}

/// A [`FormerMember`] from a row of [`ENDED_SPANS`] columns, `m` its member.
fn former_of_row(row: &sigillr_pg::Row, m: String) -> Result<FormerMember, IndexError> {
    let how: String = row.try_get("how")?;
    let reason: String = row.try_get("reason")?;
    Ok(FormerMember {
        user_id: user_id(m)?,
        from: row.try_get("from_at")?,
        to: row.try_get("to_at")?,
        how: EndedHow::parse(&how).ok_or_else(|| IndexError::Corrupt(format!("how `{how}`")))?,
        was_admin: row.try_get("was_admin")?,
        from_op: op_from_db(row.try_get("from_op")?)?,
        reason: RemovalReason::parse(&reason)
            .ok_or_else(|| IndexError::Corrupt(format!("reason `{reason}`")))?,
        vouched_until: row.try_get("vouched_until")?,
    })
}

/// The current membership of a member in an organisation (FTR-036).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CurrentSpan {
    /// When it began.
    pub since: OffsetDateTime,
    /// Whether the member holds the admin role.
    pub admin: bool,
}

/// One identity's membership spans in one organisation (FTR-036).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MembershipSpans {
    /// The organisation.
    pub org: UserId,
    /// Its status now.
    pub org_status: IdentityStatus,
    /// The member asked about.
    pub member: UserId,
    /// The current membership, if the member is listed now.
    pub current: Option<CurrentSpan>,
    /// The ended spans, newest `to` first, at most [`SPANS_MAX`].
    pub ended: Vec<FormerMember>,
    /// Whether more ended spans exist than were returned.
    pub truncated: bool,
    /// The commit read at.
    pub commit: CommitId,
}

/// The most ended spans [`membership_spans`] returns.
pub const SPANS_MAX: usize = 1000;

/// The spans of `member` in the organisation `org` (any status but parked): its current
/// membership when its `memberships` row exists and the member is listed, an `ended` span when
/// the row exists and the member's identity ended (as [`ENDED_SPANS`] reads it), and its
/// `membership_history` rows, newest `to` first, at most [`SPANS_MAX`] (`truncated` when there
/// are more). `None` when `org` has no row or is not an organisation. One statement.
pub(crate) async fn membership_spans(
    pool: &Pool,
    org: &UserId,
    member: &UserId,
) -> Result<Option<MembershipSpans>, IndexError> {
    let limit = i64::try_from(SPANS_MAX + 1).unwrap_or(i64::MAX);
    let c = pool.get().await?;
    let rows = c
        .query(
            "SELECT mt.commit AS commit, o.status AS org_status, x.kind, x.member, x.from_op, \
               x.from_at, x.to_at, x.how, x.was_admin, x.reason, x.vouched_until \
             FROM index_meta mt \
             LEFT JOIN identities o ON o.user_id = $1 AND o.kind = 'organisation' \
             LEFT JOIN LATERAL ( \
               SELECT 'current' AS kind, m.member_user_id AS member, m.since_op AS from_op, \
                 m.since AS from_at, NULL::timestamptz AS to_at, NULL::text AS how, \
                 m.member_user_id = ANY(o.admins) AS was_admin, NULL::text AS reason, \
                 NULL::timestamptz AS vouched_until \
               FROM memberships m LEFT JOIN identities i ON i.user_id = m.member_user_id \
               WHERE m.org_user_id = $1 AND m.member_user_id = $2 \
                 AND i.status IN ('active', 'disabling') \
               UNION ALL \
               SELECT 'ended', m.member_user_id, m.since_op, m.since, \
                 coalesce(i.ended_at, p.parked_at, i.created), 'ended', \
                 m.member_user_id = ANY(o.admins), 'ended', \
                 coalesce(i.ended_at, p.parked_at, i.created) \
               FROM memberships m LEFT JOIN identities i ON i.user_id = m.member_user_id \
               LEFT JOIN parked p ON p.user_id = m.member_user_id \
               WHERE m.org_user_id = $1 AND m.member_user_id = $2 \
                 AND (i.status IN ('disabled', 'retired') \
                   OR (i.user_id IS NULL AND p.user_id IS NOT NULL)) \
               UNION ALL \
               SELECT * FROM ( \
                 SELECT 'ended', h.member_user_id, h.from_op, h.from_at, h.to_at, h.how, \
                   h.was_admin, h.reason, coalesce(h.vouched_until, h.to_at) \
                 FROM membership_history h \
                 WHERE h.org_user_id = $1 AND h.member_user_id = $2 \
                 ORDER BY h.to_at DESC LIMIT $3 \
               ) hist \
             ) x ON o.user_id IS NOT NULL \
             ORDER BY x.kind DESC, x.to_at DESC NULLS FIRST, x.from_op",
            &[&org.as_str(), &member.as_str(), &limit],
        )
        .await?;
    let commit = commit_of(&rows)?;
    let Some(first) = rows.first() else {
        return Ok(None);
    };
    let Some(status) = first.try_get::<_, Option<String>>("org_status")? else {
        return Ok(None);
    };
    let org_status: IdentityStatus = crate::core::word(status)?;
    let mut current = None;
    let mut ended = Vec::new();
    for row in &rows {
        let Some(kind) = row.try_get::<_, Option<String>>("kind")? else {
            continue;
        };
        let m: String = row.try_get("member")?;
        if kind == "current" {
            current = Some(CurrentSpan {
                since: row.try_get("from_at")?,
                admin: row.try_get("was_admin")?,
            });
        } else {
            ended.push(former_of_row(row, m)?);
        }
    }
    ended.sort_by(|a, b| b.to.cmp(&a.to).then(a.from_op.cmp(&b.from_op)));
    let truncated = ended.len() > SPANS_MAX;
    ended.truncate(SPANS_MAX);
    Ok(Some(MembershipSpans {
        org: org.clone(),
        org_status,
        member: member.clone(),
        current,
        ended,
        truncated,
        commit,
    }))
}

/// One page of the active organisation `org`'s former members, newest `to` first, then
/// user_id, then `from_op`; `after` is the previous page's cursor; one statement.
pub(crate) async fn former_members(
    pool: &Pool,
    org: &UserId,
    after: Option<&FormerCursor>,
    limit: u32,
) -> Result<FormerMembersPage, IndexError> {
    spans_page(
        pool,
        org,
        None,
        &Filters::default(),
        after,
        i64::from(limit.max(1)),
    )
    .await
}

/// What happened to an organisation a member belongs to, for the account page's notice.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OrgEnd {
    /// Its disabling window started.
    Disabling,
    /// It was parked.
    Parked,
    /// It was retired.
    Retired,
    /// It was disabled.
    Disabled,
    /// An admin removed the member (FTR-034 R-12).
    Removed,
}

/// An organisation that ended with the member still listed in it, or that removed the member.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EndedOrg {
    /// The organisation.
    pub org_user_id: UserId,
    /// Its pseudonym, else its user_id.
    pub org_name: String,
    /// What happened.
    pub state: OrgEnd,
    /// When.
    pub ended_at: OffsetDateTime,
    /// For a removal: why (FTR-036); `None` for an organisation that ended.
    pub reason: Option<RemovalReason>,
    /// For a removal: until when the organisation vouched for the member (FTR-036).
    pub vouched_until: Option<OffsetDateTime>,
}

fn org_end(s: &str) -> Result<OrgEnd, IndexError> {
    Ok(match s {
        "disabling" => OrgEnd::Disabling,
        "parked" => OrgEnd::Parked,
        "retired" => OrgEnd::Retired,
        "disabled" => OrgEnd::Disabled,
        "removed" => OrgEnd::Removed,
        other => return Err(IndexError::Corrupt(format!("organisation end `{other}`"))),
    })
}

fn ended_orgs(rows: &[sigillr_pg::Row]) -> Result<(Vec<EndedOrg>, CommitId), IndexError> {
    let commit = commit_of(rows)?;
    let mut out = Vec::new();
    for row in rows {
        let Some(org) = row.try_get::<_, Option<String>>("org_user_id")? else {
            continue;
        };
        let state: String = row.try_get("state")?;
        let reason = match row.try_get::<_, Option<String>>("reason")? {
            Some(r) => Some(
                RemovalReason::parse(&r)
                    .ok_or_else(|| IndexError::Corrupt(format!("reason `{r}`")))?,
            ),
            None => None,
        };
        out.push(EndedOrg {
            org_user_id: user_id(org)?,
            org_name: row.try_get("org_name")?,
            state: org_end(&state)?,
            ended_at: row.try_get("ended_at")?,
            reason,
            vouched_until: row.try_get("vouched_until")?,
        });
    }
    Ok((out, commit))
}

/// The organisations listing `member` that are disabling, disabled or retired, or that were
/// parked with the member listed, newest first; one statement.
pub(crate) async fn ended_memberships_of(
    pool: &Pool,
    member: &UserId,
) -> Result<(Vec<EndedOrg>, CommitId), IndexError> {
    let c = pool.get().await?;
    let rows = c
        .query(
            "SELECT mt.commit AS commit, x.org_user_id, x.org_name, x.state, x.ended_at, \
               NULL::text AS reason, NULL::timestamptz AS vouched_until \
             FROM index_meta mt LEFT JOIN ( \
               SELECT o.user_id AS org_user_id, coalesce(o.pseudonym, o.user_id) AS org_name, \
                 o.status AS state, \
                 CASE WHEN o.status = 'disabling' \
                   THEN coalesce((o.pending_disable ->> 'requested_at')::timestamptz, o.created) \
                   ELSE coalesce(o.ended_at, o.created) END AS ended_at \
               FROM memberships m JOIN identities o ON o.user_id = m.org_user_id \
               WHERE m.member_user_id = $1 AND o.kind = 'organisation' \
                 AND o.status IN ('disabling', 'disabled', 'retired') \
               UNION ALL \
               SELECT p.user_id, p.user_id, 'parked', p.parked_at \
               FROM parked_memberships pm JOIN parked p ON p.user_id = pm.org_user_id \
               WHERE pm.member_user_id = $1 AND p.kind = 'organisation' \
             ) x ON true ORDER BY x.ended_at DESC, x.org_user_id",
            &[&member.as_str()],
        )
        .await?;
    ended_orgs(&rows)
}

/// The removals of `member` (spans `removed`) at or after `since`, from active organisations
/// that do not list the member now; newest first, at most 20; one statement.
pub(crate) async fn removed_memberships_of(
    pool: &Pool,
    member: &UserId,
    since: OffsetDateTime,
) -> Result<(Vec<EndedOrg>, CommitId), IndexError> {
    let c = pool.get().await?;
    let rows = c
        .query(
            "SELECT mt.commit AS commit, x.org_user_id, x.org_name, x.state, x.ended_at, \
               x.reason, x.vouched_until \
             FROM index_meta mt LEFT JOIN ( \
               SELECT h.org_user_id, coalesce(o.pseudonym, o.user_id) AS org_name, \
                 'removed' AS state, h.to_at AS ended_at, h.reason, \
                 coalesce(h.vouched_until, h.to_at) AS vouched_until \
               FROM membership_history h JOIN identities o ON o.user_id = h.org_user_id \
               WHERE h.member_user_id = $1 AND h.how = 'removed' AND h.to_at >= $2 \
                 AND o.status = 'active' AND o.kind = 'organisation' \
                 AND NOT EXISTS (SELECT 1 FROM memberships m \
                   WHERE m.org_user_id = h.org_user_id AND m.member_user_id = $1) \
               ORDER BY h.to_at DESC, h.org_user_id LIMIT 20 \
             ) x ON true ORDER BY x.ended_at DESC, x.org_user_id",
            &[&member.as_str(), &since],
        )
        .await?;
    ended_orgs(&rows)
}

/// The years (newest first) in which spans of `org` ended, with counts, under `f`; one grouped
/// statement.
pub(crate) async fn former_years(
    pool: &Pool,
    org: &UserId,
    f: &Filters,
) -> Result<(Vec<YearCount>, CommitId), IndexError> {
    let sql = format!(
        "SELECT mt.commit AS commit, x.year, x.n FROM index_meta mt LEFT JOIN ( \
           SELECT extract(year FROM s.to_at AT TIME ZONE 'UTC')::int4 AS year, count(*) AS n \
           FROM ({ENDED_SPANS}) s \
           WHERE {ACTIVE_ORG} AND ($2::text IS NULL OR s.how = $2::text) \
             AND (NOT $3::bool OR s.was_admin) \
           GROUP BY 1 \
         ) x ON true ORDER BY x.year DESC"
    );
    let how = f.how.map(EndedHow::as_str);
    let c = pool.get().await?;
    let rows = c
        .query(sql.as_str(), &[&org.as_str(), &how, &f.was_admin])
        .await?;
    let commit = commit_of(&rows)?;
    let mut out = Vec::new();
    for row in &rows {
        let Some(year) = row.try_get::<_, Option<i32>>("year")? else {
            continue;
        };
        out.push(YearCount {
            year,
            count: count_u32(row.try_get("n")?),
        });
    }
    Ok((out, commit))
}

/// The first instant of `year`-`month` (UTC) and of the month after it.
fn month_window(year: i32, month: u8) -> Option<(OffsetDateTime, OffsetDateTime)> {
    let m = time::Month::try_from(month).ok()?;
    let start = time::Date::from_calendar_date(year, m, 1).ok()?;
    let (ny, nm) = if month == 12 {
        (year + 1, time::Month::January)
    } else {
        (year, m.next())
    };
    let end = time::Date::from_calendar_date(ny, nm, 1).ok()?;
    Some((start.midnight().assume_utc(), end.midnight().assume_utc()))
}

/// The twelve months of `year` (UTC), a count each (0 included), under `f`; one grouped
/// statement.
pub(crate) async fn former_months(
    pool: &Pool,
    org: &UserId,
    year: i32,
    f: &Filters,
) -> Result<(Vec<MonthCount>, CommitId), IndexError> {
    let (start, _) =
        month_window(year, 1).ok_or_else(|| IndexError::Corrupt(format!("year {year}")))?;
    let (_, end) =
        month_window(year, 12).ok_or_else(|| IndexError::Corrupt(format!("year {year}")))?;
    let sql = format!(
        "SELECT mt.commit AS commit, g.month, coalesce(x.n, 0) AS n \
         FROM index_meta mt CROSS JOIN generate_series(1, 12) AS g(month) LEFT JOIN ( \
           SELECT extract(month FROM s.to_at AT TIME ZONE 'UTC')::int4 AS month, count(*) AS n \
           FROM ({ENDED_SPANS}) s \
           WHERE {ACTIVE_ORG} AND ($2::text IS NULL OR s.how = $2::text) \
             AND (NOT $3::bool OR s.was_admin) \
             AND s.to_at >= $4::timestamptz AND s.to_at < $5::timestamptz \
           GROUP BY 1 \
         ) x ON x.month = g.month ORDER BY g.month"
    );
    let how = f.how.map(EndedHow::as_str);
    let c = pool.get().await?;
    let rows = c
        .query(
            sql.as_str(),
            &[&org.as_str(), &how, &f.was_admin, &start, &end],
        )
        .await?;
    let commit = commit_of(&rows)?;
    let mut out = Vec::with_capacity(12);
    for row in &rows {
        let month: i32 = row.try_get("month")?;
        out.push(MonthCount {
            month: u8::try_from(month).map_err(|_| IndexError::Corrupt("month".into()))?,
            count: count_u32(row.try_get("n")?),
        });
    }
    Ok((out, commit))
}

/// The page size of a month's spans and of a member search.
pub const DRILLDOWN_PAGE: u32 = 50;

/// One page (at most 50) of the spans of `org` whose `to` is in `year`-`month` (UTC), under
/// `f`, ordered and keyset-paged as [`former_members`]; one statement.
pub(crate) async fn former_month_page(
    pool: &Pool,
    org: &UserId,
    year: i32,
    month: u8,
    f: &Filters,
    after: Option<&FormerCursor>,
    limit: u32,
) -> Result<FormerMembersPage, IndexError> {
    let window = month_window(year, month)
        .ok_or_else(|| IndexError::Corrupt(format!("month {year}-{month}")))?;
    let limit = i64::from(limit.clamp(1, DRILLDOWN_PAGE));
    spans_page(pool, org, Some(window), f, after, limit).await
}

/// Where a role-ordered member page continues: `<0|1>:<user_id>` (0 admin, 1 member).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoleCursor {
    /// Whether the last row was an admin.
    pub admin: bool,
    /// Its user_id.
    pub user_id: UserId,
}

impl RoleCursor {
    /// The cursor after `row`.
    pub fn after(row: &MemberRow) -> RoleCursor {
        RoleCursor {
            admin: row.admin,
            user_id: row.user_id.clone(),
        }
    }

    /// The text form back; `None` for anything else.
    pub fn parse(s: &str) -> Option<RoleCursor> {
        let (role, id) = s.split_once(':')?;
        let admin = match role {
            "0" => true,
            "1" => false,
            _ => return None,
        };
        Some(RoleCursor {
            admin,
            user_id: UserId::from_registry(id).ok()?,
        })
    }
}

impl std::fmt::Display for RoleCursor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}:{}", if self.admin { 0 } else { 1 }, self.user_id)
    }
}

/// The current (listed) members of the active organisation `org`, admins first then by user_id;
/// `joined_since` keeps those listed at or after it; `after` continues a page; `limit` clamped
/// to 1..=100. `next` is the last row's user_id when full ([`RoleCursor::after`] builds the
/// cursor). One statement.
pub(crate) async fn members_by_role(
    pool: &Pool,
    org: &UserId,
    joined_since: Option<OffsetDateTime>,
    after: Option<&RoleCursor>,
    limit: u32,
) -> Result<MembersPage, IndexError> {
    let limit = i64::from(limit.clamp(1, 100));
    let c_role: Option<i32> = after.map(|a| if a.admin { 0 } else { 1 });
    let c_id = after.map(|a| a.user_id.as_str());
    let c = pool.get().await?;
    let rows = c
        .query(
            "SELECT mt.commit AS commit, x.member_user_id, x.since, x.admin \
             FROM index_meta mt LEFT JOIN ( \
               SELECT m.member_user_id, m.since, m.member_user_id = ANY(o.admins) AS admin, \
                 CASE WHEN m.member_user_id = ANY(o.admins) THEN 0 ELSE 1 END AS role \
               FROM memberships m JOIN identities o ON o.user_id = m.org_user_id \
               JOIN identities mi ON mi.user_id = m.member_user_id \
                 AND mi.status IN ('active', 'disabling') \
               WHERE m.org_user_id = $1 AND o.status = 'active' AND o.kind = 'organisation' \
                 AND ($2::timestamptz IS NULL OR m.since >= $2) \
                 AND ($3::int4 IS NULL OR \
                   (CASE WHEN m.member_user_id = ANY(o.admins) THEN 0 ELSE 1 END, \
                    m.member_user_id) > ($3::int4, $4::text)) \
               ORDER BY role, m.member_user_id LIMIT $5 \
             ) x ON true ORDER BY x.role, x.member_user_id",
            &[&org.as_str(), &joined_since, &c_role, &c_id, &limit],
        )
        .await?;
    let commit = commit_of(&rows)?;
    let mut members = Vec::new();
    for row in &rows {
        let Some(m) = row.try_get::<_, Option<String>>("member_user_id")? else {
            continue;
        };
        members.push(MemberRow {
            user_id: user_id(m)?,
            since: row.try_get("since")?,
            admin: row.try_get("admin")?,
        });
    }
    let full = i64::try_from(members.len()).ok() == Some(limit);
    let next = if full {
        members.last().map(|m| m.user_id.clone())
    } else {
        None
    };
    Ok(MembersPage {
        members,
        next,
        commit,
    })
}

/// Joins and endings of an organisation in one month.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MonthSeries {
    /// The month's first day (UTC).
    pub month: time::Date,
    /// `member-add`s in it.
    pub joins: u32,
    /// Spans that ended in it.
    pub endings: u32,
}

/// The 24 months ending with the month of `now`, oldest first, zeros included: joins (every
/// history span's `from` and every `memberships` row's add) and endings (every ended span's
/// `to`); one statement.
pub(crate) async fn org_timeline(
    pool: &Pool,
    org: &UserId,
    now: OffsetDateTime,
) -> Result<(Vec<MonthSeries>, CommitId), IndexError> {
    let sql = format!(
        "WITH j AS ( \
           SELECT date_trunc('month', t AT TIME ZONE 'UTC') AS m, count(*) AS n FROM ( \
             SELECT h.from_at AS t FROM membership_history h WHERE h.org_user_id = $1 \
             UNION ALL SELECT ms.since FROM memberships ms WHERE ms.org_user_id = $1 \
           ) a GROUP BY 1 \
         ), e AS ( \
           SELECT date_trunc('month', s.to_at AT TIME ZONE 'UTC') AS m, count(*) AS n \
           FROM ({ENDED_SPANS}) s GROUP BY 1 \
         ) \
         SELECT mt.commit AS commit, g.m::date AS month, coalesce(j.n, 0) AS joins, \
           coalesce(e.n, 0) AS endings \
         FROM index_meta mt CROSS JOIN generate_series( \
           date_trunc('month', $2::timestamptz AT TIME ZONE 'UTC') - interval '23 months', \
           date_trunc('month', $2::timestamptz AT TIME ZONE 'UTC'), interval '1 month') AS g(m) \
         LEFT JOIN j ON j.m = g.m LEFT JOIN e ON e.m = g.m ORDER BY g.m"
    );
    let c = pool.get().await?;
    let rows = c.query(sql.as_str(), &[&org.as_str(), &now]).await?;
    let commit = commit_of(&rows)?;
    let mut out = Vec::with_capacity(24);
    for row in &rows {
        out.push(MonthSeries {
            month: row.try_get("month")?,
            joins: count_u32(row.try_get("joins")?),
            endings: count_u32(row.try_get("endings")?),
        });
    }
    Ok((out, commit))
}

/// One membership of a person, for their timeline.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PersonSpan {
    /// The organisation.
    pub org_user_id: UserId,
    /// Its pseudonym, else its user_id.
    pub org_name: String,
    /// When it began.
    pub from: OffsetDateTime,
    /// When it ended; `None` while current.
    pub to: Option<OffsetDateTime>,
    /// How it ended; `None` while current.
    pub how: Option<EndedHow>,
}

/// The person's spans in active organisations, newest `from` first, at most 200: history rows
/// and current memberships (open); an organisation that is not active contributes none. One
/// statement.
pub(crate) async fn person_timeline(
    pool: &Pool,
    member: &UserId,
) -> Result<(Vec<PersonSpan>, CommitId), IndexError> {
    let c = pool.get().await?;
    let rows = c
        .query(
            "SELECT mt.commit AS commit, x.org, x.org_name, x.from_at, x.to_at, x.how \
             FROM index_meta mt LEFT JOIN ( \
               SELECT u.* FROM ( \
                 SELECT h.org_user_id AS org, coalesce(o.pseudonym, o.user_id) AS org_name, \
                   h.from_at, h.to_at, h.how \
                 FROM membership_history h JOIN identities o ON o.user_id = h.org_user_id \
                 WHERE h.member_user_id = $1 AND o.status = 'active' AND o.kind = 'organisation' \
                 UNION ALL \
                 SELECT m.org_user_id, coalesce(o.pseudonym, o.user_id), m.since, \
                   NULL::timestamptz, NULL::text \
                 FROM memberships m JOIN identities o ON o.user_id = m.org_user_id \
                 WHERE m.member_user_id = $1 AND o.status = 'active' AND o.kind = 'organisation' \
               ) u ORDER BY u.from_at DESC, u.org LIMIT 200 \
             ) x ON true ORDER BY x.from_at DESC, x.org",
            &[&member.as_str()],
        )
        .await?;
    let commit = commit_of(&rows)?;
    let mut out = Vec::new();
    for row in &rows {
        let Some(org) = row.try_get::<_, Option<String>>("org")? else {
            continue;
        };
        let how: Option<String> = row.try_get("how")?;
        out.push(PersonSpan {
            org_user_id: user_id(org)?,
            org_name: row.try_get("org_name")?,
            from: row.try_get("from_at")?,
            to: row.try_get("to_at")?,
            how: how.as_deref().and_then(EndedHow::parse),
        });
    }
    Ok((out, commit))
}

/// Which members a search covers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scope {
    /// Current (listed) members.
    Current,
    /// Former members (left, removed, ended).
    Former,
    /// Both.
    Both,
}

/// What a member search hit is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HitState {
    /// A current member.
    Current {
        /// Holds the admin role.
        admin: bool,
        /// Listed since.
        since: OffsetDateTime,
    },
    /// A former member.
    Former {
        /// Began.
        from: OffsetDateTime,
        /// Ended.
        to: OffsetDateTime,
        /// How it ended.
        how: EndedHow,
        /// Was an admin when it ended.
        was_admin: bool,
    },
}

/// One member search hit (never the pseudonym).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemberHit {
    /// The member.
    pub user_id: UserId,
    /// Current or former, with dates.
    pub state: HitState,
    /// The op that began it (the cursor's third part).
    pub op: OpSeq,
}

/// One page of member search hits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemberSearchPage {
    /// By user_id, current before former, then by op.
    pub hits: Vec<MemberHit>,
    /// The next page's cursor ([`MemberCursor`] text), when full.
    pub next: Option<String>,
    /// The commit read at.
    pub commit: CommitId,
}

/// Where a member search continues: `<user_id>:<0|1>:<op>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemberCursor {
    /// The last hit's member.
    pub user_id: UserId,
    /// 0 current, 1 former.
    pub former: bool,
    /// Its op.
    pub op: OpSeq,
}

impl MemberCursor {
    /// The cursor after `h`.
    pub fn after(h: &MemberHit) -> MemberCursor {
        MemberCursor {
            user_id: h.user_id.clone(),
            former: matches!(h.state, HitState::Former { .. }),
            op: h.op,
        }
    }

    /// The text form back; `None` for anything else.
    pub fn parse(s: &str) -> Option<MemberCursor> {
        let mut parts = s.split(':');
        let user_id = UserId::from_registry(parts.next()?).ok()?;
        let former = match parts.next()? {
            "0" => false,
            "1" => true,
            _ => return None,
        };
        let op: u32 = parts.next()?.parse().ok()?;
        if parts.next().is_some() {
            return None;
        }
        Some(MemberCursor {
            user_id,
            former,
            op: OpSeq::new(op),
        })
    }
}

impl std::fmt::Display for MemberCursor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{}:{}:{}",
            self.user_id,
            if self.former { 1 } else { 0 },
            self.op.get()
        )
    }
}

/// A member search query, checked: the raw prefix and the pseudonym words.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemberQuery {
    /// The query trimmed and lower-cased: a prefix of a user_id.
    pub prefix: String,
    /// Its first 4 folded words when each has at least 2 characters; empty otherwise (no
    /// pseudonym match).
    pub words: Vec<String>,
}

/// The shortest member search query, in characters.
pub const MEMBER_QUERY_MIN: usize = 2;
/// The longest member search query, in characters.
pub const MEMBER_QUERY_MAX: usize = 32;

/// `q` trimmed and lower-cased, 2 to 32 characters (`QueryTooShort`, `QueryTooLong`), with its
/// first four folded words for the pseudonym match when each has at least 2 characters.
pub fn member_search_terms(q: &str) -> Result<MemberQuery, IndexError> {
    let prefix = q.trim().to_lowercase();
    let n = prefix.chars().count();
    if n < MEMBER_QUERY_MIN {
        return Err(IndexError::QueryTooShort);
    }
    if n > MEMBER_QUERY_MAX {
        return Err(IndexError::QueryTooLong);
    }
    let words: Vec<String> = crate::directory::fold::fold_search_terms(&prefix)
        .into_iter()
        .take(crate::directory::MAX_QUERY_TERMS)
        .collect();
    let words = if words
        .iter()
        .all(|w| w.chars().count() >= crate::directory::MIN_TERM_CHARS)
    {
        words
    } else {
        Vec::new()
    };
    Ok(MemberQuery { prefix, words })
}

/// The members of `org` (active) whose user_id starts with the query, or (for an identity the
/// directory lists: active and past `listed_by`) with a pseudonym word starting with each of
/// its words, among `scope`; ordered by user_id, current before former, then op; `after`
/// continues; `limit` clamped to 1..=50. One statement, built per call from a fixed number of
/// `EXISTS` clauses (never from the input's text) and sent unprepared.
pub(crate) async fn search_members(
    pool: &Pool,
    org: &UserId,
    q: &str,
    scope: Scope,
    after: Option<&MemberCursor>,
    limit: u32,
    listed_by: Option<i64>,
) -> Result<MemberSearchPage, IndexError> {
    let terms = member_search_terms(q)?;
    let limit = i64::from(limit.clamp(1, DRILLDOWN_PAGE));
    let prefix = crate::directory::escape_like(&terms.prefix);
    let patterns: Vec<String> = terms
        .words
        .iter()
        .map(|w| crate::directory::escape_like(w))
        .collect();
    let pseudonym = if patterns.is_empty() {
        String::new()
    } else {
        let exists: String = (0..patterns.len())
            .map(|n| {
                format!(
                    " AND EXISTS (SELECT 1 FROM search_terms st WHERE st.user_id = i.user_id \
                     AND st.term LIKE ${} || '%' ESCAPE '\\')",
                    n + 10
                )
            })
            .collect();
        format!(
            " OR EXISTS (SELECT 1 FROM identities i WHERE i.user_id = u.member \
               AND i.status = 'active'{listed}{exists})",
            listed = crate::directory::listed_clause(9)
        )
    };
    let sql = format!(
        "SELECT mt.commit AS commit, x.member, x.part, x.op, x.from_at, x.to_at, x.how, x.admin \
         FROM index_meta mt LEFT JOIN ( \
           SELECT u.* FROM ( \
             SELECT m.member_user_id AS member, 0 AS part, m.since_op AS op, m.since AS from_at, \
               NULL::timestamptz AS to_at, NULL::text AS how, \
               m.member_user_id = ANY(o.admins) AS admin \
             FROM memberships m JOIN identities o ON o.user_id = m.org_user_id \
             JOIN identities mi ON mi.user_id = m.member_user_id \
               AND mi.status IN ('active', 'disabling') \
             WHERE m.org_user_id = $1 AND $2::bool \
             UNION ALL \
             SELECT s.member, 1, s.from_op, s.from_at, s.to_at, s.how, s.was_admin \
             FROM ({ENDED_SPANS}) s WHERE $3::bool \
           ) u \
           WHERE {ACTIVE_ORG} \
             AND ($4::text IS NULL OR (u.member, u.part, u.op) > ($4::text, $5::int4, $6::int4)) \
             AND (u.member LIKE $7 || '%' ESCAPE '\\'{pseudonym}) \
           ORDER BY u.member, u.part, u.op LIMIT $8 \
         ) x ON true ORDER BY x.member, x.part, x.op"
    );
    let current = matches!(scope, Scope::Current | Scope::Both);
    let former = matches!(scope, Scope::Former | Scope::Both);
    let c_id = after.map(|a| a.user_id.as_str());
    let c_part: Option<i32> = after.map(|a| i32::from(a.former));
    let c_op = after.map(|a| op_to_db(a.op)).transpose()?;
    let org_id = org.as_str();
    let mut params: Vec<&(dyn tokio_postgres::types::ToSql + Sync)> = vec![
        &org_id, &current, &former, &c_id, &c_part, &c_op, &prefix, &limit,
    ];
    if !patterns.is_empty() {
        params.push(&listed_by);
        for p in &patterns {
            params.push(p);
        }
    }
    let c = pool.get().await?;
    let rows = c.query(sql.as_str(), &params).await?;
    let commit = commit_of(&rows)?;
    let mut hits = Vec::new();
    for row in &rows {
        let Some(m) = row.try_get::<_, Option<String>>("member")? else {
            continue;
        };
        let part: i32 = row.try_get("part")?;
        let from: OffsetDateTime = row.try_get("from_at")?;
        let admin: bool = row.try_get("admin")?;
        let state = if part == 0 {
            HitState::Current { admin, since: from }
        } else {
            let how: String = row.try_get("how")?;
            HitState::Former {
                from,
                to: row.try_get("to_at")?,
                how: EndedHow::parse(&how)
                    .ok_or_else(|| IndexError::Corrupt(format!("how `{how}`")))?,
                was_admin: admin,
            }
        };
        hits.push(MemberHit {
            user_id: user_id(m)?,
            state,
            op: op_from_db(row.try_get("op")?)?,
        });
    }
    let full = i64::try_from(hits.len()).ok() == Some(limit);
    let next = if full {
        hits.last().map(|h| MemberCursor::after(h).to_string())
    } else {
        None
    };
    Ok(MemberSearchPage { hits, next, commit })
}

#[cfg(test)]
mod tests {
    use sigillr_model::{By, Mapping, OpKind, Value};
    use time::Duration;

    use super::*;

    /// 2026-01-01T00:00:00Z.
    fn t0() -> OffsetDateTime {
        OffsetDateTime::from_unix_timestamp(1_767_225_600).expect("t0")
    }

    fn uid(s: &str) -> UserId {
        UserId::from_registry(s).expect("user_id")
    }

    /// The ops of `acme`, one a day from T0: `(kind, member, admin)`.
    fn ops(list: &[(&'static str, &str)]) -> Vec<OpRecord> {
        list.iter()
            .enumerate()
            .map(|(n, (kind, member))| {
                let mut detail = Mapping::new();
                if *kind == "member-remove-batch" {
                    detail.insert(
                        "members",
                        Value::Seq(member.split(',').map(Value::from).collect()),
                    );
                } else if let Some((m, flag)) = member.split_once('=') {
                    detail.insert("member", m);
                    detail.insert("admin", flag == "1");
                } else {
                    detail.insert("member", *member);
                }
                OpRecord {
                    seq: OpSeq::new(n as u32 + 1),
                    op: OpKind::new_static(kind),
                    at: t0() + Duration::days(n as i64),
                    user_id: uid("acme"),
                    by: By::User,
                    key: None,
                    detail,
                    prev: None,
                }
            })
            .collect()
    }

    fn brief(spans: &[Span]) -> Vec<(String, u32, u32, EndedHow, bool)> {
        spans
            .iter()
            .map(|s| {
                (
                    s.member.as_str().to_owned(),
                    s.from_op.get(),
                    s.to_op.get(),
                    s.how,
                    s.was_admin,
                )
            })
            .collect()
    }

    /// FTR-036 R-3: a span ended for cause is vouched for until the effective time, in a single
    /// and in a batch removal alike.
    #[test]
    fn span_vouched_until_is_effective_time_for_cause() {
        let mut o = ops(&[
            ("register", "x"),
            ("member-add", "alice"),
            ("member-add", "bob"),
            ("member-add", "carol"),
            ("member-remove", "alice"),
            ("member-remove-batch", "bob,carol"),
        ]);
        let t = t0() + Duration::hours(36);
        let stamp = sigillr_model::format::rfc3339(t).expect("rfc3339");
        o[4].detail.insert("reason", "for_cause");
        o[4].detail.insert("effective_from", stamp.as_str());
        o[5].detail.insert("reason", "for_cause");
        o[5].detail.insert("effective_from", stamp.as_str());
        let spans = history_spans(&o);
        assert_eq!(spans.len(), 3);
        for sp in &spans {
            assert_eq!(sp.reason, RemovalReason::ForCause, "{sp:?}");
            assert_eq!(sp.vouched_until, t, "{sp:?}");
            assert!(sp.vouched_until < sp.to_at);
            assert_eq!(sp.how, EndedHow::Removed);
        }
    }

    /// FTR-036 R-3: any other end is vouched for until the span's end, with its reason.
    #[test]
    fn span_vouched_until_is_end_otherwise() {
        let mut o = ops(&[
            ("register", "x"),
            ("member-add", "alice"),
            ("member-add", "bob"),
            ("member-add", "carol"),
            ("member-add", "dave"),
            ("member-leave", "alice"),
            ("member-remove", "bob"),
            ("member-remove", "carol"),
            ("member-remove", "dave"),
        ]);
        o[7].detail.insert("reason", "ended");
        // A time on a reason other than for cause is not read.
        o[8].detail.insert("reason", "left");
        o[8].detail.insert("effective_from", "2026-01-02T00:00:00Z");
        let spans = history_spans(&o);
        let got: Vec<(&str, RemovalReason, bool)> = spans
            .iter()
            .map(|s| (s.member.as_str(), s.reason, s.vouched_until == s.to_at))
            .collect();
        assert_eq!(
            got,
            vec![
                ("alice", RemovalReason::Left, true),
                ("bob", RemovalReason::Removed, true),
                ("carol", RemovalReason::Ended, true),
                ("dave", RemovalReason::Left, true),
            ]
        );
        assert_eq!(spans[3].how, EndedHow::Removed);
    }

    /// FTR-034 R-2.
    #[test]
    fn member_is_listed_by_status() {
        assert!(member_is_listed(IdentityStatus::Active));
        assert!(member_is_listed(IdentityStatus::Disabling));
        assert!(!member_is_listed(IdentityStatus::Disabled));
        assert!(!member_is_listed(IdentityStatus::Retired));
    }

    /// FTR-034 R-5.
    #[test]
    fn history_spans_come_from_add_leave_and_remove_ops() {
        let o = ops(&[
            ("register", "x"),
            ("member-add", "alice"),
            ("member-add", "bob"),
            ("member-add", "carol"),
            ("member-leave", "alice"),
            ("member-remove", "bob"),
            ("profile_edit", "x"),
        ]);
        let spans = history_spans(&o);
        assert_eq!(
            brief(&spans),
            vec![
                ("alice".into(), 2, 5, EndedHow::Left, false),
                ("bob".into(), 3, 6, EndedHow::Removed, false),
            ]
        );
        assert_eq!(spans[0].from_at, t0() + Duration::days(1));
        assert_eq!(spans[0].to_at, t0() + Duration::days(4));
        // carol's add has no end: an open membership, not a span.
        assert!(spans.iter().all(|s| s.member != uid("carol")));
        // A member listed without an add op is dated from the first op.
        let spans = history_spans(&ops(&[("register", "x"), ("member-remove", "dave")]));
        assert_eq!(
            brief(&spans),
            vec![("dave".into(), 0, 2, EndedHow::Removed, false)]
        );
        assert_eq!(spans[0].from_at, t0());
        assert!(history_spans(&[]).is_empty());
    }

    /// FTR-034 R-5.
    #[test]
    fn re_adding_after_leaving_gives_two_spans() {
        let o = ops(&[
            ("register", "x"),
            ("member-add", "alice"),
            ("member-leave", "alice"),
            ("member-add", "alice"),
            ("member-remove", "alice"),
            ("member-add", "alice"),
        ]);
        assert_eq!(
            brief(&history_spans(&o)),
            vec![
                ("alice".into(), 2, 3, EndedHow::Left, false),
                ("alice".into(), 4, 5, EndedHow::Removed, false),
            ]
        );
        // A second end with no add between gives no span.
        let o = ops(&[
            ("register", "x"),
            ("member-add", "alice"),
            ("member-remove", "alice"),
            ("member-remove", "alice"),
        ]);
        assert_eq!(history_spans(&o).len(), 1);
    }

    /// FTR-034 R-6: every span begins with its own `member-add`, and a batch removal ends
    /// spans without starting any, so an organisation at its ops cap holds at most the cap in
    /// spans, single removals and batches alike.
    #[test]
    fn spans_never_exceed_half_the_ops_cap() {
        let cap = sigillr_model::caps::OPS_MAX_ORGANISATION;
        // Batches: 500 adds then one batch op, as long as the cap allows.
        let names: Vec<String> = (0..cap).map(|n| format!("m{n}")).collect();
        let mut list: Vec<(&'static str, String)> = vec![("register", "x".to_owned())];
        let mut n = 0;
        while list.len() + 501 <= cap {
            let round: Vec<&str> = names[n..n + 500].iter().map(String::as_str).collect();
            for m in &round {
                list.push(("member-add", (*m).to_owned()));
            }
            list.push(("member-remove-batch", round.join(",")));
            n += 500;
        }
        // Then single add and leave pairs up to the cap.
        while list.len() + 2 <= cap {
            list.push(("member-add", names[n].clone()));
            list.push(("member-leave", names[n].clone()));
            n += 1;
        }
        let refs: Vec<(&'static str, &str)> = list.iter().map(|(k, m)| (*k, m.as_str())).collect();
        let o = ops(&refs);
        assert!(o.len() <= cap);
        let spans = history_spans(&o);
        let adds = o.iter().filter(|x| x.op.as_str() == "member-add").count();
        assert_eq!(spans.len(), adds, "one span per add that ended");
        assert!(spans.len() <= cap, "{} spans", spans.len());
        assert!(
            spans.len() > cap / 2,
            "batches pass half the cap: {}",
            spans.len()
        );
    }

    /// FTR-034 R-8.
    #[test]
    fn history_span_records_was_admin() {
        let o = ops(&[
            ("register", "x"),
            ("member-add", "alice"),
            ("member-role", "alice=1"),
            ("member-remove", "alice"),
            ("member-add", "alice"),
            ("member-leave", "alice"),
            ("member-add", "bob"),
            ("member-role", "bob=1"),
            ("member-leave", "bob"),
            ("member-add", "carol"),
            ("member-role", "carol=1"),
            ("member-role", "carol=0"),
            ("member-add", "dave"),
            ("member-role", "dave=1"),
            ("member-remove-batch", "carol,dave"),
        ]);
        assert_eq!(
            brief(&history_spans(&o)),
            vec![
                ("alice".into(), 2, 4, EndedHow::Removed, true),
                // the re-add cleared the role
                ("alice".into(), 5, 6, EndedHow::Left, false),
                ("bob".into(), 7, 9, EndedHow::Left, true),
                ("carol".into(), 10, 15, EndedHow::Removed, false),
                ("dave".into(), 13, 15, EndedHow::Removed, true),
            ]
        );
    }

    /// FTR-034 R-11: one removed span per member of a batch, each with its own start and the
    /// batch's end; a name that is no longer a member is skipped.
    #[test]
    fn batch_spans_one_per_member_and_skip_non_members() {
        let o = ops(&[
            ("register", "x"),
            ("member-add", "alice"),
            ("member-add", "bob"),
            ("member-leave", "bob"),
            ("member-remove-batch", "alice,bob"),
        ]);
        assert_eq!(
            brief(&history_spans(&o)),
            vec![
                ("bob".into(), 3, 4, EndedHow::Left, false),
                ("alice".into(), 2, 5, EndedHow::Removed, false),
            ]
        );
    }

    /// FTR-034 R-7.
    #[test]
    fn member_search_terms_fold_and_split() {
        let q = member_search_terms("  José Núñez ").expect("query");
        assert_eq!(q.prefix, "josé núñez");
        assert_eq!(q.words, vec!["jose".to_owned(), "nunez".to_owned()]);
        let q = member_search_terms("a.b").expect("query");
        assert_eq!(q.prefix, "a.b");
        assert!(q.words.is_empty());
        let q = member_search_terms("Sam").expect("query");
        assert_eq!(q.prefix, "sam");
        assert_eq!(q.words, vec!["sam".to_owned()]);
        assert!(matches!(
            member_search_terms("x"),
            Err(IndexError::QueryTooShort)
        ));
        assert!(matches!(
            member_search_terms("   "),
            Err(IndexError::QueryTooShort)
        ));
        assert!(matches!(
            member_search_terms(&"a".repeat(33)),
            Err(IndexError::QueryTooLong)
        ));
        let q = member_search_terms("one two three four five").expect("query");
        assert_eq!(q.words.len(), 4);
    }

    #[test]
    fn cursors_round_trip() {
        let c = FormerCursor {
            to: t0() + Duration::days(62) + Duration::microseconds(18_367_123_456),
            member: uid("alice"),
            from_op: OpSeq::new(7),
        };
        assert_eq!(FormerCursor::parse(&c.to_string()), Some(c.clone()));
        assert_eq!(FormerCursor::parse("x:alice:1"), None);
        assert_eq!(FormerCursor::parse("1:alice"), None);
        assert_eq!(FormerCursor::parse("1:Alice:1"), None);
        let r = RoleCursor {
            admin: true,
            user_id: uid("bob"),
        };
        assert_eq!(r.to_string(), "0:bob");
        assert_eq!(RoleCursor::parse("1:bob").map(|r| r.admin), Some(false));
        assert_eq!(RoleCursor::parse("2:bob"), None);
        let m = MemberCursor {
            user_id: uid("sam"),
            former: true,
            op: OpSeq::new(3),
        };
        assert_eq!(MemberCursor::parse(&m.to_string()), Some(m));
        assert_eq!(month_window(2026, 13), None);
        assert_eq!(
            month_window(2026, 12).map(|w| w.1),
            Some(t0() + Duration::days(365))
        );
    }
}
