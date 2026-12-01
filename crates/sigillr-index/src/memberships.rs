//! The memberships projection (FEAT-046): one `memberships` row per entry of `members` of an
//! organisation's `identity.yaml`, with the seq and time of the latest `member-add` op naming
//! that member. An organisation with no `identity.yaml` at head (parked) passes no dir, so its
//! rows go with its `identities` row. Admin roles are read from `identities.admins`.

use sigillr_model::{CommitId, Kind, OpRecord, OpSeq, UserId};
use sigillr_pg::{GenericClient, Pool};
use sigillr_store::IdentityDir;
use time::OffsetDateTime;

use crate::IndexError;
use crate::core::{op_to_db, user_id};
use crate::schema::commit_id;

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
    let c = pool.get().await?;
    let rows = c
        .query(
            "SELECT mt.commit AS commit, x.org_user_id, x.org_pseudonym, x.since, x.admin \
             FROM index_meta mt LEFT JOIN ( \
               SELECT m.org_user_id, coalesce(o.pseudonym, o.user_id) AS org_pseudonym, \
                      m.since, m.member_user_id = ANY(o.admins) AS admin \
               FROM memberships m JOIN identities o ON o.user_id = m.org_user_id \
               WHERE m.member_user_id = $1 AND o.status = 'active' AND o.kind = 'organisation' \
             ) x ON true ORDER BY x.org_user_id",
            &[&member.as_str()],
        )
        .await?;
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
