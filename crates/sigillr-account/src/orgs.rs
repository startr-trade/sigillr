//! Organisations and their members (FEAT-046).
//!
//! An organisation is an identity of kind `organisation`; its `identity.yaml` lists its
//! `members` and, among them, its `admins`. Invitations wait in the private store and only
//! an accepted membership is published. Registering an organisation needs an invite code
//! issued by an active identity.

use std::fmt;
use std::sync::Arc;

use sha2::{Digest, Sha256};
use sigillr_index::IndexError;
use sigillr_model::{
    Actor, AuditEvent, By, IdentityRecord, IdentityStatus, Kind, Mapping, OpKind, OpSeq, Subject,
    UserId,
};
use sigillr_private::{Invite, IssueError, OrgCodeRow, PrivateError, TakeError};
use sigillr_store::{Committed, Precondition, StoreError};
use time::OffsetDateTime;
pub use uuid::Uuid;

use crate::login::LoggedIn;
use crate::notice::NoticeAck;
use crate::publish::{PublishError, PublishTarget, publish};
use crate::{AccountDeps, Job, JobError, blocking};

/// The op that lists a member who accepted an invitation.
pub const MEMBER_ADD: OpKind = OpKind::new_static("member-add");
/// The op that removes a member (and their admin role).
pub const MEMBER_REMOVE: OpKind = OpKind::new_static("member-remove");
/// The op that gives or takes a member's admin role.
pub const MEMBER_ROLE: OpKind = OpKind::new_static("member-role");

/// Audit: an invitation was stored.
pub const ORG_INVITE_CREATED: &str = "org.invite_created";
/// Audit: a member accepted and was listed.
pub const ORG_MEMBER_ADDED: &str = "org.member_added";
/// Audit: a member was removed.
pub const ORG_MEMBER_REMOVED: &str = "org.member_removed";
/// Audit: a member's admin role changed.
pub const ORG_MEMBER_ROLE: &str = "org.member_role";
/// Audit: an invite code was issued (never the code).
pub const ORG_CODE_ISSUED: &str = "org.code_issued";
/// Audit: an organisation registered with a code (never the code).
pub const ORG_CODE_USED: &str = "org.code_used";

/// The purge job's name.
pub const PURGE_JOB: &str = "org-invites-purge";

/// The window of [`OrgConfig::codes_per_window`] and how long a code's row is kept.
pub const CODE_WINDOW: time::Duration = time::Duration::days(30);

/// The organisation settings (`SIGILLR_ORG_*`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrgConfig {
    /// How long an invitation may be accepted (`SIGILLR_ORG_INVITE_TTL_DAYS`, 14 days).
    pub invite_ttl: time::Duration,
    /// The most members an organisation lists (`SIGILLR_ORG_MAX_MEMBERS`, 1000).
    pub max_members: usize,
    /// How long an invite code is valid (`SIGILLR_ORG_CODE_TTL_DAYS`, 14 days).
    pub code_ttl: time::Duration,
    /// Codes one identity may issue in any [`CODE_WINDOW`] (`SIGILLR_ORG_CODES_PER_IDENTITY`, 5).
    pub codes_per_window: u32,
}

impl Default for OrgConfig {
    fn default() -> Self {
        OrgConfig {
            invite_ttl: time::Duration::days(14),
            max_members: 1000,
            code_ttl: time::Duration::days(14),
            codes_per_window: 5,
        }
    }
}

/// Who acts on an organisation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Acting {
    /// The organisation's own login (a key bound to it): every power.
    OrgLogin,
    /// A person listed in the organisation's `members` and `admins`.
    AdminMember,
}

/// Why an organisation action was refused or failed.
#[derive(Debug, thiserror::Error)]
pub enum OrgError {
    /// The identity is not an active organisation (or does not exist).
    #[error("not an organisation")]
    NotAnOrganisation,
    /// The member is not an active person.
    #[error("not a person")]
    NotAPerson,
    /// The login may not administer this organisation.
    #[error("not an admin of the organisation")]
    NotAdmin,
    /// The person is already a member.
    #[error("already a member")]
    AlreadyMember,
    /// The person is not a member.
    #[error("not a member")]
    NotAMember,
    /// The organisation lists the most members it may.
    #[error("too many members")]
    TooManyMembers,
    /// No such invitation.
    #[error("no such invitation")]
    InviteNotFound,
    /// The invitation has expired.
    #[error("the invitation has expired")]
    InviteExpired,
    /// The invitation names another person.
    #[error("the invitation names another person")]
    WrongMember,
    /// The acting identity is not active.
    #[error("the identity is not active")]
    NotActive,
    /// The organisation changed concurrently, twice.
    #[error("the organisation changed concurrently")]
    Conflict,
    /// The issuer issued the most codes the window allows.
    #[error("too many codes issued")]
    TooManyCodes {
        /// Until the oldest code in the window leaves it.
        retry_after: time::Duration,
    },
    /// The permanence notice must be acknowledged first.
    #[error(transparent)]
    Notice(PublishError),
    /// The registry failed.
    #[error("the registry failed: {0}")]
    Store(StoreError),
    /// The private store failed.
    #[error(transparent)]
    Private(PrivateError),
    /// The index failed.
    #[error(transparent)]
    Index(IndexError),
}

/// Why an organisation's sign-up code was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OrgCodeRefusal {
    /// No code was typed.
    Required,
    /// Malformed, unknown, used or expired, or its issuer is no longer active: one answer.
    Invalid,
    /// The private store or the index cannot be asked.
    Unavailable,
}

/// The 32 characters of Crockford base32, as `key_ticket.rs` uses them.
const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
/// The characters of an invite code.
const CODE_LEN: usize = 16;

/// An invite code for registering an organisation: 16 Crockford base32 characters (80 random
/// bits). Shown once to the issuer; only its SHA-256 is stored; never logged.
#[derive(Clone, PartialEq, Eq)]
pub struct OrgCode(String);

impl fmt::Debug for OrgCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "OrgCode({})", self.0)
    }
}

impl OrgCode {
    /// A new random code.
    pub fn random() -> Result<OrgCode, getrandom::Error> {
        let mut b = [0u8; 10];
        getrandom::getrandom(&mut b)?;
        let mut bits: u128 = b.iter().fold(0, |acc, x| (acc << 8) | u128::from(*x));
        let mut out = [0u8; CODE_LEN];
        for c in out.iter_mut().rev() {
            *c = ALPHABET[(bits & 31) as usize];
            bits >>= 5;
        }
        Ok(OrgCode(out.iter().map(|&c| char::from(c)).collect()))
    }

    /// Reads a typed code: case is ignored, spaces and hyphens are dropped, and `I`/`L` read as
    /// `1`, `O` as `0`. `None` unless 16 alphabet characters remain.
    pub fn parse(typed: &str) -> Option<OrgCode> {
        let mut out = String::with_capacity(CODE_LEN);
        for ch in typed.chars() {
            let c = match ch.to_ascii_uppercase() {
                ' ' | '-' => continue,
                'I' | 'L' => '1',
                'O' => '0',
                c => c,
            };
            if !c.is_ascii() || !ALPHABET.contains(&(c as u8)) {
                return None;
            }
            out.push(c);
        }
        (out.len() == CODE_LEN).then_some(OrgCode(out))
    }

    /// The 16 characters.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The code grouped for showing: `XXXX-XXXX-XXXX-XXXX`.
    pub fn display(&self) -> String {
        let b = self.0.as_bytes();
        b.chunks(4)
            .map(|c| String::from_utf8_lossy(c).into_owned())
            .collect::<Vec<_>>()
            .join("-")
    }

    /// SHA-256 of [`OrgCode::as_str`]: what the private store keeps.
    pub fn hash(&self) -> [u8; 32] {
        Sha256::digest(self.0.as_bytes()).into()
    }
}

/// A code just issued, with its end of validity.
#[derive(Debug, Clone)]
pub struct IssuedCode {
    /// The code, shown once.
    pub code: OrgCode,
    /// When it stops being valid.
    pub expires_at: OffsetDateTime,
}

/// Whether `who` may administer `org` (read at the registry head by the caller, never from
/// the index): the organisation's own login, or a member holding the admin role.
pub fn authorise_admin(who: &LoggedIn, org: &IdentityRecord) -> Result<Acting, OrgError> {
    if org.kind != Kind::Organisation {
        return Err(OrgError::NotAnOrganisation);
    }
    if who.user_id == org.user_id {
        return Ok(Acting::OrgLogin);
    }
    if org.members.contains(&who.user_id) && org.admins.contains(&who.user_id) {
        return Ok(Acting::AdminMember);
    }
    Err(OrgError::NotAdmin)
}

fn is_active_org(org: &IdentityRecord) -> bool {
    org.kind == Kind::Organisation && org.status == IdentityStatus::Active
}

/// `org` with `member` listed, in sorted order.
pub fn plan_add(
    org: &IdentityRecord,
    member: &IdentityRecord,
    max: usize,
) -> Result<IdentityRecord, OrgError> {
    if !is_active_org(org) {
        return Err(OrgError::NotAnOrganisation);
    }
    if member.kind != Kind::Person || member.status != IdentityStatus::Active {
        return Err(OrgError::NotAPerson);
    }
    let at = match org.members.binary_search(&member.user_id) {
        Ok(_) => return Err(OrgError::AlreadyMember),
        Err(at) => at,
    };
    if org.members.len() >= max {
        return Err(OrgError::TooManyMembers);
    }
    let mut out = org.clone();
    out.members.insert(at, member.user_id.clone());
    Ok(out)
}

/// `org` without `member`, in `members` and in `admins`.
pub fn plan_remove(org: &IdentityRecord, member: &UserId) -> Result<IdentityRecord, OrgError> {
    if !org.members.contains(member) {
        return Err(OrgError::NotAMember);
    }
    let mut out = org.clone();
    out.members.retain(|m| m != member);
    out.admins.retain(|m| m != member);
    Ok(out)
}

/// `org` with `member`'s admin role set to `admin`; `None` when it already is.
pub fn plan_set_admin(
    org: &IdentityRecord,
    member: &UserId,
    admin: bool,
) -> Result<Option<IdentityRecord>, OrgError> {
    if !org.members.contains(member) {
        return Err(OrgError::NotAMember);
    }
    let pos = org.admins.binary_search(member);
    let mut out = org.clone();
    match (pos, admin) {
        (Ok(_), true) | (Err(_), false) => return Ok(None),
        (Err(at), true) => out.admins.insert(at, member.clone()),
        (Ok(at), false) => {
            out.admins.remove(at);
        }
    }
    Ok(Some(out))
}

/// One record and its ops head, read at the registry head.
type AtHead = Option<(IdentityRecord, Option<OpSeq>)>;

/// The records of `ids` at the registry head (one snapshot), with that head.
async fn read_at_head(
    d: &AccountDeps,
    ids: Vec<UserId>,
) -> Result<(Vec<AtHead>, sigillr_model::CommitId), StoreError> {
    let reader = d.reader.clone();
    blocking(move || {
        let head = reader.head()?;
        let snap = reader.snapshot(head)?;
        let mut out = Vec::with_capacity(ids.len());
        for id in &ids {
            out.push(
                snap.identity(id)?
                    .map(|dir| (dir.identity, dir.ops.last().map(|o| o.seq))),
            );
        }
        Ok((out, head))
    })
    .await
}

fn audit(d: &AccountDeps, kind: &'static str, who: &UserId, subjects: Vec<Subject>) {
    d.audit.emit(AuditEvent {
        kind,
        at: d.clock.now(),
        actor: Actor::User(who.clone()),
        subjects,
        correlation_id: None,
    });
}

fn is_ops_head(e: &PublishError) -> bool {
    matches!(
        e,
        PublishError::Store(StoreError::PreconditionFailed(Precondition::OpsHeadIs(_)))
    )
}

fn is_status(e: &PublishError) -> bool {
    matches!(
        e,
        PublishError::Store(StoreError::PreconditionFailed(
            Precondition::IdentityStatusIs(_)
        ))
    )
}

fn publish_error(e: PublishError) -> OrgError {
    match e {
        PublishError::Store(e) => OrgError::Store(e),
        e => OrgError::Notice(e),
    }
}

/// Invites `member` into `org` (stored privately; nothing is published). An invitation already
/// pending for the pair is answered unchanged.
pub async fn invite(
    d: &AccountDeps,
    who: &LoggedIn,
    org: &UserId,
    member: &UserId,
) -> Result<Invite, OrgError> {
    let (mut recs, _) = read_at_head(d, vec![org.clone()])
        .await
        .map_err(OrgError::Store)?;
    let Some((org_rec, _)) = recs.pop().flatten() else {
        return Err(OrgError::NotAnOrganisation);
    };
    if !is_active_org(&org_rec) {
        return Err(OrgError::NotAnOrganisation);
    }
    let (ix, _) = d.index.identity(org).await.map_err(OrgError::Index)?;
    let org_rec = ix.map(|a| a.identity.record).unwrap_or(org_rec);
    authorise_admin(who, &org_rec)?;
    d.commit_and_index(org, |e| {
        e.push_op(MEMBER_ROLE, By::User, None, Mapping::new()).map(|_| ())
    })
    .await
    .map_err(OrgError::Store)?;
    let (answer, _) = d.index.identity(member).await.map_err(OrgError::Index)?;
    let Some(answer) = answer else {
        return Err(OrgError::NotAPerson);
    };
    plan_add(&org_rec, &answer.identity.record, d.cfg.orgs.max_members)?;
    let now = d.clock.now();
    let inv = d
        .private
        .org_invites()
        .create(org, member, now + d.cfg.orgs.invite_ttl)
        .await
        .map_err(OrgError::Private)?;
    audit(
        d,
        ORG_INVITE_CREATED,
        &who.user_id,
        vec![Subject::User(org.clone()), Subject::User(member.clone())],
    );
    Ok(inv)
}

/// The invitations `org` has pending, for an admin of it (read at the registry head).
pub async fn invites_sent(
    d: &AccountDeps,
    who: &LoggedIn,
    org: &UserId,
) -> Result<Vec<Invite>, OrgError> {
    let (mut recs, _) = read_at_head(d, vec![org.clone()])
        .await
        .map_err(OrgError::Store)?;
    let Some((org_rec, _)) = recs.pop().flatten().filter(|(o, _)| is_active_org(o)) else {
        return Err(OrgError::NotAnOrganisation);
    };
    authorise_admin(who, &org_rec)?;
    d.private
        .org_invites()
        .sent_by(org, d.clock.now())
        .await
        .map_err(OrgError::Private)
}

/// The organisation `org` as an admin sees it, read at the registry head (never the index):
/// its record and how `who` acts on it.
pub async fn administered(
    d: &AccountDeps,
    who: &LoggedIn,
    org: &UserId,
) -> Result<(IdentityRecord, Acting), OrgError> {
    let (mut recs, _) = read_at_head(d, vec![org.clone()])
        .await
        .map_err(OrgError::Store)?;
    let Some((org_rec, _)) = recs.pop().flatten().filter(|(o, _)| is_active_org(o)) else {
        return Err(OrgError::NotAnOrganisation);
    };
    let acting = authorise_admin(who, &org_rec)?;
    Ok((org_rec, acting))
}

async fn restore(d: &AccountDeps, inv: &Invite) {
    if let Err(e) = d.private.org_invites().restore(inv).await {
        tracing::warn!(error = %e, invite = %inv.id, "invitation not restored after a failed accept");
    }
}

/// Accepts invitation `invite` as the person it names: commits the membership through the
/// permanence notice (the member's acknowledgement), with one re-read on a concurrent change.
pub async fn accept(
    d: &AccountDeps,
    who: &LoggedIn,
    invite: Uuid,
    ack: &NoticeAck,
) -> Result<Committed, OrgError> {
    let now = d.clock.now();
    let inv = d
        .private
        .org_invites()
        .take(invite, &who.user_id, now)
        .await
        .map_err(|e| match e {
            TakeError::NotFound => OrgError::InviteNotFound,
            TakeError::Expired => OrgError::InviteExpired,
            TakeError::WrongMember => OrgError::WrongMember,
            TakeError::Private(e) => OrgError::Private(e),
        })?;
    let mut retried = false;
    loop {
        let read = read_at_head(d, vec![inv.org.clone(), who.user_id.clone()]).await;
        let (mut recs, head_commit) = match read {
            Ok(r) => r,
            Err(e) => {
                restore(d, &inv).await;
                return Err(OrgError::Store(e));
            }
        };
        let member = recs.pop().flatten();
        let org = recs.pop().flatten();
        let Some((org, ops_head)) = org.filter(|(o, _)| is_active_org(o)) else {
            return Err(OrgError::NotAnOrganisation);
        };
        let Some((member, _)) = member else {
            restore(d, &inv).await;
            return Err(OrgError::NotActive);
        };
        let planned = match plan_add(&org, &member, d.cfg.orgs.max_members) {
            Ok(p) => p,
            Err(OrgError::AlreadyMember) => {
                return Ok(Committed {
                    commit: head_commit,
                    parent: head_commit,
                    changed: Vec::new(),
                });
            }
            Err(OrgError::NotAPerson) => {
                restore(d, &inv).await;
                return Err(OrgError::NotActive);
            }
            Err(e) => {
                restore(d, &inv).await;
                return Err(e);
            }
        };
        let mut detail = Mapping::new();
        detail.insert("member", who.user_id.as_str());
        detail.insert("accepted_with", who.key_fingerprint.to_string());
        let target = PublishTarget::OnBehalfOf {
            target: inv.org.clone(),
            acting: who.user_id.clone(),
        };
        let out = publish(d, target, Some(ack), move |edit| {
            edit.require(&Precondition::OpsHeadIs(ops_head))?;
            edit.require(&Precondition::IdentityStatusIs(IdentityStatus::Active))?;
            edit.put_identity(planned)?;
            edit.push_op(MEMBER_ADD, By::User, None, detail)?;
            Ok(())
        })
        .await;
        match out {
            Ok(c) => {
                audit(
                    d,
                    ORG_MEMBER_ADDED,
                    &who.user_id,
                    vec![
                        Subject::User(inv.org.clone()),
                        Subject::User(who.user_id.clone()),
                    ],
                );
                return Ok(c);
            }
            Err(e) if is_ops_head(&e) && !retried => retried = true,
            Err(e) if is_ops_head(&e) => {
                restore(d, &inv).await;
                return Err(OrgError::Conflict);
            }
            Err(e) if is_status(&e) => return Err(OrgError::NotAnOrganisation),
            Err(e) => {
                restore(d, &inv).await;
                return Err(publish_error(e));
            }
        }
    }
}

/// Declines invitation `invite` as the person it names; it is deleted.
pub async fn decline(d: &AccountDeps, who: &LoggedIn, invite: Uuid) -> Result<(), OrgError> {
    let now = d.clock.now();
    match d
        .private
        .org_invites()
        .take(invite, &who.user_id, now)
        .await
    {
        Ok(_) => Ok(()),
        Err(TakeError::Private(e)) => Err(OrgError::Private(e)),
        // An expired invitation is gone for the person as well; the purge removes it.
        Err(TakeError::Expired | TakeError::NotFound | TakeError::WrongMember) => {
            Err(OrgError::InviteNotFound)
        }
    }
}

/// An admin's change to `org`: read at head, authorised, planned by `plan`, published with
/// `kind` and `detail` (plus `acting` for an admin member), retried once on a concurrent change.
async fn admin_change<P>(
    d: &AccountDeps,
    who: &LoggedIn,
    org: &UserId,
    ack: &NoticeAck,
    kind: OpKind,
    mut detail: Mapping,
    plan: P,
) -> Result<Option<Committed>, OrgError>
where
    P: Fn(&IdentityRecord) -> Result<Option<IdentityRecord>, OrgError>,
{
    let mut retried = false;
    loop {
        let (mut recs, _) = read_at_head(d, vec![org.clone()])
            .await
            .map_err(OrgError::Store)?;
        let Some((org_rec, ops_head)) = recs.pop().flatten().filter(|(o, _)| is_active_org(o))
        else {
            return Err(OrgError::NotAnOrganisation);
        };
        let acting = authorise_admin(who, &org_rec)?;
        let Some(planned) = plan(&org_rec)? else {
            return Ok(None);
        };
        let target = match acting {
            Acting::OrgLogin => PublishTarget::Existing(org.clone()),
            Acting::AdminMember => {
                detail.insert("acting", who.user_id.as_str());
                PublishTarget::OnBehalfOf {
                    target: org.clone(),
                    acting: who.user_id.clone(),
                }
            }
        };
        let key = who.key_fingerprint;
        let (k, det) = (kind.clone(), detail.clone());
        let out = publish(d, target, Some(ack), move |edit| {
            edit.require(&Precondition::OpsHeadIs(ops_head))?;
            edit.require(&Precondition::IdentityStatusIs(IdentityStatus::Active))?;
            edit.put_identity(planned)?;
            edit.push_op(k, By::User, Some(key), det)?;
            Ok(())
        })
        .await;
        match out {
            Ok(c) => return Ok(Some(c)),
            Err(e) if is_ops_head(&e) && !retried => retried = true,
            Err(e) if is_ops_head(&e) => return Err(OrgError::Conflict),
            Err(e) if is_status(&e) => return Err(OrgError::NotAnOrganisation),
            Err(e) => return Err(publish_error(e)),
        }
    }
}

/// Removes `member` from `org` (and from its admins).
pub async fn remove_member(
    d: &AccountDeps,
    who: &LoggedIn,
    org: &UserId,
    member: &UserId,
    ack: &NoticeAck,
) -> Result<Committed, OrgError> {
    let mut detail = Mapping::new();
    detail.insert("member", member.as_str());
    let m = member.clone();
    let c = admin_change(d, who, org, ack, MEMBER_REMOVE, detail, move |o| {
        plan_remove(o, &m).map(Some)
    })
    .await?
    .ok_or(OrgError::NotAMember)?;
    audit(
        d,
        ORG_MEMBER_REMOVED,
        &who.user_id,
        vec![Subject::User(org.clone()), Subject::User(member.clone())],
    );
    Ok(c)
}

/// Gives (`admin`) or takes the admin role of `member` of `org`; `None` when nothing changes.
pub async fn set_admin(
    d: &AccountDeps,
    who: &LoggedIn,
    org: &UserId,
    member: &UserId,
    admin: bool,
    ack: &NoticeAck,
) -> Result<Option<Committed>, OrgError> {
    let mut detail = Mapping::new();
    detail.insert("member", member.as_str());
    detail.insert("admin", admin);
    let m = member.clone();
    let c = admin_change(d, who, org, ack, MEMBER_ROLE, detail, move |o| {
        plan_set_admin(o, &m, admin)
    })
    .await?;
    if c.is_some() {
        audit(
            d,
            ORG_MEMBER_ROLE,
            &who.user_id,
            vec![Subject::User(org.clone()), Subject::User(member.clone())],
        );
    }
    Ok(c)
}

/// Issues an invite code to the logged-in identity, which must be active in the index.
pub async fn issue_code(d: &AccountDeps, who: &LoggedIn) -> Result<IssuedCode, OrgError> {
    let (answer, _) = d
        .index
        .identity(&who.user_id)
        .await
        .map_err(OrgError::Index)?;
    if answer.map(|a| a.identity.record.status) != Some(IdentityStatus::Active) {
        return Err(OrgError::NotActive);
    }
    let code = OrgCode::random().map_err(|e| {
        tracing::error!(error = %e, "no randomness: invite code refused");
        OrgError::Store(StoreError::Io(std::io::Error::other("no randomness")))
    })?;
    let now = d.clock.now();
    let cfg = &d.cfg.orgs;
    let expires_at = now + cfg.code_ttl;
    match d
        .private
        .org_codes()
        .issue(
            &who.user_id,
            code.hash(),
            now,
            expires_at,
            cfg.codes_per_window,
            CODE_WINDOW,
        )
        .await
    {
        Ok(_) => {}
        Err(IssueError::TooMany { oldest }) => {
            return Err(OrgError::TooManyCodes {
                retry_after: (oldest + CODE_WINDOW - now).max(time::Duration::ZERO),
            });
        }
        Err(IssueError::Private(e)) => return Err(OrgError::Private(e)),
    }
    audit(
        d,
        ORG_CODE_ISSUED,
        &who.user_id,
        vec![Subject::User(who.user_id.clone())],
    );
    Ok(IssuedCode { code, expires_at })
}

/// The codes the logged-in identity issued in the last [`CODE_WINDOW`], never a code.
pub async fn codes_of(d: &AccountDeps, who: &LoggedIn) -> Result<Vec<OrgCodeRow>, OrgError> {
    let now = d.clock.now();
    d.private
        .org_codes()
        .issued_by(&who.user_id, now - CODE_WINDOW)
        .await
        .map_err(OrgError::Private)
}

/// Spends `code` for the organisation `org` being registered; the issuer, who must still be
/// active in the index (else the code is released and refused).
pub(crate) async fn take_code(
    d: &AccountDeps,
    code: &OrgCode,
    org: &UserId,
) -> Result<UserId, OrgCodeRefusal> {
    let now = d.clock.now();
    let issuer = match d.private.org_codes().take(code.hash(), org, now).await {
        Ok(Some(issuer)) => issuer,
        Ok(None) => return Err(OrgCodeRefusal::Invalid),
        Err(e) => {
            tracing::warn!(error = %e, "invite code not checked: private store unavailable");
            return Err(OrgCodeRefusal::Unavailable);
        }
    };
    match d.index.identity(&issuer).await {
        Ok((Some(a), _)) if a.identity.record.status == IdentityStatus::Active => Ok(issuer),
        Ok(_) => {
            release_code(d, code).await;
            Err(OrgCodeRefusal::Invalid)
        }
        Err(e) => {
            tracing::warn!(error = %e, "invite code's issuer not checked: index unavailable");
            release_code(d, code).await;
            Err(OrgCodeRefusal::Unavailable)
        }
    }
}

/// Makes a spent code unused again; a failure is logged (the code stays spent), never returned.
pub(crate) async fn release_code(d: &AccountDeps, code: &OrgCode) {
    if let Err(e) = d.private.org_codes().release(code.hash()).await {
        tracing::warn!(error = %e, "invite code not released; it stays spent");
    }
}

/// Every `every`: deletes expired invitations and code rows older than [`CODE_WINDOW`].
pub fn purge_job(d: Arc<AccountDeps>, every: std::time::Duration) -> Job {
    Job {
        name: PURGE_JOB,
        every,
        run: Arc::new(move || {
            let d = Arc::clone(&d);
            Box::pin(async move {
                let now = d.clock.now();
                let invites = d
                    .private
                    .org_invites()
                    .purge_expired(now)
                    .await
                    .map_err(|e| JobError::Failed(e.to_string()))?;
                let codes = d
                    .private
                    .org_codes()
                    .purge(now - CODE_WINDOW)
                    .await
                    .map_err(|e| JobError::Failed(e.to_string()))?;
                tracing::info!(invites, codes, "organisation invitations and codes purged");
                Ok(())
            })
        }),
    }
}

#[cfg(test)]
mod tests {
    use sigillr_model::{Fingerprint, OpRecord, Proofing, Pseudonym, from_yaml, to_yaml};
    use time::macros::datetime;

    use super::*;

    const NOW: OffsetDateTime = datetime!(2026-12-01 10:00:00 UTC);

    fn member_of(detail: &Mapping) -> Option<&str> {
        detail.get("member").and_then(|v| v.as_str())
    }

    fn uid(s: &str) -> UserId {
        UserId::from_registry(s).expect("user_id")
    }

    fn rec(id: &str, kind: Kind) -> IdentityRecord {
        IdentityRecord::new(
            uid(id),
            kind,
            Pseudonym::from_registry(id).expect("pseudonym"),
            vec![],
            NOW,
        )
    }

    fn org_with(members: &[&str], admins: &[&str]) -> IdentityRecord {
        let mut o = rec("acme", Kind::Organisation);
        o.members = members.iter().map(|m| uid(m)).collect();
        o.admins = admins.iter().map(|m| uid(m)).collect();
        o
    }

    fn login(id: &str) -> LoggedIn {
        LoggedIn {
            user_id: uid(id),
            key_fingerprint: Fingerprint::of_spki(id.as_bytes()),
            cert_der_sha256: [0; 32],
            cert_not_after: NOW,
            proofing: Proofing::SelfAsserted,
            auth_time: NOW,
            notices: vec![],
        }
    }

    #[test]
    fn member_record_roundtrip() {
        let mut detail = Mapping::new();
        detail.insert("member", "alice");
        detail.insert("accepted_with", Fingerprint::of_spki(b"k").to_string());
        let mut role = Mapping::new();
        role.insert("member", "alice");
        role.insert("admin", true);
        role.insert("acting", "bob");
        for (kind, detail, key) in [
            (MEMBER_ADD, detail, None),
            (MEMBER_ROLE, role, Some(Fingerprint::of_spki(b"b"))),
        ] {
            let op = OpRecord {
                seq: OpSeq::new(3),
                op: kind,
                at: NOW,
                user_id: uid("acme"),
                by: By::User,
                key,
                detail,
                prev: None,
            };
            let back: OpRecord = from_yaml(&to_yaml(&op)).expect("read");
            assert_eq!(back, op);
            assert_eq!(member_of(&back.detail), Some("alice"));
        }
        let org = org_with(&["alice", "bob"], &["bob"]);
        let back: IdentityRecord = from_yaml(&to_yaml(&org)).expect("read");
        assert_eq!(back, org);
    }

    #[test]
    fn add_member_refuses_non_person_and_non_org() {
        let org = org_with(&[], &[]);
        let alice = rec("alice", Kind::Person);
        let other_org = rec("other", Kind::Organisation);
        assert!(matches!(
            plan_add(&org, &other_org, 10),
            Err(OrgError::NotAPerson)
        ));
        let person = rec("bob", Kind::Person);
        assert!(matches!(
            plan_add(&person, &alice, 10),
            Err(OrgError::NotAnOrganisation)
        ));
        let mut disabled = org.clone();
        disabled.status = IdentityStatus::Disabled;
        assert!(matches!(
            plan_add(&disabled, &alice, 10),
            Err(OrgError::NotAnOrganisation)
        ));
        let mut gone = alice.clone();
        gone.status = IdentityStatus::Disabled;
        assert!(matches!(
            plan_add(&org, &gone, 10),
            Err(OrgError::NotAPerson)
        ));
        let full = org_with(&["bob", "carol"], &[]);
        assert!(matches!(
            plan_add(&full, &alice, 2),
            Err(OrgError::TooManyMembers)
        ));
        let planned = plan_add(&full, &alice, 3).expect("added");
        assert_eq!(
            planned.members,
            vec![uid("alice"), uid("bob"), uid("carol")]
        );
    }

    #[test]
    fn add_member_is_idempotent() {
        let org = org_with(&["alice"], &[]);
        let alice = rec("alice", Kind::Person);
        assert!(matches!(
            plan_add(&org, &alice, 10),
            Err(OrgError::AlreadyMember)
        ));
        let once = plan_add(&org_with(&[], &[]), &alice, 10).expect("added");
        assert!(matches!(
            plan_add(&once, &alice, 10),
            Err(OrgError::AlreadyMember)
        ));
        assert_eq!(once.members, vec![uid("alice")]);
    }

    #[test]
    fn admin_is_org_login_or_admin_member() {
        let org = org_with(&["alice", "bob"], &["bob"]);
        assert_eq!(
            authorise_admin(&login("acme"), &org).ok(),
            Some(Acting::OrgLogin)
        );
        assert_eq!(
            authorise_admin(&login("bob"), &org).ok(),
            Some(Acting::AdminMember)
        );
        assert!(matches!(
            authorise_admin(&login("alice"), &org),
            Err(OrgError::NotAdmin)
        ));
        // An admin no longer listed as a member has no powers.
        let stale = org_with(&["alice"], &["bob"]);
        assert!(matches!(
            authorise_admin(&login("bob"), &stale),
            Err(OrgError::NotAdmin)
        ));
        assert!(matches!(
            authorise_admin(&login("mallory"), &org),
            Err(OrgError::NotAdmin)
        ));
        let person = rec("bob", Kind::Person);
        assert!(matches!(
            authorise_admin(&login("bob"), &person),
            Err(OrgError::NotAnOrganisation)
        ));
    }

    #[test]
    fn set_admin_plans_and_is_idempotent() {
        let org = org_with(&["alice", "bob", "carol"], &["carol"]);
        let given = plan_set_admin(&org, &uid("alice"), true)
            .expect("plan")
            .expect("changed");
        assert_eq!(given.admins, vec![uid("alice"), uid("carol")]);
        assert!(
            plan_set_admin(&given, &uid("alice"), true)
                .expect("plan")
                .is_none()
        );
        assert!(
            plan_set_admin(&org, &uid("bob"), false)
                .expect("plan")
                .is_none()
        );
        let taken = plan_set_admin(&given, &uid("carol"), false)
            .expect("plan")
            .expect("changed");
        assert_eq!(taken.admins, vec![uid("alice")]);
        assert!(matches!(
            plan_set_admin(&org, &uid("dave"), true),
            Err(OrgError::NotAMember)
        ));
        // Removing an admin member takes the role too.
        let removed = plan_remove(&given, &uid("alice")).expect("removed");
        assert_eq!(removed.members, vec![uid("bob"), uid("carol")]);
        assert_eq!(removed.admins, vec![uid("carol")]);
    }

    #[test]
    fn remove_member_unknown_is_not_a_member() {
        let org = org_with(&["alice"], &[]);
        assert!(matches!(
            plan_remove(&org, &uid("bob")),
            Err(OrgError::NotAMember)
        ));
        assert!(
            plan_remove(&org, &uid("alice"))
                .expect("removed")
                .members
                .is_empty()
        );
    }

    #[test]
    fn org_code_parse_and_hash() {
        let c = OrgCode::random().expect("random");
        assert_eq!(c.as_str().len(), CODE_LEN);
        assert!(c.as_str().bytes().all(|b| ALPHABET.contains(&b)));
        assert_eq!(OrgCode::parse(c.as_str()), Some(c.clone()));
        assert_eq!(OrgCode::parse(&c.display()), Some(c.clone()));
        let g = c.display();
        assert_eq!(g.len(), 19);
        assert_eq!(g.split('-').count(), 4);
        assert!(g.split('-').all(|p| p.len() == 4));

        let typed = OrgCode::parse("ab1c-0def-gh23-4567").expect("parsed");
        assert_eq!(typed.as_str(), "AB1C0DEFGH234567");
        assert_eq!(typed.display(), "AB1C-0DEF-GH23-4567");
        assert_eq!(OrgCode::parse("aBlC oDEF gh23 4567"), Some(typed.clone()));
        assert_eq!(OrgCode::parse("ABIC0DEFGH234567"), Some(typed.clone()));
        assert_eq!(OrgCode::parse("AB1C0DEFGH23456"), None);
        assert_eq!(OrgCode::parse("AB1C0DEFGH2345678"), None);
        assert_eq!(OrgCode::parse("AB1C0DEFGH23456U"), None);
        assert_eq!(OrgCode::parse(""), None);

        assert_eq!(
            typed.hash(),
            <[u8; 32]>::from(Sha256::digest(b"AB1C0DEFGH234567"))
        );
        assert_ne!(typed.hash(), c.hash());
        // Debug never shows the code.
        let dbg = format!("{typed:?}");
        assert_eq!(dbg, "OrgCode(..)");
    }
}
