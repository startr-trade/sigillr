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
use sigillr_model::membership::{
    EffectiveTimeError, FORGE_KEY_SET, FORGE_KEYS_MAX, RemovalReason, check_effective_from,
    forge_keys_of,
};
use sigillr_model::{
    Actor, AuditEvent, By, EffectiveKeyStatus, Fingerprint, IdentityRecord, IdentityStatus,
    KeyRecord, KeyType, KeyUsage, Kind, LifecyclePolicy, Mapping, OpKind, OpRecord, OpSeq, Subject,
    UserId, Value, from_yaml,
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
/// The op a member publishes to leave an organisation (FTR-034).
pub const MEMBER_LEAVE: OpKind = OpKind::new_static("member-leave");
/// The op that removes many members at once (FTR-034). Its `detail` is `{members, count,
/// acting}`; a later item may add optional fields beside them, which readers ignore.
pub const MEMBER_REMOVE_BATCH: OpKind = OpKind::new_static("member-remove-batch");

/// The most members one batch removes.
pub const BATCH_MAX: usize = 500;
/// The longest batch file, in bytes (the web layer's body limit).
pub const BATCH_FILE_BYTES_MAX: usize = 32_768;

/// Audit: an invitation was stored.
pub const ORG_INVITE_CREATED: &str = "org.invite_created";
/// Audit: a member accepted and was listed.
pub const ORG_MEMBER_ADDED: &str = "org.member_added";
/// Audit: a member was removed.
pub const ORG_MEMBER_REMOVED: &str = "org.member_removed";
/// Audit: a member left (FTR-034).
pub const ORG_MEMBER_LEFT: &str = "org.member_left";
/// Audit: a member's admin role changed.
pub const ORG_MEMBER_ROLE: &str = "org.member_role";
/// Audit: an organisation designated one of its SSH signing keys for its forge, or withdrew it
/// (FTR-036).
pub const ORG_FORGE_KEY_SET: &str = "org.forge_key_set";
/// The op that designates a forge key (FTR-036): `detail {forge_key, forge, acting?}`.
pub const FORGE_KEY_SET_OP: OpKind = OpKind::new_static(FORGE_KEY_SET);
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
    /// Days a member sees on their account page that an organisation ended or removed them
    /// (`SIGILLR_ORG_END_NOTICE_DAYS`, 30; 0 turns the notices off; FTR-034).
    pub end_notice_days: u32,
}

impl Default for OrgConfig {
    fn default() -> Self {
        OrgConfig {
            invite_ttl: time::Duration::days(14),
            max_members: 1000,
            code_ttl: time::Duration::days(14),
            codes_per_window: 5,
            end_notice_days: 30,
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
    /// The only admin may not go while the organisation has no valid login key of its own.
    #[error("the organisation would have no admin")]
    LastAdmin,
    /// A batch file names no member.
    #[error("the batch names no member")]
    BatchEmpty,
    /// A batch file names more members than one batch may remove.
    #[error("the batch names more than {max} members")]
    BatchTooLarge {
        /// [`BATCH_MAX`].
        max: usize,
    },
    /// Lines of a batch file that are not one user_id each, or repeat one.
    #[error("the batch file has bad lines")]
    BatchBadLines(Vec<BatchLineProblem>),
    /// Ids of a batch that are unknown or not members now (at most [`BATCH_NAMED_MAX`] named).
    #[error("the batch names identities that are not members")]
    BatchNotMembers(Vec<UserId>),
    /// The effective time of a removal breaks a rule (FTR-036).
    #[error("the effective time is not valid: {0}")]
    EffectiveTime(EffectiveTimeError),
    /// A batch's for-cause time is before these members joined (at most [`BATCH_NAMED_MAX`]).
    #[error("the effective time is before these members joined")]
    EffectiveBeforeJoin(Vec<UserId>),
    /// The key is not the organisation's active SSH signing key.
    #[error("not a forge key")]
    NotAForgeKey,
    /// The organisation already designates [`FORGE_KEYS_MAX`] forge keys.
    #[error("too many forge keys")]
    TooManyForgeKeys,
}

/// A removal as the admin asks for it (FTR-036): the reason and, for cause only, the UTC time
/// from which the organisation stops vouching.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RemovalInput {
    /// Why the member is removed.
    pub reason: RemovalReason,
    /// For cause: the effective time; `None` takes the removal's own time.
    pub effective_from: Option<OffsetDateTime>,
}

impl Default for RemovalInput {
    fn default() -> Self {
        RemovalInput {
            reason: RemovalReason::Removed,
            effective_from: None,
        }
    }
}

impl RemovalInput {
    /// Writes `reason` and, when set, `effective_from` (RFC 3339 UTC) into a removal's detail.
    fn write(&self, detail: &mut Mapping) -> Result<(), OrgError> {
        detail.insert("reason", self.reason.as_str());
        if let Some(t) = self.effective_from {
            let t = sigillr_model::format::rfc3339(t)
                .map_err(|_| OrgError::EffectiveTime(EffectiveTimeError::Malformed))?;
            detail.insert("effective_from", t.as_str());
        }
        Ok(())
    }

    /// The subjects a removal's audit event carries beside the organisation and the member.
    fn audit_subject(&self) -> Subject {
        Subject::Other("reason", self.reason.as_str().to_owned())
    }
}

/// When `member`'s current membership of the organisation began: the `at` of the last
/// `member-add` op naming them in `ops`, else the first op's `at` (the organisation's own start).
pub fn span_start(ops: &[OpRecord], member: &UserId) -> Option<OffsetDateTime> {
    ops.iter()
        .rev()
        .find(|o| {
            o.op == MEMBER_ADD
                && o.detail.get("member").and_then(Value::as_str) == Some(member.as_str())
        })
        .or_else(|| ops.first())
        .map(|o| o.at)
}

/// Checks a removal's input against each removed member's span start (`joined`) at `now`. A
/// single removal (`batch == false`) refuses with [`OrgError::EffectiveTime`]; a batch lists every
/// member who joined after the time in [`OrgError::EffectiveBeforeJoin`] (at most
/// [`BATCH_NAMED_MAX`]) and refuses the other rules with [`OrgError::EffectiveTime`].
pub fn check_removal_input(
    input: &RemovalInput,
    joined: &[(UserId, OffsetDateTime)],
    now: OffsetDateTime,
    batch: bool,
) -> Result<(), OrgError> {
    let mut before = Vec::new();
    for (m, from) in joined {
        match check_effective_from(input.reason, input.effective_from, *from, now) {
            Ok(()) => {}
            Err(EffectiveTimeError::BeforeJoin { .. }) if batch => {
                if before.len() < BATCH_NAMED_MAX {
                    before.push(m.clone());
                }
            }
            Err(e) => return Err(OrgError::EffectiveTime(e)),
        }
    }
    if joined.is_empty() {
        check_effective_from(input.reason, input.effective_from, now, now)
            .map_err(OrgError::EffectiveTime)?;
    }
    if before.is_empty() {
        Ok(())
    } else {
        Err(OrgError::EffectiveBeforeJoin(before))
    }
}

/// The longest user_id a batch line may hold.
const USER_ID_CHARS_MAX: usize = 32;

/// The most ids [`OrgError::BatchNotMembers`] names.
pub const BATCH_NAMED_MAX: usize = 50;

/// What is wrong with one line of a batch file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BatchProblem {
    /// Not one user_id (a second column, an upper-case letter, a bad character or too long).
    BadId,
    /// The id was on an earlier line.
    Duplicate,
}

/// One bad line of a batch file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BatchLineProblem {
    /// The line number, from 1.
    pub line: usize,
    /// The line as read (trimmed, at most 64 characters).
    pub text: String,
    /// What is wrong with it.
    pub problem: BatchProblem,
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
        f.write_str("OrgCode(..)")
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

/// `org` without `member` (member and admin role), for the member's own leave; `NotAMember`
/// when not listed. The same edit as [`plan_remove`].
pub fn plan_leave(org: &IdentityRecord, member: &UserId) -> Result<IdentityRecord, OrgError> {
    plan_remove(org, member)
}

/// Whether one of `keys` is a login key valid at `now` (effective status Active).
pub fn own_key_valid(
    keys: &[KeyRecord],
    now: OffsetDateTime,
    policy: Option<&LifecyclePolicy>,
) -> bool {
    keys.iter().any(|k| {
        k.usage == KeyUsage::Login && k.effective_status(now, policy) == EffectiveKeyStatus::Active
    })
}

/// Refuses with `LastAdmin` when `member` is the organisation's only admin and the organisation
/// has no valid login key of its own. A member who is not an admin, or one of several admins,
/// always passes.
pub fn last_admin_check(
    org: &IdentityRecord,
    member: &UserId,
    own_key_valid: bool,
) -> Result<(), OrgError> {
    if !own_key_valid && org.admins.len() == 1 && org.admins[0] == *member {
        return Err(OrgError::LastAdmin);
    }
    Ok(())
}

/// The user_ids of a batch CSV file: UTF-8 (a leading BOM is dropped), lines split on LF or
/// CRLF, each trimmed (one pair of surrounding double quotes is removed), empty lines skipped,
/// a first line equal to `user_id` (any case) taken as the header. Every other line must be one
/// user_id in its stored form; a line with a comma, a second column or an upper-case letter is
/// `BadId`, a repeat is `Duplicate`. More than [`BATCH_MAX`] ids is `BatchTooLarge`, none is
/// `BatchEmpty`. Pure; every bad line is returned together.
pub fn parse_batch_csv(bytes: &[u8]) -> Result<Vec<UserId>, OrgError> {
    let bytes = bytes.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(bytes);
    let text = String::from_utf8_lossy(bytes);
    let mut ids: Vec<UserId> = Vec::new();
    let mut seen = std::collections::HashSet::new();
    let mut problems = Vec::new();
    let mut first = true;
    for (n, raw) in text.split('\n').enumerate() {
        let mut line = raw.trim();
        if let Some(inner) = line.strip_prefix('"').and_then(|l| l.strip_suffix('"')) {
            line = inner.trim();
        }
        if line.is_empty() {
            continue;
        }
        let is_header = first && line.eq_ignore_ascii_case("user_id");
        first = false;
        if is_header {
            continue;
        }
        let problem = |p| BatchLineProblem {
            line: n + 1,
            text: line.chars().take(64).collect(),
            problem: p,
        };
        let id = (line.chars().count() <= USER_ID_CHARS_MAX)
            .then(|| UserId::from_registry(line).ok())
            .flatten();
        match id {
            None => problems.push(problem(BatchProblem::BadId)),
            Some(id) if !seen.insert(id.clone()) => problems.push(problem(BatchProblem::Duplicate)),
            Some(id) => ids.push(id),
        }
    }
    if !problems.is_empty() {
        return Err(OrgError::BatchBadLines(problems));
    }
    if ids.len() > BATCH_MAX {
        return Err(OrgError::BatchTooLarge { max: BATCH_MAX });
    }
    if ids.is_empty() {
        return Err(OrgError::BatchEmpty);
    }
    ids.sort();
    Ok(ids)
}

/// `org` without every id of `members` (members and admin roles out); `BatchNotMembers`
/// naming the ids (at most [`BATCH_NAMED_MAX`]) not in `org.members`. Pure.
pub fn plan_remove_batch(
    org: &IdentityRecord,
    members: &[UserId],
) -> Result<IdentityRecord, OrgError> {
    if members.is_empty() {
        return Err(OrgError::BatchEmpty);
    }
    if members.len() > BATCH_MAX {
        return Err(OrgError::BatchTooLarge { max: BATCH_MAX });
    }
    let missing: Vec<UserId> = members
        .iter()
        .filter(|m| !org.members.contains(m))
        .take(BATCH_NAMED_MAX)
        .cloned()
        .collect();
    if !missing.is_empty() {
        return Err(OrgError::BatchNotMembers(missing));
    }
    let gone: std::collections::HashSet<&UserId> = members.iter().collect();
    let mut out = org.clone();
    out.members.retain(|m| !gone.contains(m));
    out.admins.retain(|m| !gone.contains(m));
    Ok(out)
}

/// `LastAdmin` when the organisation has no valid login key of its own and removing `members`
/// takes away every admin whose own identity is active (`admin_active`: the admins still
/// listed, read by the caller); else Ok. A batch that removes no such admin always passes. Pure.
pub fn last_admin_check_batch(
    org: &IdentityRecord,
    members: &[UserId],
    admin_active: &[UserId],
    own_key_valid: bool,
) -> Result<(), OrgError> {
    if own_key_valid {
        return Ok(());
    }
    let active: Vec<&UserId> = org
        .admins
        .iter()
        .filter(|a| admin_active.contains(a))
        .collect();
    let removed = active.iter().filter(|a| members.contains(a)).count();
    if removed > 0 && removed == active.len() {
        return Err(OrgError::LastAdmin);
    }
    Ok(())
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
    authorise_admin(who, &org_rec)?;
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

/// The organisation at the registry head, with what the admin rules need.
struct OrgAtHead {
    rec: IdentityRecord,
    ops_head: Option<OpSeq>,
    /// What the plan of a change sees.
    facts: HeadFacts,
    commit: sigillr_model::CommitId,
}

/// What a change's plan sees beside the organisation's record, read at the same head.
#[derive(Debug, Clone)]
pub struct HeadFacts {
    /// Whether the organisation has a login key of its own valid now ([`own_key_valid`]).
    pub own_key_valid: bool,
    /// The admins whose own identity is still listed (active or disabling); read only for a
    /// batch, empty otherwise.
    pub admins_listed: Vec<UserId>,
    /// When the current membership of each member the change names began ([`span_start`]);
    /// members not listed are left out.
    pub joined: Vec<(UserId, OffsetDateTime)>,
    /// The organisation's keys at head.
    pub keys: Vec<KeyRecord>,
    /// The keys it designates for its forge ([`forge_keys_of`]).
    pub forge_keys: Vec<Fingerprint>,
    /// The registry's lifecycle policy.
    pub policy: Option<LifecyclePolicy>,
    /// The clock's time when the head was read.
    pub now: OffsetDateTime,
}

/// The active organisation `org` at the registry head, its own-key flag and, when
/// `with_admins`, which of its admins are still listed.
async fn read_org_at_head(
    d: &AccountDeps,
    org: &UserId,
    with_admins: bool,
    joined_of: &[UserId],
) -> Result<Option<OrgAtHead>, StoreError> {
    let reader = d.reader.clone();
    let org = org.clone();
    let joined_of = joined_of.to_vec();
    let now = d.clock.now();
    blocking(move || {
        let head = reader.head()?;
        let snap = reader.snapshot(head)?;
        let Some(dir) = snap.identity(&org)? else {
            return Ok(None);
        };
        if !is_active_org(&dir.identity) {
            return Ok(None);
        }
        let policy = snap.lifecycle()?;
        let own = own_key_valid(&dir.keys, now, policy.as_ref());
        let mut admins_listed = Vec::new();
        if with_admins {
            for a in &dir.identity.admins {
                let path = sigillr_store::layout::identity_file(a);
                let Some(bytes) = snap.read(&path)? else {
                    continue;
                };
                let listed = from_yaml::<IdentityRecord>(&bytes).is_ok_and(|r| {
                    matches!(r.status, IdentityStatus::Active | IdentityStatus::Disabling)
                });
                if listed {
                    admins_listed.push(a.clone());
                }
            }
        }
        let joined = joined_of
            .iter()
            .filter(|m| dir.identity.members.contains(m))
            .filter_map(|m| span_start(&dir.ops, m).map(|t| (m.clone(), t)))
            .collect();
        let forge_keys = forge_keys_of(&dir.ops);
        Ok(Some(OrgAtHead {
            ops_head: dir.ops.last().map(|o| o.seq),
            rec: dir.identity,
            facts: HeadFacts {
                own_key_valid: own,
                admins_listed,
                joined,
                keys: dir.keys,
                forge_keys,
                policy,
                now,
            },
            commit: head,
        }))
    })
    .await
}

/// Who makes a change to an organisation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ChangeBy {
    /// An admin member or the organisation's own login ([`authorise_admin`]).
    Admin,
    /// The logged-in member, about themselves (a leave).
    SelfMember,
}

/// One change to an organisation's record: the op it publishes and who makes it.
struct Change {
    kind: OpKind,
    detail: Mapping,
    by: ChangeBy,
    /// Read which admins are still listed ([`HeadFacts::admins_listed`]).
    with_admins: bool,
    /// Read when these members joined ([`HeadFacts::joined`]).
    joined_of: Vec<UserId>,
    /// Tests only: called with the attempt number (0, 1) after each read at head and before
    /// the write, so a test can change the organisation in between.
    race: Option<Race>,
}

/// A test's hook between the read at head and the write ([`testing`]).
type Race = Arc<dyn Fn(usize) + Send + Sync>;

/// A change to `org`: read at head, authorised, planned by `plan` (which sees the record and
/// the [`HeadFacts`] of the same head), published with the change's kind and detail (plus
/// `acting` for an admin member), retried once on a concurrent change, every check re-run.
async fn admin_change<P>(
    d: &AccountDeps,
    who: &LoggedIn,
    org: &UserId,
    ack: &NoticeAck,
    change: Change,
    plan: P,
) -> Result<Option<Committed>, OrgError>
where
    P: Fn(&IdentityRecord, &HeadFacts) -> Result<Option<IdentityRecord>, OrgError>,
{
    let Change {
        kind,
        mut detail,
        by,
        with_admins,
        joined_of,
        race,
    } = change;
    let mut retried = false;
    loop {
        let Some(at) = read_org_at_head(d, org, with_admins, &joined_of)
            .await
            .map_err(OrgError::Store)?
        else {
            return Err(OrgError::NotAnOrganisation);
        };
        let target = match by {
            ChangeBy::Admin => match authorise_admin(who, &at.rec)? {
                Acting::OrgLogin => PublishTarget::Existing(org.clone()),
                Acting::AdminMember => {
                    detail.insert("acting", who.user_id.as_str());
                    PublishTarget::OnBehalfOf {
                        target: org.clone(),
                        acting: who.user_id.clone(),
                    }
                }
            },
            ChangeBy::SelfMember => {
                if who.user_id == at.rec.user_id || !at.rec.members.contains(&who.user_id) {
                    return Err(OrgError::NotAMember);
                }
                PublishTarget::OnBehalfOf {
                    target: org.clone(),
                    acting: who.user_id.clone(),
                }
            }
        };
        let Some(planned) = plan(&at.rec, &at.facts)? else {
            return Ok(None);
        };
        if let Some(race) = &race {
            race(usize::from(retried));
        }
        let key = who.key_fingerprint;
        let ops_head = at.ops_head;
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

/// Removes `member` from `org` (and from its admins). The only admin may not be removed while
/// the organisation has no valid login key of its own ([`last_admin_check`]). The op's detail
/// records `input`'s reason and, for cause, its effective time, checked inside the retry against
/// the member's current span start at head and the clock's now (FTR-036).
pub async fn remove_member(
    d: &AccountDeps,
    who: &LoggedIn,
    org: &UserId,
    member: &UserId,
    input: RemovalInput,
    ack: &NoticeAck,
) -> Result<Committed, OrgError> {
    remove_member_with(d, who, org, member, input, ack, None).await
}

async fn remove_member_with(
    d: &AccountDeps,
    who: &LoggedIn,
    org: &UserId,
    member: &UserId,
    input: RemovalInput,
    ack: &NoticeAck,
    race: Option<Race>,
) -> Result<Committed, OrgError> {
    let mut detail = Mapping::new();
    detail.insert("member", member.as_str());
    input.write(&mut detail)?;
    let m = member.clone();
    let change = Change {
        kind: MEMBER_REMOVE,
        detail,
        by: ChangeBy::Admin,
        with_admins: false,
        joined_of: vec![member.clone()],
        race,
    };
    let c = admin_change(d, who, org, ack, change, move |o, f| {
        let planned = plan_remove(o, &m)?;
        last_admin_check(o, &m, f.own_key_valid)?;
        check_removal_input(&input, &f.joined, f.now, false)?;
        Ok(Some(planned))
    })
    .await?
    .ok_or(OrgError::NotAMember)?;
    audit(
        d,
        ORG_MEMBER_REMOVED,
        &who.user_id,
        vec![
            Subject::User(org.clone()),
            Subject::User(member.clone()),
            input.audit_subject(),
        ],
    );
    Ok(c)
}

/// Pure: whether designating (`forge == true`) or withdrawing `key` changes anything. Refuses with
/// [`OrgError::NotAForgeKey`] a designation of a key that is not in `keys` as an SSH signing key
/// whose effective status at `now` is active, and with [`OrgError::TooManyForgeKeys`] one that
/// would make more than [`FORGE_KEYS_MAX`]. `Ok(false)` when the designation would not change.
pub fn plan_forge_key(
    keys: &[KeyRecord],
    designated: &[Fingerprint],
    key: &Fingerprint,
    forge: bool,
    now: OffsetDateTime,
    policy: Option<&LifecyclePolicy>,
) -> Result<bool, OrgError> {
    let is_designated = designated.contains(key);
    if !forge {
        return Ok(is_designated);
    }
    let ok = keys.iter().any(|k| {
        k.fingerprint == *key
            && k.key_type == KeyType::Ssh
            && k.usage == KeyUsage::Signing
            && k.effective_status(now, policy) == EffectiveKeyStatus::Active
    });
    if !ok {
        return Err(OrgError::NotAForgeKey);
    }
    if is_designated {
        return Ok(false);
    }
    if designated.len() >= FORGE_KEYS_MAX {
        return Err(OrgError::TooManyForgeKeys);
    }
    Ok(true)
}

/// One SSH signing key of an organisation, as its forge-key page lists it (FTR-036).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForgeKeyRow {
    /// The key.
    pub fingerprint: Fingerprint,
    /// Its algorithm, e.g. `ssh-ed25519`.
    pub algorithm: String,
    /// Whether its effective status is active now.
    pub active: bool,
    /// Whether the organisation designates it for its forge.
    pub designated: bool,
}

/// The SSH signing keys of `org` at the registry head, each with whether it is active and
/// designated for the organisation's forge; `who` must administer it.
pub async fn forge_keys(
    d: &AccountDeps,
    who: &LoggedIn,
    org: &UserId,
) -> Result<Vec<ForgeKeyRow>, OrgError> {
    let Some(at) = read_org_at_head(d, org, false, &[])
        .await
        .map_err(OrgError::Store)?
    else {
        return Err(OrgError::NotAnOrganisation);
    };
    authorise_admin(who, &at.rec)?;
    let f = &at.facts;
    Ok(f.keys
        .iter()
        .filter(|k| k.key_type == KeyType::Ssh && k.usage == KeyUsage::Signing)
        .map(|k| ForgeKeyRow {
            fingerprint: k.fingerprint,
            algorithm: k.algorithm.clone(),
            active: k.effective_status(f.now, f.policy.as_ref()) == EffectiveKeyStatus::Active,
            designated: f.forge_keys.contains(&k.fingerprint),
        })
        .collect())
}

/// Publishes `forge-key-set` (`detail {forge_key, forge, acting?}`) through the admin change
/// path (an admin with their key, or the organisation's own login), with the permanence notice;
/// [`plan_forge_key`] runs on the keys and designations read at head, inside the retry. Audits
/// `org.forge_key_set`. `None` when nothing changes.
pub async fn set_forge_key(
    d: &AccountDeps,
    who: &LoggedIn,
    org: &UserId,
    key: &Fingerprint,
    forge: bool,
    ack: &NoticeAck,
) -> Result<Option<Committed>, OrgError> {
    let mut detail = Mapping::new();
    detail.insert("forge_key", key.to_string());
    detail.insert("forge", forge);
    let k = *key;
    let change = Change {
        kind: FORGE_KEY_SET_OP,
        detail,
        by: ChangeBy::Admin,
        with_admins: false,
        joined_of: vec![],
        race: None,
    };
    let c = admin_change(d, who, org, ack, change, move |o, f| {
        let changes = plan_forge_key(&f.keys, &f.forge_keys, &k, forge, f.now, f.policy.as_ref())?;
        Ok(changes.then(|| o.clone()))
    })
    .await?;
    if c.is_some() {
        audit(
            d,
            ORG_FORGE_KEY_SET,
            &who.user_id,
            vec![Subject::User(org.clone()), Subject::Key(*key)],
        );
    }
    Ok(c)
}

/// Gives (`admin`) or takes the admin role of `member` of `org`; `None` when nothing changes.
/// Taking the role of the only admin follows [`last_admin_check`].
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
    let change = Change {
        kind: MEMBER_ROLE,
        detail,
        by: ChangeBy::Admin,
        with_admins: false,
        joined_of: vec![],
        race: None,
    };
    let c = admin_change(d, who, org, ack, change, move |o, f| {
        let planned = plan_set_admin(o, &m, admin)?;
        if planned.is_some() && !admin {
            last_admin_check(o, &m, f.own_key_valid)?;
        }
        Ok(planned)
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

/// The logged-in member leaves `org`: read at head, `who` must be listed (the organisation's
/// own login cannot leave itself), [`last_admin_check`], then `member-leave` is published on
/// behalf of `who` with `detail {member, left_with}`, signed with `who`'s key; one retry on a
/// concurrent change; audited `org.member_left`.
pub async fn leave(
    d: &AccountDeps,
    who: &LoggedIn,
    org: &UserId,
    ack: &NoticeAck,
) -> Result<Committed, OrgError> {
    leave_with(d, who, org, ack, None).await
}

async fn leave_with(
    d: &AccountDeps,
    who: &LoggedIn,
    org: &UserId,
    ack: &NoticeAck,
    race: Option<Race>,
) -> Result<Committed, OrgError> {
    let mut detail = Mapping::new();
    detail.insert("member", who.user_id.as_str());
    detail.insert("left_with", who.key_fingerprint.to_string());
    let m = who.user_id.clone();
    let change = Change {
        kind: MEMBER_LEAVE,
        detail,
        by: ChangeBy::SelfMember,
        with_admins: false,
        joined_of: vec![],
        race,
    };
    let c = admin_change(d, who, org, ack, change, move |o, f| {
        let planned = plan_leave(o, &m)?;
        last_admin_check(o, &m, f.own_key_valid)?;
        Ok(Some(planned))
    })
    .await?
    .ok_or(OrgError::NotAMember)?;
    audit(
        d,
        ORG_MEMBER_LEFT,
        &who.user_id,
        vec![
            Subject::User(org.clone()),
            Subject::User(who.user_id.clone()),
        ],
    );
    Ok(c)
}

/// A batch removal as it would be made now, read at the registry head; nothing is written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BatchPreview {
    /// The members to remove, sorted.
    pub members: Vec<UserId>,
    /// How many of them are admins.
    pub admins_among: usize,
    /// The commit read at.
    pub commit: sigillr_model::CommitId,
}

/// The preview of a batch file for `org`: the same parse and checks as [`remove_members`],
/// against a read at head (no lock, no write).
pub async fn preview_batch(
    d: &AccountDeps,
    who: &LoggedIn,
    org: &UserId,
    bytes: &[u8],
) -> Result<BatchPreview, OrgError> {
    let members = parse_batch_csv(bytes)?;
    let Some(at) = read_org_at_head(d, org, true, &[])
        .await
        .map_err(OrgError::Store)?
    else {
        return Err(OrgError::NotAnOrganisation);
    };
    authorise_admin(who, &at.rec)?;
    plan_remove_batch(&at.rec, &members)?;
    last_admin_check_batch(
        &at.rec,
        &members,
        &at.facts.admins_listed,
        at.facts.own_key_valid,
    )?;
    let admins_among = members.iter().filter(|m| at.rec.admins.contains(m)).count();
    Ok(BatchPreview {
        members,
        admins_among,
        commit: at.commit,
    })
}

/// The admin removes `members` from `org` in one `member-remove-batch` op with detail
/// `{members, count, acting}`; [`plan_remove_batch`] and [`last_admin_check_batch`] run on the
/// read at head and again inside the retry. One reason and, for cause, one effective time for the
/// whole batch, checked against every member's span start ([`check_removal_input`], FTR-036).
/// Audits `org.member_removed` once per member.
pub async fn remove_members(
    d: &AccountDeps,
    who: &LoggedIn,
    org: &UserId,
    members: &[UserId],
    input: RemovalInput,
    ack: &NoticeAck,
) -> Result<Committed, OrgError> {
    remove_members_with(d, who, org, members, input, ack, None).await
}

async fn remove_members_with(
    d: &AccountDeps,
    who: &LoggedIn,
    org: &UserId,
    members: &[UserId],
    input: RemovalInput,
    ack: &NoticeAck,
    race: Option<Race>,
) -> Result<Committed, OrgError> {
    let mut sorted = members.to_vec();
    sorted.sort();
    sorted.dedup();
    if sorted.is_empty() {
        return Err(OrgError::BatchEmpty);
    }
    if sorted.len() > BATCH_MAX {
        return Err(OrgError::BatchTooLarge { max: BATCH_MAX });
    }
    let mut detail = Mapping::new();
    detail.insert(
        "members",
        Value::Seq(sorted.iter().map(|m| Value::from(m.as_str())).collect()),
    );
    detail.insert("count", sorted.len() as u64);
    input.write(&mut detail)?;
    let change = Change {
        kind: MEMBER_REMOVE_BATCH,
        detail,
        by: ChangeBy::Admin,
        with_admins: true,
        joined_of: sorted.clone(),
        race,
    };
    let ms = sorted.clone();
    let c = admin_change(d, who, org, ack, change, move |o, f| {
        let planned = plan_remove_batch(o, &ms)?;
        last_admin_check_batch(o, &ms, &f.admins_listed, f.own_key_valid)?;
        check_removal_input(&input, &f.joined, f.now, true)?;
        Ok(Some(planned))
    })
    .await?
    .ok_or(OrgError::BatchEmpty)?;
    for m in &sorted {
        audit(
            d,
            ORG_MEMBER_REMOVED,
            &who.user_id,
            vec![
                Subject::User(org.clone()),
                Subject::User(m.clone()),
                input.audit_subject(),
            ],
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

/// Hooks for tests of the retry on a concurrent change (FTR-034): each runs the act with
/// `race` called after every read at head, before the write. Not for production use.
#[doc(hidden)]
pub mod testing {
    use super::*;

    /// [`leave`] with a hook.
    pub async fn leave_racing(
        d: &AccountDeps,
        who: &LoggedIn,
        org: &UserId,
        ack: &NoticeAck,
        race: Arc<dyn Fn(usize) + Send + Sync>,
    ) -> Result<Committed, OrgError> {
        leave_with(d, who, org, ack, Some(race)).await
    }

    /// [`remove_member`] with a hook.
    pub async fn remove_member_racing(
        d: &AccountDeps,
        who: &LoggedIn,
        org: &UserId,
        member: &UserId,
        ack: &NoticeAck,
        race: Arc<dyn Fn(usize) + Send + Sync>,
    ) -> Result<Committed, OrgError> {
        remove_member_with(
            d,
            who,
            org,
            member,
            RemovalInput::default(),
            ack,
            Some(race),
        )
        .await
    }

    /// [`remove_members`] with a hook.
    pub async fn remove_members_racing(
        d: &AccountDeps,
        who: &LoggedIn,
        org: &UserId,
        members: &[UserId],
        ack: &NoticeAck,
        race: Arc<dyn Fn(usize) + Send + Sync>,
    ) -> Result<Committed, OrgError> {
        remove_members_with(
            d,
            who,
            org,
            members,
            RemovalInput::default(),
            ack,
            Some(race),
        )
        .await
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

    fn key(n: u8, usage: KeyUsage) -> KeyRecord {
        use sigillr_model::{Bound, Issuer, KeyStatus, KeyType};
        KeyRecord {
            fingerprint: Fingerprint::of_spki(&[n; 8]),
            key_type: KeyType::X509,
            usage,
            algorithm: "ecdsa-p256".into(),
            public_key: String::new(),
            not_before: NOW - time::Duration::days(10),
            not_after: Some(NOW + time::Duration::days(300)),
            issuer: Issuer::SelfSigned,
            status: KeyStatus::Active,
            bound: Bound {
                at: NOW - time::Duration::days(10),
                op: OpSeq::FIRST,
            },
            binding_until: Some(NOW + time::Duration::days(300)),
            revoked: None,
            subkeys: vec![],
        }
    }

    fn ssh_signing(n: u8) -> KeyRecord {
        let mut k = key(n, KeyUsage::Signing);
        k.key_type = KeyType::Ssh;
        k.fingerprint = Fingerprint::of_ssh_blob(&[n; 8]);
        k
    }

    /// FTR-036 R-2: a batch's for-cause time is checked against every member's span start, and
    /// every member who joined after it is named.
    #[test]
    fn batch_for_cause_time_is_checked_for_every_member() {
        let joined = vec![
            (uid("alice"), datetime!(2026-01-01 00:00:00 UTC)),
            (uid("bob"), datetime!(2026-11-25 00:00:00 UTC)),
            (uid("carol"), datetime!(2026-11-30 00:00:00 UTC)),
        ];
        let cause = |t| RemovalInput {
            reason: RemovalReason::ForCause,
            effective_from: Some(t),
        };
        let early = cause(datetime!(2026-11-20 00:00:00 UTC));
        match check_removal_input(&early, &joined, NOW, true) {
            Err(OrgError::EffectiveBeforeJoin(ids)) => {
                assert_eq!(ids, vec![uid("bob"), uid("carol")]);
            }
            other => panic!("{other:?}"),
        }
        assert!(
            check_removal_input(
                &cause(datetime!(2026-11-30 00:00:00 UTC)),
                &joined,
                NOW,
                true
            )
            .is_ok()
        );
        assert!(matches!(
            check_removal_input(&cause(NOW + time::Duration::seconds(1)), &joined, NOW, true),
            Err(OrgError::EffectiveTime(EffectiveTimeError::AfterRemoval))
        ));
        let other = RemovalInput {
            reason: RemovalReason::Left,
            effective_from: Some(datetime!(2026-11-30 00:00:00 UTC)),
        };
        assert!(matches!(
            check_removal_input(&other, &joined, NOW, true),
            Err(OrgError::EffectiveTime(EffectiveTimeError::OnlyForCause))
        ));
        assert!(check_removal_input(&RemovalInput::default(), &joined, NOW, true).is_ok());
        // A single removal names the join time instead.
        assert!(matches!(
            check_removal_input(&early, &joined[1..2], NOW, false),
            Err(OrgError::EffectiveTime(
                EffectiveTimeError::BeforeJoin { .. }
            ))
        ));
        // The span start is the last member-add naming the member.
        let add = |m: &str, at| {
            let mut detail = Mapping::new();
            detail.insert("member", m);
            OpRecord {
                seq: OpSeq::FIRST,
                op: MEMBER_ADD,
                at,
                user_id: uid("acme"),
                by: By::User,
                key: None,
                detail,
                prev: None,
            }
        };
        let ops = vec![
            add("alice", datetime!(2026-01-01 00:00:00 UTC)),
            add("bob", datetime!(2026-02-01 00:00:00 UTC)),
            add("alice", datetime!(2026-03-01 00:00:00 UTC)),
        ];
        assert_eq!(
            span_start(&ops, &uid("alice")),
            Some(datetime!(2026-03-01 00:00:00 UTC))
        );
    }

    /// FTR-036 R-11: only the organisation's active SSH signing key may be designated.
    #[test]
    fn forge_key_must_be_org_ssh_signing_key() {
        let ssh = ssh_signing(1);
        let x509 = key(2, KeyUsage::Signing);
        let mut ssh_login = ssh_signing(3);
        ssh_login.usage = KeyUsage::Login;
        let mut revoked = ssh_signing(4);
        revoked.status = sigillr_model::KeyStatus::Revoked;
        let keys = vec![
            ssh.clone(),
            x509.clone(),
            ssh_login.clone(),
            revoked.clone(),
        ];
        assert!(matches!(
            plan_forge_key(&keys, &[], &ssh.fingerprint, true, NOW, None),
            Ok(true)
        ));
        for k in [&x509, &ssh_login, &revoked] {
            assert!(matches!(
                plan_forge_key(&keys, &[], &k.fingerprint, true, NOW, None),
                Err(OrgError::NotAForgeKey)
            ));
        }
        let foreign = Fingerprint::of_ssh_blob(b"not the org's");
        assert!(matches!(
            plan_forge_key(&keys, &[], &foreign, true, NOW, None),
            Err(OrgError::NotAForgeKey)
        ));
        // Designating again or withdrawing an undesignated key changes nothing.
        assert!(matches!(
            plan_forge_key(&keys, &[ssh.fingerprint], &ssh.fingerprint, true, NOW, None),
            Ok(false)
        ));
        assert!(matches!(
            plan_forge_key(&keys, &[], &ssh.fingerprint, false, NOW, None),
            Ok(false)
        ));
        assert!(matches!(
            plan_forge_key(
                &keys,
                &[ssh.fingerprint],
                &ssh.fingerprint,
                false,
                NOW,
                None
            ),
            Ok(true)
        ));
    }

    /// FTR-036 R-11: a fifth designated key is refused.
    #[test]
    fn forge_keys_are_capped() {
        let keys: Vec<KeyRecord> = (1..=5).map(ssh_signing).collect();
        let four: Vec<Fingerprint> = keys[..4].iter().map(|k| k.fingerprint).collect();
        assert_eq!(four.len(), FORGE_KEYS_MAX);
        assert!(matches!(
            plan_forge_key(&keys, &four, &keys[4].fingerprint, true, NOW, None),
            Err(OrgError::TooManyForgeKeys)
        ));
        assert!(matches!(
            plan_forge_key(&keys, &four[..3], &keys[4].fingerprint, true, NOW, None),
            Ok(true)
        ));
    }

    /// FTR-034 R-1.
    #[test]
    fn plan_leave_removes_member_and_admin_role() {
        let org = org_with(&["alice", "bob"], &["alice", "bob"]);
        let out = plan_leave(&org, &uid("alice")).expect("left");
        assert_eq!(out.members, vec![uid("bob")]);
        assert_eq!(out.admins, vec![uid("bob")]);
        assert!(matches!(
            plan_leave(&org, &uid("carol")),
            Err(OrgError::NotAMember)
        ));
    }

    /// FTR-034 R-3: revoked, expired, lapsed and not-yet-valid keys and signing keys are not
    /// valid own login keys.
    #[test]
    fn own_key_valid_reads_status_and_dates() {
        let ok = key(1, KeyUsage::Login);
        assert!(own_key_valid(std::slice::from_ref(&ok), NOW, None));
        assert!(!own_key_valid(&[], NOW, None));
        assert!(!own_key_valid(&[key(2, KeyUsage::Signing)], NOW, None));
        let mut revoked = ok.clone();
        revoked.status = sigillr_model::KeyStatus::Revoked;
        assert!(!own_key_valid(std::slice::from_ref(&revoked), NOW, None));
        let mut expired = ok.clone();
        expired.not_after = Some(NOW - time::Duration::seconds(1));
        assert!(!own_key_valid(std::slice::from_ref(&expired), NOW, None));
        let mut lapsed = ok.clone();
        lapsed.binding_until = Some(NOW);
        assert!(!own_key_valid(std::slice::from_ref(&lapsed), NOW, None));
        let mut early = ok.clone();
        early.not_before = NOW + time::Duration::days(1);
        assert!(!own_key_valid(std::slice::from_ref(&early), NOW, None));
        // One valid key among invalid ones is enough.
        assert!(own_key_valid(&[revoked, expired, ok], NOW, None));
    }

    /// FTR-034 R-3.
    #[test]
    fn last_admin_cannot_be_removed_without_org_key() {
        let org = org_with(&["alice", "bob"], &["alice"]);
        assert!(plan_remove(&org, &uid("alice")).is_ok());
        assert!(matches!(
            last_admin_check(&org, &uid("alice"), false),
            Err(OrgError::LastAdmin)
        ));
        // A member who is not an admin may go.
        assert!(last_admin_check(&org, &uid("bob"), false).is_ok());
    }

    /// FTR-034 R-3.
    #[test]
    fn last_admin_cannot_be_demoted_without_org_key() {
        let org = org_with(&["alice", "bob"], &["alice"]);
        assert!(
            plan_set_admin(&org, &uid("alice"), false)
                .expect("plan")
                .is_some()
        );
        assert!(matches!(
            last_admin_check(&org, &uid("alice"), false),
            Err(OrgError::LastAdmin)
        ));
    }

    /// FTR-034 R-3.
    #[test]
    fn last_admin_cannot_leave_without_org_key() {
        let org = org_with(&["alice"], &["alice"]);
        assert!(plan_leave(&org, &uid("alice")).is_ok());
        assert!(matches!(
            last_admin_check(&org, &uid("alice"), false),
            Err(OrgError::LastAdmin)
        ));
    }

    /// FTR-034 R-3.
    #[test]
    fn last_admin_may_go_while_org_key_is_valid() {
        let org = org_with(&["alice"], &["alice"]);
        let valid = own_key_valid(&[key(1, KeyUsage::Login)], NOW, None);
        assert!(valid);
        assert!(last_admin_check(&org, &uid("alice"), valid).is_ok());
    }

    /// FTR-034 R-3.
    #[test]
    fn another_admin_may_go_without_org_key() {
        let org = org_with(&["alice", "bob"], &["alice", "bob"]);
        assert!(last_admin_check(&org, &uid("alice"), false).is_ok());
        assert!(last_admin_check(&org, &uid("bob"), false).is_ok());
    }

    fn bad_lines(r: Result<Vec<UserId>, OrgError>) -> Vec<(usize, BatchProblem)> {
        match r {
            Err(OrgError::BatchBadLines(p)) => p.into_iter().map(|p| (p.line, p.problem)).collect(),
            other => panic!("expected bad lines, got {other:?}"),
        }
    }

    /// FTR-034 R-11.
    #[test]
    fn batch_csv_parses_header_blank_lines_and_crlf() {
        let file = b"\xEF\xBB\xBFUser_ID\r\n\r\ncarol\r\n  \"alice\"  \r\n\nbob";
        assert_eq!(
            parse_batch_csv(file).expect("parsed"),
            vec![uid("alice"), uid("bob"), uid("carol")]
        );
        // No header.
        assert_eq!(
            parse_batch_csv(b"dave\n").expect("parsed"),
            vec![uid("dave")]
        );
        // Only the first line can be the header; later it is an id like any other.
        assert_eq!(
            parse_batch_csv(b"dave\nuser_id\n").expect("parsed"),
            vec![uid("dave"), uid("user_id")]
        );
        assert!(matches!(
            parse_batch_csv(b"user_id\n\n"),
            Err(OrgError::BatchEmpty)
        ));
        assert!(matches!(parse_batch_csv(b""), Err(OrgError::BatchEmpty)));
    }

    /// FTR-034 R-11.
    #[test]
    fn batch_csv_refuses_over_500_duplicates_and_bad_lines() {
        let many: String = (0..501).map(|i| format!("m{i:03}\n")).collect();
        assert!(matches!(
            parse_batch_csv(many.as_bytes()),
            Err(OrgError::BatchTooLarge { max: 500 })
        ));
        let five_hundred: String = (0..500).map(|i| format!("m{i:03}\n")).collect();
        assert_eq!(
            parse_batch_csv(five_hundred.as_bytes()).expect("500").len(),
            500
        );
        let file = b"user_id\nalice\nBob\nalice\ncarol,x\ndave eve\n";
        let r = parse_batch_csv(file);
        let Err(OrgError::BatchBadLines(p)) = &r else {
            panic!("expected bad lines");
        };
        assert_eq!(p[0].text, "Bob");
        assert_eq!(
            bad_lines(r),
            vec![
                (3, BatchProblem::BadId),
                (4, BatchProblem::Duplicate),
                (5, BatchProblem::BadId),
                (6, BatchProblem::BadId),
            ]
        );
        let long = format!("{}\n", "a".repeat(33));
        assert_eq!(
            bad_lines(parse_batch_csv(long.as_bytes())),
            vec![(1, BatchProblem::BadId)]
        );
    }

    /// FTR-034 R-11.
    #[test]
    fn plan_remove_batch_removes_members_and_admin_roles() {
        let org = org_with(&["alice", "bob", "carol", "dave"], &["alice", "dave"]);
        let out = plan_remove_batch(&org, &[uid("alice"), uid("bob")]).expect("planned");
        assert_eq!(out.members, vec![uid("carol"), uid("dave")]);
        assert_eq!(out.admins, vec![uid("dave")]);
        match plan_remove_batch(&org, &[uid("alice"), uid("zed"), uid("yan")]) {
            Err(OrgError::BatchNotMembers(ids)) => assert_eq!(ids, vec![uid("zed"), uid("yan")]),
            other => panic!("expected not members, got {other:?}"),
        }
        assert!(matches!(
            plan_remove_batch(&org, &[]),
            Err(OrgError::BatchEmpty)
        ));
    }

    /// FTR-034 R-11: the last-admin rule on the batch as a whole.
    #[test]
    fn last_admin_rule_applies_to_the_batch() {
        let org = org_with(&["alice", "bob", "carol"], &["alice", "bob"]);
        let both = [uid("alice"), uid("bob")];
        let active = [uid("alice"), uid("bob")];
        // Every active admin removed, no valid key: refused.
        assert!(matches!(
            last_admin_check_batch(&org, &both, &active, false),
            Err(OrgError::LastAdmin)
        ));
        // A valid own key: passes.
        assert!(last_admin_check_batch(&org, &both, &active, true).is_ok());
        // One active admin left: passes.
        assert!(last_admin_check_batch(&org, &[uid("alice")], &active, false).is_ok());
        // Bob's own identity ended: removing Alice removes every active admin.
        assert!(matches!(
            last_admin_check_batch(&org, &[uid("alice"), uid("carol")], &[uid("alice")], false),
            Err(OrgError::LastAdmin)
        ));
        // No admin in the batch: passes.
        assert!(last_admin_check_batch(&org, &[uid("carol")], &active, false).is_ok());
    }
}
