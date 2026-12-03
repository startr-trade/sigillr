//! Where lookups read from (FTR-002): the relational index online ([`IndexSource`]), or a
//! verified clone of the registry on a mirror ([`SnapshotSource`]). The handlers read only through
//! [`ApiState::source`](crate::ApiState::source), so both give the same answer for the same
//! commit.

#![allow(
    clippy::result_large_err,
    reason = "Problem is the error the Design names; an error answer is rare and leaves at once"
)]

use std::collections::HashMap;
use std::sync::{Arc, PoisonError, RwLock};
use std::time::Duration;

use sigillr_index::recovery::pending_of;
use sigillr_index::{
    CurrentSpan, EndedHow, FormerMember, IdentityAnswer, IdentityView, Index, KeyAnswer, KeyMatch,
    MemberRef, MembershipSpans, ParkedIdentityAnswer, ParkedKeyAnswer, SPANS_MAX,
};
use sigillr_model::{Clock, CommitId, Fingerprint, IdentityStatus, Kind, UserId};
use sigillr_store::{IdentityDir, Reader, Snapshot, StoreError};
use time::OffsetDateTime;

use crate::answer::{MirrorFreshness, Problem};
use crate::fresh::{index_problem, verified_head};

/// What a lookup reads: implemented by the index (online) and by a registry snapshot (mirror).
#[tonic::async_trait]
pub trait LookupSource: Send + Sync {
    /// Before answering: the registry is verified, and the source is as current as it can be.
    async fn fresh(&self) -> Result<(), Problem>;
    /// The first key any candidate names, as a key's own fingerprint before any subkey; the
    /// commit read at.
    async fn key_by_any(
        &self,
        candidates: &[Fingerprint],
    ) -> Result<(Option<(KeyAnswer, KeyMatch)>, CommitId), Problem>;
    /// The identity and its keys sorted by fingerprint; the commit read at.
    async fn identity(&self, id: &UserId) -> Result<(Option<IdentityAnswer>, CommitId), Problem>;
    /// The mirror block of every answer; `None` online.
    fn mirror(&self) -> Option<MirrorFreshness>;
    /// The active organisations `member` belongs to, at the commit read; the same commit as the
    /// lookup it joins (FEAT-046).
    async fn memberships_of(&self, member: &UserId) -> Result<(Vec<MemberRef>, CommitId), Problem>;
    /// The membership spans of `member` in the organisation `org` (FTR-036): `None` when `org` is
    /// not an organisation with a record (parked or unknown); the commit read at is the answer's.
    /// The index and a mirror give the same answer for the same commit.
    async fn membership_spans(
        &self,
        org: &UserId,
        member: &UserId,
    ) -> Result<Option<MembershipSpans>, Problem>;
    /// The index, for the routes that are not lookups; `None` on a mirror (FEAT-046).
    fn index(&self) -> Option<&Index> {
        None
    }
    /// The parked key `fp` with its tombstone's fields; the commit read at (FTR-022).
    async fn parked_key(
        &self,
        fp: &Fingerprint,
    ) -> Result<(Option<ParkedKeyAnswer>, CommitId), Problem>;
    /// The parked identity `id`'s tombstone, keys sorted by fingerprint; the commit read at
    /// (FTR-022).
    async fn parked_identity(
        &self,
        id: &UserId,
    ) -> Result<(Option<ParkedIdentityAnswer>, CommitId), Problem>;
}

/// The online source: the relational index, caught up to the registry head before each answer.
pub struct IndexSource {
    index: Index,
    reader: Reader,
    catchup_timeout: Duration,
}

impl IndexSource {
    /// A source over `index`, kept at `reader`'s head within `catchup_timeout`
    /// (`SIGILLR_INDEX_CATCHUP_TIMEOUT`).
    pub fn new(index: Index, reader: Reader, catchup_timeout: Duration) -> IndexSource {
        IndexSource {
            index,
            reader,
            catchup_timeout,
        }
    }
}

#[tonic::async_trait]
impl LookupSource for IndexSource {
    /// Makes the index catch up to the registry head, within the catch-up timeout.
    async fn fresh(&self) -> Result<(), Problem> {
        let head = verified_head(&self.reader)?;
        if self.index.applied() == Some(head) {
            return Ok(());
        }
        match tokio::time::timeout(
            self.catchup_timeout,
            self.index.catch_up(&self.reader, head),
        )
        .await
        {
            Ok(Ok(_)) => Ok(()),
            Ok(Err(e)) => Err(index_problem(&e)),
            Err(_) => Err(Problem::index_behind()),
        }
    }

    async fn key_by_any(
        &self,
        candidates: &[Fingerprint],
    ) -> Result<(Option<(KeyAnswer, KeyMatch)>, CommitId), Problem> {
        // DEF-027: every form, as key and as subkey, in one statement.
        self.index
            .key_by_any(candidates)
            .await
            .map_err(|e| index_problem(&e))
    }

    async fn identity(&self, id: &UserId) -> Result<(Option<IdentityAnswer>, CommitId), Problem> {
        self.index.identity(id).await.map_err(|e| index_problem(&e))
    }

    fn mirror(&self) -> Option<MirrorFreshness> {
        None
    }

    async fn memberships_of(&self, member: &UserId) -> Result<(Vec<MemberRef>, CommitId), Problem> {
        self.index
            .memberships_of(member)
            .await
            .map_err(|e| index_problem(&e))
    }

    async fn membership_spans(
        &self,
        org: &UserId,
        member: &UserId,
    ) -> Result<Option<MembershipSpans>, Problem> {
        self.index
            .membership_spans(org, member)
            .await
            .map_err(|e| index_problem(&e))
    }

    fn index(&self) -> Option<&Index> {
        Some(&self.index)
    }

    async fn parked_key(
        &self,
        fp: &Fingerprint,
    ) -> Result<(Option<ParkedKeyAnswer>, CommitId), Problem> {
        self.index
            .parked_key(fp)
            .await
            .map_err(|e| index_problem(&e))
    }

    async fn parked_identity(
        &self,
        id: &UserId,
    ) -> Result<(Option<ParkedIdentityAnswer>, CommitId), Problem> {
        self.index
            .parked_identity(id)
            .await
            .map_err(|e| index_problem(&e))
    }
}

/// What a mirror serves besides the registry: where it syncs from and when it last did
/// (`sigillr-mirror.json`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MirrorServed {
    /// The upstream registry address.
    pub upstream: String,
    /// When the last sync moved the copy.
    pub synced_at: OffsetDateTime,
}

/// A mirror's source: the verified clone of the registry, read by path at its verified head.
pub struct SnapshotSource {
    reader: Reader,
    clock: Arc<dyn Clock>,
    served: RwLock<MirrorServed>,
    stale_after: Duration,
    /// Member → organisations, built from the records once per head (FEAT-046).
    members: RwLock<Option<(CommitId, Arc<MemberMap>)>>,
}

/// Every member of an active organisation, with the organisations listing them.
type MemberMap = HashMap<UserId, Vec<MemberRef>>;

/// The member map of `snap`: active organisations' `members`, `admins` and `member-add` ops.
fn member_map(snap: &Snapshot) -> Result<MemberMap, StoreError> {
    let mut map: MemberMap = HashMap::new();
    for dir in snap.identities() {
        let dir = dir?;
        let org = &dir.identity;
        if org.kind != Kind::Organisation || org.status != IdentityStatus::Active {
            continue;
        }
        let pseudonym = org.pseudonym.as_ref().map_or_else(
            || org.user_id.as_str().to_owned(),
            |p| p.as_str().to_owned(),
        );
        for m in &org.members {
            map.entry(m.clone()).or_default().push(MemberRef {
                org_user_id: org.user_id.clone(),
                org_pseudonym: pseudonym.clone(),
                since: sigillr_index::member_since(&dir, m),
                admin: org.admins.contains(m),
            });
        }
    }
    for refs in map.values_mut() {
        refs.sort_by(|a, b| a.org_user_id.cmp(&b.org_user_id));
    }
    Ok(map)
}

impl SnapshotSource {
    /// A source over `reader`, answering as a mirror of `served`, stale once the last sync is
    /// older than `stale_after` by `clock`.
    pub fn new(
        reader: Reader,
        clock: Arc<dyn Clock>,
        served: MirrorServed,
        stale_after: Duration,
    ) -> SnapshotSource {
        SnapshotSource {
            reader,
            clock,
            served: RwLock::new(served),
            stale_after,
            members: RwLock::new(None),
        }
    }

    /// For tests of other items (the fixture of FTR-005's R-5): a source over `reader`,
    /// answering as a mirror that last synced `synced_at` from `upstream`, stale after 24 h by
    /// `clock`. Same as [`SnapshotSource::new`] with `stale_after` 24 h.
    pub fn for_tests(
        reader: Reader,
        clock: Arc<dyn Clock>,
        upstream: &str,
        synced_at: OffsetDateTime,
    ) -> SnapshotSource {
        SnapshotSource::new(
            reader,
            clock,
            MirrorServed {
                upstream: upstream.to_owned(),
                synced_at,
            },
            Duration::from_secs(24 * 60 * 60),
        )
    }

    /// Replaces the upstream and the sync time; the next answer carries them.
    pub fn set_served(&self, served: MirrorServed) {
        *self.served.write().unwrap_or_else(PoisonError::into_inner) = served;
    }

    /// Runs `f` on a snapshot at the verified head, off the async threads (a `Snapshot` is made
    /// per call: it is not `Sync`).
    async fn at_head<T: Send + 'static>(
        &self,
        f: impl FnOnce(&Snapshot, CommitId) -> Result<T, StoreError> + Send + 'static,
    ) -> Result<(T, CommitId), Problem> {
        let head = verified_head(&self.reader)?;
        let reader = self.reader.clone();
        let found = tokio::task::spawn_blocking(move || {
            let snap = reader.snapshot(head)?;
            f(&snap, head)
        })
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "registry read task failed");
            Problem::index_unavailable()
        })?
        .map_err(|e| store_problem(&e))?;
        Ok((found, head))
    }
}

/// The membership spans of `member` in `org` in `snap` (FTR-036), as the index computes them.
fn membership_spans_at(
    snap: &Snapshot,
    head: CommitId,
    org: &UserId,
    member: &UserId,
) -> Result<Option<MembershipSpans>, StoreError> {
    let Some(dir) = snap.identity(org)? else {
        return Ok(None);
    };
    if dir.identity.kind != Kind::Organisation {
        return Ok(None);
    }
    let mut ended: Vec<FormerMember> = sigillr_index::history_spans(&dir.ops)
        .into_iter()
        .filter(|sp| &sp.member == member)
        .map(|sp| FormerMember {
            user_id: sp.member,
            from: sp.from_at,
            to: sp.to_at,
            how: sp.how,
            was_admin: sp.was_admin,
            from_op: sp.from_op,
            reason: sp.reason,
            vouched_until: sp.vouched_until,
        })
        .collect();
    let mut current = None;
    if dir.identity.members.contains(member) {
        let since = sigillr_index::member_since(&dir, member);
        let admin = dir.identity.admins.contains(member);
        let end = match snap.identity(member)? {
            Some(m) if sigillr_index::member_is_listed(m.identity.status) => None,
            Some(m) => Some(sigillr_index::ended_at(&m).unwrap_or(m.identity.created)),
            None => snap.parked(member)?.map(|p| p.parked_at),
        };
        let from_op = dir
            .ops
            .iter()
            .rev()
            .find(|o| {
                o.op.as_str() == "member-add"
                    && o.detail.get("member").and_then(|v| v.as_str()) == Some(member.as_str())
            })
            .map_or(sigillr_model::OpSeq::new(0), |o| o.seq);
        let member_listed = snap
            .identity(member)?
            .is_some_and(|m| sigillr_index::member_is_listed(m.identity.status));
        match end {
            None if member_listed => current = Some(CurrentSpan { since, admin }),
            None => {}
            Some(to) => ended.push(FormerMember {
                user_id: member.clone(),
                from: since,
                to,
                how: EndedHow::Ended,
                was_admin: admin,
                from_op,
                reason: sigillr_model::RemovalReason::Ended,
                vouched_until: to,
            }),
        }
    }
    ended.sort_by(|a, b| b.to.cmp(&a.to).then(a.from_op.cmp(&b.from_op)));
    let truncated = ended.len() > SPANS_MAX;
    ended.truncate(SPANS_MAX);
    Ok(Some(MembershipSpans {
        org: org.clone(),
        org_status: dir.identity.status,
        member: member.clone(),
        current,
        ended,
        truncated,
        commit: head,
    }))
}

/// The problem a registry read failure answers with, as the index path maps the same errors.
fn store_problem(e: &StoreError) -> Problem {
    match e {
        StoreError::NotVerified { .. }
        | StoreError::ObjectMismatch { .. }
        | StoreError::RolledBack { .. } => Problem::registry_not_verified(),
        e => {
            tracing::error!(error = %e, "registry cannot answer");
            Problem::index_unavailable()
        }
    }
}

/// `k` with its effective binding end, as the index stores it (FTR-022): its own, else the
/// lifecycle policy's legacy date.
fn effective(
    mut k: sigillr_model::KeyRecord,
    policy: Option<&sigillr_model::LifecyclePolicy>,
) -> sigillr_model::KeyRecord {
    k.binding_until = k.binding_end(policy);
    k
}

/// The identity as the index projects it: the record, its pending recovery, its pending
/// disable and when its profile was retired.
fn view(dir: &IdentityDir) -> IdentityView {
    IdentityView {
        record: dir.identity.clone(),
        pending_recovery: pending_of(&dir.ops),
        pending_disable: sigillr_index::disable::pending_disable(dir),
        profile_retired_at: sigillr_index::profile::retired_at(&dir.ops),
    }
}

#[tonic::async_trait]
impl LookupSource for SnapshotSource {
    /// The clone's head is verified: a sync moves the copy only after verifying the chain.
    async fn fresh(&self) -> Result<(), Problem> {
        verified_head(&self.reader).map(|_| ())
    }

    /// A key's own fingerprint only: no registry record carries a subkey.
    async fn key_by_any(
        &self,
        candidates: &[Fingerprint],
    ) -> Result<(Option<(KeyAnswer, KeyMatch)>, CommitId), Problem> {
        let candidates = candidates.to_vec();
        self.at_head(move |snap, head| {
            for fp in &candidates {
                let Some(owner) = snap.owner_of(fp)? else {
                    continue;
                };
                let Some(dir) = snap.identity(&owner)? else {
                    continue;
                };
                if let Some(key) = dir.keys.iter().find(|k| &k.fingerprint == fp) {
                    let policy = snap.lifecycle()?;
                    let answer = KeyAnswer {
                        key: effective(key.clone(), policy.as_ref()),
                        identity: view(&dir),
                        commit: head,
                        forge_attestation: dir.identity.kind == sigillr_model::Kind::Organisation
                            && sigillr_model::membership::forge_keys_of(&dir.ops).contains(fp),
                    };
                    return Ok(Some((answer, KeyMatch::Primary)));
                }
            }
            Ok(None)
        })
        .await
    }

    async fn identity(&self, id: &UserId) -> Result<(Option<IdentityAnswer>, CommitId), Problem> {
        let id = id.clone();
        self.at_head(move |snap, head| {
            let policy = snap.lifecycle()?;
            Ok(snap.identity(&id)?.map(|dir| {
                let mut keys: Vec<_> = dir
                    .keys
                    .iter()
                    .map(|k| effective(k.clone(), policy.as_ref()))
                    .collect();
                keys.sort_by_key(|k| k.fingerprint.to_string());
                IdentityAnswer {
                    identity: view(&dir),
                    keys,
                    commit: head,
                }
            }))
        })
        .await
    }

    /// From the registry records at the verified head: the member map is built on the first
    /// call at a new head and kept for that head.
    async fn memberships_of(&self, member: &UserId) -> Result<(Vec<MemberRef>, CommitId), Problem> {
        let head = verified_head(&self.reader)?;
        let cached = self
            .members
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .filter(|(at, _)| *at == head)
            .map(|(_, m)| Arc::clone(m));
        let (map, at) = match cached {
            Some(m) => (m, head),
            None => {
                let (map, at) = self.at_head(|snap, _| member_map(snap)).await?;
                let map = Arc::new(map);
                *self.members.write().unwrap_or_else(PoisonError::into_inner) =
                    Some((at, Arc::clone(&map)));
                (map, at)
            }
        };
        let refs = map.get(member).cloned().unwrap_or_default();
        if refs.is_empty() {
            return Ok((refs, at));
        }
        // FTR-034: a member whose own identity ended (disabled, retired, parked) is not listed;
        // read their record at the same commit and apply the index's predicate.
        let reader = self.reader.clone();
        let id = member.clone();
        let listed = tokio::task::spawn_blocking(move || -> Result<bool, StoreError> {
            let snap = reader.snapshot(at)?;
            let Some(bytes) = snap.read(&sigillr_store::layout::identity_file(&id))? else {
                return Ok(false);
            };
            let rec: sigillr_model::IdentityRecord = sigillr_model::from_yaml(&bytes)?;
            Ok(sigillr_index::member_is_listed(rec.status))
        })
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "registry read task failed");
            Problem::index_unavailable()
        })?
        .map_err(|e| store_problem(&e))?;
        Ok((if listed { refs } else { Vec::new() }, at))
    }

    /// From the organisation's ops at the verified head, with the index's rules: the history
    /// spans ([`sigillr_index::history_spans`]), the current membership when the member is listed
    /// and their own identity is listed, else an `ended` span dated as the index dates it.
    async fn membership_spans(
        &self,
        org: &UserId,
        member: &UserId,
    ) -> Result<Option<MembershipSpans>, Problem> {
        let (org, member) = (org.clone(), member.clone());
        let (found, _) = self
            .at_head(move |snap, head| membership_spans_at(snap, head, &org, &member))
            .await?;
        Ok(found)
    }

    /// By path: the fingerprint file names the owner, whose tombstone lists the key.
    async fn parked_key(
        &self,
        fp: &Fingerprint,
    ) -> Result<(Option<ParkedKeyAnswer>, CommitId), Problem> {
        let fp = *fp;
        self.at_head(move |snap, head| {
            let Some(owner) = snap.owner_of(&fp)? else {
                return Ok(None);
            };
            let Some(p) = snap.parked(&owner)? else {
                return Ok(None);
            };
            Ok(p.keys
                .iter()
                .find(|k| k.fingerprint == fp)
                .map(|k| ParkedKeyAnswer {
                    key: k.clone(),
                    user_id: p.user_id.clone(),
                    kind: p.kind,
                    proofing: p.proofing,
                    parked_at: p.parked_at,
                    status: k.status,
                    commit: head,
                }))
        })
        .await
    }

    async fn parked_identity(
        &self,
        id: &UserId,
    ) -> Result<(Option<ParkedIdentityAnswer>, CommitId), Problem> {
        let id = id.clone();
        self.at_head(move |snap, head| {
            let Some(mut record) = snap.parked(&id)? else {
                return Ok(None);
            };
            record.keys.sort_by_key(|k| k.fingerprint.to_string());
            Ok(Some(ParkedIdentityAnswer {
                record,
                pending_recovery: pending_of(&snap.ops_of(&id)?),
                commit: head,
            }))
        })
        .await
    }

    fn mirror(&self) -> Option<MirrorFreshness> {
        let served = self
            .served
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        let age = self.clock.now() - served.synced_at;
        Some(MirrorFreshness {
            upstream: served.upstream,
            synced_at: served.synced_at,
            stale: age > self.stale_after,
            stale_after_seconds: self.stale_after.as_secs(),
        })
    }
}
