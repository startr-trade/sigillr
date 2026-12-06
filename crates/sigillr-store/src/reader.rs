//! The verifying reader: chain verification, snapshots pinned to a commit, and tree diffs.
//!
//! Readers are lock-free and may run alongside the writer. A [`Snapshot`] is pinned to one commit
//! and never sees a half-written one.
//!
//! Every object is read through [`crate::checked`] (DEF-007): rehashed when it is read, refused
//! if its content does not match its id, and a mismatch makes the reader not verified.
//!
//! The head is read through a floor (DEF-008): the last head this process accepted, shared by
//! every clone of the reader. A head that does not descend from it is refused and makes the
//! reader not verified, so a ref moved back on the volume is never served or built on.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex, RwLock};

use gix::ObjectId;
use sigillr_model::{
    CommitId, Fingerprint, IdentityRecord, KeyRecord, LifecyclePolicy, OpRecord, OpSeq,
    ParkedRecord, UserId, from_yaml,
};
use sigillr_telemetry::Progress;

use crate::checked::{self, Fault, Integrity};
use crate::error::{StoreError, git};
use crate::layout;
use crate::sign::{self, AllowedSigners, VerifyError};

/// The registry branch.
pub const MAIN: &str = "refs/heads/main";

/// Index slots of the object store (DEF-026). gix's default is fixed at open (32, or 1.1 times
/// the packs found then) and every read fails once more packs exist. The packer bounds the packs
/// in `objects/pack`: at most 8 young packs after a pass, plus at most 40 batch packs a single
/// pass makes before its merge (an upgrade of a million loose objects); old packs merge
/// geometrically up to `merge_max_objects` (500 000, FTR-025) each, so a registry of 10^6
/// identities (about 18 million objects) keeps at most 36 old packs: 84 packs in all, and the
/// slots hold about 5.8 million identities (`index_slots_cover_a_million_identities`). With
/// packs `sigillr sync` copies in, that stays under 256; superseded packs are outside
/// `objects/pack` and take no slot.
const OBJECT_STORE_SLOTS: gix::odb::store::init::Slots = gix::odb::store::init::Slots::Given(256);

/// Handles a reader gives out from one opening of its repository (DEF-044 T9).
const RENEW_HANDLES: u32 = 64;
/// Commits [`Reader::verify_chain`] reads through one opening of the repository (DEF-044 T9).
const CHAIN_READS_PER_HANDLE: u64 = 256;

/// The repository at `path`, opened for reads with the reader's object store slots.
pub(crate) fn open_for_reads(path: &Path) -> Result<gix::Repository, StoreError> {
    gix::open_opts(
        path,
        gix::open::Options::isolated().object_store_slots(OBJECT_STORE_SLOTS),
    )
    .map_err(git)
}

/// A reader's repository, opened afresh every [`RENEW_HANDLES`] handles it gives out (DEF-044
/// T9). gix maps each pack whole, and every page a read touches stays resident while the object
/// store that mapped it lives; one store kept for the life of the process ends up holding its
/// packs whole in memory (100 registrations against a packed registry of 10^4 identities left
/// 37 MiB of its pack resident). A fresh store maps only what is read through it; the old one
/// goes with the last handle taken from it.
pub(crate) struct Renewing {
    git_dir: PathBuf,
    current: RwLock<gix::ThreadSafeRepository>,
    taken: AtomicU32,
    every: u32,
}

impl Renewing {
    fn new(repo: gix::ThreadSafeRepository) -> Self {
        Self::every(repo, RENEW_HANDLES)
    }

    /// Opened afresh every `every` handles.
    pub(crate) fn every(repo: gix::ThreadSafeRepository, every: u32) -> Self {
        Renewing {
            git_dir: repo.git_dir().to_path_buf(),
            current: RwLock::new(repo),
            taken: AtomicU32::new(0),
            every: every.max(1),
        }
    }

    /// A thread-local handle, from a fresh opening every `every` handles.
    pub(crate) fn local(&self) -> gix::Repository {
        if self.taken.fetch_add(1, Ordering::Relaxed) + 1 >= self.every {
            self.renew();
        }
        self.current
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .to_thread_local()
    }

    /// Opens the repository afresh; on failure the current opening stays.
    pub(crate) fn renew(&self) {
        self.taken.store(0, Ordering::Relaxed);
        if let Ok(fresh) = open_for_reads(&self.git_dir) {
            *self.current.write().unwrap_or_else(|p| p.into_inner()) = fresh.into_sync();
        }
    }
}

/// A read-only view of a registry repository (the service's, a clone or a mirror).
#[derive(Clone)]
pub struct Reader {
    repo: Arc<Renewing>,
    trusted: Arc<AllowedSigners>,
    integrity: Integrity,
    /// The last head this process accepted (DEF-008); `None` on a bare reader.
    floor: Arc<Mutex<Option<CommitId>>>,
    /// Counts each commit [`Reader::verify_chain`] verifies (FTR-024); `None`: nothing counted.
    progress: Option<Progress>,
}

impl std::fmt::Debug for Reader {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Reader")
            .field("path", &self.repo.git_dir)
            .finish_non_exhaustive()
    }
}

/// One identity's directory at a commit.
#[derive(Debug, Clone, PartialEq)]
pub struct IdentityDir {
    /// `identity.yaml`.
    pub identity: IdentityRecord,
    /// `keys/*.yaml`, by fingerprint file name.
    pub keys: Vec<KeyRecord>,
    /// `ops/*.yaml`, by seq.
    pub ops: Vec<OpRecord>,
}

impl Reader {
    /// Opens the bare repository at `path`, trusting the keys in `trusted`.
    pub fn open(path: &Path, trusted: &AllowedSigners) -> Result<Reader, StoreError> {
        if !path.exists() {
            return Err(StoreError::NotInitialised);
        }
        let repo = open_for_reads(path).map_err(|_| StoreError::NotInitialised)?;
        Ok(Reader {
            repo: Arc::new(Renewing::new(repo.into_sync())),
            trusted: Arc::new(trusted.clone()),
            integrity: Integrity::default(),
            floor: Arc::new(Mutex::new(None)),
            progress: None,
        })
    }

    /// Counts each commit [`Reader::verify_chain`] verifies on `progress` (FTR-024); clones of
    /// the reader count on it too.
    #[must_use]
    pub fn with_progress(mut self, progress: Progress) -> Reader {
        self.progress = Some(progress);
        self
    }

    fn floor_lock(&self) -> std::sync::MutexGuard<'_, Option<CommitId>> {
        self.floor.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// The last head this process accepted; `None` on a bare reader (CLI tools, copies).
    pub fn floor(&self) -> Option<CommitId> {
        *self.floor_lock()
    }

    /// Whether `head` is `floor` or a first-parent descendant of it, verifying every commit in
    /// between: on a `NotFastForward` the fault is recorded and `RolledBack` returned.
    fn descend(&self, floor: CommitId, head: CommitId) -> Result<u64, StoreError> {
        match self.verify_chain(Some(floor), head) {
            Ok(n) => Ok(n),
            Err(StoreError::NotFastForward { .. }) => Err(self.refuse_rollback(floor, head)),
            Err(e) => Err(e),
        }
    }

    /// For each floor in the order given, `verify_chain(Some(f), head)`. The first
    /// `NotFastForward` records `RolledBack { recorded: f, head }` and returns `Err(RolledBack)`.
    /// With no floors: `verify_chain(None, head)`. On success, the floor becomes `head`. Returns
    /// the most commits one walk verified.
    pub fn check_descends(&self, floors: &[CommitId], head: CommitId) -> Result<u64, StoreError> {
        let mut floor = self.floor_lock();
        let mut most = 0;
        if floors.is_empty() {
            most = self.verify_chain(None, head)?;
        }
        for f in floors {
            most = most.max(self.descend(*f, head)?);
        }
        *floor = Some(head);
        Ok(most)
    }

    /// Records `RolledBack { recorded, head }` in this reader's integrity and returns
    /// [`StoreError::RolledBack`] (the index's refusal, DEF-008).
    pub fn refuse_rollback(&self, recorded: CommitId, head: CommitId) -> StoreError {
        self.integrity.record(Fault::RolledBack { recorded, head });
        StoreError::RolledBack { recorded, head }
    }

    /// After the registry moved main from `parent` to `new`: if the floor is `parent` (or
    /// unset), it becomes `new` with no walk; otherwise `new` must descend from the floor.
    pub(crate) fn advance_floor_written(
        &self,
        parent: CommitId,
        new: CommitId,
    ) -> Result<(), StoreError> {
        let mut floor = self.floor_lock();
        match *floor {
            None => {}
            Some(f) if f == parent || f == new => {}
            Some(f) => {
                self.descend(f, new)?;
            }
        }
        *floor = Some(new);
        Ok(())
    }

    /// This reader's integrity, shared by all its clones and its snapshots.
    pub fn integrity(&self) -> &Integrity {
        &self.integrity
    }

    /// `checked::rehash_reachable` from `head` with this reader's integrity: every object,
    /// verified or the first mismatch named (and recorded).
    pub fn rehash_all(&self, head: CommitId) -> Result<u64, StoreError> {
        checked::rehash_reachable(&self.local(), head.object_id(), &self.integrity)
    }

    /// A repository handle for writing objects and refs only (registry.rs). Never read
    /// objects through it; the archtest enforces that.
    pub(crate) fn write_repo(&self) -> gix::Repository {
        self.local()
    }

    /// Opens the repository afresh for every clone of this reader, so that the packs a
    /// housekeeping pass moved aside or deleted are unmapped once the handles taken before are
    /// gone (DEF-044 T9). A store notices a pack gone only when a lookup misses; until then each
    /// stays mapped, and the pages a merge read through it stay counted in the process's memory.
    pub(crate) fn forget_removed_packs(&self) {
        self.repo.renew();
    }

    /// A thread-local handle, for refs and for the checked reads.
    fn local(&self) -> gix::Repository {
        self.repo.local()
    }

    /// The checked bytes of the commit `id`.
    fn commit_bytes(&self, repo: &gix::Repository, id: ObjectId) -> Result<Vec<u8>, StoreError> {
        checked::find_kind(repo, id, gix::object::Kind::Commit, &self.integrity)
    }

    /// The trusted signers.
    pub fn trusted(&self) -> &AllowedSigners {
        &self.trusted
    }

    /// The repository directory.
    pub fn path(&self) -> &Path {
        &self.repo.git_dir
    }

    /// `refs/heads/main`, checked against the floor (DEF-008):
    /// 1. not verified: `Err(NotVerified { fault })`, and the ref is not read;
    /// 2. the ref is read;
    /// 3. no floor, or the ref is the floor: `Ok(ref)`;
    /// 4. otherwise, under the floor's mutex, `verify_chain(Some(floor), ref)`: on success the
    ///    floor becomes the ref; a `NotFastForward` records `RolledBack { recorded: floor,
    ///    head: ref }` and returns `Err(RolledBack)`; any other error is returned and the floor
    ///    is unchanged.
    pub fn head(&self) -> Result<CommitId, StoreError> {
        self.integrity.check()?;
        let head = self.read_ref()?;
        if self.floor().is_none_or(|f| f == head) {
            return Ok(head);
        }
        let mut floor = self.floor_lock();
        match *floor {
            None => return Ok(head),
            Some(f) if f == head => return Ok(head),
            Some(f) => {
                self.descend(f, head)?;
            }
        }
        *floor = Some(head);
        Ok(head)
    }

    /// Where `refs/heads/main` points on the volume, unchecked.
    fn read_ref(&self) -> Result<CommitId, StoreError> {
        let repo = self.local();
        let mut r = repo
            .try_find_reference(MAIN)
            .map_err(git)?
            .ok_or(StoreError::NotInitialised)?;
        Ok(CommitId::new(r.peel_to_id().map_err(git)?.detach()))
    }

    /// The checked commit `id`: its tree, its parents and its message (DEF-008's notice check).
    pub(crate) fn commit_parts(
        &self,
        id: CommitId,
    ) -> Result<(ObjectId, Vec<ObjectId>, Vec<u8>), StoreError> {
        let repo = self.local();
        let bytes = self.commit_bytes(&repo, id.object_id())?;
        let c = gix::objs::CommitRef::from_bytes(&bytes, gix::hash::Kind::Sha1).map_err(git)?;
        Ok((c.tree(), c.parents().collect(), c.message.to_vec()))
    }

    /// The root commit of the first-parent chain that ends at `head`.
    pub fn root(&self, head: CommitId) -> Result<CommitId, StoreError> {
        let repo = self.local();
        let mut id = head.object_id();
        loop {
            let bytes = self.commit_bytes(&repo, id)?;
            let parent = gix::objs::CommitRef::from_bytes(&bytes, gix::hash::Kind::Sha1)
                .map_err(git)?
                .parents()
                .next();
            match parent {
                Some(p) => id = p,
                None => return Ok(CommitId::new(id)),
            }
        }
    }

    /// Verifies every first-parent commit after `from` up to and including `to`: each has at
    /// most one parent and a `gpgsig` SSHSIG (namespace `git`) by a trusted key over the commit
    /// without that header. Returns how many were checked. If the walk reaches the root without
    /// meeting `from`, `from` is not an ancestor and the history was rewritten:
    /// [`StoreError::NotFastForward`].
    pub fn verify_chain(&self, from: Option<CommitId>, to: CommitId) -> Result<u64, StoreError> {
        let mut repo = self.local();
        let mut next = Some(to.object_id());
        let mut count = 0u64;
        while let Some(id) = next {
            if Some(id) == from.map(|c| c.object_id()) {
                return Ok(count);
            }
            // a fresh handle now and then, so a long chain leaves only a window of the packs
            // resident (DEF-044 T9)
            if count > 0 && count.is_multiple_of(CHAIN_READS_PER_HANDLE) {
                drop(repo);
                self.repo.renew();
                repo = self.local();
            }
            let cid = CommitId::new(id);
            let data = self.commit_bytes(&repo, id)?;
            let parents: Vec<ObjectId> =
                gix::objs::CommitRef::from_bytes(&data, gix::hash::Kind::Sha1)
                    .map_err(git)?
                    .parents()
                    .collect();
            if parents.len() > 1 {
                return Err(StoreError::MergeCommit(cid));
            }
            verify_commit_bytes(&self.trusted, cid, &data)?;
            count += 1;
            if let Some(p) = &self.progress {
                p.add(1);
            }
            next = parents.first().copied();
        }
        match from {
            None => Ok(count),
            Some(f) => Err(StoreError::NotFastForward {
                expected: f,
                found: to,
            }),
        }
    }

    /// A snapshot of the tree at `at`.
    pub fn snapshot(&self, at: CommitId) -> Result<Snapshot, StoreError> {
        self.snapshot_with_tree_cache(at, TREE_CACHE_BYTES)
    }

    /// [`Reader::snapshot`] whose tree cache holds at most `tree_cache_bytes` (DEF-044 T9): for
    /// a reader of one of several threads, each with its own snapshot, so that together they
    /// do not keep several full caches.
    pub fn snapshot_with_tree_cache(
        &self,
        at: CommitId,
        tree_cache_bytes: usize,
    ) -> Result<Snapshot, StoreError> {
        let repo = self.local();
        let bytes = self.commit_bytes(&repo, at.object_id())?;
        let tree = gix::objs::CommitRef::from_bytes(&bytes, gix::hash::Kind::Sha1)
            .map_err(git)?
            .tree();
        Ok(Snapshot {
            commit: at,
            tree,
            repo,
            integrity: self.integrity.clone(),
            trees: Mutex::new(TreeCache::new(tree_cache_bytes)),
        })
    }

    /// The identities whose directory differs between `from` and `to`, in path order. `from`
    /// must be an ancestor of `to`.
    pub fn changed_identities(
        &self,
        from: CommitId,
        to: CommitId,
    ) -> Result<Vec<UserId>, StoreError> {
        let a = self.snapshot(from)?;
        let b = self.snapshot(to)?;
        let ta = a.subtree(layout::IDENTITIES)?;
        let tb = b.subtree(layout::IDENTITIES)?;
        let mut out = Vec::new();
        if ta == tb {
            return Ok(out);
        }
        // two bucket levels, then the user_id directories; an unchanged subtree is skipped by
        // its object id at each level, so only the changed buckets are read
        let (la, lb) = (a.list(ta)?, b.list(tb)?);
        for (b0, oa, ob) in changed_entries(&la, &lb) {
            check_bucket(b0, &[])?;
            let (la, lb) = (a.list(oa)?, b.list(ob)?);
            for (b1, oa, ob) in changed_entries(&la, &lb) {
                check_bucket(b1, &[b0])?;
                let (ua, ub) = (a.list(oa)?, b.list(ob)?);
                for (name, _, _) in changed_entries(&ua, &ub) {
                    out.push(bucketed_user_id(b0, b1, name)?);
                }
            }
        }
        out.sort_by(|x, y| x.as_str().cmp(y.as_str()));
        out.dedup();
        Ok(out)
    }
}

fn bad_path(name: &str, e: impl std::fmt::Display) -> StoreError {
    StoreError::Git(format!("bad path component `{name}`: {e}"))
}

/// The names whose ids differ between two tree listings, in name order, with the id on each
/// side (`None` where the name is absent).
fn changed_entries<'a>(
    a: &'a [(String, ObjectId)],
    b: &'a [(String, ObjectId)],
) -> Vec<(&'a str, Option<ObjectId>, Option<ObjectId>)> {
    let find = |v: &[(String, ObjectId)], n: &str| v.iter().find(|(x, _)| x == n).map(|(_, o)| *o);
    let mut names: Vec<&str> = a.iter().chain(b).map(|(n, _)| n.as_str()).collect();
    names.sort_unstable();
    names.dedup();
    names
        .into_iter()
        .filter_map(|n| {
            let (oa, ob) = (find(a, n), find(b, n));
            (oa != ob).then_some((n, oa, ob))
        })
        .collect()
}

/// Refuses a bucket directory whose name is not two lower-case hex characters; `above` are the
/// bucket names over it, for the path in the message.
fn check_bucket(name: &str, above: &[&str]) -> Result<(), StoreError> {
    if layout::is_bucket_name(name) {
        return Ok(());
    }
    let mut path = layout::IDENTITIES.to_owned();
    for b in above.iter().chain([&name]) {
        path.push('/');
        path.push_str(b);
    }
    Err(bad_path(&path, "not a bucket name"))
}

/// The user_id of the directory `identities/<b0>/<b1>/<name>`: refused as a bad path when the
/// name is not a user_id or its buckets do not match its hash.
fn bucketed_user_id(b0: &str, b1: &str, name: &str) -> Result<UserId, StoreError> {
    let path = format!("{}/{b0}/{b1}/{name}", layout::IDENTITIES);
    let id = UserId::from_registry(name).map_err(|e| bad_path(&path, e))?;
    let (h0, h1) = layout::identity_buckets(&id);
    if h0 != b0 || h1 != b1 {
        return Err(bad_path(&path, "its buckets do not match its hash"));
    }
    Ok(id)
}

/// Checks one raw commit object's signature against `trusted`.
pub(crate) fn verify_commit_bytes(
    trusted: &AllowedSigners,
    cid: CommitId,
    raw: &[u8],
) -> Result<(), StoreError> {
    let split = sign::split_commit(raw);
    let sig = split.signature.ok_or(StoreError::Unsigned(cid))?;
    match trusted.verify(sign::COMMIT_NAMESPACE, &split.payload, &sig) {
        Ok(()) => Ok(()),
        Err(VerifyError::Untrusted) => Err(StoreError::UntrustedSigner(cid)),
        Err(VerifyError::Bad | VerifyError::Malformed) => Err(StoreError::BadSignature(cid)),
    }
}

/// The most checked tree bytes one snapshot keeps: 16 MiB, set by `rebuild_at_size` at 10^4
/// (16 MiB 3.26 s, 64 MiB 3.25 s: within 2 %, so the smaller; DEF-007 T11).
const TREE_CACHE_BYTES: usize = 16 << 20;

/// Checked tree bytes by id, at most `budget` bytes in all. When an insert would go over the
/// budget the map is cleared first; a tree larger than the budget is never kept.
struct TreeCache {
    map: HashMap<ObjectId, Arc<Vec<u8>>>,
    bytes: usize,
    budget: usize,
}

impl TreeCache {
    fn new(budget: usize) -> TreeCache {
        TreeCache {
            map: HashMap::new(),
            bytes: 0,
            budget,
        }
    }

    fn get(&self, id: &ObjectId) -> Option<Arc<Vec<u8>>> {
        self.map.get(id).cloned()
    }

    fn insert(&mut self, id: ObjectId, data: Arc<Vec<u8>>) {
        let len = data.len();
        if len > self.budget {
            return;
        }
        if self.bytes + len > self.budget {
            self.map.clear();
            self.bytes = 0;
        }
        if self.map.insert(id, data).is_none() {
            self.bytes += len;
        }
    }
}

/// The registry's tree at one commit.
pub struct Snapshot {
    /// The commit it is pinned to.
    pub commit: CommitId,
    tree: ObjectId,
    repo: gix::Repository,
    integrity: Integrity,
    trees: Mutex<TreeCache>, // checked tree bytes by id, at most TREE_CACHE_BYTES
}

impl std::fmt::Debug for Snapshot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Snapshot")
            .field("commit", &self.commit)
            .finish_non_exhaustive()
    }
}

impl Snapshot {
    /// The checked bytes of the tree `id`, from this snapshot's cache or read and cached.
    fn tree_bytes(&self, id: ObjectId) -> Result<Arc<Vec<u8>>, StoreError> {
        let lock = || self.trees.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(b) = lock().get(&id) {
            return Ok(b);
        }
        let data = Arc::new(checked::find_kind(
            &self.repo,
            id,
            gix::object::Kind::Tree,
            &self.integrity,
        )?);
        lock().insert(id, Arc::clone(&data));
        Ok(data)
    }

    /// The id of the entry at `path`, if any: a walk from the root tree, one checked tree per
    /// component. A missing component, or one that is not a tree before the last, is `None`.
    pub(crate) fn entry(&self, path: &str) -> Result<Option<ObjectId>, StoreError> {
        let mut id = self.tree;
        let mut parts = path.split('/').filter(|p| !p.is_empty()).peekable();
        while let Some(name) = parts.next() {
            let bytes = self.tree_bytes(id)?;
            let tree =
                gix::objs::TreeRef::from_bytes(&bytes, gix::hash::Kind::Sha1).map_err(git)?;
            let Some(e) = tree.entries.iter().find(|e| e.filename == name.as_bytes()) else {
                return Ok(None);
            };
            if parts.peek().is_some() && !e.mode.is_tree() {
                return Ok(None);
            }
            id = e.oid.to_owned();
        }
        Ok(Some(id))
    }

    /// The tree id at `path`, if it is there.
    pub(crate) fn subtree(&self, path: &str) -> Result<Option<ObjectId>, StoreError> {
        self.entry(path)
    }

    /// Whether anything exists at `path`.
    pub fn exists(&self, path: &str) -> Result<bool, StoreError> {
        Ok(self.entry(path)?.is_some())
    }

    /// The bytes of the blob at `path`, if any.
    pub fn read(&self, path: &str) -> Result<Option<Vec<u8>>, StoreError> {
        match self.entry(path)? {
            None => Ok(None),
            Some(id) => Ok(Some(self.blob(id)?)),
        }
    }

    /// The (name, id) entries of a tree, in git's order; empty for `None`.
    pub(crate) fn list(
        &self,
        tree: Option<ObjectId>,
    ) -> Result<Vec<(String, ObjectId)>, StoreError> {
        let Some(tree) = tree else {
            return Ok(Vec::new());
        };
        let bytes = self.tree_bytes(tree)?;
        let tree = gix::objs::TreeRef::from_bytes(&bytes, gix::hash::Kind::Sha1).map_err(git)?;
        Ok(tree
            .entries
            .iter()
            .map(|e| (e.filename.to_string(), e.oid.to_owned()))
            .collect())
    }

    /// The instance origin recorded in `.sigillr/format`.
    pub fn origin(&self) -> Result<String, StoreError> {
        Ok(self.format()?.origin)
    }

    /// `.sigillr/format`, checked: a version this reader knows and its layout scheme
    /// ([`StoreError::LayoutMismatch`] otherwise).
    pub fn format(&self) -> Result<layout::FormatInfo, StoreError> {
        let bytes = self
            .read(layout::FORMAT)?
            .ok_or(sigillr_model::FormatError::MissingFormat)?;
        let text = String::from_utf8_lossy(&bytes);
        let info = layout::parse_format_file(&text)
            .ok_or_else(|| sigillr_model::FormatError::Yaml("bad .sigillr/format".into()))?;
        if info.version != layout::FORMAT_VERSION {
            return Err(sigillr_model::FormatError::UnknownVersion(info.version).into());
        }
        if info.layout != layout::LAYOUT_SCHEME {
            return Err(StoreError::LayoutMismatch {
                found: info.layout,
                expected: layout::LAYOUT_SCHEME,
            });
        }
        Ok(info)
    }

    /// The identity `id`: its record, keys and ops; `None` if it has no directory.
    pub fn identity(&self, id: &UserId) -> Result<Option<IdentityDir>, StoreError> {
        let Some(bytes) = self.read(&layout::identity_file(id))? else {
            return Ok(None);
        };
        let identity: IdentityRecord = from_yaml(&bytes)?;
        let mut keys = Vec::new();
        for (name, oid) in self.list(self.subtree(&layout::keys_dir(id))?)? {
            if name.ends_with(".yaml") {
                keys.push(from_yaml::<KeyRecord>(&self.blob(oid)?)?);
            }
        }
        let mut ops = Vec::new();
        for (name, oid) in self.list(self.subtree(&layout::ops_dir(id))?)? {
            if name.ends_with(".yaml") {
                ops.push(from_yaml::<OpRecord>(&self.blob(oid)?)?);
            }
        }
        ops.sort_by_key(|o| o.seq);
        Ok(Some(IdentityDir {
            identity,
            keys,
            ops,
        }))
    }

    /// The tombstone of the parked identity `id` (FTR-022); `None` when it has no `parked.yaml`.
    pub fn parked(&self, id: &UserId) -> Result<Option<ParkedRecord>, StoreError> {
        match self.read(&layout::parked_file(id))? {
            None => Ok(None),
            Some(bytes) => Ok(Some(from_yaml(&bytes)?)),
        }
    }

    /// The ops of `id`'s directory, by seq: all of them for an identity, the park op and what
    /// came after it for a parked one (FTR-022).
    pub fn ops_of(&self, id: &UserId) -> Result<Vec<OpRecord>, StoreError> {
        let mut ops = Vec::new();
        for (name, bytes) in self.files_under(&layout::ops_dir(id))? {
            if name.ends_with(".yaml") {
                ops.push(from_yaml::<OpRecord>(&bytes)?);
            }
        }
        ops.sort_by_key(|o| o.seq);
        Ok(ops)
    }

    /// The registry's lifecycle policy, `.sigillr/lifecycle.yaml` (FTR-022); `None` on a
    /// registry written without it.
    pub fn lifecycle(&self) -> Result<Option<LifecyclePolicy>, StoreError> {
        match self.read(layout::LIFECYCLE)? {
            None => Ok(None),
            Some(bytes) => Ok(Some(from_yaml(&bytes)?)),
        }
    }

    /// The (file name, bytes) of every file directly under `dir`, in git's order (FTR-022's
    /// unpark restages them as read).
    pub(crate) fn files_under(&self, dir: &str) -> Result<Vec<(String, Vec<u8>)>, StoreError> {
        let mut out = Vec::new();
        for (name, oid) in self.list(self.subtree(dir)?)? {
            out.push((name, self.blob(oid)?));
        }
        Ok(out)
    }

    /// The bytes of op `seq` of `id`, if any.
    pub fn op_bytes(&self, id: &UserId, seq: OpSeq) -> Result<Option<Vec<u8>>, StoreError> {
        self.read(&layout::op_file(id, seq))
    }

    pub(crate) fn blob(&self, id: ObjectId) -> Result<Vec<u8>, StoreError> {
        checked::find_kind(&self.repo, id, gix::object::Kind::Blob, &self.integrity)
    }

    /// The identity a key is bound to, if it was ever bound.
    pub fn owner_of(&self, fp: &Fingerprint) -> Result<Option<UserId>, StoreError> {
        match self.read(&layout::fingerprint_file(fp))? {
            None => Ok(None),
            Some(b) => {
                let s = String::from_utf8_lossy(&b);
                let s = s.trim();
                Ok(Some(UserId::from_registry(s).map_err(|e| bad_path(s, e))?))
            }
        }
    }

    /// The user_ids of every identity, in path order.
    pub fn user_ids(&self) -> Result<Vec<UserId>, StoreError> {
        let mut out = Vec::new();
        for (b0, first) in self.list(self.subtree(layout::IDENTITIES)?)? {
            check_bucket(&b0, &[])?;
            for (b1, second) in self.list(Some(first))? {
                check_bucket(&b1, &[&b0])?;
                for (name, _) in self.list(Some(second))? {
                    out.push(bucketed_user_id(&b0, &b1, &name)?);
                }
            }
        }
        Ok(out)
    }

    /// Every identity, in path order (deterministic).
    pub fn identities(&self) -> impl Iterator<Item = Result<IdentityDir, StoreError>> + '_ {
        let ids = self.user_ids();
        let (ids, err) = match ids {
            Ok(v) => (v, None),
            Err(e) => (Vec::new(), Some(e)),
        };
        err.into_iter().map(Err).chain(ids.into_iter().filter_map(
            move |id| match self.identity(&id) {
                Ok(Some(d)) => Some(Ok(d)),
                Ok(None) => None,
                Err(e) => Some(Err(e)),
            },
        ))
    }
}

#[cfg(test)]
mod tests {
    use gix::objs::Write as _;
    use sigillr_testkit::tamper;

    use super::*;

    /// DEF-044 T9 (R-2, peak memory): a reader and its clones open the repository afresh every
    /// `RENEW_HANDLES` handles, and at once when told packs were removed, so no object store
    /// (and none of the pack pages it read) lives for the whole process.
    #[test]
    fn reader_opens_its_repository_afresh_every_64_handles() {
        let (_dir, cfg, reg) = fresh();
        add(&reg, "alice-1").expect("alice");
        let r = Reader::open(&cfg.path, reg.reader().trusted()).expect("reader");
        let store = |repo: &gix::Repository| -> *const gix::odb::Store { repo.objects.store_ref() };
        let first = r.local();
        let clone = r.clone();
        for _ in 1..RENEW_HANDLES - 1 {
            assert_eq!(
                store(&clone.local()),
                store(&first),
                "same opening within the window"
            );
        }
        assert_ne!(
            store(&r.local()),
            store(&first),
            "a fresh opening at the 64th handle"
        );
        let second = r.local();
        r.forget_removed_packs();
        assert_ne!(
            store(&clone.local()),
            store(&second),
            "a fresh opening after a removal"
        );
        assert_eq!(r.head().expect("head"), reg.reader().head().expect("head"));
    }

    /// DEF-044 T9 (R-2, peak memory): a snapshot made with a small tree cache keeps its cache
    /// within that bound and still reads every record.
    #[test]
    fn snapshot_with_tree_cache_keeps_its_cache_within_the_bound() {
        let (_dir, _cfg, reg) = fresh();
        let mut head = None;
        for i in 1..=20 {
            head = Some(add(&reg, &format!("user-{i}")).expect("add").commit);
        }
        let snap = reg
            .reader()
            .snapshot_with_tree_cache(head.expect("head"), 1 << 10)
            .expect("snapshot");
        for i in 1..=20 {
            let id = UserId::from_registry(&format!("user-{i}")).expect("id");
            assert!(snap.identity(&id).expect("read").is_some());
            let cached = snap.trees.lock().expect("cache").bytes;
            assert!(cached <= 1 << 10, "{cached} bytes cached");
        }
    }

    /// FTR-025 R-4: from the slots, the young-pack bound, the rounds of one pass and the default
    /// merge cap, the packs of a registry of a million identities (about 18 million objects)
    /// fit the object store's index slots, and a merged pack's index fits the sync copy's
    /// 64 MiB index limit.
    #[test]
    fn index_slots_cover_a_million_identities() {
        let gix::odb::store::init::Slots::Given(slots) = OBJECT_STORE_SLOTS else {
            panic!("the slots are given");
        };
        let cap = crate::PackPolicy::default().merge_max_objects;
        let objects: u64 = 18_000_000;
        let old = objects.div_ceil(cap);
        let transient = (crate::pack::MAX_YOUNG_PACKS + crate::pack::MAX_ROUNDS) as u64;
        let worst = old + transient;
        assert!(
            worst <= u64::from(slots),
            "{worst} packs at 10^6 identities, {slots} slots"
        );
        assert_eq!(worst, 84);
        let identities = (u64::from(slots) - transient) * cap / 18;
        assert!(identities >= 5_000_000, "{identities}");
        // 28 bytes per object plus the 1 KiB fan-out, against the 64 MiB index limit
        assert!(cap * 28 + 1024 < 64 << 20);
    }
    use crate::registry::tests::{add, fresh};

    #[test]
    fn head_refuses_ref_moved_back() {
        let (_dir, cfg, reg) = fresh();
        let c1 = add(&reg, "alice-1").expect("alice").commit;
        let c2 = add(&reg, "bob-2").expect("bob").commit;
        assert_eq!(reg.reader().floor(), Some(c2));
        tamper::rewind_main(&cfg.path, c1);
        match reg.reader().head() {
            Err(StoreError::RolledBack { recorded, head }) => {
                assert_eq!((recorded, head), (c2, c1))
            }
            other => panic!("expected RolledBack, got {other:?}"),
        }
        let fault = Fault::RolledBack {
            recorded: c2,
            head: c1,
        };
        assert_eq!(reg.reader().integrity().not_verified(), Some(fault.clone()));
        // the floor is not moved, and from now on nothing is read
        assert_eq!(reg.reader().floor(), Some(c2));
        tamper::rewind_main(&cfg.path, c2);
        match reg.reader().clone().head() {
            Err(StoreError::NotVerified { fault: f }) => assert_eq!(f, fault),
            other => panic!("expected NotVerified, got {other:?}"),
        }
    }

    #[test]
    fn head_advances_floor_on_descendant() {
        let (_dir, cfg, reg) = fresh();
        let c1 = add(&reg, "alice-1").expect("alice").commit;
        let r = Reader::open(&cfg.path, reg.reader().trusted()).expect("reader");
        r.check_descends(&[c1], c1).expect("at c1");
        assert_eq!(r.floor(), Some(c1));
        let c2 = add(&reg, "bob-2").expect("bob").commit;
        let c3 = add(&reg, "carol-3").expect("carol").commit;
        // another reader's floor moves by the walk; the writer's own by its write
        assert_eq!(r.head().expect("head"), c3);
        assert_eq!(r.floor(), Some(c3));
        assert_eq!(reg.reader().floor(), Some(c3));
        assert_ne!(c2, c3);
        assert_eq!(r.integrity().not_verified(), None);
    }

    #[test]
    fn head_without_floor_checks_nothing() {
        let (_dir, cfg, reg) = fresh();
        let c1 = add(&reg, "alice-1").expect("alice").commit;
        let _c2 = add(&reg, "bob-2").expect("bob").commit;
        let bare = Reader::open(&cfg.path, reg.reader().trusted()).expect("reader");
        assert_eq!(bare.floor(), None);
        tamper::rewind_main(&cfg.path, c1);
        assert_eq!(bare.head().expect("unchecked"), c1);
        assert_eq!(bare.floor(), None);
        assert_eq!(bare.integrity().not_verified(), None);
    }

    #[test]
    fn check_descends_names_first_failing_floor() {
        let (_dir, cfg, reg) = fresh();
        let root = reg.head();
        let c1 = add(&reg, "alice-1").expect("alice").commit;
        let c2 = add(&reg, "bob-2").expect("bob").commit;
        let c3 = add(&reg, "carol-3").expect("carol").commit;
        let r = Reader::open(&cfg.path, reg.reader().trusted()).expect("reader");
        // every floor an ancestor: the floor becomes the head
        assert_eq!(r.check_descends(&[root, c1], c2).expect("descends"), 2);
        assert_eq!(r.floor(), Some(c2));
        // the first floor the head does not descend from is the one named
        let r = Reader::open(&cfg.path, reg.reader().trusted()).expect("reader");
        match r.check_descends(&[c1, c3, root], c2) {
            Err(StoreError::RolledBack { recorded, head }) => {
                assert_eq!((recorded, head), (c3, c2))
            }
            other => panic!("expected RolledBack, got {other:?}"),
        }
        assert_eq!(r.floor(), None);
        assert_eq!(
            r.integrity().not_verified(),
            Some(Fault::RolledBack {
                recorded: c3,
                head: c2
            })
        );
        // no floor at all: the whole chain is verified
        let r = Reader::open(&cfg.path, reg.reader().trusted()).expect("reader");
        assert_eq!(r.check_descends(&[], c3).expect("whole chain"), 4);
    }

    #[test]
    fn snapshot_lookup_refuses_substituted_tree() {
        let (_dir, cfg, reg) = fresh();
        let head = reg.head();
        let dot = tamper::blob_at(&cfg.path, head, ".sigillr");
        // another valid tree, written into the registry, put in place of `.sigillr`
        let repo = gix::open_opts(&cfg.path, gix::open::Options::isolated()).expect("open");
        let blob = repo
            .objects
            .write_buf(gix::object::Kind::Blob, b"x\n")
            .expect("blob");
        let other = repo
            .write_object(gix::objs::Tree {
                entries: vec![gix::objs::tree::Entry {
                    mode: gix::objs::tree::EntryKind::Blob.into(),
                    filename: "format".into(),
                    oid: blob,
                }],
            })
            .expect("tree")
            .detach();
        tamper::substitute(&cfg.path, &dot, &other);
        let reader = Reader::open(&cfg.path, reg.reader().trusted()).expect("reader");
        let snap = reader.snapshot(head).expect("snapshot");
        match snap.format() {
            Err(StoreError::ObjectMismatch { id }) => assert_eq!(id, dot.to_string()),
            other => panic!("expected ObjectMismatch, got {other:?}"),
        }
        assert_eq!(
            reader.integrity().not_verified(),
            Some(crate::Fault::ObjectMismatch(dot))
        );
        // the reader's clones and new snapshots read nothing more
        let clone = reader.clone();
        match clone.snapshot(head) {
            Err(StoreError::NotVerified { fault }) => {
                assert_eq!(fault, crate::Fault::ObjectMismatch(dot))
            }
            other => panic!("expected NotVerified, got {other:?}"),
        }
        // and the writer's own reader, separate, is still verified
        assert_eq!(reg.reader().integrity().not_verified(), None);
    }

    /// FTR-024 R-2. Each commit `verify_chain` verifies counts on the reader's progress, a clone
    /// counts on the same one, and a reader without progress counts nothing.
    #[test]
    fn verify_chain_counts_commits() {
        let (_dir, cfg, reg) = fresh();
        add(&reg, "alice-1").expect("alice");
        add(&reg, "bob-2").expect("bob");
        let head = add(&reg, "carol-3").expect("carol").commit;
        let progress = Progress::new();
        let counted = Reader::open(&cfg.path, reg.reader().trusted())
            .expect("reader")
            .with_progress(progress.clone());
        let n = counted.verify_chain(None, head).expect("chain");
        assert!(n >= 3);
        assert_eq!(progress.snapshot().done, n);
        counted.clone().verify_chain(None, head).expect("chain");
        assert_eq!(progress.snapshot().done, 2 * n);
        let before = progress.snapshot().done;
        reg.reader().verify_chain(None, head).expect("chain");
        assert_eq!(progress.snapshot().done, before);
    }

    #[test]
    fn tree_cache_clears_over_budget() {
        let id = |b: u8| ObjectId::from_bytes_or_panic(&[b; 20]);
        let mut c = TreeCache::new(10);
        c.insert(id(1), Arc::new(vec![0; 4]));
        c.insert(id(2), Arc::new(vec![0; 4]));
        assert!(c.get(&id(1)).is_some() && c.get(&id(2)).is_some());
        assert_eq!(c.bytes, 8);
        // over the budget: cleared first, then kept
        c.insert(id(3), Arc::new(vec![0; 4]));
        assert!(c.get(&id(1)).is_none() && c.get(&id(2)).is_none());
        assert!(c.get(&id(3)).is_some());
        assert_eq!(c.bytes, 4);
        // larger than the whole budget: returned by the caller, never kept
        c.insert(id(4), Arc::new(vec![0; 11]));
        assert!(c.get(&id(4)).is_none());
        assert!(c.get(&id(3)).is_some());
        // the same id twice counts once
        c.insert(id(3), Arc::new(vec![0; 4]));
        assert_eq!(c.bytes, 4);
    }
}
