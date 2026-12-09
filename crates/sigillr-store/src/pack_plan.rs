//! The delta planner (FTR-025): the entries of one new pack, with git offset deltas.
//!
//! Given the ids of one new pack (a batch of loose objects, or the objects of the packs a merge
//! joins), pass 1 reads each through the checked read and keeps only its kind, and for each commit
//! its tree, first parent and committer time. Pass 2 walks the pack's commits from the head side
//! back, diffs each commit's tree against its first parent's, and emits every object of the
//! commit's side at that point: against the object that replaced it at the same path in a commit
//! already processed, or failing that against the last-written object of the same kind and layout
//! class ([`layout::path_class`]), when the delta is less than half the object and the chain stays
//! within `max_depth`; otherwise in full. A base is always written before its deltas, so every
//! `DeltaRef` names an earlier entry. Objects no commit reached are written in full, last.
//!
//! Every object is read through [`checked::find_unrecorded`]; every delta is rebuilt with
//! [`delta::apply`] and compared with its object before it is written.

use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::rc::Rc;

use gix::ObjectId;
use gix::object::Kind;
use gix_pack::data::output;

use crate::checked::{self, Integrity};
use crate::delta;
use crate::error::{StoreError, git};
use crate::layout;

/// Reads a merge makes through one repository handle before it opens a fresh one.
const REOPEN_READS: u32 = 128;

/// What the planner reads through (DEF-044 T9).
pub(crate) enum Source<'a> {
    /// The registry's own handle: a batch of loose objects.
    Shared(&'a gix::Repository),
    /// A handle of the planner's own on the repository at `path`, opened again every
    /// [`REOPEN_READS`] reads, and closed with the plan: a merge. gix maps each source pack
    /// whole, and every page a read touches stays resident until the mapping goes, so a merge
    /// of six packs of 25 000 objects kept all of them (about 135 MiB) resident to its end.
    Own {
        path: PathBuf,
        repo: Box<RefCell<gix::Repository>>,
        reads: Cell<u32>,
        every: u32,
    },
}

impl<'a> From<&'a gix::Repository> for Source<'a> {
    fn from(repo: &'a gix::Repository) -> Self {
        Source::Shared(repo)
    }
}

fn open_own(path: &Path) -> Result<gix::Repository, StoreError> {
    crate::reader::open_for_reads(path)
}

impl Source<'_> {
    /// A handle of its own on the repository at `path`.
    pub(crate) fn own(path: &Path) -> Result<Self, StoreError> {
        Self::own_every(path, REOPEN_READS)
    }

    /// [`Source::own`], opened again every `every` reads.
    pub(crate) fn own_every(path: &Path, every: u32) -> Result<Self, StoreError> {
        Ok(Source::Own {
            path: path.to_path_buf(),
            repo: Box::new(RefCell::new(open_own(path)?)),
            reads: Cell::new(0),
            every: every.max(1),
        })
    }

    /// [`checked::find_unrecorded`] through this source.
    pub(crate) fn find(
        &self,
        id: ObjectId,
        integrity: &Integrity,
    ) -> Result<checked::CheckedObject, StoreError> {
        match self {
            Source::Shared(repo) => checked::find_unrecorded(repo, id, integrity),
            Source::Own {
                path,
                repo,
                reads,
                every,
            } => {
                if reads.get() >= *every {
                    // the old handle, and with it every pack it mapped, goes first
                    let fresh = open_own(path)?;
                    *repo.borrow_mut() = fresh;
                    reads.set(0);
                }
                reads.set(reads.get() + 1);
                checked::find_unrecorded(&repo.borrow(), id, integrity)
            }
        }
    }
}

/// Entries handed to the pack writer at a time (a chunk may exceed it by one commit's objects).
pub(crate) const CHUNK_ENTRIES: usize = 1_000;
/// Tree bytes the diff keeps.
const TREE_CACHE_BYTES: usize = 16 << 20;
/// Base bytes the emission keeps.
const BASE_CACHE_BYTES: usize = 32 << 20;
/// Objects smaller than this are always written in full.
const MIN_DELTA_OBJECT: usize = 64;
/// The bit of a kind byte that marks the object written.
const EMITTED: u8 = 0x80;

/// How deltas are written; `corrupt` is a test seam, `Corrupt::No` outside tests.
#[derive(Clone, Copy, Debug)]
pub(crate) struct PlanOptions {
    pub deltas: bool,
    pub max_depth: u8,
    pub corrupt: Corrupt,
}

/// A fault the planner injects into each delta after its own check (a test seam: only unit
/// tests set the faults).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) enum Corrupt {
    No,
    FlipLastByte,
    Truncate,
}

/// The objects a plan wrote, by how each was stored.
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub(crate) struct PlanCounts {
    pub deltas: u64,
    pub full: u64,
}

/// A commit of the pack: what pass 2 walks.
struct CommitInfo {
    tree: ObjectId,
    parent: Option<ObjectId>,
    time: i64,
}

/// The entries of one new pack over `ids`, in pack order.
pub(crate) struct Plan<'a> {
    src: Source<'a>,
    integrity: &'a Integrity,
    opts: PlanOptions,
    /// The chosen ids, sorted.
    ids: Vec<ObjectId>,
    /// Each chosen id's kind ([`kind_code`]), with [`EMITTED`] once written.
    kinds: Vec<u8>,
    commits: HashMap<ObjectId, CommitInfo>,
    skipped: u64,
    counts: Rc<Cell<PlanCounts>>,
}

fn kind_code(k: Kind) -> u8 {
    match k {
        Kind::Tree => 0,
        Kind::Blob => 1,
        Kind::Commit => 2,
        Kind::Tag => 3,
    }
}

fn code_kind(c: u8) -> Kind {
    match c & !EMITTED {
        0 => Kind::Tree,
        1 => Kind::Blob,
        2 => Kind::Commit,
        _ => Kind::Tag,
    }
}

impl<'a> Plan<'a> {
    /// Pass 1: reads every id through the checked read without recording a fault; an id that
    /// does not read or hash is left out and counted in `skipped`; `NotVerified` is an error.
    pub(crate) fn new(
        src: impl Into<Source<'a>>,
        integrity: &'a Integrity,
        ids: &[ObjectId],
        opts: PlanOptions,
    ) -> Result<Plan<'a>, StoreError> {
        let src = src.into();
        let mut sorted = ids.to_vec();
        sorted.sort_unstable();
        sorted.dedup();
        let mut chosen = Vec::with_capacity(sorted.len());
        let mut kinds = Vec::with_capacity(sorted.len());
        let mut commits = HashMap::new();
        let mut skipped = 0;
        for id in sorted {
            match src.find(id, integrity) {
                Ok(obj) => {
                    if obj.kind == Kind::Commit {
                        match gix::objs::CommitRef::from_bytes(&obj.data, gix::hash::Kind::Sha1) {
                            Ok(c) => {
                                commits.insert(
                                    id,
                                    CommitInfo {
                                        tree: c.tree(),
                                        parent: c.parents().next(),
                                        time: c.time().map_or(0, |t| t.seconds),
                                    },
                                );
                            }
                            Err(e) => {
                                tracing::warn!(id = %id, error = %e, "registry packing met a commit it cannot parse; written in full");
                            }
                        }
                    }
                    chosen.push(id);
                    kinds.push(kind_code(obj.kind));
                }
                Err(StoreError::NotVerified { fault }) => {
                    return Err(StoreError::NotVerified { fault });
                }
                Err(e) => {
                    tracing::warn!(id = %id, error = %e, "registry packing left out an object that does not read");
                    skipped += 1;
                }
            }
        }
        Ok(Plan {
            src,
            integrity,
            opts,
            ids: chosen,
            kinds,
            commits,
            skipped,
            counts: Rc::new(Cell::new(PlanCounts::default())),
        })
    }

    /// The ids the pack will hold (owned, so `install` may sort it).
    pub(crate) fn chosen(&self) -> Vec<ObjectId> {
        self.ids.clone()
    }

    pub(crate) fn skipped(&self) -> u64 {
        self.skipped
    }

    /// A handle to the counts, taken before `chunks`; filled as the stream runs.
    pub(crate) fn counts(&self) -> Rc<Cell<PlanCounts>> {
        Rc::clone(&self.counts)
    }

    /// Pass 2: the entries, `CHUNK_ENTRIES` at a time; consumes the plan. A read error ends the
    /// stream with one `Err`.
    pub(crate) fn chunks(
        self,
    ) -> impl Iterator<Item = Result<Vec<output::Entry>, StoreError>> + 'a {
        self.emitter()
    }

    fn emitter(self) -> Emitter<'a> {
        let order = commit_order(&self.commits);
        Emitter {
            src: self.src,
            integrity: self.integrity,
            opts: self.opts,
            ids: self.ids,
            kinds: self.kinds,
            commits: self.commits,
            order,
            next_commit: 0,
            next_rest: 0,
            succ: HashMap::new(),
            last: HashMap::new(),
            written: HashMap::new(),
            position: 0,
            trees: TreeLru::new(TREE_CACHE_BYTES),
            bases: TreeLru::new(BASE_CACHE_BYTES),
            counts: self.counts,
            buf: Vec::new(),
            check_warned: false,
            done: false,
            bound_exceeded: false,
        }
    }
}

/// The pack's commits in emission order: first-parent chains from their child-most commit back
/// to their root-most, chains in decreasing committer time of their child-most commit, ties by id.
fn commit_order(commits: &HashMap<ObjectId, CommitInfo>) -> Vec<ObjectId> {
    let parents: HashSet<ObjectId> = commits
        .values()
        .filter_map(|c| c.parent)
        .filter(|p| commits.contains_key(p))
        .collect();
    let mut heads: Vec<(i64, ObjectId)> = commits
        .iter()
        .filter(|(id, _)| !parents.contains(*id))
        .map(|(id, c)| (c.time, *id))
        .collect();
    heads.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(&b.1)));
    let mut seen = HashSet::with_capacity(commits.len());
    let mut order = Vec::with_capacity(commits.len());
    let mut walk = |start: ObjectId, seen: &mut HashSet<ObjectId>| {
        let mut cur = Some(start);
        while let Some(c) = cur {
            let Some(info) = commits.get(&c) else { break };
            if !seen.insert(c) {
                break;
            }
            order.push(c);
            cur = info.parent;
        }
    };
    for (_, h) in heads {
        walk(h, &mut seen);
    }
    // a first-parent cycle cannot occur in git; any commit not reached is walked in id order
    let mut rest: Vec<ObjectId> = commits
        .keys()
        .filter(|id| !seen.contains(*id))
        .copied()
        .collect();
    rest.sort_unstable();
    for r in rest {
        walk(r, &mut seen);
    }
    order
}

/// One entry of a tree as the diff reads it: name, id, and whether it is a tree.
type TreeEntry = (String, ObjectId, bool);

/// An object still able to serve as a base.
#[derive(Clone, Copy, Debug)]
struct Written {
    position: u32,
    depth: u8,
    /// Pending `succ` entries naming it, plus one while it is a `last[class]`.
    uses: u32,
}

/// Pass 2's state: bounded by the pending `succ` entries and the classes, not by the pack.
struct Emitter<'a> {
    src: Source<'a>,
    integrity: &'a Integrity,
    opts: PlanOptions,
    ids: Vec<ObjectId>,
    kinds: Vec<u8>,
    commits: HashMap<ObjectId, CommitInfo>,
    order: Vec<ObjectId>,
    next_commit: usize,
    next_rest: usize,
    /// For an unwritten object: the object that replaced it at the same path.
    succ: HashMap<ObjectId, ObjectId>,
    /// For each (kind, path class): the last object written.
    last: HashMap<(u8, String), ObjectId>,
    written: HashMap<ObjectId, Written>,
    position: u32,
    trees: TreeLru,
    bases: TreeLru,
    counts: Rc<Cell<PlanCounts>>,
    buf: Vec<output::Entry>,
    check_warned: bool,
    done: bool,
    /// Set if `written` ever held more entries than the pending `succ` entries plus the classes.
    bound_exceeded: bool,
}

impl Iterator for Emitter<'_> {
    type Item = Result<Vec<output::Entry>, StoreError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done {
            return None;
        }
        match self.fill() {
            Ok(()) if self.buf.is_empty() => {
                self.done = true;
                None
            }
            Ok(()) => Some(Ok(std::mem::take(&mut self.buf))),
            Err(e) => {
                self.done = true;
                self.buf.clear();
                Some(Err(e))
            }
        }
    }
}

impl Emitter<'_> {
    fn fill(&mut self) -> Result<(), StoreError> {
        while self.buf.len() < CHUNK_ENTRIES {
            if self.next_commit < self.order.len() {
                let c = self.order[self.next_commit];
                self.next_commit += 1;
                self.walk_commit(c)?;
            } else if self.next_rest < self.ids.len() {
                let i = self.next_rest;
                self.next_rest += 1;
                if self.kinds[i] & EMITTED == 0 {
                    self.emit(i, None)?;
                }
            } else {
                break;
            }
        }
        Ok(())
    }

    fn index_of(&self, id: &ObjectId) -> Option<usize> {
        self.ids.binary_search(id).ok()
    }

    fn unwritten(&self, id: &ObjectId) -> Option<usize> {
        self.index_of(id).filter(|i| self.kinds[*i] & EMITTED == 0)
    }

    /// The commit, then every changed object of its tree against its first parent's, then the
    /// `succ` pairs the diff found.
    fn walk_commit(&mut self, c: ObjectId) -> Result<(), StoreError> {
        if let Some(i) = self.unwritten(&c) {
            self.emit(i, None)?;
        }
        let Some(info) = self.commits.get(&c) else {
            return Ok(());
        };
        let (tree, parent) = (info.tree, info.parent);
        let old_tree = match parent {
            Some(p) => self.tree_of_commit(p)?,
            None => None,
        };
        let mut pairs = Vec::new();
        self.diff(
            String::new(),
            tree,
            true,
            old_tree.map(|t| (t, true)),
            &mut pairs,
        )?;
        for (new, old) in pairs {
            if self.unwritten(&old).is_some() && self.written.contains_key(&new) {
                self.retain(new);
                if let Some(prev) = self.succ.insert(old, new) {
                    self.release(prev);
                }
            }
        }
        Ok(())
    }

    /// The tree of commit `p`: from pass 1 when `p` is in the pack, else read; `None` when it
    /// does not read (the diff is then against nothing).
    fn tree_of_commit(&mut self, p: ObjectId) -> Result<Option<ObjectId>, StoreError> {
        if let Some(info) = self.commits.get(&p) {
            return Ok(Some(info.tree));
        }
        match self.src.find(p, self.integrity) {
            Ok(obj) if obj.kind == Kind::Commit => Ok(gix::objs::CommitRef::from_bytes(
                &obj.data,
                gix::hash::Kind::Sha1,
            )
            .ok()
            .map(|c| c.tree())),
            Ok(_) => Ok(None),
            Err(StoreError::NotVerified { fault }) => Err(StoreError::NotVerified { fault }),
            Err(_) => Ok(None),
        }
    }

    /// Diffs `new` at `path` against `old`, descending only into entries whose ids differ:
    /// emits each unwritten object of the new side (parent trees before children) and records
    /// each (new, old) pair.
    fn diff(
        &mut self,
        path: String,
        new: ObjectId,
        new_is_tree: bool,
        old: Option<(ObjectId, bool)>,
        pairs: &mut Vec<(ObjectId, ObjectId)>,
    ) -> Result<(), StoreError> {
        if old.map(|o| o.0) == Some(new) {
            return Ok(());
        }
        if let Some(i) = self.unwritten(&new) {
            self.emit(i, Some(&path))?;
        }
        if let Some((o, _)) = old {
            pairs.push((new, o));
        }
        if !new_is_tree {
            return Ok(());
        }
        let Some(new_entries) = self.tree_entries(new)? else {
            return Ok(());
        };
        let old_entries: HashMap<String, (ObjectId, bool)> = match old {
            Some((o, true)) => self
                .tree_entries(o)?
                .unwrap_or_default()
                .into_iter()
                .map(|(name, id, is_tree)| (name, (id, is_tree)))
                .collect(),
            _ => HashMap::new(),
        };
        for (name, id, is_tree) in new_entries {
            let child = if path.is_empty() {
                name.clone()
            } else {
                format!("{path}/{name}")
            };
            self.diff(child, id, is_tree, old_entries.get(&name).copied(), pairs)?;
        }
        Ok(())
    }

    /// The entries of tree `id` (name, id, is a tree), gitlinks left out; `None` when it does
    /// not read or parse.
    fn tree_entries(&mut self, id: ObjectId) -> Result<Option<Vec<TreeEntry>>, StoreError> {
        let data = match self.trees.get(&id).or_else(|| self.bases.get(&id)) {
            Some(d) => d,
            None => match self.src.find(id, self.integrity) {
                Ok(obj) if obj.kind == Kind::Tree => {
                    let d: Rc<[u8]> = Rc::from(obj.data);
                    self.trees.insert(id, Rc::clone(&d));
                    d
                }
                Ok(_) => return Ok(None),
                Err(StoreError::NotVerified { fault }) => {
                    return Err(StoreError::NotVerified { fault });
                }
                Err(_) => return Ok(None),
            },
        };
        let Ok(tree) = gix::objs::TreeRef::from_bytes(&data, gix::hash::Kind::Sha1) else {
            return Ok(None);
        };
        Ok(Some(
            tree.entries
                .iter()
                .filter(|e| !e.mode.is_commit())
                .map(|e| {
                    (
                        String::from_utf8_lossy(e.filename).into_owned(),
                        e.oid.to_owned(),
                        e.mode.is_tree(),
                    )
                })
                .collect(),
        ))
    }

    /// The bytes of `id`, from a cache or read again; a read error ends the stream.
    fn data_of(&mut self, id: ObjectId, cache_as_base: bool) -> Result<Rc<[u8]>, StoreError> {
        if let Some(d) = self.trees.get(&id).or_else(|| self.bases.get(&id)) {
            return Ok(d);
        }
        let obj = self.src.find(id, self.integrity)?;
        let d: Rc<[u8]> = Rc::from(obj.data);
        if cache_as_base {
            self.bases.insert(id, Rc::clone(&d));
        }
        Ok(d)
    }

    /// Writes chosen object `i`, reached at `path` (none for commits and unreached objects).
    fn emit(&mut self, i: usize, path: Option<&str>) -> Result<(), StoreError> {
        let id = self.ids[i];
        let kind = code_kind(self.kinds[i]);
        let data = self.data_of(id, false)?;
        let key = path
            .filter(|_| matches!(kind, Kind::Tree | Kind::Blob))
            .map(|p| (kind_code(kind), layout::path_class(p)));
        let succ_base = self.succ.remove(&id);
        let mut delta_of: Option<(Written, Vec<u8>)> = None;
        if self.opts.deltas
            && data.len() >= MIN_DELTA_OBJECT
            && let Some(key) = &key
        {
            let candidates = [succ_base, self.last.get(key).copied()];
            for cand in candidates.into_iter().flatten() {
                if let Some(found) = self.try_delta(id, kind, &data, cand)? {
                    delta_of = Some(found);
                    break;
                }
            }
        }
        let position = self.position;
        let entry = match &delta_of {
            Some((base, d)) => output::Entry {
                id,
                kind: output::entry::Kind::DeltaRef {
                    object_index: base.position as usize,
                },
                decompressed_size: d.len(),
                compressed_data: deflate(d)?,
            },
            None => output::Entry::from_data(
                &output::Count::from_data(id, None),
                &gix::objs::Data::new(&data, kind, gix::hash::Kind::Sha1),
                gix::zlib::Compression::DEFAULT,
            )
            .map_err(git)?,
        };
        self.buf.push(entry);
        self.kinds[i] |= EMITTED;
        self.position += 1;
        let mut counts = self.counts.get();
        if delta_of.is_some() {
            counts.deltas += 1;
        } else {
            counts.full += 1;
        }
        self.counts.set(counts);
        if let Some(b) = succ_base {
            self.release(b);
        }
        if let Some(key) = key {
            let depth = delta_of.as_ref().map_or(0, |(b, _)| b.depth + 1);
            self.written.insert(
                id,
                Written {
                    position,
                    depth,
                    uses: 0,
                },
            );
            self.retain(id);
            self.bases.insert(id, data);
            if let Some(prev) = self.last.insert(key, id) {
                self.release(prev);
            }
        }
        if self.written.len() > self.succ.len() + self.last.len() {
            self.bound_exceeded = true;
        }
        Ok(())
    }

    /// A delta of `data` against `cand`, if `cand` is written, of the same kind, below the
    /// depth limit, and the delta is less than half of `data` and rebuilds it exactly.
    fn try_delta(
        &mut self,
        id: ObjectId,
        kind: Kind,
        data: &[u8],
        cand: ObjectId,
    ) -> Result<Option<(Written, Vec<u8>)>, StoreError> {
        if cand == id {
            return Ok(None);
        }
        let Some(base) = self.written.get(&cand).copied() else {
            return Ok(None);
        };
        if base.depth >= self.opts.max_depth {
            return Ok(None);
        }
        match self.index_of(&cand) {
            Some(ci) if code_kind(self.kinds[ci]) == kind => {}
            _ => return Ok(None),
        }
        let base_data = self.data_of(cand, true)?;
        let Some(mut d) = delta::encode(&base_data, data, data.len() / 2) else {
            return Ok(None);
        };
        if !matches!(delta::apply(&base_data, &d), Ok(ref out) if out[..] == *data) {
            if !self.check_warned {
                self.check_warned = true;
                tracing::warn!(id = %id, base = %cand, "registry delta check failed");
            }
            return Ok(None);
        }
        match self.opts.corrupt {
            Corrupt::No => {}
            Corrupt::FlipLastByte => {
                if let Some(b) = d.last_mut() {
                    *b ^= 0xff;
                }
            }
            Corrupt::Truncate => {
                d.pop();
            }
        }
        Ok(Some((base, d)))
    }

    fn retain(&mut self, id: ObjectId) {
        if let Some(w) = self.written.get_mut(&id) {
            w.uses += 1;
        }
    }

    fn release(&mut self, id: ObjectId) {
        if let Some(w) = self.written.get_mut(&id) {
            w.uses = w.uses.saturating_sub(1);
            if w.uses == 0 {
                self.written.remove(&id);
                self.bases.remove(&id);
            }
        }
    }
}

/// `data` deflated as the pack writer deflates full entries.
fn deflate(data: &[u8]) -> Result<Vec<u8>, StoreError> {
    let mut w = gix::zlib::stream::deflate::Write::new(Vec::new(), gix::zlib::Compression::DEFAULT);
    w.write_all(data)?;
    w.flush()?;
    Ok(w.into_inner())
}

/// A byte-capped least-recently-used cache of object bytes by id: the diff's trees (16 MiB) and
/// the emission's bases (32 MiB).
pub(crate) struct TreeLru {
    cap: usize,
    bytes: usize,
    tick: u64,
    map: HashMap<ObjectId, (Rc<[u8]>, u64)>,
    order: BTreeMap<u64, ObjectId>,
}

impl TreeLru {
    pub(crate) fn new(cap: usize) -> TreeLru {
        TreeLru {
            cap,
            bytes: 0,
            tick: 0,
            map: HashMap::new(),
            order: BTreeMap::new(),
        }
    }

    pub(crate) fn get(&mut self, id: &ObjectId) -> Option<Rc<[u8]>> {
        let (data, t) = self.map.get_mut(id)?;
        self.order.remove(t);
        self.tick += 1;
        *t = self.tick;
        self.order.insert(self.tick, *id);
        Some(Rc::clone(data))
    }

    /// Inserts `data`, evicting the least recently used until the cache is within its cap; an
    /// object larger than the cap is not kept.
    pub(crate) fn insert(&mut self, id: ObjectId, data: Rc<[u8]>) {
        self.remove(&id);
        if data.len() > self.cap {
            return;
        }
        self.tick += 1;
        self.bytes += data.len();
        self.map.insert(id, (data, self.tick));
        self.order.insert(self.tick, id);
        while self.bytes > self.cap {
            let Some((_, old)) = self.order.pop_first() else {
                break;
            };
            if let Some((d, _)) = self.map.remove(&old) {
                self.bytes -= d.len();
            }
        }
    }

    pub(crate) fn remove(&mut self, id: &ObjectId) {
        if let Some((d, t)) = self.map.remove(id) {
            self.order.remove(&t);
            self.bytes -= d.len();
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::BufReader;
    use std::sync::atomic::AtomicBool;

    use gix::objs::tree::EntryKind;
    use sigillr_model::{Fingerprint, OpSeq, UserId};

    use super::*;

    const DEPTH: u8 = 50;

    fn opts(max_depth: u8) -> PlanOptions {
        PlanOptions {
            deltas: true,
            max_depth,
            corrupt: Corrupt::No,
        }
    }

    /// A directory of the synthetic history, with its written tree id while unchanged.
    #[derive(Default)]
    struct Dir {
        entries: BTreeMap<String, Node>,
        id: Option<ObjectId>,
    }

    enum Node {
        Blob(ObjectId),
        Dir(Dir),
    }

    impl Dir {
        fn put(&mut self, path: &str, blob: ObjectId) {
            self.id = None;
            match path.split_once('/') {
                None => {
                    self.entries.insert(path.to_owned(), Node::Blob(blob));
                }
                Some((head, rest)) => {
                    let n = self
                        .entries
                        .entry(head.to_owned())
                        .or_insert_with(|| Node::Dir(Dir::default()));
                    if let Node::Blob(_) = n {
                        *n = Node::Dir(Dir::default());
                    }
                    if let Node::Dir(d) = n {
                        d.put(rest, blob);
                    }
                }
            }
        }

        fn write(&mut self, repo: &gix::Repository, out: &mut Vec<ObjectId>) -> ObjectId {
            if let Some(id) = self.id {
                return id;
            }
            let mut entries = Vec::new();
            for (name, node) in &mut self.entries {
                let (mode, oid) = match node {
                    Node::Blob(b) => (EntryKind::Blob.into(), *b),
                    Node::Dir(d) => (EntryKind::Tree.into(), d.write(repo, out)),
                };
                entries.push(gix::objs::tree::Entry {
                    mode,
                    filename: name.as_str().into(),
                    oid,
                });
            }
            entries.sort();
            let id = repo
                .write_object(&gix::objs::Tree { entries })
                .expect("tree")
                .detach();
            out.push(id);
            self.id = Some(id);
            id
        }
    }

    /// A synthetic first-parent history in a fresh bare repository, every object loose.
    struct History {
        _dir: tempfile::TempDir,
        repo: gix::Repository,
        root: Dir,
        head: Option<ObjectId>,
        ids: Vec<ObjectId>,
        time: i64,
    }

    impl History {
        fn new() -> History {
            let dir = tempfile::tempdir().expect("tempdir");
            let repo = gix::init_bare(dir.path().join("r.git")).expect("init");
            History {
                _dir: dir,
                repo,
                root: Dir::default(),
                head: None,
                ids: Vec::new(),
                time: 1_800_000_000,
            }
        }

        /// [`History::new`] with its new objects kept in memory (DEF-051): the planner reads
        /// them through the same handle. For tests that never touch the objects on disk; 80,000
        /// loose files cost minutes to write and read on Windows.
        fn in_memory() -> History {
            let mut h = History::new();
            h.repo = h.repo.with_object_memory();
            h
        }

        /// One commit writing `files`; returns the blob ids in order.
        fn step(&mut self, files: &[(String, Vec<u8>)]) -> Vec<ObjectId> {
            let mut blobs = Vec::new();
            for (path, data) in files {
                let b = self.repo.write_blob(data).expect("blob").detach();
                self.ids.push(b);
                blobs.push(b);
                self.root.put(path, b);
            }
            let tree = self.root.write(&self.repo, &mut self.ids);
            self.time += 1;
            let sig = gix::actor::Signature {
                name: "t".into(),
                email: "t@x.test".into(),
                time: gix::date::Time::new(self.time, 0),
            };
            let c = self
                .repo
                .write_object(&gix::objs::Commit {
                    tree,
                    parents: self.head.into_iter().collect(),
                    author: sig.clone(),
                    committer: sig,
                    encoding: None,
                    message: "registry commit\n".into(),
                    extra_headers: Vec::new(),
                })
                .expect("commit")
                .detach();
            self.ids.push(c);
            self.head = Some(c);
            blobs
        }
    }

    fn yaml(name: &str, v: usize) -> Vec<u8> {
        format!(
            "user_id: {name}\nkind: person\nstatus: active\nproofing: self-asserted\nversion: {v:04}\nnote: {}\n",
            "registered through the service; ".repeat(3)
        )
        .into_bytes()
    }

    /// Every chunk of the plan, and whether the bound on its state ever broke.
    fn stream(plan: Plan<'_>) -> (Vec<output::Entry>, bool) {
        let mut e = plan.emitter();
        let mut out = Vec::new();
        for c in &mut e {
            out.extend(c.expect("chunk"));
        }
        (out, e.bound_exceeded)
    }

    /// Each entry's chain depth; asserts every `DeltaRef` names an earlier entry.
    fn depths(entries: &[output::Entry]) -> Vec<u8> {
        let mut d: Vec<u8> = Vec::with_capacity(entries.len());
        for (i, e) in entries.iter().enumerate() {
            match e.kind {
                output::entry::Kind::DeltaRef { object_index } => {
                    assert!(object_index < i, "entry {i} names base {object_index}");
                    d.push(d[object_index] + 1);
                }
                _ => d.push(0),
            }
        }
        d
    }

    /// Writes and indexes `entries` as a pack; the ids its index lists, sorted.
    fn index(entries: Vec<output::Entry>) -> Vec<ObjectId> {
        let dir = tempfile::tempdir().expect("tempdir");
        let stream_path = dir.path().join("stream.pack");
        let mut file = std::fs::File::create(&stream_path).expect("stream");
        let n = u32::try_from(entries.len()).expect("count");
        let it = output::bytes::FromEntriesIter::new(
            std::iter::once(Ok(entries)),
            &mut file,
            n,
            gix_pack::data::Version::V2,
            gix::hash::Kind::Sha1,
        );
        for r in it {
            r.expect("write");
        }
        drop(file);
        let mut input = BufReader::new(std::fs::File::open(&stream_path).expect("open"));
        let out = gix_pack::Bundle::write_to_directory(
            &mut input,
            Some(dir.path()),
            &mut gix::progress::Discard,
            &AtomicBool::new(false),
            None::<gix::objs::find::Never>,
            gix::hash::Kind::Sha1,
            gix_pack::bundle::write::Options::default(),
        )
        .expect("the pack indexes");
        let idx = gix_pack::index::File::at(out.index_path.expect("index"), gix::hash::Kind::Sha1)
            .expect("index");
        let mut ids: Vec<ObjectId> = idx.iter().map(|e| e.oid).collect();
        ids.sort_unstable();
        ids
    }

    /// FTR-025 R-1: `max_depth` 3 over 100 versions of one identity file: no chain is deeper
    /// than 3, and every fourth version of the file is written in full.
    #[test]
    fn planner_depth_never_exceeds_max() {
        let mut h = History::new();
        let path = "identities/2b/d8/alice/identity.yaml".to_owned();
        let mut versions = HashSet::new();
        for v in 0..100 {
            versions.extend(h.step(&[(path.clone(), yaml("alice", v))]));
        }
        let integrity = Integrity::default();
        let plan = Plan::new(&h.repo, &integrity, &h.ids, opts(3)).expect("plan");
        assert_eq!(plan.skipped(), 0);
        let chosen = plan.chosen();
        let counts = plan.counts();
        let (entries, _) = stream(plan);
        assert_eq!(entries.len(), chosen.len());
        let d = depths(&entries);
        assert!(d.iter().all(|x| *x <= 3), "max depth {:?}", d.iter().max());
        let full: usize = entries
            .iter()
            .filter(|e| versions.contains(&e.id))
            .filter(|e| matches!(e.kind, output::entry::Kind::Base(_)))
            .count();
        assert_eq!(full, 25, "full versions of the identity file");
        let c = counts.get();
        assert_eq!(c.deltas + c.full, chosen.len() as u64);
        assert!(c.deltas > 0);
        assert_eq!(index(entries), chosen);
    }

    /// FTR-025 R-2: the replacing version of a file does not read (pass 1 skips it): the
    /// replaced version is written in full and no delta names a base the pack does not hold.
    #[test]
    fn planner_never_uses_a_missing_base() {
        let mut h = History::new();
        let path = "identities/2b/d8/alice/identity.yaml".to_owned();
        let v1 = h.step(&[(path.clone(), yaml("alice", 1))])[0];
        let v2 = h.step(&[(path.clone(), yaml("alice", 2))])[0];
        sigillr_testkit::tamper::overwrite(h.repo.path(), &v2, b"not zlib at all");
        let integrity = Integrity::default();
        let plan = Plan::new(&h.repo, &integrity, &h.ids, opts(DEPTH)).expect("plan");
        assert_eq!(plan.skipped(), 1);
        let chosen = plan.chosen();
        assert!(!chosen.contains(&v2));
        let (entries, _) = stream(plan);
        depths(&entries);
        let e1 = entries.iter().find(|e| e.id == v1).expect("v1 written");
        assert!(matches!(e1.kind, output::entry::Kind::Base(_)), "v1 full");
        assert!(entries.iter().all(|e| e.id != v2));
        assert_eq!(integrity.not_verified(), None);
        assert_eq!(index(entries), chosen);
    }

    /// FTR-025 R-2: a history that restores earlier content (A, B, A for one file, and a root
    /// tree that returns to an earlier id): every base comes before its delta, and the pack
    /// indexes.
    #[test]
    fn planner_writes_bases_before_deltas() {
        let mut h = History::new();
        let path = "identities/2b/d8/alice/identity.yaml".to_owned();
        let other = "identities/2b/d8/alice/ops/000001.yaml".to_owned();
        h.step(&[
            (path.clone(), yaml("alice", 1)),
            (other.clone(), yaml("op", 1)),
        ]);
        let first_root = h.root.id.expect("root");
        let b = h.step(&[(path.clone(), yaml("alice", 2))])[0];
        h.step(&[(path.clone(), yaml("alice", 1))]);
        assert_eq!(
            h.root.id,
            Some(first_root),
            "the tree returned to an earlier id"
        );
        let integrity = Integrity::default();
        let plan = Plan::new(&h.repo, &integrity, &h.ids, opts(DEPTH)).expect("plan");
        let chosen = plan.chosen();
        let (entries, _) = stream(plan);
        depths(&entries);
        let eb = entries.iter().find(|e| e.id == b).expect("B written");
        assert!(
            matches!(eb.kind, output::entry::Kind::DeltaRef { .. }),
            "B is a delta against A"
        );
        assert_eq!(index(entries), chosen);
    }

    /// FTR-025 R-5: over 5,000 registrations the `written` map never holds more entries than
    /// the pending `succ` entries plus the classes.
    #[test]
    fn planner_state_is_bounded() {
        let mut h = History::in_memory();
        for i in 0..5_000 {
            let uid = UserId::from_registry(&format!("user-{i:05}")).expect("uid");
            let fp = Fingerprint::of_spki(format!("key {i}").as_bytes());
            let seq = OpSeq::new(1);
            h.step(&[
                (layout::identity_file(&uid), yaml(uid.as_str(), i)),
                (layout::key_file(&uid, &fp), yaml(&fp.file_name(), i)),
                (layout::op_file(&uid, seq), yaml("register", i)),
                (layout::op_sig_file(&uid, seq), yaml("signature", i)),
                (
                    layout::fingerprint_file(&fp),
                    uid.as_str().as_bytes().to_vec(),
                ),
            ]);
        }
        let integrity = Integrity::default();
        let plan = Plan::new(&h.repo, &integrity, &h.ids, opts(DEPTH)).expect("plan");
        let chosen = plan.chosen();
        let counts = plan.counts();
        let mut e = plan.emitter();
        let mut n = 0;
        let mut peak = 0;
        while let Some(c) = e.next() {
            n += c.expect("chunk").len();
            peak = peak.max(e.written.len());
            assert!(e.trees.bytes <= TREE_CACHE_BYTES && e.bases.bytes <= BASE_CACHE_BYTES);
        }
        assert_eq!(n, chosen.len());
        assert!(!e.bound_exceeded, "written outgrew succ plus classes");
        assert!(
            peak < chosen.len() / 10,
            "written peaked at {peak} of {}",
            chosen.len()
        );
        assert!(counts.get().deltas > 0);
    }
}
