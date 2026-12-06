//! The checked read (DEF-007): the only code in the workspace that reads a registry object's
//! bytes. Every object is rehashed when it is read and refused if its content does not hash to
//! its id, whether it is loose or packed (the comparison runs over the inflated, delta-resolved
//! content gix returns).
//!
//! A mismatch found through a reader is recorded in that reader's [`Integrity`]: from then on,
//! every checked read through it refuses with [`StoreError::NotVerified`], for the life of the
//! process.

use std::cell::Cell;
use std::collections::HashSet;
use std::sync::{Arc, OnceLock};

use gix::ObjectId;
use sigillr_model::CommitId;

use crate::error::{StoreError, git};

/// Why a registry is not verified: the first fault this process found in it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Fault {
    /// An object's content does not hash to its id (DEF-007).
    ObjectMismatch(ObjectId),
    /// The head read from the volume is not `recorded` or a first-parent descendant of it
    /// (DEF-008).
    RolledBack {
        /// The last head this process, the private store or the index verified.
        recorded: CommitId,
        /// The head the volume holds.
        head: CommitId,
    },
}

impl std::fmt::Display for Fault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Fault::ObjectMismatch(id) => write!(f, "object {id} does not match its content"),
            Fault::RolledBack { recorded, head } => write!(
                f,
                "head {head} does not descend from the last verified head {recorded}"
            ),
        }
    }
}

/// The integrity of one registry as this process has read it: verified until a read finds
/// an object whose content does not hash to its id, or a head that does not descend from the
/// last verified one; from then on, not verified for the life of the process. Cheap to clone;
/// clones share the state.
#[derive(Clone, Default)]
pub struct Integrity(Arc<OnceLock<Fault>>);

impl std::fmt::Debug for Integrity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("Integrity").field(&self.0.get()).finish()
    }
}

impl Integrity {
    /// `None` while verified; the first fault found, after.
    pub fn not_verified(&self) -> Option<Fault> {
        self.0.get().cloned()
    }

    /// Records `fault` if nothing is recorded yet and logs once, at error. A second call keeps
    /// the first fault and logs nothing.
    pub(crate) fn record(&self, fault: Fault) {
        let logged = fault.clone();
        if self.0.set(fault).is_ok() {
            match logged {
                Fault::ObjectMismatch(id) => tracing::error!(
                    object = %id,
                    "registry object does not match its content; the registry is not verified"
                ),
                Fault::RolledBack { recorded, head } => tracing::error!(
                    recorded = %recorded,
                    head = %head,
                    "registry head does not descend from the last verified head; the registry \
                     is not verified"
                ),
            }
        }
    }

    /// `Err(NotVerified)` naming the recorded fault, if one is recorded.
    pub(crate) fn check(&self) -> Result<(), StoreError> {
        match self.not_verified() {
            Some(fault) => Err(StoreError::NotVerified { fault }),
            None => Ok(()),
        }
    }
}

/// Checks that `data` of `kind` hashes to `id` (SHA-1, git's object hash).
/// `Err(ObjectMismatch { id })` when it does not. The only hash comparison in the workspace.
pub(crate) fn verify_object(
    id: &gix::oid,
    kind: gix::object::Kind,
    data: &[u8],
) -> Result<(), StoreError> {
    let actual = gix::objs::compute_hash(gix::hash::Kind::Sha1, kind, data).map_err(git)?;
    if actual != id {
        return Err(StoreError::ObjectMismatch { id: id.to_string() });
    }
    Ok(())
}

/// One object whose content was checked against its id.
pub(crate) struct CheckedObject {
    pub(crate) kind: gix::object::Kind,
    pub(crate) data: Vec<u8>,
}

/// Reads `id` through `repo` and checks it. In order:
/// 1. `integrity.not_verified()` is `Some(f)`: `Err(NotVerified { fault: f })`, nothing is read;
/// 2. `repo.try_find_object(id)`: an error is `StoreError::Git`, absent is `MissingObject`;
/// 3. `verify_object`: on mismatch, `integrity.record(ObjectMismatch(id))` and `Err(ObjectMismatch { id })`.
pub(crate) fn find(
    repo: &gix::Repository,
    id: ObjectId,
    integrity: &Integrity,
) -> Result<CheckedObject, StoreError> {
    integrity.check()?;
    let obj = repo
        .try_find_object(id)
        .map_err(git)?
        .ok_or_else(|| StoreError::MissingObject { id: id.to_string() })?;
    let obj = obj.detach();
    if let Err(e) = verify_object(&id, obj.kind, &obj.data) {
        if matches!(e, StoreError::ObjectMismatch { .. }) {
            integrity.record(Fault::ObjectMismatch(id));
        }
        return Err(e);
    }
    Ok(CheckedObject {
        kind: obj.kind,
        data: obj.data,
    })
}

/// As `find`, but a mismatch or decoding error is returned without being recorded in
/// `integrity`: for the packer, which may meet an unreferenced loose object a crash left torn.
/// Still refuses with `NotVerified` when `integrity` already holds a fault.
pub(crate) fn find_unrecorded(
    repo: &gix::Repository,
    id: ObjectId,
    integrity: &Integrity,
) -> Result<CheckedObject, StoreError> {
    integrity.check()?;
    let obj = repo
        .try_find_object(id)
        .map_err(git)?
        .ok_or_else(|| StoreError::MissingObject { id: id.to_string() })?;
    let obj = obj.detach();
    verify_object(&id, obj.kind, &obj.data)?;
    Ok(CheckedObject {
        kind: obj.kind,
        data: obj.data,
    })
}

/// `find`, then `StoreError::Git("{id} is not a {kind}")` if the kind differs.
pub(crate) fn find_kind(
    repo: &gix::Repository,
    id: ObjectId,
    kind: gix::object::Kind,
    integrity: &Integrity,
) -> Result<Vec<u8>, StoreError> {
    let obj = find(repo, id, integrity)?;
    if obj.kind != kind {
        return Err(StoreError::Git(format!("{id} is not a {kind}")));
    }
    Ok(obj.data)
}

/// A `gix::objs::Find` over `repo` that checks every object it returns, for gix helpers that
/// read objects themselves (tree lookups, the tree editor). On a mismatch it records it in
/// `integrity`, remembers the id, and returns a `gix::error::Error` (message "object <id>
/// does not match its content"). After the helper returns an error, the caller calls
/// `into_error(e)`, which yields `ObjectMismatch { id }` or `NotVerified` when one was
/// remembered, else `StoreError::Git(e)`.
pub(crate) struct CheckingOdb<'a> {
    repo: &'a gix::Repository,
    integrity: &'a Integrity,
    mismatch: Cell<Option<StoreErrorKind>>,
}

/// What `CheckingOdb` remembers of a refusal.
enum StoreErrorKind {
    Mismatch(ObjectId),
    NotVerified(Fault),
}

impl gix::objs::Find for CheckingOdb<'_> {
    fn try_find<'b>(
        &self,
        id: &gix::oid,
        buffer: &'b mut Vec<u8>,
    ) -> gix::error::Result<Option<gix::objs::Data<'b>>> {
        let id = id.to_owned();
        match find(self.repo, id, self.integrity) {
            Ok(obj) => {
                buffer.clear();
                buffer.extend_from_slice(&obj.data);
                Ok(Some(gix::objs::Data::new(
                    buffer,
                    obj.kind,
                    gix::hash::Kind::Sha1,
                )))
            }
            Err(StoreError::MissingObject { .. }) => Ok(None),
            Err(StoreError::ObjectMismatch { .. }) => {
                self.mismatch.set(Some(StoreErrorKind::Mismatch(id)));
                Err(refusal(format!("object {id} does not match its content")))
            }
            Err(StoreError::NotVerified { fault }) => {
                let msg = format!("the registry is not verified: {fault}");
                self.mismatch.set(Some(StoreErrorKind::NotVerified(fault)));
                Err(refusal(msg))
            }
            Err(e) => Err(refusal(e.to_string())),
        }
    }
}

fn refusal(msg: String) -> gix::error::Error {
    gix::error::Error::from_error(std::io::Error::other(msg))
}

impl CheckingOdb<'_> {
    pub(crate) fn new<'a>(repo: &'a gix::Repository, integrity: &'a Integrity) -> CheckingOdb<'a> {
        CheckingOdb {
            repo,
            integrity,
            mismatch: Cell::new(None),
        }
    }

    // the Design's name: it turns the refusal a helper met into the store's error
    #[allow(clippy::wrong_self_convention)]
    pub(crate) fn into_error(&self, e: impl std::fmt::Display) -> StoreError {
        match self.mismatch.take() {
            Some(StoreErrorKind::Mismatch(id)) => StoreError::ObjectMismatch { id: id.to_string() },
            Some(StoreErrorKind::NotVerified(fault)) => StoreError::NotVerified { fault },
            None => git(e),
        }
    }
}

/// Reads every object reachable from `head` (commits, their trees and parents, tree
/// entries, blobs; loose or packed) once each, through `find`. Order: a stack seeded with
/// `head`; a commit pushes its tree, then its parents; a tree pushes its entries in tree
/// order; pop from the end (FTR-008's order, unchanged). A gitlink or a tag is
/// `StoreError::Git` as in FTR-008. Returns how many objects it checked. The first mismatch
/// in that order is the one named.
pub(crate) fn rehash_reachable(
    repo: &gix::Repository,
    head: ObjectId,
    integrity: &Integrity,
) -> Result<u64, StoreError> {
    let mut seen: HashSet<ObjectId> = HashSet::new();
    let mut stack = vec![head];
    while let Some(id) = stack.pop() {
        if !seen.insert(id) {
            continue;
        }
        stack.extend(
            links_checked(repo, id, integrity)?
                .into_iter()
                .filter(|child| !seen.contains(child)),
        );
    }
    Ok(seen.len() as u64)
}

/// The object `id`, read through `find` (so rehashed), and what it links to: a commit's tree
/// then its parents, a tree's entries, nothing for a blob. A gitlink or a tag is refused: a
/// registry has none.
fn links_checked(
    repo: &gix::Repository,
    id: ObjectId,
    integrity: &Integrity,
) -> Result<Vec<ObjectId>, StoreError> {
    let obj = find(repo, id, integrity)?;
    match obj.kind {
        gix::object::Kind::Commit => {
            let c =
                gix::objs::CommitRef::from_bytes(&obj.data, gix::hash::Kind::Sha1).map_err(git)?;
            let mut out = vec![c.tree()];
            out.extend(c.parents());
            Ok(out)
        }
        gix::object::Kind::Tree => {
            let t =
                gix::objs::TreeRef::from_bytes(&obj.data, gix::hash::Kind::Sha1).map_err(git)?;
            let mut out = Vec::with_capacity(t.entries.len());
            for e in &t.entries {
                if e.mode.is_commit() {
                    return Err(StoreError::Git(format!(
                        "tree {id} holds a gitlink; a registry has none"
                    )));
                }
                out.push(e.oid.to_owned());
            }
            Ok(out)
        }
        gix::object::Kind::Blob => Ok(Vec::new()),
        gix::object::Kind::Tag => Err(StoreError::Git(format!(
            "object {id} is a tag; a registry has none"
        ))),
    }
}

/// How many objects `rehash_reachable_parallel` reads at once (DEF-044): on a network block
/// volume a read that misses the page cache waits about half a millisecond, so one reader at a
/// time spends a 10^4-identity copy's check waiting; reads in flight together overlap those
/// waits.
pub(crate) const REHASH_READERS: usize = 16;
/// Objects one rehash reader reads through one handle (DEF-044 T9).
const REHASH_READS_PER_HANDLE: u32 = 256;

/// As `rehash_reachable`, with `readers` threads reading at once: every object reachable from
/// `head`, each rehashed, the count of distinct objects returned. On a failure the walk stops and
/// one failure is returned (not necessarily the first in `rehash_reachable`'s order), a cause in
/// preference to the `NotVerified` other readers meet once `integrity` has recorded it.
pub(crate) fn rehash_reachable_parallel(
    repo: &gix::ThreadSafeRepository,
    head: ObjectId,
    integrity: &Integrity,
    readers: usize,
) -> Result<u64, StoreError> {
    struct Walk {
        queue: Vec<ObjectId>,
        seen: HashSet<ObjectId>,
        busy: usize,
        failed: Option<StoreError>,
    }
    let walk = std::sync::Mutex::new(Walk {
        queue: vec![head],
        seen: HashSet::from([head]),
        busy: 0,
        failed: None,
    });
    let turn = std::sync::Condvar::new();
    let shared = crate::reader::Renewing::every(
        crate::reader::open_for_reads(repo.git_dir())
            .map(gix::Repository::into_sync)
            .unwrap_or_else(|_| repo.clone()),
        u32::try_from(readers.max(1)).unwrap_or(u32::MAX),
    );
    let lock = || walk.lock().unwrap_or_else(|p| p.into_inner());
    std::thread::scope(|s| {
        for _ in 0..readers.max(1) {
            s.spawn(|| {
                // each reader takes a new handle every `REHASH_READS_PER_HANDLE` objects, and the
                // store is opened afresh once every reader has, so the check leaves a window of
                // the packs resident, not the whole copy (DEF-044 T9). One store for all readers:
                // each store maps the packs anew, and resident pages count once per mapping
                // (16 stores of their own held the copy's pack sixteen times over).
                let fresh = || {
                    let mut local = shared.local();
                    local.objects.refresh_never();
                    local
                };
                let mut local = fresh();
                let mut reads = 0u32;
                loop {
                    let id = {
                        let mut w = lock();
                        loop {
                            if w.failed.is_some() {
                                return;
                            }
                            if let Some(id) = w.queue.pop() {
                                w.busy += 1;
                                break id;
                            }
                            if w.busy == 0 {
                                turn.notify_all();
                                return;
                            }
                            w = turn.wait(w).unwrap_or_else(|p| p.into_inner());
                        }
                    };
                    if reads == REHASH_READS_PER_HANDLE {
                        local = fresh();
                        reads = 0;
                    }
                    reads += 1;
                    let links = links_checked(&local, id, integrity);
                    let mut w = lock();
                    w.busy -= 1;
                    match links {
                        Ok(links) => {
                            for child in links {
                                if w.seen.insert(child) {
                                    w.queue.push(child);
                                }
                            }
                        }
                        // the cause, not a reader refused after another recorded it
                        Err(e) => {
                            if matches!(w.failed, None | Some(StoreError::NotVerified { .. })) {
                                w.failed = Some(e);
                            }
                        }
                    }
                    turn.notify_all();
                }
            });
        }
    });
    let w = walk.into_inner().unwrap_or_else(|p| p.into_inner());
    match w.failed {
        Some(e) => Err(e),
        None => Ok(w.seen.len() as u64),
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use gix::objs::Write as _;
    use gix::objs::tree::{Entry, EntryKind};
    use sigillr_testkit::tamper;

    use super::*;
    use sigillr_testkit::tool::{TOOL_TIMEOUT, run_tool};

    fn scratch() -> (tempfile::TempDir, gix::Repository) {
        let dir = tempfile::tempdir().expect("tempdir");
        gix::init_bare(dir.path()).expect("init");
        let repo = gix::open_opts(dir.path(), gix::open::Options::isolated()).expect("open");
        (dir, repo)
    }

    fn blob(repo: &gix::Repository, data: &[u8]) -> ObjectId {
        repo.objects
            .write_buf(gix::object::Kind::Blob, data)
            .expect("blob")
    }

    fn tree(repo: &gix::Repository, entries: &[(&str, EntryKind, ObjectId)]) -> ObjectId {
        let mut entries: Vec<Entry> = entries
            .iter()
            .map(|(n, k, id)| Entry {
                mode: (*k).into(),
                filename: (*n).into(),
                oid: *id,
            })
            .collect();
        entries.sort();
        repo.write_object(gix::objs::Tree { entries })
            .expect("tree")
            .detach()
    }

    fn commit(repo: &gix::Repository, tree: ObjectId, parent: Option<ObjectId>) -> ObjectId {
        let who = gix::actor::Signature {
            name: "t".into(),
            email: "t@sigillr.invalid".into(),
            time: gix::date::Time::new(0, 0),
        };
        repo.write_object(gix::objs::Commit {
            tree,
            parents: parent.into_iter().collect(),
            author: who.clone(),
            committer: who,
            encoding: None,
            message: "m\n".into(),
            extra_headers: Vec::new(),
        })
        .expect("commit")
        .detach()
    }

    /// A fresh handle, so nothing read earlier is cached.
    fn reopen(path: &Path) -> gix::Repository {
        gix::open_opts(path, gix::open::Options::isolated()).expect("open")
    }

    #[test]
    fn find_unrecorded_does_not_record_mismatch() {
        let (dir, repo) = scratch();
        let a = blob(&repo, b"a\n");
        let b = blob(&repo, b"b\n");
        tamper::substitute(dir.path(), &a, &b);
        let repo = reopen(dir.path());
        let integrity = Integrity::default();
        match find_unrecorded(&repo, a, &integrity) {
            Err(StoreError::ObjectMismatch { id }) => assert_eq!(id, a.to_string()),
            Err(e) => panic!("expected ObjectMismatch, got {e:?}"),
            Ok(_) => panic!("expected ObjectMismatch"),
        }
        assert_eq!(integrity.not_verified(), None);
        let got = find_unrecorded(&repo, b, &integrity).expect("b reads");
        assert_eq!(got.data, b"b\n");
    }

    #[test]
    fn find_refuses_substituted_loose_object() {
        let (dir, repo) = scratch();
        let a = blob(&repo, b"a\n");
        let b = blob(&repo, b"b\n");
        let integrity = Integrity::default();
        assert_eq!(
            find_kind(&repo, a, gix::object::Kind::Blob, &integrity).expect("a"),
            b"a\n"
        );
        tamper::substitute(dir.path(), &a, &b);
        let repo = reopen(dir.path());
        match find(&repo, a, &integrity) {
            Err(StoreError::ObjectMismatch { id }) => assert_eq!(id, a.to_string()),
            Err(e) => panic!("expected ObjectMismatch, got {e:?}"),
            Ok(_) => panic!("expected ObjectMismatch, got the substituted bytes"),
        }
        assert_eq!(integrity.not_verified(), Some(Fault::ObjectMismatch(a)));
        // nothing more is read through this integrity, not even a genuine object
        match find(&repo, b, &integrity) {
            Err(StoreError::NotVerified { fault }) => assert_eq!(fault, Fault::ObjectMismatch(a)),
            Err(e) => panic!("expected NotVerified, got {e:?}"),
            Ok(_) => panic!("expected NotVerified"),
        }
        // a missing object is not a mismatch
        let fresh = Integrity::default();
        let (absent, _) = tamper::compress(gix::object::Kind::Blob, b"absent\n");
        assert!(matches!(
            find(&repo, absent, &fresh),
            Err(StoreError::MissingObject { .. })
        ));
        assert_eq!(fresh.not_verified(), None);
    }

    #[test]
    fn find_refuses_substituted_packed_object() {
        let git_ok = run_tool(
            std::process::Command::new("git").arg("--version"),
            TOOL_TIMEOUT,
        )
        .is_ok_and(|o| o.status.success());
        if !git_ok {
            println!("skipped: the git CLI is not installed");
            return;
        }
        let (dir, repo) = scratch();
        let a = blob(&repo, b"first blob\n");
        let b = blob(&repo, b"second blob\n");
        let t = tree(
            &repo,
            &[("a", EntryKind::Blob, a), ("b", EntryKind::Blob, b)],
        );
        let c = commit(&repo, t, None);
        std::fs::create_dir_all(dir.path().join("refs/heads")).expect("refs");
        std::fs::write(dir.path().join("refs/heads/main"), format!("{c}\n")).expect("ref");
        let st = run_tool(
            std::process::Command::new("git")
                .arg("-C")
                .arg(dir.path())
                .args(["repack", "-a", "-d", "-q"]),
            TOOL_TIMEOUT,
        )
        .map(|o| o.status)
        .expect("git repack");
        assert!(st.success());
        let st = run_tool(
            std::process::Command::new("git")
                .arg("-C")
                .arg(dir.path())
                .args(["prune-packed", "-q"]),
            TOOL_TIMEOUT,
        )
        .map(|o| o.status)
        .expect("git prune-packed");
        assert!(st.success());
        assert!(!tamper::loose_path(dir.path(), &a).exists(), "a is packed");
        let pack_dir = dir.path().join("objects").join("pack");
        let idx = std::fs::read_dir(&pack_dir)
            .expect("pack dir")
            .map(|e| e.expect("entry").path())
            .find(|p| p.extension().is_some_and(|x| x == "idx"))
            .expect("an idx");
        let mut bytes = std::fs::read(&idx).expect("read idx");
        assert_eq!(&bytes[..8], b"\xfftOc\0\0\0\x02", "idx v2");
        let n = u32::from_be_bytes(bytes[8 + 255 * 4..8 + 256 * 4].try_into().expect("4")) as usize;
        let names = 8 + 256 * 4;
        let crcs = names + n * 20;
        let offsets = crcs + n * 4;
        let pos = |id: &ObjectId| {
            (0..n)
                .find(|i| &bytes[names + i * 20..names + i * 20 + 20] == id.as_bytes())
                .expect("listed")
        };
        let (ia, ib) = (pos(&a), pos(&b));
        for base in [crcs, offsets] {
            for k in 0..4 {
                bytes.swap(base + ia * 4 + k, base + ib * 4 + k);
            }
        }
        let body = bytes.len() - 20;
        let mut h = gix::hash::hasher(gix::hash::Kind::Sha1);
        h.update(&bytes[..body]);
        let sum = h.try_finalize().expect("sha1");
        bytes[body..].copy_from_slice(sum.as_bytes());
        let mut perms = std::fs::metadata(&idx).expect("meta").permissions();
        #[allow(clippy::permissions_set_readonly_false)]
        perms.set_readonly(false);
        std::fs::set_permissions(&idx, perms).expect("writable");
        std::fs::write(&idx, &bytes).expect("write idx");
        let repo = reopen(dir.path());
        let integrity = Integrity::default();
        match find(&repo, a, &integrity) {
            Err(StoreError::ObjectMismatch { id }) => assert_eq!(id, a.to_string()),
            Err(e) => panic!("expected ObjectMismatch, got {e:?}"),
            Ok(o) => panic!(
                "expected ObjectMismatch, got {:?}",
                String::from_utf8_lossy(&o.data)
            ),
        }
        assert_eq!(integrity.not_verified(), Some(Fault::ObjectMismatch(a)));
    }

    #[test]
    fn integrity_is_sticky_and_keeps_first() {
        let (_dir, repo) = scratch();
        let x = blob(&repo, b"x\n");
        let y = blob(&repo, b"y\n");
        let i = Integrity::default();
        let shared = i.clone();
        assert_eq!(i.not_verified(), None);
        assert!(i.check().is_ok());
        i.record(Fault::ObjectMismatch(x));
        shared.record(Fault::ObjectMismatch(y));
        assert_eq!(i.not_verified(), Some(Fault::ObjectMismatch(x)));
        assert_eq!(shared.not_verified(), Some(Fault::ObjectMismatch(x)));
        match shared.check() {
            Err(StoreError::NotVerified { fault }) => assert_eq!(fault, Fault::ObjectMismatch(x)),
            other => panic!("expected NotVerified, got {other:?}"),
        }
        // a fresh integrity (a restart) starts verified
        assert_eq!(Integrity::default().not_verified(), None);
    }

    #[test]
    fn checking_odb_names_mismatch_through_editor() {
        let (dir, repo) = scratch();
        let f = blob(&repo, b"f\n");
        let g = blob(&repo, b"g\n");
        let d = tree(&repo, &[("f", EntryKind::Blob, f)]);
        let other = tree(&repo, &[("g", EntryKind::Blob, g)]);
        let root = tree(&repo, &[("d", EntryKind::Tree, d)]);
        tamper::substitute(dir.path(), &d, &other);
        let repo = reopen(dir.path());
        let integrity = Integrity::default();
        let root_tree: gix::objs::Tree = gix::objs::TreeRef::from_bytes(
            &find_kind(&repo, root, gix::object::Kind::Tree, &integrity).expect("root"),
            gix::hash::Kind::Sha1,
        )
        .expect("parse")
        .into();
        let odb = CheckingOdb::new(&repo, &integrity);
        let mut editor = gix::objs::tree::Editor::new(root_tree, &odb, gix::hash::Kind::Sha1);
        let err = match editor.upsert(["d", "new"], EntryKind::Blob, g) {
            Err(e) => odb.into_error(e),
            Ok(_) => panic!("the editor built on a substituted tree"),
        };
        match err {
            StoreError::ObjectMismatch { id } => assert_eq!(id, d.to_string()),
            other => panic!("expected ObjectMismatch, got {other:?}"),
        }
        assert_eq!(integrity.not_verified(), Some(Fault::ObjectMismatch(d)));
        // through the same integrity, the next helper read is NotVerified
        let odb = CheckingOdb::new(&repo, &integrity);
        let mut buf = Vec::new();
        let e = gix::objs::Find::try_find(&odb, &f, &mut buf).expect_err("refused");
        match odb.into_error(e) {
            StoreError::NotVerified { fault } => assert_eq!(fault, Fault::ObjectMismatch(d)),
            other => panic!("expected NotVerified, got {other:?}"),
        }
    }

    #[test]
    fn rehash_reachable_counts_and_names_first() {
        let (dir, repo) = scratch();
        let b1 = blob(&repo, b"one\n");
        let t1 = tree(&repo, &[("x", EntryKind::Blob, b1)]);
        let c1 = commit(&repo, t1, None);
        let b2 = blob(&repo, b"two\n");
        let t2 = tree(
            &repo,
            &[("x", EntryKind::Blob, b1), ("y", EntryKind::Blob, b2)],
        );
        let c2 = commit(&repo, t2, Some(c1));
        let spare = blob(&repo, b"spare\n");
        // c2, t2, b2, c1, t1, b1: six distinct objects (b1 is shared)
        assert_eq!(
            rehash_reachable(&repo, c2, &Integrity::default()).expect("all genuine"),
            6
        );
        // two bad objects: the parent's blob is met first (a commit's parents are popped
        // before its tree)
        tamper::substitute(dir.path(), &b2, &spare);
        tamper::substitute(dir.path(), &b1, &spare);
        let repo = reopen(dir.path());
        let integrity = Integrity::default();
        match rehash_reachable(&repo, c2, &integrity) {
            Err(StoreError::ObjectMismatch { id }) => assert_eq!(id, b1.to_string()),
            other => panic!("expected ObjectMismatch, got {other:?}"),
        }
        assert_eq!(integrity.not_verified(), Some(Fault::ObjectMismatch(b1)));
    }

    /// DEF-044: the parallel rehash reads every reachable object, as many as the serial one,
    /// and refuses a substituted or missing object.
    #[test]
    fn rehash_parallel_matches_serial_and_refuses() {
        let (dir, repo) = scratch();
        let mut parent = None;
        let mut blobs = Vec::new();
        for i in 0..40u32 {
            let b = blob(&repo, format!("blob {i}\n").as_bytes());
            blobs.push(b);
            let entries: Vec<(String, EntryKind, ObjectId)> = blobs
                .iter()
                .enumerate()
                .map(|(n, b)| (format!("f{n}"), EntryKind::Blob, *b))
                .collect();
            let refs: Vec<(&str, EntryKind, ObjectId)> = entries
                .iter()
                .map(|(n, k, b)| (n.as_str(), *k, *b))
                .collect();
            let t = tree(&repo, &refs);
            parent = Some(commit(&repo, t, parent));
        }
        let head = parent.expect("head");
        let serial = rehash_reachable(&repo, head, &Integrity::default()).expect("serial");
        let sync_repo = repo.clone().into_sync();
        for readers in [1, 4, 16] {
            assert_eq!(
                rehash_reachable_parallel(&sync_repo, head, &Integrity::default(), readers)
                    .expect("parallel"),
                serial,
                "{readers} readers"
            );
        }
        let spare = blob(&repo, b"spare\n");
        tamper::substitute(dir.path(), &blobs[7], &spare);
        let sync_repo = reopen(dir.path()).into_sync();
        match rehash_reachable_parallel(&sync_repo, head, &Integrity::default(), 16) {
            Err(StoreError::ObjectMismatch { id }) => assert_eq!(id, blobs[7].to_string()),
            other => panic!("expected ObjectMismatch, got {other:?}"),
        }
        let gone = blobs[3].to_hex().to_string();
        std::fs::remove_file(dir.path().join("objects").join(&gone[..2]).join(&gone[2..]))
            .expect("remove a loose object");
        let sync_repo = reopen(dir.path()).into_sync();
        match rehash_reachable_parallel(&sync_repo, head, &Integrity::default(), 16) {
            Err(StoreError::ObjectMismatch { .. } | StoreError::MissingObject { .. }) => {}
            other => panic!("expected a refusal, got {other:?}"),
        }
    }

    #[test]
    fn fault_display_keeps_def007_text() {
        let (_dir, repo) = scratch();
        let x = blob(&repo, b"x\n");
        let mismatch = Fault::ObjectMismatch(x);
        assert_eq!(
            mismatch.to_string(),
            StoreError::ObjectMismatch { id: x.to_string() }.to_string()
        );
        assert_eq!(
            StoreError::NotVerified { fault: mismatch }.to_string(),
            format!("the registry is not verified: object {x} does not match its content")
        );
        let r = CommitId::new(blob(&repo, b"r\n"));
        let h = CommitId::new(blob(&repo, b"h\n"));
        let rolled = Fault::RolledBack {
            recorded: r,
            head: h,
        };
        assert_eq!(
            rolled.to_string(),
            format!("head {h} does not descend from the last verified head {r}")
        );
        assert_eq!(
            StoreError::NotVerified { fault: rolled }.to_string(),
            format!(
                "the registry is not verified: head {h} does not descend from the last \
                 verified head {r}"
            )
        );
        assert_eq!(
            StoreError::RolledBack {
                recorded: r,
                head: h
            }
            .to_string(),
            format!("the registry head {h} does not descend from the last verified head {r}")
        );
    }
}
