//! A verified local copy of a registry, made by `sigillr sync` (FTR-008).
//!
//! [`LocalCopy`] is a bare repository whose `refs/heads/main` only ever points at a verified,
//! complete commit. Everything fetched from an upstream first lands in the quarantine
//! ([`Incoming`], `<copy>/sigillr-incoming`), a bare repository that sees the copy's objects
//! through `objects/info/alternates`. Every object is hash-checked there, the signed chain is
//! verified there, and only then are the objects promoted into the copy (children before
//! parents) and the ref moved by compare-and-swap. Nothing in this module talks to the network.

use std::fs::File;
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

pub use gix::ObjectId;
pub use gix::object::Kind;
use gix::objs::Write as _;
use sigillr_model::CommitId;

use crate::checked::{self, Integrity};
use crate::error::{StoreError, git};
use crate::reader::{MAIN, Reader};
use crate::sign::AllowedSigners;

/// The quarantine directory inside a copy.
pub const INCOMING_DIR: &str = "sigillr-incoming";
/// The sync lock file inside a copy; its presence alone does not make the directory non-empty.
pub const SYNC_LOCK_FILE: &str = "sigillr-sync.lock";
/// The sync state file inside a copy; its presence alone does not make the directory non-empty.
pub const STATE_FILE: &str = "sigillr-mirror.json";
/// The marker a promotion writes while it moves packs into the copy (DEF-044): the packs being
/// moved, one hash per line.
pub const PROMOTING_FILE: &str = "sigillr-promoting";

/// A bare local copy made by `sigillr sync`: `refs/heads/main` only ever points at a verified,
/// complete commit, and every object in it was hash-checked on the way in.
#[derive(Debug)]
pub struct LocalCopy {
    path: PathBuf,
    repo: gix::ThreadSafeRepository,
}

fn open_repo(path: &Path) -> Result<gix::Repository, StoreError> {
    gix::open_opts(path, gix::open::Options::isolated()).map_err(|_| StoreError::NotInitialised)
}

/// Whether `path` holds nothing but the files sync itself puts there before the repository.
fn is_empty_dir(path: &Path) -> Result<bool, StoreError> {
    for entry in std::fs::read_dir(path)? {
        let name = entry?.file_name();
        if name != SYNC_LOCK_FILE && name != INIT_DIR {
            return Ok(false);
        }
    }
    Ok(true)
}

fn init_bare_main(path: &Path) -> Result<(), StoreError> {
    std::fs::create_dir_all(path)?;
    if std::fs::read_dir(path)?.next().is_none() {
        gix::init_bare(path).map_err(git)?;
    } else {
        // gix refuses a non-empty directory for a bare repository, and sync's lock file is
        // already there: make it beside the lock, then move its entries up
        let tmp = path.join(INIT_DIR);
        if tmp.exists() {
            std::fs::remove_dir_all(&tmp)?;
        }
        gix::init_bare(&tmp).map_err(git)?;
        for entry in std::fs::read_dir(&tmp)? {
            let entry = entry?;
            std::fs::rename(entry.path(), path.join(entry.file_name()))?;
        }
        std::fs::remove_dir(&tmp)?;
    }
    std::fs::write(path.join("HEAD"), format!("ref: {MAIN}\n"))?;
    Ok(())
}

/// Where a copy is initialised beside an existing lock file, then moved up.
const INIT_DIR: &str = "sigillr-init.tmp";

/// A signature for ref edits in a copy (no reflog is kept, but gix wants a committer).
fn sync_signature() -> gix::actor::Signature {
    gix::actor::Signature {
        name: "sigillr-sync".into(),
        email: "sync@sigillr.invalid".into(),
        time: gix::date::Time::new(0, 0),
    }
}

/// fsync a file, or a directory on Unix (elsewhere a directory cannot be opened to sync, and
/// the call succeeds without doing anything). On Unix a file is synced through a handle opened
/// for reading; elsewhere through one opened for writing, which Windows needs (DEF-013).
/// How many files `sync_each` syncs at once (DEF-044): on a network block volume one fsync waits
/// for about a millisecond, so a first clone's 160,000 objects synced one by one spend minutes
/// waiting; syncs in flight together overlap those waits (and the file system commits them in
/// shared journal transactions).
#[cfg_attr(all(target_os = "linux", not(test)), allow(dead_code))]
pub(crate) const SYNC_WRITERS: usize = 16;

/// `sync` on every path in `paths`, `SYNC_WRITERS` at once; all of them have been synced when it
/// returns `Ok`, and an error stops the rest and is returned.
#[cfg_attr(all(target_os = "linux", not(test)), allow(dead_code))]
pub(crate) fn sync_each(
    paths: &[PathBuf],
    sync: &(dyn Fn(&Path) -> io::Result<()> + Sync),
) -> io::Result<()> {
    if paths.len() < 2 * SYNC_WRITERS {
        return paths.iter().try_for_each(|p| sync(p));
    }
    let next = std::sync::atomic::AtomicUsize::new(0);
    let failed = std::sync::atomic::AtomicBool::new(false);
    std::thread::scope(|s| {
        let workers: Vec<_> = (0..SYNC_WRITERS)
            .map(|_| {
                s.spawn(|| -> io::Result<()> {
                    use std::sync::atomic::Ordering::Relaxed;
                    while !failed.load(Relaxed) {
                        let i = next.fetch_add(1, Relaxed);
                        let Some(p) = paths.get(i) else {
                            return Ok(());
                        };
                        if let Err(e) = sync(p) {
                            failed.store(true, Relaxed);
                            return Err(e);
                        }
                    }
                    Ok(())
                })
            })
            .collect();
        workers.into_iter().try_for_each(|w| {
            w.join()
                .unwrap_or_else(|_| Err(io::Error::other("a sync thread panicked")))
        })
    })
}

/// Puts `paths` on disk as one batch (DEF-044): on Linux one `syncfs` of the file system that
/// holds the first of them (the copy is on a volume of its own), which commits every written
/// file and directory entry in one go; elsewhere each path is synced, `SYNC_WRITERS` at once.
pub(crate) fn sync_batch(paths: &[PathBuf]) -> io::Result<()> {
    let Some(first) = paths.first() else {
        return Ok(());
    };
    #[cfg(target_os = "linux")]
    {
        let f = File::open(first)?;
        rustix::fs::syncfs(&f).map_err(io::Error::from)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = first;
        sync_each(paths, &fsync_path)
    }
}

pub(crate) fn fsync_path(path: &Path) -> io::Result<()> {
    if path.is_dir() {
        #[cfg(unix)]
        return File::open(path)?.sync_all();
        #[cfg(not(unix))]
        return Ok(());
    }
    #[cfg(unix)]
    return File::open(path)?.sync_all();
    #[cfg(not(unix))]
    return sync_through_write_handle(path);
}

/// fsync a file through a handle opened for writing. A loose object is written read-only, and
/// such a file cannot be opened for writing: when the open is refused (`PermissionDenied`) and
/// the file's permissions say read-only, the read-only flag is cleared for the sync and set
/// again whether the sync succeeded or not, and the sync's result is returned. Any other error
/// is returned. Used on systems other than Unix; compiled everywhere so its test runs on each.
#[cfg_attr(unix, allow(dead_code))]
fn sync_through_write_handle(path: &Path) -> io::Result<()> {
    let refused = match std::fs::OpenOptions::new().write(true).open(path) {
        Ok(f) => return f.sync_all(),
        Err(e) if e.kind() == io::ErrorKind::PermissionDenied => e,
        Err(e) => return Err(e),
    };
    let perms = std::fs::metadata(path)?.permissions();
    if !perms.readonly() {
        return Err(refused);
    }
    let mut writable = perms.clone();
    #[allow(clippy::permissions_set_readonly_false)]
    writable.set_readonly(false);
    std::fs::set_permissions(path, writable)?;
    let synced = std::fs::OpenOptions::new()
        .write(true)
        .open(path)
        .and_then(|f| f.sync_all());
    let _ = std::fs::set_permissions(path, perms);
    synced
}

/// fsync a directory on Unix, where a failure (including a directory that cannot be opened)
/// is returned. Elsewhere a directory cannot be opened to sync, and the call succeeds without
/// doing anything.
pub(crate) fn sync_dir(dir: &Path) -> io::Result<()> {
    #[cfg(unix)]
    return File::open(dir)?.sync_all();
    #[cfg(not(unix))]
    {
        let _ = dir;
        Ok(())
    }
}

impl LocalCopy {
    /// Opens `path`, or creates it with `gix::init_bare` when it is missing or an empty
    /// directory. A non-empty directory that is not a bare repository is
    /// `StoreError::NotInitialised`.
    pub fn open_or_init(path: &Path) -> Result<LocalCopy, StoreError> {
        if !path.exists() || is_empty_dir(path)? {
            init_bare_main(path)?;
        }
        let repo = open_repo(path)?;
        if !repo.is_bare() {
            return Err(StoreError::NotInitialised);
        }
        Ok(LocalCopy {
            path: path.to_path_buf(),
            repo: repo.into_sync(),
        })
    }

    /// The copy's directory.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// A handle on the copy that never rescans the object directories on a miss. Only a sync
    /// writes the copy, under its lock, and it writes loose objects only, which are found by
    /// path without a rescan; so a rescan never finds anything new. Without this every miss
    /// (each `has` of a new object, in the walk and in `promote`) rereads `objects/pack`.
    fn repo(&self) -> Result<gix::Repository, StoreError> {
        let mut repo = self.repo.to_thread_local();
        repo.objects.refresh_never();
        Ok(repo)
    }

    /// `refs/heads/main`, or `None` in a fresh copy.
    pub fn head(&self) -> Result<Option<CommitId>, StoreError> {
        let repo = self.repo()?;
        match repo.try_find_reference(MAIN).map_err(git)? {
            None => Ok(None),
            Some(r) => match r.target().try_id() {
                Some(id) => Ok(Some(CommitId::new(id.to_owned()))),
                None => Err(StoreError::Git(format!("{MAIN} is a symbolic reference"))),
            },
        }
    }

    /// The check run before every fetch on a copy that has a head. `state_head` is the head
    /// recorded in `sigillr-mirror.json`. The checks, in order: `refs/heads/main` must equal
    /// `state_head`; every object reachable from it must hash to its id ([`LocalCopy::rehash`],
    /// an as-built addition to the Design: FTR-008's coordinator, 2026-11-28); `verify_chain(None, head)` must pass with `trusted`, so every commit in the
    /// copy is signed by a key pinned now; `.sigillr/format` at the head must have a known
    /// version and `origin == instance`. Returns the head, or the first failure. It never
    /// changes the copy.
    pub fn check(
        &self,
        trusted: &AllowedSigners,
        instance: &str,
        state_head: CommitId,
    ) -> Result<CommitId, StoreError> {
        let head = self.head()?.ok_or(StoreError::NotInitialised)?;
        if head != state_head {
            return Err(StoreError::Git(format!(
                "the copy's head {head} is not the recorded head {state_head}"
            )));
        }
        // every object first: a substituted commit, tree or blob is caught before any of it is
        // trusted (a signature only covers the bytes gix hands back, not the file's name)
        self.rehash(head)?;
        let reader = self.reader(trusted)?;
        reader.verify_chain(None, head)?;
        let format = reader.snapshot(head)?.format()?;
        if format.origin != instance {
            return Err(StoreError::InstanceMismatch {
                registry: format.origin,
                configured: instance.to_owned(),
            });
        }
        Ok(head)
    }

    /// Reads every object reachable from `head` (commits, trees and blobs, loose or packed),
    /// recomputes its hash and refuses one whose content does not match its id
    /// (`ObjectMismatch`) or that is missing (`MissingObject`). Returns how many it checked.
    /// The objects are read by `checked::REHASH_READERS` threads at once (DEF-044), so a copy on a
    /// network block volume, whose reads mostly miss the page cache, overlaps their waits.
    pub fn rehash(&self, head: CommitId) -> Result<u64, StoreError> {
        checked::rehash_reachable_parallel(
            &self.repo,
            head.object_id(),
            &Integrity::default(),
            checked::REHASH_READERS,
        )
    }

    /// Whether the copy's own object store (not the quarantine) holds `id`.
    pub fn has(&self, id: &ObjectId) -> Result<bool, StoreError> {
        Ok(self.repo()?.has_object(id))
    }

    /// Removes a stale `<path>/sigillr-incoming`, then creates it as a bare repository whose
    /// `objects/info/alternates` holds the absolute path of `<path>/objects`.
    pub fn incoming(&self) -> Result<Incoming, StoreError> {
        let dir = self.path.join(INCOMING_DIR);
        if dir.exists() {
            std::fs::remove_dir_all(&dir)?;
        }
        init_bare_main(&dir)?;
        std::fs::create_dir_all(dir.join("tmp"))?;
        let objects = std::path::absolute(self.path.join("objects"))?;
        let line = objects.to_string_lossy().replace('\\', "/");
        let info = dir.join("objects").join("info");
        std::fs::create_dir_all(&info)?;
        std::fs::write(info.join("alternates"), format!("{line}\n"))?;
        let repo = crate::reader::Renewing::every(open_repo(&dir)?.into_sync(), INCOMING_HANDLES);
        Ok(Incoming {
            path: dir,
            repo,
            packs: Mutex::new(Vec::new()),
        })
    }

    /// Promotes what the quarantine holds into the copy (DEF-044: the copy keeps the packs it
    /// received). First every pack the quarantine received, each object in it re-hashed through
    /// the pack, is moved into `objects/pack` as it is, under a marker that a crash leaves for
    /// [`LocalCopy::recover_promotion`] to undo. Then each id of `order` that neither the copy nor
    /// those packs hold is copied from the quarantine as a loose object with
    /// `write_buf(kind, data)`; if the returned id differs from the expected one, that is
    /// `ObjectMismatch`. `order` is children before parents (blobs, then trees, then commits
    /// oldest first), so an interrupted promotion never leaves an object whose links are
    /// missing. Everything written is synced to disk, in batches (DEF-008 T16, DEF-044), so the
    /// head that [`LocalCopy::advance`] moves next never points at objects a crash could lose; a
    /// failed sync is an error and the head does not move.
    pub fn promote(&self, incoming: &Incoming, order: &[ObjectId]) -> Result<(), StoreError> {
        self.promote_with(incoming, order, &sync_batch)
    }

    /// [`LocalCopy::promote`] with each batch of written files and directories synced by `sync`.
    fn promote_with(
        &self,
        incoming: &Incoming,
        order: &[ObjectId],
        sync: &(dyn Fn(&[PathBuf]) -> io::Result<()> + Sync),
    ) -> Result<(), StoreError> {
        let repo = self.repo()?;
        let src = incoming.repo.local();
        let objects = self.path.join("objects");
        let moved = self.promote_packs(incoming, &src, sync)?;
        let mut written = Vec::new();
        for id in order {
            if repo.has_object(id) || moved.iter().any(|f| f.lookup(id).is_some()) {
                continue;
            }
            // checked on the way out of the quarantine too; an object that does not inflate
            // or decode is a refusal, as a mismatch is (never a transfer failure)
            let obj = checked::find(&src, *id, &Integrity::default()).map_err(|e| match e {
                StoreError::Git(_) => StoreError::ObjectMismatch { id: id.to_string() },
                other => other,
            })?;
            let w = repo.objects.write_buf(obj.kind, &obj.data).map_err(git)?;
            if w != *id {
                return Err(StoreError::ObjectMismatch { id: id.to_string() });
            }
            written.push(w);
        }
        // the written loose files, then their fan-out directories, then `objects`: one batch
        // each (DEF-044)
        let mut files = Vec::with_capacity(written.len());
        let mut dirs: Vec<PathBuf> = Vec::new();
        for id in &written {
            let hex = id.to_hex().to_string();
            let dir = objects.join(&hex[..2]);
            files.push(dir.join(&hex[2..]));
            if !dirs.contains(&dir) {
                dirs.push(dir);
            }
        }
        if !written.is_empty() {
            sync(&files)?;
            sync(&dirs)?;
            sync(std::slice::from_ref(&objects))?;
        }
        Ok(())
    }

    /// Moves the quarantine's packs (those the copy does not hold already) into the copy's
    /// `objects/pack`, after re-hashing every object of each through the pack. Returns their
    /// indexes. The move runs under [`PROMOTING_FILE`], which lists the packs, so that
    /// [`LocalCopy::recover_promotion`] removes a partly moved set after a crash.
    fn promote_packs(
        &self,
        incoming: &Incoming,
        src: &gix::Repository,
        sync: &(dyn Fn(&[PathBuf]) -> io::Result<()> + Sync),
    ) -> Result<Vec<gix::odb::pack::index::File>, StoreError> {
        let from = incoming.path.join("objects").join("pack");
        let to = self.path.join("objects").join("pack");
        let mut names = Vec::new();
        for e in std::fs::read_dir(&from).into_iter().flatten() {
            let name = e?.file_name().to_string_lossy().into_owned();
            if let Some(hash) = name
                .strip_prefix("pack-")
                .and_then(|n| n.strip_suffix(".idx"))
                .filter(|h| is_hex40(h))
                && !to.join(format!("pack-{hash}.idx")).exists()
            {
                names.push(hash.to_owned());
            }
        }
        names.sort();
        if names.is_empty() {
            return Ok(Vec::new());
        }
        // every object of every pack, re-hashed through the pack before any is used
        for hash in &names {
            let idx = gix::odb::pack::index::File::at(
                from.join(format!("pack-{hash}.idx")),
                gix::hash::Kind::Sha1,
            )
            .map_err(git)?;
            for entry in idx.iter() {
                checked::find(src, entry.oid, &Integrity::default()).map_err(|e| match e {
                    StoreError::Git(_) => StoreError::ObjectMismatch {
                        id: entry.oid.to_string(),
                    },
                    other => other,
                })?;
            }
        }
        std::fs::create_dir_all(&to)?;
        let marker = self.path.join(PROMOTING_FILE);
        {
            let mut f = File::create(&marker)?;
            for hash in &names {
                writeln!(f, "{hash}")?;
            }
        }
        sync(&[marker.clone(), self.path.clone()])?;
        let mut moved_files = Vec::new();
        for hash in &names {
            // the pack first: an index without its pack is never visible
            for ext in ["pack", "idx"] {
                let name = format!("pack-{hash}.{ext}");
                std::fs::rename(from.join(&name), to.join(&name))?;
                moved_files.push(to.join(name));
            }
        }
        sync(&moved_files)?;
        sync(&[to.clone(), self.path.join("objects")])?;
        std::fs::remove_file(&marker)?;
        sync(std::slice::from_ref(&self.path))?;
        names
            .iter()
            .map(|hash| {
                gix::odb::pack::index::File::at(
                    to.join(format!("pack-{hash}.idx")),
                    gix::hash::Kind::Sha1,
                )
                .map_err(git)
            })
            .collect()
    }

    /// Undoes a pack move a crash interrupted (DEF-044): when [`PROMOTING_FILE`] is present,
    /// the packs it lists are removed from `objects/pack` (each index before its pack), then the
    /// marker. The copy's head never moved past them, so nothing it references is lost; the next
    /// sync fetches them again.
    pub fn recover_promotion(&self) -> Result<(), StoreError> {
        let marker = self.path.join(PROMOTING_FILE);
        let Ok(text) = std::fs::read_to_string(&marker) else {
            return Ok(());
        };
        let dir = self.path.join("objects").join("pack");
        for hash in text.lines().map(str::trim).filter(|h| is_hex40(h)) {
            for ext in ["idx", "pack"] {
                match std::fs::remove_file(dir.join(format!("pack-{hash}.{ext}"))) {
                    Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e.into()),
                    _ => {}
                }
            }
        }
        std::fs::remove_file(&marker)?;
        sync_batch(&[dir, self.path.clone()])?;
        Ok(())
    }

    /// Moves `refs/heads/main` from `expected` to `new` through the store's one compare-and-swap
    /// (`registry::move_main`): the ref must not exist when `expected` is `None`, else it must
    /// still point at `expected`; a lost race is `NotFastForward`. The caller has verified that
    /// `new` descends from `expected` (R-2), so the move is a fast-forward.
    pub fn advance(&self, expected: Option<CommitId>, new: CommitId) -> Result<(), StoreError> {
        let repo = self.repo()?;
        let who = sync_signature();
        match crate::registry::move_main(
            &repo,
            &who,
            expected.map(|e| e.object_id()),
            new.object_id(),
            "sigillr sync: fast-forward",
        ) {
            Ok(_) => {
                sync_dir(&self.path.join("refs").join("heads"))?;
                Ok(())
            }
            Err(e) => {
                let now = self.head()?;
                if now != expected {
                    Err(StoreError::NotFastForward {
                        expected: expected.unwrap_or(new),
                        found: now.unwrap_or(new),
                    })
                } else {
                    Err(e)
                }
            }
        }
    }

    /// A verifying reader over the copy, trusting exactly `trusted`.
    pub fn reader(&self, trusted: &AllowedSigners) -> Result<Reader, StoreError> {
        Reader::open(&self.path, trusted)
    }
}

/// Objects the quarantine reads through one opening of its repository (DEF-044 T9).
const INCOMING_HANDLES: u32 = 1024;

/// The quarantine: fetched objects live here, visible to a reader through the alternates link,
/// until they are verified and promoted. Removed (`remove_dir_all`) on drop.
pub struct Incoming {
    path: PathBuf,
    /// Opened afresh every [`INCOMING_HANDLES`] handles (one per object read), so the walk
    /// leaves a window of the received packs resident, not all of them (DEF-044 T9).
    repo: crate::reader::Renewing,
    /// The pack indices moved in so far, to tell what the quarantine itself holds.
    packs: Mutex<Vec<gix::odb::pack::index::File>>,
}

impl std::fmt::Debug for Incoming {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Incoming")
            .field("path", &self.path)
            .finish_non_exhaustive()
    }
}

/// One object read from the quarantine, hash-checked, with the ids it links to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedObject {
    /// Its id, equal to the hash of its content.
    pub id: ObjectId,
    /// Commit, tree or blob.
    pub kind: gix::object::Kind,
    /// A commit's tree then its parents; a tree's entries; none for a blob.
    pub links: Vec<ObjectId>,
}

fn is_hex40(s: &str) -> bool {
    s.len() == 40 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

impl Incoming {
    /// The quarantine's directory.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Where pack downloads are written before [`Incoming::put_pack`].
    pub fn tmp_dir(&self) -> PathBuf {
        self.path.join("tmp")
    }

    fn loose_path(&self, id: &ObjectId) -> PathBuf {
        let hex = id.to_hex().to_string();
        self.path.join("objects").join(&hex[..2]).join(&hex[2..])
    }

    /// Writes a downloaded loose object (zlib bytes as served) to `objects/<2>/<38>` through a
    /// temp file and rename. Nothing is trusted yet.
    pub fn put_loose(&self, id: &ObjectId, compressed: &[u8]) -> Result<(), StoreError> {
        let dest = self.loose_path(id);
        let dir = dest.parent().expect("a loose path has a parent");
        std::fs::create_dir_all(dir)?;
        let tmp = self.tmp_dir().join(format!("{}.loose", id.to_hex()));
        {
            let mut f = File::create(&tmp)?;
            f.write_all(compressed)?;
        }
        std::fs::rename(&tmp, &dest)?;
        Ok(())
    }

    /// Moves a downloaded `.idx` and `.pack` into `objects/pack/` and refreshes the odb handle.
    pub fn put_pack(&self, hash: &str, idx: &Path, pack: &Path) -> Result<(), StoreError> {
        if !is_hex40(hash) {
            return Err(StoreError::Git(format!("bad pack name `{hash}`")));
        }
        let dir = self.path.join("objects").join("pack");
        std::fs::create_dir_all(&dir)?;
        let idx_dest = dir.join(format!("pack-{hash}.idx"));
        // the pack first: an index without its pack is never visible
        std::fs::rename(pack, dir.join(format!("pack-{hash}.pack")))?;
        std::fs::rename(idx, &idx_dest)?;
        let file =
            gix::odb::pack::index::File::at(&idx_dest, gix::hash::Kind::Sha1).map_err(git)?;
        self.packs.lock().expect("pack list lock").push(file);
        // the object store loads the new pack on its next miss
        Ok(())
    }

    /// Whether the `.idx` at `idx` lists `id`.
    pub fn idx_lists(idx: &Path, id: &ObjectId) -> Result<bool, StoreError> {
        let file = gix::odb::pack::index::File::at(idx, gix::hash::Kind::Sha1).map_err(git)?;
        Ok(file.lookup(id).is_some())
    }

    /// Whether the quarantine itself (not the copy behind it) holds `id`.
    fn holds(&self, id: &ObjectId) -> bool {
        if self.loose_path(id).is_file() {
            return true;
        }
        self.packs
            .lock()
            .expect("pack list lock")
            .iter()
            .any(|p| p.lookup(id).is_some())
    }

    /// Reads `id` from the quarantine only. It first reads the header, refusing a size over
    /// `max_size` with `ObjectTooLarge` before inflating. Then it reads the object, recomputes
    /// its hash and refuses a difference with `ObjectMismatch`. Finally it parses the object and
    /// returns its links: a commit gives its tree, then its parents; a tree gives its entries,
    /// and refuses a gitlink (mode 160000) with `StoreError::Git`; a blob gives none; a tag is
    /// refused. `Ok(None)` when absent.
    pub fn object(
        &self,
        id: &ObjectId,
        max_size: u64,
    ) -> Result<Option<VerifiedObject>, StoreError> {
        if !self.holds(id) {
            return Ok(None);
        }
        let repo = self.repo.local();
        let Some(header) = repo.try_find_header(*id).map_err(git)? else {
            return Ok(None);
        };
        if header.size() > max_size {
            return Err(StoreError::ObjectTooLarge {
                id: id.to_string(),
                size: header.size(),
            });
        }
        // a read error (an object that does not inflate or decode) is a refusal, as a mismatch
        // is: the sync refuses it, never treats it as a transfer failure
        let obj = match checked::find(&repo, *id, &Integrity::default()) {
            Ok(obj) => obj,
            Err(StoreError::MissingObject { .. }) => return Ok(None),
            Err(StoreError::Git(_)) => {
                return Err(StoreError::ObjectMismatch { id: id.to_string() });
            }
            Err(e) => return Err(e),
        };
        let links = match obj.kind {
            gix::object::Kind::Commit => {
                let c = gix::objs::CommitRef::from_bytes(&obj.data, gix::hash::Kind::Sha1)
                    .map_err(git)?;
                let mut v = vec![c.tree()];
                v.extend(c.parents());
                v
            }
            gix::object::Kind::Tree => {
                let t = gix::objs::TreeRef::from_bytes(&obj.data, gix::hash::Kind::Sha1)
                    .map_err(git)?;
                let mut v = Vec::with_capacity(t.entries.len());
                for e in &t.entries {
                    if e.mode.is_commit() {
                        return Err(StoreError::Git(format!(
                            "tree {id} holds a gitlink `{}`; a registry has none",
                            e.filename
                        )));
                    }
                    v.push(e.oid.to_owned());
                }
                v
            }
            gix::object::Kind::Blob => Vec::new(),
            gix::object::Kind::Tag => {
                return Err(StoreError::Git(format!(
                    "object {id} is a tag; a registry has none"
                )));
            }
        };
        Ok(Some(VerifiedObject {
            id: *id,
            kind: obj.kind,
            links,
        }))
    }

    /// Points the quarantine's own `refs/heads/main` at `id`, so a `Reader` over it can walk.
    pub fn set_head(&self, id: CommitId) -> Result<(), StoreError> {
        let path = self.path.join("refs").join("heads").join("main");
        std::fs::create_dir_all(path.parent().expect("refs/heads"))?;
        std::fs::write(path, format!("{id}\n"))?;
        Ok(())
    }

    /// A verifying reader over the quarantine (and, through alternates, the copy).
    pub fn reader(&self, trusted: &AllowedSigners) -> Result<Reader, StoreError> {
        Reader::open(&self.path, trusted)
    }
}

impl Drop for Incoming {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// DEF-014 R-3: on Unix a directory sync reports a failure (here a missing directory) and
    /// succeeds for an existing one; elsewhere a directory is not synced and both succeed.
    #[test]
    fn sync_dir_reports_failure_where_supported() {
        let dir = tempfile::tempdir().expect("tempdir");
        let missing = dir.path().join("missing");
        #[cfg(unix)]
        {
            assert!(sync_dir(&missing).is_err(), "a missing directory fails");
            sync_dir(dir.path()).expect("an existing directory is synced");
        }
        #[cfg(not(unix))]
        {
            sync_dir(&missing).expect("no directory sync here, so no error");
            sync_dir(dir.path()).expect("no directory sync here, so no error");
        }
    }

    /// DEF-013 R-2: a read-only file (a loose object) and a directory are synced without an
    /// error, and the file stays read-only; the write-handle path Windows takes runs here too.
    #[test]
    fn promoted_object_is_synced_through_a_writable_handle() {
        let dir = tempfile::tempdir().expect("tempdir");
        let file = dir.path().join("object");
        std::fs::write(&file, b"loose object").expect("write");
        let mut perms = std::fs::metadata(&file).expect("meta").permissions();
        perms.set_readonly(true);
        std::fs::set_permissions(&file, perms).expect("read-only");
        fsync_path(&file).expect("a read-only file is synced");
        assert!(
            std::fs::metadata(&file)
                .expect("meta")
                .permissions()
                .readonly()
        );
        sync_through_write_handle(&file).expect("synced through a writable handle");
        assert!(
            std::fs::metadata(&file)
                .expect("meta")
                .permissions()
                .readonly(),
            "the file is read-only again"
        );
        fsync_path(dir.path()).expect("a directory is synced, or skipped");
        let mut perms = std::fs::metadata(&file).expect("meta").permissions();
        #[allow(clippy::permissions_set_readonly_false)]
        perms.set_readonly(false);
        std::fs::set_permissions(&file, perms).expect("writable for removal");
    }
    use crate::registry::{Registry, RegistryConfig};
    use crate::sign::Signer;

    const ORIGIN: &str = "https://sigillr.test";

    fn write_key(path: &Path, seed: u8) -> ssh_key::PrivateKey {
        let kp = ssh_key::private::Ed25519Keypair::from_seed(&[seed; 32]);
        let key = ssh_key::PrivateKey::from(kp);
        let pem = key.to_openssh(ssh_key::LineEnding::LF).expect("encode");
        std::fs::write(path, pem.as_bytes()).expect("write key");
        key
    }

    /// A registry with its root commit, and the pins for it.
    struct Upstream {
        _dir: tempfile::TempDir,
        path: PathBuf,
        trusted: AllowedSigners,
        root: CommitId,
    }

    fn upstream() -> Upstream {
        let dir = tempfile::tempdir().expect("tempdir");
        let key = dir.path().join("key");
        let pk = write_key(&key, 7);
        let cfg = RegistryConfig {
            path: dir.path().join("registry.git"),
            signing_key: key,
            extra_signers: None,
            origin: ORIGIN.to_owned(),
            committer_host: "sigillr.test".to_owned(),
            gc_every: 1000,
            pack: crate::PackPolicy::default(),
        };
        let root = Registry::init(&cfg).expect("init");
        Upstream {
            path: cfg.path.clone(),
            trusted: AllowedSigners::service(pk.public_key().clone()),
            root,
            _dir: dir,
        }
    }

    /// Every object id reachable from `head` in `repo`, children before parents.
    fn closure(repo: &gix::Repository, head: ObjectId) -> Vec<(ObjectId, gix::object::Kind)> {
        let mut out = Vec::new();
        let mut seen = std::collections::HashSet::new();
        fn visit(
            repo: &gix::Repository,
            id: ObjectId,
            seen: &mut std::collections::HashSet<ObjectId>,
            out: &mut Vec<(ObjectId, gix::object::Kind)>,
        ) {
            if !seen.insert(id) {
                return;
            }
            let obj = repo.find_object(id).expect("object");
            let kind = obj.kind;
            let links: Vec<ObjectId> = match kind {
                gix::object::Kind::Commit => {
                    let c = gix::objs::CommitRef::from_bytes(&obj.data, gix::hash::Kind::Sha1)
                        .expect("commit");
                    let mut v: Vec<ObjectId> = c.parents().collect();
                    v.push(c.tree());
                    v
                }
                gix::object::Kind::Tree => {
                    gix::objs::TreeRef::from_bytes(&obj.data, gix::hash::Kind::Sha1)
                        .expect("tree")
                        .entries
                        .iter()
                        .map(|e| e.oid.to_owned())
                        .collect()
                }
                _ => Vec::new(),
            };
            drop(obj);
            for l in links {
                visit(repo, l, seen, out);
            }
            out.push((id, kind));
        }
        visit(repo, head, &mut seen, &mut out);
        out
    }

    /// The zlib-compressed loose file of `id` in a repository.
    fn loose_bytes(repo_path: &Path, id: &ObjectId) -> Vec<u8> {
        let hex = id.to_hex().to_string();
        std::fs::read(repo_path.join("objects").join(&hex[..2]).join(&hex[2..]))
            .expect("loose object")
    }

    /// Loose zlib bytes for an object of `kind` with `data`, made in a scratch repository.
    fn compress(kind: gix::object::Kind, data: &[u8]) -> (ObjectId, Vec<u8>) {
        let dir = tempfile::tempdir().expect("tempdir");
        let repo = gix::init_bare(dir.path()).expect("init");
        let id = repo.objects.write_buf(kind, data).expect("write");
        (id, loose_bytes(dir.path(), &id))
    }

    /// A copy holding `up`'s full history, made through the quarantine.
    fn copy_of(up: &Upstream, dir: &Path) -> LocalCopy {
        let copy = LocalCopy::open_or_init(&dir.join("copy.git")).expect("copy");
        let src = gix::open_opts(&up.path, gix::open::Options::isolated()).expect("open");
        let head = up.root.object_id();
        let inc = copy.incoming().expect("incoming");
        let order: Vec<ObjectId> = closure(&src, head).into_iter().map(|(i, _)| i).collect();
        for id in &order {
            inc.put_loose(id, &loose_bytes(&up.path, id)).expect("put");
        }
        copy.promote(&inc, &order).expect("promote");
        copy.advance(None, up.root).expect("advance");
        copy
    }

    #[test]
    fn incoming_reads_through_alternates() {
        let up = upstream();
        let dir = tempfile::tempdir().expect("tempdir");
        // the copy holds the root commit and its content
        let copy = copy_of(&up, dir.path());
        // the quarantine holds only a new signed commit on top of it, nothing else
        let src = gix::open_opts(&up.path, gix::open::Options::isolated()).expect("open");
        let root = src.find_commit(up.root.object_id()).expect("root");
        let signer = Signer::load(&up._dir.path().join("key")).expect("signer");
        let who = root
            .committer()
            .expect("committer")
            .to_owned()
            .expect("sig");
        let mut commit = gix::objs::Commit {
            tree: root.tree_id().expect("tree").detach(),
            parents: vec![up.root.object_id()].into(),
            author: who.clone(),
            committer: who,
            encoding: None,
            message: "second\n".into(),
            extra_headers: Vec::new(),
        };
        signer.commit(&mut commit).expect("sign");
        let mut buf = Vec::new();
        gix::objs::WriteTo::write_to(&commit, &mut buf).expect("encode");
        let (id, z) = compress(gix::object::Kind::Commit, &buf);
        let inc = copy.incoming().expect("incoming");
        inc.put_loose(&id, &z).expect("put");
        inc.set_head(CommitId::new(id)).expect("set head");
        // a reader opened isolated over the quarantine walks into the copy's objects
        let reader = inc.reader(&up.trusted).expect("reader");
        assert_eq!(
            reader
                .verify_chain(None, CommitId::new(id))
                .expect("the chain verifies through alternates"),
            2
        );
        let format = reader.snapshot(CommitId::new(id)).expect("snapshot");
        assert_eq!(format.format().expect("format").origin, ORIGIN);
        // and the quarantine-only read sees the new commit but not the copy's root
        assert!(inc.object(&id, 1 << 20).expect("read").is_some());
        assert!(
            inc.object(&up.root.object_id(), 1 << 20)
                .expect("read")
                .is_none()
        );
    }

    #[test]
    fn object_rehash_refuses_mismatch() {
        let dir = tempfile::tempdir().expect("tempdir");
        let copy = LocalCopy::open_or_init(&dir.path().join("c")).expect("copy");
        let inc = copy.incoming().expect("incoming");
        let (_good, _) = compress(gix::object::Kind::Blob, b"hello\n");
        let (_, other) = compress(gix::object::Kind::Blob, b"evil\n");
        // serve the bytes of "evil" under the id of "hello"
        inc.put_loose(&_good, &other).expect("put");
        match inc.object(&_good, 1 << 20) {
            Err(StoreError::ObjectMismatch { id }) => assert_eq!(id, _good.to_string()),
            other => panic!("expected ObjectMismatch, got {other:?}"),
        }
    }

    #[test]
    fn object_refuses_oversize_header() {
        let dir = tempfile::tempdir().expect("tempdir");
        let copy = LocalCopy::open_or_init(&dir.path().join("c")).expect("copy");
        let inc = copy.incoming().expect("incoming");
        let data = vec![b'a'; 4096];
        let (id, z) = compress(gix::object::Kind::Blob, &data);
        inc.put_loose(&id, &z).expect("put");
        match inc.object(&id, 1024) {
            Err(StoreError::ObjectTooLarge { size, .. }) => assert_eq!(size, 4096),
            other => panic!("expected ObjectTooLarge, got {other:?}"),
        }
        assert!(inc.object(&id, 4096).expect("fits").is_some());
    }

    #[test]
    fn tree_with_gitlink_is_refused() {
        let dir = tempfile::tempdir().expect("tempdir");
        let copy = LocalCopy::open_or_init(&dir.path().join("c")).expect("copy");
        let inc = copy.incoming().expect("incoming");
        let tree = gix::objs::Tree {
            entries: vec![gix::objs::tree::Entry {
                mode: gix::objs::tree::EntryKind::Commit.into(),
                filename: "sub".into(),
                oid: ObjectId::from_hex(b"0123456789abcdef0123456789abcdef01234567").expect("hex"),
            }],
        };
        let mut buf = Vec::new();
        gix::objs::WriteTo::write_to(&tree, &mut buf).expect("encode");
        let (id, z) = compress(gix::object::Kind::Tree, &buf);
        inc.put_loose(&id, &z).expect("put");
        match inc.object(&id, 1 << 20) {
            Err(StoreError::Git(m)) => assert!(m.contains("gitlink"), "{m}"),
            other => panic!("expected a gitlink refusal, got {other:?}"),
        }
    }

    #[test]
    fn promote_writes_children_before_parents() {
        let up = upstream();
        let dir = tempfile::tempdir().expect("tempdir");
        let copy = LocalCopy::open_or_init(&dir.path().join("copy.git")).expect("copy");
        let src = gix::open_opts(&up.path, gix::open::Options::isolated()).expect("open");
        let all = closure(&src, up.root.object_id());
        let inc = copy.incoming().expect("incoming");
        for (id, _) in &all {
            inc.put_loose(id, &loose_bytes(&up.path, id)).expect("put");
            assert!(inc.object(id, 1 << 20).expect("verify").is_some());
        }
        let order: Vec<ObjectId> = all.iter().map(|(i, _)| *i).collect();
        // an order that names a parent before its child fails part-way with nothing dangling:
        // promote stops at the first id it cannot read, and everything before it is closed
        copy.promote(&inc, &order).expect("promote");
        for (pos, (id, _)) in all.iter().enumerate() {
            assert!(copy.has(id).expect("has"));
            // every link of an object comes earlier in the order
            let obj = src.find_object(*id).expect("obj");
            let links: Vec<ObjectId> = match obj.kind {
                gix::object::Kind::Tree => {
                    gix::objs::TreeRef::from_bytes(&obj.data, gix::hash::Kind::Sha1)
                        .expect("tree")
                        .entries
                        .iter()
                        .map(|e| e.oid.to_owned())
                        .collect()
                }
                gix::object::Kind::Commit => vec![
                    gix::objs::CommitRef::from_bytes(&obj.data, gix::hash::Kind::Sha1)
                        .expect("commit")
                        .tree(),
                ],
                _ => Vec::new(),
            };
            for l in links {
                let lp = order.iter().position(|x| *x == l).expect("listed");
                assert!(lp < pos, "{l} must be promoted before {id}");
            }
        }
        // the commit comes last
        assert_eq!(order.last(), Some(&up.root.object_id()));
        // a promotion that meets an id the quarantine lacks stops and names it
        let missing = ObjectId::from_hex(b"0123456789abcdef0123456789abcdef01234567").expect("hex");
        match copy.promote(&inc, &[missing]) {
            Err(StoreError::MissingObject { id }) => assert_eq!(id, missing.to_string()),
            other => panic!("expected MissingObject, got {other:?}"),
        }
    }

    /// T16: the promoted objects are synced before the head can move; a sync that fails stops
    /// the promotion with an error, so the caller never moves the head.
    #[test]
    fn copy_head_never_moves_before_objects_are_synced() {
        let up = upstream();
        let dir = tempfile::tempdir().expect("tempdir");
        let copy = LocalCopy::open_or_init(&dir.path().join("copy.git")).expect("copy");
        let src = gix::open_opts(&up.path, gix::open::Options::isolated()).expect("open");
        let order: Vec<ObjectId> = closure(&src, up.root.object_id())
            .into_iter()
            .map(|(i, _)| i)
            .collect();
        let inc = copy.incoming().expect("incoming");
        for id in &order {
            inc.put_loose(id, &loose_bytes(&up.path, id)).expect("put");
        }
        // an injected failure between promotion and the ref update
        let failing = |_: &[PathBuf]| Err(io::Error::other("injected sync failure"));
        match copy.promote_with(&inc, &order, &failing) {
            Err(StoreError::Io(e)) => assert_eq!(e.to_string(), "injected sync failure"),
            other => panic!("expected the sync failure, got {other:?}"),
        }
        assert_eq!(copy.head().expect("head"), None, "the head did not move");
        // a promotion that syncs: every written object and its directory, then `objects`
        let copy2 = LocalCopy::open_or_init(&dir.path().join("copy2.git")).expect("copy");
        let inc2 = copy2.incoming().expect("incoming");
        for id in &order {
            inc2.put_loose(id, &loose_bytes(&up.path, id)).expect("put");
        }
        let synced: Mutex<Vec<PathBuf>> = Mutex::new(Vec::new());
        let record = |ps: &[PathBuf]| {
            synced.lock().expect("lock").extend(ps.iter().cloned());
            ps.iter().try_for_each(|p| fsync_path(p))
        };
        copy2.promote_with(&inc2, &order, &record).expect("promote");
        let synced = synced.into_inner().expect("lock");
        let objects = dir.path().join("copy2.git").join("objects");
        for id in &order {
            let hex = id.to_hex().to_string();
            let file = objects.join(&hex[..2]).join(&hex[2..]);
            let at = synced
                .iter()
                .position(|p| *p == file)
                .expect("object synced");
            let d = synced
                .iter()
                .rposition(|p| *p == objects.join(&hex[..2]))
                .expect("its directory synced");
            assert!(at < d, "{id}: the file before its directory");
        }
        assert_eq!(synced.last(), Some(&objects));
        copy2.advance(None, up.root).expect("advance");
        assert_eq!(copy2.head().expect("head"), Some(up.root));
    }

    /// DEF-044: `sync_each` syncs every path, with several threads, and stops on a failure,
    /// returning it.
    #[test]
    fn sync_each_syncs_every_path_and_stops_on_failure() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let paths: Vec<PathBuf> = (0..500).map(|i| PathBuf::from(format!("p{i}"))).collect();
        let seen: Mutex<Vec<PathBuf>> = Mutex::new(Vec::new());
        sync_each(&paths, &|p: &Path| {
            seen.lock().expect("lock").push(p.to_path_buf());
            Ok(())
        })
        .expect("all synced");
        let mut seen = seen.into_inner().expect("lock");
        seen.sort();
        let mut want = paths.clone();
        want.sort();
        assert_eq!(seen, want, "each path synced once");
        let calls = AtomicUsize::new(0);
        let e = sync_each(&paths, &|p: &Path| {
            calls.fetch_add(1, Ordering::Relaxed);
            if p == Path::new("p10") {
                Err(io::Error::other("injected"))
            } else {
                Ok(())
            }
        })
        .expect_err("the failure is returned");
        assert_eq!(e.to_string(), "injected");
        assert!(calls.load(Ordering::Relaxed) <= paths.len());
    }

    #[test]
    fn advance_is_compare_and_swap() {
        let up = upstream();
        let dir = tempfile::tempdir().expect("tempdir");
        let copy = copy_of(&up, dir.path());
        assert_eq!(copy.head().expect("head"), Some(up.root));
        let other = CommitId::new(
            ObjectId::from_hex(b"0123456789abcdef0123456789abcdef01234567").expect("hex"),
        );
        // MustNotExist on a copy that has a head: a lost race
        match copy.advance(None, other) {
            Err(StoreError::NotFastForward { found, .. }) => assert_eq!(found, up.root),
            r => panic!("expected NotFastForward, got {r:?}"),
        }
        // MustExistAndMatch with the wrong expected value
        match copy.advance(Some(other), other) {
            Err(StoreError::NotFastForward { expected, found }) => {
                assert_eq!(expected, other);
                assert_eq!(found, up.root);
            }
            r => panic!("expected NotFastForward, got {r:?}"),
        }
        assert_eq!(copy.head().expect("head"), Some(up.root));
        // the right expected value moves it
        copy.advance(Some(up.root), other).expect("advance");
        assert_eq!(copy.head().expect("head"), Some(other));
    }

    #[test]
    fn incoming_removed_on_drop() {
        let dir = tempfile::tempdir().expect("tempdir");
        let copy = LocalCopy::open_or_init(&dir.path().join("c")).expect("copy");
        let path = {
            let inc = copy.incoming().expect("incoming");
            let (id, z) = compress(gix::object::Kind::Blob, b"x");
            inc.put_loose(&id, &z).expect("put");
            assert!(inc.path().is_dir());
            inc.path().to_path_buf()
        };
        assert!(!path.exists());
        // a stale quarantine left by a crash is replaced by the next one
        std::fs::create_dir_all(path.join("junk")).expect("stale");
        let inc = copy.incoming().expect("incoming");
        assert!(!inc.path().join("junk").exists());
        let alt = std::fs::read_to_string(inc.path().join("objects/info/alternates"))
            .expect("alternates");
        assert!(!alt.contains('\\'), "alternates is /-separated: {alt}");
        assert!(Path::new(alt.trim()).is_absolute(), "{alt}");
    }

    #[test]
    fn copy_check_refuses_state_head_mismatch() {
        let up = upstream();
        let dir = tempfile::tempdir().expect("tempdir");
        let copy = copy_of(&up, dir.path());
        assert_eq!(
            copy.check(&up.trusted, ORIGIN, up.root).expect("check"),
            up.root
        );
        let other = CommitId::new(
            ObjectId::from_hex(b"0123456789abcdef0123456789abcdef01234567").expect("hex"),
        );
        match copy.check(&up.trusted, ORIGIN, other) {
            Err(StoreError::Git(m)) => assert!(m.contains("is not the recorded head"), "{m}"),
            r => panic!("expected a head mismatch, got {r:?}"),
        }
    }

    #[test]
    fn copy_check_refuses_unpinned_history() {
        let up = upstream();
        let dir = tempfile::tempdir().expect("tempdir");
        let copy = copy_of(&up, dir.path());
        let k = dir.path().join("other");
        let other = write_key(&k, 9);
        let pins = AllowedSigners::service(other.public_key().clone());
        match copy.check(&pins, ORIGIN, up.root) {
            Err(StoreError::UntrustedSigner(c)) => assert_eq!(c, up.root),
            r => panic!("expected UntrustedSigner, got {r:?}"),
        }
    }

    /// Someone who can write the copy's volume swaps the loose file of the head commit for the
    /// bytes of another validly signed commit (a rollback under the head's name).
    #[test]
    fn copy_check_refuses_substituted_commit() {
        let up = upstream();
        let dir = tempfile::tempdir().expect("tempdir");
        let src = gix::open_opts(&up.path, gix::open::Options::isolated()).expect("open");
        let root = src.find_commit(up.root.object_id()).expect("root");
        let signer = Signer::load(&up._dir.path().join("key")).expect("signer");
        let who = root
            .committer()
            .expect("committer")
            .to_owned()
            .expect("sig");
        let mut commit = gix::objs::Commit {
            tree: root.tree_id().expect("tree").detach(),
            parents: vec![up.root.object_id()].into(),
            author: who.clone(),
            committer: who,
            encoding: None,
            message: "second\n".into(),
            extra_headers: Vec::new(),
        };
        signer.commit(&mut commit).expect("sign");
        let second = src.write_object(&commit).expect("write").detach();
        let copy = LocalCopy::open_or_init(&dir.path().join("copy.git")).expect("copy");
        let inc = copy.incoming().expect("incoming");
        let mut order: Vec<ObjectId> = closure(&src, up.root.object_id())
            .into_iter()
            .map(|(i, _)| i)
            .collect();
        order.push(second);
        for id in &order {
            inc.put_loose(id, &loose_bytes(&up.path, id)).expect("put");
        }
        copy.promote(&inc, &order).expect("promote");
        copy.advance(None, CommitId::new(second)).expect("advance");
        drop(inc);
        let head = CommitId::new(second);
        copy.check(&up.trusted, ORIGIN, head)
            .expect("the honest copy checks");
        // the substitution: `second`'s file now holds the root commit's bytes
        let hex = second.to_hex().to_string();
        let file = copy.path().join("objects").join(&hex[..2]).join(&hex[2..]);
        let mut perms = std::fs::metadata(&file).expect("meta").permissions();
        #[allow(clippy::permissions_set_readonly_false)]
        perms.set_readonly(false);
        std::fs::set_permissions(&file, perms).expect("writable");
        std::fs::write(&file, loose_bytes(&up.path, &up.root.object_id())).expect("swap");
        match copy.check(&up.trusted, ORIGIN, head) {
            Err(StoreError::ObjectMismatch { id }) => assert_eq!(id, second.to_string()),
            r => panic!("expected ObjectMismatch, got {r:?}"),
        }
    }

    /// A record's blob in the copy is swapped for other bytes (an altered record).
    #[test]
    fn copy_check_refuses_substituted_blob() {
        let up = upstream();
        let dir = tempfile::tempdir().expect("tempdir");
        let copy = copy_of(&up, dir.path());
        copy.check(&up.trusted, ORIGIN, up.root)
            .expect("the honest copy checks");
        let src = gix::open_opts(&up.path, gix::open::Options::isolated()).expect("open");
        let readme = src
            .find_commit(up.root.object_id())
            .expect("root")
            .tree()
            .expect("tree")
            .lookup_entry_by_path(crate::layout::README)
            .expect("lookup")
            .expect("entry")
            .object_id();
        let hex = readme.to_hex().to_string();
        let file = copy.path().join("objects").join(&hex[..2]).join(&hex[2..]);
        let mut perms = std::fs::metadata(&file).expect("meta").permissions();
        #[allow(clippy::permissions_set_readonly_false)]
        perms.set_readonly(false);
        std::fs::set_permissions(&file, perms).expect("writable");
        let (_, altered) = compress(gix::object::Kind::Blob, b"revoked: false\n");
        std::fs::write(&file, altered).expect("swap");
        match copy.check(&up.trusted, ORIGIN, up.root) {
            Err(StoreError::ObjectMismatch { id }) => assert_eq!(id, readme.to_string()),
            r => panic!("expected ObjectMismatch, got {r:?}"),
        }
    }

    #[test]
    fn copy_check_refuses_other_origin() {
        let up = upstream();
        let dir = tempfile::tempdir().expect("tempdir");
        let copy = copy_of(&up, dir.path());
        match copy.check(&up.trusted, "https://other.test", up.root) {
            Err(StoreError::InstanceMismatch { registry, .. }) => assert_eq!(registry, ORIGIN),
            r => panic!("expected InstanceMismatch, got {r:?}"),
        }
    }
}
