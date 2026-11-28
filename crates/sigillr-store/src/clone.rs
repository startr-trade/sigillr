//! A verified local copy of a registry, made by `sigillr sync` (FTR-008).
//!
//! [`LocalCopy`] is a bare repository whose `refs/heads/main` only ever points at a verified,
//! complete commit. Everything fetched from an upstream first lands in the quarantine
//! ([`Incoming`], `<copy>/sigillr-incoming`), a bare repository that sees the copy's objects
//! through `objects/info/alternates`. Every object is hash-checked there, the signed chain is
//! verified there, and only then are the objects promoted into the copy (children before
//! parents) and the ref moved by compare-and-swap. Nothing in this module talks to the network.

use std::fs::File;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

pub use gix::ObjectId;
pub use gix::object::Kind;
use gix::objs::Write as _;
use gix::refs::Target;
use gix::refs::transaction::{Change, LogChange, PreviousValue, RefEdit, RefLog};
use sigillr_model::CommitId;

use crate::error::{StoreError, git};
use crate::reader::{MAIN, Reader};
use crate::sign::AllowedSigners;

/// The quarantine directory inside a copy.
pub const INCOMING_DIR: &str = "sigillr-incoming";
/// The sync lock file inside a copy; its presence alone does not make the directory non-empty.
pub const SYNC_LOCK_FILE: &str = "sigillr-sync.lock";
/// The sync state file inside a copy; its presence alone does not make the directory non-empty.
pub const STATE_FILE: &str = "sigillr-mirror.json";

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

/// fsync a directory, on Unix only.
fn sync_dir(_dir: &Path) {
    #[cfg(unix)]
    if let Ok(d) = File::open(_dir) {
        let _ = d.sync_all();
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

    fn repo(&self) -> Result<gix::Repository, StoreError> {
        Ok(self.repo.to_thread_local())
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
    pub fn rehash(&self, head: CommitId) -> Result<u64, StoreError> {
        let repo = self.repo()?;
        let mut seen: std::collections::HashSet<ObjectId> = std::collections::HashSet::new();
        let mut stack = vec![head.object_id()];
        while let Some(id) = stack.pop() {
            if !seen.insert(id) {
                continue;
            }
            let obj = repo
                .try_find_object(id)
                .map_err(|_| StoreError::ObjectMismatch { id: id.to_string() })?
                .ok_or_else(|| StoreError::MissingObject { id: id.to_string() })?;
            let actual =
                gix::objs::compute_hash(gix::hash::Kind::Sha1, obj.kind, &obj.data).map_err(git)?;
            if actual != id {
                return Err(StoreError::ObjectMismatch { id: id.to_string() });
            }
            match obj.kind {
                gix::object::Kind::Commit => {
                    let c = gix::objs::CommitRef::from_bytes(&obj.data, gix::hash::Kind::Sha1)
                        .map_err(git)?;
                    stack.push(c.tree());
                    stack.extend(c.parents());
                }
                gix::object::Kind::Tree => {
                    let t = gix::objs::TreeRef::from_bytes(&obj.data, gix::hash::Kind::Sha1)
                        .map_err(git)?;
                    for e in &t.entries {
                        if e.mode.is_commit() {
                            return Err(StoreError::Git(format!(
                                "tree {id} holds a gitlink; a registry has none"
                            )));
                        }
                        let child = e.oid.to_owned();
                        if !seen.contains(&child) {
                            stack.push(child);
                        }
                    }
                }
                gix::object::Kind::Blob => {}
                gix::object::Kind::Tag => {
                    return Err(StoreError::Git(format!(
                        "object {id} is a tag; a registry has none"
                    )));
                }
            }
        }
        Ok(seen.len() as u64)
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
        let repo = open_repo(&dir)?.into_sync();
        Ok(Incoming {
            path: dir,
            repo,
            packs: Mutex::new(Vec::new()),
        })
    }

    /// Copies each id in `order` from `incoming` into the copy's object store with
    /// `write_buf(kind, data)`. If the returned id differs from the expected one, that is
    /// `ObjectMismatch`. `order` is children before parents (blobs, then trees, then commits
    /// oldest first), so an interrupted promotion never leaves an object whose links are
    /// missing.
    pub fn promote(&self, incoming: &Incoming, order: &[ObjectId]) -> Result<(), StoreError> {
        let repo = self.repo()?;
        let src = incoming.repo.to_thread_local();
        for id in order {
            if repo.has_object(id) {
                continue;
            }
            let obj = src
                .try_find_object(*id)
                .map_err(git)?
                .ok_or_else(|| StoreError::MissingObject { id: id.to_string() })?;
            let written = repo.objects.write_buf(obj.kind, &obj.data).map_err(git)?;
            if written != *id {
                return Err(StoreError::ObjectMismatch { id: id.to_string() });
            }
        }
        Ok(())
    }

    /// Moves `refs/heads/main` from `expected` to `new`: `PreviousValue::MustNotExist` when
    /// `expected` is `None`, else `MustExistAndMatch(expected)`; a lost race is
    /// `NotFastForward`.
    pub fn advance(&self, expected: Option<CommitId>, new: CommitId) -> Result<(), StoreError> {
        let repo = self.repo()?;
        let previous = match expected {
            None => PreviousValue::MustNotExist,
            Some(e) => PreviousValue::MustExistAndMatch(Target::Object(e.object_id())),
        };
        let edit = RefEdit {
            change: Change::Update {
                log: LogChange {
                    mode: RefLog::AndReference,
                    force_create_reflog: false,
                    message: "sigillr sync: fast-forward".into(),
                },
                expected: previous,
                new: Target::Object(new.object_id()),
            },
            name: MAIN.try_into().map_err(git)?,
            deref: false,
        };
        let who = sync_signature();
        let mut time = gix::date::parse::TimeBuf::default();
        match repo.edit_references_as([edit], Some(who.to_ref(&mut time))) {
            Ok(_) => {
                sync_dir(&self.path.join("refs").join("heads"));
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
                    Err(git(e))
                }
            }
        }
    }

    /// A verifying reader over the copy, trusting exactly `trusted`.
    pub fn reader(&self, trusted: &AllowedSigners) -> Result<Reader, StoreError> {
        Reader::open(&self.path, trusted)
    }
}

/// The quarantine: fetched objects live here, visible to a reader through the alternates link,
/// until they are verified and promoted. Removed (`remove_dir_all`) on drop.
pub struct Incoming {
    path: PathBuf,
    repo: gix::ThreadSafeRepository,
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
        let repo = self.repo.to_thread_local();
        let Some(header) = repo.try_find_header(*id).map_err(git)? else {
            return Ok(None);
        };
        if header.size() > max_size {
            return Err(StoreError::ObjectTooLarge {
                id: id.to_string(),
                size: header.size(),
            });
        }
        let Some(obj) = repo
            .try_find_object(*id)
            .map_err(|_| StoreError::ObjectMismatch { id: id.to_string() })?
        else {
            return Ok(None);
        };
        let actual =
            gix::objs::compute_hash(gix::hash::Kind::Sha1, obj.kind, &obj.data).map_err(git)?;
        if actual != *id {
            return Err(StoreError::ObjectMismatch { id: id.to_string() });
        }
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
