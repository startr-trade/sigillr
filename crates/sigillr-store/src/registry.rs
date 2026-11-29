//! [`Registry`]: the only writer of the registry repository.
//!
//! One writer per repository, enforced by an exclusive lock on `<path>/sigillr.lock`; inside the
//! process, writes are serialised by a mutex. Every commit is signed with the service key and
//! moves `refs/heads/main` by compare-and-swap only: there is no reset, force, amend or delete.

use std::fs::{File, OpenOptions};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, RwLock};

use gix::ObjectId;
use gix::refs::Target;
use gix::refs::transaction::{Change, LogChange, PreviousValue, RefEdit, RefLog};
use sigillr_model::names;
use sigillr_model::{
    Bound, By, CommitId, Fingerprint, IdentityRecord, Issuer, KeyRecord, KeyStatus, KeyType,
    KeyUsage, Kind, Mapping, OpKind, Pseudonym, RestoreNotice, Revocation, UserId, to_yaml,
};
use time::OffsetDateTime;

use crate::checked::{self, CheckingOdb, Integrity};
use crate::edit::Edit;
use crate::error::{StoreError, git};
use crate::housekeeping::Housekeeping;
use crate::layout;
use crate::reader::{MAIN, Reader};
use crate::sign::{AllowedSigners, SignError, Signer};

/// The lock file a writer holds, inside the repository directory.
pub const LOCK_FILE: &str = "sigillr.lock";
/// The last verified commit, a local file inside the repository directory (never in git).
pub const VERIFIED_MARKER: &str = "sigillr-verified";

/// Where the registry is and how it is written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegistryConfig {
    /// The bare repository directory (`SIGILLR_REGISTRY_PATH`).
    pub path: PathBuf,
    /// The OpenSSH Ed25519 private key file (`SIGILLR_REGISTRY_SIGNING_KEY_FILE`).
    pub signing_key: PathBuf,
    /// An allowed-signers file of keys also trusted, for rotation; default none.
    pub extra_signers: Option<PathBuf>,
    /// This instance's `SIGILLR_PUBLIC_ORIGIN`; `init` records it and `open` checks it.
    pub origin: String,
    /// The committer host (the host of `SIGILLR_PUBLIC_ORIGIN`).
    pub committer_host: String,
    /// Housekeeping runs every this many commits (`SIGILLR_REGISTRY_GC_EVERY`).
    pub gc_every: u32,
}

/// A registration request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Register {
    /// The new user_id.
    pub user_id: UserId,
    /// Person or organisation.
    pub kind: Kind,
    /// The pseudonym, if any.
    pub pseudonym: Option<Pseudonym>,
    /// Tags (FEAT-047's rules).
    pub tags: Vec<String>,
    /// The first key.
    pub key: NewKey,
    /// The publication notice the user acknowledged (FEAT-037): pushes op 1 `acknowledge`.
    pub notice_version: Option<u32>,
}

/// A key to bind.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewKey {
    /// Its fingerprint.
    pub fingerprint: Fingerprint,
    /// The public key (PEM SPKI for X.509).
    pub public_key: String,
    /// `ecdsa-p256`, `ed25519`, …
    pub algorithm: String,
    /// X.509, SSH or OpenPGP.
    pub key_type: KeyType,
    /// Login or signing.
    pub usage: KeyUsage,
    /// Start of validity.
    pub not_before: OffsetDateTime,
    /// End of validity, if any.
    pub not_after: Option<OffsetDateTime>,
    /// The certificate's issuer.
    pub issuer: Issuer,
    /// OpenPGP signing subkeys.
    pub subkeys: Vec<Fingerprint>,
}

/// What a commit did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Committed {
    /// The new head.
    pub commit: CommitId,
    /// The head it replaced (its only parent).
    pub parent: CommitId,
    /// The identities it changed.
    pub changed: Vec<UserId>,
}

struct WriteState {
    /// The last head this registry verified or wrote.
    head: CommitId,
}

/// The registry writer. `Send + Sync`; writes are serialised inside.
pub struct Registry {
    cfg: RegistryConfig,
    reader: Reader,
    signer: Signer,
    write: Mutex<WriteState>,
    head: RwLock<CommitId>,
    housekeeping: Housekeeping,
    metrics: sigillr_telemetry::Metrics,
    _lock: WriterLock,
}

/// The writer's lock on `<path>/sigillr.lock`, released explicitly on drop.
///
/// The lock belongs to the open file description, not to this `File`. A child process forked
/// by any thread of this process (housekeeping's `git`, or `git --version` at open) holds a
/// copy of that description until it execs, so closing the file alone can leave the lock held
/// for a moment after the registry is dropped, and an immediate reopen then meets `Locked`.
/// Unlocking first releases it whoever else still holds the description.
struct WriterLock(File);

impl Drop for WriterLock {
    fn drop(&mut self) {
        let _ = self.0.unlock();
    }
}

impl std::fmt::Debug for Registry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Registry")
            .field("path", &self.cfg.path)
            .field("head", &self.head())
            .finish_non_exhaustive()
    }
}

fn load_signer(path: &Path) -> Result<Signer, StoreError> {
    Signer::load(path).map_err(|e| match e {
        SignError::Io(e) => StoreError::Io(e),
        _ => StoreError::Io(io::Error::new(
            io::ErrorKind::InvalidData,
            "signing key must be an OpenSSH Ed25519 key",
        )),
    })
}

fn trusted_signers(cfg: &RegistryConfig, signer: &Signer) -> Result<AllowedSigners, StoreError> {
    let mut trusted = AllowedSigners::service(signer.public_key());
    if let Some(extra) = &cfg.extra_signers {
        trusted.extend(AllowedSigners::read(extra)?);
    }
    Ok(trusted)
}

fn signature(cfg: &RegistryConfig, now: OffsetDateTime) -> gix::actor::Signature {
    gix::actor::Signature {
        name: "sigillr".into(),
        email: format!("registry@{}", cfg.committer_host).into(),
        time: gix::date::Time::new(now.unix_timestamp(), 0),
    }
}

/// The one place `refs/heads/main` is moved, in the registry and in a sync's local copy: a
/// compare-and-swap with a reflog entry. `expected` `None` means the ref must not exist yet, else
/// it must still point at `expected`. Callers only pass a `new` that descends from `expected`
/// (the registry commits on top of its head; a sync verifies the chain first, R-2), so every move
/// is a fast-forward.
pub(crate) fn move_main(
    repo: &gix::Repository,
    who: &gix::actor::Signature,
    expected: Option<ObjectId>,
    new: ObjectId,
    message: &str,
) -> Result<(), StoreError> {
    let expected = match expected {
        None => PreviousValue::MustNotExist,
        Some(e) => PreviousValue::MustExistAndMatch(Target::Object(e)),
    };
    let edit = RefEdit {
        change: Change::Update {
            log: LogChange {
                mode: RefLog::AndReference,
                force_create_reflog: true,
                message: message.into(),
            },
            expected,
            new: Target::Object(new),
        },
        name: MAIN.try_into().map_err(git)?,
        deref: false,
    };
    let mut time = gix::date::parse::TimeBuf::default();
    repo.edit_references_as([edit], Some(who.to_ref(&mut time)))
        .map_err(git)?;
    Ok(())
}

fn write_marker(path: &Path, head: CommitId) -> Result<(), StoreError> {
    let tmp = path.join(format!("{VERIFIED_MARKER}.tmp"));
    {
        let mut f = File::create(&tmp)?;
        io::Write::write_all(&mut f, format!("{head}\n").as_bytes())?;
        f.sync_all()?;
    }
    std::fs::rename(&tmp, path.join(VERIFIED_MARKER))?;
    sync_dir(path);
    Ok(())
}

fn read_marker(path: &Path) -> Option<CommitId> {
    std::fs::read_to_string(path.join(VERIFIED_MARKER))
        .ok()?
        .trim()
        .parse()
        .ok()
}

/// fsync a directory, on Unix only (elsewhere it is not supported).
fn sync_dir(_dir: &Path) {
    #[cfg(unix)]
    if let Ok(d) = File::open(_dir) {
        let _ = d.sync_all();
    }
}

/// fsync the loose object file of `id`, if the object is loose.
fn sync_object(objects: &Path, id: &gix::oid) {
    let hex = id.to_hex().to_string();
    let dir = objects.join(&hex[..2]);
    let file = dir.join(&hex[2..]);
    if file.is_file() {
        // through the handle the system allows (DEF-013): a read-only one on Unix, a writable
        // one elsewhere
        let _ = crate::clone::fsync_path(&file);
        sync_dir(&dir);
    }
}

fn message(kinds: &[OpKind], user_id: &UserId) -> String {
    let head = kinds.last().map_or("edit", |k| k.as_str());
    let mut m = format!("{head} {user_id}\n\n");
    for k in kinds {
        m.push_str(&format!("Sigillr-Op: {k}\nSigillr-User: {user_id}\n"));
    }
    m
}

impl Registry {
    /// Creates the registry in an empty or missing directory: a bare repository whose `main`
    /// holds one signed root commit (README, `.sigillr/format`, `.sigillr/allowed_signers`).
    pub fn init(cfg: &RegistryConfig) -> Result<CommitId, StoreError> {
        if cfg.path.exists() && std::fs::read_dir(&cfg.path)?.next().is_some() {
            return Err(StoreError::AlreadyInitialised);
        }
        let signer = load_signer(&cfg.signing_key)?;
        std::fs::create_dir_all(&cfg.path)?;
        gix::init_bare(&cfg.path).map_err(git)?;
        std::fs::write(cfg.path.join("HEAD"), format!("ref: {MAIN}\n"))?;
        // keep a reflog of main in this bare repository: every entry is a fast-forward (R-4)
        let config = cfg.path.join("config");
        let mut text = std::fs::read_to_string(&config)?;
        text.push_str("[core]\n\tlogAllRefUpdates = true\n");
        std::fs::write(&config, text)?;
        let repo = gix::open_opts(&cfg.path, gix::open::Options::isolated()).map_err(git)?;

        let signers = AllowedSigners::service(signer.public_key()).to_file();
        let files: [(&str, Vec<u8>); 3] = [
            (layout::README, layout::readme(&cfg.origin).into_bytes()),
            (
                layout::FORMAT,
                layout::format_file(&cfg.origin).into_bytes(),
            ),
            (layout::ALLOWED_SIGNERS, signers.into_bytes()),
        ];
        // every tree the editor reads, and the lookup below, go through the checked read
        let integrity = Integrity::default();
        let odb = CheckingOdb::new(&repo, &integrity);
        let mut editor =
            gix::objs::tree::Editor::new(gix::objs::Tree::empty(), &odb, gix::hash::Kind::Sha1);
        let objects = cfg.path.join("objects");
        for (path, bytes) in &files {
            let id = repo.write_blob(bytes).map_err(git)?.detach();
            sync_object(&objects, &id);
            editor
                .upsert(path.split('/'), gix::objs::tree::EntryKind::Blob, id)
                .map_err(|e| odb.into_error(e))?;
        }
        let tree = editor
            .write(|t| repo.write_object(t).map(|id| id.detach()))
            .map_err(git)?;
        sync_object(&objects, &tree);
        if let Some(e) = checked_entry(&repo, &integrity, tree, ".sigillr")? {
            sync_object(&objects, &e);
        }
        let now = OffsetDateTime::now_utc();
        let who = signature(cfg, now);
        let mut commit = gix::objs::Commit {
            tree,
            parents: Default::default(),
            author: who.clone(),
            committer: who.clone(),
            encoding: None,
            message: "init registry\n\nSigillr-Op: init\n".into(),
            extra_headers: Vec::new(),
        };
        signer
            .commit(&mut commit)
            .map_err(|e| StoreError::Git(e.to_string()))?;
        let id = repo.write_object(&commit).map_err(git)?.detach();
        sync_object(&objects, &id);
        move_main(&repo, &who, None, id, "sigillr: init")?;
        sync_ref(&cfg.path);
        let root = CommitId::new(id);
        write_marker(&cfg.path, root)?;
        Ok(root)
    }

    /// Opens the registry for writing: takes the lock, checks `.sigillr/format` and the
    /// instance origin, and verifies the chain from the `sigillr-verified` marker to head
    /// (R-3). It trusts the marker, which is on the volume: for tests, benches and tools. The
    /// service and the operator commands use [`Registry::open_at`]. It also sets the floor.
    pub fn open(cfg: &RegistryConfig) -> Result<Registry, StoreError> {
        Registry::open_with(cfg, None)
    }

    /// What the service and the operator commands open (DEF-008): as [`Registry::open`], but
    /// the head must be each of `floors` or a first-parent descendant of it
    /// ([`Reader::check_descends`]); the marker is not read. With no floors the whole chain is
    /// verified. The marker is still written, for the previous release.
    pub fn open_at(cfg: &RegistryConfig, floors: &[CommitId]) -> Result<Registry, StoreError> {
        Registry::open_with(cfg, Some(floors))
    }

    fn open_with(
        cfg: &RegistryConfig,
        floors: Option<&[CommitId]>,
    ) -> Result<Registry, StoreError> {
        if !cfg.path.join("HEAD").exists() {
            return Err(StoreError::NotInitialised);
        }
        let lock = OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(cfg.path.join(LOCK_FILE))?;
        match lock.try_lock() {
            Ok(()) => {}
            Err(std::fs::TryLockError::WouldBlock) => return Err(StoreError::Locked),
            Err(std::fs::TryLockError::Error(e)) => return Err(StoreError::Io(e)),
        }
        // held from here, so a refusal below releases it too
        let lock = WriterLock(lock);
        let signer = load_signer(&cfg.signing_key)?;
        let trusted = trusted_signers(cfg, &signer)?;
        let reader = Reader::open(&cfg.path, &trusted)?;
        let head = reader.head()?;
        let origin = reader.snapshot(head)?.origin()?;
        if origin != cfg.origin {
            return Err(StoreError::InstanceMismatch {
                registry: origin,
                configured: cfg.origin.clone(),
            });
        }
        let n = match floors {
            Some(floors) => reader.check_descends(floors, head)?,
            None => {
                let marker = read_marker(&cfg.path);
                let n = reader.verify_chain(marker, head)?;
                reader.check_descends(&[head], head)?;
                n
            }
        };
        tracing::info!(path = %cfg.path.display(), %head, verified = n, "registry opened");
        write_marker(&cfg.path, head)?;
        Ok(Registry {
            cfg: cfg.clone(),
            reader,
            signer,
            write: Mutex::new(WriteState { head }),
            head: RwLock::new(head),
            housekeeping: Housekeeping::new(&cfg.path, cfg.gc_every),
            metrics: sigillr_telemetry::Metrics::noop(),
            _lock: lock,
        })
    }

    /// Sets the recorders; until then nothing is recorded.
    pub fn set_metrics(&mut self, m: sigillr_telemetry::Metrics) {
        self.metrics = m;
    }

    /// The head this registry last verified or wrote.
    pub fn head(&self) -> CommitId {
        *self.head.read().unwrap_or_else(|p| p.into_inner())
    }

    /// Waits for a housekeeping pass in progress, if any.
    pub fn wait_for_housekeeping(&self) {
        self.housekeeping.wait();
    }

    /// The verifying reader over the same repository.
    pub fn reader(&self) -> &Reader {
        &self.reader
    }

    /// Its configuration.
    pub fn config(&self) -> &RegistryConfig {
        &self.cfg
    }

    /// Registers an identity with its first key, in one signed commit (R-1): `identity.yaml`
    /// (self-asserted, R-2), the key file, the fingerprint file, op 1 `acknowledge` when
    /// `notice_version` is given, and the `bind` op with its signature.
    pub fn register(&self, req: Register, now: OffsetDateTime) -> Result<Committed, StoreError> {
        let Register {
            user_id,
            kind,
            pseudonym,
            tags,
            key,
            notice_version,
        } = req;
        // the naming rules of FEAT-013: an email-like or otherwise refused name never reaches git
        let user_id = names::check_user_id(user_id.as_str()).map_err(StoreError::NameRefused)?;
        let pseudonym = match pseudonym {
            Some(p) => Some(names::check_pseudonym(p.as_str()).map_err(StoreError::NameRefused)?),
            None => None,
        };
        let uid = user_id.clone();
        self.commit(&user_id, now, move |e| {
            if e.identity().is_some() || e.snapshot().exists(&layout::identity_dir(&uid))? {
                return Err(StoreError::UserIdTaken(uid));
            }
            if let Some(owner) = e.snapshot().owner_of(&key.fingerprint)? {
                return Err(StoreError::KeyAlreadyBound { owner });
            }
            // IdentityRecord::new sets proofing and status (R-2); with no pseudonym the field is
            // cleared afterwards
            let record = match pseudonym {
                Some(p) => IdentityRecord::new(uid.clone(), kind, p, tags, now),
                None => {
                    let p = Pseudonym::from_registry(uid.as_str())
                        .map_err(|e| StoreError::Git(e.to_string()))?;
                    let mut r = IdentityRecord::new(uid.clone(), kind, p, tags, now);
                    r.pseudonym = None;
                    r
                }
            };
            e.put_identity(record)?;
            if let Some(v) = notice_version {
                let mut detail = Mapping::new();
                detail.insert("notice_version", v);
                e.push_op(OpKind::ACKNOWLEDGE, By::User, None, detail)?;
            }
            let seq = e.push_op(
                OpKind::BIND,
                By::User,
                Some(key.fingerprint),
                Mapping::new(),
            )?;
            e.put_key(KeyRecord {
                fingerprint: key.fingerprint,
                key_type: key.key_type,
                usage: key.usage,
                algorithm: key.algorithm,
                public_key: key.public_key,
                not_before: key.not_before,
                not_after: key.not_after,
                issuer: key.issuer,
                status: KeyStatus::Active,
                bound: Bound { at: now, op: seq },
                revoked: None,
                subkeys: key.subkeys,
            })
        })
    }

    /// Revokes one of the identity's keys: sets `status: revoked` and `revoked`, and pushes a
    /// `revoke` op (`detail.reason`, `detail.authorised_by` when given, `detail.issuer` for a
    /// CA), in one commit.
    pub fn revoke_key(
        &self,
        user_id: &UserId,
        fp: &Fingerprint,
        by: By,
        reason: &str,
        authorised_by: Option<&Fingerprint>,
        now: OffsetDateTime,
    ) -> Result<Committed, StoreError> {
        let committed = self.commit(user_id, now, |e| {
            if e.identity().is_none() {
                return Err(StoreError::UnknownIdentity(user_id.clone()));
            }
            let mut key = e.key(fp).cloned().ok_or(StoreError::UnknownKey(*fp))?;
            if key.status == KeyStatus::Revoked {
                return Err(StoreError::KeyAlreadyRevoked);
            }
            let mut detail = Mapping::new();
            detail.insert("reason", reason);
            if let Some(a) = authorised_by {
                detail.insert("authorised_by", a.to_string());
            }
            if by == By::Ca
                && let Issuer::Ca { dn } = &key.issuer
            {
                detail.insert("issuer", dn.as_str());
            }
            let seq = e.push_op(OpKind::REVOKE, by, Some(*fp), detail)?;
            key.status = KeyStatus::Revoked;
            key.revoked = Some(Revocation {
                at: now,
                by,
                reason: reason.to_owned(),
                op: seq,
            });
            e.put_key(key)
        })?;
        match by {
            By::User => self.metrics.revocation(sigillr_telemetry::RevokedBy::User),
            By::Ca => self.metrics.revocation(sigillr_telemetry::RevokedBy::Ca),
            _ => {}
        }
        Ok(committed)
    }

    /// The extension point every write goes through: under the write mutex, re-reads head and
    /// verifies any commit not yet seen, builds the edit with `f` against head, and writes one
    /// signed commit that moves head by compare-and-swap. If `f` fails nothing is written.
    pub fn commit(
        &self,
        user_id: &UserId,
        now: OffsetDateTime,
        f: impl FnOnce(&mut Edit<'_>) -> Result<(), StoreError>,
    ) -> Result<Committed, StoreError> {
        let mut state = self.write.lock().unwrap_or_else(|p| p.into_inner());
        // 1. old head; anything not seen is verified first (a tampered ref fails here)
        let old = self.reader.head()?;
        if old != state.head {
            self.reader.verify_chain(Some(state.head), old)?;
        }
        // 2. the edit, against Snapshot(old)
        let snap = self.reader.snapshot(old)?;
        let mut edit = Edit::new(&snap, &self.signer, user_id.clone(), now)?;
        f(&mut edit)?;
        let head_op = edit.pushed().last().map_or("edit", |k| k.as_str());
        let reflog = format!("sigillr: {head_op} {user_id}");
        let staged: Vec<(String, Vec<u8>)> = edit
            .staged()
            .iter()
            .map(|(p, b)| (p.clone(), b.clone()))
            .collect();
        let new = self.write_commit(
            &mut state,
            old,
            &staged,
            message(edit.pushed(), user_id),
            &reflog,
            now,
        )?;
        // 10. housekeeping, in the background and outside this mutex's work
        self.housekeeping.committed();
        Ok(Committed {
            commit: new,
            parent: old,
            changed: vec![user_id.clone()],
        })
    }

    /// Writes the restore notice (DEF-008) as one signed commit on the current head `T`:
    /// `.sigillr/restores/<seq:06>.yaml` (seq, at, origin, from, to = T) and its `.yaml.sig`
    /// (`Signer::op` over the exact file bytes), with the message "restore registry" and the
    /// `Sigillr-Op: restore`, `Sigillr-Restored-From` and `Sigillr-Restored-To` trailers. `seq`
    /// is one more than the notices at `T`. Returns the notice commit; `changed` is empty.
    pub fn write_restore_notice(
        &self,
        from: CommitId,
        at: OffsetDateTime,
    ) -> Result<Committed, StoreError> {
        let mut state = self.write.lock().unwrap_or_else(|p| p.into_inner());
        let old = self.reader.head()?;
        if old != state.head {
            self.reader.verify_chain(Some(state.head), old)?;
        }
        let snap = self.reader.snapshot(old)?;
        let seq = 1 + restore_count(&snap)?;
        let notice = RestoreNotice {
            seq,
            at,
            origin: snap.origin()?,
            from,
            to: old,
        };
        let bytes = to_yaml(&notice);
        let sig = self
            .signer
            .op(&bytes)
            .map_err(|e| StoreError::Git(e.to_string()))?;
        let staged = vec![
            (layout::restore_file(seq), bytes),
            (layout::restore_sig_file(seq), sig),
        ];
        let message = format!(
            "restore registry\n\nSigillr-Op: restore\nSigillr-Restored-From: {from}\n\
             Sigillr-Restored-To: {old}\n"
        );
        let new = self.write_commit(&mut state, old, &staged, message, "sigillr: restore", at)?;
        self.housekeeping.committed();
        Ok(Committed {
            commit: new,
            parent: old,
            changed: Vec::new(),
        })
    }

    /// A signed commit of `staged` on the head, with no checks of what it holds: for tests
    /// that forge registry content (DEF-008's notice tests).
    #[cfg(test)]
    pub(crate) fn forge_commit(
        &self,
        staged: &[(String, Vec<u8>)],
        message: String,
        now: OffsetDateTime,
    ) -> Result<CommitId, StoreError> {
        let mut state = self.write.lock().unwrap_or_else(|p| p.into_inner());
        let old = self.reader.head()?;
        self.write_commit(&mut state, old, staged, message, "sigillr: test", now)
    }

    /// The service signer, for tests that sign forged content.
    #[cfg(test)]
    pub(crate) fn signer_for_tests(&self) -> &Signer {
        &self.signer
    }

    /// Steps 3 to 9 of [`Registry::commit`], shared with the restore notice: the staged blobs
    /// and the tree on `old`'s tree, the signed commit, the compare-and-swap of main, the
    /// fsync of the ref, and the marker. Called with the write mutex held (`state`).
    fn write_commit(
        &self,
        state: &mut WriteState,
        old: CommitId,
        staged: &[(String, Vec<u8>)],
        message: String,
        reflog: &str,
        now: OffsetDateTime,
    ) -> Result<CommitId, StoreError> {
        // 3-4. blobs (records and ops serialised and signed as staged), then the tree
        // every object this reads (the base commit, the trees the editor loads, the directory
        // lookups) is checked: the edit never builds on, or signs over, an altered tree
        let repo = self.reader.write_repo();
        let integrity = self.reader.integrity();
        let objects = self.cfg.path.join("objects");
        let old_commit =
            checked::find_kind(&repo, old.object_id(), gix::object::Kind::Commit, integrity)?;
        let base_tree = gix::objs::CommitRef::from_bytes(&old_commit, gix::hash::Kind::Sha1)
            .map_err(git)?
            .tree();
        let root_bytes = checked::find_kind(&repo, base_tree, gix::object::Kind::Tree, integrity)?;
        let root: gix::objs::Tree =
            gix::objs::TreeRef::from_bytes(&root_bytes, gix::hash::Kind::Sha1)
                .map_err(git)?
                .into();
        let odb = CheckingOdb::new(&repo, integrity);
        let mut editor = gix::objs::tree::Editor::new(root, &odb, gix::hash::Kind::Sha1);
        let mut dirs: Vec<&str> = Vec::new();
        for (path, bytes) in staged {
            let id = repo.write_blob(bytes).map_err(git)?.detach();
            sync_object(&objects, &id);
            editor
                .upsert(
                    path.as_str().split('/'),
                    gix::objs::tree::EntryKind::Blob,
                    id,
                )
                .map_err(|e| odb.into_error(e))?;
            let mut p = path.as_str();
            while let Some((d, _)) = p.rsplit_once('/') {
                dirs.push(d);
                p = d;
            }
        }
        let tree = editor
            .write(|t| repo.write_object(t).map(|id| id.detach()))
            .map_err(git)?;
        sync_object(&objects, &tree);
        dirs.sort_unstable();
        dirs.dedup();
        for d in dirs {
            if let Some(e) = checked_entry(&repo, integrity, tree, d)? {
                sync_object(&objects, &e);
            }
        }
        // 5-6. the commit, signed
        let who = signature(&self.cfg, now);
        let mut commit = gix::objs::Commit {
            tree,
            parents: std::iter::once(old.object_id()).collect(),
            author: who.clone(),
            committer: who.clone(),
            encoding: None,
            message: message.into(),
            extra_headers: Vec::new(),
        };
        self.signer
            .commit(&mut commit)
            .map_err(|e| StoreError::Git(e.to_string()))?;
        let id = repo.write_object(&commit).map_err(git)?.detach();
        sync_object(&objects, &id);
        // 7. compare-and-swap of refs/heads/main (R-4)
        if let Err(e) = move_main(&repo, &who, Some(old.object_id()), id, reflog) {
            let found = self.reader.head()?;
            if found != old {
                return Err(StoreError::NotFastForward {
                    expected: old,
                    found,
                });
            }
            return Err(e);
        }
        // 8. durability, then the floor (DEF-008)
        sync_ref(&self.cfg.path);
        let new = CommitId::new(id);
        self.reader.advance_floor_written(old, new)?;
        // 9. the verified marker (still written for the previous release; only `open` reads it)
        state.head = new;
        *self.head.write().unwrap_or_else(|p| p.into_inner()) = new;
        write_marker(&self.cfg.path, new)?;
        Ok(new)
    }
}

/// How many restore notices (`.sigillr/restores/*.yaml`) `snap` holds.
pub(crate) fn restore_count(snap: &crate::reader::Snapshot) -> Result<u32, StoreError> {
    let n = snap
        .list(snap.subtree(layout::RESTORES)?)?
        .iter()
        .filter(|(name, _)| name.ends_with(".yaml"))
        .count();
    Ok(u32::try_from(n).unwrap_or(u32::MAX))
}

/// The id of the entry at `path` under the tree `root`, walked one checked tree per component
/// (as `Snapshot::entry` does); `None` if a component is missing or not a tree.
fn checked_entry(
    repo: &gix::Repository,
    integrity: &Integrity,
    root: ObjectId,
    path: &str,
) -> Result<Option<ObjectId>, StoreError> {
    let mut id = root;
    let mut parts = path.split('/').filter(|p| !p.is_empty()).peekable();
    while let Some(name) = parts.next() {
        let bytes = checked::find_kind(repo, id, gix::object::Kind::Tree, integrity)?;
        let tree = gix::objs::TreeRef::from_bytes(&bytes, gix::hash::Kind::Sha1).map_err(git)?;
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

/// fsync the ref file and its reflog.
fn sync_ref(path: &Path) {
    for p in [path.join(MAIN), path.join("logs").join(MAIN)] {
        if p.is_file() {
            // through the handle the system allows (DEF-013)
            let _ = crate::clone::fsync_path(&p);
        }
    }
    sync_dir(&path.join("refs/heads"));
}

#[cfg(test)]
pub(crate) mod tests {
    use sigillr_model::{IdentityRecord, Kind, Pseudonym};
    use sigillr_testkit::tamper;

    use super::*;

    /// A fresh registry: its directory, configuration and the open writer.
    pub(crate) fn fresh() -> (tempfile::TempDir, RegistryConfig, Registry) {
        let dir = tempfile::tempdir().expect("tempdir");
        let key = dir.path().join("key");
        sigillr_testkit::write_ed25519_key(&key);
        let cfg = RegistryConfig {
            path: dir.path().join("registry.git"),
            signing_key: key,
            extra_signers: None,
            origin: "https://sigillr.test".to_owned(),
            committer_host: "sigillr.test".to_owned(),
            gc_every: 1000,
        };
        Registry::init(&cfg).expect("init");
        let reg = Registry::open(&cfg).expect("open");
        (dir, cfg, reg)
    }

    /// Commits a bare identity record for `name`.
    pub(crate) fn add(reg: &Registry, name: &str) -> Result<Committed, StoreError> {
        let now = OffsetDateTime::from_unix_timestamp(1_795_000_000).expect("time");
        let uid = UserId::from_registry(name).expect("user id");
        let p = Pseudonym::from_registry(name).expect("pseudonym");
        let u = uid.clone();
        reg.commit(&uid, now, move |e| {
            e.put_identity(IdentityRecord::new(u, Kind::Person, p, Vec::new(), now))
        })
    }

    /// An unsigned commit over `parent`'s tree, written raw into the repository.
    fn unsigned_on(path: &std::path::Path, parent: CommitId) -> CommitId {
        use gix::objs::Write as _;
        let repo = gix::open_opts(path, gix::open::Options::isolated()).expect("open");
        let tree = repo
            .find_commit(parent.object_id())
            .expect("parent")
            .tree_id()
            .expect("tree");
        let body = format!(
            "tree {tree}\nparent {parent}\nauthor x <x> 0 +0000\ncommitter x <x> 0 +0000\n\nforeign\n"
        );
        CommitId::new(
            repo.objects
                .write_buf(gix::object::Kind::Commit, body.as_bytes())
                .expect("write"),
        )
    }

    #[test]
    fn open_at_refuses_head_behind_floor() {
        let (_dir, cfg, reg) = fresh();
        let c1 = add(&reg, "alice-1").expect("alice").commit;
        let c2 = add(&reg, "bob-2").expect("bob").commit;
        drop(reg);
        tamper::rewind_main(&cfg.path, c1);
        match Registry::open_at(&cfg, &[c2]) {
            Err(StoreError::RolledBack { recorded, head }) => {
                assert_eq!((recorded, head), (c2, c1))
            }
            other => panic!("expected RolledBack, got {other:?}"),
        }
        // the refusal released the lock; with the record at c1 it opens
        let reg = Registry::open_at(&cfg, &[c1]).expect("open at c1");
        assert_eq!(reg.reader().floor(), Some(c1));
    }

    #[test]
    fn open_at_ignores_marker() {
        let (_dir, cfg, reg) = fresh();
        let c1 = add(&reg, "alice-1").expect("alice").commit;
        drop(reg);
        // an unsigned commit at head, and the marker moved to it
        let foreign = unsigned_on(&cfg.path, c1);
        tamper::rewind_main(&cfg.path, foreign);
        // open trusts the marker and verifies nothing …
        let reg = Registry::open(&cfg).expect("open trusts the marker");
        drop(reg);
        // … open_at verifies from its floors, never from the marker
        match Registry::open_at(&cfg, &[c1]) {
            Err(StoreError::Unsigned(c)) => assert_eq!(c, foreign),
            other => panic!("expected Unsigned, got {other:?}"),
        }
    }

    #[test]
    fn commit_refuses_after_ref_moved_back() {
        let (_dir, cfg, reg) = fresh();
        let c1 = add(&reg, "alice-1").expect("alice").commit;
        let c2 = add(&reg, "bob-2").expect("bob").commit;
        tamper::rewind_main(&cfg.path, c1);
        match add(&reg, "carol-3") {
            Err(StoreError::RolledBack { recorded, head }) => {
                assert_eq!((recorded, head), (c2, c1))
            }
            other => panic!("expected RolledBack, got {other:?}"),
        }
        // nothing was written: the ref is where it was moved, and the next write is refused
        assert_eq!(
            std::fs::read_to_string(cfg.path.join("refs/heads/main"))
                .expect("ref")
                .trim(),
            c1.to_string()
        );
        assert!(matches!(
            add(&reg, "dave-4"),
            Err(StoreError::NotVerified { .. })
        ));
    }

    #[test]
    fn write_restore_notice_writes_two_files_and_signs() {
        let (_dir, cfg, reg) = fresh();
        let c1 = add(&reg, "alice-1").expect("alice").commit;
        let c2 = add(&reg, "bob-2").expect("bob").commit;
        let at = OffsetDateTime::from_unix_timestamp(1_795_000_200).expect("time");
        let n = reg.write_restore_notice(c1, at).expect("notice");
        assert_eq!(n.parent, c2);
        assert!(n.changed.is_empty());
        assert_eq!(reg.head(), n.commit);
        assert_eq!(reg.reader().head().expect("head"), n.commit);
        // one signed commit on c2
        assert_eq!(
            reg.reader()
                .verify_chain(Some(c2), n.commit)
                .expect("chain"),
            1
        );
        let (_, parents, message) = reg.reader().commit_parts(n.commit).expect("commit");
        assert_eq!(parents, vec![c2.object_id()]);
        assert_eq!(
            String::from_utf8(message).expect("utf-8"),
            format!(
                "restore registry\n\nSigillr-Op: restore\nSigillr-Restored-From: {c1}\n\
                 Sigillr-Restored-To: {c2}\n"
            )
        );
        // the two files: the notice, and its signature over the exact bytes
        let snap = reg.reader().snapshot(n.commit).expect("snapshot");
        let bytes = snap
            .read(&layout::restore_file(1))
            .expect("read")
            .expect("notice");
        let sig = snap
            .read(&layout::restore_sig_file(1))
            .expect("read")
            .expect("sig");
        let notice: RestoreNotice = sigillr_model::from_yaml(&bytes).expect("parse");
        assert_eq!(
            notice,
            RestoreNotice {
                seq: 1,
                at,
                origin: cfg.origin.clone(),
                from: c1,
                to: c2
            }
        );
        reg.reader()
            .trusted()
            .verify(crate::sign::OP_NAMESPACE, &bytes, &sig)
            .expect("the notice is signed");
        assert_eq!(
            snap.list(snap.subtree(layout::RESTORES).expect("dir"))
                .expect("list")
                .len(),
            2
        );
        // the identities are untouched
        let before = reg.reader().snapshot(c2).expect("snapshot");
        assert_eq!(
            before.subtree(layout::IDENTITIES).expect("ids"),
            snap.subtree(layout::IDENTITIES).expect("ids")
        );
    }

    #[test]
    fn commit_refuses_substituted_base_tree() {
        let (_dir, cfg, reg) = fresh();
        let c1 = add(&reg, "alice-1").expect("alice").commit;
        let c2 = add(&reg, "bob-2").expect("bob").commit;
        let root = reg.reader().root(c2).expect("root").object_id();
        // the head's `identities` tree, replaced with the one of the commit before
        let now = tamper::blob_at(&cfg.path, c2, layout::IDENTITIES);
        let before = tamper::blob_at(&cfg.path, c1, layout::IDENTITIES);
        tamper::substitute(&cfg.path, &now, &before);
        let objects_before = count_loose(&cfg.path);
        match add(&reg, "carol-3") {
            Err(StoreError::ObjectMismatch { id }) => assert_eq!(id, now.to_string()),
            Err(e) => panic!("expected ObjectMismatch, got {e:?}"),
            Ok(c) => panic!("a commit was built on an altered tree: {}", c.commit),
        }
        // the checked head refuses now (not verified); the ref itself is unchanged
        let bare = Reader::open(&cfg.path, reg.reader().trusted()).expect("reader");
        assert_eq!(bare.head().expect("head"), c2, "head unchanged");
        assert_eq!(reg.head(), c2);
        // no new commit object was written
        let new_commits = loose_ids(&cfg.path)
            .into_iter()
            .filter(|id| {
                let r = gix::open_opts(&cfg.path, gix::open::Options::isolated()).expect("open");
                r.find_header(*id)
                    .is_ok_and(|h| h.kind() == gix::object::Kind::Commit)
                    && *id != c1.object_id()
                    && *id != c2.object_id()
                    && *id != root
            })
            .count();
        assert_eq!(new_commits, 0);
        assert!(count_loose(&cfg.path) >= objects_before);
        // and the writer is not verified from now on
        assert!(matches!(
            add(&reg, "dave-4"),
            Err(StoreError::NotVerified { .. })
        ));
    }

    #[test]
    fn open_refuses_substituted_commit_after_marker() {
        let (_dir, cfg, reg) = fresh();
        let c1 = add(&reg, "alice-1").expect("alice").commit;
        drop(reg);
        // a commit after the marker, by another writer of the same key: reopen it later
        let reg = Registry::open(&cfg).expect("reopen");
        let c2 = add(&reg, "bob-2").expect("bob").commit;
        let c3 = add(&reg, "carol-3").expect("carol").commit;
        drop(reg);
        // the marker back at c1, so c2 and c3 are verified again on open; c2's file replaced
        // with c3's (validly signed, and its parent is c2: unchecked, the walk would loop)
        write_marker(&cfg.path, c1).expect("marker");
        tamper::substitute(&cfg.path, &c2.object_id(), &c3.object_id());
        match Registry::open(&cfg) {
            Err(StoreError::ObjectMismatch { id }) => assert_eq!(id, c2.to_string()),
            Err(e) => panic!("expected ObjectMismatch, got {e:?}"),
            Ok(_) => panic!("opened over a substituted commit"),
        }
        assert_eq!(read_marker(&cfg.path), Some(c1), "the marker is not moved");
    }

    fn loose_ids(path: &Path) -> Vec<ObjectId> {
        let mut out = Vec::new();
        for d in std::fs::read_dir(path.join("objects")).expect("objects") {
            let d = d.expect("entry");
            let name = d.file_name().to_string_lossy().into_owned();
            if name.len() != 2 {
                continue;
            }
            for f in std::fs::read_dir(d.path()).expect("fan-out") {
                let f = f.expect("file").file_name().to_string_lossy().into_owned();
                if let Ok(id) = ObjectId::from_hex(format!("{name}{f}").as_bytes()) {
                    out.push(id);
                }
            }
        }
        out
    }

    fn count_loose(path: &Path) -> usize {
        loose_ids(path).len()
    }
}
