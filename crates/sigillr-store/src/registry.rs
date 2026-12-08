//! [`Registry`]: the only writer of the registry repository.
//!
//! One writer per repository, enforced by an exclusive lock on `<path>/sigillr.lock`; inside the
//! process, writes are serialised by a mutex. Every commit is signed with the service key and
//! moves `refs/heads/main` by compare-and-swap only: there is no reset, force, amend or delete.

use std::fs::{File, OpenOptions};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use gix::ObjectId;
use gix::refs::Target;
use gix::refs::transaction::{Change, LogChange, PreviousValue, RefEdit, RefLog};
use sigillr_model::names;
use sigillr_model::{
    Bound, By, CommitId, Fingerprint, IdentityRecord, Issuer, KeyRecord, KeyStatus, KeyType,
    KeyUsage, Kind, LifecyclePolicy, Mapping, OpKind, OpSeq, Pseudonym, RestoreNotice, Revocation,
    UserId, to_yaml,
};
use sigillr_telemetry::Progress;
use time::OffsetDateTime;

use crate::checked::{self, CheckingOdb, Integrity};
use crate::edit::Edit;
use crate::error::{StoreError, git};
use crate::layout;
use crate::pack::{PackPolicy, PackReport, Packer};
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
    /// Commits between registry packing passes (`SIGILLR_REGISTRY_GC_EVERY`); 0 starts none.
    pub gc_every: u32,
    /// How the registry is packed (DEF-026).
    pub pack: PackPolicy,
}

/// The name rules an upheld appeal overrides for one registration (FEAT-048): at most one
/// refusal reason per field. The default allows nothing, which is [`Registry::register`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Allow {
    /// The rule the user_id may break.
    pub user_id: Option<names::Reason>,
    /// The rule the pseudonym may break.
    pub pseudonym: Option<names::Reason>,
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
    /// The new key's binding end (FTR-022), written into its key record.
    pub binding_until: Option<OffsetDateTime>,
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

pub(crate) struct WriteState {
    /// The last head this registry verified or wrote.
    head: CommitId,
}

/// The registry writer. `Send + Sync`; writes are serialised inside.
pub struct Registry {
    cfg: RegistryConfig,
    reader: Reader,
    signer: Signer,
    write: Arc<Mutex<WriteState>>,
    head: RwLock<CommitId>,
    packer: Arc<Packer>,
    metrics: sigillr_telemetry::Metrics,
    /// How every written object, ref and their directories are synced: `fsync_path`, or a
    /// test's injected function.
    sync: SharedSync,
    /// Set by the first failed sync (DEF-014), of a commit or of a pack: from then on every
    /// write is refused until the registry is opened again (the service restarted); reads go on.
    stopped: Arc<AtomicBool>,
    _lock: WriterLock,
}

/// The sync the writer uses for each path it makes durable (DEF-014).
#[cfg(any(test, feature = "test-hooks"))]
pub(crate) type SyncFn = Box<dyn Fn(&Path) -> io::Result<()> + Send + Sync>;
/// The same sync, shared between the writer and the packer.
pub(crate) type SharedSync = Arc<dyn Fn(&Path) -> io::Result<()> + Send + Sync>;

/// The refusal of every write after a failed sync.
pub(crate) const STOPPED: &str =
    "registry writes are stopped after a failed sync; check the disk and restart the service";

/// The writer's lock on `<path>/sigillr.lock`, released explicitly on drop.
///
/// The lock belongs to the open file description, not to this `File`. A child process forked
/// by any thread of this process holds a
/// copy of that description until it execs, so closing the file alone can leave the lock held
/// for a moment after the registry is dropped, and an immediate reopen then meets `Locked`.
/// Unlocking first releases it whoever else still holds the description.
struct WriterLock(File);

impl Drop for WriterLock {
    fn drop(&mut self) {
        let _ = self.0.unlock();
    }
}

impl Drop for Registry {
    /// A background packing pass ends before the writer's lock is released.
    fn drop(&mut self) {
        self.packer.wait();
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

fn write_marker(
    sync: &dyn Fn(&Path) -> io::Result<()>,
    path: &Path,
    head: CommitId,
) -> Result<(), StoreError> {
    let tmp = path.join(format!("{VERIFIED_MARKER}.tmp"));
    {
        let mut f = File::create(&tmp)?;
        io::Write::write_all(&mut f, format!("{head}\n").as_bytes())?;
    }
    sync(&tmp)?;
    std::fs::rename(&tmp, path.join(VERIFIED_MARKER))?;
    // best effort: the commit is durable by now, and a stale marker only lengthens the next
    // `open`'s verification (DEF-014)
    let _ = sync(path);
    Ok(())
}

fn read_marker(path: &Path) -> Option<CommitId> {
    std::fs::read_to_string(path.join(VERIFIED_MARKER))
        .ok()?
        .trim()
        .parse()
        .ok()
}

/// `sync(path)`, its error naming the path.
fn sync_at(sync: &dyn Fn(&Path) -> io::Result<()>, path: &Path) -> io::Result<()> {
    sync(path).map_err(|e| io::Error::new(e.kind(), format!("sync {}: {e}", path.display())))
}

/// fsync the loose object file of `id` and its fan-out directory, if the object is loose; an
/// object that is packed or not present is skipped. A failed sync is returned (DEF-014).
fn sync_object(
    sync: &dyn Fn(&Path) -> io::Result<()>,
    objects: &Path,
    id: &gix::oid,
) -> io::Result<()> {
    let hex = id.to_hex().to_string();
    let dir = objects.join(&hex[..2]);
    let file = dir.join(&hex[2..]);
    if file.is_file() {
        // `fsync_path` syncs through the handle the system allows (DEF-013): a read-only one
        // on Unix, a writable one elsewhere; a directory only on Unix
        sync_at(sync, &file)?;
        sync_at(sync, &dir)?;
    }
    Ok(())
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
        Registry::init_with(cfg, &crate::clone::fsync_path)
    }

    /// [`Registry::init`] with the sync it uses for every object and the ref. A failed sync
    /// fails the init and leaves the half-made directory, which the next `init` refuses as
    /// already initialised: the error says to remove it and run again.
    pub(crate) fn init_with(
        cfg: &RegistryConfig,
        sync: &dyn Fn(&Path) -> io::Result<()>,
    ) -> Result<CommitId, StoreError> {
        let sync = |p: &Path| {
            sync(p).map_err(|e| {
                io::Error::new(
                    e.kind(),
                    format!(
                        "{e}; the registry at {} is incomplete: remove the directory and run init again",
                        cfg.path.display()
                    ),
                )
            })
        };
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
            sync_object(&sync, &objects, &id)?;
            editor
                .upsert(path.split('/'), gix::objs::tree::EntryKind::Blob, id)
                .map_err(|e| odb.into_error(e))?;
        }
        let tree = editor
            .write(|t| repo.write_object(t).map(|id| id.detach()))
            .map_err(git)?;
        sync_object(&sync, &objects, &tree)?;
        if let Some(e) = checked_entry(&repo, &integrity, tree, ".sigillr")? {
            sync_object(&sync, &objects, &e)?;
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
        sync_object(&sync, &objects, &id)?;
        move_main(&repo, &who, None, id, "sigillr: init")?;
        sync_ref(&sync, &cfg.path)?;
        let root = CommitId::new(id);
        write_marker(&crate::clone::fsync_path, &cfg.path, root)?;
        Ok(root)
    }

    /// Opens the registry for writing: takes the lock, checks `.sigillr/format` and the
    /// instance origin, and verifies the chain from the `sigillr-verified` marker to head
    /// (R-3). It trusts the marker, which is on the volume: for tests, benches and tools. The
    /// service and the operator commands use [`Registry::open_at`]. It also sets the floor.
    pub fn open(cfg: &RegistryConfig) -> Result<Registry, StoreError> {
        Registry::open_with(cfg, None, None)
    }

    /// What the service and the operator commands open (DEF-008): as [`Registry::open`], but
    /// the head must be each of `floors` or a first-parent descendant of it
    /// ([`Reader::check_descends`]); the marker is not read. With no floors the whole chain is
    /// verified. The marker is still written, for the previous release.
    pub fn open_at(cfg: &RegistryConfig, floors: &[CommitId]) -> Result<Registry, StoreError> {
        Registry::open_with(cfg, Some(floors), None)
    }

    /// As [`Registry::open_at`], counting each commit the open verifies on `progress` (FTR-024);
    /// the registry's reader and its clones keep counting on it.
    pub fn open_at_with(
        cfg: &RegistryConfig,
        floors: &[CommitId],
        progress: Progress,
    ) -> Result<Registry, StoreError> {
        Registry::open_with(cfg, Some(floors), Some(progress))
    }

    fn open_with(
        cfg: &RegistryConfig,
        floors: Option<&[CommitId]>,
        progress: Option<Progress>,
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
        let mut reader = Reader::open(&cfg.path, &trusted)?;
        if let Some(p) = progress {
            reader = reader.with_progress(p);
        }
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
        write_marker(&crate::clone::fsync_path, &cfg.path, head)?;
        let write = Arc::new(Mutex::new(WriteState { head }));
        let sync: SharedSync = Arc::new(crate::clone::fsync_path);
        let stopped = Arc::new(AtomicBool::new(false));
        let packer = Arc::new(Packer::new(
            &cfg.path,
            cfg.pack.clone(),
            cfg.gc_every,
            reader.clone(),
            Arc::clone(&write),
            Arc::clone(&sync),
            Arc::clone(&stopped),
        ));
        Ok(Registry {
            cfg: cfg.clone(),
            reader,
            signer,
            write,
            head: RwLock::new(head),
            packer,
            metrics: sigillr_telemetry::Metrics::noop(),
            sync,
            stopped,
            _lock: lock,
        })
    }

    /// Replaces the sync the writer uses (the test seam of DEF-014).
    #[cfg(any(test, feature = "test-hooks"))]
    pub(crate) fn with_sync(mut self, f: SyncFn) -> Self {
        self.sync = Arc::from(f);
        self.packer.wait();
        Arc::get_mut(&mut self.packer)
            .expect("no packing pass holds the packer")
            .sync = Arc::clone(&self.sync);
        self
    }

    /// The same registry with every sync a no-op (DEF-050): for tests that fill a registry and
    /// do not test durability. Only with the `test-hooks` feature, never in a release build.
    #[cfg(feature = "test-hooks")]
    #[doc(hidden)]
    pub fn without_fsync(self) -> Self {
        self.with_sync(Box::new(|_| Ok(())))
    }

    /// The packer, for its test-only records.
    #[cfg(test)]
    pub(crate) fn packer_for_tests(&self) -> &Packer {
        &self.packer
    }

    /// Passes a sync's result on; a failure stops every later write until the registry is
    /// opened again (DEF-014 R-4), and is logged once here.
    fn synced(&self, r: io::Result<()>) -> Result<(), StoreError> {
        r.map_err(|e| {
            self.stopped.store(true, Ordering::SeqCst);
            tracing::error!(error = %e, "registry sync failed: writes stopped until restart");
            StoreError::Io(e)
        })
    }

    /// The refusal of a write once a sync has failed; checked under the write mutex.
    fn check_not_stopped(&self) -> Result<(), StoreError> {
        if self.stopped.load(Ordering::SeqCst) {
            return Err(StoreError::Io(io::Error::other(STOPPED)));
        }
        Ok(())
    }

    /// Sets the recorders; until then nothing is recorded.
    pub fn set_metrics(&mut self, m: sigillr_telemetry::Metrics) {
        self.packer.set_metrics(m.clone());
        self.metrics = m;
    }

    /// The head this registry last verified or wrote.
    pub fn head(&self) -> CommitId {
        *self.head.read().unwrap_or_else(|p| p.into_inner())
    }

    /// One packing pass (DEF-026), synchronously on the calling thread. Returns `busy` at once
    /// if a pass is running. Never call it from a thread that holds the write lock (commit's
    /// closure).
    pub fn housekeep(&self) -> Result<PackReport, StoreError> {
        self.packer.pass()
    }

    /// Starts one packing pass on a background thread unless one is running.
    pub fn housekeep_in_background(&self) {
        self.packer.in_background();
    }

    /// Waits for a background packing pass in progress, if any.
    pub fn wait_for_housekeeping(&self) {
        self.packer.wait();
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
        self.register_allowing(req, now, Allow::default())
    }

    /// [`Registry::register`], with the one name rule per field that an upheld appeal
    /// overrode skipped (FEAT-048); every other rule still applies, and hidden characters and
    /// the user_id grammar are never skipped.
    pub fn register_allowing(
        &self,
        req: Register,
        now: OffsetDateTime,
        allow: Allow,
    ) -> Result<Committed, StoreError> {
        let Register {
            user_id,
            kind,
            pseudonym,
            tags,
            key,
            notice_version,
            binding_until,
        } = req;
        // the naming rules of FEAT-013: an email-like or otherwise refused name never reaches git
        let user_id = match &allow.user_id {
            Some(r) => names::check_user_id_allowing(user_id.as_str(), r),
            None => names::check_user_id(user_id.as_str()),
        }
        .map_err(StoreError::NameRefused)?;
        let pseudonym = match pseudonym {
            Some(p) => Some(
                match &allow.pseudonym {
                    Some(r) => names::check_pseudonym_allowing(p.as_str(), r),
                    None => names::check_pseudonym(p.as_str()),
                }
                .map_err(StoreError::NameRefused)?,
            ),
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
                binding_until,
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
            revoke_in(e, fp, by, reason, authorised_by).map(|_| ())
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
        // DEF-027: the time this commit holds the writer, from here (the mutex held) to return.
        let started = std::time::Instant::now();
        let mut refused = false;
        let result: Result<(CommitId, CommitId, usize), StoreError> = (|| {
            self.check_not_stopped()?;
            // 1. old head; anything not seen is verified first (a tampered ref fails here)
            let old = self.reader.head()?;
            if old != state.head {
                self.reader.verify_chain(Some(state.head), old)?;
            }
            // 2. the edit, against Snapshot(old)
            let snap = self.reader.snapshot(old)?;
            let mut edit = Edit::new(&snap, &self.signer, user_id.clone(), now)?;
            f(&mut edit).inspect_err(|_| refused = true)?;
            let head_op = edit.pushed().last().map_or("edit", |k| k.as_str());
            let reflog = format!("sigillr: {head_op} {user_id}");
            let staged: Vec<(String, Vec<u8>)> = edit
                .staged()
                .iter()
                .map(|(p, b)| (p.clone(), b.clone()))
                .collect();
            let removed: Vec<String> = edit.removed().iter().cloned().collect();
            let new = self.write_commit(
                &mut state,
                old,
                &staged,
                &removed,
                message(edit.pushed(), user_id),
                &reflog,
                now,
            )?;
            Ok((new, old, staged.len()))
        })();
        // A commit `f` refused wrote nothing and is not timed.
        if !refused {
            self.record_commit(started.elapsed(), result.as_ref().map(|r| r.2));
        }
        let (new, old, _) = result?;
        // 10. packing, in the background and outside this mutex's work
        self.packer.committed();
        Ok(Committed {
            commit: new,
            parent: old,
            changed: vec![user_id.clone()],
        })
    }

    /// Records a finished commit's hold on the writer (DEF-027): the histogram
    /// `sigillr.registry.commit.duration` by result, and a DEBUG line with `took_ms` and
    /// `objects` (the staged blobs written).
    fn record_commit(&self, took: std::time::Duration, outcome: Result<usize, &StoreError>) {
        let took_ms = took.as_secs_f64() * 1000.0;
        match outcome {
            Ok(objects) => {
                self.metrics
                    .registry_commit(took, sigillr_telemetry::CommitResult::Committed);
                tracing::debug!(took_ms, objects, "registry commit");
            }
            Err(e) => {
                self.metrics
                    .registry_commit(took, sigillr_telemetry::CommitResult::Failed);
                tracing::debug!(took_ms, error = %e, "registry commit failed");
            }
        }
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
        let started = std::time::Instant::now();
        let result: Result<(CommitId, CommitId, usize), StoreError> = (|| {
            self.check_not_stopped()?;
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
            let new = self.write_commit(
                &mut state,
                old,
                &staged,
                &[],
                message,
                "sigillr: restore",
                at,
            )?;
            Ok((new, old, staged.len()))
        })();
        self.record_commit(started.elapsed(), result.as_ref().map(|r| r.2));
        let (new, old, _) = result?;
        self.packer.committed();
        Ok(Committed {
            commit: new,
            parent: old,
            changed: Vec::new(),
        })
    }

    /// Writes the lifecycle policy (FTR-022) once: under the write mutex, `Ok(None)` when
    /// `.sigillr/lifecycle.yaml` exists at head; otherwise one signed commit adding the file and
    /// its `.sig` (`Signer::op` over the bytes), message `lifecycle policy`, trailer
    /// `Sigillr-Op: lifecycle`, `changed` empty.
    pub fn write_lifecycle_policy(
        &self,
        p: &LifecyclePolicy,
        now: OffsetDateTime,
    ) -> Result<Option<Committed>, StoreError> {
        let mut state = self.write.lock().unwrap_or_else(|p| p.into_inner());
        let started = std::time::Instant::now();
        let result: Result<Option<(CommitId, CommitId, usize)>, StoreError> = (|| {
            self.check_not_stopped()?;
            let old = self.reader.head()?;
            if old != state.head {
                self.reader.verify_chain(Some(state.head), old)?;
            }
            let snap = self.reader.snapshot(old)?;
            if snap.exists(layout::LIFECYCLE)? {
                return Ok(None);
            }
            let bytes = to_yaml(p);
            let sig = self
                .signer
                .op(&bytes)
                .map_err(|e| StoreError::Git(e.to_string()))?;
            let staged = vec![
                (layout::LIFECYCLE.to_owned(), bytes),
                (layout::LIFECYCLE_SIG.to_owned(), sig),
            ];
            let new = self.write_commit(
                &mut state,
                old,
                &staged,
                &[],
                "lifecycle policy\n\nSigillr-Op: lifecycle\n".into(),
                "sigillr: lifecycle",
                now,
            )?;
            Ok(Some((new, old, staged.len())))
        })();
        match &result {
            Ok(Some(r)) => self.record_commit(started.elapsed(), Ok(r.2)),
            Ok(None) => {}
            Err(e) => self.record_commit(started.elapsed(), Err(e)),
        }
        let Some((new, old, _)) = result? else {
            return Ok(None);
        };
        self.packer.committed();
        Ok(Some(Committed {
            commit: new,
            parent: old,
            changed: Vec::new(),
        }))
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
        self.write_commit(&mut state, old, staged, &[], message, "sigillr: test", now)
    }

    /// The service signer, for tests that sign forged content.
    #[cfg(test)]
    pub(crate) fn signer_for_tests(&self) -> &Signer {
        &self.signer
    }

    /// Steps 3 to 9 of [`Registry::commit`], shared with the restore notice: the staged blobs
    /// and the tree on `old`'s tree, the signed commit, the compare-and-swap of main, the
    /// fsync of the ref, and the marker. Called with the write mutex held (`state`). `removed`
    /// paths leave the tree before the staged blobs are written (FTR-022).
    #[allow(
        clippy::too_many_arguments,
        reason = "the write's parts, each named at the three call sites"
    )]
    fn write_commit(
        &self,
        state: &mut WriteState,
        old: CommitId,
        staged: &[(String, Vec<u8>)],
        removed: &[String],
        message: String,
        reflog: &str,
        now: OffsetDateTime,
    ) -> Result<CommitId, StoreError> {
        // 3-4. blobs (records and ops serialised and signed as staged), then the tree
        // every object this reads (the base commit, the trees the editor loads, the directory
        // lookups) is checked: the edit never builds on, or signs over, an altered tree
        let started = Instant::now();
        let sync_time = std::cell::Cell::new(Duration::ZERO);
        let syncs = std::cell::Cell::new(0u32);
        let timed = |p: &Path| {
            let t = Instant::now();
            let r = (self.sync)(p);
            sync_time.set(sync_time.get() + t.elapsed());
            syncs.set(syncs.get() + 1);
            r
        };
        let sync: &dyn Fn(&Path) -> io::Result<()> = &timed;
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
        // FTR-022: removals first (no error when absent); a tree left empty is dropped on write
        for path in removed {
            editor
                .remove(path.as_str().split('/'))
                .map_err(|e| odb.into_error(e))?;
            let mut p = path.as_str();
            while let Some((d, _)) = p.rsplit_once('/') {
                dirs.push(d);
                p = d;
            }
        }
        for (path, bytes) in staged {
            let id = repo.write_blob(bytes).map_err(git)?.detach();
            self.synced(sync_object(sync, &objects, &id))?;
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
        self.synced(sync_object(sync, &objects, &tree))?;
        dirs.sort_unstable();
        dirs.dedup();
        for d in dirs {
            if let Some(e) = checked_entry(&repo, integrity, tree, d)? {
                self.synced(sync_object(sync, &objects, &e))?;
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
        self.synced(sync_object(sync, &objects, &id))?;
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
        // 8. durability, then the floor (DEF-008). The ref has moved and is never moved back:
        // a failed sync leaves head, floor and marker where they were and stops the writer
        self.synced(sync_ref(sync, &self.cfg.path))?;
        let new = CommitId::new(id);
        self.reader.advance_floor_written(old, new)?;
        // 9. the verified marker (still written for the previous release; only `open` reads it)
        state.head = new;
        *self.head.write().unwrap_or_else(|p| p.into_inner()) = new;
        write_marker(&*self.sync, &self.cfg.path, new)?;
        // the time spent syncing (DEF-026); the whole commit's time is recorded by the caller
        self.metrics.registry_commit_sync(sync_time.get());
        tracing::debug!(
            took_ms = started.elapsed().as_millis() as u64,
            sync_ms = sync_time.get().as_millis() as u64,
            syncs = syncs.get(),
            "registry commit written"
        );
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

/// fsync the ref file and its reflog, where each is a file, then `refs/heads`. A failed sync
/// is returned (DEF-014).
fn sync_ref(sync: &dyn Fn(&Path) -> io::Result<()>, path: &Path) -> io::Result<()> {
    for p in [path.join(MAIN), path.join("logs").join(MAIN)] {
        if p.is_file() {
            sync_at(sync, &p)?;
        }
    }
    sync_at(sync, &path.join("refs/heads"))
}

/// The body of [`Registry::revoke_key`], for a caller that commits through its own gate:
/// `UnknownKey` if the key is not the identity's, `KeyAlreadyRevoked` if it is revoked; pushes a
/// `revoke` op (`detail.reason`, `detail.authorised_by` when given, `detail.issuer` for a CA),
/// sets `status: revoked` and `revoked` at the edit's time, and puts the key. Records no metric.
pub fn revoke_in(
    e: &mut Edit<'_>,
    fp: &Fingerprint,
    by: By,
    reason: &str,
    authorised_by: Option<&Fingerprint>,
) -> Result<OpSeq, StoreError> {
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
        at: e.now(),
        by,
        reason: reason.to_owned(),
        op: seq,
    });
    e.put_key(key)?;
    Ok(seq)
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
            pack: PackPolicy::default(),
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
        write_marker(&crate::clone::fsync_path, &cfg.path, c1).expect("marker");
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

    // DEF-014: a failed sync fails the write, and stops the writer.

    use std::sync::Arc;
    use std::sync::atomic::AtomicUsize;

    /// A sync that records each path, then does the real sync.
    fn recording(log: Arc<Mutex<Vec<PathBuf>>>) -> SyncFn {
        Box::new(move |p: &Path| {
            log.lock().expect("log").push(p.to_path_buf());
            crate::clone::fsync_path(p)
        })
    }

    /// A sync that fails for the paths `fails` picks, counting every call, and otherwise does
    /// the real sync.
    pub(crate) fn failing(
        calls: Arc<AtomicUsize>,
        fails: impl Fn(&Path) -> bool + Send + Sync + 'static,
    ) -> SyncFn {
        Box::new(move |p: &Path| {
            calls.fetch_add(1, Ordering::SeqCst);
            if fails(p) {
                return Err(io::Error::other("injected sync failure"));
            }
            crate::clone::fsync_path(p)
        })
    }

    fn io_text(r: Result<Committed, StoreError>) -> String {
        match r {
            Err(StoreError::Io(e)) => e.to_string(),
            other => panic!("expected StoreError::Io, got {other:?}"),
        }
    }

    fn ref_on_disk(cfg: &RegistryConfig) -> String {
        std::fs::read_to_string(cfg.path.join(MAIN)).expect("refs/heads/main is a file")
    }

    #[test]
    fn commit_syncs_objects_then_ref_in_order() {
        let (_dir, cfg, reg) = fresh();
        let log = Arc::new(Mutex::new(Vec::new()));
        let reg = reg.with_sync(recording(log.clone()));
        let new = add(&reg, "alice-1").expect("commit").commit;
        let log = log.lock().expect("log").clone();
        let objects = cfg.path.join("objects");
        let refs = [
            cfg.path.join(MAIN),
            cfg.path.join("logs").join(MAIN),
            cfg.path.join("refs/heads"),
            // then the verified marker and its directory (DEF-050: through the same sync)
            cfg.path.join(format!("{VERIFIED_MARKER}.tmp")),
            cfg.path.clone(),
        ];
        assert!(log.len() > refs.len(), "objects were synced: {log:?}");
        let (objs, tail) = log.split_at(log.len() - refs.len());
        assert_eq!(
            tail, refs,
            "ref, reflog, refs/heads, then the marker come last"
        );
        assert!(objs.iter().all(|p| p.starts_with(&objects)), "{objs:?}");
        // every loose file is followed by its fan-out directory
        for pair in objs.chunks(2) {
            assert_eq!(pair[0].parent(), Some(pair[1].as_path()), "{pair:?}");
        }
        let hex = new.to_string();
        assert!(
            objs.contains(&objects.join(&hex[..2]).join(&hex[2..])),
            "the new commit is synced"
        );
        assert_eq!(reg.head(), new);
    }

    #[test]
    fn commit_fails_when_a_directory_sync_fails() {
        let (_dir, cfg, reg) = fresh();
        let old = reg.head();
        let before = ref_on_disk(&cfg);
        let reg = reg.with_sync(failing(Arc::new(AtomicUsize::new(0)), |p| p.is_dir()));
        io_text(add(&reg, "alice-1"));
        assert_eq!(reg.head(), old);
        assert_eq!(ref_on_disk(&cfg), before);
    }

    #[test]
    fn commit_fails_and_head_stays_when_an_object_sync_fails() {
        let (_dir, cfg, reg) = fresh();
        let old = reg.head();
        let before = ref_on_disk(&cfg);
        let objects = cfg.path.join("objects");
        let first: Arc<Mutex<Option<PathBuf>>> = Arc::new(Mutex::new(None));
        let seen = first.clone();
        let reg = reg.with_sync(failing(Arc::new(AtomicUsize::new(0)), move |p| {
            let mut slot = seen.lock().expect("seen");
            if slot.is_none() && p.starts_with(&objects) {
                *slot = Some(p.to_path_buf());
                return true;
            }
            false
        }));
        let text = io_text(add(&reg, "alice-1"));
        let failed = first
            .lock()
            .expect("first")
            .clone()
            .expect("an object was synced");
        assert!(
            text.contains(&failed.display().to_string()),
            "the error names {}: {text}",
            failed.display()
        );
        assert_eq!(reg.head(), old);
        assert_eq!(reg.reader().head().expect("head"), old);
        assert_eq!(ref_on_disk(&cfg), before);
    }

    #[test]
    fn init_fails_when_an_object_sync_fails() {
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
            pack: PackPolicy::default(),
        };
        let objects = cfg.path.join("objects");
        let sync = move |p: &Path| {
            if p.starts_with(&objects) {
                return Err(io::Error::other("injected sync failure"));
            }
            crate::clone::fsync_path(p)
        };
        match Registry::init_with(&cfg, &sync) {
            Err(StoreError::Io(e)) => {
                assert!(e.to_string().contains("remove the directory"), "{e}")
            }
            other => panic!("expected StoreError::Io, got {other:?}"),
        }
        assert!(!cfg.path.join(VERIFIED_MARKER).exists());
        assert!(matches!(
            Registry::init(&cfg),
            Err(StoreError::AlreadyInitialised)
        ));
    }

    /// A registry whose ref sync has failed once: (dir, cfg, writer, old head, calls).
    fn ref_sync_failed() -> (
        tempfile::TempDir,
        RegistryConfig,
        Registry,
        CommitId,
        Arc<AtomicUsize>,
    ) {
        let (dir, cfg, reg) = fresh();
        let old = reg.head();
        let calls = Arc::new(AtomicUsize::new(0));
        let main = cfg.path.join(MAIN);
        let reg = reg.with_sync(failing(calls.clone(), move |p| p == main.as_path()));
        io_text(add(&reg, "alice-1"));
        (dir, cfg, reg, old, calls)
    }

    #[test]
    fn commit_is_not_acknowledged_when_the_ref_sync_fails() {
        let (_dir, cfg, reg, old, _calls) = ref_sync_failed();
        assert_eq!(reg.head(), old, "the writer's head did not move");
        assert_eq!(read_marker(&cfg.path), Some(old), "nor the marker");
        drop(reg);
        // the ref moved (it is never moved back): a new writer at the old floor opens on the
        // new commit, verified as its first-parent descendant
        let reg = Registry::open_at(&cfg, &[old]).expect("open at the old floor");
        let new = reg.head();
        assert_ne!(new, old);
        assert_eq!(reg.reader().head().expect("head"), new);
        assert!(
            reg.reader()
                .snapshot(new)
                .expect("snapshot")
                .identity(&UserId::from_registry("alice-1").expect("uid"))
                .expect("read")
                .is_some()
        );
    }

    #[test]
    fn writer_refuses_writes_after_a_failed_sync() {
        let (_dir, cfg, reg, old, calls) = ref_sync_failed();
        let n = calls.load(Ordering::SeqCst);
        let text = io_text(add(&reg, "bob-2"));
        assert!(text.contains(STOPPED), "{text}");
        let at = OffsetDateTime::from_unix_timestamp(1_795_000_000).expect("time");
        let text = io_text(reg.write_restore_notice(old, at));
        assert!(text.contains(STOPPED), "{text}");
        assert_eq!(calls.load(Ordering::SeqCst), n, "no sync was attempted");
        // reads go on
        let head = reg.reader().head().expect("head");
        reg.reader()
            .snapshot(head)
            .expect("snapshot")
            .origin()
            .expect("origin");
        drop(reg);
        // a new writer (the restart) accepts writes again
        let reg = Registry::open_at(&cfg, &[old]).expect("reopen");
        add(&reg, "bob-2").expect("commit after restart");
    }
}
